#!/usr/bin/env python3
"""Safe hung-FUSE / virtiofs unmount & connection abort utility for ossfs2.

Inspects /proc/self/mountinfo and /sys/fs/fuse/connections/<minor>/waiting to
detect hung FUSE mounts and safely unmount them (graceful -> lazy -> optional
FUSE connection abort to unblock stuck D-state tasks).

Usage:
  force_umount.py --list [--json]
  force_umount.py <mountpoint> [--dry-run] [--lazy] [--abort-conn]
  force_umount.py --all-ossfs [--dry-run] [--lazy] [--abort-conn]
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional


_OCTAL_ESC_RE = re.compile(r"\\([0-7]{3})")


def unescape_mountinfo_path(raw: str) -> str:
    """Decode all kernel mountinfo octal escapes (\\040, \\011, \\012, \\134, etc.)."""
    return _OCTAL_ESC_RE.sub(lambda m: chr(int(m.group(1), 8)), raw)


def read_text(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as fp:
            return fp.read().strip()
    except OSError:
        return None


def parse_mountinfo_file(path: str = "/proc/self/mountinfo") -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    try:
        with open(path, "r", encoding="utf-8") as fp:
            for line in fp:
                parts = line.strip().split(" - ", 1)
                if len(parts) != 2:
                    continue
                left = parts[0].split()
                right = parts[1].split()
                if len(left) < 5 or len(right) < 2:
                    continue
                major_minor = left[2]
                mountpoint = unescape_mountinfo_path(left[4])
                fstype = right[0]
                source = right[1]
                is_fuse = fstype.startswith("fuse") or fstype == "virtiofs"
                if not is_fuse:
                    continue
                minor = major_minor.split(":")[-1]
                waiting = None
                conn_dir = f"/sys/fs/fuse/connections/{minor}"
                if os.path.isdir(conn_dir):
                    w = read_text(f"{conn_dir}/waiting")
                    if w is not None and w.isdigit():
                        waiting = int(w)
                entries.append({
                    "mount_id": int(left[0]),
                    "dev": major_minor,
                    "minor": minor,
                    "mountpoint": mountpoint,
                    "fstype": fstype,
                    "source": source,
                    "fuse_conn_dir": conn_dir if os.path.isdir(conn_dir) else None,
                    "waiting_reqs": waiting,
                })
    except OSError:
        pass
    return entries


def parse_mountinfo() -> List[Dict[str, Any]]:
    return parse_mountinfo_file("/proc/self/mountinfo")


def scan_mount_namespaces(proc_root: str = "/proc") -> List[Dict[str, Any]]:
    """P31: Cross-mount-namespace scanner for leftover FUSE/virtiofs mounts.

    Deduplicates namespaces by `/proc/<pid>/ns/mnt` link target (e.g.
    `mnt:[4026531840]`) without ever calling stat() on any mountpoint.
    """
    seen_ns: Dict[str, Dict[str, Any]] = {}
    try:
        entries = sorted(os.listdir(proc_root))
    except OSError:
        return []
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        ns_path = os.path.join(proc_root, name, "ns", "mnt")
        try:
            ns_id = os.readlink(ns_path)
        except OSError:
            continue
        if ns_id in seen_ns:
            seen_ns[ns_id]["sample_pids"].append(pid)
            continue
        mi_path = os.path.join(proc_root, name, "mountinfo")
        mounts = parse_mountinfo_file(mi_path)
        ossfs_mounts = [m for m in mounts if is_ossfs_mount(m)]
        seen_ns[ns_id] = {
            "mnt_ns": ns_id,
            "representative_pid": pid,
            "sample_pids": [pid],
            "fuse_mount_count": len(mounts),
            "ossfs_mount_count": len(ossfs_mounts),
            "mounts": mounts,
        }
    return list(seen_ns.values())


def is_ossfs_mount(m: Dict[str, Any]) -> bool:
    ft = m["fstype"].lower()
    src = m["source"].lower()
    return "ossfs" in ft or "ossfs" in src or ft == "virtiofs"


def run_cmd(argv: List[str], timeout: float = 10.0) -> int:
    """Run command without hanging forever if the child enters kernel D-state.

    Unlike subprocess.run(timeout=...), we redirect stdout/stderr to temporary
    files (not pipes) and poll proc.poll(); on timeout we send SIGKILL and
    return 124 WITHOUT calling proc.wait() or proc.communicate(), which would
    otherwise block indefinitely on an uninterruptible D-state umount child.
    """
    stdout_fp = None
    stderr_fp = None
    try:
        stdout_fp = tempfile.TemporaryFile(mode="w+b")
        stderr_fp = tempfile.TemporaryFile(mode="w+b")
        proc = subprocess.Popen(argv, stdout=stdout_fp, stderr=stderr_fp)
    except FileNotFoundError:
        if stdout_fp:
            stdout_fp.close()
        if stderr_fp:
            stderr_fp.close()
        return 127
    except OSError as exc:
        if stdout_fp:
            stdout_fp.close()
        if stderr_fp:
            stderr_fp.close()
        print(f"  failed to spawn {' '.join(argv)}: {exc}", file=sys.stderr)
        return 1

    deadline = time.monotonic() + max(0.05, timeout)
    rc: Optional[int] = None
    while True:
        rc = proc.poll()
        if rc is not None:
            break
        if time.monotonic() >= deadline:
            try:
                proc.kill()
            except OSError:
                pass
            print(
                f"  timeout ({timeout:.1f}s) running (child may be in D-state): "
                f"{' '.join(argv)}",
                file=sys.stderr,
            )
            stdout_fp.close()
            stderr_fp.close()
            return 124
        time.sleep(0.02)

    try:
        stderr_fp.seek(0)
        err_text = stderr_fp.read().decode("utf-8", errors="replace").strip()
        if rc != 0 and err_text:
            print(f"  stderr: {err_text}", file=sys.stderr)
    finally:
        stdout_fp.close()
        stderr_fp.close()
    return rc


def unmount_entry(m: Dict[str, Any], dry_run: bool, lazy: bool,
                  abort_conn: bool) -> int:
    mp = m["mountpoint"]
    print(f"Target mount: {mp} (fstype={m['fstype']} dev={m['dev']} waiting={m['waiting_reqs']})")
    if abort_conn and m["fuse_conn_dir"]:
        abort_path = os.path.join(m["fuse_conn_dir"], "abort")
        if dry_run:
            print(f"  [DRY-RUN] write '1' -> {abort_path}")
        else:
            try:
                with open(abort_path, "w", encoding="utf-8") as fp:
                    fp.write("1\n")
                print(f"  aborted FUSE connection via {abort_path}")
            except OSError as exc:
                print(f"  WARNING: failed to write {abort_path}: {exc}", file=sys.stderr)

    cmds: List[List[str]] = []
    if lazy:
        cmds.append(["umount", "-i", "-c", "-l", mp])
    else:
        if m["fstype"].startswith("fuse"):
            cmds.append(["fusermount3", "-u", mp])
        # P29 (NEW-P0-15): Pass -i (no external helper) and -c (do not
        # canonicalize path, which deadlocks on a hung FUSE mount!).
        cmds.append(["umount", "-i", "-c", mp])
        cmds.append(["umount", "-i", "-c", "-l", mp])

    if dry_run:
        for cmd in cmds:
            print(f"  [DRY-RUN] {' '.join(cmd)}")
        return 0

    for cmd in cmds:
        rc = run_cmd(cmd)
        if rc == 0:
            print(f"  unmounted via: {' '.join(cmd)}")
            return 0
    print(f"ERROR: all unmount attempts failed for {mp}", file=sys.stderr)
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Safe hung-FUSE unmount tool for ossfs2")
    ap.add_argument("mountpoint", nargs="?", default="", help="Mountpoint path to unmount")
    ap.add_argument("--list", action="store_true", help="List all FUSE/virtiofs mounts")
    ap.add_argument("--scan-namespaces", action="store_true",
                    help="Scan all visible /proc/<pid>/mountinfo mount namespaces for leftover FUSE mounts")
    ap.add_argument("--all-ossfs", action="store_true", help="Target all ossfs2/virtiofs mounts")
    ap.add_argument("--dry-run", action="store_true", help="Print actions without executing")
    ap.add_argument("--lazy", action="store_true", help="Directly use lazy umount -l")
    ap.add_argument("--abort-conn", action="store_true",
                    help="Abort kernel /sys/fs/fuse/connections/<minor>/abort first")
    ap.add_argument("--json", action="store_true", help="JSON output for --list / --scan-namespaces")
    args = ap.parse_args()

    if args.scan_namespaces:
        ns_list = scan_mount_namespaces()
        if args.json:
            print(json.dumps(ns_list, indent=2))
        else:
            for ns in ns_list:
                if ns["fuse_mount_count"] == 0:
                    continue
                print(
                    f"ns={ns['mnt_ns']} pid={ns['representative_pid']} "
                    f"fuse={ns['fuse_mount_count']} ossfs={ns['ossfs_mount_count']}"
                )
                for m in ns["mounts"]:
                    print(f"  {m['mountpoint']} fstype={m['fstype']} dev={m['dev']} src={m['source']}")
        return 0

    mounts = parse_mountinfo()
    if args.list:
        if args.json:
            print(json.dumps(mounts, indent=2))
        else:
            if not mounts:
                print("No active FUSE/virtiofs mounts.")
            for m in mounts:
                print(
                    f"{m['mountpoint']} fstype={m['fstype']} dev={m['dev']} "
                    f"waiting={m['waiting_reqs']} src={m['source']}"
                )
        return 0

    targets: List[Dict[str, Any]] = []
    if args.all_ossfs:
        targets = [m for m in mounts if is_ossfs_mount(m)]
    elif args.mountpoint:
        norm = os.path.normpath(args.mountpoint)
        targets = [m for m in mounts if os.path.normpath(m["mountpoint"]) == norm]
        if not targets:
            print(f"Mountpoint not found in FUSE/virtiofs mounts: {norm}", file=sys.stderr)
            return 1
    else:
        ap.error("Specify <mountpoint>, --all-ossfs, or --list")

    rc = 0
    for m in targets:
        if unmount_entry(m, args.dry_run, args.lazy, args.abort_conn) != 0:
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())

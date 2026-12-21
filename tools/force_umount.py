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
import subprocess
import sys
from typing import Any, Dict, List, Optional


def read_text(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as fp:
            return fp.read().strip()
    except OSError:
        return None


def parse_mountinfo() -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8") as fp:
            for line in fp:
                parts = line.strip().split(" - ", 1)
                if len(parts) != 2:
                    continue
                left = parts[0].split()
                right = parts[1].split()
                if len(left) < 5 or len(right) < 2:
                    continue
                major_minor = left[2]
                mountpoint = left[4].replace("\\040", " ")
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


def is_ossfs_mount(m: Dict[str, Any]) -> bool:
    ft = m["fstype"].lower()
    src = m["source"].lower()
    return "ossfs" in ft or "ossfs" in src or ft == "virtiofs"


def run_cmd(argv: List[str], timeout: float = 10.0) -> int:
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, timeout=timeout, check=False)
        if p.returncode != 0 and p.stderr.strip():
            print(f"  stderr: {p.stderr.strip()}", file=sys.stderr)
        return p.returncode
    except FileNotFoundError:
        return 127
    except subprocess.TimeoutExpired:
        print(f"  timeout running: {' '.join(argv)}", file=sys.stderr)
        return 124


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
        cmds.append(["umount", "-l", mp])
    else:
        if m["fstype"].startswith("fuse"):
            cmds.append(["fusermount3", "-u", mp])
        cmds.append(["umount", mp])
        cmds.append(["umount", "-l", mp])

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
    ap.add_argument("--all-ossfs", action="store_true", help="Target all ossfs2/virtiofs mounts")
    ap.add_argument("--dry-run", action="store_true", help="Print actions without executing")
    ap.add_argument("--lazy", action="store_true", help="Directly use lazy umount -l")
    ap.add_argument("--abort-conn", action="store_true",
                    help="Abort kernel /sys/fs/fuse/connections/<minor>/abort first")
    ap.add_argument("--json", action="store_true", help="JSON output for --list")
    args = ap.parse_args()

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

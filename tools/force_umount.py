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
import errno
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple


_OCTAL_ESC_RE = re.compile(r"\\([0-7]{3})")
# Mainline Linux <linux/vduse.h>:
#   #define VDUSE_BASE 0x81
#   #define VDUSE_NAME_MAX 256
#   #define VDUSE_DESTROY_DEV _IOW(VDUSE_BASE, 0x03, char[VDUSE_NAME_MAX])
VDUSE_NAME_MAX = 256
VDUSE_DESTROY_DEV = (1 << 30) | (VDUSE_NAME_MAX << 16) | (0x81 << 8) | 0x03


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


def is_native_fuse_mount(m: Dict[str, Any]) -> bool:
    ft = str(m.get("fstype", "")).lower()
    return ft == "fuse" or ft.startswith("fuse.")


def unit_hosts_native_fuse_mounts(
    unit: str,
    mounts: List[Dict[str, Any]],
    mounts_dir: str = "",
) -> bool:
    """P77 (G71-P1-32): Detect active native FUSE mounts (in mountinfo or
    mount records) so force_umount refuses to kill a daemon hosting live native
    FUSE sessions (which cannot survive daemon kill without FDSTORE)."""
    if any(is_native_fuse_mount(m) for m in mounts):
        return True
    if mounts_dir and os.path.isdir(mounts_dir):
        try:
            for name in sorted(os.listdir(mounts_dir)):
                if not name.endswith(".json"):
                    continue
                path = os.path.join(mounts_dir, name)
                if not os.path.isfile(path):
                    continue
                with open(path, "r", encoding="utf-8") as fp:
                    raw = fp.read().strip()
                if not raw:
                    continue
                payload = json.loads(raw)
                items = payload if isinstance(payload, list) else [payload]
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    info = item.get("mount_info", item)
                    if isinstance(info, str):
                        try:
                            info = json.loads(info)
                        except ValueError:
                            info = {}
                    if not isinstance(info, dict):
                        continue
                    opts = str(info.get("opts", ""))
                    if re.search(r"(?:^|,)native_fuse=(?:true|1)(?:,|$)", opts):
                        return True
                    ft = str(info.get("fstype", "")).lower()
                    if ft == "fuse" or ft.startswith("fuse."):
                        return True
        except (OSError, ValueError):
            # Fail closed: if records are unreadable, assume native mounts may exist.
            return True
    return False


def _prepare_inheritable_lock_fd(lock_fd: Optional[int] = None) -> Tuple[int, ...]:
    """P77 (G71-P1-32): Validate FSX_CTL_LOCK_FD / explicit lock_fd and clear
    FD_CLOEXEC so child umount inherits the advisory lock even across D-state timeouts."""
    fd = lock_fd
    if fd is None:
        inherited = os.environ.get("FSX_CTL_LOCK_FD", "").strip()
        if inherited.isdigit():
            fd = int(inherited)
    if fd is None or fd < 0:
        return ()
    try:
        flags = fcntl.fcntl(fd, fcntl.F_GETFD)
        if flags & fcntl.FD_CLOEXEC:
            fcntl.fcntl(fd, fcntl.F_SETFD, flags & ~fcntl.FD_CLOEXEC)
        os.set_inheritable(fd, True)
        return (fd,)
    except OSError:
        return ()


def run_cmd(argv: List[str], timeout: float = 10.0,
            pass_lock_fd: Optional[int] = None) -> int:
    """Run command without hanging forever if the child enters kernel D-state.

    Unlike subprocess.run(timeout=...), we redirect stdout/stderr to temporary
    files (not pipes) and poll proc.poll(); on timeout we send SIGKILL and
    return 124 WITHOUT calling proc.wait() or proc.communicate(), which would
    otherwise block indefinitely on an uninterruptible D-state umount child.
    Inherits FSX_CTL_LOCK_FD via pass_fds (clearing FD_CLOEXEC) so timed-out
    D-state children preserve control-lock exclusion.
    """
    stdout_fp = None
    stderr_fp = None
    pass_fds = _prepare_inheritable_lock_fd(pass_lock_fd)
    try:
        stdout_fp = tempfile.TemporaryFile(mode="w+b")
        stderr_fp = tempfile.TemporaryFile(mode="w+b")
        proc = subprocess.Popen(
            argv,
            stdout=stdout_fp,
            stderr=stderr_fp,
            pass_fds=pass_fds,
        )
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
                  abort_conn: bool, pass_lock_fd: Optional[int] = None) -> int:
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
        rc = run_cmd(cmd, pass_lock_fd=pass_lock_fd)
        if rc == 0:
            print(f"  unmounted via: {' '.join(cmd)}")
            return 0
    print(f"ERROR: all unmount attempts failed for {mp}", file=sys.stderr)
    return 1


def acquire_ctl_lock(lock_path: str) -> Optional[int]:
    """P55 (P1-38) + P77 (G71-P1-32): Inherit `FSX_CTL_LOCK_FD` if already held
    by controller (clearing FD_CLOEXEC so children inherit it), otherwise
    acquire an advisory flock on `lock_path`."""
    inherited = os.environ.get("FSX_CTL_LOCK_FD", "").strip()
    if inherited.isdigit():
        fd = int(inherited)
        _prepare_inheritable_lock_fd(fd)
        return fd
    if not lock_path:
        return None
    os.makedirs(os.path.dirname(lock_path) or ".", exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise
    _prepare_inheritable_lock_fd(fd)
    return fd


def wait_cgroup_empty(cgroup_dir: str, timeout_sec: float = 15.0) -> bool:
    """P70 (G63-P1-28): Poll cgroup.procs until empty (bounded timeout)."""
    procs_file = os.path.join(cgroup_dir, "cgroup.procs")
    deadline = time.monotonic() + max(0.1, timeout_sec)
    while time.monotonic() < deadline:
        try:
            with open(procs_file, "r", encoding="utf-8") as fp:
                if not fp.read().strip():
                    return True
        except OSError:
            return True
        time.sleep(0.1)
    return False


def destroy_vduse_device_ioctl(
    dev_name: str,
    control_path: str = "/dev/vduse/control",
) -> Tuple[bool, str]:
    """P77 (G71-P1-32): Invoke real kernel VDUSE_DESTROY_DEV ioctl directly."""
    raw = dev_name.encode("utf-8")
    if not raw or len(raw) >= VDUSE_NAME_MAX or b"/" in raw or b".." in raw:
        return False, f"invalid VDUSE device name: {dev_name!r}"
    buf = bytearray(VDUSE_NAME_MAX)
    buf[: len(raw)] = raw
    try:
        fd = os.open(control_path, os.O_RDWR | os.O_CLOEXEC)
    except OSError as exc:
        return False, f"open({control_path}) failed: {exc}"
    try:
        fcntl.ioctl(fd, VDUSE_DESTROY_DEV, buf)
        return True, "VDUSE_DESTROY_DEV ioctl succeeded"
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return True, "device already gone (ENOENT)"
        return False, f"VDUSE_DESTROY_DEV ioctl failed: {exc}"
    finally:
        os.close(fd)


def _discover_vduse_control_paths(dev_name: str, dev_root: str = "/dev") -> List[str]:
    ctrls: List[str] = []
    main_ctrl = os.path.join(dev_root, "vduse", "control")
    if os.path.exists(main_ctrl):
        ctrls.append(main_ctrl)
    if os.path.isdir(dev_root):
        encoded = dev_name.replace("/", "!")
        try:
            for entry in sorted(os.listdir(dev_root)):
                if not entry.startswith("hpvs_vduse"):
                    continue
                sub = os.path.join(dev_root, entry)
                if os.path.isdir(sub) and (
                    os.path.exists(os.path.join(sub, dev_name))
                    or os.path.exists(os.path.join(sub, encoded))
                ):
                    c = os.path.join(sub, "control")
                    if os.path.exists(c) and c not in ctrls:
                        ctrls.append(c)
        except OSError:
            pass
    return ctrls


def destroy_vduse_device_name(
    dev_name: str,
    dry_run: bool = False,
    pass_lock_fd: Optional[int] = None,
    dev_root: str = "/dev",
) -> int:
    """P55 (P1-38) + P70 (G63-P1-28) + P77 (G71-P1-32): Abort & destroy VDUSE
    device via optional `ossfs2 kctl abort_vduse`/`del_vduse`, `vdpa dev del`,
    and direct kernel `VDUSE_DESTROY_DEV` ioctl on `/dev/vduse/control` (and
    versioned `/dev/hpvs_vduse*/control`) BEFORE `umount -i -c`."""
    if not dev_name or "/" in dev_name or ".." in dev_name or len(dev_name.encode("utf-8")) >= VDUSE_NAME_MAX:
        return 2
    ossfs2_bin = os.environ.get("OSSFS2_BIN") or shutil.which("ossfs2") or ""
    ctrls = _discover_vduse_control_paths(dev_name, dev_root=dev_root)
    if dry_run:
        if ossfs2_bin:
            print(f"  [DRY-RUN] {ossfs2_bin} kctl abort_vduse --name {dev_name}")
            print(f"  [DRY-RUN] {ossfs2_bin} kctl del_vduse --name {dev_name}")
        print(f"  [DRY-RUN] vdpa dev del {dev_name}")
        for cp in (ctrls or [os.path.join(dev_root, "vduse", "control")]):
            print(f"  [DRY-RUN] ioctl VDUSE_DESTROY_DEV({cp}, {dev_name})")
        return 0

    if ossfs2_bin and os.access(ossfs2_bin, os.X_OK):
        run_cmd([ossfs2_bin, "kctl", "abort_vduse", "--name", dev_name], timeout=10.0, pass_lock_fd=pass_lock_fd)
        run_cmd([ossfs2_bin, "kctl", "del_vduse", "--name", dev_name], timeout=5.0, pass_lock_fd=pass_lock_fd)

    vdpa_rc = run_cmd(["vdpa", "dev", "del", dev_name], timeout=10.0, pass_lock_fd=pass_lock_fd)
    ioctl_ok = False
    ioctl_attempted = False
    for cp in ctrls:
        ioctl_attempted = True
        ok, msg = destroy_vduse_device_ioctl(dev_name, control_path=cp)
        print(f"  VDUSE_DESTROY_DEV({dev_name}) via {cp} -> {'OK' if ok else 'ERR'}: {msg}")
        if ok:
            ioctl_ok = True
    if ioctl_attempted:
        return 0 if ioctl_ok else 1
    return 0 if vdpa_rc == 0 else vdpa_rc


def _stop_unit_with_sigkill_escalation(
    unit: str,
    cgroup_dir: str = "",
    dry_run: bool = False,
    timeout_sec: float = 15.0,
    pass_lock_fd: Optional[int] = None,
) -> int:
    """Stop a systemd unit and escalate to SIGKILL if stop times out or procs linger."""
    stop_cmd = ["systemctl", "stop", unit]
    kill_cmd = ["systemctl", "kill", "--kill-who=all", "--signal=SIGKILL", unit]
    if dry_run:
        print(f"  [DRY-RUN] {' '.join(stop_cmd)}")
        print(f"  [DRY-RUN] (on timeout/lingering procs) {' '.join(kill_cmd)}")
        return 0
    rc = run_cmd(stop_cmd, timeout=timeout_sec, pass_lock_fd=pass_lock_fd)
    need_kill = (rc != 0)
    if cgroup_dir and not wait_cgroup_empty(cgroup_dir, timeout_sec=3.0 if rc == 0 else 0.5):
        need_kill = True
    if need_kill:
        print(f"  WARNING: stop of {unit} returned rc={rc} or procs remain; escalating to SIGKILL", file=sys.stderr)
        run_cmd(kill_cmd, timeout=5.0, pass_lock_fd=pass_lock_fd)
        if cgroup_dir:
            wait_cgroup_empty(cgroup_dir, timeout_sec=timeout_sec)
    return rc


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
    ap.add_argument("--vduse-dev", default="", help="Optional VDUSE device name to destroy before unmount")
    ap.add_argument("--systemd-unit", default="", help="Optional systemd daemon unit to stop, drain, and restart in finally")
    ap.add_argument("--monitor-unit", default="ossfs2-monitor.service",
                    help="Monitor systemd unit to stop before stopping --systemd-unit (empty/none to skip)")
    ap.add_argument("--mounts-dir", default="", help="Optional mount-record dir for native FUSE safety check")
    ap.add_argument("--cgroup-dir", default="", help="Optional cgroup directory to drain before VDUSE device deletion")
    ap.add_argument("--ctl-lock-path", default="", help="Optional advisory control lock path")
    ap.add_argument("--log-file", default="", help="Optional forensic log file to tee status events")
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
    lock_fd: Optional[int] = None
    inherited = bool(os.environ.get("FSX_CTL_LOCK_FD", "").strip().isdigit())
    stopped_units: List[str] = []
    try:
        if args.ctl_lock_path or inherited:
            lock_fd = acquire_ctl_lock(args.ctl_lock_path)

        # P77 (G71-P1-32): Safe VDUSE sequence:
        #   1. Refuse to stop a systemd unit hosting native FUSE mounts.
        #   2. Stop ossfs2-monitor.service BEFORE stopping the daemon unit.
        #   3. Stop daemon unit with SIGKILL escalation on timeout / lingering procs.
        #   4. Destroy VDUSE device (VDUSE_DESTROY_DEV ioctl) BEFORE `umount -i -c`.
        #   5. Restart ONLY units that were actually stopped in `finally:`.
        if args.systemd_unit and args.vduse_dev:
            if unit_hosts_native_fuse_mounts(args.systemd_unit, mounts, args.mounts_dir):
                print(
                    f"ERROR: refusing to stop systemd unit '{args.systemd_unit}': "
                    f"active native FUSE mounts detected.",
                    file=sys.stderr,
                )
                return 1
            mon_unit = args.monitor_unit.strip()
            if mon_unit and mon_unit.lower() != "none" and mon_unit != args.systemd_unit:
                should_stop_mon = args.dry_run or (
                    run_cmd(["systemctl", "is-active", "--quiet", mon_unit], timeout=5.0, pass_lock_fd=lock_fd) == 0
                )
                if should_stop_mon:
                    stopped_units.append(mon_unit)
                    _stop_unit_with_sigkill_escalation(
                        mon_unit, dry_run=args.dry_run, timeout_sec=15.0, pass_lock_fd=lock_fd
                    )
            stopped_units.append(args.systemd_unit)
            _stop_unit_with_sigkill_escalation(
                args.systemd_unit,
                cgroup_dir=args.cgroup_dir,
                dry_run=args.dry_run,
                timeout_sec=15.0,
                pass_lock_fd=lock_fd,
            )

        if args.vduse_dev:
            if destroy_vduse_device_name(args.vduse_dev, args.dry_run, pass_lock_fd=lock_fd) != 0:
                rc = 1

        for m in targets:
            if unmount_entry(m, args.dry_run, args.lazy, args.abort_conn, pass_lock_fd=lock_fd) != 0:
                rc = 1
    finally:
        # P55 (P1-38) + P77 (G71-P1-32): Restart ONLY units that were actually
        # stopped (daemon first, then monitor via reversed(stopped_units)).
        for unit in reversed(stopped_units):
            restart_cmd = ["systemctl", "start", unit]
            if args.dry_run:
                print(f"  [DRY-RUN] finally: {' '.join(restart_cmd)}")
            else:
                run_cmd(restart_cmd, pass_lock_fd=lock_fd)
        if args.log_file:
            try:
                with open(args.log_file, "a", encoding="utf-8") as lfp:
                    lfp.write(
                        json.dumps(
                            {
                                "ts": time.time(),
                                "targets": [t["mountpoint"] for t in targets],
                                "vduse_dev": args.vduse_dev,
                                "stopped_units": stopped_units,
                                "rc": rc,
                            }
                        )
                        + "\n"
                    )
            except OSError:
                pass
        if lock_fd is not None and not inherited:
            os.close(lock_fd)
    return rc


if __name__ == "__main__":
    sys.exit(main())

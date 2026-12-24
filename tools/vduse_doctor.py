#!/usr/bin/env python3
"""Day-2 diagnostic and safe cleanup utility for ossfs2 VDUSE / VirtioFS devices.

Inspects:
  - Kernel modules: vduse, virtio_vdpa, virtiofs
  - /dev/vduse/* device nodes (flagging orphaned devices with no owning ossfs2)
  - `vdpa dev list` bindings & /sys/bus/vdpa/devices/
  - Active `virtiofs` mounts from /proc/self/mountinfo
  - Active ossfs2 processes & reconnect state files

Usage:
  vduse_doctor.py [--json]
  vduse_doctor.py --cleanup --device <name> [--yes]
"""

import argparse
import errno
import fcntl
import glob
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

# Mainline Linux <linux/vduse.h>:
#   #define VDUSE_BASE 0x81
#   #define VDUSE_NAME_MAX 256
#   #define VDUSE_DESTROY_DEV _IOW(VDUSE_BASE, 0x03, char[VDUSE_NAME_MAX])
VDUSE_NAME_MAX = 256
VDUSE_DESTROY_DEV = (1 << 30) | (VDUSE_NAME_MAX << 16) | (0x81 << 8) | 0x03
_OCTAL_ESC_RE = re.compile(r"\\([0-7]{3})")


def _unescape_mountinfo(raw: str) -> str:
    return _OCTAL_ESC_RE.sub(lambda m: chr(int(m.group(1), 8)), raw)


def destroy_vduse_device_ioctl(device: str,
                               control_path: str = "/dev/vduse/control") -> Tuple[bool, str]:
    """Invoke kernel VDUSE_DESTROY_DEV ioctl directly on /dev/vduse/control."""
    raw_name = device.encode("utf-8")
    if not raw_name or len(raw_name) >= VDUSE_NAME_MAX or b"/" in raw_name:
        return False, f"invalid VDUSE device name: {device!r}"
    buf = bytearray(VDUSE_NAME_MAX)
    buf[: len(raw_name)] = raw_name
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


def run_cmd(argv: List[str], timeout: float = 5.0) -> Dict[str, Any]:
    """Run subprocess immune to kernel D-state hangs (never blocks on pipes/wait)."""
    stdout_fp = None
    stderr_fp = None
    try:
        stdout_fp = tempfile.TemporaryFile(mode="w+b")
        stderr_fp = tempfile.TemporaryFile(mode="w+b")
        proc = subprocess.Popen(
            argv,
            stdout=stdout_fp,
            stderr=stderr_fp,
            start_new_session=True,
        )
    except FileNotFoundError:
        if stdout_fp:
            stdout_fp.close()
        if stderr_fp:
            stderr_fp.close()
        return {"rc": 127, "stdout": "", "stderr": f"command not found: {argv[0]}"}
    except OSError as exc:
        if stdout_fp:
            stdout_fp.close()
        if stderr_fp:
            stderr_fp.close()
        return {"rc": 1, "stdout": "", "stderr": str(exc)}

    deadline = time.monotonic() + max(0.05, timeout)
    rc: Optional[int] = None
    while True:
        rc = proc.poll()
        if rc is not None:
            break
        if time.monotonic() >= deadline:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
            stdout_fp.close()
            stderr_fp.close()
            return {"rc": 124, "stdout": "", "stderr": "timeout (child may be in D-state)"}
        time.sleep(0.02)

    try:
        stdout_fp.seek(0)
        stderr_fp.seek(0)
        out_txt = stdout_fp.read().decode("utf-8", errors="replace").strip()
        err_txt = stderr_fp.read().decode("utf-8", errors="replace").strip()
        return {"rc": rc, "stdout": out_txt, "stderr": err_txt}
    finally:
        stdout_fp.close()
        stderr_fp.close()


def loaded_modules() -> Dict[str, bool]:
    mods = {"vduse": False, "virtio_vdpa": False, "virtiofs": False}
    try:
        with open("/proc/modules", "r", encoding="utf-8") as fp:
            for line in fp:
                name = line.split()[0]
                if name in mods:
                    mods[name] = True
    except OSError:
        pass
    # Also check built-in sysfs module presence.
    for name in list(mods.keys()):
        if not mods[name] and os.path.isdir(f"/sys/module/{name}"):
            mods[name] = True
    return mods


def list_vduse_devnodes() -> List[str]:
    if not os.path.isdir("/dev/vduse"):
        return []
    return sorted(
        name for name in os.listdir("/dev/vduse") if name != "control"
    )


def list_vdpa_devices() -> List[Dict[str, Any]]:
    res = run_cmd(["vdpa", "-j", "dev", "list"])
    if res["rc"] == 0 and res["stdout"]:
        try:
            data = json.loads(res["stdout"])
            devs = data.get("dev", {})
            out = []
            if isinstance(devs, dict):
                for name, info in devs.items():
                    entry = {"name": name}
                    if isinstance(info, dict):
                        entry.update(info)
                    out.append(entry)
            return out
        except json.JSONDecodeError:
            pass
    # Fallback to sysfs
    out = []
    for path in sorted(glob.glob("/sys/bus/vdpa/devices/*")):
        out.append({"name": os.path.basename(path), "sysfs": path})
    return out


def list_virtiofs_mounts() -> List[Dict[str, str]]:
    mounts = []
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8") as fp:
            for line in fp:
                parts = line.strip().split(" - ", 1)
                if len(parts) != 2:
                    continue
                left = parts[0].split()
                right = parts[1].split()
                if len(left) >= 5 and len(right) >= 2 and right[0] == "virtiofs":
                    mounts.append({
                        "mountpoint": _unescape_mountinfo(left[4]),
                        "tag": right[1],
                        "fstype": right[0],
                    })
    except OSError:
        pass
    return mounts


def proc_references_device(proc: Dict[str, Any], device: str) -> bool:
    """P40-1: Exact argv token matching so device 'fs1' NEVER collides with 'fs10'."""
    if not device:
        return False
    args = proc.get("argv")
    if args is None:
        args = str(proc.get("cmdline", "")).split()
    target_dev_path = f"/dev/vduse/{device}"
    for i, tok in enumerate(args):
        if tok == target_dev_path:
            return True
        for flag in ("--vduse_dev=", "--vduse_tag=", "-vduse_dev=", "-vduse_tag="):
            if tok.startswith(flag) and tok[len(flag):] == device:
                return True
        if tok in ("--vduse_dev", "--vduse_tag", "-vduse_dev", "-vduse_tag"):
            if i + 1 < len(args) and args[i + 1] == device:
                return True
    return False


def mount_matches_device(mount: Dict[str, Any], device: str) -> bool:
    """P40-1: Match virtiofs mounts strictly by exact tag == device (never substring)."""
    return bool(device) and mount.get("tag") == device


def list_ossfs_vduse_procs() -> List[Dict[str, Any]]:
    procs = []
    for pid_dir in glob.glob("/proc/[0-9]*"):
        pid_str = os.path.basename(pid_dir)
        try:
            with open(f"{pid_dir}/cmdline", "rb") as fp:
                raw = fp.read()
            if not raw:
                continue
            args = [a.decode("utf-8", errors="replace") for a in raw.split(b"\x00") if a]
            joined = " ".join(args)
            if "ossfs2" in os.path.basename(args[0]) or "vduse" in joined:
                if os.getpid() == int(pid_str):
                    continue
                if "ossfs2" in joined:
                    procs.append({"pid": int(pid_str), "cmdline": joined, "argv": args})
        except OSError:
            continue
    return procs


def diagnose() -> Dict[str, Any]:
    mods = loaded_modules()
    devnodes = list_vduse_devnodes()
    vdpa_devs = list_vdpa_devices()
    mounts = list_virtiofs_mounts()
    procs = list_ossfs_vduse_procs()

    issues: List[str] = []
    orphaned_devices: List[str] = []
    if not os.path.exists("/dev/vduse/control"):
        issues.append("/dev/vduse/control missing (try: modprobe vduse)")
    for mod_name, present in mods.items():
        if not present:
            issues.append(f"kernel module '{mod_name}' not loaded")

    vdpa_names = {d.get("name") for d in vdpa_devs}
    for dev in devnodes:
        owned = any(proc_references_device(p, dev) for p in procs)
        if not owned:
            orphaned_devices.append(dev)
            issues.append(f"orphaned VDUSE device /dev/vduse/{dev} (no matching ossfs2 process)")
        if dev not in vdpa_names:
            issues.append(f"VDUSE device '{dev}' has no active vdpa binding")

    return {
        "healthy": len(issues) == 0,
        "control_present": os.path.exists("/dev/vduse/control"),
        "modules": mods,
        "vduse_devices": devnodes,
        "orphaned_devices": orphaned_devices,
        "vdpa_devices": vdpa_devs,
        "virtiofs_mounts": mounts,
        "ossfs_processes": procs,
        "issues": issues,
    }


def plan_cleanup_actions(device: str, mounts: List[Dict[str, Any]]) -> List[List[str]]:
    actions: List[List[str]] = []
    for m in mounts:
        if mount_matches_device(m, device):
            actions.append(["umount", "-i", "-c", "-l", m["mountpoint"]])
    actions.append(["vdpa", "dev", "del", device])
    return actions


def cleanup_device(device: str, yes: bool, force: bool = False) -> int:
    mounts = list_virtiofs_mounts()
    actions = plan_cleanup_actions(device, mounts)

    if not yes:
        print(f"[DRY-RUN] Planned cleanup for VDUSE device '{device}':")
        for cmd in actions:
            print("  " + " ".join(cmd))
        print(f"  ioctl VDUSE_DESTROY_DEV('/dev/vduse/control', '{device}')")
        print("Re-run with --yes to execute.")
        return 0

    # P29 (NEW-P0-15) + P40-1: Pre-delete TOCTOU recheck using exact token
    # matching so cleaning 'fs1' never collides with live 'fs10'.
    if not force:
        live_owners = [p for p in list_ossfs_vduse_procs() if proc_references_device(p, device)]
        if live_owners:
            pids = [p["pid"] for p in live_owners]
            print(
                f"ERROR: refusing to destroy VDUSE device '{device}': live "
                f"ossfs2 process(es) still reference it (pids={pids}); pass "
                f"--force to override.",
                file=sys.stderr,
            )
            return 3

    rc = 0
    for cmd in actions:
        res = run_cmd(cmd, timeout=15.0)
        status = "OK" if res["rc"] == 0 else f"ERR({res['rc']}): {res['stderr']}"
        print(f"  {' '.join(cmd)} -> {status}")
        if res["rc"] != 0 and cmd[:3] != ["vdpa", "dev", "del"]:
            rc = 1

    # Invoke mainline VDUSE_DESTROY_DEV ioctl directly to tear down orphaned
    # /dev/vduse/<device> nodes even when vdpa binding was already removed.
    if os.path.exists(f"/dev/vduse/{device}") and os.path.exists("/dev/vduse/control"):
        # Final pre-ioctl TOCTOU recheck right before destructive ioctl.
        if not force and any(proc_references_device(p, device) for p in list_ossfs_vduse_procs()):
            print(
                f"ERROR: aborting VDUSE_DESTROY_DEV('{device}'): live owner appeared before ioctl",
                file=sys.stderr,
            )
            return 3
        ok, msg = destroy_vduse_device_ioctl(device)
        print(f"  VDUSE_DESTROY_DEV({device}) -> {'OK' if ok else 'ERR'}: {msg}")
        if not ok:
            rc = 1

    # Post-ioctl existence verification.
    if os.path.exists(f"/dev/vduse/{device}"):
        print(
            f"WARNING: /dev/vduse/{device} still exists (owning process may still hold dev_fd).",
            file=sys.stderr,
        )
        rc = 1
    return rc


def auto_clean_orphans(dry_run: bool, force: bool = False) -> int:
    """P40-1: Discover all orphaned VDUSE devices and clean them safely."""
    report = diagnose()
    orphans = report.get("orphaned_devices", [])
    if not orphans:
        print("No orphaned VDUSE devices found.")
        return 0
    rc = 0
    for dev in orphans:
        r = cleanup_device(dev, yes=not dry_run, force=force)
        if r != 0:
            rc = r
    return rc


def main() -> int:
    ap = argparse.ArgumentParser(description="ossfs2 VDUSE / VirtioFS Day-2 doctor")
    ap.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    ap.add_argument("--cleanup", action="store_true", help="Clean up a specific VDUSE device")
    ap.add_argument("--auto-clean", action="store_true",
                    help="Automatically clean all orphaned VDUSE devices (safe with --dry-run)")
    ap.add_argument("--dry-run", action="store_true",
                    help="Preview --auto-clean / --cleanup actions without mutating host state")
    ap.add_argument("--device", default="", help="Target VDUSE device name for --cleanup")
    ap.add_argument("--yes", action="store_true", help="Execute destructive --cleanup actions")
    ap.add_argument("--force", action="store_true",
                    help="Allow --cleanup even if a live ossfs2 process references the device")
    args = ap.parse_args()

    if args.auto_clean:
        return auto_clean_orphans(dry_run=args.dry_run or (not args.yes), force=args.force)

    if args.cleanup:
        if not args.device:
            ap.error("--cleanup requires --device <name>")
        return cleanup_device(args.device, yes=(args.yes and not args.dry_run), force=args.force)

    report = diagnose()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"VDUSE Doctor: healthy={report['healthy']}")
        print(f"  control: {report['control_present']}, modules: {report['modules']}")
        print(f"  /dev/vduse devices: {report['vduse_devices']}")
        print(f"  vdpa devices: {[d.get('name') for d in report['vdpa_devices']]}")
        print(f"  virtiofs mounts: {len(report['virtiofs_mounts'])}")
        print(f"  ossfs2 procs: {len(report['ossfs_processes'])}")
        if report["issues"]:
            print("  Issues:")
            for iss in report["issues"]:
                print(f"    - {iss}")
    return 0 if report["healthy"] else 2


if __name__ == "__main__":
    sys.exit(main())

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
from typing import Any, Dict, List, Optional, Set, Tuple

# Mainline Linux <linux/vduse.h>:
#   #define VDUSE_BASE 0x81
#   #define VDUSE_NAME_MAX 256
#   #define VDUSE_DESTROY_DEV _IOW(VDUSE_BASE, 0x03, char[VDUSE_NAME_MAX])
VDUSE_NAME_MAX = 256
VDUSE_DESTROY_DEV = (1 << 30) | (VDUSE_NAME_MAX << 16) | (0x81 << 8) | 0x03
DEFAULT_MOUNTS_DIR = os.environ.get("OSSFS2_MOUNTS_DIR", "/run/ossfs2/mounts")
_OCTAL_ESC_RE = re.compile(r"\\([0-7]{3})")
_HPVS_VDUSE_DIR_RE = re.compile(r"^hpvs_vduse(?:_[0-9A-Za-z._-]+)?$")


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


def list_vduse_device_entries(dev_root: str = "/dev") -> List[Dict[str, str]]:
    """P70 (G63-P1-28) + P77 (G71-P1-31): Scan mainline `/dev/vduse/*` AND
    versioned `/dev/hpvs_vduse*/*` directories (each containing `control` +
    device nodes) without treating directory containers as flat device nodes."""
    entries: List[Dict[str, str]] = []
    vduse_dir = os.path.join(dev_root, "vduse")
    if os.path.isdir(vduse_dir):
        ctrl = os.path.join(vduse_dir, "control")
        try:
            for name in sorted(os.listdir(vduse_dir)):
                if name == "control":
                    continue
                entries.append({
                    "name": name,
                    "device_path": os.path.join(vduse_dir, name),
                    "control_path": ctrl,
                    "dir_name": "vduse",
                })
        except OSError:
            pass

    if os.path.isdir(dev_root):
        try:
            root_names = sorted(os.listdir(dev_root))
        except OSError:
            root_names = []
        for entry_name in root_names:
            if not entry_name.startswith("hpvs_vduse") or entry_name == "hpvs_vduse_control":
                continue
            full = os.path.join(dev_root, entry_name)
            if os.path.isdir(full) and _HPVS_VDUSE_DIR_RE.fullmatch(entry_name):
                ctrl = os.path.join(full, "control")
                if not os.path.exists(ctrl) and os.path.exists(os.path.join(dev_root, "hpvs_vduse_control")):
                    ctrl = os.path.join(dev_root, "hpvs_vduse_control")
                try:
                    for child in sorted(os.listdir(full)):
                        if child == "control":
                            continue
                        entries.append({
                            "name": child,
                            "device_path": os.path.join(full, child),
                            "control_path": ctrl,
                            "dir_name": entry_name,
                        })
                except OSError:
                    pass
    return entries


def list_vduse_devnodes(dev_root: str = "/dev") -> List[str]:
    """Return sorted unique VDUSE device node names across `/dev/vduse/` and `/dev/hpvs_vduse*/`."""
    return sorted({e["name"] for e in list_vduse_device_entries(dev_root)})


def find_vduse_device_entries(device: str, dev_root: str = "/dev") -> List[Dict[str, str]]:
    """Find all matching VDUSE device entries across `/dev/vduse/` and `/dev/hpvs_vduse*/`."""
    if not device:
        return []
    encoded = device.replace("/", "!")
    decoded = device.replace("!", "/")
    out: List[Dict[str, str]] = []
    for ent in list_vduse_device_entries(dev_root):
        n = ent["name"]
        if n == device or n == encoded or n.replace("!", "/") == decoded:
            out.append(ent)
    return out


def _extract_devices_from_record(rec: Any) -> Set[str]:
    found: Set[str] = set()
    if not isinstance(rec, dict):
        return found
    for key in ("vduse_dev", "vduse_tag", "fstag", "device", "tag", "devname", "mount_id"):
        val = rec.get(key)
        if isinstance(val, str) and val.strip():
            s = val.strip()
            found.add(s)
            found.add(s.replace("/", "!"))
            found.add(s.replace("!", "/"))
    nested = rec.get("mount_info")
    if isinstance(nested, str) and nested.strip():
        try:
            nested = json.loads(nested)
        except ValueError:
            nested = None
    if isinstance(nested, dict):
        found.update(_extract_devices_from_record(nested))
    return found


def load_mount_record_devices(mounts_dir: str = DEFAULT_MOUNTS_DIR) -> Tuple[Set[str], Optional[str]]:
    """P77 (G71-P1-31): Cross-check persistent mount records under `--mounts-dir`
    so recovering/active mounted VDUSE devices are NEVER destroyed as orphans.

    Returns `(active_devices, error_message)`. Fails closed (non-None error)
    when `mounts_dir` exists but cannot be traversed or contains corrupt JSON.
    """
    active: Set[str] = set()
    if not mounts_dir or not os.path.exists(mounts_dir):
        return active, None
    if not os.path.isdir(mounts_dir):
        return active, f"mounts_dir is not a directory: {mounts_dir}"

    json_files: List[str] = []
    try:
        for entry in sorted(os.scandir(mounts_dir), key=lambda e: e.name):
            if entry.is_file() and entry.name.endswith(".json"):
                json_files.append(entry.path)
            elif entry.is_dir():
                sub_mounts = os.path.join(entry.path, "mounts")
                if os.path.isdir(sub_mounts):
                    for sub in sorted(os.scandir(sub_mounts), key=lambda e: e.name):
                        if sub.is_file() and sub.name.endswith(".json"):
                            json_files.append(sub.path)
    except OSError as exc:
        return active, f"failed scanning mounts_dir {mounts_dir}: {exc}"

    for rec_path in json_files:
        try:
            with open(rec_path, "r", encoding="utf-8") as fp:
                raw = fp.read().strip()
            if not raw:
                continue
            payload = json.loads(raw)
        except (OSError, ValueError) as exc:
            return active, f"failed parsing mount record {rec_path}: {exc}"
        if isinstance(payload, dict):
            active.update(_extract_devices_from_record(payload))
        elif isinstance(payload, list):
            for item in payload:
                if not isinstance(item, dict):
                    return active, f"invalid mount record entry in {rec_path}"
                active.update(_extract_devices_from_record(item))
        else:
            return active, f"invalid mount record root in {rec_path}"
    return active, None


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
                if len(left) >= 5 and len(right) >= 2 and (
                    right[0] == "virtiofs" or right[0].startswith("hpvs_fs")
                ):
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
    encoded = device.replace("/", "!")
    for i, tok in enumerate(args):
        if tok == target_dev_path:
            return True
        if tok.startswith("/dev/hpvs_vduse") and (
            tok.endswith(f"/{device}") or tok.endswith(f"/{encoded}")
        ):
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
    if not device:
        return False
    tag = mount.get("tag", "")
    return tag == device or tag == device.replace("!", "/")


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


def diagnose(mounts_dir: str = DEFAULT_MOUNTS_DIR, dev_root: str = "/dev") -> Dict[str, Any]:
    mods = loaded_modules()
    dev_entries = list_vduse_device_entries(dev_root)
    devnodes = sorted({e["name"] for e in dev_entries})
    vdpa_devs = list_vdpa_devices()
    mounts = list_virtiofs_mounts()
    procs = list_ossfs_vduse_procs()
    rec_devices, rec_err = load_mount_record_devices(mounts_dir)

    issues: List[str] = []
    orphaned_devices: List[str] = []
    ctrl_present = os.path.exists(os.path.join(dev_root, "vduse", "control")) or any(
        os.path.exists(e["control_path"]) for e in dev_entries
    )
    if not ctrl_present:
        issues.append("/dev/vduse/control missing (try: modprobe vduse)")
    for mod_name, present in mods.items():
        if not present:
            issues.append(f"kernel module '{mod_name}' not loaded")
    if rec_err:
        issues.append(f"mount record cross-check failed (fail-closed): {rec_err}")

    vdpa_names = {d.get("name") for d in vdpa_devs}
    for ent in dev_entries:
        dev = ent["name"]
        dev_path = ent["device_path"]
        owned_by_proc = any(proc_references_device(p, dev) for p in procs)
        owned_by_mount = any(mount_matches_device(m, dev) for m in mounts)
        owned_by_record = (
            dev in rec_devices
            or dev.replace("!", "/") in rec_devices
            or dev.replace("/", "!") in rec_devices
        )
        if not owned_by_proc and not owned_by_mount and not owned_by_record and not rec_err:
            if dev not in orphaned_devices:
                orphaned_devices.append(dev)
            issues.append(
                f"orphaned VDUSE device {dev_path} (no matching ossfs2 process, active mount, or mount record)"
            )
        if ent["dir_name"] == "vduse" and dev not in vdpa_names:
            issues.append(f"VDUSE device '{dev}' has no active vdpa binding")

    return {
        "healthy": len(issues) == 0,
        "control_present": ctrl_present,
        "modules": mods,
        "vduse_devices": devnodes,
        "vduse_device_entries": dev_entries,
        "orphaned_devices": orphaned_devices,
        "vdpa_devices": vdpa_devs,
        "virtiofs_mounts": mounts,
        "ossfs_processes": procs,
        "mounts_dir": mounts_dir,
        "active_mount_record_devices": sorted(rec_devices),
        "mount_records_error": rec_err,
        "issues": issues,
    }


def plan_cleanup_actions(device: str, mounts: List[Dict[str, Any]]) -> List[List[str]]:
    actions: List[List[str]] = []
    for m in mounts:
        if mount_matches_device(m, device):
            actions.append(["umount", "-i", "-c", "-l", m["mountpoint"]])
    actions.append(["vdpa", "dev", "del", device])
    return actions


def cleanup_device(
    device: str,
    yes: bool,
    force: bool = False,
    mounts_dir: str = DEFAULT_MOUNTS_DIR,
    dev_root: str = "/dev",
) -> int:
    mounts = list_virtiofs_mounts()
    actions = plan_cleanup_actions(device, mounts)
    matched_entries = find_vduse_device_entries(device, dev_root)

    if not yes:
        print(f"[DRY-RUN] Planned cleanup for VDUSE device '{device}':")
        for cmd in actions:
            print("  " + " ".join(cmd))
        ctrl_targets = sorted({e["control_path"] for e in matched_entries}) or [
            os.path.join(dev_root, "vduse", "control")
        ]
        for cp in ctrl_targets:
            print(f"  ioctl VDUSE_DESTROY_DEV('{cp}', '{device}')")
        print("Re-run with --yes to execute.")
        return 0

    def _check_live_ownership(stage: str) -> int:
        if force:
            return 0
        live_owners = [p for p in list_ossfs_vduse_procs() if proc_references_device(p, device)]
        if live_owners:
            pids = [p["pid"] for p in live_owners]
            print(
                f"ERROR: refusing to destroy VDUSE device '{device}' ({stage}): live "
                f"ossfs2 process(es) still reference it (pids={pids}); pass "
                f"--force to override.",
                file=sys.stderr,
            )
            return 3
        rec_devs, rec_err = load_mount_record_devices(mounts_dir)
        if rec_err:
            print(
                f"ERROR: refusing to destroy VDUSE device '{device}' ({stage}): "
                f"mount record verification failed ({rec_err}); pass --force to override.",
                file=sys.stderr,
            )
            return 3
        if (
            device in rec_devs
            or device.replace("!", "/") in rec_devs
            or device.replace("/", "!") in rec_devs
        ):
            print(
                f"ERROR: refusing to destroy VDUSE device '{device}' ({stage}): "
                f"referenced by active/recovering mount record under {mounts_dir}; "
                f"pass --force to override.",
                file=sys.stderr,
            )
            return 3
        return 0

    # P29 (NEW-P0-15) + P40-1 + P77 (G71-P1-31): Pre-delete TOCTOU recheck
    # across BOTH live processes and persistent mount records.
    guard_rc = _check_live_ownership("pre-cleanup")
    if guard_rc != 0:
        return guard_rc

    rc = 0
    for cmd in actions:
        res = run_cmd(cmd, timeout=15.0)
        status = "OK" if res["rc"] == 0 else f"ERR({res['rc']}): {res['stderr']}"
        print(f"  {' '.join(cmd)} -> {status}")
        if res["rc"] != 0 and cmd[:3] != ["vdpa", "dev", "del"]:
            rc = 1

    # Invoke mainline VDUSE_DESTROY_DEV ioctl directly on every matching
    # `/dev/vduse/control` and `/dev/hpvs_vduse*/control` node.
    matched_entries = find_vduse_device_entries(device, dev_root)
    if matched_entries:
        # Final immediate pre-ioctl TOCTOU re-read of procs + mount records.
        guard_rc = _check_live_ownership("pre-ioctl")
        if guard_rc != 0:
            return guard_rc
        seen_ctrls: Set[str] = set()
        for ent in matched_entries:
            ctrl_path = ent["control_path"]
            if ctrl_path in seen_ctrls or not os.path.exists(ctrl_path):
                continue
            seen_ctrls.add(ctrl_path)
            target_name = ent["name"].replace("!", "/") if ent["dir_name"] != "vduse" else ent["name"]
            ok, msg = destroy_vduse_device_ioctl(target_name, control_path=ctrl_path)
            print(f"  VDUSE_DESTROY_DEV({target_name}) via {ctrl_path} -> {'OK' if ok else 'ERR'}: {msg}")
            if not ok:
                rc = 1

    # Post-ioctl existence verification across BOTH /dev/vduse/ and /dev/hpvs_vduse*/.
    surviving = find_vduse_device_entries(device, dev_root)
    if surviving:
        paths = ", ".join(e["device_path"] for e in surviving)
        print(
            f"WARNING: VDUSE device node(s) still exist after destroy ({paths}); "
            f"owning process may still hold dev_fd.",
            file=sys.stderr,
        )
        rc = 1
    return rc


def auto_clean_orphans(
    dry_run: bool,
    force: bool = False,
    mounts_dir: str = DEFAULT_MOUNTS_DIR,
    dev_root: str = "/dev",
) -> int:
    """P40-1 + P77 (G71-P1-31): Discover all orphaned VDUSE devices (excluding
    devices referenced by live processes, mounts, or mount records) and clean them safely."""
    report = diagnose(mounts_dir=mounts_dir, dev_root=dev_root)
    if report.get("mount_records_error") and not force:
        print(
            f"ERROR: refusing auto-clean because mount records under {mounts_dir} "
            f"could not be verified: {report['mount_records_error']}",
            file=sys.stderr,
        )
        return 3
    orphans = report.get("orphaned_devices", [])
    if not orphans:
        print("No orphaned VDUSE devices found.")
        return 0
    rc = 0
    for dev in orphans:
        r = cleanup_device(
            dev, yes=not dry_run, force=force, mounts_dir=mounts_dir, dev_root=dev_root
        )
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
    ap.add_argument("--mounts-dir", default=DEFAULT_MOUNTS_DIR,
                    help="Persistent mount-record directory to cross-check (default: /run/ossfs2/mounts)")
    ap.add_argument("--dev-root", default="/dev",
                    help="Device root containing vduse/ and hpvs_vduse*/ (default: /dev)")
    ap.add_argument("--yes", action="store_true", help="Execute destructive --cleanup actions")
    ap.add_argument("--force", action="store_true",
                    help="Allow --cleanup even if a live ossfs2 process or mount record references the device")
    args = ap.parse_args()

    if args.auto_clean:
        return auto_clean_orphans(
            dry_run=args.dry_run or (not args.yes),
            force=args.force,
            mounts_dir=args.mounts_dir,
            dev_root=args.dev_root,
        )

    if args.cleanup:
        if not args.device:
            ap.error("--cleanup requires --device <name>")
        return cleanup_device(
            args.device,
            yes=(args.yes and not args.dry_run),
            force=args.force,
            mounts_dir=args.mounts_dir,
            dev_root=args.dev_root,
        )

    report = diagnose(mounts_dir=args.mounts_dir, dev_root=args.dev_root)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"VDUSE Doctor: healthy={report['healthy']}")
        print(f"  control: {report['control_present']}, modules: {report['modules']}")
        print(f"  vduse devices: {report['vduse_devices']}")
        print(f"  vdpa devices: {[d.get('name') for d in report['vdpa_devices']]}")
        print(f"  virtiofs mounts: {len(report['virtiofs_mounts'])}")
        print(f"  ossfs2 procs: {len(report['ossfs_processes'])}")
        print(f"  mount record devices: {len(report['active_mount_record_devices'])}")
        if report["issues"]:
            print("  Issues:")
            for iss in report["issues"]:
                print(f"    - {iss}")
    return 0 if report["healthy"] else 2


if __name__ == "__main__":
    sys.exit(main())

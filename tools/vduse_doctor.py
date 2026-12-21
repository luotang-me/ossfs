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
import glob
import json
import os
import subprocess
import sys
from typing import Any, Dict, List


def run_cmd(argv: List[str], timeout: float = 5.0) -> Dict[str, Any]:
    try:
        p = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {"rc": p.returncode, "stdout": p.stdout.strip(), "stderr": p.stderr.strip()}
    except FileNotFoundError:
        return {"rc": 127, "stdout": "", "stderr": f"command not found: {argv[0]}"}
    except subprocess.TimeoutExpired:
        return {"rc": 124, "stdout": "", "stderr": "timeout"}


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
                        "mountpoint": left[4],
                        "tag": right[1],
                        "fstype": right[0],
                    })
    except OSError:
        pass
    return mounts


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
                    procs.append({"pid": int(pid_str), "cmdline": joined})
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
    if not os.path.exists("/dev/vduse/control"):
        issues.append("/dev/vduse/control missing (try: modprobe vduse)")
    for mod_name, present in mods.items():
        if not present:
            issues.append(f"kernel module '{mod_name}' not loaded")

    vdpa_names = {d.get("name") for d in vdpa_devs}
    for dev in devnodes:
        owned = any(dev in p["cmdline"] for p in procs)
        if not owned:
            issues.append(f"orphaned VDUSE device /dev/vduse/{dev} (no matching ossfs2 process)")
        if dev not in vdpa_names:
            issues.append(f"VDUSE device '{dev}' has no active vdpa binding")

    return {
        "healthy": len(issues) == 0,
        "control_present": os.path.exists("/dev/vduse/control"),
        "modules": mods,
        "vduse_devices": devnodes,
        "vdpa_devices": vdpa_devs,
        "virtiofs_mounts": mounts,
        "ossfs_processes": procs,
        "issues": issues,
    }


def cleanup_device(device: str, yes: bool) -> int:
    mounts = list_virtiofs_mounts()
    actions: List[List[str]] = []
    for m in mounts:
        if m["tag"] == device or device in m["mountpoint"]:
            actions.append(["umount", "-l", m["mountpoint"]])
    actions.append(["vdpa", "dev", "del", device])

    if not yes:
        print(f"[DRY-RUN] Planned cleanup for VDUSE device '{device}':")
        for cmd in actions:
            print("  " + " ".join(cmd))
        print("Re-run with --yes to execute.")
        return 0

    rc = 0
    for cmd in actions:
        res = run_cmd(cmd, timeout=15.0)
        status = "OK" if res["rc"] == 0 else f"ERR({res['rc']}): {res['stderr']}"
        print(f"  {' '.join(cmd)} -> {status}")
        if res["rc"] != 0:
            rc = 1
    if os.path.exists(f"/dev/vduse/{device}"):
        print(
            f"WARNING: /dev/vduse/{device} still exists (owning process may still hold dev_fd).",
            file=sys.stderr,
        )
        rc = 1
    return rc


def main() -> int:
    ap = argparse.ArgumentParser(description="ossfs2 VDUSE / VirtioFS Day-2 doctor")
    ap.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    ap.add_argument("--cleanup", action="store_true", help="Clean up a specific VDUSE device")
    ap.add_argument("--device", default="", help="Target VDUSE device name for --cleanup")
    ap.add_argument("--yes", action="store_true", help="Execute destructive --cleanup actions")
    args = ap.parse_args()

    if args.cleanup:
        if not args.device:
            ap.error("--cleanup requires --device <name>")
        return cleanup_device(args.device, args.yes)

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

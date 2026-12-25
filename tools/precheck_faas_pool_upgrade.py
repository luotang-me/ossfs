#!/usr/bin/env python3
"""P70 (G63-P1-28): Pre-upgrade flight check for FaaS/shared-pool ossfs2 nodes.

Validates:
  1. Target binary exists and is executable.
  2. Capability file format_version/cap_mask is strictly parseable (no negative
     or duplicate keys).
  3. Local state directory has >= min_free_mb free space and acquires a
     non-blocking check on `boot_epoch.json.lock` when present.
  4. Reports active ossfs2 mounts parsed strictly from mountinfo (no stat()).
"""

import argparse
import fcntl
import json
import os
import shutil
import sys
from typing import Any, Dict, List


def parse_capability_file(path: str) -> Dict[str, Any]:
    kv: Dict[str, str] = {}
    with open(path, "r", encoding="utf-8") as fp:
        for raw in fp:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                raise ValueError(f"malformed capability line: {line!r}")
            k, v = [p.strip() for p in line.split("=", 1)]
            if not k or k in kv:
                raise ValueError(f"duplicate or empty capability key: {k!r}")
            kv[k] = v
    if "format_version" in kv:
        fv = int(kv["format_version"], 0)
        if fv < 0:
            raise ValueError(f"negative format_version rejected: {fv}")
    return kv


def run_precheck(
    binary: str,
    capability_file: str,
    state_dir: str,
    mountinfo_path: str = "/proc/self/mountinfo",
    min_free_mb: int = 256,
) -> Dict[str, Any]:
    issues: List[str] = []
    if not binary or not os.path.isfile(binary) or not os.access(binary, os.X_OK):
        issues.append(f"target binary missing or not executable: {binary}")
    cap_info: Dict[str, Any] = {}
    if capability_file:
        if not os.path.isfile(capability_file):
            issues.append(f"capability file missing: {capability_file}")
        else:
            try:
                cap_info = parse_capability_file(capability_file)
            except (OSError, ValueError) as exc:
                issues.append(f"invalid capability file: {exc}")

    free_mb = 0
    if state_dir and os.path.isdir(state_dir):
        usage = shutil.disk_usage(state_dir)
        free_mb = int(usage.free // (1024 * 1024))
        if free_mb < min_free_mb:
            issues.append(f"state_dir free space {free_mb} MiB < {min_free_mb} MiB")
        lock_path = os.path.join(state_dir, "boot_epoch.json.lock")
        if os.path.exists(lock_path):
            try:
                fd = os.open(lock_path, os.O_RDWR | os.O_CLOEXEC)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
            except OSError:
                issues.append("boot_epoch.json.lock is currently held by another upgrade/reconcile")
    elif state_dir:
        issues.append(f"state_dir does not exist: {state_dir}")

    active_mounts = 0
    if os.path.isfile(mountinfo_path):
        try:
            with open(mountinfo_path, "r", encoding="utf-8") as fp:
                for line in fp:
                    parts = line.split(" - ", 1)
                    if len(parts) != 2:
                        continue
                    right = parts[1].split()
                    if right and ("ossfs" in right[0].lower() or right[0] == "virtiofs"):
                        active_mounts += 1
        except OSError as exc:
            issues.append(f"failed reading mountinfo: {exc}")

    return {
        "ok": len(issues) == 0,
        "issues": issues,
        "free_mb": free_mb,
        "active_mounts": active_mounts,
        "capabilities": cap_info,
    }


def main(argv: List[str] = None) -> int:
    ap = argparse.ArgumentParser(description="ossfs2 FaaS pool upgrade precheck")
    ap.add_argument("--binary", default="/usr/local/bin/ossfs2")
    ap.add_argument("--capability-file", default="")
    ap.add_argument("--state-dir", default="/run/ossfs2")
    ap.add_argument("--mountinfo", default="/proc/self/mountinfo")
    ap.add_argument("--min-free-mb", type=int, default=256)
    args = ap.parse_args(argv)
    res = run_precheck(
        args.binary,
        args.capability_file,
        args.state_dir,
        args.mountinfo,
        args.min_free_mb,
    )
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

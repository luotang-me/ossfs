#!/usr/bin/env python3
"""P56 (P0-B03): Multi-daemon pool reconciliation, boot archival, resize planner,
and legacy-to-pool takeover tool (inspired by ByteFuse tools/pool_control.py).
"""

import argparse
import errno
import fcntl
import json
import os
import shutil
import socket
import sys
from typing import Any, Dict, List


def _is_uds_socket_alive(path: str) -> bool:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(0.2)
    try:
        s.connect(path)
        return True
    except OSError as exc:
        if exc.errno in (errno.ECONNREFUSED, errno.ENOENT):
            return False
        # EAGAIN / EACCES / EPERM -> fail safe and assume live!
        return True
    finally:
        s.close()


def reconcile_boot(runtime_dir: str, archive_dir: str, boot_id: str) -> Dict[str, Any]:
    os.makedirs(runtime_dir, exist_ok=True)
    os.makedirs(archive_dir, exist_ok=True)
    # P66 (G63-P0-34) + G63-P1-28 + P77 (G71-P1-33): Lock boot_epoch.json.lock,
    # unify legacy `.boot_id` migration into `boot_epoch.json`, archive stale
    # runtime records (both top-level `*.json` and `mounts/*.json`), and probe
    # socket liveness so active listening UDS sockets are NEVER destroyed!
    lock_path = os.path.join(runtime_dir, "boot_epoch.json.lock")
    epoch_path = os.path.join(runtime_dir, "boot_epoch.json")
    legacy_stamp = os.path.join(runtime_dir, ".boot_id")
    archived = 0
    removed_sockets = 0
    skipped_live_sockets = 0
    with open(lock_path, "a+", encoding="utf-8") as lfp:
        fcntl.flock(lfp.fileno(), fcntl.LOCK_EX)
        prev_boot_id = ""
        try:
            with open(epoch_path, "r", encoding="utf-8") as efp:
                prev_boot_id = str(json.load(efp).get("boot_id", "")).strip()
        except (OSError, ValueError):
            prev_boot_id = ""
        if not prev_boot_id and os.path.isfile(legacy_stamp):
            try:
                with open(legacy_stamp, "r", encoding="utf-8") as sfp:
                    prev_boot_id = sfp.read().strip()
            except OSError:
                prev_boot_id = ""

        boot_changed = bool(prev_boot_id) and (prev_boot_id != boot_id)
        boot_archive_sub = (
            os.path.join(archive_dir, f"boot_{prev_boot_id}") if boot_changed else ""
        )

        def _archive_json_dir(src_dir: str, rel_sub: str = "") -> None:
            nonlocal archived
            if not os.path.isdir(src_dir):
                return
            for name in sorted(os.listdir(src_dir)):
                if not name.endswith(".json"):
                    continue
                if not rel_sub and name == "boot_epoch.json":
                    continue
                full = os.path.join(src_dir, name)
                if not os.path.isfile(full):
                    continue
                try:
                    with open(full, "r", encoding="utf-8") as fp:
                        rec = json.load(fp)
                except (OSError, ValueError):
                    rec = {}
                rec_boot = str(rec.get("boot_id", "")).strip() if isinstance(rec, dict) else ""
                if boot_changed and (not rec_boot or rec_boot != boot_id):
                    dest_dir = os.path.join(boot_archive_sub, rel_sub) if rel_sub else boot_archive_sub
                    os.makedirs(dest_dir, exist_ok=True)
                    shutil.move(full, os.path.join(dest_dir, name))
                    archived += 1
                elif rec_boot and rec_boot != boot_id:
                    dest_dir = os.path.join(archive_dir, rel_sub) if rel_sub else archive_dir
                    os.makedirs(dest_dir, exist_ok=True)
                    dst = os.path.join(dest_dir, f"{name}.stale.{rec_boot[:12]}")
                    shutil.move(full, dst)
                    archived += 1

        for name in sorted(os.listdir(runtime_dir)):
            full = os.path.join(runtime_dir, name)
            if name in ("boot_epoch.json", "boot_epoch.json.lock", ".boot_id"):
                continue
            if name.endswith(".sock"):
                if _is_uds_socket_alive(full):
                    skipped_live_sockets += 1
                    continue
                try:
                    os.unlink(full)
                    removed_sockets += 1
                except OSError:
                    pass
                continue

        _archive_json_dir(runtime_dir, "")
        _archive_json_dir(os.path.join(runtime_dir, "mounts"), "mounts")

        tmp_epoch = f"{epoch_path}.tmp.{os.getpid()}"
        with open(tmp_epoch, "w", encoding="utf-8") as tfp:
            json.dump({"boot_id": boot_id}, tfp)
            tfp.flush()
            os.fsync(tfp.fileno())
        os.replace(tmp_epoch, epoch_path)
        if os.path.exists(legacy_stamp):
            try:
                os.unlink(legacy_stamp)
            except OSError:
                pass
    return {
        "ok": True,
        "boot_id": boot_id,
        "prev_boot_id": prev_boot_id,
        "boot_changed": boot_changed,
        "archived_records": archived,
        "removed_sockets": removed_sockets,
        "skipped_live_sockets": skipped_live_sockets,
    }


def plan_resize(active_mounts: int, soft_limit: int, min_slots: int,
                max_slots: int, current_running: int) -> Dict[str, Any]:
    soft = max(1, soft_limit)
    needed = (max(0, active_mounts) + soft - 1) // soft
    desired = max(min_slots, min(max_slots, needed))
    return {
        "active_mounts": active_mounts,
        "current_running": current_running,
        "desired_running": desired,
        "scale_up": max(0, desired - current_running),
        "scale_down": max(0, current_running - desired),
    }


def legacy_takeover(legacy_record_dir: str, pool_record_dir: str,
                    dry_run: bool = False) -> Dict[str, Any]:
    os.makedirs(pool_record_dir, exist_ok=True)
    adopted: List[str] = []
    if os.path.isdir(legacy_record_dir):
        for name in sorted(os.listdir(legacy_record_dir)):
            if not name.endswith(".json"):
                continue
            src = os.path.join(legacy_record_dir, name)
            dst = os.path.join(pool_record_dir, name)
            if not os.path.exists(dst):
                if not dry_run:
                    shutil.copy2(src, dst)
                adopted.append(name)
    return {"ok": True, "adopted": adopted, "dry_run": dry_run}


def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(description="ossfs2 multi-daemon pool control")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_rb = sub.add_parser("reconcile-boot")
    p_rb.add_argument("--runtime-dir", required=True)
    p_rb.add_argument("--archive-dir", required=True)
    p_rb.add_argument("--boot-id", required=True)

    p_pr = sub.add_parser("plan-resize")
    p_pr.add_argument("--active-mounts", type=int, required=True)
    p_pr.add_argument("--soft-limit", type=int, default=8)
    p_pr.add_argument("--min-slots", type=int, default=1)
    p_pr.add_argument("--max-slots", type=int, default=8)
    p_pr.add_argument("--current-running", type=int, default=1)

    p_lt = sub.add_parser("legacy-takeover")
    p_lt.add_argument("--legacy-dir", required=True)
    p_lt.add_argument("--pool-dir", required=True)
    p_lt.add_argument("--dry-run", action="store_true")

    args = ap.parse_args(argv)
    if args.cmd == "reconcile-boot":
        print(json.dumps(reconcile_boot(args.runtime_dir, args.archive_dir, args.boot_id)))
        return 0
    if args.cmd == "plan-resize":
        print(json.dumps(plan_resize(args.active_mounts, args.soft_limit,
                                     args.min_slots, args.max_slots, args.current_running)))
        return 0
    print(json.dumps(legacy_takeover(args.legacy_dir, args.pool_dir, args.dry_run)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

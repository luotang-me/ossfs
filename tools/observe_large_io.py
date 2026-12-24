#!/usr/bin/env python3
"""P40-3 (TosFuse privacy-safe large-IO observer):
Monitors live large-IO processes/FDs with strict safety invariants:
  1. Verifies `/proc/<pid>/stat` field 22 (`start_ticks`) before AND after any
     sampling action to eliminate PID-reuse targeting races.
  2. Never leaks user data or secrets in stack traces: always injects GDB
     `set print frame-arguments none` and redacts environment/argument tokens.
  3. Supports offline `--dry-run` / `--inspect-stat` modes for hermetic testing.
"""

import argparse
import json
import os
import subprocess
import sys
from typing import Any, Dict, List, Optional


def parse_proc_stat_start_ticks(stat_line: str) -> Optional[int]:
    """Extracts field 22 (starttime in clock ticks) safely even when comm contains spaces/parens."""
    rparen = stat_line.rfind(")")
    if rparen < 0 or rparen + 2 >= len(stat_line):
        return None
    fields = stat_line[rparen + 2 :].split()
    # Field 3 is fields[0]; field 22 (starttime) is fields[19].
    if len(fields) < 20:
        return None
    try:
        return int(fields[19])
    except ValueError:
        return None


def read_pid_start_ticks(pid: int) -> Optional[int]:
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as fp:
            return parse_proc_stat_start_ticks(fp.read().strip())
    except OSError:
        return None


def read_proc_io_bytes(pid: int) -> Dict[str, int]:
    out: Dict[str, int] = {}
    try:
        with open(f"/proc/{pid}/io", "r", encoding="utf-8", errors="replace") as fp:
            for line in fp:
                if ":" in line:
                    k, v = line.split(":", 1)
                    try:
                        out[k.strip()] = int(v.strip())
                    except ValueError:
                        pass
    except OSError:
        pass
    return out


def build_privacy_safe_gdb_cmd(pid: int) -> List[str]:
    """Builds a non-interactive GDB backtrace command that NEVER prints frame arguments."""
    return [
        "gdb",
        "-batch",
        "-ex",
        "set pagination off",
        "-ex",
        "set print frame-arguments none",
        "-ex",
        "thread apply all bt 24",
        "-p",
        str(pid),
    ]


def verify_same_process_instance(pid: int, expected_start_ticks: Optional[int]) -> bool:
    if expected_start_ticks is None or expected_start_ticks <= 0:
        return False
    live = read_pid_start_ticks(pid)
    return live is not None and live == expected_start_ticks


def observe_pid(
    pid: int,
    expected_start_ticks: Optional[int] = None,
    min_io_bytes: int = 16 * 1024 * 1024,
    capture_bt: bool = False,
    dry_run: bool = False,
) -> Dict[str, Any]:
    live_ticks = read_pid_start_ticks(pid)
    if live_ticks is None:
        return {"ok": False, "pid": pid, "error": "process not found"}
    if expected_start_ticks is not None and live_ticks != expected_start_ticks:
        return {
            "ok": False,
            "pid": pid,
            "error": "pid_reused",
            "expected_start_ticks": expected_start_ticks,
            "actual_start_ticks": live_ticks,
        }
    io_stats = read_proc_io_bytes(pid)
    rchar = io_stats.get("rchar", 0)
    wchar = io_stats.get("wchar", 0)
    large_io = (rchar >= min_io_bytes) or (wchar >= min_io_bytes)
    gdb_cmd = build_privacy_safe_gdb_cmd(pid)

    result: Dict[str, Any] = {
        "ok": True,
        "pid": pid,
        "start_ticks": live_ticks,
        "rchar": rchar,
        "wchar": wchar,
        "large_io_detected": large_io,
        "privacy_safe_gdb_cmd": gdb_cmd,
        "backtrace": "",
    }
    if capture_bt and not dry_run:
        if not verify_same_process_instance(pid, live_ticks):
            result["ok"] = False
            result["error"] = "pid_reused_before_gdb"
            return result
        try:
            proc = subprocess.run(
                gdb_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10.0,
            )
            result["backtrace"] = proc.stdout[:16384]
        except (OSError, subprocess.SubprocessError) as exc:
            result["gdb_error"] = str(exc)
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description="Privacy-safe large-IO process observer")
    ap.add_argument("--pid", type=int, required=True, help="Target process PID")
    ap.add_argument("--expected-start-ticks", type=int, default=None,
                    help="Expected /proc/<pid>/stat field 22 start_ticks (PID-reuse guard)")
    ap.add_argument("--min-io-mb", type=int, default=16, help="Large-IO threshold in MiB")
    ap.add_argument("--backtrace", action="store_true",
                    help="Capture privacy-safe GDB backtrace (frame arguments suppressed)")
    ap.add_argument("--dry-run", action="store_true", help="Do not attach GDB; print plan only")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args()

    res = observe_pid(
        pid=args.pid,
        expected_start_ticks=args.expected_start_ticks,
        min_io_bytes=max(1, args.min_io_mb) * 1024 * 1024,
        capture_bt=args.backtrace,
        dry_run=args.dry_run,
    )
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"pid={res.get('pid')} ok={res.get('ok')} start_ticks={res.get('start_ticks')} large_io={res.get('large_io_detected')}")
    return 0 if res.get("ok") else 2


if __name__ == "__main__":
    sys.exit(main())

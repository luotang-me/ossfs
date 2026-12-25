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
import re
import signal
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple


MAX_SAFE_GDB_THREADS = 256
_GDB_SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "HOME")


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


def read_proc_status(pid: int) -> Dict[str, Any]:
    """Parse State, Threads, and TracerPid from `/proc/<pid>/status`."""
    info: Dict[str, Any] = {"state": "", "threads": 0, "tracer_pid": 0}
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as fp:
            for line in fp:
                if line.startswith("State:"):
                    val = line.split(":", 1)[1].strip()
                    info["state"] = val[:1] if val else ""
                elif line.startswith("Threads:"):
                    try:
                        info["threads"] = int(line.split(":", 1)[1].strip())
                    except ValueError:
                        pass
                elif line.startswith("TracerPid:"):
                    try:
                        info["tracer_pid"] = int(line.split(":", 1)[1].strip())
                    except ValueError:
                        pass
    except OSError:
        return {}
    return info


def is_safe_to_attach_gdb(status_info: Dict[str, Any],
                          max_threads: int = MAX_SAFE_GDB_THREADS) -> Tuple[bool, str]:
    """P77 (G71-P1-37): Refuse GDB attach if target is stopped/traced/zombie or
    exceeds safe thread threshold (`Threads <= 256`)."""
    if not status_info:
        return False, "status_unreadable"
    st = str(status_info.get("state", ""))
    threads = int(status_info.get("threads", 0))
    tracer = int(status_info.get("tracer_pid", 0))
    if st in ("T", "t", "Z"):
        return False, f"unsafe_state:{st}"
    if tracer != 0:
        return False, f"already_traced:{tracer}"
    if threads <= 0 or threads > max_threads:
        return False, f"unsafe_thread_count:{threads}"
    return True, "ok"


def build_minimal_gdb_env(base_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    src = os.environ if base_env is None else base_env
    return {k: v for k, v in src.items() if k in _GDB_SAFE_ENV_KEYS}


def build_privacy_safe_gdb_cmd(pid: int) -> List[str]:
    """P77 (G71-P1-37): Non-interactive GDB backtrace command applying all
    privacy & anti-autoload settings via `-iex` BEFORE `-p <pid>` attaches."""
    return [
        "gdb",
        "--nx",
        "--nh",
        "--batch",
        "-iex",
        "set auto-load off",
        "-iex",
        "set pagination off",
        "-iex",
        "set print thread-events off",
        "-iex",
        "set print frame-arguments none",
        "-iex",
        "set print entry-values no",
        "-p",
        str(pid),
        "-ex",
        "thread apply all bt",
        "-ex",
        "detach",
        "-ex",
        "quit",
    ]


def redact_backtrace(bt: str, max_threads: int = 2) -> str:
    """P70 (G63-P1-28): Strip hex addresses/paths and cap captured thread stacks."""
    out_lines: List[str] = []
    threads_seen = 0
    for line in bt.splitlines():
        if line.startswith("Thread "):
            threads_seen += 1
            if threads_seen > max_threads:
                out_lines.append(f"... <truncated after {max_threads} threads> ...")
                break
        line = re.sub(r"0x[0-9a-fA-F]+", "0x<REDACTED>", line)
        line = re.sub(r"(at\s+)/[^\s:]+/", r"\1<path>/", line)
        out_lines.append(line)
    return "\n".join(out_lines)[:16384]


def verify_same_process_instance(pid: int, expected_start_ticks: Optional[int]) -> bool:
    if expected_start_ticks is None or expected_start_ticks <= 0:
        return False
    live = read_pid_start_ticks(pid)
    return live is not None and live == expected_start_ticks


def _ensure_target_resumed(pid: int, expected_start_ticks: int, wait_sec: float = 2.0) -> None:
    """After GDB exits or is killed on timeout, poll until TracerPid == 0 and
    send SIGCONT if the same process instance remained stuck in stopped (`T`) state."""
    deadline = time.monotonic() + max(0.1, wait_sec)
    while time.monotonic() < deadline:
        if not verify_same_process_instance(pid, expected_start_ticks):
            return
        st = read_proc_status(pid)
        if not st:
            return
        if int(st.get("tracer_pid", 0)) == 0:
            if st.get("state") in ("T", "t"):
                try:
                    os.kill(pid, signal.SIGCONT)
                except OSError:
                    pass
            return
        time.sleep(0.05)


def observe_pid(
    pid: int,
    expected_start_ticks: Optional[int] = None,
    min_io_bytes: int = 16 * 1024 * 1024,
    capture_bt: bool = False,
    dry_run: bool = False,
    gdb_timeout_sec: float = 10.0,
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
        status_info = read_proc_status(pid)
        safe_ok, safe_reason = is_safe_to_attach_gdb(status_info)
        if not safe_ok:
            result["gdb_skipped"] = safe_reason
            return result
        gdb_env = build_minimal_gdb_env()
        gdb_proc: Optional[subprocess.Popen] = None
        try:
            gdb_proc = subprocess.Popen(
                gdb_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=gdb_env,
            )
            try:
                out_s, err_s = gdb_proc.communicate(timeout=gdb_timeout_sec)
                result["backtrace"] = redact_backtrace(out_s or "", max_threads=2)
                if gdb_proc.returncode != 0 and err_s:
                    result["gdb_error"] = err_s.strip()[:256]
            except subprocess.TimeoutExpired:
                gdb_proc.kill()
                try:
                    out_s, _ = gdb_proc.communicate(timeout=1.0)
                except subprocess.TimeoutExpired:
                    out_s = ""
                result["gdb_error"] = f"gdb_timeout ({gdb_timeout_sec}s)"
                result["backtrace"] = redact_backtrace(out_s or "", max_threads=2)
            # P70 (G63-P1-28): Re-verify PID start_ticks AFTER GDB exits!
            if not verify_same_process_instance(pid, live_ticks):
                result["ok"] = False
                result["error"] = "pid_reused_during_gdb"
                result["backtrace"] = ""
        except (OSError, subprocess.SubprocessError) as exc:
            result["gdb_error"] = str(exc)[:256]
        finally:
            if gdb_proc is not None and gdb_proc.poll() is None:
                try:
                    gdb_proc.kill()
                    gdb_proc.wait(timeout=1.0)
                except (OSError, subprocess.SubprocessError):
                    pass
            _ensure_target_resumed(pid, live_ticks)
    return result


def _terminate_pgid(pgid: int, proc: subprocess.Popen, grace_sec: float = 2.0) -> None:
    try:
        os.killpg(pgid, signal.SIGTERM)
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=grace_sec)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except (OSError, subprocess.TimeoutExpired):
        pass


def run_wrapped_child(
    argv: List[str],
    hang_timeout_sec: float = 30.0,
    min_io_bytes: int = 16 * 1024 * 1024,
    capture_bt_on_hang: bool = True,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """P55 (P2-34) + P77 (G71-P1-37): Wraps a child workload in its own session
    (`start_new_session=True`), forwards SIGINT/SIGTERM teardown to the child
    PGID, captures privacy-safe GDB backtrace on hang, and returns 128+signum
    on signal termination."""
    proc = subprocess.Popen(argv, start_new_session=True)
    child_pgid = proc.pid
    start_ticks = read_pid_start_ticks(proc.pid)
    t0 = time.monotonic()
    timed_out = False
    caught_signal: Optional[int] = None
    obs: Dict[str, Any] = {}

    prev_handlers: Dict[int, Any] = {}

    def _on_signal(signum: int, _frame: Any) -> None:
        nonlocal caught_signal
        caught_signal = signum

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            prev_handlers[sig] = signal.signal(sig, _on_signal)
        except ValueError:
            # Non-main thread cannot install signal handlers.
            pass

    try:
        while proc.poll() is None:
            if caught_signal is not None:
                _terminate_pgid(child_pgid, proc, grace_sec=2.0)
                break
            if (time.monotonic() - t0) >= hang_timeout_sec:
                timed_out = True
                obs = observe_pid(
                    pid=proc.pid,
                    expected_start_ticks=start_ticks,
                    min_io_bytes=min_io_bytes,
                    capture_bt=capture_bt_on_hang,
                    dry_run=dry_run,
                )
                _terminate_pgid(child_pgid, proc, grace_sec=2.0)
                break
            time.sleep(0.05)
    finally:
        for sig, prev in prev_handlers.items():
            try:
                signal.signal(sig, prev)
            except ValueError:
                pass
        if proc.poll() is None:
            _terminate_pgid(child_pgid, proc, grace_sec=0.5)

    raw_rc = proc.returncode
    if caught_signal is not None:
        exit_rc = 128 + caught_signal
    elif raw_rc is not None and raw_rc < 0:
        exit_rc = 128 + (-raw_rc)
    else:
        exit_rc = raw_rc if raw_rc is not None else 1

    return {
        "ok": (not timed_out) and (caught_signal is None) and (exit_rc == 0),
        "pid": proc.pid,
        "returncode": exit_rc,
        "timed_out": timed_out,
        "signal": caught_signal,
        "observation": obs,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Privacy-safe large-IO process observer")
    ap.add_argument("--pid", type=int, default=0, help="Target process PID")
    ap.add_argument("--expected-start-ticks", type=int, default=None,
                    help="Expected /proc/<pid>/stat field 22 start_ticks (PID-reuse guard)")
    ap.add_argument("--min-io-mb", type=int, default=16, help="Large-IO threshold in MiB")
    ap.add_argument("--backtrace", action="store_true",
                    help="Capture privacy-safe GDB backtrace (frame arguments suppressed)")
    ap.add_argument("--dry-run", action="store_true", help="Do not attach GDB; print plan only")
    ap.add_argument("--hang-timeout-sec", type=float, default=30.0,
                    help="Hang timeout when wrapping a command via --exec")
    ap.add_argument("--exec", dest="exec_cmd", nargs=argparse.REMAINDER, default=[],
                    help="Run and monitor child command (captures GDB on hang)")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args()

    if args.exec_cmd:
        cmd = args.exec_cmd[1:] if args.exec_cmd[0] == "--" else args.exec_cmd
        res = run_wrapped_child(
            cmd,
            hang_timeout_sec=args.hang_timeout_sec,
            min_io_bytes=max(1, args.min_io_mb) * 1024 * 1024,
            capture_bt_on_hang=args.backtrace,
            dry_run=args.dry_run,
        )
        print(json.dumps(res, indent=2))
        if res.get("ok"):
            return 0
        if res.get("timed_out"):
            return 124
        rc = res.get("returncode")
        return int(rc) if isinstance(rc, int) and rc != 0 else 2

    if args.pid <= 0:
        ap.error("Specify --pid <PID> or --exec <cmd...>")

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

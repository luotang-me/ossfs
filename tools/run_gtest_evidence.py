#!/usr/bin/env python3
"""P31: Structured GTest Evidence Runner.

Features:
  1. Computes & optionally verifies binary SHA-256 anti-tamper digest.
  2. Scrubs proxy (`http_proxy`, `https_proxy`, `ALL_PROXY`, etc.) and GTest
     sharding (`GTEST_SHARD_INDEX`, `GTEST_TOTAL_SHARDS`) environment variables.
  3. Queries `--gtest_list_tests` manifest and cross-checks EVERY expected test
     case against the emitted JUnit XML (detecting silently skipped/missing/
     crashed tests that exit 0 or drop suites).
  4. Runs in a dedicated process group (`os.setsid`) and kills the entire PGID
     on timeout so child processes can never leak.
  5. Redacts sensitive tokens/secrets from captured stdout/stderr evidence.
"""

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Set, Tuple

SCRUB_ENV_KEYS = (
    "http_proxy",
    "https_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "no_proxy",
    "NO_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "ftp_proxy",
    "FTP_PROXY",
    "GTEST_SHARD_INDEX",
    "GTEST_TOTAL_SHARDS",
    "GTEST_SHARD_STATUS_FILE",
    "GTEST_FILTER",
    "GTEST_OUTPUT",
    "GTEST_ALSO_RUN_DISABLED_TESTS",
    "GTEST_REPEAT",
    "GTEST_SHUFFLE",
)

_SECRET_RE = re.compile(
    r"(?i)((?:secret|token|password|access_key_secret|authorization|x-amz-security-token)"
    r"\s*[:=]\s*)([^\s,;\"']+)"
)
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9._\-+/=]+)")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        for chunk in iter(lambda: fp.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def redact_secrets(text: str) -> str:
    text = _BEARER_RE.sub(r"\1<REDACTED>", text)
    text = _SECRET_RE.sub(r"\1<REDACTED>", text)
    return text


def build_clean_env(base_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    env = dict(os.environ if base_env is None else base_env)
    for k in list(env.keys()):
        if k in SCRUB_ENV_KEYS or k.startswith("GTEST_"):
            env.pop(k, None)
    return env


def run_in_pgid(
    argv: List[str], env: Dict[str, str], timeout_sec: float
) -> Tuple[int, str, str, bool, float]:
    t0 = time.monotonic()
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        preexec_fn=os.setsid,
    )
    timed_out = False
    try:
        out_b, err_b = proc.communicate(timeout=timeout_sec)
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
        # P70 (G63-P1-28): Graceful SIGTERM with 2s grace period before SIGKILL.
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            pass
        try:
            out_b, err_b = proc.communicate(timeout=2.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
            out_b, err_b = proc.communicate()
        rc = 124
    elapsed = round(time.monotonic() - t0, 3)
    return (
        rc,
        redact_secrets(out_b.decode("utf-8", errors="replace")),
        redact_secrets(err_b.decode("utf-8", errors="replace")),
        timed_out,
        elapsed,
    )


def parse_gtest_manifest(stdout: str) -> Set[str]:
    tests: Set[str] = set()
    suite = ""
    suite_disabled = False
    for line in stdout.splitlines():
        raw = line.split("#", 1)[0].rstrip()
        if not raw:
            continue
        if not raw.startswith(" "):
            if raw.endswith("."):
                suite = raw
                suite_disabled = suite.startswith("DISABLED_")
        else:
            name = raw.strip()
            if (
                suite
                and not suite_disabled
                and name
                and not name.startswith("DISABLED_")
            ):
                tests.add(f"{suite}{name}")
    return tests


def parse_junit_xml(xml_path: str) -> Tuple[Set[str], List[str], List[str]]:
    tree = ET.parse(xml_path)
    root = tree.getroot()
    executed: Set[str] = set()
    failed: List[str] = []
    skipped: List[str] = []
    for tc in root.iter("testcase"):
        cls = tc.attrib.get("classname", "")
        name = tc.attrib.get("name", "")
        full = f"{cls}.{name}" if cls else name
        status = tc.attrib.get("status", "")
        result = tc.attrib.get("result", "")
        if status == "notrun" or result == "suppressed":
            skipped.append(full)
            continue
        executed.add(full)
        if tc.find("failure") is not None or tc.find("error") is not None:
            failed.append(full)
        if tc.find("skipped") is not None or result == "skipped":
            skipped.append(full)
    return executed, failed, skipped


def run_evidence(
    binary: str,
    gtest_filter: str = "",
    timeout_sec: float = 300.0,
    expected_sha256: str = "",
    junit_path: str = "",
    allow_skipped: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    if not os.path.isfile(binary):
        return {"ok": False, "error": f"binary not found: {binary}"}

    actual_sha = sha256_file(binary)
    if expected_sha256 and actual_sha.lower() != expected_sha256.lower():
        return {
            "ok": False,
            "error": f"SHA256 mismatch: expected {expected_sha256}, got {actual_sha}",
            "binary_sha256": actual_sha,
        }

    env = build_clean_env()
    list_cmd = [binary, "--gtest_list_tests"]
    if gtest_filter:
        list_cmd.append(f"--gtest_filter={gtest_filter}")
    lrc, lout, lerr, lto, _ = run_in_pgid(list_cmd, env, min(30.0, timeout_sec))
    if lrc != 0 or lto:
        return {
            "ok": False,
            "error": f"--gtest_list_tests failed (rc={lrc}, timeout={lto})",
            "binary_sha256": actual_sha,
            "stderr": lerr,
        }
    expected_tests = parse_gtest_manifest(lout)

    tmp_xml = None
    if not junit_path:
        fd, tmp_xml = tempfile.mkstemp(prefix="ossfs2_gtest_", suffix=".xml")
        os.close(fd)
        junit_path = tmp_xml

    try:
        run_cmd = [binary, f"--gtest_output=xml:{junit_path}"]
        if gtest_filter:
            run_cmd.append(f"--gtest_filter={gtest_filter}")
        rc, out, err, timed_out, elapsed = run_in_pgid(run_cmd, env, timeout_sec)

        executed: Set[str] = set()
        failed: List[str] = []
        skipped: List[str] = []
        xml_error = ""
        if os.path.isfile(junit_path) and os.path.getsize(junit_path) > 0:
            try:
                executed, failed, skipped = parse_junit_xml(junit_path)
            except ET.ParseError as exc:
                xml_error = str(exc)
        else:
            xml_error = "JUnit XML not produced"

        post_sha = sha256_file(binary) if os.path.isfile(binary) else ""
        sha_drift = (post_sha != actual_sha)
        missing = sorted(expected_tests - executed)
        allowed = allow_skipped or set()
        unexpected_skipped = sorted(s for s in skipped if s not in allowed)
        # P59 (N-P1-33): Never pass vacuously when 0 tests matched/executed or
        # if the test binary mutated on disk mid-run!
        ok = (
            rc == 0
            and not timed_out
            and not xml_error
            and not failed
            and not missing
            and not unexpected_skipped
            and len(expected_tests) > 0
            and len(executed) > 0
            and not sha_drift
        )
        return {
            "ok": ok,
            "rc": rc,
            "timed_out": timed_out,
            "elapsed_sec": elapsed,
            "binary": os.path.abspath(binary),
            "binary_sha256": actual_sha,
            "post_binary_sha256": post_sha,
            "binary_sha256_drift": sha_drift,
            "expected_count": len(expected_tests),
            "executed_count": len(executed),
            "failed": sorted(failed),
            "skipped": sorted(skipped),
            "missing_from_junit": missing,
            "xml_error": xml_error,
            "stdout_tail": out[-2048:],
            "stderr_tail": err[-2048:],
        }
    finally:
        if tmp_xml and os.path.exists(tmp_xml):
            os.unlink(tmp_xml)


def main() -> int:
    ap = argparse.ArgumentParser(description="Structured GTest evidence runner for ossfs2")
    ap.add_argument("binary", help="Path to gtest binary (e.g. ./ossfs2-test)")
    ap.add_argument("--filter", default="", help="GTest filter expression")
    ap.add_argument("--timeout", type=float, default=300.0, help="Process-group timeout (sec)")
    ap.add_argument("--expected-sha256", default="", help="Expected SHA-256 of test binary")
    ap.add_argument("--junit-xml", default="", help="Persist JUnit XML to path")
    ap.add_argument("--out-json", default="", help="Write JSON evidence report to file")
    ap.add_argument(
        "--allow-skipped",
        default="",
        help="Comma-separated allowlist of test names permitted to skip",
    )
    args = ap.parse_args()

    allow_set = {
        s.strip() for s in args.allow_skipped.split(",") if s.strip()
    }
    res = run_evidence(
        args.binary,
        gtest_filter=args.filter,
        timeout_sec=args.timeout,
        expected_sha256=args.expected_sha256,
        junit_path=args.junit_xml,
        allow_skipped=allow_set,
    )
    payload = json.dumps(res, indent=2)
    if args.out_json:
        with open(args.out_json, "w", encoding="utf-8") as fp:
            fp.write(payload + "\n")
    print(payload)
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())

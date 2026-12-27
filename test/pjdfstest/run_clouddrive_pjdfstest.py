#!/usr/bin/env python3
"""
Solidified multi-cloud pjdfstest POSIX regression runner for ossfs2
(OneDrive, Baidu Netdisk, Google Drive, or any FUSE mountpoint).

Usage examples:
  # Run core POSIX suites across all 3 default live mounts in parallel
  python3 test/pjdfstest/run_clouddrive_pjdfstest.py --parallel-clouds

  # Run full 13-suite regression on selected clouds
  python3 test/pjdfstest/run_clouddrive_pjdfstest.py \
      --clouds onedrive,baidu,gdrive --profile full --parallel-clouds

  # Run specific suites against a custom mountpoint and compare with baseline
  python3 test/pjdfstest/run_clouddrive_pjdfstest.py \
      --target gdrive=/root/gdrive --suites mkdir,rmdir,rename,unlink,truncate \
      --compare /tmp/pjdfstest_baseline.json
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple


DEFAULT_CLOUDS: Dict[str, str] = {
    "onedrive": "/root/onedrive",
    "baidu": "/root/baidu",
    "gdrive": "/root/gdrive",
}

# All high-signal POSIX suites relevant to cloud/object-backed FUSE mounts.
FULL_SUITES: List[str] = [
    "mkdir",
    "rmdir",
    "open",
    "unlink",
    "rename",
    "truncate",
    "ftruncate",
    "utimensat",
    "posix_fallocate",
    "symlink",
    "link",
    "chmod",
    "chown",
]

# Core suites focusing on regular files, directories, rename/unlink, truncate,
# and timestamps (the operations cloud APIs directly back).
CORE_SUITES: List[str] = [
    "mkdir",
    "rmdir",
    "open",
    "unlink",
    "rename",
    "truncate",
    "ftruncate",
    "utimensat",
    "posix_fallocate",
]

TAP_OK_RE = re.compile(r"^ok\s+(\d+)(.*)$")
TAP_NOT_OK_RE = re.compile(r"^not ok\s+(\d+)(.*)$")
TAP_PLAN_RE = re.compile(r"^1\.\.(\d+)")


def chmod_tree_writable(root: Path) -> None:
    """Restore owner rwx permissions before rm -rf (pjdfstest creates mode 000 dirs)."""
    if not root.exists():
        return
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        try:
            os.chmod(dirpath, 0o700)
        except OSError:
            pass
        for d in dirnames:
            p = os.path.join(dirpath, d)
            if not os.path.islink(p):
                try:
                    os.chmod(p, 0o700)
                except OSError:
                    pass
        for f in filenames:
            p = os.path.join(dirpath, f)
            if not os.path.islink(p):
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass


def safe_rmtree(root: Path) -> None:
    if not root.exists():
        return
    chmod_tree_writable(root)
    shutil.rmtree(root, ignore_errors=True)
    if root.exists():
        chmod_tree_writable(root)
        shutil.rmtree(root, ignore_errors=True)


def classify_failure(
    suite: str,
    rel_test: str,
    detail: str,
    prior_boundary_cats: Optional[set] = None,
) -> str:
    """Classify a failed TAP assertion into expected cloud/FUSE boundary vs real bug candidate."""
    low = detail.lower()
    prior = prior_boundary_cats or set()

    # 1. Non-root uid switch (-u 65534 / -g 65534) blocked by FUSE without --allow_other
    if re.search(r"-[ug]\s+\d+", detail) or "65534" in detail or "65533" in detail or "65532" in detail:
        return "fuse_no_allow_other_uid"
    # 2. Special filesystem objects (fifo / block / char / UNIX socket bind) unsupported on cloud drives
    if (
        re.search(r"(?:^|['\s])(mkfifo|mknod|bind)\s", low)
        or any(tok in low for tok in (" fifo", " block", " char", " socket", "expected fifo", "expected block", "expected char", "expected socket", "got eaddrinuse"))
        or ("got enosys" in low and ("bind" in low or "mkfifo" in low or "mknod" in low))
    ):
        return "unsupported_special_file"
    # 3. Symlink tests when --enable_symlink is disabled (NEVER match plain lstat!)
    if (
        suite == "symlink"
        or re.search(r"(?:^|['\s])(symlink|readlink)\s", low)
        or "expected symlink" in low
        or "expected eloop" in low
        or "o_nofollow" in low
        or "at_symlink_nofollow" in low
        or (rel_test in ("utimensat/05.t", "open/12.t", "open/16.t", "mkdir/07.t", "rmdir/05.t", "rename/11.t", "truncate/07.t", "ftruncate/07.t"))
    ):
        return "symlink_boundary"
    # 4. Hardlink tests (cloud APIs without native multi-parent hardlink persistence)
    if (
        suite == "link"
        or re.search(r"(?:^|['\s])link\s", low)
        or "nlink" in low
        or rel_test == "rename/23.t"
    ):
        return "hardlink_boundary"
    # 5. Cloud APIs lack persistent POSIX mode/uid/gid/sticky/suid/sgid
    if suite in ("chmod", "chown"):
        return "cloud_no_posix_perm_uid"
    if re.search(r"(?:^|['\s])(chmod|chown|lchown)\s", low) or any(tok in low for tok in (" uid,", " gid,", "uid,gid")):
        return "cloud_no_posix_perm_uid"
    # 6. Mount --umask=0077 masking group/other permission bits on mode checks
    if "mode" in low and re.search(r"expected\s+(?:regular|dir)(?:,\d+)?,0[0-7]{3}.*got\s+(?:regular|dir)(?:,\d+)?,0[0-7]00", low):
        return "mount_umask_masking"
    # 7. Cloud provider path-length limits (OneDrive ~400 UTF-16 chars, Baidu ~1000 chars) on PATH_MAX=4096 tests
    if (rel_test.endswith("/03.t") or rel_test == "rename/02.t") and len(detail) > 450:
        return "provider_path_length_limit"
    # 8. Cascade failure inside a .t script after an earlier unsupported special-file/symlink/hardlink/uid setup failed
    if prior and (
        detail == ""
        or "got enoent" in low
        or "got eexist" in low
        or "got eisdir" in low
        or "got 0" in low
        or "expected enoent, got" in low
        or ("fuse_no_allow_other_uid" in prior and " inode', expected " in low)
    ):
        return "cascade_from_unsupported"
    # 9. Everything else is a genuine POSIX behavior discrepancy / bug candidate!
    return "real_bug_candidate"


def check_mount_active(mountpoint: str) -> Tuple[bool, str]:
    p = Path(mountpoint)
    if not p.is_dir():
        return False, f"directory does not exist: {mountpoint}"
    res = subprocess.run(
        ["findmnt", "-rn", "-o", "FSTYPE,SOURCE", mountpoint],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return False, f"not mounted: {mountpoint}"
    return True, res.stdout.strip()


def run_single_t_file(
    t_file: Path,
    pjdfstest_dir: Path,
    work_dir: Path,
    suite: str,
    timeout_sec: int,
) -> Dict:
    rel_name = f"{suite}/{t_file.name}"
    case_dir = work_dir / f"case_{suite}_{t_file.stem}"
    safe_rmtree(case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)

    t0 = time.monotonic()
    timed_out = False
    rc = 0
    stdout = ""
    stderr = ""
    try:
        proc = subprocess.run(
            ["/bin/sh", str(t_file)],
            cwd=str(case_dir),
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            env={**os.environ, "PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        )
        rc = proc.returncode
        stdout = proc.stdout
        stderr = proc.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        rc = 124
        stdout = (exc.stdout or "") if isinstance(exc.stdout, str) else (exc.stdout or b"").decode("utf-8", "replace")
        stderr = (exc.stderr or "") if isinstance(exc.stderr, str) else (exc.stderr or b"").decode("utf-8", "replace")
    elapsed = round(time.monotonic() - t0, 3)

    # Clean up test artifacts immediately so cloud directories stay small and tidy
    safe_rmtree(case_dir)

    planned = 0
    passed = 0
    failed = 0
    todo = 0
    skipped = 0
    failures: List[Dict] = []
    prior_boundary_cats: set = set()
    boundary_set = {
        "fuse_no_allow_other_uid",
        "unsupported_special_file",
        "symlink_boundary",
        "hardlink_boundary",
        "cloud_no_posix_perm_uid",
        "provider_path_length_limit",
    }

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        m_plan = TAP_PLAN_RE.match(line)
        if m_plan:
            planned = int(m_plan.group(1))
            continue
        m_ok = TAP_OK_RE.match(line)
        if m_ok:
            rest = m_ok.group(2)
            if "# TODO" in rest:
                todo += 1
            elif "# SKIP" in rest or "# skip" in rest:
                skipped += 1
            else:
                passed += 1
            continue
        m_nok = TAP_NOT_OK_RE.match(line)
        if m_nok:
            failed += 1
            test_num = int(m_nok.group(1))
            detail = m_nok.group(2).strip(" -")
            cat = classify_failure(suite, rel_name, detail, prior_boundary_cats)
            if cat in boundary_set:
                prior_boundary_cats.add(cat)
            failures.append(
                {
                    "test_num": test_num,
                    "category": cat,
                    "detail": detail,
                }
            )

    if timed_out:
        failures.append(
            {
                "test_num": 0,
                "category": "real_bug_candidate",
                "detail": f"TIMEOUT after {timeout_sec}s",
            }
        )
        failed += 1

    # Detect early script abort where executed assertions < planned
    executed = passed + failed + todo + skipped
    if planned > 0 and executed < planned and not timed_out:
        failures.append(
            {
                "test_num": 0,
                "category": "real_bug_candidate",
                "detail": f"incomplete TAP plan: ran {executed}/{planned} (rc={rc}) stderr={stderr.strip()[:200]}",
            }
        )

    real_bug_count = sum(1 for f in failures if f["category"] == "real_bug_candidate")
    return {
        "test": rel_name,
        "suite": suite,
        "rc": rc,
        "timed_out": timed_out,
        "elapsed_sec": elapsed,
        "planned": planned,
        "passed": passed,
        "failed": failed,
        "todo": todo,
        "skipped": skipped,
        "real_bug_failures": real_bug_count,
        "failures": failures,
    }


def run_cloud(
    cloud_name: str,
    mountpoint: str,
    pjdfstest_dir: Path,
    suites: List[str],
    timeout_sec: int,
    test_filter: Optional[str],
    max_tests_per_suite: int,
) -> Dict:
    ok, mount_info = check_mount_active(mountpoint)
    if not ok:
        return {
            "cloud": cloud_name,
            "mountpoint": mountpoint,
            "status": "mount_error",
            "error": mount_info,
        }

    run_tag = f".pjdfstest_run_{int(time.time())}_{os.getpid()}"
    work_dir = Path(mountpoint) / run_tag
    work_dir.mkdir(parents=True, exist_ok=True)

    t_start = time.monotonic()
    suite_summaries: Dict[str, Dict] = {}
    all_cases: List[Dict] = []
    category_counts: Dict[str, int] = {}

    try:
        for suite in suites:
            sdir = pjdfstest_dir / "tests" / suite
            if not sdir.is_dir():
                continue
            t_files = sorted(sdir.glob("*.t"))
            if test_filter:
                rx = re.compile(test_filter)
                t_files = [f for f in t_files if rx.search(f"{suite}/{f.name}")]
            if max_tests_per_suite > 0:
                t_files = t_files[:max_tests_per_suite]

            s_passed = 0
            s_failed = 0
            s_real = 0
            s_files_ok = 0
            s_files_total = len(t_files)
            s_elapsed = 0.0

            for tf in t_files:
                res = run_single_t_file(tf, pjdfstest_dir, work_dir, suite, timeout_sec)
                all_cases.append(res)
                s_passed += res["passed"]
                s_failed += res["failed"]
                s_real += res["real_bug_failures"]
                s_elapsed += res["elapsed_sec"]
                if res["failed"] == 0 and not res["timed_out"]:
                    s_files_ok += 1
                for fl in res["failures"]:
                    c = fl["category"]
                    category_counts[c] = category_counts.get(c, 0) + 1

            suite_summaries[suite] = {
                "files_total": s_files_total,
                "files_clean": s_files_ok,
                "assertions_passed": s_passed,
                "assertions_failed": s_failed,
                "real_bug_failures": s_real,
                "elapsed_sec": round(s_elapsed, 2),
            }
            print(
                f"[{cloud_name}] suite={suite:<16} files={s_files_ok}/{s_files_total} "
                f"asserts={s_passed} pass / {s_failed} fail (real_bug={s_real}) "
                f"in {s_elapsed:.1f}s",
                flush=True,
            )
    finally:
        safe_rmtree(work_dir)

    total_elapsed = round(time.monotonic() - t_start, 2)
    tot_pass = sum(s["assertions_passed"] for s in suite_summaries.values())
    tot_fail = sum(s["assertions_failed"] for s in suite_summaries.values())
    tot_real = sum(s["real_bug_failures"] for s in suite_summaries.values())
    tot_files = sum(s["files_total"] for s in suite_summaries.values())
    tot_clean = sum(s["files_clean"] for s in suite_summaries.values())

    return {
        "cloud": cloud_name,
        "mountpoint": mountpoint,
        "mount_info": mount_info,
        "status": "ok",
        "elapsed_sec": total_elapsed,
        "files_total": tot_files,
        "files_clean": tot_clean,
        "assertions_passed": tot_pass,
        "assertions_failed": tot_fail,
        "real_bug_failures": tot_real,
        "failure_categories": category_counts,
        "suites": suite_summaries,
        "cases": all_cases,
    }


def render_markdown(report: Dict, baseline: Optional[Dict] = None) -> str:
    lines: List[str] = []
    lines.append(f"# ossfs2 CloudDrive pjdfstest Regression Report")
    lines.append("")
    lines.append(f"- Timestamp: `{report['timestamp']}`")
    lines.append(f"- Binary: `{report.get('ossfs2_version', 'unknown')}`")
    lines.append(f"- Profile: `{report['profile']}` | Suites: `{','.join(report['suites'])}`")
    lines.append("")
    lines.append("## Cloud Summary")
    lines.append("")
    lines.append("| Cloud | Files Clean/Total | Assertions Pass | Assertions Fail | Real-Bug Candidates | Pass Rate | Elapsed |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for cname, cr in report["clouds"].items():
        if cr.get("status") != "ok":
            lines.append(f"| {cname} | ERROR | - | - | - | - | {cr.get('error', '')} |")
            continue
        tot = cr["assertions_passed"] + cr["assertions_failed"]
        rate = (100.0 * cr["assertions_passed"] / tot) if tot else 0.0
        delta_str = ""
        if baseline and cname in baseline.get("clouds", {}):
            b_real = baseline["clouds"][cname].get("real_bug_failures", 0)
            diff = cr["real_bug_failures"] - b_real
            delta_str = f" ({diff:+d})"
        lines.append(
            f"| {cname} | {cr['files_clean']}/{cr['files_total']} | "
            f"{cr['assertions_passed']} | {cr['assertions_failed']} | "
            f"**{cr['real_bug_failures']}**{delta_str} | {rate:.2f}% | {cr['elapsed_sec']}s |"
        )
    lines.append("")

    for cname, cr in report["clouds"].items():
        if cr.get("status") != "ok":
            continue
        lines.append(f"## {cname} ({cr['mountpoint']})")
        lines.append("")
        lines.append("| Suite | Files Clean/Total | Pass | Fail | Real-Bug | Time |")
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
        for sname, sr in cr["suites"].items():
            lines.append(
                f"| {sname} | {sr['files_clean']}/{sr['files_total']} | "
                f"{sr['assertions_passed']} | {sr['assertions_failed']} | "
                f"{sr['real_bug_failures']} | {sr['elapsed_sec']}s |"
            )
        lines.append("")
        if cr["failure_categories"]:
            lines.append("Failure breakdown by category: " + ", ".join(
                f"`{k}={v}`" for k, v in sorted(cr["failure_categories"].items(), key=lambda kv: -kv[1])
            ))
            lines.append("")

        real_items = []
        for case in cr["cases"]:
            for fl in case["failures"]:
                if fl["category"] == "real_bug_candidate":
                    real_items.append((case["test"], fl["test_num"], fl["detail"]))
        if real_items:
            lines.append(f"### Real-Bug Candidates ({len(real_items)})")
            lines.append("")
            for tname, tnum, detail in real_items[:80]:
                lines.append(f"- `{tname}` #{tnum}: `{detail}`")
            if len(real_items) > 80:
                lines.append(f"- ... ({len(real_items) - 80} more in JSON report)")
            lines.append("")

    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Multi-cloud pjdfstest regression runner for ossfs2")
    ap.add_argument("--clouds", default="onedrive,baidu,gdrive", help="Comma-separated cloud keys from defaults")
    ap.add_argument("--target", action="append", default=[], help="Custom target name=mountpoint (overrides --clouds)")
    ap.add_argument("--pjdfstest-dir", default=os.environ.get("PJDFSTEST_DIR", "/opt/pjdfstest"))
    ap.add_argument("--profile", choices=["core", "full"], default="core")
    ap.add_argument("--suites", default="", help="Comma-separated explicit suite names (overrides --profile)")
    ap.add_argument("--filter", default="", help="Regex filter on <suite>/<file>.t")
    ap.add_argument("--max-tests-per-suite", type=int, default=0, help="Optional cap per suite (0 = all)")
    ap.add_argument("--timeout", type=int, default=90, help="Per-.t timeout in seconds")
    ap.add_argument("--parallel-clouds", action="store_true", help="Run independent clouds concurrently")
    ap.add_argument("--output-dir", default="/tmp/ossfs2-pjdfstest-reports")
    ap.add_argument("--tag", default="", help="Optional report filename tag (e.g. baseline, after_fix)")
    ap.add_argument("--compare", default="", help="Optional baseline JSON path to diff real-bug counts")
    ap.add_argument("--fail-on-real-bug", action="store_true", help="Exit 1 if any real_bug_candidate failure occurs")
    args = ap.parse_args()

    pjdfstest_dir = Path(args.pjdfstest_dir)
    if not (pjdfstest_dir / "pjdfstest").is_file():
        print(f"ERROR: pjdfstest binary not found at {pjdfstest_dir / 'pjdfstest'}", file=sys.stderr)
        print(
            f"Install with: git clone https://github.com/pjd/pjdfstest {pjdfstest_dir} && "
            f"(cd {pjdfstest_dir} && autoreconf -ifs && ./configure && make pjdfstest)",
            file=sys.stderr,
        )
        return 2

    targets: Dict[str, str] = {}
    if args.target:
        for item in args.target:
            if "=" not in item:
                print(f"ERROR: --target must be name=mountpoint, got: {item}", file=sys.stderr)
                return 2
            k, v = item.split("=", 1)
            targets[k.strip()] = v.strip()
    else:
        for c in args.clouds.split(","):
            c = c.strip()
            if not c:
                continue
            if c not in DEFAULT_CLOUDS:
                print(f"ERROR: unknown cloud '{c}', expected one of {list(DEFAULT_CLOUDS)}", file=sys.stderr)
                return 2
            targets[c] = DEFAULT_CLOUDS[c]

    if args.suites:
        suites = [s.strip() for s in args.suites.split(",") if s.strip()]
    else:
        suites = CORE_SUITES if args.profile == "core" else FULL_SUITES

    ver_proc = subprocess.run(["/usr/local/bin/ossfs2", "--version"], capture_output=True, text=True)
    ossfs2_ver = " | ".join(l.strip() for l in ver_proc.stdout.splitlines() if l.strip())

    results: Dict[str, Dict] = {}
    if args.parallel_clouds and len(targets) > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(targets)) as pool:
            futs = {
                pool.submit(
                    run_cloud,
                    cname,
                    mp,
                    pjdfstest_dir,
                    suites,
                    args.timeout,
                    args.filter or None,
                    args.max_tests_per_suite,
                ): cname
                for cname, mp in targets.items()
            }
            for fut in concurrent.futures.as_completed(futs):
                cname = futs[fut]
                results[cname] = fut.result()
    else:
        for cname, mp in targets.items():
            results[cname] = run_cloud(
                cname,
                mp,
                pjdfstest_dir,
                suites,
                args.timeout,
                args.filter or None,
                args.max_tests_per_suite,
            )

    # Preserve input cloud order
    ordered = {k: results[k] for k in targets if k in results}
    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    report = {
        "timestamp": now_iso,
        "ossfs2_version": ossfs2_ver,
        "pjdfstest_dir": str(pjdfstest_dir),
        "profile": args.profile,
        "suites": suites,
        "clouds": ordered,
    }

    baseline = None
    if args.compare and Path(args.compare).is_file():
        baseline = json.loads(Path(args.compare).read_text(encoding="utf-8"))

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts_slug = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    tag = f"_{args.tag}" if args.tag else ""
    json_path = out_dir / f"pjdfstest_{ts_slug}{tag}.json"
    md_path = out_dir / f"pjdfstest_{ts_slug}{tag}.md"

    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    md_text = render_markdown(report, baseline)
    md_path.write_text(md_text + "\n", encoding="utf-8")

    print("\n" + md_text)
    print(f"\nSaved JSON report: {json_path}")
    print(f"Saved Markdown report: {md_path}")

    total_real_bugs = sum(
        cr.get("real_bug_failures", 0) for cr in ordered.values() if cr.get("status") == "ok"
    )
    mount_errors = sum(1 for cr in ordered.values() if cr.get("status") != "ok")
    if mount_errors > 0:
        return 1
    if args.fail_on_real_bug and total_real_bugs > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

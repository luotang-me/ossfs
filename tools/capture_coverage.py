#!/usr/bin/env python3
"""P40-3 (TosFuse parallel LCOV capture & unexecuted record merger):
Discovers all `.gcno` / `.gcda` coverage artifacts under a build directory,
runs per-directory `lcov --capture` in parallel across CPU workers, merges an
initial `--initial` baseline (so unexecuted translation units remain visible in
line/branch totals), and emits a single filtered `.info` tracefile + JSON summary.
"""

import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Set


def discover_gcno_dirs(build_dir: str) -> List[str]:
    dirs: Set[str] = set()
    for root, _, files in os.walk(build_dir):
        if any(f.endswith(".gcno") for f in files):
            dirs.add(root)
    return sorted(dirs)


def parse_lcov_summary(info_path: str) -> Dict[str, Any]:
    lf = lh = bf = bh = fnf = fnh = 0
    files = 0
    if not os.path.isfile(info_path):
        return {"files": 0, "lines_found": 0, "lines_hit": 0, "line_pct": 0.0}
    with open(info_path, "r", encoding="utf-8", errors="replace") as fp:
        for line in fp:
            if line.startswith("SF:"):
                files += 1
            elif line.startswith("LF:"):
                lf += int(line[3:].strip() or 0)
            elif line.startswith("LH:"):
                lh += int(line[3:].strip() or 0)
            elif line.startswith("BRF:"):
                bf += int(line[4:].strip() or 0)
            elif line.startswith("BRH:"):
                bh += int(line[4:].strip() or 0)
            elif line.startswith("FNF:"):
                fnf += int(line[4:].strip() or 0)
            elif line.startswith("FNH:"):
                fnh += int(line[4:].strip() or 0)
    return {
        "files": files,
        "lines_found": lf,
        "lines_hit": lh,
        "line_pct": round((lh * 100.0 / lf), 2) if lf > 0 else 0.0,
        "branches_found": bf,
        "branches_hit": bh,
        "functions_found": fnf,
        "functions_hit": fnh,
    }


def _capture_one_dir(
    idx: int, target_dir: str, out_dir: str, initial: bool
) -> Dict[str, Any]:
    out_file = os.path.join(out_dir, f"part_{'init' if initial else 'run'}_{idx}.info")
    cmd = ["lcov", "--quiet", "--capture", "--directory", target_dir, "--output-file", out_file]
    if initial:
        cmd.append("--initial")
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return {
        "dir": target_dir,
        "initial": initial,
        "rc": res.returncode,
        "out_file": out_file if (res.returncode == 0 and os.path.isfile(out_file) and os.path.getsize(out_file) > 0) else "",
        "stderr": res.stderr.strip(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Parallel LCOV capture & unexecuted baseline merger")
    ap.add_argument("--build-dir", required=True, help="CMake build directory containing .gcno/.gcda")
    ap.add_argument("--output", default="coverage_merged.info", help="Output merged LCOV .info file")
    ap.add_argument("--jobs", type=int, default=max(1, os.cpu_count() or 4), help="Parallel lcov workers")
    ap.add_argument("--exclude", action="append", default=["/usr/*", "*/dependencies/*", "*/test/*"],
                    help="Glob pattern(s) excluded from final tracefile")
    ap.add_argument("--dry-run", action="store_true", help="Discover .gcno directories and print plan without running lcov")
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    args = ap.parse_args()

    if not os.path.isdir(args.build_dir):
        print(f"ERROR: build dir not found: {args.build_dir}", file=sys.stderr)
        return 2

    gcno_dirs = discover_gcno_dirs(args.build_dir)
    if args.dry_run:
        plan = {
            "dry_run": True,
            "build_dir": args.build_dir,
            "output": args.output,
            "jobs": args.jobs,
            "gcno_dirs": gcno_dirs,
            "lcov_present": shutil.which("lcov") is not None,
        }
        if args.json:
            print(json.dumps(plan, indent=2))
        else:
            print(f"[DRY-RUN] Found {len(gcno_dirs)} .gcno dir(s); jobs={args.jobs}; output={args.output}")
        return 0

    if shutil.which("lcov") is None:
        print("ERROR: lcov not found in PATH", file=sys.stderr)
        return 2
    if not gcno_dirs:
        print(f"ERROR: no .gcno files found under {args.build_dir}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="ossfs2_lcov_") as tmpdir:
        tasks = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            for idx, d in enumerate(gcno_dirs):
                tasks.append(pool.submit(_capture_one_dir, idx, d, tmpdir, True))
                tasks.append(pool.submit(_capture_one_dir, idx, d, tmpdir, False))
            results = [f.result() for f in tasks]

        part_files = [r["out_file"] for r in results if r["out_file"]]
        if not part_files:
            print("ERROR: lcov captured zero non-empty tracefiles", file=sys.stderr)
            return 1

        merged_raw = os.path.join(tmpdir, "merged_raw.info")
        merge_cmd = ["lcov", "--quiet"]
        for pf in part_files:
            merge_cmd.extend(["--add-tracefile", pf])
        merge_cmd.extend(["--output-file", merged_raw])
        mres = subprocess.run(merge_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if mres.returncode != 0:
            print(f"ERROR: lcov merge failed: {mres.stderr}", file=sys.stderr)
            return 1

        rem_cmd = ["lcov", "--quiet", "--remove", merged_raw, *args.exclude, "--output-file", args.output]
        rres = subprocess.run(rem_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if rres.returncode != 0:
            shutil.copyfile(merged_raw, args.output)

    summary = parse_lcov_summary(args.output)
    summary["output"] = args.output
    summary["gcno_dir_count"] = len(gcno_dirs)
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"Captured {summary['files']} files: lines={summary['lines_hit']}/{summary['lines_found']} "
            f"({summary['line_pct']}%) -> {args.output}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())

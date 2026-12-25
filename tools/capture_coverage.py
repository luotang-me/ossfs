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
from typing import Any, Dict, List, Set, Tuple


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


def discover_gcda_dirs(build_dir: str) -> List[str]:
    dirs: Set[str] = set()
    for root, _, files in os.walk(build_dir):
        if any(f.endswith(".gcda") for f in files):
            dirs.add(root)
    return sorted(dirs)


def filter_unexecuted_initial_records(
    runtime_info_path: str, initial_info_path: str, out_path: str
) -> int:
    """P77 (G71-P1-36): Keep ONLY `SF:` records from `--initial` that were NOT
    already captured in the merged runtime `.gcda` tracefile.

    GCC may assign different line records to the same C++ TU in `.gcno`-only
    (--initial) vs `.gcda` runtime captures; blindly merging both corrupts
    executed file coverage with phantom misses.
    """
    tested_sfs: Set[str] = set()
    if runtime_info_path and os.path.isfile(runtime_info_path):
        with open(runtime_info_path, "r", encoding="utf-8", errors="replace") as rfp:
            for line in rfp:
                if line.startswith("SF:"):
                    tested_sfs.add(line.strip())

    kept = 0
    buf: List[str] = []
    keep_rec = False
    with (
        open(initial_info_path, "r", encoding="utf-8", errors="replace") as ifp,
        open(out_path, "w", encoding="utf-8") as ofp,
    ):
        for line in ifp:
            buf.append(line)
            if line.startswith("SF:"):
                keep_rec = line.strip() not in tested_sfs
            elif line.strip() == "end_of_record":
                if keep_rec:
                    ofp.writelines(buf)
                    kept += 1
                buf = []
                keep_rec = False
        if buf and keep_rec:
            ofp.writelines(buf)
            kept += 1
    return kept


def _build_capture_cmd(
    target_dir: str, out_file: str, worker_base: str, initial: bool
) -> List[str]:
    cmd = [
        "lcov",
        "--quiet",
        "--capture",
        "--directory",
        target_dir,
        "--base-directory",
        worker_base,
        "--rc",
        "geninfo_auto_base=0",
        "--output-file",
        out_file,
    ]
    if initial:
        cmd.append("--initial")
    return cmd


def _capture_one_dir(
    idx: int, target_dir: str, out_dir: str, initial: bool
) -> Dict[str, Any]:
    kind = "init" if initial else "run"
    out_file = os.path.join(out_dir, f"part_{kind}_{idx}.info")
    # P77 (G71-P1-36): Isolate each parallel worker with its own writable
    # `--base-directory` + `geninfo_auto_base=0` and cwd so concurrent gcov
    # runs never overwrite or unlink each other's temporary `.gcov` files.
    worker_base = os.path.join(out_dir, f"gcov_base_{kind}_{idx}")
    os.makedirs(worker_base, exist_ok=True)
    cmd = _build_capture_cmd(target_dir, out_file, worker_base, initial)
    res = subprocess.run(
        cmd,
        cwd=worker_base,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return {
        "dir": target_dir,
        "initial": initial,
        "rc": res.returncode,
        "out_file": out_file if (res.returncode == 0 and os.path.isfile(out_file) and os.path.getsize(out_file) > 0) else "",
        "stderr": res.stderr.strip(),
    }


def _merge_tracefiles(part_files: List[str], out_file: str) -> Tuple[int, str]:
    if len(part_files) == 1:
        shutil.copyfile(part_files[0], out_file)
        return 0, ""
    cmd = ["lcov", "--quiet"]
    for pf in part_files:
        cmd.extend(["--add-tracefile", pf])
    cmd.extend(["--output-file", out_file])
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return res.returncode, res.stderr.strip()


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
    gcda_dirs = discover_gcda_dirs(args.build_dir)
    if args.dry_run:
        plan = {
            "dry_run": True,
            "build_dir": args.build_dir,
            "output": args.output,
            "jobs": args.jobs,
            "gcno_dirs": gcno_dirs,
            "gcda_dirs": gcda_dirs,
            "lcov_present": shutil.which("lcov") is not None,
        }
        if args.json:
            print(json.dumps(plan, indent=2))
        else:
            print(f"[DRY-RUN] Found {len(gcno_dirs)} .gcno dir(s), {len(gcda_dirs)} .gcda dir(s); jobs={args.jobs}; output={args.output}")
        return 0

    if shutil.which("lcov") is None:
        print("ERROR: lcov not found in PATH", file=sys.stderr)
        return 2
    if not gcno_dirs:
        print(f"ERROR: no .gcno files found under {args.build_dir}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="ossfs2_lcov_") as tmpdir:
        init_tasks = []
        run_tasks = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            for idx, d in enumerate(gcno_dirs):
                init_tasks.append(pool.submit(_capture_one_dir, idx, d, tmpdir, True))
            for idx, d in enumerate(gcda_dirs):
                run_tasks.append(pool.submit(_capture_one_dir, idx, d, tmpdir, False))
            init_results = [f.result() for f in init_tasks]
            run_results = [f.result() for f in run_tasks]

        # Fail non-zero immediately if ANY capture worker failed.
        failed = [r for r in (init_results + run_results) if r["rc"] != 0]
        if failed:
            for fr in failed[:5]:
                kind = "initial" if fr["initial"] else "runtime"
                print(
                    f"ERROR: lcov {kind} capture failed for {fr['dir']} (rc={fr['rc']}): {fr['stderr']}",
                    file=sys.stderr,
                )
            return 1

        init_files = [r["out_file"] for r in init_results if r["out_file"]]
        run_files = [r["out_file"] for r in run_results if r["out_file"]]
        if not init_files and not run_files:
            print("ERROR: lcov captured zero non-empty tracefiles", file=sys.stderr)
            return 1

        merged_init = os.path.join(tmpdir, "merged_init.info")
        merged_run = os.path.join(tmpdir, "merged_run.info")
        merged_raw = os.path.join(tmpdir, "merged_raw.info")

        if init_files:
            rc, err = _merge_tracefiles(init_files, merged_init)
            if rc != 0:
                print(f"ERROR: lcov initial merge failed: {err}", file=sys.stderr)
                return 1
        if run_files:
            rc, err = _merge_tracefiles(run_files, merged_run)
            if rc != 0:
                print(f"ERROR: lcov runtime merge failed: {err}", file=sys.stderr)
                return 1

        if run_files and init_files:
            # Append ONLY unexecuted SF: records from --initial to runtime tracefile.
            unexec_init = os.path.join(tmpdir, "init_unexecuted.info")
            kept = filter_unexecuted_initial_records(merged_run, merged_init, unexec_init)
            if kept > 0 and os.path.getsize(unexec_init) > 0:
                rc, err = _merge_tracefiles([merged_run, unexec_init], merged_raw)
                if rc != 0:
                    print(f"ERROR: lcov final merge failed: {err}", file=sys.stderr)
                    return 1
            else:
                shutil.copyfile(merged_run, merged_raw)
        elif run_files:
            shutil.copyfile(merged_run, merged_raw)
        else:
            shutil.copyfile(merged_init, merged_raw)

        rem_cmd = ["lcov", "--quiet", "--remove", merged_raw, *args.exclude, "--output-file", args.output]
        rres = subprocess.run(rem_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if rres.returncode != 0:
            print(f"ERROR: lcov --remove failed (rc={rres.returncode}): {rres.stderr.strip()}", file=sys.stderr)
            return 1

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

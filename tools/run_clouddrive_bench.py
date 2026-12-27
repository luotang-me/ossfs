#!/usr/bin/env python3
"""
Solidified industry-standard performance benchmark suite for ossfs2 CloudDrive
mounts (OneDrive, Baidu Netdisk, Google Drive).

Benchmarks executed per cloud mount (using industry-standard tools):
  1. fio (Flexible I/O Tester):
     - seq_write_1m:         1 MiB sequential write + fsync_on_close (MB/s, P50/P99 lat)
     - seq_read_warm_1m:     1 MiB sequential read (warm cache / FUSE_PASSTHROUGH)
     - seq_read_direct_256k: 256 KiB sequential O_DIRECT read (FUSE + SparseReadCache path)
     - rand_read_4k_warm:    4 KiB random read IOPS + P50/P99 latency (warm)
     - rand_read_64k_direct: 64 KiB random O_DIRECT read IOPS + P50/P99 latency
     - rand_write_4k_close:  4 KiB random write (256 KiB file) + fsync_on_close
  2. ioping:
     - ioping_cached_4k:     cached 4 KiB syscall latency (avg / mdev / IOPS)
     - ioping_direct_4k:     O_DIRECT 4 KiB FUSE read latency (avg / mdev / IOPS)
  3. POSIX Metadata & Small-File Suite (mdtest-equivalent standard operations):
     - mkdir / rmdir (20 dirs)
     - small_file_create_4k (20 x 4 KiB seq + 16 x 4 KiB conc=4)
     - stat_warm (200 x lstat) & readdir (50 x scandir)
     - rename (20 files) & unlink (20 files)
  4. Prometheus /metrics delta capture (cd_api_request, retry, rate_limit, cache hits).

Usage:
  python3 tools/run_clouddrive_bench.py --clouds onedrive,baidu,gdrive --tag baseline
  python3 tools/run_clouddrive_bench.py --clouds onedrive,baidu,gdrive --tag after_fix \
      --compare /tmp/ossfs2-bench-reports/bench_..._baseline.json
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple


DEFAULT_CLOUDS: Dict[str, Tuple[str, int]] = {
    "onedrive": ("/root/onedrive", 19101),
    "baidu": ("/root/baidu", 19103),
    "gdrive": ("/root/gdrive", 19102),
}


def percentile(values: List[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = (len(s) - 1) * (p / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(s) - 1)
    frac = idx - lo
    return s[lo] * (1.0 - frac) + s[hi] * frac


def fetch_metrics(port: int) -> Dict[str, float]:
    out: Dict[str, float] = {}
    if port <= 0:
        return out
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=3) as r:
            body = r.read().decode("utf-8", "replace")
        for line in body.splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 2:
                try:
                    out[parts[0]] = float(parts[1])
                except ValueError:
                    pass
    except Exception:
        pass
    return out


def run_fio(args: List[str], timeout: int = 180) -> Dict:
    cmd = ["fio", "--output-format=json", "--eta=never"] + args
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        return {"error": f"rc={proc.returncode}: {(proc.stderr or proc.stdout).strip()[:300]}"}
    # fio may emit non-JSON warnings before '{'; slice from first '{'
    raw = proc.stdout
    pos = raw.find("{")
    if pos < 0:
        return {"error": f"no JSON in fio output: {raw[:200]}"}
    data = json.loads(raw[pos:])
    job = data["jobs"][0]
    read = job["read"]
    write = job["write"]
    is_write = write["io_bytes"] > read["io_bytes"]
    side = write if is_write else read
    clat = side.get("clat_ns", {})
    pct = clat.get("percentile", {})
    return {
        "io_bytes": side.get("io_bytes", 0),
        "bw_mbs": round(side.get("bw_bytes", 0) / (1024.0 * 1024.0), 3),
        "iops": round(side.get("iops", 0.0), 2),
        "lat_mean_ms": round(clat.get("mean", 0.0) / 1e6, 3),
        "lat_p50_ms": round(pct.get("50.000000", 0.0) / 1e6, 3),
        "lat_p95_ms": round(pct.get("95.000000", 0.0) / 1e6, 3),
        "lat_p99_ms": round(pct.get("99.000000", 0.0) / 1e6, 3),
        "runtime_ms": side.get("runtime", 0),
    }


def run_ioping(target_file: Path, count: int, direct: bool) -> Dict:
    if not shutil.which("ioping"):
        return {"skipped": "ioping not installed"}
    cmd = ["ioping", "-c", str(count), "-i", "0.02", "-B"]
    if direct:
        cmd.append("-D")
    cmd.append(str(target_file))
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        return {"error": f"rc={proc.returncode}: {(proc.stderr or proc.stdout).strip()[:200]}"}
    # ioping 1.3 -B format (10 space-separated fields):
    #   [0]=completed_reqs [1]=completed_time_ns [2]=iops [3]=bps
    #   [4]=min_ns [5]=avg_ns [6]=max_ns [7]=mdev_ns [8]=total_reqs [9]=total_time_ns
    toks = proc.stdout.strip().split()
    if len(toks) >= 8:
        return {
            "requests": int(toks[0]),
            "iops": round(float(toks[2]), 1),
            "bw_mbs": round(float(toks[3]) / (1024.0 * 1024.0), 3),
            "min_us": round(float(toks[4]) / 1000.0, 2),
            "avg_us": round(float(toks[5]) / 1000.0, 2),
            "max_us": round(float(toks[6]) / 1000.0, 2),
            "mdev_us": round(float(toks[7]) / 1000.0, 2),
        }
    return {"raw": proc.stdout.strip()}


def bench_metadata(work_dir: Path, n_files: int, conc: int) -> Dict:
    mdir = work_dir / "meta_suite"
    mdir.mkdir(parents=True, exist_ok=True)
    payload = os.urandom(4096)

    # 1. mkdir (n_files dirs)
    mkdir_lats: List[float] = []
    t0 = time.monotonic()
    for i in range(n_files):
        s = time.monotonic()
        (mdir / f"d_{i:03d}").mkdir()
        mkdir_lats.append((time.monotonic() - s) * 1000.0)
    mkdir_tot = time.monotonic() - t0

    # 2. rmdir (n_files dirs)
    rmdir_lats: List[float] = []
    t0 = time.monotonic()
    for i in range(n_files):
        s = time.monotonic()
        (mdir / f"d_{i:03d}").rmdir()
        rmdir_lats.append((time.monotonic() - s) * 1000.0)
    rmdir_tot = time.monotonic() - t0

    # 3. sequential create + write 4 KiB + close
    fdir = mdir / "files"
    fdir.mkdir()
    create_lats: List[float] = []
    t0 = time.monotonic()
    for i in range(n_files):
        s = time.monotonic()
        fp = fdir / f"f_{i:03d}.bin"
        fd = os.open(str(fp), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload)
        finally:
            os.close(fd)
        create_lats.append((time.monotonic() - s) * 1000.0)
    create_tot = time.monotonic() - t0

    # 4. concurrent create + write 4 KiB + close (conc workers)
    cdir = mdir / "conc_files"
    cdir.mkdir()
    conc_n = max(conc * 4, 16)
    conc_lats: List[float] = []

    def _create_one(idx: int) -> float:
        s = time.monotonic()
        fp = cdir / f"cf_{idx:03d}.bin"
        fd = os.open(str(fp), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload)
        finally:
            os.close(fd)
        return (time.monotonic() - s) * 1000.0

    t0 = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=conc) as pool:
        conc_lats = list(pool.map(_create_one, range(conc_n)))
    conc_tot = time.monotonic() - t0

    # 5. warm lstat (200 ops)
    stat_lats: List[float] = []
    t0 = time.monotonic()
    for i in range(200):
        fp = fdir / f"f_{i % n_files:03d}.bin"
        s = time.monotonic()
        os.lstat(fp)
        stat_lats.append((time.monotonic() - s) * 1e6)  # us
    stat_tot = time.monotonic() - t0

    # 6. warm readdir (50 ops)
    rd_lats: List[float] = []
    t0 = time.monotonic()
    for _ in range(50):
        s = time.monotonic()
        with os.scandir(fdir) as it:
            _ = list(it)
        rd_lats.append((time.monotonic() - s) * 1e6)  # us
    rd_tot = time.monotonic() - t0

    # 7. rename (n_files files)
    ren_lats: List[float] = []
    t0 = time.monotonic()
    for i in range(n_files):
        s = time.monotonic()
        os.rename(fdir / f"f_{i:03d}.bin", fdir / f"r_{i:03d}.bin")
        ren_lats.append((time.monotonic() - s) * 1000.0)
    ren_tot = time.monotonic() - t0

    # 8. unlink (n_files files)
    unl_lats: List[float] = []
    t0 = time.monotonic()
    for i in range(n_files):
        s = time.monotonic()
        os.unlink(fdir / f"r_{i:03d}.bin")
        unl_lats.append((time.monotonic() - s) * 1000.0)
    unl_tot = time.monotonic() - t0

    # Cleanup conc_files
    for i in range(conc_n):
        try:
            os.unlink(cdir / f"cf_{i:03d}.bin")
        except OSError:
            pass

    def _ms_summary(count: int, tot_s: float, lats_ms: List[float]) -> Dict:
        return {
            "ops": count,
            "ops_per_sec": round(count / max(tot_s, 1e-6), 2),
            "avg_ms": round(statistics.mean(lats_ms), 2) if lats_ms else 0.0,
            "p50_ms": round(percentile(lats_ms, 50), 2),
            "p95_ms": round(percentile(lats_ms, 95), 2),
            "p99_ms": round(percentile(lats_ms, 99), 2),
            "elapsed_sec": round(tot_s, 3),
        }

    def _us_summary(count: int, tot_s: float, lats_us: List[float]) -> Dict:
        return {
            "ops": count,
            "ops_per_sec": round(count / max(tot_s, 1e-6), 1),
            "avg_us": round(statistics.mean(lats_us), 2) if lats_us else 0.0,
            "p50_us": round(percentile(lats_us, 50), 2),
            "p99_us": round(percentile(lats_us, 99), 2),
        }

    return {
        "mkdir": _ms_summary(n_files, mkdir_tot, mkdir_lats),
        "rmdir": _ms_summary(n_files, rmdir_tot, rmdir_lats),
        "create_4k_seq": _ms_summary(n_files, create_tot, create_lats),
        "create_4k_conc": _ms_summary(conc_n, conc_tot, conc_lats),
        "stat_warm": _us_summary(200, stat_tot, stat_lats),
        "readdir_warm": _us_summary(50, rd_tot, rd_lats),
        "rename": _ms_summary(n_files, ren_tot, ren_lats),
        "unlink": _ms_summary(n_files, unl_tot, unl_lats),
    }


def bench_cloud(
    cloud: str,
    mountpoint: str,
    metrics_port: int,
    seq_size_mb: int,
    meta_files: int,
    meta_conc: int,
) -> Dict:
    mp = Path(mountpoint)
    if not mp.is_dir():
        return {"cloud": cloud, "status": "error", "error": f"missing mountpoint {mountpoint}"}

    run_dir = mp / f".bench_run_{int(time.time())}_{os.getpid()}"
    run_dir.mkdir(parents=True, exist_ok=True)
    m_before = fetch_metrics(metrics_port)
    t_all = time.monotonic()

    try:
        seq_file = run_dir / f"fio_seq_{seq_size_mb}m.bin"
        rand_file = run_dir / "fio_rand_256k.bin"

        print(f"[{cloud}] 1/4 fio seq_write_1m ({seq_size_mb} MiB)...", flush=True)
        fio_seq_write = run_fio(
            [
                "--name=seq_write_1m",
                f"--filename={seq_file}",
                f"--size={seq_size_mb}M",
                "--bs=1M",
                "--rw=write",
                "--ioengine=sync",
                "--fsync_on_close=1",
                "--create_on_open=1",
                "--direct=0",
            ]
        )

        # Wait briefly if async_writeback is active so upload can settle before cold/direct checks
        print(f"[{cloud}] 2/4 fio seq_read_warm_1m & seq_read_direct_256k...", flush=True)
        fio_seq_read_warm = run_fio(
            [
                "--name=seq_read_warm_1m",
                f"--filename={seq_file}",
                f"--size={seq_size_mb}M",
                "--bs=1M",
                "--rw=read",
                "--ioengine=sync",
                "--direct=0",
            ]
        )

        fio_seq_read_direct = run_fio(
            [
                "--name=seq_read_direct_256k",
                f"--filename={seq_file}",
                f"--size={seq_size_mb}M",
                "--bs=256k",
                "--rw=read",
                "--ioengine=psync",
                "--direct=1",
            ]
        )

        print(f"[{cloud}] 3/4 fio rand_read (4k warm + 64k direct) & rand_write_4k + ioping...", flush=True)
        fio_rand_read_4k_warm = run_fio(
            [
                "--name=rand_read_4k_warm",
                f"--filename={seq_file}",
                f"--size={seq_size_mb}M",
                "--bs=4k",
                "--rw=randread",
                "--ioengine=psync",
                "--direct=0",
                "--time_based=1",
                "--runtime=3",
            ]
        )

        fio_rand_read_64k_direct = run_fio(
            [
                "--name=rand_read_64k_direct",
                f"--filename={seq_file}",
                f"--size={seq_size_mb}M",
                "--bs=64k",
                "--rw=randread",
                "--ioengine=psync",
                "--direct=1",
                "--io_size=2M",
            ]
        )

        fio_rand_write_4k = run_fio(
            [
                "--name=rand_write_4k_close",
                f"--filename={rand_file}",
                "--size=256k",
                "--bs=4k",
                "--rw=randwrite",
                "--ioengine=sync",
                "--fsync_on_close=1",
                "--direct=0",
            ]
        )

        ioping_cached = run_ioping(seq_file, count=30, direct=False)
        ioping_direct = run_ioping(seq_file, count=15, direct=True)

        print(f"[{cloud}] 4/4 POSIX metadata & small-file benchmark ({meta_files} files)...", flush=True)
        meta = bench_metadata(run_dir, meta_files, meta_conc)

    finally:
        shutil.rmtree(run_dir, ignore_errors=True)

    m_after = fetch_metrics(metrics_port)
    m_delta = {}
    for k in (
        "ossfs2_cd_api_request_cnt",
        "ossfs2_cd_api_retry_cnt",
        "ossfs2_cd_api_rate_limit_cnt",
        "ossfs2_cd_api_error_cnt",
        "ossfs2_cd_read_cache_hit_cnt",
        "ossfs2_cd_read_cache_miss_cnt",
        "ossfs2_cd_id_cache_hit_cnt",
        "ossfs2_cd_id_cache_miss_cnt",
        "ossfs2_cd_http3_request_cnt",
        "ossfs2_cd_http2_request_cnt",
        "ossfs2_cd_http_stale_conn_retry_cnt",
    ):
        if k in m_after or k in m_before:
            m_delta[k] = round(m_after.get(k, 0.0) - m_before.get(k, 0.0), 2)

    elapsed = round(time.monotonic() - t_all, 2)
    print(
        f"[{cloud}] DONE in {elapsed}s | seqW={fio_seq_write.get('bw_mbs')} MB/s "
        f"seqR_warm={fio_seq_read_warm.get('bw_mbs')} MB/s "
        f"seqR_direct={fio_seq_read_direct.get('bw_mbs')} MB/s "
        f"create4k_seq={meta['create_4k_seq']['ops_per_sec']} ops/s "
        f"create4k_conc={meta['create_4k_conc']['ops_per_sec']} ops/s",
        flush=True,
    )

    return {
        "cloud": cloud,
        "mountpoint": mountpoint,
        "status": "ok",
        "elapsed_sec": elapsed,
        "fio": {
            "seq_write_1m": fio_seq_write,
            "seq_read_warm_1m": fio_seq_read_warm,
            "seq_read_direct_256k": fio_seq_read_direct,
            "rand_read_4k_warm": fio_rand_read_4k_warm,
            "rand_read_64k_direct": fio_rand_read_64k_direct,
            "rand_write_4k_close": fio_rand_write_4k,
        },
        "ioping": {
            "cached_4k": ioping_cached,
            "direct_4k": ioping_direct,
        },
        "metadata": meta,
        "metrics_delta": m_delta,
    }


def fmt_delta(cur: Optional[float], base: Optional[float], higher_better: bool = True) -> str:
    if cur is None or base is None or base == 0:
        return ""
    pct = (cur - base) / abs(base) * 100.0
    sign = "+" if pct >= 0 else ""
    return f" ({sign}{pct:.1f}%)"


def render_markdown(report: Dict, baseline: Optional[Dict] = None) -> str:
    lines: List[str] = []
    lines.append("# ossfs2 CloudDrive Industry-Standard Performance Benchmark Report")
    lines.append("")
    lines.append(f"- Timestamp: `{report['timestamp']}`")
    lines.append(f"- Binary: `{report.get('ossfs2_version', 'unknown')}`")
    lines.append(f"- Seq Size: `{report['seq_size_mb']} MiB` | Meta Ops: `{report['meta_files']}` | Meta Concurrency: `{report['meta_conc']}`")
    lines.append("")
    lines.append("## 1. fio Data-Path Summary")
    lines.append("")
    lines.append("| Cloud | Seq Write 1M (MB/s) | Seq Read Warm 1M (MB/s) | Seq Read Direct 256K (MB/s) | Rand Read 4K Warm (IOPS / P99 ms) | Rand Read 64K Direct (MB/s / P99 ms) | Rand Write 4K+Close (MB/s) |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for cname, cr in report["clouds"].items():
        if cr.get("status") != "ok":
            continue
        f = cr["fio"]
        bf = (baseline or {}).get("clouds", {}).get(cname, {}).get("fio", {})
        sw = f["seq_write_1m"].get("bw_mbs")
        srw = f["seq_read_warm_1m"].get("bw_mbs")
        srd = f["seq_read_direct_256k"].get("bw_mbs")
        rr4_i = f["rand_read_4k_warm"].get("iops")
        rr4_p99 = f["rand_read_4k_warm"].get("lat_p99_ms")
        rr64_bw = f["rand_read_64k_direct"].get("bw_mbs")
        rr64_p99 = f["rand_read_64k_direct"].get("lat_p99_ms")
        rw4 = f["rand_write_4k_close"].get("bw_mbs")
        lines.append(
            f"| {cname} | "
            f"{sw}{fmt_delta(sw, bf.get('seq_write_1m', {}).get('bw_mbs'))} | "
            f"{srw}{fmt_delta(srw, bf.get('seq_read_warm_1m', {}).get('bw_mbs'))} | "
            f"{srd}{fmt_delta(srd, bf.get('seq_read_direct_256k', {}).get('bw_mbs'))} | "
            f"{rr4_i} / {rr4_p99} | "
            f"{rr64_bw} / {rr64_p99} | "
            f"{rw4}{fmt_delta(rw4, bf.get('rand_write_4k_close', {}).get('bw_mbs'))} |"
        )
    lines.append("")

    lines.append("## 2. ioping Latency Summary")
    lines.append("")
    lines.append("| Cloud | Cached 4K avg / max (µs) | Cached 4K IOPS | Direct 4K avg / max (µs) | Direct 4K IOPS |")
    lines.append("| --- | ---: | ---: | ---: | ---: |")
    for cname, cr in report["clouds"].items():
        if cr.get("status") != "ok":
            continue
        ic = cr["ioping"]["cached_4k"]
        id_ = cr["ioping"]["direct_4k"]
        lines.append(
            f"| {cname} | {ic.get('avg_us', '-')} / {ic.get('max_us', '-')} | {ic.get('iops', '-')} | "
            f"{id_.get('avg_us', '-')} / {id_.get('max_us', '-')} | {id_.get('iops', '-')} |"
        )
    lines.append("")

    lines.append("## 3. POSIX Metadata & Small-File Summary (mdtest-style)")
    lines.append("")
    lines.append("| Cloud | mkdir (ops/s, P50 ms) | rmdir (ops/s, P50 ms) | create 4K seq (ops/s, P50 ms) | create 4K conc (ops/s, P50 ms) | stat warm (ops/s, P50 µs) | readdir warm (ops/s, P50 µs) | rename (ops/s, P50 ms) | unlink (ops/s, P50 ms) |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for cname, cr in report["clouds"].items():
        if cr.get("status") != "ok":
            continue
        m = cr["metadata"]
        bm = (baseline or {}).get("clouds", {}).get(cname, {}).get("metadata", {})
        lines.append(
            f"| {cname} | "
            f"{m['mkdir']['ops_per_sec']} ({m['mkdir']['p50_ms']} ms) | "
            f"{m['rmdir']['ops_per_sec']} ({m['rmdir']['p50_ms']} ms) | "
            f"{m['create_4k_seq']['ops_per_sec']}{fmt_delta(m['create_4k_seq']['ops_per_sec'], bm.get('create_4k_seq', {}).get('ops_per_sec'))} ({m['create_4k_seq']['p50_ms']} ms) | "
            f"{m['create_4k_conc']['ops_per_sec']}{fmt_delta(m['create_4k_conc']['ops_per_sec'], bm.get('create_4k_conc', {}).get('ops_per_sec'))} ({m['create_4k_conc']['p50_ms']} ms) | "
            f"{m['stat_warm']['ops_per_sec']} ({m['stat_warm']['p50_us']} µs) | "
            f"{m['readdir_warm']['ops_per_sec']} ({m['readdir_warm']['p50_us']} µs) | "
            f"{m['rename']['ops_per_sec']} ({m['rename']['p50_ms']} ms) | "
            f"{m['unlink']['ops_per_sec']} ({m['unlink']['p50_ms']} ms) |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Industry-standard performance benchmark for ossfs2 CloudDrive")
    ap.add_argument("--clouds", default="onedrive,baidu,gdrive")
    ap.add_argument("--seq-size-mb", type=int, default=16)
    ap.add_argument("--meta-files", type=int, default=16)
    ap.add_argument("--meta-conc", type=int, default=4)
    ap.add_argument("--parallel-clouds", action="store_true")
    ap.add_argument("--output-dir", default="/tmp/ossfs2-bench-reports")
    ap.add_argument("--tag", default="")
    ap.add_argument("--compare", default="")
    args = ap.parse_args()

    cloud_list = [c.strip() for c in args.clouds.split(",") if c.strip()]
    for c in cloud_list:
        if c not in DEFAULT_CLOUDS:
            print(f"ERROR: unknown cloud {c}", file=sys.stderr)
            return 2

    ver_proc = subprocess.run(["/usr/local/bin/ossfs2", "--version"], capture_output=True, text=True)
    ossfs2_ver = " | ".join(l.strip() for l in ver_proc.stdout.splitlines() if l.strip())

    results: Dict[str, Dict] = {}
    if args.parallel_clouds and len(cloud_list) > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(cloud_list)) as pool:
            futs = {
                pool.submit(
                    bench_cloud,
                    c,
                    DEFAULT_CLOUDS[c][0],
                    DEFAULT_CLOUDS[c][1],
                    args.seq_size_mb,
                    args.meta_files,
                    args.meta_conc,
                ): c
                for c in cloud_list
            }
            for fut in concurrent.futures.as_completed(futs):
                results[futs[fut]] = fut.result()
    else:
        for c in cloud_list:
            results[c] = bench_cloud(
                c,
                DEFAULT_CLOUDS[c][0],
                DEFAULT_CLOUDS[c][1],
                args.seq_size_mb,
                args.meta_files,
                args.meta_conc,
            )

    ordered = {c: results[c] for c in cloud_list if c in results}
    report = {
        "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ossfs2_version": ossfs2_ver,
        "seq_size_mb": args.seq_size_mb,
        "meta_files": args.meta_files,
        "meta_conc": args.meta_conc,
        "clouds": ordered,
    }

    baseline = None
    if args.compare and Path(args.compare).is_file():
        baseline = json.loads(Path(args.compare).read_text(encoding="utf-8"))

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts_slug = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    tag = f"_{args.tag}" if args.tag else ""
    json_path = out_dir / f"bench_{ts_slug}{tag}.json"
    md_path = out_dir / f"bench_{ts_slug}{tag}.md"

    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    md_text = render_markdown(report, baseline)
    md_path.write_text(md_text + "\n", encoding="utf-8")

    print("\n" + md_text)
    print(f"\nSaved JSON report: {json_path}")
    print(f"Saved Markdown report: {md_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

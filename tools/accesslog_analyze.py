#!/usr/bin/env python3
"""Offline analyzer for ossfs2 AccessLogTrace JSONL v2 (and JSON dump) logs.

P31 + P36 upgrades:
  1. 9-class workload auto-classification:
     `idle`, `error_storm`, `seq_read`, `rand_read`, `seq_write`, `rand_write`,
     `dir_scan`, `small_file_meta`, `mixed_rw`.
  2. Inode/FD lifecycle replay (tracks open -> read/write -> flush -> release
     balance per inode and flags unclosed/leaked opens or orphan releases).
  3. 5-stage microsecond breakdown attribution (queue/cache/prefetch/rpc/callback)
     plus dominant bottleneck diagnosis.
  4. P36: Cross-`rename`/`unlink` inode path reconstruction, per-IO-kind
     breakdown (metadata / seq_io / rand_io / dir), `--report-dir` multi-artifact
     export (`summary.json`, `ops.csv`, `paths.json`), and `convert-fusetrace`
     conversion from raw fusetrace lines to AccessLogTrace JSONL v2.

Usage:
  accesslog_analyze.py <logfile_or_-> [--json] [--top 10] [--report-dir DIR]
  accesslog_analyze.py convert-fusetrace <fusetrace_log> [--out OUT.jsonl]
"""

import argparse
import csv
import json
import os
import re
import sys
from collections import defaultdict
from typing import Any, Dict, List, Optional

WORKLOAD_CLASSES = (
    "idle",
    "error_storm",
    "seq_read",
    "rand_read",
    "seq_write",
    "rand_write",
    "dir_scan",
    "small_file_meta",
    "mixed_rw",
)

STAGE_NAMES = ("queue_us", "cache_us", "prefetch_us", "rpc_us", "callback_us")


def percentile(sorted_vals: List[int], p: float) -> int:
    if not sorted_vals:
        return 0
    idx = int(round((len(sorted_vals) - 1) * max(0.0, min(1.0, p))))
    return sorted_vals[idx]


def load_records(fp) -> List[Dict[str, Any]]:
    raw = fp.read().strip()
    if not raw:
        return []
    if raw.startswith("{") and "\n" not in raw:
        obj = json.loads(raw)
        if "records" in obj and isinstance(obj["records"], list):
            return obj["records"]
        return [obj]
    records: List[Dict[str, Any]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        if "records" in obj and isinstance(obj["records"], list):
            records.extend(obj["records"])
        else:
            records.append(obj)
    return records


def _is_sequential_stream(items: List[Dict[str, Any]]) -> bool:
    """Detect sequentiality via offset continuity or large average IO size."""
    by_ino: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
    has_offsets = False
    for r in items:
        ino = int(r.get("ino", 0))
        by_ino[ino].append(r)
        if "offset" in r:
            has_offsets = True

    if has_offsets:
        transitions = 0
        contiguous = 0
        for seq in by_ino.values():
            prev_end = None
            for r in seq:
                off = int(r.get("offset", 0))
                sz = int(r.get("size", 0))
                if prev_end is not None:
                    transitions += 1
                    if off >= prev_end and (off - prev_end) <= max(sz, 131072):
                        contiguous += 1
                prev_end = off + sz
        if transitions > 0:
            return (contiguous / transitions) >= 0.65

    # Fallback when offsets are omitted: average transfer >= 64 KiB implies streaming.
    avg_sz = sum(int(r.get("size", 0)) for r in items) / max(1, len(items))
    return avg_sz >= 65536


def classify_workload(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    total = len(records)
    if total == 0:
        return {"class": "idle", "confidence": 1.0, "reason": "no records"}

    errs = sum(1 for r in records if int(r.get("err", 0)) != 0)
    if (errs / total) >= 0.25:
        return {
            "class": "error_storm",
            "confidence": round(min(1.0, errs / total), 3),
            "reason": f"{errs}/{total} operations returned non-zero errno",
        }

    reads = [r for r in records if str(r.get("op", "")).lower() in ("read", "pread")]
    writes = [r for r in records if str(r.get("op", "")).lower() in ("write", "pwrite", "flush")]
    dirs = [
        r for r in records
        if str(r.get("op", "")).lower() in ("readdir", "readdirplus", "opendir", "releasedir")
    ]
    meta = [
        r for r in records
        if str(r.get("op", "")).lower() in (
            "lookup", "getattr", "setattr", "statfs", "open", "release",
            "create", "unlink", "rename", "mkdir", "rmdir", "getxattr", "listxattr",
        )
    ]

    r_frac = len(reads) / total
    w_frac = len(writes) / total
    d_frac = len(dirs) / total
    m_frac = len(meta) / total

    if d_frac >= 0.40:
        return {"class": "dir_scan", "confidence": round(d_frac, 3), "reason": "directory enumeration dominant"}
    if r_frac >= 0.45 and w_frac < 0.15:
        if _is_sequential_stream(reads):
            return {"class": "seq_read", "confidence": round(r_frac, 3), "reason": "sequential/large reads dominant"}
        return {"class": "rand_read", "confidence": round(r_frac, 3), "reason": "random/small reads dominant"}
    if w_frac >= 0.45 and r_frac < 0.15:
        if _is_sequential_stream(writes):
            return {"class": "seq_write", "confidence": round(w_frac, 3), "reason": "sequential/large writes dominant"}
        return {"class": "rand_write", "confidence": round(w_frac, 3), "reason": "random/small writes dominant"}
    if r_frac >= 0.20 and w_frac >= 0.20:
        return {"class": "mixed_rw", "confidence": round(r_frac + w_frac, 3), "reason": "balanced read/write I/O"}
    if m_frac >= 0.50:
        return {"class": "small_file_meta", "confidence": round(m_frac, 3), "reason": "metadata/open/stat dominant"}
    return {"class": "mixed_rw", "confidence": 0.5, "reason": "heterogeneous workload"}


def replay_lifecycle(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Replay per-inode open/read/write/flush/release lifecycle to spot leaks."""
    per_ino: Dict[int, Dict[str, int]] = defaultdict(
        lambda: {"opens": 0, "reads": 0, "writes": 0, "flushes": 0, "releases": 0}
    )
    for r in records:
        ino = int(r.get("ino", 0))
        if ino == 0:
            continue
        op = str(r.get("op", "")).lower()
        err = int(r.get("err", 0))
        if op in ("open", "create") and err == 0:
            per_ino[ino]["opens"] += 1
        elif op in ("read", "pread"):
            per_ino[ino]["reads"] += 1
        elif op in ("write", "pwrite"):
            per_ino[ino]["writes"] += 1
        elif op == "flush":
            per_ino[ino]["flushes"] += 1
        elif op == "release":
            per_ino[ino]["releases"] += 1

    unclosed_inodes: List[int] = []
    orphan_releases: List[int] = []
    unflushed_writers: List[int] = []
    for ino, st in sorted(per_ino.items()):
        if st["opens"] > st["releases"]:
            unclosed_inodes.append(ino)
        elif st["releases"] > st["opens"]:
            orphan_releases.append(ino)
        if st["writes"] > 0 and st["flushes"] == 0 and st["releases"] == 0:
            unflushed_writers.append(ino)

    return {
        "unique_inodes": len(per_ino),
        "unclosed_inodes": unclosed_inodes[:32],
        "unclosed_count": len(unclosed_inodes),
        "orphan_releases": orphan_releases[:32],
        "unflushed_writers": unflushed_writers[:32],
    }


def reconstruct_paths(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """P36-1: Reconstruct inode paths across lookup/create/rename/unlink events."""
    ino_path: Dict[int, str] = {1: "/"}
    rename_events: List[Dict[str, Any]] = []
    unlinked_inodes: List[Dict[str, Any]] = []
    for r in records:
        op = str(r.get("op", "")).lower()
        err = int(r.get("err", 0))
        if err != 0:
            continue
        ino = int(r.get("ino", 0))
        parent = int(r.get("parent", 0))
        name = str(r.get("name", ""))
        if op in ("lookup", "create", "mkdir", "mknod", "symlink", "open"):
            if "path" in r and r["path"]:
                if ino:
                    ino_path[ino] = str(r["path"])
            elif ino and name:
                pbase = ino_path.get(parent, f"<ino:{parent}>") if parent else ""
                if pbase == "/":
                    ino_path[ino] = "/" + name
                elif pbase:
                    ino_path[ino] = pbase + "/" + name
                else:
                    ino_path[ino] = "/" + name
        elif op == "rename":
            src = str(r.get("src_path") or r.get("old_path") or ino_path.get(ino, ""))
            dst = str(r.get("dst_path") or r.get("new_path") or "")
            if not dst and r.get("new_name"):
                np = int(r.get("new_parent", parent))
                nb = ino_path.get(np, f"<ino:{np}>") if np else ""
                dst = ("/" if nb == "/" else (nb + "/")) + str(r["new_name"])
            if ino and dst:
                ino_path[ino] = dst
            if src and dst:
                # Relocate descendant paths for directory renames.
                prefix = src.rstrip("/") + "/"
                for k, v in list(ino_path.items()):
                    if v.startswith(prefix):
                        ino_path[k] = dst.rstrip("/") + "/" + v[len(prefix):]
            rename_events.append({"ino": ino, "from": src, "to": dst})
        elif op in ("unlink", "rmdir"):
            old_p = str(r.get("path") or ino_path.get(ino, name))
            if ino in ino_path:
                ino_path[ino] = f"{old_p} (deleted)"
            unlinked_inodes.append({"ino": ino, "path": old_p})

    return {
        "tracked_inodes": len(ino_path),
        "inode_paths": {str(k): v for k, v in sorted(ino_path.items())[:256]},
        "renames": rename_events[:64],
        "unlinks": unlinked_inodes[:64],
    }


def classify_io_kinds(records: List[Dict[str, Any]]) -> Dict[str, Dict[str, int]]:
    """P36-1: Per-IO-kind operation & byte breakdown."""
    kinds: Dict[str, Dict[str, int]] = {
        "read_data": {"ops": 0, "bytes": 0, "errors": 0},
        "write_data": {"ops": 0, "bytes": 0, "errors": 0},
        "directory": {"ops": 0, "bytes": 0, "errors": 0},
        "metadata": {"ops": 0, "bytes": 0, "errors": 0},
        "other": {"ops": 0, "bytes": 0, "errors": 0},
    }
    for r in records:
        op = str(r.get("op", "")).lower()
        sz = int(r.get("size", 0))
        err = 1 if int(r.get("err", 0)) != 0 else 0
        if op in ("read", "pread", "copy_file_range"):
            bucket = "read_data"
        elif op in ("write", "pwrite", "flush", "fsync", "fdatasync"):
            bucket = "write_data"
        elif op in ("readdir", "readdirplus", "opendir", "releasedir", "mkdir", "rmdir"):
            bucket = "directory"
        elif op in (
            "lookup", "getattr", "setattr", "statfs", "open", "release",
            "create", "unlink", "rename", "link", "symlink", "readlink",
            "getxattr", "setxattr", "listxattr", "removexattr", "access",
        ):
            bucket = "metadata"
        else:
            bucket = "other"
        kinds[bucket]["ops"] += 1
        kinds[bucket]["bytes"] += sz
        kinds[bucket]["errors"] += err
    return kinds


_KV_RE = re.compile(r'([A-Za-z0-9_]+)=("[^"]*"|\S+)')


def convert_fusetrace_lines(lines: List[str]) -> List[Dict[str, Any]]:
    """P36-1: Convert key=value fusetrace lines into AccessLogTrace JSONL v2."""
    out: List[Dict[str, Any]] = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("{"):
            out.append(json.loads(line))
            continue
        kv = {k.lower(): v.strip('"') for k, v in _KV_RE.findall(line)}
        if "op" not in kv:
            continue
        rec: Dict[str, Any] = {
            "v": 2,
            "ts_us": int(kv.get("ts") or kv.get("ts_us") or 0),
            "op": kv["op"].lower(),
            "ino": int(kv.get("ino") or 0),
            "size": int(kv.get("size") or 0),
            "offset": int(kv.get("offset") or kv.get("off") or 0),
            "latency_us": int(kv.get("latency_us") or kv.get("lat_us") or 0),
            "err": int(kv.get("err") or 0),
        }
        if "name" in kv:
            rec["name"] = kv["name"]
        out.append(rec)
    return out


def export_report_dir(report: Dict[str, Any], report_dir: str) -> List[str]:
    """P36-1: Export multi-artifact directory (summary.json, ops.csv, paths.json)."""
    os.makedirs(report_dir, exist_ok=True)
    written: List[str] = []
    summary_p = os.path.join(report_dir, "summary.json")
    with open(summary_p, "w", encoding="utf-8") as fp:
        json.dump(report, fp, indent=2)
    written.append(summary_p)

    ops_p = os.path.join(report_dir, "ops.csv")
    with open(ops_p, "w", encoding="utf-8", newline="") as fp:
        w = csv.writer(fp)
        w.writerow(["op", "count", "errors", "error_rate_pct", "total_bytes",
                    "p50_us", "p90_us", "p99_us", "max_us"])
        for op, st in sorted(report.get("ops", {}).items()):
            w.writerow([op, st["count"], st["errors"], st["error_rate_pct"],
                        st["total_bytes"], st["p50_us"], st["p90_us"],
                        st["p99_us"], st["max_us"]])
    written.append(ops_p)

    paths_p = os.path.join(report_dir, "paths.json")
    with open(paths_p, "w", encoding="utf-8") as fp:
        json.dump(report.get("paths", {}), fp, indent=2)
    written.append(paths_p)
    return written


def analyze(records: List[Dict[str, Any]], top_n: int) -> Dict[str, Any]:
    by_op: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    global_stage_sums = {sn: 0 for sn in STAGE_NAMES}
    for r in records:
        by_op[str(r.get("op", "unknown"))].append(r)
        st = r.get("stages") or {}
        for sn in STAGE_NAMES:
            global_stage_sums[sn] += int(st.get(sn, 0))

    op_summary: Dict[str, Any] = {}
    for op, items in sorted(by_op.items()):
        lats = sorted(int(x.get("latency_us", 0)) for x in items)
        errs = sum(1 for x in items if int(x.get("err", 0)) != 0)
        total_bytes = sum(int(x.get("size", 0)) for x in items)
        stage_sums = {sn: 0 for sn in STAGE_NAMES}
        for x in items:
            st = x.get("stages") or {}
            for sn in STAGE_NAMES:
                stage_sums[sn] += int(st.get(sn, 0))
        total_stage = sum(stage_sums.values())
        stage_pct = {
            sn: round((stage_sums[sn] * 100.0 / total_stage), 2) if total_stage > 0 else 0.0
            for sn in STAGE_NAMES
        }
        op_summary[op] = {
            "count": len(items),
            "errors": errs,
            "error_rate_pct": round((errs * 100.0 / len(items)), 2) if items else 0.0,
            "total_bytes": total_bytes,
            "p50_us": percentile(lats, 0.50),
            "p90_us": percentile(lats, 0.90),
            "p99_us": percentile(lats, 0.99),
            "max_us": lats[-1] if lats else 0,
            "stage_pct": stage_pct,
        }

    total_global_stage = sum(global_stage_sums.values())
    global_stage_pct = {
        sn: round((global_stage_sums[sn] * 100.0 / total_global_stage), 2)
        if total_global_stage > 0
        else 0.0
        for sn in STAGE_NAMES
    }
    dominant_stage = (
        max(global_stage_sums.items(), key=lambda kv: kv[1])[0]
        if total_global_stage > 0
        else "none"
    )

    slowest = sorted(records, key=lambda r: int(r.get("latency_us", 0)), reverse=True)[:top_n]
    non_utf8_count = sum(1 for r in records if r.get("name") == "<non-UTF8>" or "name_hex" in r)
    return {
        "total_records": len(records),
        "non_utf8_names": non_utf8_count,
        "workload": classify_workload(records),
        "lifecycle": replay_lifecycle(records),
        "io_kinds": classify_io_kinds(records),
        "paths": reconstruct_paths(records),
        "stage_attribution": {
            "total_us": total_global_stage,
            "dominant_stage": dominant_stage,
            "stage_pct": global_stage_pct,
        },
        "ops": op_summary,
        "top_slowest": slowest,
    }


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "convert-fusetrace":
        cap = argparse.ArgumentParser(
            prog="accesslog_analyze.py convert-fusetrace",
            description="Convert fusetrace text logs into AccessLogTrace JSONL v2",
        )
        cap.add_argument("input", help="Input fusetrace log or '-' for stdin")
        cap.add_argument("--out", default="-", help="Output JSONL path or '-' for stdout")
        cargs = cap.parse_args(raw_argv[1:])
        if cargs.input == "-":
            lines = sys.stdin.read().splitlines()
        else:
            with open(cargs.input, "r", encoding="utf-8") as fp:
                lines = fp.read().splitlines()
        converted = convert_fusetrace_lines(lines)
        body = "\n".join(json.dumps(r) for r in converted) + ("\n" if converted else "")
        if cargs.out == "-":
            sys.stdout.write(body)
        else:
            with open(cargs.out, "w", encoding="utf-8") as fp:
                fp.write(body)
        return 0

    ap = argparse.ArgumentParser(description="Analyze ossfs2 AccessLogTrace JSONL v2 logs")
    ap.add_argument("path", help="Path to JSONL/JSON access log, or '-' for stdin")
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    ap.add_argument("--top", type=int, default=10, help="Show top N slowest ops (default 10)")
    ap.add_argument("--report-dir", default="", help="Write multi-artifact report directory")
    args = ap.parse_args(raw_argv)

    if args.path == "-":
        records = load_records(sys.stdin)
    else:
        with open(args.path, "r", encoding="utf-8") as fp:
            records = load_records(fp)

    report = analyze(records, max(1, args.top))
    if args.report_dir:
        report["artifacts"] = export_report_dir(report, args.report_dir)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        wl = report["workload"]
        lc = report["lifecycle"]
        sa = report["stage_attribution"]
        print(
            f"AccessLogTrace Analysis: total_records={report['total_records']} "
            f"workload={wl['class']} ({wl['reason']}) "
            f"dominant_stage={sa['dominant_stage']}"
        )
        print(
            f"  Lifecycle: unique_inodes={lc['unique_inodes']} "
            f"unclosed={lc['unclosed_count']} orphan_releases={len(lc['orphan_releases'])}"
        )
        for op, st in report["ops"].items():
            sp = st["stage_pct"]
            print(
                f"  {op:12s} n={st['count']:6d} err={st['errors']:4d} "
                f"p50={st['p50_us']:7d}us p99={st['p99_us']:7d}us max={st['max_us']:7d}us "
                f"bytes={st['total_bytes']} "
                f"[q={sp['queue_us']}% cache={sp['cache_us']}% pf={sp['prefetch_us']}% "
                f"rpc={sp['rpc_us']}% cb={sp['callback_us']}%]"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())

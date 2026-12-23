#!/usr/bin/env python3
"""Offline analyzer for ossfs2 AccessLogTrace JSONL v2 (and JSON dump) logs.

Computes per-operation counts, error rates, throughput bytes, latency
percentiles (p50/p90/p99/max), 5-stage microsecond attribution
(queue_us / cache_us / prefetch_us / rpc_us / callback_us), and top-N slowest
requests.

Usage:
  accesslog_analyze.py <logfile_or_-> [--json] [--top 10]
"""

import argparse
import json
import sys
from collections import defaultdict
from typing import Any, Dict, List


def percentile(sorted_vals: List[int], p: float) -> int:
    if not sorted_vals:
        return 0
    idx = int(round((len(sorted_vals) - 1) * max(0.0, min(1.0, p))))
    return sorted_vals[idx]


def load_records(fp) -> List[Dict[str, Any]]:
    raw = fp.read().strip()
    if not raw:
        return []
    # Support single JSON object dump (`{"records": [...]}`) or JSONL lines.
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


def analyze(records: List[Dict[str, Any]], top_n: int) -> Dict[str, Any]:
    by_op: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in records:
        by_op[str(r.get("op", "unknown"))].append(r)

    stage_names = ["queue_us", "cache_us", "prefetch_us", "rpc_us", "callback_us"]
    op_summary: Dict[str, Any] = {}
    for op, items in sorted(by_op.items()):
        lats = sorted(int(x.get("latency_us", 0)) for x in items)
        errs = sum(1 for x in items if int(x.get("err", 0)) != 0)
        total_bytes = sum(int(x.get("size", 0)) for x in items)
        stage_sums = {sn: 0 for sn in stage_names}
        for x in items:
            st = x.get("stages") or {}
            for sn in stage_names:
                stage_sums[sn] += int(st.get(sn, 0))
        total_stage = sum(stage_sums.values())
        stage_pct = {
            sn: round((stage_sums[sn] * 100.0 / total_stage), 2) if total_stage > 0 else 0.0
            for sn in stage_names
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

    slowest = sorted(records, key=lambda r: int(r.get("latency_us", 0)), reverse=True)[:top_n]
    non_utf8_count = sum(1 for r in records if r.get("name") == "<non-UTF8>" or "name_hex" in r)
    return {
        "total_records": len(records),
        "non_utf8_names": non_utf8_count,
        "ops": op_summary,
        "top_slowest": slowest,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Analyze ossfs2 AccessLogTrace JSONL v2 logs")
    ap.add_argument("path", help="Path to JSONL/JSON access log, or '-' for stdin")
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    ap.add_argument("--top", type=int, default=10, help="Show top N slowest ops (default 10)")
    args = ap.parse_args()

    if args.path == "-":
        records = load_records(sys.stdin)
    else:
        with open(args.path, "r", encoding="utf-8") as fp:
            records = load_records(fp)

    report = analyze(records, max(1, args.top))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"AccessLogTrace Analysis: total_records={report['total_records']}")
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

#!/usr/bin/env python3
"""P31: NodeTable leak oracle & paginated inspector.

Compares before/after NodeTable snapshots (from paginated UDS `debug-nodetable`
JSON or offline JSON captures) to detect leaked inodes (`lookup_cnt > 0` or
`open_ref_cnt > 0` remaining after workload teardown) and unbounded node growth.
"""

import argparse
import json
import socket
import sys
import time
from typing import Any, Dict, List, Optional


def fetch_live_nodetable(sock_path: str, page_limit: int = 256, max_pages: int = 64) -> Dict[str, Any]:
    """P36-1: Paginate live UDS `debug-nodetable <cursor> <limit>` into one snapshot."""
    cursor = 0
    all_nodes: List[Dict[str, Any]] = []
    runtime_id = 0
    total = 0
    for _ in range(max_pages):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(3.0)
        try:
            s.connect(sock_path)
            cmd = f"debug-nodetable {cursor} {page_limit}\n".encode("utf-8")
            s.sendall(cmd)
            chunks: List[bytes] = []
            while True:
                data = s.recv(65536)
                if not data:
                    break
                chunks.append(data)
        finally:
            s.close()
        raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if not raw:
            break
        page = json.loads(raw)
        if page.get("busy"):
            time.sleep(0.05)
            continue
        runtime_id = int(page.get("runtime_id", runtime_id))
        total = int(page.get("total", total))
        all_nodes.extend(page.get("nodes", []))
        nxt = int(page.get("next_cursor", 0))
        if nxt == 0 or nxt <= cursor:
            break
        cursor = nxt
    return {"runtime_id": runtime_id, "total": total, "nodes": all_nodes}


def poll_until_converged(
    sock_path: str,
    baseline: Optional[Dict[str, Any]] = None,
    max_node_delta: int = 0,
    poll_ms: int = 200,
    timeout_ms: int = 5000,
    stable_polls: int = 2,
) -> Dict[str, Any]:
    """P36-1: Live UDS polling convergence oracle."""
    deadline = time.monotonic() + max(0.1, timeout_ms / 1000.0)
    prev_snap = baseline if baseline is not None else fetch_live_nodetable(sock_path)
    consecutive_ok = 0
    polls = 0
    last_res: Dict[str, Any] = {}
    while True:
        polls += 1
        cur = fetch_live_nodetable(sock_path)
        res = detect_leaks(prev_snap, cur, max_node_delta=max_node_delta)
        res["polls"] = polls
        res["runtime_id"] = cur.get("runtime_id", 0)
        last_res = res
        if res["ok"]:
            consecutive_ok += 1
            if consecutive_ok >= max(1, stable_polls):
                res["converged"] = True
                return res
        else:
            consecutive_ok = 0
        if time.monotonic() >= deadline:
            last_res["converged"] = False
            return last_res
        time.sleep(max(0.01, poll_ms / 1000.0))


def detect_leaks(
    before: Dict[str, Any],
    after: Dict[str, Any],
    max_node_delta: int = 0,
    ignore_root: bool = True,
) -> Dict[str, Any]:
    before_nodes = {int(n["nodeid"]): n for n in before.get("nodes", [])}
    after_nodes = {int(n["nodeid"]): n for n in after.get("nodes", [])}

    leaked_new_nodes: List[Dict[str, Any]] = []
    leaked_open_refs: List[Dict[str, Any]] = []
    leaked_lookup_refs: List[Dict[str, Any]] = []

    for nid, node in sorted(after_nodes.items()):
        if ignore_root and nid <= 1:
            continue
        bnode = before_nodes.get(nid)
        if bnode is None:
            leaked_new_nodes.append(node)
        if int(node.get("open_ref_cnt", 0)) > int((bnode or {}).get("open_ref_cnt", 0)):
            leaked_open_refs.append(node)
        if int(node.get("lookup_cnt", 0)) > int((bnode or {}).get("lookup_cnt", 0)):
            leaked_lookup_refs.append(node)

    node_delta = len(after_nodes) - len(before_nodes)
    ok = (
        node_delta <= max_node_delta
        and not leaked_open_refs
        and not leaked_lookup_refs
    )
    return {
        "ok": ok,
        "before_count": len(before_nodes),
        "after_count": len(after_nodes),
        "node_delta": node_delta,
        "max_node_delta": max_node_delta,
        "leaked_new_nodes": leaked_new_nodes[:32],
        "leaked_open_refs": leaked_open_refs[:32],
        "leaked_lookup_refs": leaked_lookup_refs[:32],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="NodeTable leak oracle & live UDS probe for ossfs2")
    ap.add_argument("--before", help="Before-workload nodetable JSON file")
    ap.add_argument("--after", help="After-workload nodetable JSON file")
    ap.add_argument("--socket", help="Live UDS admin socket path for polling mode")
    ap.add_argument("--poll-ms", type=int, default=200, help="Live poll interval in ms")
    ap.add_argument("--timeout-ms", type=int, default=5000, help="Live convergence timeout in ms")
    ap.add_argument("--expect-converged", action="store_true", help="Poll until nodetable converges")
    ap.add_argument("--max-delta", type=int, default=0, help="Max allowed net node count delta")
    args = ap.parse_args()

    if args.socket:
        baseline = None
        if args.before:
            with open(args.before, "r", encoding="utf-8") as fp:
                baseline = json.load(fp)
        if args.expect_converged:
            res = poll_until_converged(
                args.socket,
                baseline=baseline,
                max_node_delta=args.max_delta,
                poll_ms=args.poll_ms,
                timeout_ms=args.timeout_ms,
            )
            print(json.dumps(res, indent=2))
            return 0 if res.get("converged") else 1
        snap = fetch_live_nodetable(args.socket)
        print(json.dumps(snap, indent=2))
        return 0

    if not args.before or not args.after:
        ap.error("either --socket or both --before and --after are required")

    with open(args.before, "r", encoding="utf-8") as fp:
        before = json.load(fp)
    with open(args.after, "r", encoding="utf-8") as fp:
        after = json.load(fp)

    res = detect_leaks(before, after, max_node_delta=args.max_delta)
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

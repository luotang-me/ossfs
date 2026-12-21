#!/usr/bin/env python3
"""Offline binary inspector & CRC32 verifier for ossfs2 mmap state files.

Supports both:
  1. MmapFlatTable (`magic = 0x4F534654424C3733` / "OSFTBL73"):
     - Page 0 (4 KiB): DualHeader A, Page 1 (4 KiB): DualHeader B
     - Array of 256-byte FlatTableSlot records starting at offset 8192
  2. MmapPersistSlotTable (`magic = 0x4F5350534C4F5431` / "OSPSLOT1"):
     - Page 0 (4 KiB): Header
     - Array of 1024-byte A/B dual-copy SlotPairs starting at offset 4096

Usage:
  flatmap_tool.py <path> [--json] [--dump] [--find <substr>] [--limit <N>]
"""

import argparse
import json
import os
import struct
import sys
import zlib
from typing import Any, Dict, List

FLAT_MAGIC = 0x4F534654424C3733  # "OSFTBL73"
FLAT_HEADER_BYTES = 4096
FLAT_DUAL_HEADER_BYTES = 8192
FLAT_SLOT_BYTES = 256
FLAT_FLAG_OCCUPIED = 1 << 0
FLAT_FLAG_IS_DIR = 1 << 1

PERSIST_MAGIC = 0x4F5350534C4F5431  # "OSPSLOT1"


def crc32_ieee(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def flat_slot_crc(raw: bytes) -> int:
    # Matches FlatTableSlot::compute_crc():
    # crc32(&nodeid, 36) ^ (crc32(name[208], 208) * 2654435761)
    c1 = crc32_ieee(raw[0:36])
    c2 = crc32_ieee(raw[40:248])
    return (c1 ^ ((c2 * 2654435761) & 0xFFFFFFFF)) & 0xFFFFFFFF


def parse_dual_header(buf: bytes) -> Dict[str, Any]:
    # struct DualHeader: magic(Q), version(I), reserved(I), seq(Q),
    # slot_capacity(Q), active_slots(Q), next_nodeid(Q), crc32(I), pad(I)
    magic, version, reserved, seq, cap, active, next_nid, stored_crc, _pad = (
        struct.unpack_from("<QIIQQQQII", buf, 0)
    )
    calc_crc = crc32_ieee(buf[:48])
    valid = (magic == FLAT_MAGIC) and (version == 1) and (stored_crc == calc_crc)
    return {
        "valid": valid,
        "magic": hex(magic),
        "version": version,
        "seq": seq,
        "slot_capacity": cap,
        "active_slots": active,
        "next_nodeid": next_nid,
        "stored_crc32": hex(stored_crc),
        "calc_crc32": hex(calc_crc),
    }


def inspect_flat_table(data: bytes, find_sub: str, limit: int) -> Dict[str, Any]:
    if len(data) < FLAT_DUAL_HEADER_BYTES:
        return {"error": f"file too small for dual header ({len(data)} bytes)"}
    hdr_a = parse_dual_header(data[0:FLAT_HEADER_BYTES])
    hdr_b = parse_dual_header(data[FLAT_HEADER_BYTES:FLAT_DUAL_HEADER_BYTES])

    active_hdr = None
    active_name = "none"
    if hdr_a["valid"] and hdr_b["valid"]:
        if hdr_a["seq"] >= hdr_b["seq"]:
            active_hdr, active_name = hdr_a, "A"
        else:
            active_hdr, active_name = hdr_b, "B"
    elif hdr_a["valid"]:
        active_hdr, active_name = hdr_a, "A"
    elif hdr_b["valid"]:
        active_hdr, active_name = hdr_b, "B"

    avail_slots = (len(data) - FLAT_DUAL_HEADER_BYTES) // FLAT_SLOT_BYTES
    scan_slots = (
        min(avail_slots, active_hdr["slot_capacity"]) if active_hdr else avail_slots
    )

    occupied = 0
    corrupt_slots = 0
    matched: List[Dict[str, Any]] = []
    for i in range(scan_slots):
        off = FLAT_DUAL_HEADER_BYTES + i * FLAT_SLOT_BYTES
        raw = data[off : off + FLAT_SLOT_BYTES]
        nodeid, parent_id, size, mtime_sec, flags, stored_crc = struct.unpack_from(
            "<QQQqII", raw, 0
        )
        if (flags & FLAT_FLAG_OCCUPIED) == 0:
            continue
        calc_crc = flat_slot_crc(raw)
        if calc_crc != stored_crc:
            corrupt_slots += 1
            continue
        occupied += 1
        name_bytes = raw[40:248].split(b"\x00", 1)[0]
        name = name_bytes.decode("utf-8", errors="replace")
        if find_sub and find_sub not in name:
            continue
        if len(matched) < limit:
            matched.append({
                "slot": i,
                "nodeid": nodeid,
                "parent_nodeid": parent_id,
                "size": size,
                "mtime_sec": mtime_sec,
                "is_dir": bool(flags & FLAT_FLAG_IS_DIR),
                "name": name,
            })

    return {
        "format": "MmapFlatTable",
        "file_bytes": len(data),
        "active_header": active_name,
        "header_a": hdr_a,
        "header_b": hdr_b,
        "scanned_slots": scan_slots,
        "valid_occupied_slots": occupied,
        "corrupt_slots": corrupt_slots,
        "healthy": active_hdr is not None and corrupt_slots == 0,
        "entries": matched,
    }


def inspect_persist_slot_table(data: bytes) -> Dict[str, Any]:
    if len(data) < 4096:
        return {"error": "file too small for PersistSlotTable header"}
    magic, version, slot_count, watermark = struct.unpack_from("<QIQQ", data, 0)
    return {
        "format": "MmapPersistSlotTable",
        "file_bytes": len(data),
        "magic": hex(magic),
        "version": version,
        "slot_count": slot_count,
        "next_nodeid_watermark": watermark,
        "healthy": magic == PERSIST_MAGIC and version == 1,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Inspect & verify ossfs2 mmap flatmap state files")
    ap.add_argument("path", help="Path to MmapFlatTable or MmapPersistSlotTable file")
    ap.add_argument("--json", action="store_true", help="Emit JSON summary")
    ap.add_argument("--dump", action="store_true", help="Dump matching slot entries")
    ap.add_argument("--find", default="", help="Filter entries whose name contains substring")
    ap.add_argument("--limit", type=int, default=64, help="Max entries to display (default 64)")
    args = ap.parse_args()

    if not os.path.isfile(args.path):
        print(f"ERROR: file not found: {args.path}", file=sys.stderr)
        return 1

    with open(args.path, "rb") as fp:
        data = fp.read()

    if len(data) < 8:
        print("ERROR: file shorter than 8 bytes", file=sys.stderr)
        return 1

    magic = struct.unpack_from("<Q", data, 0)[0]
    if magic == FLAT_MAGIC or (
        len(data) >= FLAT_DUAL_HEADER_BYTES
        and struct.unpack_from("<Q", data, FLAT_HEADER_BYTES)[0] == FLAT_MAGIC
    ):
        report = inspect_flat_table(data, args.find, args.limit)
    elif magic == PERSIST_MAGIC:
        report = inspect_persist_slot_table(data)
    else:
        report = {"error": f"unrecognized magic: {hex(magic)}", "healthy": False}

    if args.json:
        if not args.dump and not args.find and "entries" in report:
            report = dict(report)
            report["entries_shown"] = len(report["entries"])
            report.pop("entries", None)
        print(json.dumps(report, indent=2))
    else:
        print(f"Format: {report.get('format', 'unknown')} ({args.path})")
        if "error" in report:
            print(f"  ERROR: {report['error']}")
            return 2
        print(f"  healthy={report.get('healthy')} active_header={report.get('active_header', 'N/A')}")
        if "valid_occupied_slots" in report:
            print(
                f"  slots: scanned={report['scanned_slots']} "
                f"occupied={report['valid_occupied_slots']} corrupt={report['corrupt_slots']}"
            )
            ah = report["header_a"] if report["active_header"] == "A" else report["header_b"]
            if ah and ah["valid"]:
                print(f"  header seq={ah['seq']} cap={ah['slot_capacity']} next_nodeid={ah['next_nodeid']}")
        if (args.dump or args.find) and report.get("entries"):
            for e in report["entries"]:
                kind = "DIR " if e["is_dir"] else "FILE"
                print(
                    f"  slot={e['slot']:4d} {kind} ino={e['nodeid']} parent={e['parent_nodeid']} "
                    f"size={e['size']} name={e['name']}"
                )

    return 0 if report.get("healthy", False) else 2


if __name__ == "__main__":
    sys.exit(main())

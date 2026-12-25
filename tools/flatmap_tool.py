#!/usr/bin/env python3
"""Offline binary inspector & CRC32 verifier for ossfs2 mmap state files.

P31: Supports 4 KiB AND 64 KiB ARM64 page alignment automatically!
Supports:
  1. MmapFlatTable (`magic = 0x4F534654424C3733` / "OSFTBL73", version=1):
     - Header A at offset 0 (4 KiB), Header B at offset 4096 (4 KiB)
     - Header region rounded up to OS page size (8192 on 4K, 65536 on 64K)
     - Array of 256-byte FlatTableSlot records starting at header_region_bytes
  2. MmapPersistSlotTable (`magic = 0x4F5350534C4F5431` / "OSPSLOT1", version=1):
     - Header at offset 0 (4 KiB), SlotPairs starting at page boundary
  3. MmapNodeTable (`magic = 0x4F534E4454424C31` / "OSNDTBL1", version=1):
     - Crash-consistent mmap inode table + 3-tier NamePool metadata header

Usage:
  flatmap_tool.py <path> [--json] [--dump] [--find <substr>] [--limit <N>]
                         [--page-size <auto|4096|65536>]
"""

import argparse
import json
import os
import struct
import sys
import zlib
from typing import Any, Dict, List, Optional

FLAT_MAGIC = 0x4F534654424C3733  # "OSFTBL73"
FLAT_VERSION = 1
FLAT_HEADER_BYTES = 4096
FLAT_DUAL_HEADER_BYTES = 8192
FLAT_SLOT_BYTES = 256
FLAT_FLAG_OCCUPIED = 1 << 0
FLAT_FLAG_IS_DIR = 1 << 1

# P33-24: Exact magic bytes matching `persist_slot_table.cpp` ("OSSFSPS1" LE)
# and `mmap_node_table.h` ("OSNDTBL1").
PERSIST_MAGIC = 0x315350534653534F  # b"OSSFSPS1" as <Q
PERSIST_MAGIC_LEGACY = 0x4F5350534C4F5431
NODETABLE_MAGIC = 0x4F534E4454424C31  # "OSNDTBL1"
NODETABLE_SLOT_BYTES = 128


def align_up(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return ((value + alignment - 1) // alignment) * alignment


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
    valid = (magic == FLAT_MAGIC) and (version == FLAT_VERSION) and (stored_crc == calc_crc)
    return {
        "valid": valid,
        "magic": hex(magic),
        "version": version,
        "reserved": reserved,
        "seq": seq,
        "slot_capacity": cap,
        "active_slots": active,
        "next_nodeid": next_nid,
        "stored_crc32": hex(stored_crc),
        "calc_crc32": hex(calc_crc),
    }


def detect_header_region_bytes(
    data: bytes, active_hdr: Optional[Dict[str, Any]], forced_page_size: int
) -> int:
    """Detect whether the slot region begins at 8 KiB (4K pages) or 64 KiB (ARM64 64K pages)."""
    if forced_page_size > 0:
        return align_up(FLAT_DUAL_HEADER_BYTES, forced_page_size)
    if active_hdr and active_hdr["valid"]:
        cap = active_hdr["slot_capacity"]
        # Exact file-size match check: file_bytes == header_region + cap * 256
        # (MmapFlatTable sizes files to page-aligned header_region + cap * 256).
        for page_sz in (4096, 65536, 16384):
            hdr_sz = align_up(FLAT_DUAL_HEADER_BYTES, page_sz)
            if len(data) == hdr_sz + cap * FLAT_SLOT_BYTES:
                return hdr_sz
    # Fallback heuristic: if >= 64 KiB and [8192:65536] is all zero while
    # offset 65536 contains a valid occupied slot, prefer 64 KiB alignment.
    if len(data) >= 65536 + FLAT_SLOT_BYTES:
        gap = data[FLAT_DUAL_HEADER_BYTES:65536]
        if not any(gap):
            probe = data[65536 : 65536 + FLAT_SLOT_BYTES]
            _, _, _, _, flags, stored_crc = struct.unpack_from("<QQQqII", probe, 0)
            if (flags & FLAT_FLAG_OCCUPIED) and flat_slot_crc(probe) == stored_crc:
                return 65536
    # Default to current host page size alignment when ambiguous & empty.
    host_ps = os.sysconf("SC_PAGESIZE") if hasattr(os, "sysconf") else 4096
    host_hdr = align_up(FLAT_DUAL_HEADER_BYTES, host_ps)
    if len(data) >= host_hdr:
        return host_hdr
    return FLAT_DUAL_HEADER_BYTES


def inspect_flat_table(
    data: bytes, find_sub: str, limit: int, forced_page_size: int = 0
) -> Dict[str, Any]:
    if len(data) < FLAT_DUAL_HEADER_BYTES:
        return {"error": f"file too small for dual header ({len(data)} bytes)", "healthy": False}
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

    hdr_region = detect_header_region_bytes(data, active_hdr, forced_page_size)
    if len(data) < hdr_region:
        return {
            "error": f"file too small ({len(data)} bytes) for detected header_region={hdr_region}",
            "healthy": False,
        }

    avail_slots = (len(data) - hdr_region) // FLAT_SLOT_BYTES
    scan_slots = (
        min(avail_slots, active_hdr["slot_capacity"]) if active_hdr else avail_slots
    )

    occupied = 0
    corrupt_slots = 0
    matched: List[Dict[str, Any]] = []
    for i in range(scan_slots):
        off = hdr_region + i * FLAT_SLOT_BYTES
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
        "header_region_bytes": hdr_region,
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
        return {"error": "file too small for PersistSlotTable header", "healthy": False}
    # Matches `MmapPersistSlotTable::Header`: magic(8B), format_version(u32),
    # slot_stride(u32), slot_count(u64), next_nodeid_watermark(u64), generation(u64).
    magic, version, slot_stride, slot_count, watermark, generation = (
        struct.unpack_from("<QIIQQQ", data, 0)
    )
    return {
        "format": "MmapPersistSlotTable",
        "file_bytes": len(data),
        "magic": hex(magic),
        "version": version,
        "slot_stride": slot_stride,
        "slot_count": slot_count,
        "next_nodeid_watermark": watermark,
        "generation": generation,
        "healthy": (magic == PERSIST_MAGIC) and (version >= 1) and (slot_stride > 0),
    }


def _parse_nodetable_header(buf: bytes) -> Dict[str, Any]:
    # Matches `MmapNodeTable::SuperHeader` (P37-25: checkpoint_lsn precedes crc32
    # so it is covered by IEEE CRC32 over bytes [0..56)).
    # magic(Q), version(I), page_size(I), seq(Q), slot_capacity(Q),
    # active_nodes(Q), next_nodeid(Q), checkpoint_lsn(Q), crc32(I), pad(I).
    (
        magic,
        version,
        page_size,
        seq,
        cap,
        active,
        next_nid,
        ckpt_lsn,
        crc,
        _pad,
    ) = struct.unpack_from("<QIIQQQQQII", buf, 0)
    calc_crc = crc32_ieee(buf[:56])
    valid = (magic == NODETABLE_MAGIC) and (version in (1, 2)) and (crc == calc_crc)
    if not valid and magic == NODETABLE_MAGIC and version == 1:
        # Backward compatibility fallback for pre-P37 test fixtures whose crc32
        # sat at offset 48 covering buf[:48].
        _, _, _, _, _, _, _, old_crc, _, old_ckpt = struct.unpack_from(
            "<QIIQQQQIIQ", buf, 0
        )
        old_calc = crc32_ieee(buf[:48])
        if old_crc == old_calc:
            crc, calc_crc, ckpt_lsn, valid = old_crc, old_calc, old_ckpt, True
    return {
        "valid": valid,
        "magic": hex(magic),
        "version": version,
        "page_size": page_size,
        "seq": seq,
        "slot_capacity": cap,
        "active_nodes": active,
        "next_nodeid": next_nid,
        "checkpoint_lsn": ckpt_lsn,
        "stored_crc32": hex(crc),
        "calc_crc32": hex(calc_crc),
    }


def inspect_mmap_node_table(
    data: bytes, find_sub: str = "", limit: int = 64
) -> Dict[str, Any]:
    if len(data) < 64:
        return {"error": "file too small for MmapNodeTable header", "healthy": False}
    hdr_a = _parse_nodetable_header(data[:64])
    hdr_b = (
        _parse_nodetable_header(data[FLAT_HEADER_BYTES : FLAT_HEADER_BYTES + 64])
        if len(data) >= FLAT_HEADER_BYTES + 64
        else {"valid": False, "seq": 0}
    )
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

    chosen = active_hdr if active_hdr else hdr_a
    page_sz = chosen.get("page_size", 4096) or 4096
    hdr_region = align_up(FLAT_DUAL_HEADER_BYTES, page_sz)
    occupied = 0
    corrupt_slots = 0
    entries: List[Dict[str, Any]] = []
    if active_hdr is not None and len(data) >= hdr_region:
        ver = chosen.get("version", 1)
        slot_bytes = NODETABLE_SLOT_BYTES * 2 if ver == 2 else NODETABLE_SLOT_BYTES
        avail_slots = (len(data) - hdr_region) // slot_bytes
        scan_slots = min(avail_slots, chosen["slot_capacity"])
        for i in range(scan_slots):
            off = hdr_region + i * slot_bytes
            if ver == 2:
                best_raw = None
                best_seq = 0
                c_valid = []
                for half in (0, 1):
                    hraw = data[off + half * NODETABLE_SLOT_BYTES : off + (half + 1) * NODETABLE_SLOT_BYTES]
                    stored_crc, slot_seq = struct.unpack_from("<IQ", hraw, 76)
                    if slot_seq == 0:
                        continue
                    c1 = crc32_ieee(hraw[:76])
                    c2 = crc32_ieee(hraw[80:128])
                    calc_crc = (c1 ^ ((c2 * 2654435761) & 0xFFFFFFFF)) & 0xFFFFFFFF
                    if calc_crc == stored_crc:
                        c_valid.append((slot_seq, hraw))
                if len(c_valid) == 2 and c_valid[0][0] == c_valid[1][0]:
                    corrupt_slots += 1
                    continue
                if not c_valid:
                    continue
                c_valid.sort(key=lambda x: x[0], reverse=True)
                raw = c_valid[0][1]
                name_slice = raw[88:128]
            else:
                raw = data[off : off + NODETABLE_SLOT_BYTES]
                name_slice = raw[80:128]
            (
                nodeid,
                parent_id,
                gen,
                size,
                mtime_sec,
                mtime_nsec,
                mode,
                uid,
                gid,
                lookup_cnt,
                open_ref_cnt,
                flags,
                _tier,
                _r8,
                _nlen,
                _nslot,
                stored_crc,
            ) = struct.unpack_from("<QQQQqiIIIIIIBBHII", raw, 0)
            if (flags & FLAT_FLAG_OCCUPIED) == 0:
                continue
            if ver != 2:
                c1 = crc32_ieee(raw[:76])
                c2 = crc32_ieee(raw[80:128])
                calc_slot_crc = (c1 ^ ((c2 * 2654435761) & 0xFFFFFFFF)) & 0xFFFFFFFF
                if calc_slot_crc != stored_crc:
                    corrupt_slots += 1
                    continue
            occupied += 1
            nm = name_slice.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if find_sub and find_sub not in nm:
                continue
            if len(entries) < limit:
                entries.append({
                    "slot": i,
                    "nodeid": nodeid,
                    "parent_nodeid": parent_id,
                    "generation": gen,
                    "size": size,
                    "lookup_cnt": lookup_cnt,
                    "open_ref_cnt": open_ref_cnt,
                    "is_dir": bool(flags & FLAT_FLAG_IS_DIR),
                    "inline_name": nm,
                })

    return {
        "format": "MmapNodeTable",
        "file_bytes": len(data),
        "active_header": active_name,
        "header_a": hdr_a,
        "header_b": hdr_b,
        "magic": chosen["magic"],
        "version": chosen["version"],
        "page_size": page_sz,
        "seq": chosen["seq"],
        "slot_capacity": chosen["slot_capacity"],
        "active_nodes": chosen["active_nodes"],
        "next_nodeid": chosen["next_nodeid"],
        "checkpoint_lsn": chosen.get("checkpoint_lsn", 0),
        "valid_occupied_slots": occupied,
        "corrupt_slots": corrupt_slots,
        "stored_crc32": chosen["stored_crc32"],
        "calc_crc32": chosen["calc_crc32"],
        "healthy": active_hdr is not None and corrupt_slots == 0,
        "entries": entries,
    }


def inspect_bytes(
    data: bytes, find_sub: str = "", limit: int = 64, forced_page_size: int = 0
) -> Dict[str, Any]:
    if len(data) < 8:
        return {"error": "file shorter than 8 bytes", "healthy": False}
    magic = struct.unpack_from("<Q", data, 0)[0]
    magic_b = (
        struct.unpack_from("<Q", data, FLAT_HEADER_BYTES)[0]
        if len(data) >= FLAT_DUAL_HEADER_BYTES
        else 0
    )
    if magic == FLAT_MAGIC or magic_b == FLAT_MAGIC:
        return inspect_flat_table(data, find_sub, limit, forced_page_size)
    if magic == NODETABLE_MAGIC or magic_b == NODETABLE_MAGIC:
        return inspect_mmap_node_table(data, find_sub, limit)
    if magic == PERSIST_MAGIC:
        return inspect_persist_slot_table(data)
    return {"error": f"unrecognized magic: {hex(magic)}", "healthy": False}


def alter_file(
    path: str,
    corrupt_header: str = "",
    corrupt_slot: int = -1,
    set_slot_size: str = "",
    forced_page_size: int = 0,
) -> Dict[str, Any]:
    """P40-1: Deterministic fault-injection helper (`flatmap_tool.py alter`)."""
    with open(path, "rb") as fp:
        raw = bytearray(fp.read())
    report = inspect_bytes(bytes(raw), forced_page_size=forced_page_size)
    fmt = report.get("format", "")
    if fmt not in ("MmapFlatTable", "MmapNodeTable"):
        return {"ok": False, "error": f"alter unsupported for format: {fmt}"}
    mutations: List[str] = []
    if corrupt_header in ("A", "B"):
        off = 0 if corrupt_header == "A" else FLAT_HEADER_BYTES
        if off + 64 > len(raw):
            return {"ok": False, "error": f"header {corrupt_header} out of range"}
        raw[off + 24] ^= 0xFF
        mutations.append(f"corrupt_header:{corrupt_header}")
    hdr_region = report.get("header_region_bytes") or align_up(
        FLAT_DUAL_HEADER_BYTES, report.get("page_size", 4096) or 4096
    )
    # P78 (G71-P2-17): MmapNodeTable v2 uses A/B double-buffered 256 B slot pairs
    # (2 * NODETABLE_SLOT_BYTES), while v1 uses single 128 B slots.
    is_v2_nt = (fmt == "MmapNodeTable" and report.get("version") == 2)
    if fmt == "MmapFlatTable":
        slot_stride = FLAT_SLOT_BYTES
    elif is_v2_nt:
        slot_stride = NODETABLE_SLOT_BYTES * 2
    else:
        slot_stride = NODETABLE_SLOT_BYTES

    def _active_v2_half_offset(slot_base: int) -> int:
        best_half = 0
        best_seq = -1
        for half in (0, 1):
            hoff = slot_base + half * NODETABLE_SLOT_BYTES
            hraw = bytes(raw[hoff : hoff + NODETABLE_SLOT_BYTES])
            stored_crc, slot_seq = struct.unpack_from("<IQ", hraw, 76)
            if slot_seq == 0:
                continue
            c1 = crc32_ieee(hraw[:76])
            c2 = crc32_ieee(hraw[80:128])
            calc_crc = (c1 ^ ((c2 * 2654435761) & 0xFFFFFFFF)) & 0xFFFFFFFF
            if calc_crc == stored_crc and slot_seq > best_seq:
                best_seq = slot_seq
                best_half = half
        return slot_base + best_half * NODETABLE_SLOT_BYTES

    if corrupt_slot >= 0:
        soff = hdr_region + corrupt_slot * slot_stride
        if soff + slot_stride > len(raw):
            return {"ok": False, "error": f"slot {corrupt_slot} out of range"}
        target_off = _active_v2_half_offset(soff) if is_v2_nt else soff
        raw[target_off + 8] ^= 0x5A
        mutations.append(f"corrupt_slot:{corrupt_slot}")
    if set_slot_size:
        parts = set_slot_size.split(":", 1)
        if len(parts) != 2:
            return {"ok": False, "error": "expected <slot>:<size_bytes>"}
        sidx, new_sz = int(parts[0]), int(parts[1])
        soff = hdr_region + sidx * slot_stride
        if soff + slot_stride > len(raw):
            return {"ok": False, "error": f"slot {sidx} out of range"}
        if fmt == "MmapFlatTable":
            struct.pack_into("<Q", raw, soff + 16, new_sz)
            new_crc = flat_slot_crc(bytes(raw[soff : soff + slot_stride]))
            struct.pack_into("<I", raw, soff + 36, new_crc)
        else:
            half_off = _active_v2_half_offset(soff) if is_v2_nt else soff
            struct.pack_into("<Q", raw, half_off + 24, new_sz)
            slot_b = bytes(raw[half_off : half_off + NODETABLE_SLOT_BYTES])
            c1 = crc32_ieee(slot_b[:76])
            c2 = crc32_ieee(slot_b[80:128])
            new_crc = (c1 ^ ((c2 * 2654435761) & 0xFFFFFFFF)) & 0xFFFFFFFF
            struct.pack_into("<I", raw, half_off + 76, new_crc)
        mutations.append(f"set_slot_size:{sidx}={new_sz}")
    with open(path, "wb") as fp:
        fp.write(raw)
    after = inspect_bytes(bytes(raw), forced_page_size=forced_page_size)
    return {"ok": True, "format": fmt, "mutations": mutations, "after": after}


def main() -> int:
    # Support `flatmap_tool.py alter <path> ...` fault-injection subcommand while
    # keeping legacy `flatmap_tool.py <path> [--json] ...` 100% compatible.
    if len(sys.argv) >= 2 and sys.argv[1] == "alter":
        aap = argparse.ArgumentParser(description="Inject controlled faults into ossfs2 flatmap/nodetable files")
        aap.add_argument("path", help="Target binary state file")
        aap.add_argument("--corrupt-header", choices=["", "A", "B"], default="",
                         help="Flip bits in SuperHeader A or B to test dual-header failover")
        aap.add_argument("--corrupt-slot", type=int, default=-1,
                         help="Flip payload bits in slot index to trigger CRC mismatch")
        aap.add_argument("--set-size", default="",
                         help="Rewrite slot size with recomputed CRC (<slot>:<bytes>)")
        aap.add_argument("--page-size", default="auto", help="Override page size alignment")
        aap.add_argument("--json", action="store_true", help="Emit JSON output")
        aargs = aap.parse_args(sys.argv[2:])
        forced_ps = 0 if aargs.page_size == "auto" else int(aargs.page_size)
        res = alter_file(
            aargs.path,
            corrupt_header=aargs.corrupt_header,
            corrupt_slot=aargs.corrupt_slot,
            set_slot_size=aargs.set_size,
            forced_page_size=forced_ps,
        )
        if aargs.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"alter ok={res.get('ok')} mutations={res.get('mutations')}")
        return 0 if res.get("ok") else 2

    ap = argparse.ArgumentParser(description="Inspect & verify ossfs2 mmap flatmap state files")
    ap.add_argument("path", help="Path to MmapFlatTable / MmapPersistSlotTable / MmapNodeTable file")
    ap.add_argument("--json", action="store_true", help="Emit JSON summary")
    ap.add_argument("--dump", action="store_true", help="Dump matching slot entries")
    ap.add_argument("--find", default="", help="Filter entries whose name contains substring")
    ap.add_argument("--limit", type=int, default=64, help="Max entries to display (default 64)")
    ap.add_argument(
        "--page-size",
        default="auto",
        help="Override page size alignment (auto, 4096, 16384, 65536)",
    )
    args = ap.parse_args()

    if not os.path.isfile(args.path):
        print(f"ERROR: file not found: {args.path}", file=sys.stderr)
        return 1

    forced_ps = 0
    if args.page_size != "auto":
        try:
            forced_ps = int(args.page_size)
        except ValueError:
            print(f"ERROR: invalid --page-size: {args.page_size}", file=sys.stderr)
            return 2

    with open(args.path, "rb") as fp:
        data = fp.read()

    report = inspect_bytes(data, args.find, args.limit, forced_ps)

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
        print(
            f"  healthy={report.get('healthy')} "
            f"header_region={report.get('header_region_bytes', 'N/A')} "
            f"active_header={report.get('active_header', 'N/A')}"
        )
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

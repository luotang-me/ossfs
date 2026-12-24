#!/usr/bin/env python3
"""P48-2b: Offline WAL, P43 A/B persistence, and dirty staging recovery CLI.

Pure Python 3 stdlib (zero external dependencies). Matches exact on-disk binary
layouts from:
  - src/common/oplog_persist_engine.h  (GlobalMetaStore OSGMETA1, OpLogStore OSOPLOG1)
  - src/common/persisted_dir_cursor.h  (PersistedDirCursorStore OSDIRCUR / OSDC)
  - src/fs/mmap_node_table.h           (MmapNodeTable v2 OSNDTBL1 + JournalLog NJWL WAL)
  - src/fs/disk_cache.h                (Framed DiskCachePageHeader ODCP)
  - Dirty staging files / directories  (*.staging, *.part, *.chunk + optional .meta.json)

Subcommands:
  inspect <path> [--json] [--limit N] [--strict]
  verify  <path> [--json] [--strict]
  export  <staging_file_or_dir> --out <dest> [--force] [--json]
  abandon <path> --confirm-abandon --confirm-token <sha256_prefix_8>
          [--quarantine-dir <dir>] [--json]
"""

import argparse
import datetime
import hashlib
import hmac
import json
import os
import shutil
import stat
import struct
import sys
import zlib
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Magic & layout constants (exact match to C++ headers)
# ---------------------------------------------------------------------------

GLOBAL_META_MAGIC = 0x4F53474D45544131  # "OSGMETA1" (LE u64)
GLOBAL_META_VERSION = 1
GLOBAL_META_SLOT_BYTES = 4096
GLOBAL_META_FILE_BYTES = GLOBAL_META_SLOT_BYTES * 2
GLOBAL_META_PAYLOAD_BYTES = 48

OPLOG_TABLE_MAGIC = 0x4F534F504C4F4731  # "OSOPLOG1" (LE u64)
OPLOG_VERSION = 1
OPLOG_HEADER_BYTES = 4096
OPLOG_RECORD_BYTES = 256
OPLOG_SLOT_BYTES = 512
OPLOG_RECORD_HEADER_BYTES = 56
OPLOG_MAX_PAYLOAD = OPLOG_RECORD_BYTES - OPLOG_RECORD_HEADER_BYTES  # 200
OPLOG_STATUS_NAMES = {0: "FREE", 1: "READY", 2: "DONE", 3: "ABORTED"}

DIR_CURSOR_FILE_MAGIC = 0x4F53444952435552  # "OSDIRCUR" (LE u64)
DIR_CURSOR_COPY_MAGIC = 0x4F534443  # "OSDC" (LE u32)
DIR_CURSOR_HEADER_VERSION = 1
DIR_CURSOR_HEADER_BYTES = 4096
DIR_CURSOR_COPY_BYTES = 320
DIR_CURSOR_SLOT_BYTES = DIR_CURSOR_COPY_BYTES * 2
DIR_CURSOR_MAX_MARKER = 255

NODETABLE_MAGIC = 0x4F534E4454424C31  # "OSNDTBL1" (LE u64)
NODETABLE_EXT_MAGIC = 0x4E544558  # "NTEX" (LE u32)
NODETABLE_HEADER_SLOT_BYTES = 4096
NODETABLE_DUAL_HEADER_BYTES = 8192
NODETABLE_SLOT_HALF_BYTES = 128
NODETABLE_SLOT_AB_BYTES = 256
NODETABLE_FLAG_OCCUPIED = 1 << 0
NODETABLE_FLAG_IS_DIR = 1 << 1
NODETABLE_FLAG_UNLINKED = 1 << 2
NODETABLE_FLAG_IS_SYMLINK = 1 << 3

WAL_MAGIC = 0x4E4A574C  # "NJWL" (LE u32)
WAL_RECORD_FMT = "<IBBHQQQQQqiIIBBBBQIiIIII"
WAL_RECORD_BYTES = struct.calcsize(WAL_RECORD_FMT)  # 104 bytes
assert WAL_RECORD_BYTES == 104, f"unexpected WAL record size: {WAL_RECORD_BYTES}"
WAL_OP_NAMES = {
    1: "UpsertNode",
    2: "RemoveNode",
    3: "UpdateRefs",
    4: "FuseDone",
    5: "Checkpoint",
    6: "FuseReady",
    7: "LongName",
}

DISKCACHE_PAGE_MAGIC = 0x4F444350  # "ODCP" (LE u32)
DISKCACHE_PAGE_HDR_FMT = "<IIIII"
DISKCACHE_PAGE_HDR_BYTES = struct.calcsize(DISKCACHE_PAGE_HDR_FMT)  # 20 bytes

STAGING_EXTENSIONS = (".staging", ".chunk", ".part", ".dirty")
SIDECAR_SUFFIXES = (".meta.json", ".staging.json")


# ---------------------------------------------------------------------------
# Checksums (CRC32C Castagnoli 0x82F63B78 & CRC32 IEEE 0xEDB88320)
# ---------------------------------------------------------------------------


def _build_crc32c_table() -> Tuple[int, ...]:
    table: List[int] = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (0x82F63B78 ^ (c >> 1)) if (c & 1) else (c >> 1)
        table.append(c)
    return tuple(table)


_CRC32C_TABLE = _build_crc32c_table()


def crc32c(data: bytes, seed: int = 0) -> int:
    """CRC32C (Castagnoli, polynomial 0x82F63B78) matching oplog_le::crc32c_sw."""
    crc = (~seed) & 0xFFFFFFFF
    tab = _CRC32C_TABLE
    for b in data:
        crc = tab[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return (~crc) & 0xFFFFFFFF


def crc32_ieee(data: bytes) -> int:
    """CRC32 IEEE 802.3 matching p32_crc::crc32_ieee."""
    return zlib.crc32(data) & 0xFFFFFFFF


def align_up(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return ((value + alignment - 1) // alignment) * alignment


def _is_all_zero(buf: bytes) -> bool:
    return not any(buf)


def _sha256_file(path: str) -> Tuple[str, int, int]:
    """Stream SHA-256, CRC32C, and byte length of a regular file (O_NOFOLLOW)."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    h = hashlib.sha256()
    crc_acc = 0
    total = 0
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {path}")
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            crc_acc = crc32c(chunk, crc_acc)
            total += len(chunk)
    finally:
        os.close(fd)
    return h.hexdigest(), crc_acc, total


def _read_regular_file_bytes(path: str) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {path}")
        chunks: List[bytes] = []
        while True:
            blk = os.read(fd, 1024 * 1024)
            if not blk:
                break
            chunks.append(blk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _has_parent_traversal(path: str) -> bool:
    norm_parts = path.replace("\\", "/").split("/")
    return ".." in norm_parts


def _check_no_symlink_components(base_dir: str, rel_path: str) -> None:
    cur = base_dir
    for part in rel_path.split(os.sep):
        if not part or part == ".":
            continue
        if part == "..":
            raise ValueError(f"path traversal '..' rejected: {rel_path}")
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            raise ValueError(f"symlink rejected: {cur}")


# ---------------------------------------------------------------------------
# Format 1: GlobalMetaStore (OSGMETA1)
# ---------------------------------------------------------------------------


def _decode_global_meta_copy(slot_buf: bytes) -> Dict[str, Any]:
    if len(slot_buf) < GLOBAL_META_PAYLOAD_BYTES:
        return {"valid": False, "all_zero": _is_all_zero(slot_buf), "reason": "truncated"}
    all_zero = _is_all_zero(slot_buf)
    magic, version, stored_crc, seq, mount_id, epoch, max_nodeid = struct.unpack_from(
        "<QIIQQQQ", slot_buf, 0
    )
    crc_input = slot_buf[0:12] + b"\x00\x00\x00\x00" + slot_buf[16:48]
    calc_crc = crc32c(crc_input)
    valid = (
        magic == GLOBAL_META_MAGIC
        and version == GLOBAL_META_VERSION
        and calc_crc == stored_crc
        and seq > 0
    )
    reason = "ok"
    if not valid:
        if all_zero:
            reason = "empty_zero"
        elif magic != GLOBAL_META_MAGIC:
            reason = "bad_magic"
        elif version != GLOBAL_META_VERSION:
            reason = "bad_version"
        elif calc_crc != stored_crc:
            reason = "crc32c_mismatch"
        elif seq == 0:
            reason = "zero_seq"
    return {
        "valid": valid,
        "all_zero": all_zero,
        "reason": reason,
        "magic": hex(magic),
        "version": version,
        "seq": seq,
        "mount_id": mount_id,
        "epoch": epoch,
        "max_nodeid": max_nodeid,
        "stored_crc32c": hex(stored_crc),
        "calc_crc32c": hex(calc_crc),
    }


def inspect_global_meta(data: bytes, strict: bool = False) -> Dict[str, Any]:
    if len(data) < GLOBAL_META_FILE_BYTES:
        return {
            "format": "GlobalMetaStore",
            "magic": "OSGMETA1",
            "file_bytes": len(data),
            "healthy": False,
            "dual_corruptions": 1,
            "error": f"file too small for A/B GlobalMetaStore ({len(data)} < {GLOBAL_META_FILE_BYTES})",
        }
    copy_a = _decode_global_meta_copy(data[0:GLOBAL_META_SLOT_BYTES])
    copy_b = _decode_global_meta_copy(
        data[GLOBAL_META_SLOT_BYTES : GLOBAL_META_FILE_BYTES]
    )
    va = copy_a["valid"]
    vb = copy_b["valid"]

    dual_corruptions = 0
    equal_seq = False
    single_copy_corrupt = False
    active_name: Optional[str] = None
    chosen: Optional[Dict[str, Any]] = None
    error = ""

    if not va and not vb:
        dual_corruptions = 1
        error = "dual-copy corruption: both GlobalMetaStore A and B copies are invalid"
    elif va and vb and copy_a["seq"] == copy_b["seq"]:
        dual_corruptions = 1
        equal_seq = True
        error = f"equal-seq A/B corruption (seq={copy_a['seq']})"
    else:
        if va and (not vb or copy_a["seq"] > copy_b["seq"]):
            active_name = "A"
            chosen = copy_a
            if not vb and not copy_b["all_zero"]:
                single_copy_corrupt = True
        else:
            active_name = "B"
            chosen = copy_b
            if not va and not copy_a["all_zero"]:
                single_copy_corrupt = True

    healthy = (
        chosen is not None
        and dual_corruptions == 0
        and (not strict or not single_copy_corrupt)
    )
    report: Dict[str, Any] = {
        "format": "GlobalMetaStore",
        "magic": "OSGMETA1",
        "file_bytes": len(data),
        "active_copy": active_name,
        "seq": chosen["seq"] if chosen else 0,
        "mount_id": chosen["mount_id"] if chosen else 0,
        "epoch": chosen["epoch"] if chosen else 0,
        "max_nodeid": chosen["max_nodeid"] if chosen else 0,
        "copy_a": copy_a,
        "copy_b": copy_b,
        "dual_corruptions": dual_corruptions,
        "equal_seq_corruption": equal_seq,
        "single_copy_corrupt": single_copy_corrupt,
        "healthy": healthy,
    }
    if error:
        report["error"] = error
    return report


# ---------------------------------------------------------------------------
# Format 2: OpLogStore (OSOPLOG1)
# ---------------------------------------------------------------------------


def _decode_oplog_record(copy: bytes) -> Tuple[bool, Dict[str, Any]]:
    if len(copy) < OPLOG_RECORD_BYTES:
        return False, {"reason": "truncated"}
    (
        ver,
        raw_status,
        opcode,
        slot_id,
        result_err,
        unique,
        epoch,
        seq,
        plen,
        stored_crc,
        _reserved,
    ) = struct.unpack_from("<HHIiiQQQIIQ", copy, 0)
    if ver != OPLOG_VERSION or raw_status > 3 or plen > OPLOG_MAX_PAYLOAD:
        return False, {"reason": "invalid_fields"}
    crc_input = copy[0:44] + b"\x00\x00\x00\x00" + copy[48:OPLOG_RECORD_BYTES]
    calc_crc = crc32c(crc_input)
    if calc_crc != stored_crc or seq == 0:
        return False, {
            "reason": "crc32c_mismatch" if calc_crc != stored_crc else "zero_seq",
            "stored_crc32c": hex(stored_crc),
            "calc_crc32c": hex(calc_crc),
        }
    return True, {
        "version": ver,
        "status": raw_status,
        "status_name": OPLOG_STATUS_NAMES.get(raw_status, str(raw_status)),
        "opcode": opcode,
        "slot_id": slot_id,
        "result_err": result_err,
        "unique": unique,
        "epoch": epoch,
        "seq": seq,
        "payload_len": plen,
    }


def inspect_oplog_table(
    data: bytes, limit: int = 64, strict: bool = False
) -> Dict[str, Any]:
    if len(data) < OPLOG_HEADER_BYTES:
        return {
            "format": "OpLogStore",
            "magic": "OSOPLOG1",
            "file_bytes": len(data),
            "header_valid": False,
            "healthy": False,
            "dual_corruptions": 1,
            "error": f"file too small for OpLogStore header ({len(data)} < {OPLOG_HEADER_BYTES})",
        }
    magic, ver, slot_sz, stored_crc, mount_id, capacity = struct.unpack_from(
        "<QHHIQQ", data, 0
    )
    calc_crc = crc32c(data[0:12] + b"\x00\x00\x00\x00" + data[16:32])
    header_valid = (
        magic == OPLOG_TABLE_MAGIC
        and ver == OPLOG_VERSION
        and slot_sz == OPLOG_SLOT_BYTES
        and calc_crc == stored_crc
        and capacity > 0
    )
    if not header_valid:
        return {
            "format": "OpLogStore",
            "magic": hex(magic),
            "version": ver,
            "slot_size": slot_sz,
            "mount_id": mount_id,
            "capacity": capacity,
            "stored_crc32c": hex(stored_crc),
            "calc_crc32c": hex(calc_crc),
            "file_bytes": len(data),
            "header_valid": False,
            "dual_corruptions": 0,
            "healthy": False,
            "error": "OpLogStore table header invalid or CRC32C mismatch",
        }

    required_bytes = OPLOG_HEADER_BYTES + capacity * OPLOG_SLOT_BYTES
    truncated = len(data) < required_bytes
    avail_slots = min(capacity, max(0, (len(data) - OPLOG_HEADER_BYTES) // OPLOG_SLOT_BYTES))

    empty_slots = 0
    dual_corruptions = 0
    single_copy_torn_slots = 0
    duplicate_keys = 0
    status_counts = {"FREE": 0, "READY": 0, "DONE": 0, "ABORTED": 0}
    seen_keys = set()
    corrupt_details: List[Dict[str, Any]] = []
    entries: List[Dict[str, Any]] = []

    for idx in range(avail_slots):
        base = OPLOG_HEADER_BYTES + idx * OPLOG_SLOT_BYTES
        copy_a = data[base : base + OPLOG_RECORD_BYTES]
        copy_b = data[base + OPLOG_RECORD_BYTES : base + OPLOG_SLOT_BYTES]
        va, ra = _decode_oplog_record(copy_a)
        vb, rb = _decode_oplog_record(copy_b)

        if not va and not vb:
            if not _is_all_zero(copy_a) or not _is_all_zero(copy_b):
                dual_corruptions += 1
                if len(corrupt_details) < limit:
                    corrupt_details.append({"slot": idx, "reason": "non_zero_dual_corrupt"})
            else:
                empty_slots += 1
            continue

        if va and vb and ra["seq"] == rb["seq"]:
            dual_corruptions += 1
            if len(corrupt_details) < limit:
                corrupt_details.append(
                    {"slot": idx, "reason": "equal_seq", "seq": ra["seq"]}
                )
            continue

        if va and (not vb or ra["seq"] > rb["seq"]):
            winner, active_copy = ra, "A"
            if not vb and not _is_all_zero(copy_b):
                single_copy_torn_slots += 1
        else:
            winner, active_copy = rb, "B"
            if not va and not _is_all_zero(copy_a):
                single_copy_torn_slots += 1

        st_name = winner["status_name"]
        status_counts[st_name] = status_counts.get(st_name, 0) + 1
        if winner["status"] in (1, 2):  # READY or DONE
            key = (winner["slot_id"], winner["unique"])
            if key in seen_keys:
                duplicate_keys += 1
                if len(corrupt_details) < limit:
                    corrupt_details.append(
                        {"slot": idx, "reason": "duplicate_key", "key": list(key)}
                    )
            else:
                seen_keys.add(key)
            if len(entries) < limit:
                item = dict(winner)
                item["slot"] = idx
                item["active_copy"] = active_copy
                entries.append(item)

    healthy = (
        header_valid
        and not truncated
        and dual_corruptions == 0
        and duplicate_keys == 0
        and (not strict or single_copy_torn_slots == 0)
    )
    report: Dict[str, Any] = {
        "format": "OpLogStore",
        "magic": "OSOPLOG1",
        "version": ver,
        "slot_size": slot_sz,
        "mount_id": mount_id,
        "capacity": capacity,
        "scanned_slots": avail_slots,
        "file_bytes": len(data),
        "required_bytes": required_bytes,
        "truncated": truncated,
        "header_valid": header_valid,
        "empty_slots": empty_slots,
        "active_entries": len(seen_keys),
        "status_counts": status_counts,
        "dual_corruptions": dual_corruptions,
        "duplicate_keys": duplicate_keys,
        "single_copy_torn_slots": single_copy_torn_slots,
        "corrupt_details": corrupt_details,
        "entries": entries,
        "healthy": healthy,
    }
    if truncated:
        report["error"] = f"truncated OpLogStore ({len(data)} < {required_bytes})"
    elif dual_corruptions > 0 or duplicate_keys > 0:
        report["error"] = (
            f"OpLogStore corruption: dual_corruptions={dual_corruptions}, "
            f"duplicate_keys={duplicate_keys}"
        )
    return report


# ---------------------------------------------------------------------------
# Format 3: PersistedDirCursorStore (OSDIRCUR / OSDC)
# ---------------------------------------------------------------------------


def _decode_dir_cursor_copy(copy: bytes) -> Tuple[bool, Dict[str, Any]]:
    if len(copy) < DIR_CURSOR_COPY_BYTES:
        return False, {"reason": "truncated"}
    (
        cmagic,
        flags,
        seq,
        fh,
        dir_nodeid,
        offset,
        marker_len,
        stored_crc,
    ) = struct.unpack_from("<IIQQQQII", copy, 0)
    if cmagic != DIR_CURSOR_COPY_MAGIC or marker_len > DIR_CURSOR_MAX_MARKER:
        return False, {"reason": "bad_magic_or_len"}
    crc_input = copy[0:44] + b"\x00\x00\x00\x00" + copy[48:DIR_CURSOR_COPY_BYTES]
    calc_crc = crc32c(crc_input)
    if calc_crc != stored_crc or seq == 0:
        return False, {
            "reason": "crc32c_mismatch" if calc_crc != stored_crc else "zero_seq",
            "stored_crc32c": hex(stored_crc),
            "calc_crc32c": hex(calc_crc),
        }
    marker = copy[64 : 64 + marker_len].decode("utf-8", errors="replace")
    return True, {
        "occupied": bool(flags & 1),
        "is_eof": bool(flags & 2),
        "seq": seq,
        "fh": fh,
        "dir_nodeid": dir_nodeid,
        "offset": offset,
        "marker_len": marker_len,
        "last_marker_name": marker,
    }


def inspect_dir_cursor_store(
    data: bytes, limit: int = 64, strict: bool = False
) -> Dict[str, Any]:
    if len(data) < DIR_CURSOR_HEADER_BYTES:
        return {
            "format": "PersistedDirCursorStore",
            "magic": "OSDIRCUR",
            "file_bytes": len(data),
            "header_valid": False,
            "dual_corruptions": 1,
            "healthy": False,
            "error": f"file too small for PersistedDirCursorStore ({len(data)} < {DIR_CURSOR_HEADER_BYTES})",
        }
    magic, capacity, hdr_ver, stored_crc = struct.unpack_from("<QQII", data, 0)
    calc_crc = crc32c(data[0:20])
    if hdr_ver == DIR_CURSOR_HEADER_VERSION:
        header_valid = (
            magic == DIR_CURSOR_FILE_MAGIC and capacity > 0 and calc_crc == stored_crc
        )
    elif hdr_ver == 0 and stored_crc == 0:
        header_valid = magic == DIR_CURSOR_FILE_MAGIC and capacity > 0
    else:
        header_valid = False

    if not header_valid:
        return {
            "format": "PersistedDirCursorStore",
            "magic": hex(magic),
            "header_version": hdr_ver,
            "capacity": capacity,
            "stored_crc32c": hex(stored_crc),
            "calc_crc32c": hex(calc_crc),
            "file_bytes": len(data),
            "header_valid": False,
            "dual_corruptions": 0,
            "healthy": False,
            "error": "PersistedDirCursorStore header invalid or CRC32C mismatch",
        }

    required_bytes = DIR_CURSOR_HEADER_BYTES + capacity * DIR_CURSOR_SLOT_BYTES
    truncated = len(data) < required_bytes
    avail_slots = min(
        capacity,
        max(0, (len(data) - DIR_CURSOR_HEADER_BYTES) // DIR_CURSOR_SLOT_BYTES),
    )

    empty_slots = 0
    occupied_slots = 0
    tombstone_slots = 0
    dual_corruptions = 0
    single_copy_torn_slots = 0
    duplicate_fhs = 0
    seen_fhs = set()
    corrupt_details: List[Dict[str, Any]] = []
    entries: List[Dict[str, Any]] = []

    for idx in range(avail_slots):
        base = DIR_CURSOR_HEADER_BYTES + idx * DIR_CURSOR_SLOT_BYTES
        copy_a = data[base : base + DIR_CURSOR_COPY_BYTES]
        copy_b = data[base + DIR_CURSOR_COPY_BYTES : base + DIR_CURSOR_SLOT_BYTES]
        va, ra = _decode_dir_cursor_copy(copy_a)
        vb, rb = _decode_dir_cursor_copy(copy_b)

        if not va and not vb:
            if not _is_all_zero(copy_a) or not _is_all_zero(copy_b):
                dual_corruptions += 1
                if len(corrupt_details) < limit:
                    corrupt_details.append({"slot": idx, "reason": "non_zero_dual_corrupt"})
            else:
                empty_slots += 1
            continue

        if va and vb and ra["seq"] == rb["seq"]:
            dual_corruptions += 1
            if len(corrupt_details) < limit:
                corrupt_details.append(
                    {"slot": idx, "reason": "equal_seq", "seq": ra["seq"]}
                )
            continue

        if va and (not vb or ra["seq"] > rb["seq"]):
            winner, active_copy = ra, "A"
            if not vb and not _is_all_zero(copy_b):
                single_copy_torn_slots += 1
        else:
            winner, active_copy = rb, "B"
            if not va and not _is_all_zero(copy_a):
                single_copy_torn_slots += 1

        if winner["occupied"]:
            occupied_slots += 1
            if winner["fh"] in seen_fhs:
                duplicate_fhs += 1
                if len(corrupt_details) < limit:
                    corrupt_details.append(
                        {"slot": idx, "reason": "duplicate_fh", "fh": winner["fh"]}
                    )
            else:
                seen_fhs.add(winner["fh"])
            if len(entries) < limit:
                item = dict(winner)
                item["slot"] = idx
                item["active_copy"] = active_copy
                entries.append(item)
        else:
            tombstone_slots += 1

    healthy = (
        header_valid
        and not truncated
        and dual_corruptions == 0
        and duplicate_fhs == 0
        and (not strict or single_copy_torn_slots == 0)
    )
    report: Dict[str, Any] = {
        "format": "PersistedDirCursorStore",
        "magic": "OSDIRCUR",
        "header_version": hdr_ver,
        "capacity": capacity,
        "scanned_slots": avail_slots,
        "file_bytes": len(data),
        "required_bytes": required_bytes,
        "truncated": truncated,
        "header_valid": header_valid,
        "empty_slots": empty_slots,
        "occupied_slots": occupied_slots,
        "tombstone_slots": tombstone_slots,
        "dual_corruptions": dual_corruptions,
        "duplicate_fhs": duplicate_fhs,
        "single_copy_torn_slots": single_copy_torn_slots,
        "corrupt_details": corrupt_details,
        "entries": entries,
        "healthy": healthy,
    }
    if truncated:
        report["error"] = f"truncated PersistedDirCursorStore ({len(data)} < {required_bytes})"
    elif dual_corruptions > 0 or duplicate_fhs > 0:
        report["error"] = (
            f"PersistedDirCursorStore corruption: dual_corruptions={dual_corruptions}, "
            f"duplicate_fhs={duplicate_fhs}"
        )
    return report


# ---------------------------------------------------------------------------
# Format 4: MmapNodeTable v2 (OSNDTBL1)
# ---------------------------------------------------------------------------


def _parse_nodetable_superheader(page: bytes) -> Dict[str, Any]:
    if len(page) < 64:
        return {"valid": False, "seq": 0, "reason": "truncated"}
    (
        magic,
        version,
        page_size,
        seq,
        cap,
        active,
        next_nid,
        ckpt_lsn,
        stored_crc,
        _pad,
    ) = struct.unpack_from("<QIIQQQQQII", page, 0)
    calc_crc = crc32_ieee(page[:56])
    valid = magic == NODETABLE_MAGIC and version in (1, 2) and stored_crc == calc_crc
    ext_reserved_va = 0
    if len(page) >= 88:
        emagic, ever, rva, ecrc, _epad = struct.unpack_from("<IIQII", page, 64)
        if emagic == NODETABLE_EXT_MAGIC and ever == 1 and ecrc == crc32_ieee(page[64:80]):
            ext_reserved_va = rva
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
        "reserved_va_bytes": ext_reserved_va,
        "stored_crc32": hex(stored_crc),
        "calc_crc32": hex(calc_crc),
    }


def _decode_nodetable_slot_half(half: bytes) -> Tuple[bool, Dict[str, Any]]:
    if len(half) < NODETABLE_SLOT_HALF_BYTES:
        return False, {}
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
        name_len,
        _nslot,
        stored_crc,
        slot_seq,
    ) = struct.unpack_from("<QQQQqiIIIIIIBBHIIQ", half, 0)
    if slot_seq == 0:
        return False, {}
    c1 = crc32_ieee(half[:76])
    c2 = crc32_ieee(half[80:128])
    calc_crc = (c1 ^ ((c2 * 2654435761) & 0xFFFFFFFF)) & 0xFFFFFFFF
    if calc_crc != stored_crc:
        return False, {}
    inline_name = half[88:128].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    return True, {
        "nodeid": nodeid,
        "parent_nodeid": parent_id,
        "generation": gen,
        "size": size,
        "mtime_sec": mtime_sec,
        "mtime_nsec": mtime_nsec,
        "mode": oct(mode),
        "uid": uid,
        "gid": gid,
        "lookup_cnt": lookup_cnt,
        "open_ref_cnt": open_ref_cnt,
        "flags": flags,
        "occupied": bool(flags & NODETABLE_FLAG_OCCUPIED),
        "is_dir": bool(flags & NODETABLE_FLAG_IS_DIR),
        "unlinked": bool(flags & NODETABLE_FLAG_UNLINKED),
        "is_symlink": bool(flags & NODETABLE_FLAG_IS_SYMLINK),
        "name_len": name_len,
        "slot_seq": slot_seq,
        "inline_name": inline_name,
    }


def inspect_nodetable_v2(
    data: bytes, limit: int = 64, strict: bool = False
) -> Dict[str, Any]:
    if len(data) < NODETABLE_DUAL_HEADER_BYTES:
        return {
            "format": "MmapNodeTable",
            "magic": "OSNDTBL1",
            "file_bytes": len(data),
            "healthy": False,
            "dual_corruptions": 1,
            "error": f"file too small for dual SuperHeader ({len(data)} < {NODETABLE_DUAL_HEADER_BYTES})",
        }
    hdr_a = _parse_nodetable_superheader(data[0:NODETABLE_HEADER_SLOT_BYTES])
    hdr_b = _parse_nodetable_superheader(
        data[NODETABLE_HEADER_SLOT_BYTES:NODETABLE_DUAL_HEADER_BYTES]
    )
    active_hdr: Optional[Dict[str, Any]] = None
    active_name: Optional[str] = None
    if hdr_a["valid"] and hdr_b["valid"]:
        if hdr_a["seq"] >= hdr_b["seq"]:
            active_hdr, active_name = hdr_a, "A"
        else:
            active_hdr, active_name = hdr_b, "B"
    elif hdr_a["valid"]:
        active_hdr, active_name = hdr_a, "A"
    elif hdr_b["valid"]:
        active_hdr, active_name = hdr_b, "B"

    if active_hdr is None:
        return {
            "format": "MmapNodeTable",
            "magic": "OSNDTBL1",
            "file_bytes": len(data),
            "active_header": None,
            "header_a": hdr_a,
            "header_b": hdr_b,
            "dual_corruptions": 1,
            "healthy": False,
            "error": "both MmapNodeTable SuperHeaders A and B are invalid",
        }

    version = active_hdr["version"]
    page_sz = active_hdr["page_size"] or 4096
    hdr_region = align_up(NODETABLE_DUAL_HEADER_BYTES, page_sz)
    slot_stride = NODETABLE_SLOT_AB_BYTES if version == 2 else NODETABLE_SLOT_HALF_BYTES
    avail_slots = max(0, (len(data) - hdr_region) // slot_stride)
    scan_slots = min(avail_slots, active_hdr["slot_capacity"])

    occupied_slots = 0
    empty_slots = 0
    dual_corruptions = 0
    single_copy_torn_slots = 0
    duplicate_nodeids = 0
    seen_nodeids = set()
    corrupt_details: List[Dict[str, Any]] = []
    entries: List[Dict[str, Any]] = []

    for idx in range(scan_slots):
        off = hdr_region + idx * slot_stride
        if version == 2:
            ha = data[off : off + NODETABLE_SLOT_HALF_BYTES]
            hb = data[off + NODETABLE_SLOT_HALF_BYTES : off + NODETABLE_SLOT_AB_BYTES]
            va, ra = _decode_nodetable_slot_half(ha)
            vb, rb = _decode_nodetable_slot_half(hb)
            if not va and not vb:
                if not _is_all_zero(ha) or not _is_all_zero(hb):
                    dual_corruptions += 1
                    if len(corrupt_details) < limit:
                        corrupt_details.append({"slot": idx, "reason": "non_zero_dual_corrupt"})
                else:
                    empty_slots += 1
                continue
            if va and vb and ra["slot_seq"] == rb["slot_seq"]:
                dual_corruptions += 1
                if len(corrupt_details) < limit:
                    corrupt_details.append(
                        {"slot": idx, "reason": "equal_seq", "slot_seq": ra["slot_seq"]}
                    )
                continue
            if va and (not vb or ra["slot_seq"] > rb["slot_seq"]):
                winner, copy_tag = ra, "A"
                if not vb and not _is_all_zero(hb):
                    single_copy_torn_slots += 1
            else:
                winner, copy_tag = rb, "B"
                if not va and not _is_all_zero(ha):
                    single_copy_torn_slots += 1
            if winner["occupied"]:
                occupied_slots += 1
                if winner["nodeid"] in seen_nodeids:
                    duplicate_nodeids += 1
                else:
                    seen_nodeids.add(winner["nodeid"])
                if len(entries) < limit:
                    item = dict(winner)
                    item["slot"] = idx
                    item["active_copy"] = copy_tag
                    entries.append(item)
            else:
                empty_slots += 1
        else:
            raw = data[off : off + NODETABLE_SLOT_HALF_BYTES]
            if _is_all_zero(raw):
                empty_slots += 1
                continue
            flags = struct.unpack_from("<I", raw, 64)[0]
            if (flags & NODETABLE_FLAG_OCCUPIED) == 0:
                empty_slots += 1
                continue
            stored_crc = struct.unpack_from("<I", raw, 76)[0]
            c1 = crc32_ieee(raw[:76])
            c2 = crc32_ieee(raw[80:128])
            if ((c1 ^ ((c2 * 2654435761) & 0xFFFFFFFF)) & 0xFFFFFFFF) != stored_crc:
                dual_corruptions += 1
                continue
            occupied_slots += 1

    healthy = (
        dual_corruptions == 0
        and duplicate_nodeids == 0
        and (not strict or single_copy_torn_slots == 0)
    )
    return {
        "format": "MmapNodeTable",
        "magic": "OSNDTBL1",
        "version": version,
        "file_bytes": len(data),
        "header_region_bytes": hdr_region,
        "active_header": active_name,
        "header_a": hdr_a,
        "header_b": hdr_b,
        "seq": active_hdr["seq"],
        "slot_capacity": active_hdr["slot_capacity"],
        "active_nodes": active_hdr["active_nodes"],
        "next_nodeid": active_hdr["next_nodeid"],
        "checkpoint_lsn": active_hdr["checkpoint_lsn"],
        "reserved_va_bytes": active_hdr["reserved_va_bytes"],
        "scanned_slots": scan_slots,
        "occupied_slots": occupied_slots,
        "empty_slots": empty_slots,
        "dual_corruptions": dual_corruptions,
        "duplicate_nodeids": duplicate_nodeids,
        "single_copy_torn_slots": single_copy_torn_slots,
        "corrupt_details": corrupt_details,
        "entries": entries,
        "healthy": healthy,
    }


# ---------------------------------------------------------------------------
# Format 5: MmapNodeTable WAL (nodes.wal, NJWL)
# ---------------------------------------------------------------------------


def inspect_nodetable_wal(data: bytes, limit: int = 64) -> Dict[str, Any]:
    pos = 0
    total_len = len(data)
    valid_records = 0
    corrupt_records = 0
    torn_tail_bytes = 0
    max_lsn = 0
    op_counts: Dict[str, int] = {}
    records: List[Dict[str, Any]] = []
    error = ""

    while pos < total_len:
        if total_len - pos < WAL_RECORD_BYTES:
            corrupt_records += 1
            torn_tail_bytes = total_len - pos
            error = f"truncated WAL record at offset {pos} ({torn_tail_bytes} trailing bytes)"
            break
        raw_hdr = data[pos : pos + WAL_RECORD_BYTES]
        fields = struct.unpack_from(WAL_RECORD_FMT, raw_hdr, 0)
        (
            magic,
            op,
            is_dir,
            name_len,
            lsn,
            nodeid,
            parent_nodeid,
            generation,
            size,
            mtime_sec,
            mtime_nsec,
            uid,
            gid,
            unlinked,
            oplog_state,
            is_symlink,
            _rpad,
            fuse_unique,
            fuse_opcode,
            fuse_err,
            lookup_cnt,
            open_ref_cnt,
            mode,
            stored_crc,
        ) = fields
        if magic != WAL_MAGIC:
            corrupt_records += 1
            torn_tail_bytes = total_len - pos
            error = f"bad WAL magic {hex(magic)} at offset {pos}"
            break
        rec_end = pos + WAL_RECORD_BYTES + name_len
        if rec_end > total_len:
            corrupt_records += 1
            torn_tail_bytes = total_len - pos
            error = f"truncated WAL payload at offset {pos} (need {name_len} B)"
            break
        name_bytes = data[pos + WAL_RECORD_BYTES : rec_end]
        calc_crc = crc32_ieee(raw_hdr[:100])
        if name_bytes:
            calc_crc = (
                calc_crc ^ ((crc32_ieee(name_bytes) * 2654435761) & 0xFFFFFFFF)
            ) & 0xFFFFFFFF
        if calc_crc != stored_crc:
            corrupt_records += 1
            torn_tail_bytes = total_len - pos
            error = (
                f"WAL CRC32 mismatch at offset {pos} (lsn={lsn}, "
                f"stored={hex(stored_crc)}, calc={hex(calc_crc)})"
            )
            break
        valid_records += 1
        if lsn > max_lsn:
            max_lsn = lsn
        op_name = WAL_OP_NAMES.get(op, f"op_{op}")
        op_counts[op_name] = op_counts.get(op_name, 0) + 1
        if len(records) < limit:
            records.append(
                {
                    "offset": pos,
                    "lsn": lsn,
                    "op": op_name,
                    "nodeid": nodeid,
                    "parent_nodeid": parent_nodeid,
                    "size": size,
                    "lookup_cnt": lookup_cnt,
                    "open_ref_cnt": open_ref_cnt,
                    "fuse_unique": fuse_unique,
                    "fuse_opcode": fuse_opcode,
                    "fuse_err": fuse_err,
                    "name": name_bytes.decode("utf-8", errors="replace"),
                }
            )
        pos = rec_end

    healthy = corrupt_records == 0 and torn_tail_bytes == 0
    rep: Dict[str, Any] = {
        "format": "MmapNodeTableWAL",
        "magic": "NJWL",
        "file_bytes": total_len,
        "valid_records": valid_records,
        "corrupt_records": corrupt_records,
        "torn_tail_bytes": torn_tail_bytes,
        "max_lsn": max_lsn,
        "op_counts": op_counts,
        "records": records,
        "healthy": healthy,
    }
    if error:
        rep["error"] = error
    return rep


# ---------------------------------------------------------------------------
# Format 6: Framed DiskCachePageHeader (ODCP) & Dirty Staging Chunks
# ---------------------------------------------------------------------------


def inspect_framed_disk_cache(data: bytes) -> Dict[str, Any]:
    pos = 0
    total = len(data)
    valid_pages = 0
    corrupt_pages = 0
    payload_bytes = 0
    error = ""
    while pos < total:
        if total - pos < DISKCACHE_PAGE_HDR_BYTES:
            corrupt_pages += 1
            error = f"truncated ODCP header at offset {pos}"
            break
        magic, page_idx, data_len, data_crc, hdr_crc = struct.unpack_from(
            DISKCACHE_PAGE_HDR_FMT, data, pos
        )
        if magic != DISKCACHE_PAGE_MAGIC:
            corrupt_pages += 1
            error = f"bad ODCP magic {hex(magic)} at offset {pos}"
            break
        if crc32c(data[pos : pos + 16]) != hdr_crc:
            corrupt_pages += 1
            error = f"ODCP header CRC32C mismatch at page {page_idx}"
            break
        end = pos + DISKCACHE_PAGE_HDR_BYTES + data_len
        if end > total:
            corrupt_pages += 1
            error = f"truncated ODCP payload at page {page_idx}"
            break
        payload = data[pos + DISKCACHE_PAGE_HDR_BYTES : end]
        calc_data_crc = crc32c(payload) if data_len > 0 else 0
        if calc_data_crc != data_crc:
            corrupt_pages += 1
            error = f"ODCP data CRC32C mismatch at page {page_idx}"
            break
        valid_pages += 1
        payload_bytes += data_len
        pos = end
    healthy = corrupt_pages == 0 and valid_pages > 0
    rep: Dict[str, Any] = {
        "format": "FramedDiskCache",
        "magic": "ODCP",
        "file_bytes": total,
        "valid_pages": valid_pages,
        "corrupt_pages": corrupt_pages,
        "payload_bytes": payload_bytes,
        "healthy": healthy,
    }
    if error:
        rep["error"] = error
    return rep


def _find_sidecar_meta(file_path: str) -> Optional[str]:
    for suf in SIDECAR_SUFFIXES:
        cand = file_path + suf
        if os.path.exists(cand) and not os.path.islink(cand) and os.path.isfile(cand):
            return cand
    stem, _ = os.path.splitext(file_path)
    if stem and stem != file_path:
        cand = stem + ".meta.json"
        if os.path.exists(cand) and not os.path.islink(cand) and os.path.isfile(cand):
            return cand
    return None


def inspect_staging_file(path: str) -> Dict[str, Any]:
    if os.path.islink(path):
        return {
            "format": "StagingChunk",
            "path": path,
            "healthy": False,
            "error": f"symlink rejected: {path}",
        }
    sha256_hex, file_crc32c, size_bytes = _sha256_file(path)
    meta_path = _find_sidecar_meta(path)
    meta: Dict[str, Any] = {}
    errors: List[str] = []
    if meta_path:
        try:
            raw_meta = _read_regular_file_bytes(meta_path).decode("utf-8")
            parsed = json.loads(raw_meta)
            if not isinstance(parsed, dict):
                errors.append("sidecar metadata is not a JSON object")
            else:
                meta = parsed
        except Exception as exc:
            errors.append(f"corrupt sidecar metadata ({meta_path}): {exc}")

    if meta:
        exp_sha = meta.get("sha256")
        if isinstance(exp_sha, str) and exp_sha.lower() != sha256_hex.lower():
            errors.append(
                f"sha256 mismatch: expected {exp_sha.lower()}, got {sha256_hex.lower()}"
            )
        exp_crc = meta.get("crc32c")
        if exp_crc is not None:
            try:
                exp_crc_int = int(exp_crc, 0) if isinstance(exp_crc, str) else int(exp_crc)
                if (exp_crc_int & 0xFFFFFFFF) != file_crc32c:
                    errors.append(
                        f"crc32c mismatch: expected {hex(exp_crc_int & 0xFFFFFFFF)}, got {hex(file_crc32c)}"
                    )
            except ValueError:
                errors.append(f"invalid crc32c in sidecar: {exp_crc!r}")
        for size_key in ("size", "size_bytes", "expected_size"):
            if size_key in meta and isinstance(meta[size_key], int):
                if meta[size_key] != size_bytes:
                    errors.append(
                        f"size mismatch: expected {meta[size_key]}, got {size_bytes}"
                    )

    rep: Dict[str, Any] = {
        "format": "StagingChunk",
        "path": os.path.abspath(path),
        "file_bytes": size_bytes,
        "sha256": sha256_hex,
        "crc32c": hex(file_crc32c),
        "sidecar_meta_path": meta_path,
        "meta": meta,
        "healthy": len(errors) == 0,
    }
    if errors:
        rep["error"] = "; ".join(errors)
    return rep


# ---------------------------------------------------------------------------
# Unified inspection + abandon token
# ---------------------------------------------------------------------------


def compute_abandon_token(path: str) -> str:
    """Deterministic 8-hex SHA-256 prefix proving exact target identity/contents."""
    if os.path.islink(path):
        raise ValueError(f"symlink rejected: {path}")
    if os.path.isfile(path):
        sha256_hex, _, _ = _sha256_file(path)
        return sha256_hex[:8]
    if os.path.isdir(path):
        h = hashlib.sha256()
        file_entries: List[Tuple[str, str]] = []
        for root, dirs, files in os.walk(path, followlinks=False):
            dirs.sort()
            files.sort()
            for d in dirs:
                dp = os.path.join(root, d)
                if os.path.islink(dp):
                    raise ValueError(f"symlink rejected inside directory: {dp}")
            for fn in files:
                fp = os.path.join(root, fn)
                if os.path.islink(fp):
                    raise ValueError(f"symlink rejected inside directory: {fp}")
                rel = os.path.relpath(fp, path)
                fsha, _, _ = _sha256_file(fp)
                file_entries.append((rel, fsha))
        if not file_entries:
            h.update(os.path.realpath(path).encode("utf-8"))
        else:
            for rel, fsha in sorted(file_entries):
                h.update(f"{rel}\x00{fsha}\n".encode("utf-8"))
        return h.hexdigest()[:8]
    raise FileNotFoundError(f"path not found: {path}")


def _is_sidecar_file(filename: str) -> bool:
    return any(filename.endswith(suf) for suf in SIDECAR_SUFFIXES)


def inspect_file(path: str, limit: int = 64, strict: bool = False) -> Dict[str, Any]:
    if os.path.islink(path):
        return {
            "format": "symlink",
            "path": path,
            "healthy": False,
            "error": f"symlink rejected: {path}",
        }
    if not os.path.exists(path):
        return {
            "format": "missing",
            "path": path,
            "healthy": False,
            "error": f"path not found: {path}",
        }
    data = _read_regular_file_bytes(path)
    base = os.path.basename(path)
    rep: Dict[str, Any]

    magic64 = struct.unpack_from("<Q", data, 0)[0] if len(data) >= 8 else 0
    magic64_b = (
        struct.unpack_from("<Q", data, 4096)[0] if len(data) >= 4104 else 0
    )
    magic32 = struct.unpack_from("<I", data, 0)[0] if len(data) >= 4 else 0

    if magic64 == GLOBAL_META_MAGIC or magic64_b == GLOBAL_META_MAGIC:
        rep = inspect_global_meta(data, strict=strict)
    elif magic64 == OPLOG_TABLE_MAGIC:
        rep = inspect_oplog_table(data, limit=limit, strict=strict)
    elif magic64 == DIR_CURSOR_FILE_MAGIC:
        rep = inspect_dir_cursor_store(data, limit=limit, strict=strict)
    elif magic64 == NODETABLE_MAGIC or magic64_b == NODETABLE_MAGIC:
        rep = inspect_nodetable_v2(data, limit=limit, strict=strict)
    elif magic32 == WAL_MAGIC:
        rep = inspect_nodetable_wal(data, limit=limit)
    elif magic32 == DISKCACHE_PAGE_MAGIC:
        rep = inspect_framed_disk_cache(data)
    elif base.endswith(".wal") or base == "nodes.wal":
        rep = inspect_nodetable_wal(data, limit=limit)
    elif base == "meta" and len(data) >= GLOBAL_META_FILE_BYTES:
        rep = inspect_global_meta(data, strict=strict)
    elif base == "oplog.table" or base.endswith(".oplog"):
        rep = inspect_oplog_table(data, limit=limit, strict=strict)
    elif "dir_cursor" in base or base.endswith(".dircur"):
        rep = inspect_dir_cursor_store(data, limit=limit, strict=strict)
    elif base.endswith(STAGING_EXTENSIONS) or _find_sidecar_meta(path) is not None:
        rep = inspect_staging_file(path)
    else:
        rep = {
            "format": "unknown",
            "file_bytes": len(data),
            "magic": hex(magic64) if len(data) >= 8 else hex(magic32),
            "healthy": False,
            "error": "unrecognized binary persistence or staging file format",
        }

    rep["path"] = os.path.abspath(path)
    rep["abandon_token"] = hashlib.sha256(data).hexdigest()[:8]
    return rep


def inspect_directory(
    dir_path: str, limit: int = 64, strict: bool = False
) -> Dict[str, Any]:
    if os.path.islink(dir_path):
        return {
            "format": "StagingDirectory",
            "path": dir_path,
            "healthy": False,
            "error": f"symlink rejected: {dir_path}",
        }
    files_report: List[Dict[str, Any]] = []
    symlink_violations: List[str] = []
    total_bytes = 0
    corrupt_files = 0
    staging_files = 0

    for root, dirs, files in os.walk(dir_path, followlinks=False):
        dirs.sort()
        files.sort()
        safe_dirs: List[str] = []
        for d in dirs:
            dp = os.path.join(root, d)
            if os.path.islink(dp):
                symlink_violations.append(os.path.relpath(dp, dir_path))
            else:
                safe_dirs.append(d)
        dirs[:] = safe_dirs

        file_set = set(files)
        for fn in files:
            fp = os.path.join(root, fn)
            rel = os.path.relpath(fp, dir_path)
            if os.path.islink(fp):
                symlink_violations.append(rel)
                continue
            if _is_sidecar_file(fn):
                # Skip standalone inspection if paired payload file exists.
                paired = False
                for suf in SIDECAR_SUFFIXES:
                    if fn.endswith(suf):
                        base_fn = fn[: -len(suf)]
                        if base_fn in file_set:
                            paired = True
                            break
                if paired:
                    continue
            st = os.lstat(fp)
            if not stat.S_ISREG(st.st_mode):
                continue
            frep = inspect_file(fp, limit=limit, strict=strict)
            frep["relative_path"] = rel
            if frep.get("format") == "unknown":
                # Inside a staging directory, treat raw non-magic chunk files as staging chunks.
                frep = inspect_staging_file(fp)
                frep["relative_path"] = rel
                frep["abandon_token"] = frep["sha256"][:8]
            files_report.append(frep)
            total_bytes += int(frep.get("file_bytes", 0))
            if frep.get("format") in ("StagingChunk", "FramedDiskCache"):
                staging_files += 1
            if not frep.get("healthy", False):
                corrupt_files += 1

    healthy = len(symlink_violations) == 0 and corrupt_files == 0
    token = ""
    if len(symlink_violations) == 0:
        token = compute_abandon_token(dir_path)

    rep: Dict[str, Any] = {
        "format": "StagingDirectory",
        "path": os.path.abspath(dir_path),
        "file_count": len(files_report),
        "staging_file_count": staging_files,
        "total_bytes": total_bytes,
        "corrupt_files": corrupt_files,
        "symlink_violations": symlink_violations,
        "abandon_token": token,
        "files": files_report,
        "healthy": healthy,
    }
    if symlink_violations:
        rep["error"] = f"symlink(s) rejected inside directory: {symlink_violations}"
    elif corrupt_files > 0:
        rep["error"] = f"{corrupt_files} corrupt file(s) detected"
    return rep


def inspect_path(path: str, limit: int = 64, strict: bool = False) -> Dict[str, Any]:
    if os.path.islink(path):
        return {
            "format": "symlink",
            "path": path,
            "healthy": False,
            "error": f"symlink rejected: {path}",
        }
    if os.path.isdir(path):
        return inspect_directory(path, limit=limit, strict=strict)
    return inspect_file(path, limit=limit, strict=strict)


# ---------------------------------------------------------------------------
# Export dirty staging payloads with atomic write + SHA-256 manifest
# ---------------------------------------------------------------------------


def _fsync_dir(dir_path: str) -> None:
    dfd = os.open(dir_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _atomic_write_bytes(dst_path: str, payload: bytes, force: bool) -> None:
    parent = os.path.dirname(dst_path)
    os.makedirs(parent, exist_ok=True)
    if os.path.islink(dst_path):
        raise ValueError(f"refusing to overwrite symlink destination: {dst_path}")
    if os.path.exists(dst_path) and not force:
        raise FileExistsError(
            f"destination already exists (pass --force to overwrite): {dst_path}"
        )
    tmp_path = os.path.join(
        parent, f".{os.path.basename(dst_path)}.tmp.{os.getpid()}"
    )
    if os.path.exists(tmp_path) or os.path.islink(tmp_path):
        os.unlink(tmp_path)
    fd = os.open(
        tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    try:
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write during atomic export")
            written += n
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp_path, dst_path)
    _fsync_dir(parent)


def _extract_framed_odcp_payload(data: bytes) -> bytes:
    pos = 0
    total = len(data)
    out = bytearray()
    while pos < total:
        if total - pos < DISKCACHE_PAGE_HDR_BYTES:
            raise ValueError(f"truncated ODCP header at offset {pos}")
        magic, page_idx, data_len, data_crc, hdr_crc = struct.unpack_from(
            DISKCACHE_PAGE_HDR_FMT, data, pos
        )
        if magic != DISKCACHE_PAGE_MAGIC:
            raise ValueError(f"bad ODCP magic at offset {pos}")
        if crc32c(data[pos : pos + 16]) != hdr_crc:
            raise ValueError(f"ODCP header CRC32C mismatch at page {page_idx}")
        end = pos + DISKCACHE_PAGE_HDR_BYTES + data_len
        if end > total:
            raise ValueError(f"truncated ODCP payload at page {page_idx}")
        payload = data[pos + DISKCACHE_PAGE_HDR_BYTES : end]
        if (crc32c(payload) if data_len > 0 else 0) != data_crc:
            raise ValueError(f"ODCP data CRC32C mismatch at page {page_idx}")
        out.extend(payload)
        pos = end
    return bytes(out)


def export_staging(
    src_path: str, out_dir: str, force: bool = False
) -> Dict[str, Any]:
    if not src_path or not out_dir:
        return {"ok": False, "error": "source and --out destination are required"}
    if _has_parent_traversal(src_path) or _has_parent_traversal(out_dir):
        return {"ok": False, "error": "path traversal '..' rejected"}
    if os.path.islink(src_path):
        return {"ok": False, "error": f"symlink source rejected: {src_path}"}
    if not os.path.exists(src_path):
        return {"ok": False, "error": f"source not found: {src_path}"}
    if os.path.islink(out_dir):
        return {"ok": False, "error": f"symlink destination rejected: {out_dir}"}

    src_real = os.path.realpath(src_path)
    out_real = os.path.realpath(out_dir)
    if (
        out_real == src_real
        or out_real.startswith(src_real + os.sep)
        or src_real.startswith(out_real + os.sep)
    ):
        return {
            "ok": False,
            "error": f"source ({src_real}) and destination ({out_real}) must not overlap",
        }

    if os.path.exists(out_dir):
        if not os.path.isdir(out_dir):
            return {"ok": False, "error": f"destination is not a directory: {out_dir}"}
        existing_entries = os.listdir(out_dir)
        if existing_entries and not force:
            return {
                "ok": False,
                "error": f"destination directory is non-empty (pass --force to overwrite): {out_dir}",
            }
    else:
        os.makedirs(out_dir, mode=0o700, exist_ok=True)
    out_real = os.path.realpath(out_dir)

    candidates: List[Tuple[str, str]] = []  # (abs_src_file, safe_rel_path)
    if os.path.isfile(src_path):
        candidates.append((src_path, os.path.basename(src_path)))
    elif os.path.isdir(src_path):
        for root, dirs, files in os.walk(src_path, followlinks=False):
            dirs.sort()
            files.sort()
            for d in dirs:
                dp = os.path.join(root, d)
                if os.path.islink(dp):
                    return {"ok": False, "error": f"symlink rejected in source dir: {dp}"}
            file_set = set(files)
            for fn in files:
                fp = os.path.join(root, fn)
                if os.path.islink(fp):
                    return {"ok": False, "error": f"symlink rejected in source dir: {fp}"}
                if _is_sidecar_file(fn):
                    paired = any(
                        fn.endswith(suf) and fn[: -len(suf)] in file_set
                        for suf in SIDECAR_SUFFIXES
                    )
                    if paired:
                        continue
                st = os.lstat(fp)
                if not stat.S_ISREG(st.st_mode):
                    continue
                rel = os.path.relpath(fp, src_path)
                if rel.startswith("/") or _has_parent_traversal(rel):
                    return {"ok": False, "error": f"unsafe relative path rejected: {rel}"}
                candidates.append((fp, rel))
    else:
        return {"ok": False, "error": f"unsupported source type: {src_path}"}

    if not candidates:
        return {"ok": False, "error": f"no staging files found in: {src_path}"}

    exported_files: List[Dict[str, Any]] = []
    total_bytes = 0

    try:
        for src_file, rel_path in candidates:
            _check_no_symlink_components(out_dir, rel_path)
            dst_file = os.path.join(out_dir, rel_path)
            dst_parent = os.path.dirname(dst_file)
            os.makedirs(dst_parent, mode=0o700, exist_ok=True)
            dst_real = os.path.realpath(dst_parent)
            if dst_real != out_real and not dst_real.startswith(out_real + os.sep):
                raise ValueError(f"destination escapes --out directory: {dst_file}")

            raw = _read_regular_file_bytes(src_file)
            fmt = "StagingChunk"
            meta: Dict[str, Any] = {}
            if len(raw) >= 4 and struct.unpack_from("<I", raw, 0)[0] == DISKCACHE_PAGE_MAGIC:
                payload = _extract_framed_odcp_payload(raw)
                fmt = "FramedDiskCache"
            else:
                st_rep = inspect_staging_file(src_file)
                if not st_rep.get("healthy", False):
                    raise ValueError(
                        f"source staging verification failed for {rel_path}: {st_rep.get('error')}"
                    )
                meta = st_rep.get("meta", {})
                payload = raw

            src_sha = hashlib.sha256(payload).hexdigest()
            src_crc = crc32c(payload)
            _atomic_write_bytes(dst_file, payload, force=force)

            # Re-verify written destination file SHA-256 against source payload.
            dst_sha, dst_crc, dst_len = _sha256_file(dst_file)
            if dst_sha != src_sha or dst_crc != src_crc or dst_len != len(payload):
                raise IOError(f"post-write SHA-256 verification failed for {dst_file}")

            total_bytes += dst_len
            exported_files.append(
                {
                    "relative_path": rel_path,
                    "source_path": os.path.abspath(src_file),
                    "exported_path": os.path.abspath(dst_file),
                    "format": fmt,
                    "size_bytes": dst_len,
                    "sha256": dst_sha,
                    "crc32c": hex(dst_crc),
                    "meta": meta,
                }
            )

        manifest = {
            "schema_version": 1,
            "tool": "wal_staging_tool.py",
            "source": os.path.abspath(src_path),
            "destination": os.path.abspath(out_dir),
            "exported_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "file_count": len(exported_files),
            "total_bytes": total_bytes,
            "files": exported_files,
        }
        manifest_path = os.path.join(out_dir, "manifest.json")
        manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode(
            "utf-8"
        )
        _atomic_write_bytes(manifest_path, manifest_bytes, force=force)
        manifest_sha, _, _ = _sha256_file(manifest_path)

        return {
            "ok": True,
            "source": os.path.abspath(src_path),
            "destination": os.path.abspath(out_dir),
            "manifest_path": os.path.abspath(manifest_path),
            "manifest_sha256": manifest_sha,
            "file_count": len(exported_files),
            "total_bytes": total_bytes,
            "files": exported_files,
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


# ---------------------------------------------------------------------------
# Abandon with mandatory two-key safety guard
# ---------------------------------------------------------------------------


def abandon_target(
    path: str,
    confirm_abandon: bool,
    confirm_token: str,
    quarantine_dir: str = "",
) -> Dict[str, Any]:
    if not path:
        return {"ok": False, "error": "target path is required"}
    if _has_parent_traversal(path):
        return {"ok": False, "error": f"path traversal '..' rejected: {path}"}
    if os.path.islink(path):
        return {"ok": False, "error": f"symlink target rejected: {path}"}
    if not os.path.exists(path):
        return {"ok": False, "error": f"target not found: {path}"}

    abs_target = os.path.abspath(path)
    real_target = os.path.realpath(path)
    if real_target in ("/", "/tmp", "/var", "/home", "/etc", "/usr", "/root"):
        return {"ok": False, "error": f"refusing to abandon protected root path: {real_target}"}

    # Two-key guard Key 1: explicit --confirm-abandon flag.
    if not confirm_abandon:
        return {
            "ok": False,
            "error": (
                "two-key guard refused abandon: missing --confirm-abandon "
                "(both --confirm-abandon and --confirm-token <sha256_prefix_8> are required)"
            ),
        }

    # Two-key guard Key 2: exact 8-char SHA-256 prefix token of target contents.
    if not confirm_token or len(confirm_token.strip()) != 8:
        return {
            "ok": False,
            "error": (
                "two-key guard refused abandon: missing or invalid 8-char --confirm-token "
                "(run 'wal_staging_tool.py inspect <path>' to obtain abandon_token)"
            ),
        }
    try:
        expected_token = compute_abandon_token(path)
    except Exception as exc:
        return {"ok": False, "error": f"failed to compute target token: {exc}"}

    supplied = confirm_token.strip().lower()
    if not hmac.compare_digest(supplied, expected_token.lower()):
        return {
            "ok": False,
            "error": (
                "two-key guard refused abandon: --confirm-token mismatch "
                "(target contents changed or wrong token; re-run inspect)"
            ),
        }

    # Measure bytes before removal/quarantine.
    bytes_affected = 0
    if os.path.isfile(path):
        bytes_affected = os.lstat(path).st_size
    elif os.path.isdir(path):
        for root, dirs, files in os.walk(path, followlinks=False):
            for entry in dirs + files:
                ep = os.path.join(root, entry)
                if os.path.islink(ep):
                    return {"ok": False, "error": f"symlink inside target directory rejected: {ep}"}
                if os.path.isfile(ep):
                    bytes_affected += os.lstat(ep).st_size

    if quarantine_dir:
        if _has_parent_traversal(quarantine_dir) or os.path.islink(quarantine_dir):
            return {"ok": False, "error": f"unsafe quarantine directory: {quarantine_dir}"}
        os.makedirs(quarantine_dir, mode=0o700, exist_ok=True)
        q_real = os.path.realpath(quarantine_dir)
        if q_real == real_target or q_real.startswith(real_target + os.sep):
            return {"ok": False, "error": "quarantine directory overlaps target"}
        q_name = f"{os.path.basename(abs_target)}.abandoned.{expected_token}"
        q_dst = os.path.join(quarantine_dir, q_name)
        if os.path.exists(q_dst) or os.path.islink(q_dst):
            return {"ok": False, "error": f"quarantine destination already exists: {q_dst}"}
        shutil.move(abs_target, q_dst)
        _fsync_dir(quarantine_dir)
        return {
            "ok": True,
            "action": "quarantined",
            "path": abs_target,
            "quarantine_path": os.path.abspath(q_dst),
            "token": expected_token,
            "bytes_affected": bytes_affected,
        }

    if os.path.isfile(abs_target):
        os.unlink(abs_target)
    else:
        shutil.rmtree(abs_target)
    return {
        "ok": True,
        "action": "deleted",
        "path": abs_target,
        "token": expected_token,
        "bytes_affected": bytes_affected,
    }


# ---------------------------------------------------------------------------
# CLI rendering & entrypoint
# ---------------------------------------------------------------------------


def _print_human_report(rep: Dict[str, Any]) -> None:
    fmt = rep.get("format", "unknown")
    path = rep.get("path", "")
    print(f"Format: {fmt} ({path})")
    print(f"  healthy={rep.get('healthy')} file_bytes={rep.get('file_bytes', rep.get('total_bytes', 0))}")
    if rep.get("abandon_token"):
        print(f"  abandon_token={rep['abandon_token']}")
    if rep.get("error"):
        print(f"  ERROR: {rep['error']}")
    if fmt == "GlobalMetaStore":
        print(
            f"  active_copy={rep.get('active_copy')} seq={rep.get('seq')} "
            f"mount_id={rep.get('mount_id')} epoch={rep.get('epoch')} "
            f"max_nodeid={rep.get('max_nodeid')} dual_corruptions={rep.get('dual_corruptions')}"
        )
    elif fmt == "OpLogStore":
        print(
            f"  mount_id={rep.get('mount_id')} capacity={rep.get('capacity')} "
            f"active={rep.get('active_entries')} dual_corruptions={rep.get('dual_corruptions')} "
            f"status={rep.get('status_counts')}"
        )
    elif fmt == "PersistedDirCursorStore":
        print(
            f"  capacity={rep.get('capacity')} occupied={rep.get('occupied_slots')} "
            f"empty={rep.get('empty_slots')} dual_corruptions={rep.get('dual_corruptions')}"
        )
    elif fmt == "MmapNodeTable":
        print(
            f"  version={rep.get('version')} active_header={rep.get('active_header')} "
            f"seq={rep.get('seq')} occupied={rep.get('occupied_slots')} "
            f"checkpoint_lsn={rep.get('checkpoint_lsn')} dual_corruptions={rep.get('dual_corruptions')}"
        )
    elif fmt == "MmapNodeTableWAL":
        print(
            f"  valid_records={rep.get('valid_records')} corrupt_records={rep.get('corrupt_records')} "
            f"torn_tail_bytes={rep.get('torn_tail_bytes')} max_lsn={rep.get('max_lsn')} "
            f"ops={rep.get('op_counts')}"
        )
    elif fmt == "StagingDirectory":
        print(
            f"  files={rep.get('file_count')} staging_files={rep.get('staging_file_count')} "
            f"corrupt_files={rep.get('corrupt_files')} symlinks={len(rep.get('symlink_violations', []))}"
        )


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="wal_staging_tool.py",
        description="Offline inspector, verifier, exporter, and two-key abandon tool for ossfs2 WAL/persistence/staging files.",
    )
    sub = ap.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="Inspect WAL, persistence store, or staging path")
    p_ins.add_argument("path", help="Target file or staging directory")
    p_ins.add_argument("--json", action="store_true", help="Emit JSON output")
    p_ins.add_argument("--limit", type=int, default=64, help="Max entries/records to include")
    p_ins.add_argument("--strict", action="store_true", help="Treat single-copy A/B tears as unhealthy")

    p_ver = sub.add_parser("verify", help="Verify magic/CRC32C/slot integrity (exit 0 clean, 2 corrupt)")
    p_ver.add_argument("path", help="Target file or staging directory")
    p_ver.add_argument("--json", action="store_true", help="Emit JSON output")
    p_ver.add_argument("--strict", action="store_true", help="Fail on single-copy A/B tears too")

    p_exp = sub.add_parser("export", help="Safely export dirty staging payloads with SHA-256 manifest")
    p_exp.add_argument("source", help="Dirty staging file or directory")
    p_exp.add_argument("--out", required=True, help="Destination recovery directory")
    p_exp.add_argument("--force", action="store_true", help="Allow overwriting non-empty destination")
    p_exp.add_argument("--json", action="store_true", help="Emit JSON output")

    p_ab = sub.add_parser("abandon", help="Delete or quarantine target using mandatory two-key safety guard")
    p_ab.add_argument("path", help="Corrupted WAL or abandoned dirty staging file/directory")
    p_ab.add_argument(
        "--confirm-abandon",
        action="store_true",
        help="Safety Key 1: explicitly authorize destructive abandon",
    )
    p_ab.add_argument(
        "--confirm-token",
        default="",
        help="Safety Key 2: exact 8-char SHA-256 prefix from 'inspect' output",
    )
    p_ab.add_argument(
        "--quarantine-dir",
        default="",
        help="Optional quarantine directory (moves instead of deleting)",
    )
    p_ab.add_argument("--json", action="store_true", help="Emit JSON output")
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(argv)

    if args.command == "inspect":
        rep = inspect_path(args.path, limit=args.limit, strict=args.strict)
        if args.json:
            print(json.dumps(rep, indent=2, sort_keys=True))
        else:
            _print_human_report(rep)
        if rep.get("format") == "missing":
            return 1
        return 0

    if args.command == "verify":
        rep = inspect_path(args.path, limit=64, strict=args.strict)
        if args.json:
            print(json.dumps(rep, indent=2, sort_keys=True))
        else:
            _print_human_report(rep)
        return 0 if rep.get("healthy", False) else 2

    if args.command == "export":
        res = export_staging(args.source, args.out, force=args.force)
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            if res.get("ok"):
                print(
                    f"EXPORT OK: files={res['file_count']} bytes={res['total_bytes']} "
                    f"manifest={res['manifest_path']}"
                )
            else:
                print(f"EXPORT FAILED: {res.get('error')}", file=sys.stderr)
        return 0 if res.get("ok", False) else 2

    if args.command == "abandon":
        res = abandon_target(
            args.path,
            confirm_abandon=args.confirm_abandon,
            confirm_token=args.confirm_token,
            quarantine_dir=args.quarantine_dir,
        )
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            if res.get("ok"):
                print(
                    f"ABANDON OK ({res['action']}): path={res['path']} "
                    f"token={res['token']} bytes={res['bytes_affected']}"
                )
            else:
                print(f"ABANDON REFUSED: {res.get('error')}", file=sys.stderr)
        return 0 if res.get("ok", False) else 2

    return 2


if __name__ == "__main__":
    sys.exit(main())

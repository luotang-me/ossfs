#!/usr/bin/env python3
"""P19 (P2-5) + P31: Offline decoder for ossfs2 PrefixMountOptionsCodec audit tags.

Enforces strict 512-byte encoded length, max 64 key-value pairs, printable ASCII
key/value hygiene, and CRC16-CCITT integrity (anti-zip-bomb / anti-DoS guard).
"""
import argparse
import json
import sys

MAX_TAG_BYTES = 512
MAX_KV_PAIRS = 64
MAX_KEY_LEN = 64
MAX_VAL_LEN = 128


def crc16_ccitt(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
    return crc


def decode_tag(tag: str) -> dict:
    raw = tag.encode("utf-8")
    if len(raw) > MAX_TAG_BYTES:
        raise ValueError(f"tag exceeds {MAX_TAG_BYTES}-byte boundary ({len(raw)} bytes)")
    if any(b < 0x20 or b >= 0x7F for b in raw):
        raise ValueError("tag contains non-printable control bytes")
    if "~" not in tag:
        raise ValueError("missing ~CRC16 suffix")
    body, crc_hex = tag.rsplit("~", 1)
    if len(crc_hex) != 4:
        raise ValueError("CRC16 suffix must be 4 hex chars")
    expected = int(crc_hex, 16)
    actual = crc16_ccitt(body.encode("utf-8"))
    if actual != expected:
        raise ValueError(f"CRC16 mismatch: expected {expected:04x}, got {actual:04x}")
    out = {}
    if body:
        items = body.split(";")
        if len(items) > MAX_KV_PAIRS:
            raise ValueError(f"too many kv items ({len(items)} > {MAX_KV_PAIRS})")
        for item in items:
            if "=" not in item:
                raise ValueError(f"malformed kv item: {item}")
            k, v = item.split("=", 1)
            if not k or len(k) > MAX_KEY_LEN or len(v) > MAX_VAL_LEN:
                raise ValueError(f"kv length out of bounds: {k}")
            out[k] = v
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Decode & verify ossfs2 PrefixMountOptionsCodec audit tags")
    ap.add_argument("tag", nargs="?", default="", help="Encoded audit tag string")
    ap.add_argument("--file", default="", help="Read encoded tag from a persisted audit file")
    args = ap.parse_args()

    tag = args.tag
    if args.file:
        with open(args.file, "r", encoding="utf-8") as fp:
            tag = fp.read(MAX_TAG_BYTES + 64).strip()
    if not tag:
        ap.error("provide <tag> or --file <path>")

    try:
        parsed = decode_tag(tag)
    except ValueError as e:
        print(json.dumps({"ok": False, "error": str(e)}))
        return 1
    print(json.dumps({"ok": True, "options": parsed}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

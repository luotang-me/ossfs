#!/usr/bin/env python3
"""P19 (P2-5): Offline decoder for ossfs2 PrefixMountOptionsCodec audit tags."""
import json
import sys


def crc16_ccitt(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
    return crc


def decode_tag(tag: str) -> dict:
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
        for item in body.split(";"):
            if "=" not in item:
                raise ValueError(f"malformed kv item: {item}")
            k, v = item.split("=", 1)
            out[k] = v
    return out


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: decode_prefix_mount_options.py <tag>", file=sys.stderr)
        return 2
    try:
        parsed = decode_tag(sys.argv[1])
    except ValueError as e:
        print(json.dumps({"ok": False, "error": str(e)}))
        return 1
    print(json.dumps({"ok": True, "options": parsed}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""P55 (P3-14): Declarative systemd `.mount` unit generator for ossfs2
(inspired by ByteFuse tools/one_access_point_tool.py).

Generates RFC-compliant systemd-escaped `.mount` unit files with network
ordering, options sanitization, and safe atomic file write.
"""

import argparse
import os
import re
import sys
from typing import List


def systemd_escape_path(path: str) -> str:
    clean = "/" + path.strip("/")
    if clean == "/":
        return "-"
    parts = [p for p in clean.split("/") if p]
    escaped = []
    for p in parts:
        out = []
        for ch in p:
            if ch.isalnum() or ch in ("_", "."):
                out.append(ch)
            else:
                out.append(f"\\x{ord(ch):02x}")
        escaped.append("".join(out))
    return "-".join(escaped)


def _has_control_chars(value: str) -> bool:
    return any(ord(c) < 0x20 or ord(c) == 0x7F for c in value)


def render_mount_unit(what: str, where: str, options: List[str],
                      timeout_sec: int = 60,
                      description: str = "") -> str:
    if not what or _has_control_chars(what):
        raise ValueError(f"invalid or control character rejected in what: {what!r}")
    if not where.startswith("/") or _has_control_chars(where):
        raise ValueError("where must be an absolute path without control characters")
    if description and _has_control_chars(description):
        raise ValueError(f"control character rejected in description: {description!r}")
    if timeout_sec <= 0:
        raise ValueError(f"timeout_sec must be positive: {timeout_sec!r}")
    for opt in options:
        if _has_control_chars(opt):
            raise ValueError(f"control character rejected in option: {opt!r}")
        if "," in opt:
            raise ValueError(f"comma rejected inside individual option token: {opt!r}")
    desc = description or f"OSSFS2 declarative mount for {where}"
    opt_str = ",".join(options) if options else "_netdev,allow_other"
    return (
        "[Unit]\n"
        f"Description={desc}\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Mount]\n"
        f"What={what}\n"
        f"Where={where}\n"
        "Type=ossfs2\n"
        f"Options={opt_str}\n"
        f"TimeoutSec={timeout_sec}\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def write_unit_atomic(out_path: str, content: str) -> None:
    tmp_path = f"{out_path}.tmp.{os.getpid()}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fp:
            fd = -1
            fp.write(content)
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(tmp_path, out_path)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(description="Generate systemd .mount unit for ossfs2")
    ap.add_argument("--what", required=True, help="Bucket or config URI")
    ap.add_argument("--where", required=True, help="Absolute mountpoint path")
    ap.add_argument("--options", default="_netdev,allow_other")
    ap.add_argument("--description", default="")
    ap.add_argument("--timeout-sec", type=int, default=60)
    ap.add_argument("--output-dir", default="")
    args = ap.parse_args(argv)

    opts = [x.strip() for x in args.options.split(",") if x.strip()]
    unit_name = systemd_escape_path(args.where) + ".mount"
    content = render_mount_unit(
        args.what, args.where, opts, args.timeout_sec, description=args.description
    )
    if args.output_dir:
        os.makedirs(args.output_dir, exist_ok=True)
        out_path = os.path.join(args.output_dir, unit_name)
        write_unit_atomic(out_path, content)
        print(out_path)
    else:
        sys.stdout.write(content)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

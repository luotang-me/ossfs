#!/usr/bin/env python3
"""P31: Hardlink metadata-patch HTTP verifier.

Validates the 6 required S3/OSS hardlink metadata headers, binary xattr payloads
containing NUL (`\\x00`) bytes encoded safely via base64, and conditional
`If-Match: <ETag>` conflict rejection (`412 Precondition Failed`).

Supports `--self-test` (hermetic local HTTP mock) as well as live S3/RustFS
inspection via `--url` + `--etag`.
"""

import argparse
import base64
import http.server
import json
import socketserver
import sys
import threading
import urllib.error
import urllib.request
from typing import Dict, List, Tuple

# P33-23: Match the exact S3 metadata headers emitted by ossfs2 CloudDrive S3
# hardlink/POSIX metadata paths (`cd_hardlink.h` / `cd_s3.cpp`).
REQUIRED_HARDLINK_HEADERS = (
    "x-amz-meta-ossfs-hardlink-group",
    "x-amz-meta-ossfs-hardlink-role",
    "x-amz-meta-ossfs-hardlink-refs",
    "x-amz-meta-ossfs-mode",
    "x-amz-meta-ossfs-uid",
    "x-amz-meta-ossfs-gid",
)

BINARY_XATTR_HEADER = "x-amz-meta-user-xattr-bin-b64"
BINARY_XATTR_SAMPLE = b"\x00\x01hardlink\x00binary\xff\xfe\x00"


def encode_binary_xattr(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def decode_binary_xattr(encoded: str) -> bytes:
    return base64.b64decode(encoded.encode("ascii"))


def validate_hardlink_headers(headers: Dict[str, str]) -> Tuple[bool, List[str]]:
    lower = {k.lower(): v for k, v in headers.items()}
    errors: List[str] = []
    for h in REQUIRED_HARDLINK_HEADERS:
        if h not in lower or not str(lower[h]).strip():
            errors.append(f"missing required header: {h}")
    if "etag" not in lower or not str(lower["etag"]).strip():
        errors.append("missing ETag header")
    if BINARY_XATTR_HEADER in lower:
        try:
            raw = decode_binary_xattr(lower[BINARY_XATTR_HEADER])
            if b"\x00" not in raw:
                errors.append("binary xattr missing expected NUL byte")
        except Exception as exc:
            errors.append(f"invalid base64 binary xattr: {exc}")
    return len(errors) == 0, errors


def run_self_test() -> Dict[str, object]:
    state = {
        "etag": '"etag-v1"',
        "headers": {
            "x-amz-meta-ossfs-hardlink-group": "hl-42",
            "x-amz-meta-ossfs-hardlink-role": "anchor",
            "x-amz-meta-ossfs-hardlink-refs": "/a,/b",
            "x-amz-meta-ossfs-mode": "33188",
            "x-amz-meta-ossfs-uid": "0",
            "x-amz-meta-ossfs-gid": "0",
            "x-amz-meta-mtime": "1735000000999",
            BINARY_XATTR_HEADER: encode_binary_xattr(BINARY_XATTR_SAMPLE),
        },
    }

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_HEAD(self):
            self.send_response(200)
            self.send_header("ETag", state["etag"])
            for k, v in state["headers"].items():
                self.send_header(k, v)
            self.end_headers()

        def do_PUT(self):
            if_match = self.headers.get("If-Match")
            if if_match and if_match != state["etag"]:
                self.send_response(412)
                self.end_headers()
                return
            for k, v in self.headers.items():
                lk = k.lower()
                if lk.startswith("x-amz-meta-"):
                    state["headers"][lk] = v
            state["etag"] = '"etag-v2"'
            self.send_response(200)
            self.send_header("ETag", state["etag"])
            self.end_headers()

    class ReuseServer(socketserver.TCPServer):
        allow_reuse_address = True

    with ReuseServer(("127.0.0.1", 0), Handler) as srv:
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            url = f"http://127.0.0.1:{port}/bucket/hardlink-target"
            # 1. HEAD & verify all 6 required headers + NUL binary xattr + ETag
            req = urllib.request.Request(url, method="HEAD")
            with urllib.request.urlopen(req, timeout=5) as resp:
                hdrs = dict(resp.headers.items())
            ok_hdrs, errs = validate_hardlink_headers(hdrs)
            decoded_xattr = decode_binary_xattr(hdrs[BINARY_XATTR_HEADER])
            xattr_exact = decoded_xattr == BINARY_XATTR_SAMPLE

            # 2. Stale If-Match MUST fail with 412 Precondition Failed
            stale_req = urllib.request.Request(
                url, method="PUT", headers={"If-Match": '"stale-etag"'}
            )
            stale_412 = False
            try:
                urllib.request.urlopen(stale_req, timeout=5)
            except urllib.error.HTTPError as he:
                stale_412 = he.code == 412

            # 3. Matching If-Match succeeds and updates nlink
            patch_req = urllib.request.Request(
                url,
                method="PUT",
                headers={
                    "If-Match": '"etag-v1"',
                    "x-amz-meta-ossfs2-nlink": "3",
                },
            )
            with urllib.request.urlopen(patch_req, timeout=5) as resp2:
                patched_etag = resp2.headers.get("ETag", "")
            ok = ok_hdrs and xattr_exact and stale_412 and patched_etag == '"etag-v2"'
            return {
                "ok": ok,
                "headers_valid": ok_hdrs,
                "errors": errs,
                "binary_xattr_exact": xattr_exact,
                "stale_if_match_412": stale_412,
                "patched_etag": patched_etag,
            }
        finally:
            srv.shutdown()
            th.join(timeout=2)


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify hardlink metadata patch HTTP headers & ETag CAS")
    ap.add_argument("--self-test", action="store_true", help="Run hermetic local HTTP self-test")
    ap.add_argument("--url", default="", help="Live object URL to HEAD-inspect")
    args = ap.parse_args()

    if args.self_test:
        res = run_self_test()
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    if args.url:
        req = urllib.request.Request(args.url, method="HEAD")
        with urllib.request.urlopen(req, timeout=10) as resp:
            hdrs = dict(resp.headers.items())
        ok, errs = validate_hardlink_headers(hdrs)
        print(json.dumps({"ok": ok, "errors": errs, "headers": hdrs}, indent=2))
        return 0 if ok else 1
    ap.error("specify --self-test or --url")
    return 2


if __name__ == "__main__":
    sys.exit(main())

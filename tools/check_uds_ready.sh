#!/usr/bin/env bash
# P36-2 + P59 (N-P0-25): Systemd ExecStartPost readiness gate verifying ossfs2
# UDS admin socket (line protocol) OR HTTP-over-UDS controller socket (`--http`)
# is accepting connections and replying cleanly.
#
# Usage:
#   check_uds_ready.sh [--http] <socket_path> [timeout_sec]
set -euo pipefail

MODE="uds"
if [[ "${1:-}" == "--http" ]]; then
  MODE="http"
  shift
fi

if [[ $# -lt 1 ]]; then
  echo "usage: $0 [--http] <socket_path> [timeout_sec]" >&2
  exit 2
fi

SOCK_PATH="$1"
TIMEOUT_SEC="${2:-10}"

python3 - "$MODE" "$SOCK_PATH" "$TIMEOUT_SEC" <<'PY'
import socket
import sys
import time

mode = sys.argv[1]
sock_path = sys.argv[2]
timeout_s = max(0.5, float(sys.argv[3]))
deadline = time.monotonic() + timeout_s
last_err = "socket not ready"

while time.monotonic() < deadline:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(1.0)
    try:
        s.connect(sock_path)
        if mode == "http":
            s.sendall(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        else:
            # Dual-protocol UDS accepts plain newline text commands (`help\n`).
            s.sendall(b"help\n")
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
            if mode == "http":
                if b"\r\n\r\n" in b"".join(chunks):
                    break
            elif b"}" in data or b"\n" in data:
                break
        resp = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if mode == "http":
            if resp.startswith("HTTP/1.") and " 200 " in resp.splitlines()[0]:
                print(f"READY {sock_path} (http)")
                sys.exit(0)
        elif resp and ("commands" in resp or "dump-status" in resp or resp.startswith("{")):
            print(f"READY {sock_path}")
            sys.exit(0)
        last_err = f"unexpected response: {resp!r}"
    except OSError as exc:
        last_err = str(exc)
    finally:
        try:
            s.close()
        except OSError:
            pass
    time.sleep(0.1)

print(f"ERROR: UDS {mode} socket {sock_path} not ready after {timeout_s}s: {last_err}", file=sys.stderr)
sys.exit(1)
PY

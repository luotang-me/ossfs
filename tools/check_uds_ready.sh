#!/usr/bin/env bash
# P36-2: Systemd ExecStartPost readiness gate verifying ossfs2 UDS admin
# socket is accepting connections and replying cleanly to `help` / `dump-status`.
#
# Usage:
#   check_uds_ready.sh <socket_path> [timeout_sec]
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "usage: $0 <socket_path> [timeout_sec]" >&2
  exit 2
fi

SOCK_PATH="$1"
TIMEOUT_SEC="${2:-10}"

python3 - "$SOCK_PATH" "$TIMEOUT_SEC" <<'PY'
import socket
import sys
import time

sock_path = sys.argv[1]
timeout_s = max(0.5, float(sys.argv[2]))
deadline = time.monotonic() + timeout_s
last_err = "socket not ready"

while time.monotonic() < deadline:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(1.0)
    try:
        s.connect(sock_path)
        # Dual-protocol UDS accepts plain newline text commands (`help\n`).
        s.sendall(b"help\n")
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
            if b"}" in data or b"\n" in data:
                break
        resp = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if resp and ("commands" in resp or "dump-status" in resp or resp.startswith("{")):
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

print(f"ERROR: UDS admin socket {sock_path} not ready after {timeout_s}s: {last_err}", file=sys.stderr)
sys.exit(1)
PY

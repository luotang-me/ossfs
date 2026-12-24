#!/usr/bin/env bash
# P25 (P2-6) + P31 (P2-4) + P44-1 (TosFuse test/dns_timeout):
# Active 3-mode DNS timeout & curl_easy_cleanup isolation regression harness
# (anti-curl#4852):
#   - Probe mode (when binary is `curl_dns_probe` or MODE=probe):
#       Spawns a real local UDP:53 + TCP:53 mock DNS server + HTTP:9000 server
#       inside an isolated network/mount namespace with hostile
#       `options timeout:30 attempts:5`, then executes `ok`, `udp-drop`, and
#       `tcp-hang` for ITERATIONS (default 3) rounds each, asserting:
#         * `ares_version != null` when REQUIRE_CARES=1
#         * `curl_code == 0` in `ok` mode
#         * `cleanup_ms <= 2000` in `udp-drop` and `tcp-hang` modes
#         * `tcp_queries >= 1` in `tcp-hang` mode (proves UDP TC=1 -> TCP:53
#           fallback genuinely occurred and hung TCP was torn down cleanly).
#   - Legacy ossfs2 binary mode (`active_tc1` / `blackhole`):
#       Exercises `ossfs2 mount` directly against the hostile TC=1->TCP:53
#       or blackhole DNS server.
set -euo pipefail

BIN_PATH="${1:-curl_dns_probe}"
ARG2="${2:-}"
ARG3="${3:-}"
ITERATIONS="${ITERATIONS:-3}"
TIMEOUT_MS="${TIMEOUT_MS:-1500}"

# Auto-detect whether caller passed `curl_dns_probe` or `ossfs2`.
IS_PROBE=0
if [ "${ARG3}" = "probe" ] || [[ "$(basename "$BIN_PATH")" == *curl_dns_probe* ]]; then
  IS_PROBE=1
fi

if ! command -v unshare >/dev/null 2>&1; then
  echo "SKIP: unshare(1) not available"
  exit 0
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "SKIP: python3 not available"
  exit 0
fi

TMP_DIR="$(mktemp -d /tmp/ossfs2_dns_timeout.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

# Check whether target binary links a c-ares-enabled libcurl.
CARES_DETECTED=0
if command -v ldd >/dev/null 2>&1 && [ -x "$BIN_PATH" ]; then
  if ldd "$BIN_PATH" 2>/dev/null | grep -qi "libcares"; then
    CARES_DETECTED=1
  else
    CURL_SO="$(ldd "$BIN_PATH" 2>/dev/null | awk '/libcurl/{print $3; exit}')"
    if [ -n "${CURL_SO:-}" ] && ldd "$CURL_SO" 2>/dev/null | grep -qi "libcares"; then
      CARES_DETECTED=1
    fi
  fi
fi
if [ "$CARES_DETECTED" -eq 0 ] && command -v nm >/dev/null 2>&1 && [ -x "$BIN_PATH" ]; then
  if nm -u "$BIN_PATH" 2>/dev/null | grep -q "ares_init" || \
     nm "$BIN_PATH" 2>/dev/null | grep -q "ares_library_init"; then
    CARES_DETECTED=1
  fi
fi

# ---------------------------------------------------------------------------
# Mode A: P44-1 3-mode `curl_dns_probe` matrix (ok / udp-drop / tcp-hang x 3)
# ---------------------------------------------------------------------------
if [ "$IS_PROBE" -eq 1 ]; then
  if [ ! -x "$BIN_PATH" ]; then
    echo "FAIL: curl_dns_probe binary not executable: $BIN_PATH"
    exit 1
  fi
  echo "INFO: running 3-mode curl_dns_probe matrix bin=${BIN_PATH} iterations=${ITERATIONS} timeout_ms=${TIMEOUT_MS} cares_ldd=${CARES_DETECTED}"

  cat > "$TMP_DIR/mock_dns_http.py" <<'PYEOF'
#!/usr/bin/env python3
"""3-mode mock DNS (UDP:53 + TCP:53) and HTTP:9000 server for curl_dns_probe."""
import http.server
import json
import os
import socket
import struct
import sys
import threading
import time

MODE = sys.argv[1]  # ok | udp-drop | tcp-hang
STATS_FILE = sys.argv[2]
READY_FILE = sys.argv[3]
DNS_PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 53
HTTP_PORT = int(sys.argv[5]) if len(sys.argv) > 5 else 9000

lock = threading.Lock()
stats = {"mode": MODE, "udp_queries": 0, "tcp_queries": 0, "http_requests": 0}


def flush_stats():
    tmp = STATS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fp:
        json.dump(stats, fp)
    os.replace(tmp, STATS_FILE)


def parse_question(pkt: bytes):
    """Return (question_bytes, qtype, qclass) or (None, 0, 0) on malformed packet."""
    if len(pkt) < 12:
        return None, 0, 0
    off = 12
    n = len(pkt)
    while off < n:
        ln = pkt[off]
        off += 1
        if ln == 0:
            break
        if (ln & 0xC0) != 0:
            return None, 0, 0
        off += ln
    if off + 4 > n:
        return None, 0, 0
    qtype, qclass = struct.unpack("!HH", pkt[off : off + 4])
    return pkt[12 : off + 4], qtype, qclass


def udp_loop(sock: socket.socket):
    while True:
        try:
            data, addr = sock.recvfrom(4096)
        except OSError:
            break
        if len(data) < 12:
            continue
        with lock:
            stats["udp_queries"] += 1
            flush_stats()
        if MODE == "udp-drop":
            continue
        qbytes, qtype, _ = parse_question(data)
        if qbytes is None:
            continue
        txid = data[0:2]
        if MODE == "tcp-hang":
            # QR=1, TC=1 (force TCP:53 retry), RD=1, RA=1
            hdr = txid + struct.pack("!HHHHH", 0x8380, 1, 0, 0, 0)
            reply = hdr + qbytes
        else:
            # MODE == "ok": return A 127.0.0.1 (TTL=0); NOERROR empty for AAAA
            if qtype == 1:
                hdr = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
                ans = struct.pack("!HHHIH4s", 0xC00C, 1, 1, 0, 4, b"\x7f\x00\x00\x01")
                reply = hdr + qbytes + ans
            else:
                hdr = txid + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0)
                reply = hdr + qbytes
        try:
            sock.sendto(reply, addr)
        except OSError:
            pass


def tcp_loop(sock: socket.socket):
    conns = []
    while True:
        try:
            conn, _ = sock.accept()
        except OSError:
            break
        with lock:
            stats["tcp_queries"] += 1
            flush_stats()
        if MODE == "tcp-hang":
            # Intentionally stall forever (never reply or close)
            conns.append(conn)
        else:
            try:
                conn.close()
            except OSError:
                pass


class OkHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with lock:
            stats["http_requests"] += 1
            flush_stats()
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format, *args):
        pass


flush_stats()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
u.bind(("127.0.0.1", DNS_PORT))

t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
t.bind(("127.0.0.1", DNS_PORT))
t.listen(64)

httpd = http.server.ThreadingHTTPServer(("127.0.0.1", HTTP_PORT), OkHandler)

threading.Thread(target=udp_loop, args=(u,), daemon=True).start()
threading.Thread(target=tcp_loop, args=(t,), daemon=True).start()
threading.Thread(target=httpd.serve_forever, daemon=True).start()

with open(READY_FILE, "w", encoding="utf-8") as fp:
    fp.write("ready\n")

while True:
    time.sleep(1)
PYEOF

  cat > "$TMP_DIR/resolv.conf" <<'EOF'
nameserver 127.0.0.1
options timeout:30 attempts:5
EOF

  set +e
  unshare -rmn bash -c "
    set -euo pipefail
    ip link set lo up 2>/dev/null || true
    mount --bind '$TMP_DIR/resolv.conf' /etc/resolv.conf
    for mode in ok udp-drop tcp-hang; do
      STATS='$TMP_DIR/stats_'\"\${mode}\"'.json'
      READY='$TMP_DIR/ready_'\"\${mode}\"
      rm -f \"\$STATS\" \"\$READY\"
      python3 '$TMP_DIR/mock_dns_http.py' \"\$mode\" \"\$STATS\" \"\$READY\" 53 9000 &
      SRV_PID=\$!
      for _ in \$(seq 1 40); do [ -f \"\$READY\" ] && break; sleep 0.05; done
      if [ ! -f \"\$READY\" ]; then
        echo \"FAIL: mock DNS server failed to start for mode=\${mode}\"
        kill \"\$SRV_PID\" 2>/dev/null || true
        exit 1
      fi
      for iter in \$(seq 1 '$ITERATIONS'); do
        HOST=\"probe-\${mode}-\${iter}.invalid\"
        OUT=\$(timeout 12s '$BIN_PATH' \"\$mode\" \"http://\${HOST}:9000/\" '$TIMEOUT_MS')
        RC=\$?
        echo \"[\${mode} #\${iter}] rc=\${RC} \${OUT}\"
        python3 - \"\$mode\" \"\$OUT\" \"\$RC\" '${REQUIRE_CARES:-0}' <<'VEOF'
import json, sys
mode, raw, rc, req_cares = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4] == '1'
res = json.loads(raw)
if req_cares and not res.get('ares_version'):
    sys.exit(f'FAIL: REQUIRE_CARES=1 but ares_version is null: {res}')
if mode == 'ok':
    if rc != 0 or res.get('curl_code') != 0:
        sys.exit(f'FAIL: ok mode expected curl_code=0, got rc={rc} {res}')
else:
    if res.get('cleanup_ms', 999999) > 2000:
        sys.exit(f'FAIL: {mode} cleanup_ms > 2000ms (anti-curl#4852): {res}')
    if rc != 0:
        sys.exit(f'FAIL: {mode} probe exited rc={rc}: {res}')
VEOF
      done
      kill \"\$SRV_PID\" 2>/dev/null || true
      wait \"\$SRV_PID\" 2>/dev/null || true
      python3 - \"\$mode\" \"\$STATS\" <<'SEOF'
import json, sys
mode, path = sys.argv[1], sys.argv[2]
with open(path, encoding='utf-8') as fp:
    st = json.load(fp)
print(f'[{mode} stats] {st}')
if st.get('udp_queries', 0) < 1:
    sys.exit(f'FAIL: {mode} saw 0 UDP DNS queries: {st}')
if mode == 'tcp-hang' and st.get('tcp_queries', 0) < 1:
    sys.exit(f'FAIL: tcp-hang mode saw 0 TCP:53 fallback queries (expected tcp_queries >= 1): {st}')
SEOF
    done
  "
  RC=$?
  set -e
  if [ "$RC" -ne 0 ]; then
    echo "FAIL: 3-mode curl_dns_probe DNS timeout matrix failed (rc=${RC})"
    exit "$RC"
  fi
  echo "PASS: 3-mode curl_dns_probe DNS timeout matrix passed (${ITERATIONS} iterations x ok/udp-drop/tcp-hang)"
  exit 0
fi

# ---------------------------------------------------------------------------
# Mode B: Legacy `ossfs2` binary active_tc1 / blackhole test
# ---------------------------------------------------------------------------
OSSFS2_BIN="$BIN_PATH"
TIMEOUT_SEC="${ARG2:-8}"
MODE="${ARG3:-active_tc1}"  # active_tc1 | blackhole

echo "INFO: ossfs2 binary=${OSSFS2_BIN} cares_detected=${CARES_DETECTED} mode=${MODE}"
if [ "${REQUIRE_CARES:-0}" = "1" ] && [ "$CARES_DETECTED" -ne 1 ]; then
  echo "FAIL: REQUIRE_CARES=1 set but libcares not linked into ${OSSFS2_BIN}"
  exit 1
fi

cat > "$TMP_DIR/tc1_dns_server.py" <<'PYEOF'
#!/usr/bin/env python3
"""Active DNS server: UDP:53 returns TC=1 (forcing TCP retry); TCP:53 accepts & stalls."""
import socket
import struct
import sys
import threading
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 53
READY_FILE = sys.argv[2]

def udp_loop(sock):
    while True:
        try:
            data, addr = sock.recvfrom(4096)
        except OSError:
            break
        if len(data) < 12:
            continue
        txid = data[0:2]
        flags = 0x8380
        qdcount = struct.unpack("!H", data[4:6])[0]
        hdr = txid + struct.pack("!HHHHH", flags, qdcount, 0, 0, 0)
        reply = hdr + data[12:]
        try:
            sock.sendto(reply, addr)
        except OSError:
            pass

def tcp_loop(sock):
    conns = []
    while True:
        try:
            conn, _ = sock.accept()
            conns.append(conn)
        except OSError:
            break

u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
u.bind(("127.0.0.1", PORT))

t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
t.bind(("127.0.0.1", PORT))
t.listen(64)

threading.Thread(target=udp_loop, args=(u,), daemon=True).start()
threading.Thread(target=tcp_loop, args=(t,), daemon=True).start()
with open(READY_FILE, "w") as fp:
    fp.write("ready\n")
while True:
    time.sleep(1)
PYEOF

if [ "$MODE" = "active_tc1" ]; then
  cat > "$TMP_DIR/resolv.conf" <<'EOF'
nameserver 127.0.0.1
options timeout:30 attempts:5
EOF
else
  cat > "$TMP_DIR/resolv.conf" <<'EOF'
nameserver 192.0.2.53
options timeout:1 attempts:1
EOF
fi

cat > "$TMP_DIR/cfg.json" <<'EOF'
{
  "provider": "s3",
  "s3_endpoint": "http://tc1-stall-probe.invalid:9000",
  "s3_bucket": "dns-timeout-test",
  "s3_access_key": "testak",
  "s3_secret_key": "testsk",
  "s3_region": "us-east-1",
  "read_stall_timeout_sec": 2,
  "s3_fast_fail_sec": 2
}
EOF
mkdir -p "$TMP_DIR/mnt"

T0=$(date +%s)
set +e
timeout "${TIMEOUT_SEC}s" unshare -rmn bash -c "
  ip link set lo up 2>/dev/null || true
  mount --bind '$TMP_DIR/resolv.conf' /etc/resolv.conf 2>/dev/null || true
  SRV_PID=''
  if [ '$MODE' = 'active_tc1' ]; then
    python3 '$TMP_DIR/tc1_dns_server.py' 53 '$TMP_DIR/ready' &
    SRV_PID=\$!
    for _ in 1 2 3 4 5 6 7 8 9 10; do [ -f '$TMP_DIR/ready' ] && break; sleep 0.05; done
  fi
  '$OSSFS2_BIN' mount '$TMP_DIR/mnt' --cloud_drive_config='$TMP_DIR/cfg.json' -f
  RC=\$?
  [ -n \"\$SRV_PID\" ] && kill \"\$SRV_PID\" 2>/dev/null || true
  exit \$RC
" >"$TMP_DIR/out.log" 2>&1
RC=$?
set -e
T1=$(date +%s)
ELAPSED=$((T1 - T0))

if [ "$RC" -eq 124 ]; then
  if [ "$MODE" = "active_tc1" ] && [ "$CARES_DETECTED" -eq 0 ]; then
    echo "FAIL: ossfs2 hung past ${TIMEOUT_SEC}s on active TC=1->TCP:53 DNS stall (cares=0: reproduces curl#4852 threaded-resolver pthread_join hang; build with -DOSSFS_REQUIRE_CURL_CARES=ON / -DENABLE_STATIC_CARES_CURL=ON)"
  else
    echo "FAIL: ossfs2 hung past ${TIMEOUT_SEC}s DNS timeout deadline (mode=${MODE}, cares=${CARES_DETECTED})"
  fi
  cat "$TMP_DIR/out.log"
  exit 1
fi
echo "PASS: ossfs2 exited cleanly on ${MODE} DNS stall in ${ELAPSED}s (rc=${RC}, cares=${CARES_DETECTED})"

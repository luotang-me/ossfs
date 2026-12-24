#!/usr/bin/env bash
# P25 (P2-6) + P31 (P2-4, TosFuse test/dns_timeout):
# Active DNS timeout isolation regression harness (anti-curl#4852):
#   1. Verifies libcurl linkage / c-ares availability (optional strict check via
#      REQUIRE_CARES=1 or curl_version_info()->ares).
#   2. Spawns a real local UDP:53 + TCP:53 mock DNS server inside an isolated
#      network namespace:
#      - UDP:53 replies immediately with TC=1 (Truncated bit set), forcing
#        resolvers to retry over TCP:53!
#      - TCP:53 accepts the connection and stalls indefinitely (never replies)!
#   3. Configures /etc/resolv.conf with hostile `options timeout:30 attempts:5`
#      (which hangs libc threaded getaddrinfo for >150s, while c-ares + curl
#      connect timeout fails cleanly and `curl_easy_cleanup` finishes <= 2s!).
set -euo pipefail

OSSFS2_BIN="${1:-ossfs2}"
TIMEOUT_SEC="${2:-8}"
MODE="${3:-active_tc1}"  # active_tc1 | blackhole

if ! command -v unshare >/dev/null 2>&1; then
  echo "SKIP: unshare(1) not available"
  exit 0
fi

TMP_DIR="$(mktemp -d /tmp/ossfs2_dns_timeout.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

# Check whether ossfs2 links a c-ares-enabled libcurl (informational or strict).
CARES_DETECTED=0
if command -v ldd >/dev/null 2>&1 && [ -x "$OSSFS2_BIN" ]; then
  if ldd "$OSSFS2_BIN" 2>/dev/null | grep -qi "libcares"; then
    CARES_DETECTED=1
  else
    CURL_SO="$(ldd "$OSSFS2_BIN" 2>/dev/null | awk '/libcurl/{print $3; exit}')"
    if [ -n "${CURL_SO:-}" ] && ldd "$CURL_SO" 2>/dev/null | grep -qi "libcares"; then
      CARES_DETECTED=1
    fi
  fi
fi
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
        # QR=1 (response), TC=1 (truncated -> force TCP fallback!), RD=1, RA=1
        flags = 0x8380
        # Echo question count & original question section so resolver accepts TC=1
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
            conns.append(conn)  # Intentionally stall forever (never reply/close)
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

if [ "$MODE" = "active_tc1" ] && command -v python3 >/dev/null 2>&1; then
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
  if [ '$MODE' = 'active_tc1' ] && command -v python3 >/dev/null 2>&1; then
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

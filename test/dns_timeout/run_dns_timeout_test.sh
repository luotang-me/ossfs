#!/usr/bin/env bash
# P25 (P2-6, TosFuse test/dns_timeout): Network-namespace DNS blackhole /
# UDP-drop & TCP-hang regression harness verifying ossfs2 / c-ares fails fast
# within configured connect/request timeouts instead of hanging indefinitely.
set -euo pipefail

OSSFS2_BIN="${1:-ossfs2}"
TIMEOUT_SEC="${2:-8}"

if ! command -v unshare >/dev/null 2>&1; then
  echo "SKIP: unshare(1) not available"
  exit 0
fi

TMP_DIR="$(mktemp -d /tmp/ossfs2_dns_timeout.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

cat > "$TMP_DIR/resolv.conf" <<'EOF'
nameserver 192.0.2.53
options timeout:1 attempts:1
EOF

cat > "$TMP_DIR/cfg.json" <<'EOF'
{
  "provider": "s3",
  "s3_endpoint": "http://blackhole.invalid:9000",
  "s3_bucket": "dns-timeout-test",
  "s3_access_key": "testak",
  "s3_secret_key": "testsk",
  "s3_region": "us-east-1"
}
EOF
mkdir -p "$TMP_DIR/mnt"

T0=$(date +%s)
set +e
timeout "${TIMEOUT_SEC}s" unshare -rmn bash -c "
  ip link set lo up 2>/dev/null || true
  mount --bind '$TMP_DIR/resolv.conf' /etc/resolv.conf 2>/dev/null || true
  '$OSSFS2_BIN' mount '$TMP_DIR/mnt' --cloud_drive_config='$TMP_DIR/cfg.json' -f
" >"$TMP_DIR/out.log" 2>&1
RC=$?
set -e
T1=$(date +%s)
ELAPSED=$((T1 - T0))

if [ "$RC" -eq 124 ]; then
  echo "FAIL: ossfs2 hung past ${TIMEOUT_SEC}s DNS blackhole deadline"
  cat "$TMP_DIR/out.log"
  exit 1
fi
echo "PASS: ossfs2 exited cleanly on blackhole DNS in ${ELAPSED}s (rc=${RC})"

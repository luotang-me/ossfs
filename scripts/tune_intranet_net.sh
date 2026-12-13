#!/usr/bin/env bash
# High-speed intranet (10GbE / 25GbE / 100GbE+) Linux TCP/NIC/kTLS audit & tuning
# helper for ossfs2 CloudDrive / Object Storage mounts.
#
# Usage:
#   scripts/tune_intranet_net.sh --check [--iface <nic>]
#   scripts/tune_intranet_net.sh --apply --dry-run [--iface <nic>] [--cc bbr|dctcp]
#   scripts/tune_intranet_net.sh --apply [--iface <nic>] [--cc bbr|dctcp] [--mtu 9000]
set -euo pipefail

MODE="check"
DRY_RUN=0
IFACE=""
CC_ALGO="bbr"
TARGET_MTU=""
MAX_BUF=$((64 * 1024 * 1024))

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) MODE="check"; shift ;;
    --apply) MODE="apply"; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --iface) IFACE="${2:-}"; shift 2 ;;
    --cc) CC_ALGO="${2:-bbr}"; shift 2 ;;
    --mtu) TARGET_MTU="${2:-}"; shift 2 ;;
    --max-buf) MAX_BUF="${2:-$MAX_BUF}"; shift 2 ;;
    -h|--help)
      sed -n '2,10p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

run_or_echo() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] $*"
  else
    echo "[apply] $*"
    "$@"
  fi
}

read_sysctl() {
  sysctl -n "$1" 2>/dev/null || echo "<unavailable>"
}

echo "=== ossfs2 High-Speed Intranet Network Audit ==="
echo "Kernel: $(uname -r)"
echo "CPUs:   $(nproc)"

echo ""
echo "--- 1. TCP Buffer & Congestion Control ---"
printf "  %-38s = %s (rec >= %d)\n" "net.core.rmem_max" "$(read_sysctl net.core.rmem_max)" "$MAX_BUF"
printf "  %-38s = %s (rec >= %d)\n" "net.core.wmem_max" "$(read_sysctl net.core.wmem_max)" "$MAX_BUF"
printf "  %-38s = %s (rec: 4096 131072 %d)\n" "net.ipv4.tcp_rmem" "$(read_sysctl net.ipv4.tcp_rmem)" "$MAX_BUF"
printf "  %-38s = %s (rec: 4096 65536 %d)\n" "net.ipv4.tcp_wmem" "$(read_sysctl net.ipv4.tcp_wmem)" "$MAX_BUF"
printf "  %-38s = %s (rec: 0)\n" "net.ipv4.tcp_slow_start_after_idle" "$(read_sysctl net.ipv4.tcp_slow_start_after_idle)"
printf "  %-38s = %s (rec: 1)\n" "net.ipv4.tcp_mtu_probing" "$(read_sysctl net.ipv4.tcp_mtu_probing)"
printf "  %-38s = %s (rec >= 16384)\n" "net.core.netdev_max_backlog" "$(read_sysctl net.core.netdev_max_backlog)"
printf "  %-38s = %s (available: %s)\n" "net.ipv4.tcp_congestion_control" \
  "$(read_sysctl net.ipv4.tcp_congestion_control)" \
  "$(read_sysctl net.ipv4.tcp_available_congestion_control)"
printf "  %-38s = %s (rec: fq for bbr)\n" "net.core.default_qdisc" "$(read_sysctl net.core.default_qdisc)"

echo ""
echo "--- 2. Kernel TLS (kTLS) & RDMA / SMC-R Capabilities ---"
ULP="$(read_sysctl net.ipv4.tcp_available_ulp)"
if [[ " $ULP " == *" tls "* ]]; then
  echo "  kTLS (TCP_ULP tls):  ENABLED ($ULP)"
elif grep -qs "CONFIG_TLS=y" "/boot/config-$(uname -r)" 2>/dev/null; then
  echo "  kTLS (CONFIG_TLS=y): BUILT-IN (tcp_available_ulp='$ULP')"
else
  echo "  kTLS:                NOT DETECTED (load 'modprobe tls' if available)"
fi
if command -v smc_run >/dev/null 2>&1; then
  echo "  SMC-R (smc_run):     AVAILABLE ($(command -v smc_run))"
else
  echo "  SMC-R (smc_run):     not installed (optional for RoCE v2 transparent RDMA)"
fi

if [[ -n "$IFACE" ]]; then
  echo ""
  echo "--- 3. NIC Interface ($IFACE) ---"
  if ip link show dev "$IFACE" >/dev/null 2>&1; then
    ip -brief link show dev "$IFACE"
    if command -v ethtool >/dev/null 2>&1; then
      ethtool -l "$IFACE" 2>/dev/null | sed 's/^/  /' || true
      ethtool -k "$IFACE" 2>/dev/null | grep -E "tcp-segmentation-offload|generic-receive-offload|rx-checksumming|tx-checksumming|tls-hw" | sed 's/^/  /' || true
    fi
  else
    echo "  ERROR: interface '$IFACE' not found" >&2
    exit 1
  fi
fi

if [[ "$MODE" == "check" ]]; then
  echo ""
  echo "Audit complete (read-only). Run with '--apply --dry-run' or '--apply' to tune."
  exit 0
fi

echo ""
echo "=== Applying High-Speed Intranet Kernel Tuning ==="
if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "ERROR: --apply requires root privileges" >&2
  exit 1
fi

run_or_echo sysctl -w "net.core.rmem_max=${MAX_BUF}"
run_or_echo sysctl -w "net.core.wmem_max=${MAX_BUF}"
run_or_echo sysctl -w "net.ipv4.tcp_rmem=4096 131072 ${MAX_BUF}"
run_or_echo sysctl -w "net.ipv4.tcp_wmem=4096 65536 ${MAX_BUF}"
run_or_echo sysctl -w "net.ipv4.tcp_slow_start_after_idle=0"
run_or_echo sysctl -w "net.ipv4.tcp_mtu_probing=1"
run_or_echo sysctl -w "net.core.netdev_max_backlog=32768"

AVAIL_CC="$(read_sysctl net.ipv4.tcp_available_congestion_control)"
if [[ " $AVAIL_CC " == *" $CC_ALGO "* ]]; then
  if [[ "$CC_ALGO" == "bbr" ]]; then
    run_or_echo sysctl -w "net.core.default_qdisc=fq"
  elif [[ "$CC_ALGO" == "dctcp" ]]; then
    run_or_echo sysctl -w "net.ipv4.tcp_ecn=1"
  fi
  run_or_echo sysctl -w "net.ipv4.tcp_congestion_control=${CC_ALGO}"
else
  echo "[warn] congestion control '${CC_ALGO}' not in '${AVAIL_CC}', skipping"
fi

if [[ -n "$IFACE" && -n "$TARGET_MTU" ]]; then
  run_or_echo ip link set dev "$IFACE" mtu "$TARGET_MTU"
fi

echo "Done."

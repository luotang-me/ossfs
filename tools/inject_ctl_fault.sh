#!/usr/bin/env bash
# P25 (P2-6): Control-plane fault injection helper for live ossfs2 UDS sockets.
# Supports injecting/clearing failpoints, toggling QoS write protection, and
# capturing debug-bundle / lock-list diagnostics without restarting mounts.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  inject_ctl_fault.sh --socket <uds_path> <action> [args...]

Actions:
  failpoint-set <name> <errno|delay|delay_ms> <val> [times]
  failpoint-clear
  failpoint-status
  qos-readonly-on
  qos-reset
  debug-bundle
  lock-list
EOF
}

SOCK=""
while [ $# -gt 0 ]; do
  case "$1" in
    --socket|-s)
      SOCK="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      break
      ;;
  esac
done

if [ -z "$SOCK" ] || [ $# -lt 1 ]; then
  usage >&2
  exit 2
fi

BIN="${OSSFS2_BIN:-ossfs2}"
ACTION="$1"
shift

case "$ACTION" in
  failpoint-set)
    [ $# -ge 3 ] || { echo "ERROR: failpoint-set requires <name> <errno|delay|delay_ms> <val> [times]" >&2; exit 2; }
    FP_NAME="$1"
    FP_KIND="$2"
    shift 2
    # P31: Unify `delay` and `delay_ms` across both UDS endpoints.
    if [ "$FP_KIND" = "delay" ]; then
      FP_KIND="delay_ms"
    fi
    exec "$BIN" admin --socket "$SOCK" cd-failpoint set "$FP_NAME" "$FP_KIND" "$@"
    ;;
  failpoint-clear)
    exec "$BIN" admin --socket "$SOCK" cd-failpoint clear
    ;;
  failpoint-status)
    exec "$BIN" admin --socket "$SOCK" cd-failpoint status
    ;;
  qos-readonly-on)
    exec "$BIN" admin --socket "$SOCK" cd-qos set disable_data_write=1 disable_metadata_write=1
    ;;
  qos-reset)
    exec "$BIN" admin --socket "$SOCK" cd-qos reset
    ;;
  debug-bundle)
    exec "$BIN" admin --socket "$SOCK" debug-bundle
    ;;
  lock-list)
    exec "$BIN" admin --socket "$SOCK" lock-list
    ;;
  *)
    echo "ERROR: unknown action: $ACTION" >&2
    usage >&2
    exit 2
    ;;
esac

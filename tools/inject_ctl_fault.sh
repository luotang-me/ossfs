#!/usr/bin/env bash
# P25 (P2-6) + P55 (P1-39): Full control-plane & host/script chaos fault
# injection helper for live ossfs2 UDS sockets and host/mount-script resilience.
# Supports:
#   - Live UDS failpoints (errno/delay_ms), QoS protection, debug-bundle, lock-list
#   - Host/script chaos: script-hang, script-errno, sockdir-displace (auto-restored
#     on EXIT or via recover-all), lock-hold contention, and recover-all.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  inject_ctl_fault.sh --socket <uds_path> <action> [args...]
  inject_ctl_fault.sh --state-dir <dir> <host-chaos-action> [args...]

UDS Actions:
  failpoint-set <name> <errno|delay|delay_ms> <val> [times]
  failpoint-clear
  failpoint-status
  qos-readonly-on
  qos-reset
  debug-bundle
  lock-list

Host / Script Chaos Actions (P55 P1-39):
  script-hang <target_script> <sleep_sec>
  script-errno <target_script> <exit_code>
  sockdir-displace <sock_dir> [hold_sec]
  lock-hold <lock_file> <hold_sec>
  recover-all
EOF
}

SOCK=""
STATE_DIR="${OSSFS2_FAULT_STATE_DIR:-/tmp/ossfs2_ctl_fault_state}"
while [ $# -gt 0 ]; do
  case "$1" in
    --socket|-s)
      SOCK="${2:-}"
      shift 2
      ;;
    --state-dir)
      STATE_DIR="${2:-}"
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

if [ $# -lt 1 ]; then
  usage >&2
  exit 2
fi

BIN="${OSSFS2_BIN:-ossfs2}"
ACTION="$1"
shift

recover_all_faults() {
  mkdir -p "$STATE_DIR"
  local restored=0
  if [ -f "$STATE_DIR/displaced_dirs.tsv" ]; then
    while IFS=$'\t' read -r orig moved; do
      [ -n "$orig" ] && [ -n "$moved" ] || continue
      if [ -e "$moved" ] && [ ! -e "$orig" ]; then
        mv "$moved" "$orig"
        restored=$((restored + 1))
      fi
    done < "$STATE_DIR/displaced_dirs.tsv"
    rm -f "$STATE_DIR/displaced_dirs.tsv"
  fi
  if [ -f "$STATE_DIR/script_backups.tsv" ]; then
    while IFS=$'\t' read -r orig bak; do
      [ -n "$orig" ] && [ -n "$bak" ] || continue
      if [ -e "$bak" ]; then
        mv -f "$bak" "$orig"
        restored=$((restored + 1))
      fi
    done < "$STATE_DIR/script_backups.tsv"
    rm -f "$STATE_DIR/script_backups.tsv"
  fi
  echo "RECOVERED count=${restored}"
}

case "$ACTION" in
  script-hang)
    [ $# -ge 2 ] || { echo "ERROR: script-hang requires <script_path> <sleep_sec>" >&2; exit 2; }
    TARGET="$1"; SLEEP_SEC="$2"
    [ -f "$TARGET" ] || { echo "ERROR: script not found: $TARGET" >&2; exit 1; }
    mkdir -p "$STATE_DIR"
    BAK="${STATE_DIR}/$(basename "$TARGET").bak.$$"
    cp -p "$TARGET" "$BAK"
    printf '%s\t%s\n' "$TARGET" "$BAK" >> "$STATE_DIR/script_backups.tsv"
    cat > "$TARGET" <<EOF
#!/usr/bin/env bash
sleep ${SLEEP_SEC}
exec "${BAK}" "\$@"
EOF
    chmod +x "$TARGET"
    echo "INJECTED script-hang target=${TARGET} sleep=${SLEEP_SEC}"
    exit 0
    ;;
  script-errno)
    [ $# -ge 2 ] || { echo "ERROR: script-errno requires <script_path> <exit_code>" >&2; exit 2; }
    TARGET="$1"; EXIT_CODE="$2"
    [ -f "$TARGET" ] || { echo "ERROR: script not found: $TARGET" >&2; exit 1; }
    mkdir -p "$STATE_DIR"
    BAK="${STATE_DIR}/$(basename "$TARGET").bak.$$"
    cp -p "$TARGET" "$BAK"
    printf '%s\t%s\n' "$TARGET" "$BAK" >> "$STATE_DIR/script_backups.tsv"
    cat > "$TARGET" <<EOF
#!/usr/bin/env bash
exit ${EXIT_CODE}
EOF
    chmod +x "$TARGET"
    echo "INJECTED script-errno target=${TARGET} exit_code=${EXIT_CODE}"
    exit 0
    ;;
  sockdir-displace)
    [ $# -ge 1 ] || { echo "ERROR: sockdir-displace requires <sock_dir> [hold_sec]" >&2; exit 2; }
    SDIR="$1"; HOLD_SEC="${2:-0}"
    [ -d "$SDIR" ] || { echo "ERROR: directory not found: $SDIR" >&2; exit 1; }
    mkdir -p "$STATE_DIR"
    MOVED="${SDIR}.displaced.$$"
    mv "$SDIR" "$MOVED"
    printf '%s\t%s\n' "$SDIR" "$MOVED" >> "$STATE_DIR/displaced_dirs.tsv"
    if [ "$HOLD_SEC" -gt 0 ] 2>/dev/null; then
      trap 'recover_all_faults >/dev/null 2>&1 || true' EXIT INT TERM
      sleep "$HOLD_SEC"
      recover_all_faults
      trap - EXIT INT TERM
    else
      echo "INJECTED sockdir-displace orig=${SDIR} moved=${MOVED}"
    fi
    exit 0
    ;;
  lock-hold)
    [ $# -ge 2 ] || { echo "ERROR: lock-hold requires <lock_file> <hold_sec>" >&2; exit 2; }
    LFILE="$1"; HOLD_SEC="$2"
    exec 9>"$LFILE"
    flock -x 9
    echo "LOCK_ACQUIRED file=${LFILE} hold_sec=${HOLD_SEC}"
    sleep "$HOLD_SEC"
    exit 0
    ;;
  recover-all)
    recover_all_faults
    exit 0
    ;;
esac

if [ -z "$SOCK" ]; then
  usage >&2
  exit 2
fi

case "$ACTION" in
  failpoint-set)
    [ $# -ge 3 ] || { echo "ERROR: failpoint-set requires <name> <errno|delay|delay_ms> <val> [times]" >&2; exit 2; }
    FP_NAME="$1"
    FP_KIND="$2"
    shift 2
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

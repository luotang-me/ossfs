#!/usr/bin/env bash
# P56 (P0-B03) + P74 (G71-P0-36): Blue/Green timestamped systemd unit
# zero-downtime rollover (inspired by ByteFuse tools/reload_fusedaemon.sh).
# - Preserves original unit ExecStart / Environment flags when no template given
# - Writes candidate unit via `dd conv=fsync,notrunc` for power-loss durability
# - Coordinates exclusive `monitor.lock` handover (stop old + wait lock release)
#   so the new monitor candidate never collides and exits EX_TEMPFAIL (75)
# - Verifies candidate health via check_uds_ready.sh AND systemd ActiveState /
#   ExecMainStatus (eliminating Type=simple false success on immediate exit 75)
# - Preserves failed candidate unit as `.retired` and restores previous unit
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SERVICE_PREFIX="${1:-ossfs2-pool}"
UNIT_DIR="${OSSFS2_SYSTEMD_DIR:-/etc/systemd/system}"
TEMPLATE="${OSSFS2_UNIT_TEMPLATE:-}"
SYSTEMCTL="${OSSFS2_SYSTEMCTL_BIN:-systemctl}"
CHECK_UDS_READY="${OSSFS2_CHECK_UDS_READY:-}"
if [ -z "$CHECK_UDS_READY" ]; then
  if [ -x "/usr/local/bin/check_uds_ready.sh" ]; then
    CHECK_UDS_READY="/usr/local/bin/check_uds_ready.sh"
  elif [ -x "${SCRIPT_DIR}/check_uds_ready.sh" ]; then
    CHECK_UDS_READY="${SCRIPT_DIR}/check_uds_ready.sh"
  fi
fi

TS="$(date -u +%Y%m%d%H%M%S)"
CANDIDATE="${SERVICE_PREFIX}-${TS}.service"
CANDIDATE_PATH="${UNIT_DIR}/${CANDIDATE}"
ACTIVE_LINK="${UNIT_DIR}/${SERVICE_PREFIX}-active.service"

mkdir -p "$UNIT_DIR"

PREV_TARGET=""
if [ -L "$ACTIVE_LINK" ] || [ -e "$ACTIVE_LINK" ]; then
  PREV_TARGET="$(readlink -f "$ACTIVE_LINK" 2>/dev/null || true)"
fi

SOURCE_UNIT=""
if [ -n "$PREV_TARGET" ] && [ -r "$PREV_TARGET" ]; then
  SOURCE_UNIT="$PREV_TARGET"
elif [ -r "${UNIT_DIR}/${SERVICE_PREFIX}.service" ]; then
  SOURCE_UNIT="${UNIT_DIR}/${SERVICE_PREFIX}.service"
elif [ -r "/usr/lib/systemd/system/${SERVICE_PREFIX}.service" ]; then
  SOURCE_UNIT="/usr/lib/systemd/system/${SERVICE_PREFIX}.service"
fi

# Extract ExecStart and Environment/EnvironmentFile lines from existing unit to
# preserve operator flags across rollovers.
PRESERVED_EXEC=""
PRESERVED_ENV_LINES=""
if [ -n "$SOURCE_UNIT" ]; then
  PRESERVED_EXEC="$(awk '/^ExecStart=/{sub(/^ExecStart=/, ""); print; exit}' "$SOURCE_UNIT" || true)"
  PRESERVED_ENV_LINES="$(grep -E '^(Environment|EnvironmentFile)=' "$SOURCE_UNIT" || true)"
fi

LOCK_PATH="${OSSFS2_LOCK_PATH:-}"
READY_SOCK="${OSSFS2_READY_SOCK:-}"
READY_MODE="${OSSFS2_READY_MODE:-}"
LOCK_WAIT_SEC="${OSSFS2_LOCK_WAIT_SEC:-10}"
READY_TIMEOUT_SEC="${OSSFS2_READY_TIMEOUT_SEC:-15}"

EXEC_LINE="${OSSFS2_EXEC_START:-$PRESERVED_EXEC}"
if [ -z "$EXEC_LINE" ]; then
  EXEC_LINE="/usr/local/lib/ossfs2/fusemonitor_run --lock ${LOCK_PATH:-/run/ossfs2/monitor.lock} --metrics-socket ${READY_SOCK:-/run/ossfs2/monitor.sock}"
fi

# Infer --lock / --metrics-socket / --socket from ExecStart if not overridden.
if [ -z "$LOCK_PATH" ]; then
  LOCK_PATH="$(printf '%s\n' "$EXEC_LINE" | sed -nE 's/.*--lock[= ]([^[:space:]]+).*/\1/p' | head -n1 || true)"
  if [ -z "$LOCK_PATH" ] && [[ "$EXEC_LINE" == *"monitor"* ]]; then
    LOCK_PATH="/run/ossfs2/monitor.lock"
  fi
fi
if [ -z "$READY_SOCK" ]; then
  READY_SOCK="$(printf '%s\n' "$EXEC_LINE" | sed -nE 's/.*--(metrics-socket|socket)[= ]([^[:space:]]+).*/\2/p' | head -n1 || true)"
  if [ -z "$READY_SOCK" ] && [[ "$EXEC_LINE" == *"monitor"* ]]; then
    READY_SOCK="/run/ossfs2/monitor.sock"
  fi
fi
if [ -z "$READY_MODE" ]; then
  if [[ "$EXEC_LINE" == *"monitor"* ]] || [[ "$EXEC_LINE" == *"controller"* ]]; then
    READY_MODE="http"
  else
    READY_MODE="uds"
  fi
fi

if [ -n "$TEMPLATE" ] && [ -r "$TEMPLATE" ]; then
  UNIT_BODY="$(cat "$TEMPLATE")"
else
  ENV_BLOCK="${PRESERVED_ENV_LINES}"
  if [ -z "$ENV_BLOCK" ]; then
    ENV_BLOCK='Environment="RES_OPTIONS=timeout:1 attempts:1"
Environment="OSSFS2_PRCTL_EXEC=/usr/local/bin/ossfs2-prctl-exec"'
  fi
  READY_POST_LINE=""
  if [ -n "$READY_SOCK" ]; then
    if [ "$READY_MODE" = "http" ]; then
      READY_POST_LINE="ExecStartPost=/bin/sh -c 'if [ -x /usr/local/bin/check_uds_ready.sh ]; then /usr/local/bin/check_uds_ready.sh --http ${READY_SOCK} ${READY_TIMEOUT_SEC}; fi'"
    else
      READY_POST_LINE="ExecStartPost=/bin/sh -c 'if [ -x /usr/local/bin/check_uds_ready.sh ]; then /usr/local/bin/check_uds_ready.sh ${READY_SOCK} ${READY_TIMEOUT_SEC}; fi'"
    fi
  fi
  UNIT_BODY="[Unit]
Description=OSSFS2 Blue/Green Daemon (${CANDIDATE})
After=network-online.target
PartOf=ossfs2.target

[Service]
Type=simple
${ENV_BLOCK}
ExecStart=${EXEC_LINE}
${READY_POST_LINE}
Restart=on-failure
KillMode=mixed
Slice=ossfs2-pool.slice
"
fi

# Atomic power-loss-safe unit write (`dd conv=fsync,notrunc`).
TMP_UNIT="${CANDIDATE_PATH}.tmp.$$"
printf '%s' "$UNIT_BODY" | dd of="$TMP_UNIT" conv=fsync,notrunc status=none
mv -f "$TMP_UNIT" "$CANDIDATE_PATH"

if [ "${OSSFS2_DRY_RUN:-0}" = "1" ]; then
  if [ "${OSSFS2_SIMULATE_CANDIDATE_FAIL:-0}" = "1" ]; then
    mv -f "$CANDIDATE_PATH" "${CANDIDATE_PATH}.retired"
    echo "ROLLOVER_FAILED retired=${CANDIDATE_PATH}.retired"
    exit 1
  fi
  ln -sfn "$CANDIDATE_PATH" "$ACTIVE_LINK"
  echo "DRY_RUN_ROLLOVER candidate=${CANDIDATE} active_link=${ACTIVE_LINK} lock=${LOCK_PATH:-none} sock=${READY_SOCK:-none}"
  exit 0
fi

wait_for_lock_release() {
  local lp="$1"
  local timeout_s="$2"
  [ -z "$lp" ] && return 0
  [ ! -e "$lp" ] && return 0
  if command -v flock >/dev/null 2>&1; then
    local deadline=$(( $(date +%s) + timeout_s ))
    while true; do
      if flock -n "$lp" true 2>/dev/null; then
        return 0
      fi
      if [ "$(date +%s)" -ge "$deadline" ]; then
        return 1
      fi
      sleep 0.1
    done
  fi
  return 0
}

verify_candidate_active_and_ready() {
  local unit="$1"
  # 1. Verify UDS readiness gate when socket + probe script exist.
  if [ -n "$READY_SOCK" ] && [ -n "$CHECK_UDS_READY" ] && [ -x "$CHECK_UDS_READY" ]; then
    if [ "$READY_MODE" = "http" ]; then
      if ! "$CHECK_UDS_READY" --http "$READY_SOCK" "$READY_TIMEOUT_SEC" >/dev/null; then
        echo "ERROR: candidate ${unit} failed HTTP UDS readiness check on ${READY_SOCK}" >&2
        return 1
      fi
    else
      if ! "$CHECK_UDS_READY" "$READY_SOCK" "$READY_TIMEOUT_SEC" >/dev/null; then
        echo "ERROR: candidate ${unit} failed UDS readiness check on ${READY_SOCK}" >&2
        return 1
      fi
    fi
  fi
  # 2. Verify systemd did not immediately exit (e.g. Type=simple exit 75 on lock conflict).
  local state_out active_state main_status
  state_out="$("$SYSTEMCTL" show -p ActiveState -p ExecMainStatus "$unit" 2>/dev/null || true)"
  active_state="$(printf '%s\n' "$state_out" | awk -F= '/^ActiveState=/{print $2; exit}')"
  main_status="$(printf '%s\n' "$state_out" | awk -F= '/^ExecMainStatus=/{print $2; exit}')"
  if [ -n "$active_state" ] && [ "$active_state" != "active" ]; then
    echo "ERROR: candidate ${unit} is not active (ActiveState=${active_state}, ExecMainStatus=${main_status:-unknown})" >&2
    return 1
  fi
  if [ "${main_status:-0}" = "75" ]; then
    echo "ERROR: candidate ${unit} exited with EX_TEMPFAIL (75)" >&2
    return 1
  fi
  return 0
}

PREV_UNIT=""
if [ -n "$PREV_TARGET" ] && [ "$PREV_TARGET" != "$CANDIDATE_PATH" ]; then
  PREV_UNIT="$(basename "$PREV_TARGET")"
elif "$SYSTEMCTL" is-active --quiet "${SERVICE_PREFIX}.service" 2>/dev/null; then
  PREV_UNIT="${SERVICE_PREFIX}.service"
fi

"$SYSTEMCTL" daemon-reload

STOPPED_PREV=0
# If the service uses an exclusive leader lock (e.g. monitor.lock), perform a
# graceful stop-old -> wait-lock-release handover BEFORE starting the candidate
# so the candidate never hits EX_TEMPFAIL=75 while the old unit still holds the lock.
if [ -n "$LOCK_PATH" ] && [ -n "$PREV_UNIT" ]; then
  "$SYSTEMCTL" stop "$PREV_UNIT" 2>/dev/null || true
  STOPPED_PREV=1
  if ! wait_for_lock_release "$LOCK_PATH" "$LOCK_WAIT_SEC"; then
    echo "ERROR: lock ${LOCK_PATH} remained held after stopping ${PREV_UNIT}" >&2
    mv -f "$CANDIDATE_PATH" "${CANDIDATE_PATH}.retired"
    "$SYSTEMCTL" daemon-reload || true
    "$SYSTEMCTL" start "$PREV_UNIT" 2>/dev/null || true
    echo "ROLLOVER_FAILED retired=${CANDIDATE_PATH}.retired"
    exit 1
  fi
fi

START_OK=1
if ! "$SYSTEMCTL" start "$CANDIDATE"; then
  START_OK=0
elif ! verify_candidate_active_and_ready "$CANDIDATE"; then
  START_OK=0
fi

if [ "$START_OK" -ne 1 ]; then
  "$SYSTEMCTL" stop "$CANDIDATE" 2>/dev/null || true
  mv -f "$CANDIDATE_PATH" "${CANDIDATE_PATH}.retired"
  "$SYSTEMCTL" daemon-reload || true
  if [ "$STOPPED_PREV" -eq 1 ] && [ -n "$PREV_UNIT" ]; then
    "$SYSTEMCTL" start "$PREV_UNIT" 2>/dev/null || true
  fi
  echo "ROLLOVER_FAILED retired=${CANDIDATE_PATH}.retired"
  echo "ERROR: candidate ${CANDIDATE} failed; preserved as ${CANDIDATE_PATH}.retired" >&2
  exit 1
fi

ln -sfn "$CANDIDATE_PATH" "$ACTIVE_LINK"
if [ "$STOPPED_PREV" -eq 0 ] && [ -n "$PREV_UNIT" ]; then
  "$SYSTEMCTL" stop "$PREV_UNIT" 2>/dev/null || true
fi
echo "ROLLOVER_OK active=${CANDIDATE}"

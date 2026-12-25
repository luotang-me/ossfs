#!/usr/bin/env bash
# P66 (G63-P0-31) + P74 (G71-P0-37): RPM/DEB post-upgrade hook.
# Reloads systemd unit definitions, validates the newly installed binary and
# capability manifest, and detects schema downgrades requiring rollback sealing.
set -euo pipefail

PREFIX="${OSSFS2_PREFIX:-/usr/local}"
RUN_DIR="${OSSFS2_RUN_DIR:-/run/ossfs2}"
MOUNTINFO_PATH="${OSSFS2_MOUNTINFO_PATH:-/proc/self/mountinfo}"
BIN_FILE="${OSSFS2_BIN:-${PREFIX}/bin/ossfs2}"
CAP_FILE="${OSSFS2_CAPABILITY_FILE:-${PREFIX}/share/ossfs2/ossfs2.capability}"
PREV_CAP_FILE="${RUN_DIR}/prev.capability"

if [ "${OSSFS2_SKIP_SYSTEMCTL:-0}" != "1" ] && [ "$(id -u)" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl --no-ask-password daemon-reload >/dev/null 2>&1 || true
fi

if [ ! -x "$BIN_FILE" ]; then
  echo "ERROR: ossfs2 post-upgrade validation failed: ${BIN_FILE} is missing or not executable" >&2
  exit 1
fi

extract_schema_ver() {
  local f="$1"
  [ -r "$f" ] || { echo ""; return 0; }
  awk -F= '/^[[:space:]]*(schema_version|format_version)[[:space:]]*=/{gsub(/[[:space:]]/, "", $2); print $2; exit}' "$f" 2>/dev/null || true
}

NEW_VER="$(extract_schema_ver "$CAP_FILE")"
PREV_VER="$(extract_schema_ver "$PREV_CAP_FILE")"

if [ -f "$CAP_FILE" ] && [ -n "$NEW_VER" ]; then
  if ! [[ "$NEW_VER" =~ ^[0-9]+$ ]]; then
    echo "ERROR: ossfs2 post-upgrade validation failed: invalid schema_version '${NEW_VER}' in ${CAP_FILE}" >&2
    exit 1
  fi
fi

if [ -n "$PREV_VER" ] && [ -n "$NEW_VER" ] && [[ "$PREV_VER" =~ ^[0-9]+$ ]] && [[ "$NEW_VER" =~ ^[0-9]+$ ]]; then
  if [ "$NEW_VER" -lt "$PREV_VER" ]; then
    echo "WARN: ossfs2 schema downgrade detected (prev=${PREV_VER} -> new=${NEW_VER}); seal active slots with ossfs2_rollback.sh before daemon restart." >&2
  fi
fi

rm -f "${RUN_DIR}/pre_upgrade.state" 2>/dev/null || true
exit 0

#!/usr/bin/env bash
# P66 (G63-P0-31) + P74 (G71-P0-37): RPM/DEB pre-upgrade safety hook.
# Snapshots live binaries & capability manifest, runs FaaS pool upgrade
# compatibility precheck, and records active mount count for post_upgrade.sh.
set -euo pipefail

PREFIX="${OSSFS2_PREFIX:-/usr/local}"
RUN_DIR="${OSSFS2_RUN_DIR:-/run/ossfs2}"
BACKUP_DIR="${OSSFS2_BACKUP_DIR:-/var/lib/ossfs2/backup}"
MOUNTINFO_PATH="${OSSFS2_MOUNTINFO_PATH:-/proc/self/mountinfo}"
CAP_FILE="${OSSFS2_CAPABILITY_FILE:-${PREFIX}/share/ossfs2/ossfs2.capability}"
BIN_FILE="${OSSFS2_BIN:-${PREFIX}/bin/ossfs2}"
PRCTL_FILE="${OSSFS2_PRCTL_EXEC:-${PREFIX}/bin/ossfs2-prctl-exec}"
MIN_FREE_MB="${OSSFS2_UPGRADE_MIN_FREE_MB:-64}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

mkdir -p "$RUN_DIR" "$BACKUP_DIR" 2>/dev/null || true

if [ -f "$CAP_FILE" ]; then
  cp -f "$CAP_FILE" "${RUN_DIR}/prev.capability" 2>/dev/null || true
  cp -f "$CAP_FILE" "${BACKUP_DIR}/ossfs2.capability.prev.bak" 2>/dev/null || true
fi
if [ -x "$BIN_FILE" ]; then
  cp -f "$BIN_FILE" "${BACKUP_DIR}/ossfs2.prev.bak" 2>/dev/null || true
fi
if [ -x "$PRCTL_FILE" ]; then
  cp -f "$PRCTL_FILE" "${BACKUP_DIR}/ossfs2-prctl-exec.prev.bak" 2>/dev/null || true
fi

PRECHECK_PY="${OSSFS2_PRECHECK_SCRIPT:-}"
if [ -z "$PRECHECK_PY" ]; then
  if [ -r "${PREFIX}/share/ossfs2/tools/precheck_faas_pool_upgrade.py" ]; then
    PRECHECK_PY="${PREFIX}/share/ossfs2/tools/precheck_faas_pool_upgrade.py"
  elif [ -r "${SCRIPT_DIR}/../../tools/precheck_faas_pool_upgrade.py" ]; then
    PRECHECK_PY="${SCRIPT_DIR}/../../tools/precheck_faas_pool_upgrade.py"
  fi
fi

if [ -n "$PRECHECK_PY" ] && [ -r "$PRECHECK_PY" ] && command -v python3 >/dev/null 2>&1 && [ -x "$BIN_FILE" ]; then
  PRECHECK_ARGS=(
    --binary "$BIN_FILE"
    --state-dir "$RUN_DIR"
    --mountinfo "$MOUNTINFO_PATH"
    --min-free-mb "$MIN_FREE_MB"
  )
  if [ -f "$CAP_FILE" ]; then
    PRECHECK_ARGS+=(--capability-file "$CAP_FILE")
  fi
  if ! python3 "$PRECHECK_PY" "${PRECHECK_ARGS[@]}" >/dev/null; then
    echo "ERROR: ossfs2 pre-upgrade compatibility precheck failed (binary=${BIN_FILE} cap=${CAP_FILE} state_dir=${RUN_DIR})" >&2
    exit 1
  fi
fi

ACTIVE_MOUNTS=0
if [ -r "$MOUNTINFO_PATH" ]; then
  ACTIVE_MOUNTS="$(grep -cE ' - (fuse\.ossfs2|virtiofs) ' "$MOUNTINFO_PATH" 2>/dev/null || true)"
fi
{
  printf 'active_mounts=%s\n' "${ACTIVE_MOUNTS:-0}"
  printf 'prev_cap=%s\n' "${RUN_DIR}/prev.capability"
} > "${RUN_DIR}/pre_upgrade.state" 2>/dev/null || true

exit 0

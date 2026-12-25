#!/usr/bin/env bash
# P55 (P1-37) + P74 (G71-P0-37): RPM/DEB pre-install / pre-upgrade hook.
# Ensures runtime dirs, backs up installed binaries + capability manifest on
# upgrade (`$1 >= 2` for RPM, `$1 = "upgrade"` for DEB), and runs pre_upgrade.sh.
set -euo pipefail

PREFIX="${OSSFS2_PREFIX:-/usr/local}"
RUN_DIR="${OSSFS2_RUN_DIR:-/run/ossfs2}"
BACKUP_DIR="${OSSFS2_BACKUP_DIR:-/var/lib/ossfs2/backup}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PRE_UPGRADE_SCRIPT="${OSSFS2_PRE_UPGRADE_SCRIPT:-}"
if [ -z "$PRE_UPGRADE_SCRIPT" ]; then
  if [ -x "${PREFIX}/share/ossfs2/packaging/pre_upgrade.sh" ]; then
    PRE_UPGRADE_SCRIPT="${PREFIX}/share/ossfs2/packaging/pre_upgrade.sh"
  elif [ -x "${SCRIPT_DIR}/pre_upgrade.sh" ]; then
    PRE_UPGRADE_SCRIPT="${SCRIPT_DIR}/pre_upgrade.sh"
  fi
fi

mkdir -p /etc/ossfs2 /var/log/ossfs2 /var/lib/ossfs2 "$RUN_DIR" "$BACKUP_DIR" 2>/dev/null || true

IS_UPGRADE=0
ARG1="${1:-}"
if [ "$ARG1" = "upgrade" ]; then
  IS_UPGRADE=1
elif [[ "$ARG1" =~ ^[0-9]+$ ]] && [ "$ARG1" -ge 2 ]; then
  IS_UPGRADE=1
fi

backup_if_exists() {
  local src="$1"
  local dst="$2"
  if [ -e "$src" ] && [ ! -L "$src" ]; then
    cp -f "$src" "$dst" 2>/dev/null || true
  fi
}

if [ "$IS_UPGRADE" = "1" ]; then
  backup_if_exists "${PREFIX}/bin/ossfs2" "${BACKUP_DIR}/ossfs2.prev.bak"
  backup_if_exists "${PREFIX}/bin/ossfs2" "${PREFIX}/bin/ossfs2.prev.bak"
  backup_if_exists "${PREFIX}/bin/ossfs2-prctl-exec" "${BACKUP_DIR}/ossfs2-prctl-exec.prev.bak"
  backup_if_exists "${PREFIX}/share/ossfs2/ossfs2.capability" "${BACKUP_DIR}/ossfs2.capability.prev.bak"
  backup_if_exists "${PREFIX}/share/ossfs2/ossfs2.capability" "${RUN_DIR}/prev.capability"
  if [ -n "$PRE_UPGRADE_SCRIPT" ] && [ -r "$PRE_UPGRADE_SCRIPT" ] && [ "${OSSFS2_SKIP_PRE_UPGRADE_CHECK:-0}" != "1" ]; then
    OSSFS2_PREFIX="$PREFIX" OSSFS2_RUN_DIR="$RUN_DIR" OSSFS2_BACKUP_DIR="$BACKUP_DIR" \
      bash "$PRE_UPGRADE_SCRIPT" "$@"
  fi
else
  # Fresh install fallback backup if an unmanaged binary is already on disk.
  backup_if_exists "${PREFIX}/bin/ossfs2" "${PREFIX}/bin/ossfs2.prev.bak"
fi
exit 0

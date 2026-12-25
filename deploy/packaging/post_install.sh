#!/usr/bin/env bash
# P55 (P1-37) + P74 (G71-P0-37): RPM/DEB post-install / post-upgrade hook.
# Refreshes systemd units, dispatches post_upgrade.sh on package upgrade, and
# prints non-disruptive hot-reload guidance if active mounts exist.
set -euo pipefail

PREFIX="${OSSFS2_PREFIX:-/usr/local}"
RUN_DIR="${OSSFS2_RUN_DIR:-/run/ossfs2}"
MOUNTINFO_PATH="${OSSFS2_MOUNTINFO_PATH:-/proc/self/mountinfo}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ "${OSSFS2_SKIP_SYSTEMCTL:-0}" != "1" ] && [ "$(id -u)" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl --no-ask-password daemon-reload 2>/dev/null || true
fi

IS_UPGRADE=0
ARG1="${1:-}"
ARG2="${2:-}"
if [ "$ARG1" = "configure" ] && [ -n "$ARG2" ]; then
  # DEB passes `configure <old-version>` on upgrade, empty $2 on fresh install.
  IS_UPGRADE=1
elif [[ "$ARG1" =~ ^[0-9]+$ ]] && [ "$ARG1" -ge 2 ]; then
  # RPM passes $1 >= 2 on upgrade.
  IS_UPGRADE=1
fi

POST_UPGRADE_SCRIPT="${OSSFS2_POST_UPGRADE_SCRIPT:-}"
if [ -z "$POST_UPGRADE_SCRIPT" ]; then
  if [ -x "${PREFIX}/share/ossfs2/packaging/post_upgrade.sh" ]; then
    POST_UPGRADE_SCRIPT="${PREFIX}/share/ossfs2/packaging/post_upgrade.sh"
  elif [ -x "${SCRIPT_DIR}/post_upgrade.sh" ]; then
    POST_UPGRADE_SCRIPT="${SCRIPT_DIR}/post_upgrade.sh"
  fi
fi

if [ "$IS_UPGRADE" = "1" ] && [ -n "$POST_UPGRADE_SCRIPT" ] && [ -r "$POST_UPGRADE_SCRIPT" ]; then
  OSSFS2_PREFIX="$PREFIX" OSSFS2_RUN_DIR="$RUN_DIR" OSSFS2_MOUNTINFO_PATH="$MOUNTINFO_PATH" \
    bash "$POST_UPGRADE_SCRIPT" "$@"
fi

if [ -r "$MOUNTINFO_PATH" ] && grep -qE " - (fuse\.ossfs2|virtiofs) " "$MOUNTINFO_PATH" 2>/dev/null; then
  echo "ossfs2: active mounts detected; use 'ossfs2 upgrade' or 'tools/reload_ossfs2_daemon.sh' for zero-downtime rollover." >&2
fi
exit 0

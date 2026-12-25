#!/usr/bin/env bash
# P55 (P1-37): RPM/DEB pre-uninstall guard — blocks uninstall while active ossfs2
# mounts remain unless OSSFS2_ALLOW_UNINSTALL_WITH_ACTIVE_MOUNTS=1 is set.
set -euo pipefail
MOUNTINFO_PATH="${OSSFS2_MOUNTINFO_PATH:-/proc/self/mountinfo}"
# RPM passes $1=0 on final erase, $1>=1 on upgrade. DEB passes "remove" or "purge".
IS_ERASE=0
case "${1:-0}" in
  0|remove|purge) IS_ERASE=1 ;;
esac
if [ "$IS_ERASE" = "1" ] && [ "${OSSFS2_ALLOW_UNINSTALL_WITH_ACTIVE_MOUNTS:-0}" != "1" ]; then
  if [ -r "$MOUNTINFO_PATH" ] && grep -qE " - (fuse\.ossfs2|virtiofs) " "$MOUNTINFO_PATH" 2>/dev/null; then
    echo "ERROR: refusing to uninstall ossfs2 while active ossfs2/virtiofs mounts exist in $MOUNTINFO_PATH." >&2
    echo "Unmount cleanly first or set OSSFS2_ALLOW_UNINSTALL_WITH_ACTIVE_MOUNTS=1." >&2
    exit 1
  fi
fi
exit 0

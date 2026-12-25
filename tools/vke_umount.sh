#!/usr/bin/env bash
# P55 (P1-40): Idempotent, reentrancy-guarded Kubernetes/VKE unmount wrapper
# (inspired by ByteFuse tools/shpack/vke_umount.sh).
# Never calls stat() on a potentially hung FUSE mountpoint; inspects mountinfo
# directly and serializes concurrent kubelet teardown invocations via flock.
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: vke_umount.sh <mountpoint> [--force]" >&2
  exit 2
fi

MNT="$1"
FORCE=0
if [ "${2:-}" = "--force" ]; then FORCE=1; fi
MOUNTINFO="${OSSFS2_MOUNTINFO_PATH:-/proc/self/mountinfo}"
LOCK_DIR="${OSSFS2_VKE_LOCK_DIR:-/run/ossfs2/locks}"
mkdir -p "$LOCK_DIR" 2>/dev/null || LOCK_DIR="/tmp"
LOCK_HASH="$(printf '%s' "$MNT" | sha256sum | awk '{print substr($1,1,16)}')"
LOCK_FILE="${LOCK_DIR}/vke_umount_${LOCK_HASH}.lock"

exec 9>"$LOCK_FILE"
if ! flock -w 30 9; then
  echo "ERROR: timed out waiting for vke_umount lock on $MNT" >&2
  exit 75
fi

# P70 (G63-P1-28): Exact column-5 mountinfo matching (unescaping \040 etc.)
# instead of fragile substring grep, and no error-swallowing `|| true`.
is_mounted() {
  [ -r "$MOUNTINFO" ] || return 1
  awk -v target="$MNT" '
    {
      mp = $5
      gsub(/\\040/, " ", mp)
      gsub(/\\011/, "\t", mp)
      gsub(/\\012/, "\n", mp)
      gsub(/\\134/, "\\", mp)
      if (mp == target) { found = 1; exit 0 }
    }
    END { exit(found ? 0 : 1) }
  ' "$MOUNTINFO"
}

# Idempotent: already unmounted -> exit 0 immediately.
if ! is_mounted; then
  exit 0
fi

if [ "${OSSFS2_DRY_RUN:-0}" = "1" ]; then
  echo "DRY_RUN umount $MNT force=$FORCE"
  exit 0
fi

if timeout 10s umount "$MNT" 2>/dev/null; then
  exit 0
fi
if [ "$FORCE" = "1" ]; then
  if ! timeout 10s umount -l "$MNT" 2>&1; then
    echo "WARN: lazy umount returned non-zero for $MNT" >&2
  fi
fi
if ! is_mounted; then
  exit 0
fi
echo "ERROR: failed to unmount $MNT" >&2
exit 1

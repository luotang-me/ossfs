#!/usr/bin/env bash
# P56 (P0-B03) + P77 (G71-P1-33): Unified boot-epoch preparation & stale
# runtime archival helper (inspired by ByteFuse tools/fsx_prepare.sh).
# Delegates to `pool_control.py reconcile-boot` when available so there is a
# single canonical `boot_epoch.json` + `boot_epoch.json.lock` state machine,
# with a flock + socket-liveness-probing shell fallback covering `/run/ossfs2/mounts/*.json`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RUNTIME_DIR="${OSSFS2_RUNTIME_DIR:-/run/ossfs2}"
ARCHIVE_DIR="${OSSFS2_ARCHIVE_DIR:-/var/lib/ossfs2/boot_archives}"
BOOT_ID_FILE="${OSSFS2_BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}"

BOOT_ID="unknown"
if [ -r "$BOOT_ID_FILE" ]; then
  BOOT_ID="$(tr -d ' \n\r' < "$BOOT_ID_FILE")"
fi

mkdir -p "$RUNTIME_DIR" "$ARCHIVE_DIR"

POOL_CONTROL_PY="${OSSFS2_POOL_CONTROL_PY:-}"
if [ -z "$POOL_CONTROL_PY" ]; then
  if [ -r "/usr/local/share/ossfs2/tools/pool_control.py" ]; then
    POOL_CONTROL_PY="/usr/local/share/ossfs2/tools/pool_control.py"
  elif [ -r "${SCRIPT_DIR}/pool_control.py" ]; then
    POOL_CONTROL_PY="${SCRIPT_DIR}/pool_control.py"
  fi
fi

if [ "${OSSFS2_PREPARE_FALLBACK_ONLY:-0}" != "1" ] && [ -n "$POOL_CONTROL_PY" ] && [ -r "$POOL_CONTROL_PY" ] && command -v python3 >/dev/null 2>&1; then
  OUT="$(python3 "$POOL_CONTROL_PY" reconcile-boot \
    --runtime-dir "$RUNTIME_DIR" \
    --archive-dir "$ARCHIVE_DIR" \
    --boot-id "$BOOT_ID")"
  echo "PREPARE_OK boot_id=${BOOT_ID} runtime_dir=${RUNTIME_DIR} reconcile=${OUT}"
  exit 0
fi

# Shell fallback when python3 / pool_control.py is unavailable:
# acquire flock on boot_epoch.json.lock, probe UDS socket liveness before
# removing stale sockets, and archive both top-level and mounts/*.json records.
LOCK_FILE="${RUNTIME_DIR}/boot_epoch.json.lock"
EPOCH_FILE="${RUNTIME_DIR}/boot_epoch.json"
LEGACY_STAMP="${RUNTIME_DIR}/.boot_id"

is_uds_alive() {
  local sock="$1"
  if command -v ss >/dev/null 2>&1; then
    if ss -xlH 2>/dev/null | grep -Fq " ${sock} "; then
      return 0
    fi
  fi
  if command -v socat >/dev/null 2>&1; then
    if socat -T 0.2 -u OPEN:/dev/null "UNIX-CONNECT:${sock}" 2>/dev/null; then
      return 0
    fi
    return 1
  fi
  # Without ss/socat, fail safe if boot did not change; only unlink on boot change.
  return 1
}

reconcile_fallback() {
  local prev_boot=""
  if [ -r "$EPOCH_FILE" ]; then
    prev_boot="$(sed -nE 's/.*"boot_id"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' "$EPOCH_FILE" | head -n1 || true)"
  fi
  if [ -z "$prev_boot" ] && [ -r "$LEGACY_STAMP" ]; then
    prev_boot="$(tr -d ' \n\r' < "$LEGACY_STAMP")"
  fi

  local boot_changed=0
  if [ -n "$prev_boot" ] && [ "$prev_boot" != "$BOOT_ID" ]; then
    boot_changed=1
  fi

  if [ "$boot_changed" = "1" ]; then
    local dest="${ARCHIVE_DIR}/boot_${prev_boot}"
    mkdir -p "$dest"
    local f
    for f in "$RUNTIME_DIR"/*.json; do
      [ -e "$f" ] || continue
      [ "$(basename "$f")" = "boot_epoch.json" ] && continue
      mv -f "$f" "$dest/" 2>/dev/null || true
    done
    if [ -d "$RUNTIME_DIR/mounts" ]; then
      for f in "$RUNTIME_DIR/mounts"/*.json; do
        [ -e "$f" ] || continue
        mkdir -p "${dest}/mounts"
        mv -f "$f" "${dest}/mounts/" 2>/dev/null || true
      done
    fi
    echo "ARCHIVED prev_boot=${prev_boot} dest=${dest}"
  fi

  local s
  for s in "$RUNTIME_DIR"/*.sock; do
    [ -S "$s" ] || continue
    if is_uds_alive "$s"; then
      continue
    fi
    if [ "$boot_changed" = "1" ] || command -v socat >/dev/null 2>&1 || command -v ss >/dev/null 2>&1; then
      rm -f "$s"
    fi
  done

  local tmp="${EPOCH_FILE}.tmp.$$"
  printf '{"boot_id":"%s"}\n' "$BOOT_ID" > "$tmp"
  mv -f "$tmp" "$EPOCH_FILE"
  rm -f "$LEGACY_STAMP" 2>/dev/null || true
}

if command -v flock >/dev/null 2>&1; then
  (
    flock -x 9
    reconcile_fallback
  ) 9>>"$LOCK_FILE"
else
  reconcile_fallback
fi

echo "PREPARE_OK boot_id=${BOOT_ID} runtime_dir=${RUNTIME_DIR}"

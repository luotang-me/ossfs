#!/usr/bin/env bash
# P56 (P0-B03) + P74 (G71-P0-27): Start a slot-scoped ossfs2 daemon via
# fusedaemon_run wrapper using the canonical slot UDS path
# `<socket_dir>/ossfs2-slot-<slot_id>.sock` (matching ossfs2 monitor/controller).
set -euo pipefail

RAW_SLOT="${1:-0}"
SLOT_ID="${RAW_SLOT#ossfs2-slot-}"
SLOT_ID="${SLOT_ID#slot-}"
if [ -z "$SLOT_ID" ] || [ "$SLOT_ID" = "." ] || [ "$SLOT_ID" = ".." ] || ! [[ "$SLOT_ID" =~ ^[A-Za-z0-9_.-]+$ ]]; then
  echo "ERROR: invalid slot id: ${RAW_SLOT}" >&2
  exit 2
fi

SOCK_DIR="${OSSFS2_SOCK_DIR:-/run/ossfs2}"
SOCK_PATH="${SOCK_DIR}/ossfs2-slot-${SLOT_ID}.sock"
WRAPPER="${OSSFS2_RUN_WRAPPER:-/usr/local/lib/ossfs2/fusedaemon_run}"
mkdir -p "$SOCK_DIR"

if [ "${OSSFS2_DRY_RUN:-0}" = "1" ]; then
  echo "DRY_RUN start_ossfs2_daemon slot=${SLOT_ID} sock=${SOCK_PATH} wrapper=${WRAPPER}"
  exit 0
fi

if [ -x "$WRAPPER" ]; then
  exec "$WRAPPER" control-worker --socket "$SOCK_PATH"
fi
exec "${OSSFS2_BIN:-/usr/local/bin/ossfs2}" control-worker --socket "$SOCK_PATH"

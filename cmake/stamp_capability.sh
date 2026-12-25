#!/usr/bin/env bash
# P56 (P0-B04) + P78 (G71-P2-16): Build-time schema capability manifest
# generator (inspired by ByteFuse package/stamp_tos_capability.sh).
# Dynamically extracts `state_format_ver` / `kStateFormatVersion` and the
# `UpgradeCapabilityVector` capability bitmask from `src/fuse_upgrade.h`
# (failing the build if extraction fails, with explicit CLI override fallback).
set -euo pipefail

OUT_FILE="${1:-}"
VERSION="${2:-2.0.0}"
CAP_MASK_ARG="${3:-auto}"
HEADER_ARG="${4:-${OSSFS2_UPGRADE_HEADER:-}}"

if [ -z "$OUT_FILE" ]; then
  echo "Usage: stamp_capability.sh <output_path> [version] [capability_mask|auto] [fuse_upgrade.h]" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

HEADER_FILE="$HEADER_ARG"
if [ -z "$HEADER_FILE" ]; then
  if [ -r "${REPO_ROOT}/src/common/fuse_upgrade.h" ]; then
    HEADER_FILE="${REPO_ROOT}/src/common/fuse_upgrade.h"
  elif [ -r "${REPO_ROOT}/src/fuse_upgrade.h" ]; then
    HEADER_FILE="${REPO_ROOT}/src/fuse_upgrade.h"
  fi
fi

SCHEMA_VER="${OSSFS2_SCHEMA_VERSION:-}"
CAP_MASK=""

extract_from_header() {
  local hdr="$1"
  if [ ! -r "$hdr" ]; then
    echo "ERROR: stamp_capability.sh: upgrade header not readable: ${hdr:-<none>}" >&2
    return 1
  fi

  # Extract state format version (`kStateFormatVersion = N` or `state_format_ver = N`).
  local ver
  ver="$(sed -nE 's/.*\b(kStateFormatVersion|state_format_ver)[[:space:]]*=[[:space:]]*([0-9]+)[uUlL]*[[:space:]]*;.*/\2/p' "$hdr" | head -n1 || true)"
  if [ -z "$ver" ] || ! [[ "$ver" =~ ^[0-9]+$ ]]; then
    echo "ERROR: stamp_capability.sh: failed to extract kStateFormatVersion/state_format_ver from ${hdr}" >&2
    return 1
  fi
  if [ -z "$SCHEMA_VER" ]; then
    SCHEMA_VER="$ver"
  fi

  # Extract capability bits (`kCap* = 1u << N` or hex literal) and OR them together.
  local mask=0
  local bits_found=0
  local shift_val hex_val
  while IFS= read -r shift_val; do
    [ -z "$shift_val" ] && continue
    mask=$(( mask | (1 << shift_val) ))
    bits_found=$(( bits_found + 1 ))
  done < <(sed -nE 's/.*\bkCap[A-Za-z0-9_]+[[:space:]]*=[[:space:]]*1[uUlL]*[[:space:]]*<<[[:space:]]*([0-9]+)[uUlL]*[[:space:]]*;.*/\1/p' "$hdr")

  while IFS= read -r hex_val; do
    [ -z "$hex_val" ] && continue
    mask=$(( mask | hex_val ))
    bits_found=$(( bits_found + 1 ))
  done < <(sed -nE 's/.*\bkCap[A-Za-z0-9_]+[[:space:]]*=[[:space:]]*(0[xX][0-9a-fA-F]+)[uUlL]*[[:space:]]*;.*/\1/p' "$hdr")

  if [ "$bits_found" -eq 0 ] || [ "$mask" -eq 0 ]; then
    echo "ERROR: stamp_capability.sh: failed to extract kCap* capability bitmask from ${hdr}" >&2
    return 1
  fi
  CAP_MASK="$(printf '0x%08x' "$mask")"
  return 0
}

if [ "$CAP_MASK_ARG" = "auto" ] || [ -z "$CAP_MASK_ARG" ]; then
  if ! extract_from_header "$HEADER_FILE"; then
    exit 1
  fi
else
  # Explicit CLI override fallback: still try header for schema_version if readable.
  if [ -n "$HEADER_FILE" ] && [ -r "$HEADER_FILE" ]; then
    extract_from_header "$HEADER_FILE" || true
  fi
  if ! [[ "$CAP_MASK_ARG" =~ ^(0[xX][0-9a-fA-F]+|[0-9]+)$ ]]; then
    echo "ERROR: stamp_capability.sh: invalid explicit capability_mask '${CAP_MASK_ARG}'" >&2
    exit 2
  fi
  CAP_MASK="$(printf '0x%08x' "$((CAP_MASK_ARG))")"
  if [ -z "$SCHEMA_VER" ]; then
    SCHEMA_VER="2"
  fi
fi

mkdir -p "$(dirname "$OUT_FILE")"
TMP="${OUT_FILE}.tmp.$$"
cat > "$TMP" <<EOF
# OSSFS2 Build-Time Schema Capability Stamp
schema_version=${SCHEMA_VER}
format_version=${SCHEMA_VER}
binary_version=${VERSION}
capability_mask=${CAP_MASK}
supports_downgrade_handoff=true
supports_getversion_probe=true
supports_fdstore=true
supports_vduse_reconnect=true
EOF
mv -f "$TMP" "$OUT_FILE"

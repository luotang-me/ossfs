#!/usr/bin/env bash
# P56 (P0-B04) + P74 (G71-P0-30): Multi-slot `prepare -> seal` rollback
# orchestrator with ossfs2.capability auto-discovery and bounded
# `EX_TEMPFAIL=75` retry loop (inspired by ByteFuse tools/shpack/tos_rollback.sh).
set -euo pipefail

EX_TEMPFAIL=75
TARGET_VER=""
TARGET_CAPS=""
TARGET_VER_SET=0
TARGET_CAPS_SET=0
CAP_FILE="${OSSFS2_CAPABILITY_FILE:-}"
CAP_FILE_EXPLICIT=0
if [ -n "$CAP_FILE" ]; then
  CAP_FILE_EXPLICIT=1
fi
MAX_RETRIES="${OSSFS2_ROLLBACK_RETRIES:-3}"
RETRY_SLEEP_SEC="${OSSFS2_RETRY_SLEEP_SEC:-0.2}"
SOCKETS=()

while [ $# -gt 0 ]; do
  case "$1" in
    --target-ver) TARGET_VER="${2:-}"; TARGET_VER_SET=1; shift 2 ;;
    --target-caps) TARGET_CAPS="${2:-}"; TARGET_CAPS_SET=1; shift 2 ;;
    --capability-file) CAP_FILE="${2:-}"; CAP_FILE_EXPLICIT=1; shift 2 ;;
    --socket) SOCKETS+=("${2:-}"); shift 2 ;;
    --max-retries) MAX_RETRIES="${2:-3}"; shift 2 ;;
    -h|--help)
      echo "Usage: ossfs2_rollback.sh [--target-ver <ver>] [--target-caps <hex>] [--capability-file <path>] --socket <sock> [--socket <sock2> ...]"
      exit 0
      ;;
    *) echo "ERROR: unknown arg $1" >&2; exit 2 ;;
  esac
done

BIN="${OSSFS2_BIN:-ossfs2}"

parse_capability_file() {
  local path="$1"
  local file_ver=""
  local file_caps=""
  local line key val
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%%#*}"
    line="$(printf '%s' "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    [ -z "$line" ] && continue
    case "$line" in
      *=*)
        key="${line%%=*}"
        val="${line#*=}"
        key="$(printf '%s' "$key" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        val="$(printf '%s' "$val" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        case "$key" in
          schema_version|format_version)
            if [ -z "$file_ver" ]; then file_ver="$val"; fi
            ;;
          capability_mask|cap_mask)
            if [ -z "$file_caps" ]; then file_caps="$val"; fi
            ;;
        esac
        ;;
    esac
  done < "$path"
  if [ "$TARGET_VER_SET" -eq 0 ] && [ -n "$file_ver" ]; then
    TARGET_VER="$file_ver"
  fi
  if [ "$TARGET_CAPS_SET" -eq 0 ] && [ -n "$file_caps" ]; then
    TARGET_CAPS="$file_caps"
  fi
}

discover_capability_file() {
  if [ "$CAP_FILE_EXPLICIT" -eq 1 ]; then
    if [ ! -r "$CAP_FILE" ]; then
      echo "ERROR: capability file not readable: ${CAP_FILE}" >&2
      exit 2
    fi
    parse_capability_file "$CAP_FILE"
    return 0
  fi

  local resolved_bin="$BIN"
  if command -v "$BIN" >/dev/null 2>&1; then
    resolved_bin="$(command -v "$BIN")"
  fi
  local bin_dir
  bin_dir="$(cd "$(dirname "$resolved_bin")" 2>/dev/null && pwd || true)"
  local candidates=()
  if [ -n "$bin_dir" ]; then
    candidates+=("${bin_dir}/ossfs2.capability")
    candidates+=("${bin_dir}/../share/ossfs2/ossfs2.capability")
  fi
  candidates+=("/usr/local/share/ossfs2/ossfs2.capability")

  local c
  for c in "${candidates[@]}"; do
    if [ -r "$c" ]; then
      CAP_FILE="$c"
      parse_capability_file "$c"
      return 0
    fi
  done
  return 0
}

if [ "$TARGET_VER_SET" -eq 0 ] || [ "$TARGET_CAPS_SET" -eq 0 ]; then
  discover_capability_file
fi

if [ -z "$TARGET_CAPS" ]; then
  TARGET_CAPS="0x1f"
fi

if [ -z "$TARGET_VER" ] || [ "${#SOCKETS[@]}" -eq 0 ]; then
  echo "ERROR: --target-ver (or readable ossfs2.capability) and at least one --socket are required" >&2
  exit 2
fi

if ! [[ "$TARGET_VER" =~ ^[0-9]+$ ]]; then
  echo "ERROR: invalid target version '${TARGET_VER}' (expected unsigned integer)" >&2
  exit 2
fi
if ! [[ "$TARGET_CAPS" =~ ^(0[xX][0-9a-fA-F]+|[0-9]+)$ ]]; then
  echo "ERROR: invalid target capability mask '${TARGET_CAPS}' (expected hex or uint)" >&2
  exit 2
fi
TARGET_CAPS="$(printf '0x%x' "$((TARGET_CAPS))")"

run_with_tempfail_retry() {
  local attempt=1
  local rc=0
  while [ "$attempt" -le "$MAX_RETRIES" ]; do
    set +e
    "$@"
    rc=$?
    set -e
    if [ "$rc" -eq 0 ]; then
      return 0
    fi
    if [ "$rc" -ne "$EX_TEMPFAIL" ]; then
      return "$rc"
    fi
    if [ "$attempt" -lt "$MAX_RETRIES" ]; then
      sleep "$RETRY_SLEEP_SEC"
    fi
    attempt=$((attempt + 1))
  done
  return "$EX_TEMPFAIL"
}

PREPARED_SOCKETS=()
rollback_thaw_prepared() {
  local ps
  for ps in "${PREPARED_SOCKETS[@]}"; do
    "$BIN" upgrade --socket "$ps" --thaw >/dev/null 2>&1 || true
  done
}

echo "[phase 1/2] Probing GETVERSION & preparing rollback across ${#SOCKETS[@]} slot(s) for target=${TARGET_VER} caps=${TARGET_CAPS}${CAP_FILE:+ (cap=${CAP_FILE})}"
for s in "${SOCKETS[@]}"; do
  if [ "${OSSFS2_DRY_RUN:-0}" = "1" ]; then
    echo "DRY_RUN prepare socket=${s} target_ver=${TARGET_VER} caps=${TARGET_CAPS}"
  else
    rc=0
    run_with_tempfail_retry "$BIN" upgrade --socket "$s" --probe-version || rc=$?
    if [ "$rc" -ne 0 ]; then
      rollback_thaw_prepared
      exit "$rc"
    fi
    rc=0
    run_with_tempfail_retry "$BIN" upgrade --socket "$s" --downgrade --prepare-rollback --target-ver "$TARGET_VER" --target-caps "$TARGET_CAPS" || rc=$?
    if [ "$rc" -ne 0 ]; then
      rollback_thaw_prepared
      exit "$rc"
    fi
    PREPARED_SOCKETS+=("$s")
  fi
done

echo "[phase 2/2] Sealing rollback across ${#SOCKETS[@]} slot(s)"
for s in "${SOCKETS[@]}"; do
  if [ "${OSSFS2_DRY_RUN:-0}" = "1" ]; then
    echo "DRY_RUN seal socket=${s} target_ver=${TARGET_VER} caps=${TARGET_CAPS}"
  else
    rc=0
    run_with_tempfail_retry "$BIN" upgrade --socket "$s" --downgrade --seal-only --target-ver "$TARGET_VER" --target-caps "$TARGET_CAPS" || rc=$?
    if [ "$rc" -ne 0 ]; then
      rollback_thaw_prepared
      exit "$rc"
    fi
  fi
done

echo "ROLLBACK_OK slots=${#SOCKETS[@]} target_ver=${TARGET_VER} caps=${TARGET_CAPS}"

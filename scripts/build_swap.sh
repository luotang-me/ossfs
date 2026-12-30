#!/usr/bin/env bash
# Copyright 2026 The Ossfs Authors
#
# Standalone, configurable build-swap manager & fast-dev build wrapper for ossfs2.
# Supports three swap backends (default: hybrid):
#   - hybrid : High-priority compressed RAM zram (default 4G, zstd, pri=100) +
#              low-priority disk swapfile fallback (default 8G, pri=10).
#              Automatically degrades to file-only if kernel/container lacks zram.
#   - zram   : Compressed RAM swap only (zero disk I/O / SSD wear).
#   - file   : Classic disk swapfile only.
#
# Subcommands:
#   create | up       Create and activate swap (reuses existing matching swap)
#   release | down    Deactivate and delete managed zram/swapfile (+ cancel TTL / clean persistence)
#   status            Show zram stats, swapfile, memory, fstab, TTL timer, and active leases
#   run -- <cmd...>   Ensure swap is active, run <cmd>, then auto-release or set TTL
#   fast-build        Configure (if needed) & run fast-dev Ninja build with swap
#
# Configuration priority: CLI flags > environment variables > --config file > defaults.
#
# Examples:
#   # 1. Create default hybrid swap (4G zram zstd pri=100 + 8G /swapfile pri=10), 2h TTL
#   ./scripts/build_swap.sh create --ttl 2h
#
#   # 2. Create pure zram swap (6G, lz4), auto-release after 30m idle
#   ./scripts/build_swap.sh create --backend zram --zram-size 6G --zram-algo lz4 --ttl 30m
#
#   # 3. Create classic disk swapfile only (8G persistent)
#   ./scripts/build_swap.sh create --backend file --size 8G --swappiness 10 --persistent
#
#   # 4. Inspect status (including live zram compression ratio)
#   ./scripts/build_swap.sh status
#
#   # 5. Release & delete managed zram + swapfile (also cleans fstab/systemd & cancels TTL)
#   ./scripts/build_swap.sh release
#
#   # 6. Run fast-dev build: auto-create hybrid swap, delete immediately after build
#   ./scripts/build_swap.sh fast-build --auto-release --jobs 4
#
#   # 7. Run fast-dev build: reuse hybrid swap across builds, auto-delete after 2h idle
#   ./scripts/build_swap.sh fast-build --config scripts/build_swap.conf
set -euo pipefail

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(dirname "${SCRIPT_PATH}")"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# ---------------------------------------------------------------------------
# Defaults (overridable via --config, OSSFS_SWAP_* / OSSFS_ZRAM_* env vars, CLI)
# ---------------------------------------------------------------------------
CONFIG_FILE="${OSSFS_SWAP_CONFIG:-}"
SWAP_BACKEND="${OSSFS_SWAP_BACKEND:-hybrid}"   # hybrid | zram | file
SWAP_PATH="${OSSFS_SWAP_FILE:-/swapfile}"
SWAP_SIZE="${OSSFS_SWAP_SIZE:-8G}"
ZRAM_SIZE="${OSSFS_ZRAM_SIZE:-4G}"             # e.g. 4G, 50%, auto
ZRAM_ALGO="${OSSFS_ZRAM_ALGO:-zstd}"           # zstd | lz4 | lz4hc | lzo-rle | lzo
ZRAM_PRIORITY="${OSSFS_ZRAM_PRIORITY:-100}"
ZRAM_DEVICE="${OSSFS_ZRAM_DEVICE:-auto}"       # auto | /dev/zramN
SWAPPINESS="${OSSFS_SWAPPINESS:-auto}"         # auto (60 zram/hybrid, 10 file) | 0..200 | keep
SWAP_PRIORITY="${OSSFS_SWAP_PRIORITY:-}"       # empty => 10 in hybrid, kernel default in file
MIN_FREE_GB="${OSSFS_SWAP_MIN_FREE_GB:-2}"
PERSISTENT="${OSSFS_SWAP_PERSISTENT:-0}"
SWAP_TTL="${OSSFS_SWAP_TTL:-}"
RESTORE_SWAPPINESS="${OSSFS_SWAP_RESTORE_SWAPPINESS:-1}"
ONLY_IF_RAM_BELOW_GB="${OSSFS_SWAP_ONLY_IF_RAM_BELOW_GB:-0}"
STATE_ROOT="${OSSFS_SWAP_STATE_DIR:-/run/ossfs-build-swap}"
SYSCTL_FILE="/etc/sysctl.d/99-ossfs-swap.conf"

# Action / lifecycle modifiers
AUTO_RELEASE=""     # auto | 1 | 0 (resolved per subcommand)
PRESERVE_PREEXISTING=0
FORCE=0
DRY_RUN=0
IF_IDLE=0
QUIET_IF_ABSENT=0
REMOVE_FSTAB=1

# fast-build specific defaults
BUILD_DIR="${OSSFS_BUILD_DIR:-${REPO_ROOT}/build}"
BUILD_JOBS="${OSSFS_JOBS:-$(nproc 2>/dev/null || echo 4)}"
ENABLE_PCH="${OSSFS_ENABLE_PCH:-1}"
ULTRA_FAST=0
ENABLE_CCACHE=1
RECONFIGURE=0
LIBFUSE_TAG="${OSSFS_LIBFUSE_GIT_TAG:-master}"
BUILD_CC="${CC:-}"
BUILD_CXX="${CXX:-}"
BUILD_TARGETS=()

# Resolved effective values (populated in validate_inputs)
SWAP_BYTES=0
ZRAM_BYTES=0
TTL_SECS=0
EFF_SWAPPINESS=""
EFF_FILE_PRIORITY=""

# Track whether a parameter was explicitly passed on CLI or env so --config won't clobber them.
declare -A CLI_SET=()
declare -A ENV_SET=()
[[ -n "${OSSFS_SWAP_BACKEND+x}" ]] && ENV_SET[SWAP_BACKEND]=1
[[ -n "${OSSFS_SWAP_FILE+x}" ]] && ENV_SET[SWAP_PATH]=1
[[ -n "${OSSFS_SWAP_SIZE+x}" ]] && ENV_SET[SWAP_SIZE]=1
[[ -n "${OSSFS_ZRAM_SIZE+x}" ]] && ENV_SET[ZRAM_SIZE]=1
[[ -n "${OSSFS_ZRAM_ALGO+x}" ]] && ENV_SET[ZRAM_ALGO]=1
[[ -n "${OSSFS_ZRAM_PRIORITY+x}" ]] && ENV_SET[ZRAM_PRIORITY]=1
[[ -n "${OSSFS_ZRAM_DEVICE+x}" ]] && ENV_SET[ZRAM_DEVICE]=1
[[ -n "${OSSFS_SWAPPINESS+x}" ]] && ENV_SET[SWAPPINESS]=1
[[ -n "${OSSFS_SWAP_PRIORITY+x}" ]] && ENV_SET[SWAP_PRIORITY]=1
[[ -n "${OSSFS_SWAP_MIN_FREE_GB+x}" ]] && ENV_SET[MIN_FREE_GB]=1
[[ -n "${OSSFS_SWAP_PERSISTENT+x}" ]] && ENV_SET[PERSISTENT]=1
[[ -n "${OSSFS_SWAP_TTL+x}" ]] && ENV_SET[SWAP_TTL]=1
[[ -n "${OSSFS_SWAP_RESTORE_SWAPPINESS+x}" ]] && ENV_SET[RESTORE_SWAPPINESS]=1
[[ -n "${OSSFS_SWAP_ONLY_IF_RAM_BELOW_GB+x}" ]] && ENV_SET[ONLY_IF_RAM_BELOW_GB]=1
[[ -n "${OSSFS_SWAP_STATE_DIR+x}" ]] && ENV_SET[STATE_ROOT]=1
[[ -n "${OSSFS_BUILD_DIR+x}" ]] && ENV_SET[BUILD_DIR]=1
[[ -n "${OSSFS_JOBS+x}" ]] && ENV_SET[BUILD_JOBS]=1
[[ -n "${OSSFS_ENABLE_PCH+x}" ]] && ENV_SET[ENABLE_PCH]=1
[[ -n "${OSSFS_LIBFUSE_GIT_TAG+x}" ]] && ENV_SET[LIBFUSE_TAG]=1

usage() {
  cat <<'EOF'
Usage:
  build_swap.sh <subcommand> [options] [-- <command...>]

Subcommands:
  create | up       Create and activate swap (reuses active matching swap)
  release | down    Deactivate and delete managed zram/swapfile, cancel TTL, clean persistence
  status            Display zram stats, swapfile, memory, fstab, TTL timer, and active leases
  run               Run arbitrary command after `--` with managed swap lifecycle
  fast-build        Configure (if needed) and compile ossfs2 in fast-dev mode

Swap Options:
  --config FILE              Load KEY=VALUE defaults from config file
  --backend MODE             Swap backend: hybrid | zram | file (default: hybrid, env: OSSFS_SWAP_BACKEND)
  --path PATH                Disk swapfile path (default: /swapfile, env: OSSFS_SWAP_FILE)
  --size SIZE                Disk swapfile size, e.g. 4G, 8G, 8192M (default: 8G, env: OSSFS_SWAP_SIZE)
  --zram-size SIZE|PCT|auto  ZRAM uncompressed size, e.g. 4G, 50%, auto (default: 4G, env: OSSFS_ZRAM_SIZE)
  --zram-algo ALGO           ZRAM compression algorithm: zstd, lz4, lzo-rle, lzo (default: zstd, env: OSSFS_ZRAM_ALGO)
  --zram-priority N          ZRAM swapon priority (default: 100, env: OSSFS_ZRAM_PRIORITY)
  --zram-device DEV|auto     ZRAM device path, e.g. /dev/zram0 or auto (default: auto, env: OSSFS_ZRAM_DEVICE)
  --swappiness N|auto|keep   Set vm.swappiness (default: auto => 60 zram/hybrid, 10 file; env: OSSFS_SWAPPINESS)
  --priority N               Disk swapfile swapon priority (default: 10 in hybrid, unset in file; env: OSSFS_SWAP_PRIORITY)
  --min-free-gb N            Keep at least N GiB free disk after swapfile allocation (default: 2)
  --only-if-ram-below-gb N   Skip swap creation if physical RAM >= N GiB (default: 0 = always)
  --persistent               Persist across reboots (/etc/fstab, systemd zram unit, sysctl.d)
  --no-persistent            Do not persist across reboots (default)
  --ttl DURATION             Auto-release after idle duration, e.g. 30m, 2h, 3600s (0 = off)
  --auto-release             (run/fast-build) Release managed swap immediately on exit when idle
  --keep                     (run/fast-build) Keep swap active after command completes
  --preserve-preexisting     (run/fast-build) Reuse preexisting persistent/external swap without deleting or setting TTL
  --restore-swappiness       Restore original vm.swappiness on release (default)
  --no-restore-swappiness    Leave vm.swappiness unchanged on release
  --keep-fstab               (release) Do not remove matching /etc/fstab entry
  --if-idle                  (release) Skip release if active run/fast-build holders exist
  --force                    Recreate swap if size/algo mismatches, or bypass soft release checks
  --dry-run                  Show planned actions without modifying the system
  -h, --help                 Show this help message

Fast-Build Options (for `fast-build` subcommand):
  --build-dir DIR            Build directory (default: <repo>/build)
  -j, --jobs N               Ninja parallel jobs (default: nproc)
  --pch / --no-pch           Toggle ENABLE_PCH (default: --pch)
  --ultra-fast               Use OSSFS_ULTRA_FAST_BUILD (-O0 -g0) instead of -O1 -g1
  --ccache / --no-ccache     Toggle ENABLE_CCACHE (default: --ccache)
  --reconfigure              Force CMake reconfigure even if build.ninja exists
  --cc COMPILER              C compiler (default: gcc-13 if installed, else gcc)
  --cxx COMPILER             C++ compiler (default: g++-13 if installed, else g++)
  --libfuse-tag TAG          OSSFS_LIBFUSE_GIT_TAG (default: master)
  --target NAME              Ninja target to build (repeatable; default: all)

Config File Format (--config / OSSFS_SWAP_CONFIG):
  Plain KEY=VALUE lines (comments starting with `#` ignored). Supported keys:
    SWAP_BACKEND, SWAP_PATH, SWAP_SIZE, ZRAM_SIZE, ZRAM_ALGO, ZRAM_PRIORITY,
    ZRAM_DEVICE, SWAPPINESS, SWAP_PRIORITY, MIN_FREE_GB, PERSISTENT, SWAP_TTL,
    RESTORE_SWAPPINESS, ONLY_IF_RAM_BELOW_GB, BUILD_DIR, BUILD_JOBS,
    ENABLE_PCH, ULTRA_FAST, ENABLE_CCACHE, LIBFUSE_TAG, BUILD_CC, BUILD_CXX
EOF
}

log()  { echo "[build_swap] $*"; }
warn() { echo "[build_swap] WARN: $*" >&2; }
die()  { echo "[build_swap] ERROR: $*" >&2; exit 1; }

run_cmd() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

require_root() {
  if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
    die "This operation requires root privileges (re-run with sudo or --dry-run)."
  fi
}

uses_zram() {
  [[ "$SWAP_BACKEND" == "hybrid" || "$SWAP_BACKEND" == "zram" ]]
}

uses_file() {
  [[ "$SWAP_BACKEND" == "hybrid" || "$SWAP_BACKEND" == "file" ]]
}

# ---------------------------------------------------------------------------
# Safe KEY=VALUE config file loader (no arbitrary shell execution)
# ---------------------------------------------------------------------------
apply_config_key() {
  local raw_key="$1" val="$2" key=""
  case "$raw_key" in
    SWAP_BACKEND|OSSFS_SWAP_BACKEND) key="SWAP_BACKEND" ;;
    SWAP_PATH|OSSFS_SWAP_FILE) key="SWAP_PATH" ;;
    SWAP_SIZE|OSSFS_SWAP_SIZE) key="SWAP_SIZE" ;;
    ZRAM_SIZE|OSSFS_ZRAM_SIZE) key="ZRAM_SIZE" ;;
    ZRAM_ALGO|OSSFS_ZRAM_ALGO) key="ZRAM_ALGO" ;;
    ZRAM_PRIORITY|OSSFS_ZRAM_PRIORITY) key="ZRAM_PRIORITY" ;;
    ZRAM_DEVICE|OSSFS_ZRAM_DEVICE) key="ZRAM_DEVICE" ;;
    SWAPPINESS|OSSFS_SWAPPINESS) key="SWAPPINESS" ;;
    SWAP_PRIORITY|OSSFS_SWAP_PRIORITY) key="SWAP_PRIORITY" ;;
    MIN_FREE_GB|OSSFS_SWAP_MIN_FREE_GB) key="MIN_FREE_GB" ;;
    PERSISTENT|OSSFS_SWAP_PERSISTENT) key="PERSISTENT" ;;
    SWAP_TTL|OSSFS_SWAP_TTL) key="SWAP_TTL" ;;
    RESTORE_SWAPPINESS|OSSFS_SWAP_RESTORE_SWAPPINESS) key="RESTORE_SWAPPINESS" ;;
    ONLY_IF_RAM_BELOW_GB|OSSFS_SWAP_ONLY_IF_RAM_BELOW_GB) key="ONLY_IF_RAM_BELOW_GB" ;;
    STATE_ROOT|OSSFS_SWAP_STATE_DIR) key="STATE_ROOT" ;;
    BUILD_DIR|OSSFS_BUILD_DIR) key="BUILD_DIR" ;;
    BUILD_JOBS|OSSFS_JOBS) key="BUILD_JOBS" ;;
    ENABLE_PCH|OSSFS_ENABLE_PCH) key="ENABLE_PCH" ;;
    ULTRA_FAST) key="ULTRA_FAST" ;;
    ENABLE_CCACHE) key="ENABLE_CCACHE" ;;
    LIBFUSE_TAG|OSSFS_LIBFUSE_GIT_TAG) key="LIBFUSE_TAG" ;;
    BUILD_CC) key="BUILD_CC" ;;
    BUILD_CXX) key="BUILD_CXX" ;;
    *)
      warn "Ignoring unknown config key '${raw_key}' in ${CONFIG_FILE}"
      return 0
      ;;
  esac
  [[ -n "${CLI_SET[$key]:-}" || -n "${ENV_SET[$key]:-}" ]] && return 0
  printf -v "$key" '%s' "$val"
}

load_config_file() {
  local file="$1"
  [[ -z "$file" ]] && return 0
  [[ -f "$file" ]] || die "Config file not found: ${file}"
  local line key val
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%%#*}"
    line="$(echo "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    [[ -z "$line" ]] && continue
    if [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*=[[:space:]]*(.*)$ ]]; then
      key="${BASH_REMATCH[1]}"
      val="${BASH_REMATCH[2]}"
      if [[ "$val" =~ ^\"(.*)\"$ ]]; then
        val="${BASH_REMATCH[1]}"
      elif [[ "$val" =~ ^\'(.*)\'$ ]]; then
        val="${BASH_REMATCH[1]}"
      fi
      apply_config_key "$key" "$val"
    else
      die "Invalid line in config file ${file}: ${line}"
    fi
  done < "$file"
}

# ---------------------------------------------------------------------------
# Validation & unit conversion helpers
# ---------------------------------------------------------------------------
get_mem_total_bytes() {
  awk '/^MemTotal:/ { print $2 * 1024 }' /proc/meminfo
}

get_mem_avail_bytes() {
  awk '/^MemAvailable:/ { print $2 * 1024 }' /proc/meminfo
}

parse_size_to_bytes() {
  local raw="${1^^}"
  if [[ "$raw" =~ ^([0-9]+)(B)?$ ]]; then
    echo "${BASH_REMATCH[1]}"
  elif [[ "$raw" =~ ^([0-9]+)(K|KB|KIB)$ ]]; then
    echo $(( BASH_REMATCH[1] * 1024 ))
  elif [[ "$raw" =~ ^([0-9]+)(M|MB|MIB)$ ]]; then
    echo $(( BASH_REMATCH[1] * 1024 * 1024 ))
  elif [[ "$raw" =~ ^([0-9]+)(G|GB|GIB)$ ]]; then
    echo $(( BASH_REMATCH[1] * 1024 * 1024 * 1024 ))
  else
    die "Invalid swap size '${1}'. Use formats like 4G, 8G, 8192M."
  fi
}

parse_zram_size_to_bytes() {
  local raw="${1,,}"
  local ram_bytes mib
  if [[ "$raw" == "auto" ]]; then
    ram_bytes="$(get_mem_total_bytes)"
    mib=$(( ram_bytes / 2 / 1024 / 1024 ))
    (( mib < 512 )) && mib=512
    (( mib > 8192 )) && mib=8192
    echo $(( mib * 1024 * 1024 ))
  elif [[ "$raw" =~ ^([0-9]+)%$ ]]; then
    local pct="${BASH_REMATCH[1]}"
    (( pct >= 1 && pct <= 200 )) || die "Invalid --zram-size percentage '${1}' (expected 1%..200%)."
    ram_bytes="$(get_mem_total_bytes)"
    mib=$(( (ram_bytes * pct / 100) / 1024 / 1024 ))
    (( mib < 64 )) && mib=64
    echo $(( mib * 1024 * 1024 ))
  else
    parse_size_to_bytes "$1"
  fi
}

parse_ttl_to_seconds() {
  local raw="${1,,}"
  if [[ -z "$raw" || "$raw" == "0" || "$raw" == "off" || "$raw" == "none" ]]; then
    echo 0
  elif [[ "$raw" =~ ^([0-9]+)(s)?$ ]]; then
    echo "${BASH_REMATCH[1]}"
  elif [[ "$raw" =~ ^([0-9]+)m$ ]]; then
    echo $(( BASH_REMATCH[1] * 60 ))
  elif [[ "$raw" =~ ^([0-9]+)h$ ]]; then
    echo $(( BASH_REMATCH[1] * 3600 ))
  elif [[ "$raw" =~ ^([0-9]+)d$ ]]; then
    echo $(( BASH_REMATCH[1] * 86400 ))
  else
    die "Invalid TTL duration '${1}'. Use formats like 30m, 2h, 3600s, or 0."
  fi
}

validate_swap_path() {
  local p="$1"
  [[ -n "$p" ]] || die "Swap path cannot be empty."
  [[ "$p" == /* ]] || die "Swap path must be absolute: '${p}'"
  [[ "$p" != "/" ]] || die "Refusing swap path '/'."
  [[ "$p" != *[[:space:]]* ]] || die "Swap path must not contain whitespace: '${p}'"
  [[ ! "$p" =~ (^|/)\.\.(/|$) ]] || die "Swap path must not contain '..': '${p}'"
  if [[ -L "$p" ]]; then
    die "Refusing symlink swap path: '${p}'"
  fi
  if [[ -e "$p" && ! -f "$p" ]]; then
    die "Refusing non-regular file swap path: '${p}'"
  fi
}

validate_inputs() {
  SWAP_BACKEND="${SWAP_BACKEND,,}"
  case "$SWAP_BACKEND" in
    hybrid|zram|file) ;;
    *) die "Invalid --backend '${SWAP_BACKEND}' (expected hybrid, zram, or file)." ;;
  esac

  validate_swap_path "$SWAP_PATH"
  SWAP_BYTES="$(parse_size_to_bytes "$SWAP_SIZE")"
  (( SWAP_BYTES >= 64 * 1024 * 1024 )) || die "Swap size must be at least 64M (got ${SWAP_SIZE})."

  ZRAM_BYTES="$(parse_zram_size_to_bytes "$ZRAM_SIZE")"
  (( ZRAM_BYTES >= 64 * 1024 * 1024 )) || die "ZRAM size must be at least 64M (got ${ZRAM_SIZE})."

  if [[ "$ZRAM_DEVICE" != "auto" ]]; then
    [[ "$ZRAM_DEVICE" =~ ^/dev/zram[0-9]+$ ]] \
      || die "Invalid --zram-device '${ZRAM_DEVICE}' (expected 'auto' or '/dev/zramN')."
  fi
  [[ "$ZRAM_ALGO" =~ ^[A-Za-z0-9_-]+$ ]] || die "Invalid --zram-algo '${ZRAM_ALGO}'."
  [[ "$ZRAM_PRIORITY" =~ ^-?[0-9]+$ ]] || die "Invalid --zram-priority '${ZRAM_PRIORITY}'."

  TTL_SECS="$(parse_ttl_to_seconds "$SWAP_TTL")"

  local sw_low="${SWAPPINESS,,}"
  if [[ "$sw_low" == "auto" ]]; then
    if uses_zram; then
      EFF_SWAPPINESS="60"
    else
      EFF_SWAPPINESS="10"
    fi
  elif [[ "$sw_low" == "keep" ]]; then
    EFF_SWAPPINESS="keep"
  else
    [[ "$SWAPPINESS" =~ ^[0-9]+$ ]] && (( SWAPPINESS >= 0 && SWAPPINESS <= 200 )) \
      || die "Invalid --swappiness '${SWAPPINESS}' (expected 0..200, 'auto', or 'keep')."
    EFF_SWAPPINESS="$SWAPPINESS"
  fi

  if [[ -n "$SWAP_PRIORITY" ]]; then
    [[ "$SWAP_PRIORITY" =~ ^-?[0-9]+$ ]] || die "Invalid --priority '${SWAP_PRIORITY}'."
    EFF_FILE_PRIORITY="$SWAP_PRIORITY"
  elif [[ "$SWAP_BACKEND" == "hybrid" ]]; then
    EFF_FILE_PRIORITY="10"
  else
    EFF_FILE_PRIORITY=""
  fi

  if [[ "$SWAP_BACKEND" == "hybrid" && -n "$EFF_FILE_PRIORITY" ]] && (( ZRAM_PRIORITY <= EFF_FILE_PRIORITY )); then
    warn "hybrid mode: --zram-priority (${ZRAM_PRIORITY}) <= file --priority (${EFF_FILE_PRIORITY}); disk swapfile may be used before zram."
  fi

  [[ "$MIN_FREE_GB" =~ ^[0-9]+$ ]] || die "Invalid --min-free-gb '${MIN_FREE_GB}'."
  [[ "$ONLY_IF_RAM_BELOW_GB" =~ ^[0-9]+$ ]] || die "Invalid --only-if-ram-below-gb '${ONLY_IF_RAM_BELOW_GB}'."
  if [[ "$PERSISTENT" -eq 1 && "$TTL_SECS" -gt 0 ]]; then
    warn "--persistent and --ttl are both set; when TTL expires, managed swap and persistence entries will be removed."
  fi
}

# ---------------------------------------------------------------------------
# State, lock, and inspection helpers
# ---------------------------------------------------------------------------
init_state_vars() {
  PATH_HASH="$(printf '%s' "$SWAP_PATH" | sha256sum | cut -c1-12)"
  STATE_DIR="${STATE_ROOT}/${PATH_HASH}"
  HOLDERS_DIR="${STATE_DIR}/holders"
  LOCK_FILE="${STATE_ROOT}/${PATH_HASH}.lock"
  META_FILE="${STATE_DIR}/meta"
  ORIG_SWAPPINESS_FILE="${STATE_DIR}/orig_swappiness"
  FALLBACK_TIMER_PID_FILE="${STATE_DIR}/ttl_pid"
  TIMER_UNIT="ossfs-swap-ttl-${PATH_HASH}"
  ZRAM_PERSIST_UNIT="ossfs-build-zram-${PATH_HASH}.service"
  ZRAM_PERSIST_UNIT_PATH="/etc/systemd/system/${ZRAM_PERSIST_UNIT}"
}

ensure_state_dir() {
  if [[ "$DRY_RUN" -eq 0 ]]; then
    mkdir -p "$HOLDERS_DIR"
  fi
}

meta_get() {
  local key="$1"
  [[ -f "$META_FILE" ]] || return 0
  awk -F= -v k="$key" '$1 == k { print substr($0, length(k) + 2); exit }' "$META_FILE" 2>/dev/null || true
}

is_dev_swap_active() {
  local dev="$1"
  [[ -n "$dev" ]] || return 1
  swapon --show=NAME --noheadings 2>/dev/null | grep -Fxq "$dev"
}

is_swap_active() {
  is_dev_swap_active "$SWAP_PATH"
}

get_dev_swap_used_bytes() {
  local dev="$1"
  [[ -n "$dev" ]] || { echo 0; return 0; }
  swapon --show=NAME,USED --bytes --noheadings 2>/dev/null \
    | awk -v p="$dev" '$1 == p { print $2; found=1 } END { if (!found) print 0 }'
}

list_active_zram_swaps() {
  swapon --show=NAME --noheadings 2>/dev/null | grep -E '^/dev/zram[0-9]+$' || true
}

has_swap_signature() {
  local p="$1"
  [[ -f "$p" ]] || return 1
  if command -v blkid >/dev/null 2>&1; then
    [[ "$(blkid -o value -s TYPE "$p" 2>/dev/null || true)" == "swap" ]] && return 0
  fi
  local pgsz magic
  pgsz="$(getconf PAGESIZE 2>/dev/null || echo 4096)"
  magic="$(dd if="$p" bs=1 skip=$((pgsz - 10)) count=10 2>/dev/null || true)"
  [[ "$magic" == "SWAPSPACE2" || "$magic" == "SWAP-SPACE" ]]
}

has_fstab_entry() {
  [[ -f /etc/fstab ]] || return 1
  awk -v p="$SWAP_PATH" '!/^[[:space:]]*#/ && $1 == p && $3 == "swap" { found=1 } END { exit !found }' /etc/fstab
}

prune_and_count_holders() {
  local count=0 f pid
  [[ -d "$HOLDERS_DIR" ]] || { echo 0; return 0; }
  for f in "${HOLDERS_DIR}"/*; do
    [[ -e "$f" ]] || continue
    pid="$(basename "$f")"
    if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
      count=$((count + 1))
    else
      [[ "$DRY_RUN" -eq 0 ]] && rm -f "$f"
    fi
  done
  echo "$count"
}

systemd_available() {
  command -v systemd-run >/dev/null 2>&1 \
    && command -v systemctl >/dev/null 2>&1 \
    && [[ -d /run/systemd/system ]] \
    && { systemctl is-system-running >/dev/null 2>&1 || [[ "$(systemctl is-system-running 2>/dev/null || true)" == "degraded" ]]; }
}

cancel_ttl_timer() {
  if systemd_available; then
    if systemctl list-units --all --no-legend "${TIMER_UNIT}.timer" 2>/dev/null | grep -q "${TIMER_UNIT}.timer"; then
      log "Canceling active systemd TTL timer ${TIMER_UNIT}.timer"
      run_cmd systemctl stop "${TIMER_UNIT}.timer" 2>/dev/null || true
      run_cmd systemctl reset-failed "${TIMER_UNIT}.timer" "${TIMER_UNIT}.service" 2>/dev/null || true
    fi
  fi
  if [[ -f "$FALLBACK_TIMER_PID_FILE" ]]; then
    local old_pid
    old_pid="$(cat "$FALLBACK_TIMER_PID_FILE" 2>/dev/null || true)"
    if [[ "$old_pid" =~ ^[0-9]+$ ]] && kill -0 "$old_pid" 2>/dev/null; then
      log "Stopping background TTL timer PID ${old_pid}"
      run_cmd kill "$old_pid" 2>/dev/null || true
    fi
    run_cmd rm -f "$FALLBACK_TIMER_PID_FILE"
  fi
}

schedule_ttl_timer() {
  local secs="$1"
  cancel_ttl_timer
  (( secs > 0 )) || return 0
  ensure_state_dir

  local release_args=("${SCRIPT_PATH}" release --path "${SWAP_PATH}" --backend "${SWAP_BACKEND}" --if-idle --quiet-if-absent)
  if [[ "$RESTORE_SWAPPINESS" -eq 0 ]]; then
    release_args+=(--no-restore-swappiness)
  fi

  if systemd_available; then
    log "Scheduling auto-release in ${SWAP_TTL} (${secs}s) via systemd timer ${TIMER_UNIT}.timer"
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] systemd-run --unit=${TIMER_UNIT} --on-active=${secs}s ${release_args[*]}"
    else
      systemd-run \
        --quiet \
        --unit="${TIMER_UNIT}" \
        --description="Auto-release ossfs build swap (${SWAP_BACKEND}:${SWAP_PATH})" \
        --on-active="${secs}s" \
        --timer-property=AccuracySec=5s \
        "${release_args[@]}"
    fi
  else
    log "Scheduling auto-release in ${SWAP_TTL} (${secs}s) via background sleep process"
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] (sleep ${secs} && ${release_args[*]}) &"
    else
      nohup bash -c 'sleep "$1"; shift; exec "$@"' _ "$secs" "${release_args[@]}" >/dev/null 2>&1 &
      echo "$!" > "$FALLBACK_TIMER_PID_FILE"
    fi
  fi
}

# ---------------------------------------------------------------------------
# ZRAM helpers
# ---------------------------------------------------------------------------
zram_get_disksize_bytes() {
  local dev="$1"
  local base="${dev#/dev/}"
  if [[ -r "/sys/block/${base}/disksize" ]]; then
    cat "/sys/block/${base}/disksize" 2>/dev/null || echo 0
  elif command -v zramctl >/dev/null 2>&1; then
    zramctl --bytes --noheadings --output DISKSIZE "$dev" 2>/dev/null | tr -d '[:space:]' || echo 0
  else
    echo 0
  fi
}

zram_get_algo() {
  local dev="$1"
  local base="${dev#/dev/}"
  if [[ -r "/sys/block/${base}/comp_algorithm" ]]; then
    sed -n 's/.*\[\([^]]*\)\].*/\1/p' "/sys/block/${base}/comp_algorithm" 2>/dev/null || true
  elif command -v zramctl >/dev/null 2>&1; then
    zramctl --noheadings --output ALGORITHM "$dev" 2>/dev/null | tr -d '[:space:]' || true
  fi
}

zram_pick_supported_algo() {
  local wanted="$1"
  local probe_sys=""
  local cand
  for cand in /sys/block/zram*/comp_algorithm; do
    if [[ -r "$cand" ]]; then
      probe_sys="$cand"
      break
    fi
  done
  if [[ -z "$probe_sys" ]]; then
    echo "$wanted"
    return 0
  fi
  local avail
  avail="$(tr -d '[]' < "$probe_sys" 2>/dev/null || true)"
  for cand in "$wanted" zstd lz4 lzo-rle lzo; do
    if printf '%s\n' $avail | grep -Fxq "$cand"; then
      if [[ "$cand" != "$wanted" ]]; then
        warn "ZRAM algorithm '${wanted}' not supported by kernel (${avail}); falling back to '${cand}'."
      fi
      echo "$cand"
      return 0
    fi
  done
  echo "$wanted"
}

zram_ensure_module() {
  if [[ -d /sys/class/zram-control || -e /dev/zram0 ]]; then
    return 0
  fi
  if ! command -v modprobe >/dev/null 2>&1; then
    return 1
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] modprobe zram"
    return 0
  fi
  modprobe zram 2>/dev/null || return 1
  [[ -d /sys/class/zram-control || -e /dev/zram0 ]]
}

do_swapoff_dev() {
  local dev="$1"
  is_dev_swap_active "$dev" || return 0
  local used_bytes avail_bytes
  used_bytes="$(get_dev_swap_used_bytes "$dev")"
  avail_bytes="$(get_mem_avail_bytes)"
  if (( used_bytes > 0 && used_bytes >= avail_bytes )) && [[ "$FORCE" -eq 0 ]]; then
    die "Cannot safely swapoff ${dev}: used=$((used_bytes / 1024 / 1024)) MiB >= MemAvailable=$((avail_bytes / 1024 / 1024)) MiB (free memory first or pass --force)."
  fi
  log "Deactivating swap ${dev} (used=$((used_bytes / 1024 / 1024)) MiB)..."
  run_cmd swapoff "$dev"
}

teardown_zram_dev() {
  local dev="$1"
  [[ -n "$dev" ]] || return 0
  if is_dev_swap_active "$dev"; then
    do_swapoff_dev "$dev"
  fi
  if [[ -e "$dev" ]]; then
    log "Resetting zram device ${dev}..."
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] zramctl --reset ${dev}"
      return 0
    fi
    # Wait briefly for udev/blkid probing triggered by swapoff to release the fd
    command -v udevadm >/dev/null 2>&1 && udevadm settle --timeout=5 2>/dev/null || true
    local base="${dev#/dev/}" attempt reset_ok=0
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
      if command -v zramctl >/dev/null 2>&1; then
        if zramctl --reset "$dev" 2>/dev/null; then
          reset_ok=1
          break
        fi
      elif [[ -w "/sys/block/${base}/reset" ]]; then
        if echo 1 > "/sys/block/${base}/reset" 2>/dev/null; then
          reset_ok=1
          break
        fi
      fi
      sleep 0.2
    done
    if [[ "$reset_ok" -eq 0 ]]; then
      warn "zram device ${dev} is still busy after swapoff; reset skipped."
    fi
  fi
}

# ---------------------------------------------------------------------------
# Core actions: create / release / status
# ---------------------------------------------------------------------------
SWAP_SKIPPED=0
SWAP_PRESERVED_PREEXISTING=0
ACTIVE_ZRAM_DEV=""
ACTIVE_ZRAM_ALGO=""
ZRAM_MANAGED=0
ZRAM_PRESERVED=0
ZRAM_UNAVAILABLE=0
FILE_MANAGED=0
FILE_PRESERVED=0

is_preexisting_persistent_or_external_file() {
  is_swap_active || return 1
  if has_fstab_entry; then
    return 0
  fi
  if [[ ! -f "$META_FILE" ]]; then
    return 0
  fi
  local meta_file_managed meta_persist
  meta_file_managed="$(meta_get FILE_MANAGED)"
  meta_persist="$(meta_get PERSISTENT)"
  if [[ "$meta_file_managed" == "0" ]]; then
    return 0
  fi
  [[ "$meta_persist" == "1" ]]
}

find_external_active_zram() {
  local meta_zdev meta_zmanaged meta_persist
  meta_zdev="$(meta_get ZRAM_DEV)"
  meta_zmanaged="$(meta_get ZRAM_MANAGED)"
  meta_persist="$(meta_get PERSISTENT)"

  if [[ "$ZRAM_DEVICE" != "auto" ]]; then
    if is_dev_swap_active "$ZRAM_DEVICE"; then
      if [[ "$ZRAM_DEVICE" != "$meta_zdev" || "$meta_zmanaged" != "1" || "$meta_persist" == "1" ]]; then
        echo "$ZRAM_DEVICE"
        return 0
      fi
    fi
    return 1
  fi

  local dev
  while IFS= read -r dev; do
    [[ -n "$dev" ]] || continue
    if [[ "$dev" != "$meta_zdev" || "$meta_zmanaged" != "1" || "$meta_persist" == "1" ]]; then
      echo "$dev"
      return 0
    fi
  done < <(list_active_zram_swaps)
  return 1
}

setup_zram_locked() {
  ACTIVE_ZRAM_DEV=""
  ACTIVE_ZRAM_ALGO=""
  ZRAM_MANAGED=0
  ZRAM_PRESERVED=0
  ZRAM_UNAVAILABLE=0

  local meta_zdev meta_zmanaged
  meta_zdev="$(meta_get ZRAM_DEV)"
  meta_zmanaged="$(meta_get ZRAM_MANAGED)"

  # 1. Check preexisting external/persistent zram when --preserve-preexisting is set
  if [[ "$PRESERVE_PREEXISTING" -eq 1 ]]; then
    local ext_dev=""
    ext_dev="$(find_external_active_zram || true)"
    if [[ -n "$ext_dev" ]]; then
      local ext_sz ext_algo
      ext_sz="$(zram_get_disksize_bytes "$ext_dev")"
      ext_algo="$(zram_get_algo "$ext_dev")"
      log "Reusing preexisting external/persistent zram ${ext_dev} ($((ext_sz / 1024 / 1024)) MiB, algo=${ext_algo:-unknown}); preserving it after exit."
      ACTIVE_ZRAM_DEV="$ext_dev"
      ACTIVE_ZRAM_ALGO="${ext_algo:-$ZRAM_ALGO}"
      ZRAM_PRESERVED=1
      ZRAM_MANAGED=0
      return 0
    fi
  fi

  # 2. Check zram toolchain & kernel module
  if ! command -v zramctl >/dev/null 2>&1; then
    if [[ "$SWAP_BACKEND" == "hybrid" ]]; then
      warn "zramctl not found; hybrid mode falling back to disk swapfile only."
      ZRAM_UNAVAILABLE=1
      return 0
    fi
    die "zramctl not found (install util-linux or switch to --backend file)."
  fi

  if ! zram_ensure_module; then
    if [[ "$SWAP_BACKEND" == "hybrid" ]]; then
      warn "Kernel zram module unavailable; hybrid mode falling back to disk swapfile only."
      ZRAM_UNAVAILABLE=1
      return 0
    fi
    die "Kernel zram module could not be loaded (modprobe zram failed); switch to --backend file."
  fi

  local chosen_algo
  chosen_algo="$(zram_pick_supported_algo "$ZRAM_ALGO")"
  ACTIVE_ZRAM_ALGO="$chosen_algo"

  # 3. Reuse already-managed active zram if matching
  local reuse_dev=""
  if [[ "$ZRAM_DEVICE" != "auto" ]]; then
    reuse_dev="$ZRAM_DEVICE"
  elif [[ "$meta_zmanaged" == "1" && -n "$meta_zdev" ]]; then
    reuse_dev="$meta_zdev"
  fi

  if [[ -n "$reuse_dev" ]] && is_dev_swap_active "$reuse_dev"; then
    local cur_sz cur_algo
    cur_sz="$(zram_get_disksize_bytes "$reuse_dev")"
    cur_algo="$(zram_get_algo "$reuse_dev")"
    if (( cur_sz == ZRAM_BYTES )) && [[ "$cur_algo" == "$chosen_algo" ]] && [[ "$FORCE" -eq 0 ]]; then
      log "Reusing already-active zram swap ${reuse_dev} ($((cur_sz / 1024 / 1024)) MiB, algo=${cur_algo}, pri=${ZRAM_PRIORITY})."
      ACTIVE_ZRAM_DEV="$reuse_dev"
      ZRAM_MANAGED=1
      return 0
    elif [[ "$meta_zmanaged" == "1" && "$reuse_dev" == "$meta_zdev" ]] || [[ "$FORCE" -eq 1 ]]; then
      log "Recreating zram ${reuse_dev} (current=$((cur_sz / 1024 / 1024)) MiB/${cur_algo}, target=$((ZRAM_BYTES / 1024 / 1024)) MiB/${chosen_algo})..."
      teardown_zram_dev "$reuse_dev"
    else
      die "ZRAM device ${reuse_dev} is already active and not managed by build_swap.sh (use --zram-device auto or --force)."
    fi
  fi

  # 4. Allocate & activate zram device
  log "Creating $((ZRAM_BYTES / 1024 / 1024)) MiB zram swap (algo=${chosen_algo}, pri=${ZRAM_PRIORITY})..."
  if [[ "$DRY_RUN" -eq 1 ]]; then
    local dry_dev="${ZRAM_DEVICE}"
    [[ "$dry_dev" == "auto" ]] && dry_dev="<auto-zram>"
    if [[ "$ZRAM_DEVICE" == "auto" ]]; then
      echo "[dry-run] zramctl --find --size ${ZRAM_BYTES} --algorithm ${chosen_algo}"
    else
      echo "[dry-run] zramctl ${ZRAM_DEVICE} --size ${ZRAM_BYTES} --algorithm ${chosen_algo}"
    fi
    echo "[dry-run] mkswap -L ossfs-zram ${dry_dev}"
    echo "[dry-run] swapon -p ${ZRAM_PRIORITY} ${dry_dev}"
    ACTIVE_ZRAM_DEV="$dry_dev"
    ZRAM_MANAGED=1
    return 0
  fi

  local created_dev="" attempt zerr=""
  for attempt in 1 2 3 4 5; do
    command -v udevadm >/dev/null 2>&1 && udevadm settle --timeout=3 2>/dev/null || true
    if [[ "$ZRAM_DEVICE" == "auto" ]]; then
      if created_dev="$(zramctl --find --size "$ZRAM_BYTES" --algorithm "$chosen_algo" 2>&1)"; then
        break
      fi
      zerr="$created_dev"
      created_dev=""
    else
      local existing_sz
      existing_sz="$(zram_get_disksize_bytes "$ZRAM_DEVICE")"
      if (( existing_sz > 0 )); then
        zramctl --reset "$ZRAM_DEVICE" 2>/dev/null || true
        command -v udevadm >/dev/null 2>&1 && udevadm settle --timeout=3 2>/dev/null || true
      fi
      if zerr="$(zramctl "$ZRAM_DEVICE" --size "$ZRAM_BYTES" --algorithm "$chosen_algo" 2>&1)"; then
        created_dev="$ZRAM_DEVICE"
        break
      fi
      created_dev=""
    fi
    # If a newly hot-added zram device now exists, re-check supported algorithm in case algo was rejected
    local fallback_algo
    fallback_algo="$(zram_pick_supported_algo "$chosen_algo")"
    if [[ "$fallback_algo" != "$chosen_algo" ]]; then
      chosen_algo="$fallback_algo"
      ACTIVE_ZRAM_ALGO="$chosen_algo"
    fi
    sleep 0.25
  done

  [[ -n "$created_dev" && -b "$created_dev" ]] || die "Failed to initialize zram device${zerr:+ (${zerr})}."

  if ! mkswap -L ossfs-zram "$created_dev" >/dev/null; then
    zramctl --reset "$created_dev" 2>/dev/null || true
    die "mkswap failed on ${created_dev}."
  fi
  if ! swapon -p "$ZRAM_PRIORITY" "$created_dev"; then
    zramctl --reset "$created_dev" 2>/dev/null || true
    die "swapon failed on ${created_dev}."
  fi

  ACTIVE_ZRAM_DEV="$created_dev"
  ZRAM_MANAGED=1
  log "ZRAM ready: ${ACTIVE_ZRAM_DEV} (size=$((ZRAM_BYTES / 1024 / 1024)) MiB, algo=${chosen_algo}, pri=${ZRAM_PRIORITY})"
}

setup_file_locked() {
  FILE_MANAGED=0
  FILE_PRESERVED=0

  if [[ "$PRESERVE_PREEXISTING" -eq 1 ]] && is_preexisting_persistent_or_external_file; then
    local cur_bytes
    cur_bytes="$(stat -c %s "$SWAP_PATH" 2>/dev/null || echo 0)"
    log "Reusing preexisting persistent/external swapfile ${SWAP_PATH} ($((cur_bytes / 1024 / 1024)) MiB); preserving it after exit."
    FILE_PRESERVED=1
    FILE_MANAGED=0
    return 0
  fi

  local need_alloc=1

  if is_swap_active; then
    local cur_bytes
    cur_bytes="$(stat -c %s "$SWAP_PATH" 2>/dev/null || echo 0)"
    if (( cur_bytes == SWAP_BYTES )) && [[ "$FORCE" -eq 0 ]]; then
      log "Reusing already-active swapfile ${SWAP_PATH} ($((cur_bytes / 1024 / 1024)) MiB)."
      need_alloc=0
    else
      log "Swapfile ${SWAP_PATH} size/config change requested (current=$((cur_bytes / 1024 / 1024)) MiB, target=$((SWAP_BYTES / 1024 / 1024)) MiB); recreating..."
      do_swapoff_dev "$SWAP_PATH"
      run_cmd rm -f "$SWAP_PATH"
    fi
  elif [[ -f "$SWAP_PATH" ]]; then
    local cur_bytes
    cur_bytes="$(stat -c %s "$SWAP_PATH" 2>/dev/null || echo 0)"
    if has_swap_signature "$SWAP_PATH" && (( cur_bytes == SWAP_BYTES )) && [[ "$FORCE" -eq 0 ]]; then
      log "Found existing inactive swapfile ${SWAP_PATH} ($((cur_bytes / 1024 / 1024)) MiB); activating..."
      run_cmd chmod 600 "$SWAP_PATH"
      activate_swapfile
      need_alloc=0
    elif has_swap_signature "$SWAP_PATH" || [[ "$FORCE" -eq 1 ]]; then
      log "Replacing existing file ${SWAP_PATH}..."
      run_cmd rm -f "$SWAP_PATH"
    else
      die "File ${SWAP_PATH} exists and is NOT a Linux swapfile. Refusing to overwrite (use --force to override)."
    fi
  fi

  if [[ "$need_alloc" -eq 1 ]]; then
    local parent_dir avail_bytes min_free_bytes fstype
    parent_dir="$(dirname "$SWAP_PATH")"
    [[ -d "$parent_dir" ]] || run_cmd mkdir -p "$parent_dir"
    avail_bytes="$(df -B1 --output=avail "$parent_dir" 2>/dev/null | tail -n1 | tr -d '[:space:]')"
    min_free_bytes=$(( MIN_FREE_GB * 1024 * 1024 * 1024 ))
    if [[ "$avail_bytes" =~ ^[0-9]+$ ]] && (( avail_bytes < SWAP_BYTES + min_free_bytes )); then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        warn "[dry-run] Free disk space in ${parent_dir} is $((avail_bytes / 1024 / 1024)) MiB < required $(( (SWAP_BYTES + min_free_bytes) / 1024 / 1024 )) MiB (swap + ${MIN_FREE_GB} GiB margin)."
      else
        die "Insufficient free disk space in ${parent_dir}: available=$((avail_bytes / 1024 / 1024)) MiB, need=$(( (SWAP_BYTES + min_free_bytes) / 1024 / 1024 )) MiB (swap + ${MIN_FREE_GB} GiB margin)."
      fi
    fi

    fstype="$(findmnt -no FSTYPE --target "$parent_dir" 2>/dev/null || echo unknown)"
    log "Creating ${SWAP_SIZE} swapfile at ${SWAP_PATH} (fs=${fstype}, pri=${EFF_FILE_PRIORITY:-default})..."
    if [[ "$fstype" == "btrfs" ]]; then
      run_cmd truncate -s 0 "$SWAP_PATH"
      run_cmd chattr +C "$SWAP_PATH"
      run_cmd dd if=/dev/zero of="$SWAP_PATH" bs=1M count=$((SWAP_BYTES / 1024 / 1024)) status=progress
    elif command -v fallocate >/dev/null 2>&1; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        echo "[dry-run] fallocate -l ${SWAP_BYTES} ${SWAP_PATH}"
      elif ! fallocate -l "$SWAP_BYTES" "$SWAP_PATH" 2>/dev/null; then
        warn "fallocate failed on ${fstype}; falling back to dd..."
        dd if=/dev/zero of="$SWAP_PATH" bs=1M count=$((SWAP_BYTES / 1024 / 1024)) status=progress
      fi
    else
      run_cmd dd if=/dev/zero of="$SWAP_PATH" bs=1M count=$((SWAP_BYTES / 1024 / 1024)) status=progress
    fi

    run_cmd chmod 600 "$SWAP_PATH"
    run_cmd mkswap "$SWAP_PATH"
    activate_swapfile
  fi

  FILE_MANAGED=1
}

do_create_locked() {
  SWAP_SKIPPED=0
  SWAP_PRESERVED_PREEXISTING=0
  ACTIVE_ZRAM_DEV=""
  ACTIVE_ZRAM_ALGO=""
  ZRAM_MANAGED=0
  ZRAM_PRESERVED=0
  ZRAM_UNAVAILABLE=0
  FILE_MANAGED=0
  FILE_PRESERVED=0

  if (( ONLY_IF_RAM_BELOW_GB > 0 )); then
    local ram_bytes threshold_bytes
    ram_bytes="$(get_mem_total_bytes)"
    threshold_bytes=$(( ONLY_IF_RAM_BELOW_GB * 1024 * 1024 * 1024 ))
    if (( ram_bytes >= threshold_bytes )); then
      log "Physical RAM ($((ram_bytes / 1024 / 1024)) MiB) >= ${ONLY_IF_RAM_BELOW_GB} GiB threshold; skipping swap creation."
      SWAP_SKIPPED=1
      return 0
    fi
  fi

  # Clean up any previously managed component that is no longer part of the requested backend
  local prev_zdev prev_zmanaged prev_fmanaged
  prev_zdev="$(meta_get ZRAM_DEV)"
  prev_zmanaged="$(meta_get ZRAM_MANAGED)"
  prev_fmanaged="$(meta_get FILE_MANAGED)"

  if ! uses_zram && [[ "$prev_zmanaged" == "1" && -n "$prev_zdev" ]]; then
    log "Switching backend to '${SWAP_BACKEND}': releasing previously managed zram ${prev_zdev}..."
    teardown_zram_dev "$prev_zdev"
    remove_zram_persistence
  fi
  if ! uses_file && [[ "$prev_fmanaged" == "1" ]]; then
    if is_swap_active || [[ -f "$SWAP_PATH" ]]; then
      log "Switching backend to '${SWAP_BACKEND}': releasing previously managed swapfile ${SWAP_PATH}..."
      do_swapoff_dev "$SWAP_PATH"
      run_cmd rm -f "$SWAP_PATH"
      remove_fstab_entry
    fi
  fi

  ensure_state_dir

  if uses_zram; then
    setup_zram_locked
  fi
  if uses_file; then
    setup_file_locked
  fi

  # Determine whether ALL requested components were preexisting external/persistent
  local any_managed=0
  if [[ "$ZRAM_MANAGED" -eq 1 || "$FILE_MANAGED" -eq 1 ]]; then
    any_managed=1
  fi
  if [[ "$PRESERVE_PREEXISTING" -eq 1 && "$any_managed" -eq 0 ]]; then
    SWAP_PRESERVED_PREEXISTING=1
    return 0
  fi

  apply_swappiness
  apply_persistence

  if [[ "$DRY_RUN" -eq 0 ]]; then
    cat > "$META_FILE" <<EOF
SWAP_BACKEND=${SWAP_BACKEND}
SWAP_PATH=${SWAP_PATH}
SWAP_BYTES=${SWAP_BYTES}
FILE_MANAGED=${FILE_MANAGED}
FILE_PRIORITY=${EFF_FILE_PRIORITY}
ZRAM_DEV=${ACTIVE_ZRAM_DEV}
ZRAM_BYTES=${ZRAM_BYTES}
ZRAM_ALGO=${ACTIVE_ZRAM_ALGO}
ZRAM_PRIORITY=${ZRAM_PRIORITY}
ZRAM_MANAGED=${ZRAM_MANAGED}
CREATED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
PERSISTENT=${PERSISTENT}
TTL_SECS=${TTL_SECS}
EOF
  fi

  if (( TTL_SECS > 0 )); then
    schedule_ttl_timer "$TTL_SECS"
  else
    cancel_ttl_timer
  fi

  local summary=""
  if [[ -n "$ACTIVE_ZRAM_DEV" ]]; then
    summary="zram=${ACTIVE_ZRAM_DEV}($((ZRAM_BYTES / 1024 / 1024))MiB/${ACTIVE_ZRAM_ALGO}/pri=${ZRAM_PRIORITY})"
  fi
  if uses_file; then
    [[ -n "$summary" ]] && summary="${summary} + "
    summary="${summary}file=${SWAP_PATH}(${SWAP_SIZE}/pri=${EFF_FILE_PRIORITY:-default})"
  fi
  log "Swap ready [${SWAP_BACKEND}]: ${summary}, swappiness=$(sysctl -n vm.swappiness 2>/dev/null || echo '?'), persistent=${PERSISTENT}, ttl=${SWAP_TTL:-off}"
}

activate_swapfile() {
  local swapon_args=()
  if [[ -n "$EFF_FILE_PRIORITY" ]]; then
    swapon_args+=(-p "$EFF_FILE_PRIORITY")
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] swapon ${swapon_args[*]:-} ${SWAP_PATH}"
    return 0
  fi
  if ! swapon ${swapon_args[@]+"${swapon_args[@]}"} "$SWAP_PATH"; then
    warn "swapon failed on fallocate'd file; retrying with zero-filled dd..."
    rm -f "$SWAP_PATH"
    dd if=/dev/zero of="$SWAP_PATH" bs=1M count=$((SWAP_BYTES / 1024 / 1024)) status=progress
    chmod 600 "$SWAP_PATH"
    mkswap "$SWAP_PATH"
    swapon ${swapon_args[@]+"${swapon_args[@]}"} "$SWAP_PATH"
  fi
}

apply_swappiness() {
  [[ "$EFF_SWAPPINESS" == "keep" ]] && return 0
  local cur_swappiness
  cur_swappiness="$(sysctl -n vm.swappiness 2>/dev/null || echo "")"
  if [[ "$DRY_RUN" -eq 0 && ! -f "$ORIG_SWAPPINESS_FILE" && -n "$cur_swappiness" ]]; then
    echo "$cur_swappiness" > "$ORIG_SWAPPINESS_FILE"
  fi
  if [[ "$cur_swappiness" != "$EFF_SWAPPINESS" ]]; then
    log "Setting vm.swappiness=${EFF_SWAPPINESS} (was ${cur_swappiness:-unknown})"
    run_cmd sysctl -q -w "vm.swappiness=${EFF_SWAPPINESS}"
  fi
}

apply_zram_persistence() {
  [[ "$ZRAM_MANAGED" -eq 1 ]] || return 0
  if ! systemd_available; then
    warn "systemd not available; cannot install persistent boot service for zram."
    return 0
  fi
  log "Installing persistent systemd unit ${ZRAM_PERSIST_UNIT} for zram"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] write ${ZRAM_PERSIST_UNIT_PATH} and systemctl enable ${ZRAM_PERSIST_UNIT}"
    return 0
  fi
  cat > "$ZRAM_PERSIST_UNIT_PATH" <<EOF
[Unit]
Description=ossfs build_swap.sh persistent zram (${ZRAM_SIZE}, ${ACTIVE_ZRAM_ALGO:-$ZRAM_ALGO})
DefaultDependencies=no
After=local-fs.target
Before=swap.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${SCRIPT_PATH} create --backend zram --path ${SWAP_PATH} --zram-size ${ZRAM_SIZE} --zram-algo ${ACTIVE_ZRAM_ALGO:-$ZRAM_ALGO} --zram-priority ${ZRAM_PRIORITY} --zram-device ${ZRAM_DEVICE} --swappiness keep --no-persistent
ExecStop=${SCRIPT_PATH} release --backend zram --path ${SWAP_PATH} --no-restore-swappiness --quiet-if-absent

[Install]
WantedBy=swap.target
EOF
  systemctl daemon-reload
  systemctl enable "$ZRAM_PERSIST_UNIT" >/dev/null 2>&1 || true
}

remove_zram_persistence() {
  [[ -f "$ZRAM_PERSIST_UNIT_PATH" ]] || return 0
  log "Removing persistent systemd unit ${ZRAM_PERSIST_UNIT}"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] systemctl disable ${ZRAM_PERSIST_UNIT} && rm -f ${ZRAM_PERSIST_UNIT_PATH} && systemctl daemon-reload"
    return 0
  fi
  systemctl disable "$ZRAM_PERSIST_UNIT" >/dev/null 2>&1 || true
  rm -f "$ZRAM_PERSIST_UNIT_PATH"
  systemctl daemon-reload 2>/dev/null || true
}

apply_persistence() {
  [[ "$PERSISTENT" -eq 1 ]] || return 0

  if [[ "$FILE_MANAGED" -eq 1 ]]; then
    if ! has_fstab_entry; then
      local opts="sw"
      [[ -n "$EFF_FILE_PRIORITY" ]] && opts="sw,pri=${EFF_FILE_PRIORITY}"
      log "Adding persistent entry for ${SWAP_PATH} to /etc/fstab"
      if [[ "$DRY_RUN" -eq 1 ]]; then
        echo "[dry-run] append '${SWAP_PATH} none swap ${opts} 0 0 # managed-by: ossfs-build-swap' to /etc/fstab"
      else
        printf '%s none swap %s 0 0 # managed-by: ossfs-build-swap\n' "$SWAP_PATH" "$opts" >> /etc/fstab
      fi
    fi
  fi

  if [[ "$ZRAM_MANAGED" -eq 1 ]]; then
    apply_zram_persistence
  fi

  if [[ "$EFF_SWAPPINESS" != "keep" ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] write 'vm.swappiness = ${EFF_SWAPPINESS}' to ${SYSCTL_FILE}"
    else
      printf '# Managed by ossfs build_swap.sh (%s, backend=%s)\nvm.swappiness = %s\n' "$SWAP_PATH" "$SWAP_BACKEND" "$EFF_SWAPPINESS" > "$SYSCTL_FILE"
    fi
  fi
}

remove_fstab_entry() {
  has_fstab_entry || return 0
  log "Removing ${SWAP_PATH} swap entry from /etc/fstab"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] filter out '${SWAP_PATH} ... swap' from /etc/fstab"
    return 0
  fi
  local tmp_fstab
  tmp_fstab="$(mktemp /etc/.fstab.ossfs-swap.XXXXXX)"
  awk -v p="$SWAP_PATH" '!/^[[:space:]]*#/ && $1 == p && $3 == "swap" { next } { print }' /etc/fstab > "$tmp_fstab"
  chmod --reference=/etc/fstab "$tmp_fstab"
  mv "$tmp_fstab" /etc/fstab
}

do_release_locked() {
  if [[ "$IF_IDLE" -eq 1 ]]; then
    local holders
    holders="$(prune_and_count_holders)"
    if (( holders > 0 )); then
      log "Swap (${SWAP_PATH}) still has ${holders} active holder(s); deferring release."
      return 0
    fi
  fi

  local meta_zdev meta_zmanaged meta_fmanaged meta_persist
  meta_zdev="$(meta_get ZRAM_DEV)"
  meta_zmanaged="$(meta_get ZRAM_MANAGED)"
  meta_fmanaged="$(meta_get FILE_MANAGED)"
  meta_persist="$(meta_get PERSISTENT)"

  # Decide which zram device (if any) should be torn down
  local target_zdev=""
  if [[ "$meta_zmanaged" == "1" && -n "$meta_zdev" ]]; then
    target_zdev="$meta_zdev"
  elif [[ "$ZRAM_DEVICE" != "auto" ]] && is_dev_swap_active "$ZRAM_DEVICE" && [[ "$FORCE" -eq 1 ]]; then
    target_zdev="$ZRAM_DEVICE"
  fi

  # Decide whether disk swapfile should be torn down
  local release_file=0
  if [[ -f "$META_FILE" ]]; then
    if [[ "$meta_fmanaged" == "1" ]]; then
      release_file=1
    elif [[ "$meta_fmanaged" == "0" ]]; then
      # File was explicitly preserved as preexisting/external during create
      if [[ "$FORCE" -eq 1 ]] && uses_file; then
        release_file=1
      elif is_swap_active && [[ "$IF_IDLE" -eq 0 && "$AUTO_RELEASE" != "1" ]]; then
        warn "Preserving preexisting/external swapfile ${SWAP_PATH} (pass --force to also remove it)."
      fi
    elif uses_file; then
      # Legacy META_FILE created before FILE_MANAGED existed
      release_file=1
    fi
  else
    # No META_FILE: only touch disk swapfile when backend includes file
    if uses_file; then
      release_file=1
    fi
  fi

  local existed=0
  if [[ -n "$target_zdev" ]] && { is_dev_swap_active "$target_zdev" || [[ -e "$target_zdev" && "$(zram_get_disksize_bytes "$target_zdev")" -gt 0 ]]; }; then
    existed=1
  fi
  if [[ "$release_file" -eq 1 ]] && { is_swap_active || [[ -f "$SWAP_PATH" ]] || has_fstab_entry; }; then
    existed=1
  fi
  if [[ -f "$ZRAM_PERSIST_UNIT_PATH" ]]; then
    existed=1
  fi

  if [[ "$existed" -eq 0 ]]; then
    cancel_ttl_timer
    if [[ "$DRY_RUN" -eq 1 && ( "$ZRAM_MANAGED" -eq 1 || "$FILE_MANAGED" -eq 1 ) ]]; then
      echo "[dry-run] release planned managed swap (zram=${ACTIVE_ZRAM_DEV:-none}, file=$([[ "$FILE_MANAGED" -eq 1 ]] && echo "$SWAP_PATH" || echo none))"
      return 0
    fi
    if [[ "$DRY_RUN" -eq 0 && -d "$STATE_DIR" ]]; then
      rm -rf "$STATE_DIR"
    fi
    if [[ "$QUIET_IF_ABSENT" -eq 0 ]]; then
      log "No managed swap (${SWAP_PATH} / zram) is active or present; nothing to release."
    fi
    return 0
  fi

  cancel_ttl_timer

  # Pre-check combined swap usage vs available RAM before turning off both layers
  local total_used_bytes=0
  if [[ "$release_file" -eq 1 ]] && is_swap_active; then
    total_used_bytes=$(( total_used_bytes + $(get_dev_swap_used_bytes "$SWAP_PATH") ))
  fi
  if [[ -n "$target_zdev" ]] && is_dev_swap_active "$target_zdev"; then
    total_used_bytes=$(( total_used_bytes + $(get_dev_swap_used_bytes "$target_zdev") ))
  fi
  local avail_bytes
  avail_bytes="$(get_mem_avail_bytes)"
  if (( total_used_bytes > 0 && total_used_bytes >= avail_bytes )) && [[ "$FORCE" -eq 0 ]]; then
    die "Cannot safely release swap: total used=$((total_used_bytes / 1024 / 1024)) MiB >= MemAvailable=$((avail_bytes / 1024 / 1024)) MiB (free memory first or pass --force)."
  fi

  # 1. Tear down disk swapfile first (if managed)
  local was_persistent=0
  if [[ "$meta_persist" == "1" || -f "$ZRAM_PERSIST_UNIT_PATH" ]]; then
    was_persistent=1
  fi

  if [[ "$release_file" -eq 1 ]]; then
    if has_fstab_entry; then
      was_persistent=1
    fi
    if is_swap_active; then
      do_swapoff_dev "$SWAP_PATH"
    fi
    if [[ -f "$SWAP_PATH" ]]; then
      if has_swap_signature "$SWAP_PATH" || [[ -f "$META_FILE" ]] || [[ "$FORCE" -eq 1 ]]; then
        log "Deleting swapfile ${SWAP_PATH}..."
        run_cmd rm -f "$SWAP_PATH"
      else
        die "Refusing to delete ${SWAP_PATH}: does not look like a Linux swapfile (pass --force to override)."
      fi
    fi
    if [[ "$REMOVE_FSTAB" -eq 1 ]]; then
      remove_fstab_entry
    fi
  fi

  # 2. Tear down managed zram device
  if [[ -n "$target_zdev" ]]; then
    teardown_zram_dev "$target_zdev"
  fi
  remove_zram_persistence

  # 3. Clean persistent sysctl if no other managed persistent swap remains
  if [[ "$was_persistent" -eq 1 && -f "$SYSCTL_FILE" ]] \
     && ! grep -q '# managed-by: ossfs-build-swap' /etc/fstab 2>/dev/null \
     && ! ls /etc/systemd/system/ossfs-build-zram-*.service >/dev/null 2>&1; then
    log "Removing ${SYSCTL_FILE}"
    run_cmd rm -f "$SYSCTL_FILE"
  fi

  # 4. Restore original vm.swappiness
  if [[ "$RESTORE_SWAPPINESS" -eq 1 && -f "$ORIG_SWAPPINESS_FILE" ]]; then
    local orig_sw
    orig_sw="$(cat "$ORIG_SWAPPINESS_FILE" 2>/dev/null || true)"
    if [[ "$orig_sw" =~ ^[0-9]+$ ]]; then
      log "Restoring vm.swappiness=${orig_sw}"
      run_cmd sysctl -q -w "vm.swappiness=${orig_sw}"
    fi
  fi

  if [[ "$DRY_RUN" -eq 0 ]]; then
    rm -rf "$STATE_DIR"
  fi
  log "Released managed swap (zram=${target_zdev:-none}, file=$([[ "$release_file" -eq 1 ]] && echo "$SWAP_PATH" || echo preserved/none))."
}

with_lock() {
  local fn="$1"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    "$fn"
    return $?
  fi
  mkdir -p "$STATE_ROOT"
  local fd
  exec {fd}>"$LOCK_FILE"
  flock -x "$fd"
  local rc=0
  "$fn" || rc=$?
  flock -u "$fd"
  exec {fd}>&-
  return "$rc"
}

do_status() {
  local meta_backend meta_zdev meta_zmanaged meta_fmanaged
  meta_backend="$(meta_get SWAP_BACKEND)"
  meta_zdev="$(meta_get ZRAM_DEV)"
  meta_zmanaged="$(meta_get ZRAM_MANAGED)"
  meta_fmanaged="$(meta_get FILE_MANAGED)"

  echo "=== ossfs2 Build Swap Status ==="
  echo "Configured backend : ${SWAP_BACKEND}${meta_backend:+ (active meta: ${meta_backend})}"
  echo "vm.swappiness      : $(sysctl -n vm.swappiness 2>/dev/null || echo '<unavailable>')"

  # ZRAM status
  local zdev_show="${meta_zdev:-}"
  if [[ -z "$zdev_show" && "$ZRAM_DEVICE" != "auto" ]]; then
    zdev_show="$ZRAM_DEVICE"
  elif [[ -z "$zdev_show" ]]; then
    zdev_show="$(list_active_zram_swaps | head -n1 || true)"
  fi

  if [[ -n "$zdev_show" ]] && is_dev_swap_active "$zdev_show"; then
    local zline zstat=""
    zline="$(swapon --show=NAME,TYPE,SIZE,USED,PRIO --noheadings | awk -v p="$zdev_show" '$1 == p { print }')"
    if command -v zramctl >/dev/null 2>&1; then
      zstat="$(zramctl --noheadings --output ALGORITHM,DISKSIZE,DATA,COMPR,TOTAL,COMP-RATIO "$zdev_show" 2>/dev/null | xargs || true)"
    fi
    echo "ZRAM active        : YES (${zline})${meta_zmanaged:+ [managed=${meta_zmanaged}]}"
    [[ -n "$zstat" ]] && echo "ZRAM stats         : algo/size/data/compr/total/ratio = ${zstat}"
  else
    echo "ZRAM active        : NO"
  fi
  if [[ -f "$ZRAM_PERSIST_UNIT_PATH" ]]; then
    echo "ZRAM persistent    : YES (${ZRAM_PERSIST_UNIT})"
  else
    echo "ZRAM persistent    : NO"
  fi

  # Disk swapfile status
  echo "Swapfile path      : ${SWAP_PATH}"
  if [[ -f "$SWAP_PATH" ]]; then
    local sz_bytes
    sz_bytes="$(stat -c %s "$SWAP_PATH")"
    echo "Swapfile on disk   : YES ($((sz_bytes / 1024 / 1024)) MiB)"
  else
    echo "Swapfile on disk   : NO"
  fi

  if is_swap_active; then
    local line
    line="$(swapon --show=NAME,TYPE,SIZE,USED,PRIO --noheadings | awk -v p="$SWAP_PATH" '$1 == p { print }')"
    echo "Swapfile active    : YES (${line})${meta_fmanaged:+ [managed=${meta_fmanaged}]}"
  else
    echo "Swapfile active    : NO"
  fi

  if has_fstab_entry; then
    echo "Swapfile fstab     : YES"
  else
    echo "Swapfile fstab     : NO"
  fi

  local holders
  holders="$(prune_and_count_holders)"
  echo "Active build leases: ${holders}"

  if [[ -f "$META_FILE" ]]; then
    local created_at
    created_at="$(meta_get CREATED_AT)"
    [[ -n "$created_at" ]] && echo "Last created/reused: ${created_at}"
  fi

  if systemd_available && systemctl list-units --all --no-legend "${TIMER_UNIT}.timer" 2>/dev/null | grep -q "${TIMER_UNIT}.timer"; then
    local next_fire
    next_fire="$(systemctl list-timers --all --no-legend "${TIMER_UNIT}.timer" 2>/dev/null | head -n1)"
    echo "TTL auto-release   : SCHEDULED (${next_fire})"
  elif [[ -f "$FALLBACK_TIMER_PID_FILE" ]] && kill -0 "$(cat "$FALLBACK_TIMER_PID_FILE" 2>/dev/null || echo 0)" 2>/dev/null; then
    echo "TTL auto-release   : SCHEDULED (background PID $(cat "$FALLBACK_TIMER_PID_FILE"))"
  else
    echo "TTL auto-release   : NONE"
  fi

  echo ""
  echo "--- Active Swap Devices ---"
  swapon --show || true
  echo ""
  echo "--- Host Memory & Swap ---"
  free -h
}

# ---------------------------------------------------------------------------
# Lease-wrapped execution (`run` and `fast-build`)
# ---------------------------------------------------------------------------
register_holder_locked() {
  ensure_state_dir
  if [[ "$DRY_RUN" -eq 0 ]]; then
    echo "pid=$$ cmd=${SUBCMD} ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "${HOLDERS_DIR}/$$"
  fi
}

unregister_holder_and_cleanup_locked() {
  if [[ "$DRY_RUN" -eq 0 ]]; then
    rm -f "${HOLDERS_DIR}/$$"
  fi
  local remaining
  remaining="$(prune_and_count_holders)"
  if (( remaining > 0 )); then
    log "${remaining} other build lease(s) still active; keeping swap active."
    return 0
  fi

  if [[ "$AUTO_RELEASE" == "1" ]]; then
    do_release_locked
  elif (( TTL_SECS > 0 )); then
    schedule_ttl_timer "$TTL_SECS"
  else
    log "Keeping swap active (per --keep / --persistent)."
  fi
}

run_with_swap() {
  local cmd=("$@")
  (( ${#cmd[@]} > 0 )) || die "No command provided to run."
  require_root

  # Resolve lifecycle mode if not explicitly set:
  # - If --ttl > 0: reuse & auto-expire after idle TTL
  # - Else if --persistent: keep
  # - Else: auto-release immediately after command finishes
  if [[ -z "$AUTO_RELEASE" ]]; then
    if (( TTL_SECS > 0 )) || [[ "$PERSISTENT" -eq 1 ]]; then
      AUTO_RELEASE=0
    else
      AUTO_RELEASE=1
    fi
  fi

  # Suppress premature TTL timer while command is running; re-arm on exit.
  local saved_ttl="$SWAP_TTL"
  local saved_ttl_secs="$TTL_SECS"
  SWAP_TTL=""
  TTL_SECS=0
  with_lock do_create_locked
  SWAP_TTL="$saved_ttl"
  TTL_SECS="$saved_ttl_secs"

  if [[ "$SWAP_SKIPPED" -eq 1 || "$SWAP_PRESERVED_PREEXISTING" -eq 1 ]]; then
    if [[ "$DRY_RUN" -eq 1 && "${cmd[0]}" != "_exec_fast_build_steps" ]]; then
      if [[ "$SWAP_PRESERVED_PREEXISTING" -eq 1 ]]; then
        echo "[dry-run] exec (reusing preserved preexisting swap): ${cmd[*]}"
      else
        echo "[dry-run] exec (without swap): ${cmd[*]}"
      fi
      return 0
    fi
    "${cmd[@]}"
    return $?
  fi

  with_lock register_holder_locked
  local cleaned=0
  cleanup_lease() {
    [[ "$cleaned" -eq 1 ]] && return 0
    cleaned=1
    with_lock unregister_holder_and_cleanup_locked || true
  }
  trap cleanup_lease EXIT INT TERM

  local rc=0
  if [[ "$DRY_RUN" -eq 1 && "${cmd[0]}" != "_exec_fast_build_steps" ]]; then
    echo "[dry-run] exec: ${cmd[*]}"
  else
    if [[ "$DRY_RUN" -eq 0 ]]; then
      if [[ "${cmd[0]}" == "_exec_fast_build_steps" ]]; then
        log "Running fast-build with swap [${SWAP_BACKEND}] (dir=${BUILD_DIR}, jobs=${BUILD_JOBS}, pch=${ENABLE_PCH}, ultra_fast=${ULTRA_FAST})"
      else
        log "Running command with swap [${SWAP_BACKEND}]: ${cmd[*]}"
      fi
    fi
    "${cmd[@]}" || rc=$?
  fi

  cleanup_lease
  trap - EXIT INT TERM
  return "$rc"
}

detect_compilers() {
  if [[ -z "$BUILD_CC" ]]; then
    if command -v gcc-13 >/dev/null 2>&1; then
      BUILD_CC="$(command -v gcc-13)"
    else
      BUILD_CC="$(command -v gcc || die 'gcc not found')"
    fi
  fi
  if [[ -z "$BUILD_CXX" ]]; then
    if command -v g++-13 >/dev/null 2>&1; then
      BUILD_CXX="$(command -v g++-13)"
    else
      BUILD_CXX="$(command -v g++ || die 'g++ not found')"
    fi
  fi
}

_exec_fast_build_steps() {
  local pch_flag="OFF" ccache_flag="OFF" fast_flags=(-DOSSFS_FAST_DEV_BUILD=ON)
  [[ "$ENABLE_PCH" -eq 1 ]] && pch_flag="ON"
  [[ "$ENABLE_CCACHE" -eq 1 ]] && ccache_flag="ON"
  if [[ "$ULTRA_FAST" -eq 1 ]]; then
    fast_flags=(-DOSSFS_FAST_DEV_BUILD=ON -DOSSFS_ULTRA_FAST_BUILD=ON)
  fi

  if [[ "$DRY_RUN" -eq 1 ]]; then
    if [[ "$RECONFIGURE" -eq 1 || ! -f "${BUILD_DIR}/build.ninja" ]]; then
      echo "[dry-run] (cd '${BUILD_DIR}' && CC='${BUILD_CC}' CXX='${BUILD_CXX}' cmake -G Ninja -DENABLE_CCACHE=${ccache_flag} -DENABLE_PCH=${pch_flag} -DOSSFS_LIBFUSE_GIT_TAG='${LIBFUSE_TAG}' ${fast_flags[*]} '${REPO_ROOT}')"
    fi
    echo "[dry-run] (cd '${BUILD_DIR}' && CC='${BUILD_CC}' CXX='${BUILD_CXX}' ninja -j${BUILD_JOBS} ${BUILD_TARGETS[*]:-})"
    return 0
  fi

  mkdir -p "$BUILD_DIR"
  if [[ "$RECONFIGURE" -eq 1 || ! -f "${BUILD_DIR}/build.ninja" ]]; then
    (
      cd "$BUILD_DIR"
      CC="$BUILD_CC" CXX="$BUILD_CXX" cmake -G Ninja \
        -DENABLE_CCACHE="$ccache_flag" \
        -DENABLE_PCH="$pch_flag" \
        -DOSSFS_LIBFUSE_GIT_TAG="$LIBFUSE_TAG" \
        "${fast_flags[@]}" \
        "$REPO_ROOT"
    )
  fi
  (
    cd "$BUILD_DIR"
    CC="$BUILD_CC" CXX="$BUILD_CXX" ninja -j"$BUILD_JOBS" ${BUILD_TARGETS[@]+"${BUILD_TARGETS[@]}"}
  )
}

do_fast_build() {
  detect_compilers
  run_with_swap _exec_fast_build_steps
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
if [[ $# -eq 0 ]]; then
  usage
  exit 0
fi

case "$1" in
  -h|--help|help)
    usage
    exit 0
    ;;
  create|up|enable) SUBCMD="create"; shift ;;
  release|down|remove|delete|clean) SUBCMD="release"; shift ;;
  status|show|info) SUBCMD="status"; shift ;;
  run) SUBCMD="run"; shift ;;
  fast-build) SUBCMD="fast-build"; shift ;;
  *)
    die "Unknown subcommand '${1}'. Run '$0 --help' for usage."
    ;;
esac

RUN_CMD=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --)
      shift
      RUN_CMD=("$@")
      break
      ;;
    --config)
      CONFIG_FILE="${2:?--config requires a file path}"
      shift 2
      ;;
    --backend)
      SWAP_BACKEND="${2:?--backend requires hybrid|zram|file}"
      CLI_SET[SWAP_BACKEND]=1
      shift 2
      ;;
    --path)
      SWAP_PATH="${2:?--path requires a file path}"
      CLI_SET[SWAP_PATH]=1
      shift 2
      ;;
    --size)
      SWAP_SIZE="${2:?--size requires a value (e.g. 8G)}"
      CLI_SET[SWAP_SIZE]=1
      shift 2
      ;;
    --zram-size)
      ZRAM_SIZE="${2:?--zram-size requires a value (e.g. 4G, 50%, auto)}"
      CLI_SET[ZRAM_SIZE]=1
      shift 2
      ;;
    --zram-algo)
      ZRAM_ALGO="${2:?--zram-algo requires an algorithm (e.g. zstd, lz4)}"
      CLI_SET[ZRAM_ALGO]=1
      shift 2
      ;;
    --zram-priority)
      ZRAM_PRIORITY="${2:?--zram-priority requires an integer}"
      CLI_SET[ZRAM_PRIORITY]=1
      shift 2
      ;;
    --zram-device)
      ZRAM_DEVICE="${2:?--zram-device requires auto or /dev/zramN}"
      CLI_SET[ZRAM_DEVICE]=1
      shift 2
      ;;
    --swappiness)
      SWAPPINESS="${2:?--swappiness requires 0..200, auto, or keep}"
      CLI_SET[SWAPPINESS]=1
      shift 2
      ;;
    --priority)
      SWAP_PRIORITY="${2:?--priority requires an integer}"
      CLI_SET[SWAP_PRIORITY]=1
      shift 2
      ;;
    --min-free-gb)
      MIN_FREE_GB="${2:?--min-free-gb requires an integer}"
      CLI_SET[MIN_FREE_GB]=1
      shift 2
      ;;
    --only-if-ram-below-gb)
      ONLY_IF_RAM_BELOW_GB="${2:?--only-if-ram-below-gb requires an integer}"
      CLI_SET[ONLY_IF_RAM_BELOW_GB]=1
      shift 2
      ;;
    --persistent)
      PERSISTENT=1
      CLI_SET[PERSISTENT]=1
      if [[ -z "${CLI_SET[SWAP_TTL]:-}" ]]; then
        SWAP_TTL=""
        CLI_SET[SWAP_TTL]=1
      fi
      shift
      ;;
    --no-persistent)
      PERSISTENT=0
      CLI_SET[PERSISTENT]=1
      shift
      ;;
    --ttl)
      SWAP_TTL="${2:?--ttl requires a duration (e.g. 2h, 30m, 0)}"
      CLI_SET[SWAP_TTL]=1
      shift 2
      ;;
    --auto-release)
      AUTO_RELEASE=1
      if [[ -z "${CLI_SET[SWAP_TTL]:-}" ]]; then
        SWAP_TTL=""
        CLI_SET[SWAP_TTL]=1
      fi
      shift
      ;;
    --keep)
      AUTO_RELEASE=0
      if [[ -z "${CLI_SET[SWAP_TTL]:-}" ]]; then
        SWAP_TTL=""
        CLI_SET[SWAP_TTL]=1
      fi
      shift
      ;;
    --preserve-preexisting)
      PRESERVE_PREEXISTING=1
      shift
      ;;
    --restore-swappiness)
      RESTORE_SWAPPINESS=1
      CLI_SET[RESTORE_SWAPPINESS]=1
      shift
      ;;
    --no-restore-swappiness)
      RESTORE_SWAPPINESS=0
      CLI_SET[RESTORE_SWAPPINESS]=1
      shift
      ;;
    --keep-fstab)
      REMOVE_FSTAB=0
      shift
      ;;
    --if-idle)
      IF_IDLE=1
      shift
      ;;
    --quiet-if-absent)
      QUIET_IF_ABSENT=1
      shift
      ;;
    --force)
      FORCE=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --build-dir)
      BUILD_DIR="${2:?--build-dir requires a path}"
      CLI_SET[BUILD_DIR]=1
      shift 2
      ;;
    -j|--jobs)
      BUILD_JOBS="${2:?--jobs requires an integer}"
      CLI_SET[BUILD_JOBS]=1
      shift 2
      ;;
    --pch)
      ENABLE_PCH=1
      CLI_SET[ENABLE_PCH]=1
      shift
      ;;
    --no-pch)
      ENABLE_PCH=0
      CLI_SET[ENABLE_PCH]=1
      shift
      ;;
    --ultra-fast)
      ULTRA_FAST=1
      CLI_SET[ULTRA_FAST]=1
      shift
      ;;
    --ccache)
      ENABLE_CCACHE=1
      CLI_SET[ENABLE_CCACHE]=1
      shift
      ;;
    --no-ccache)
      ENABLE_CCACHE=0
      CLI_SET[ENABLE_CCACHE]=1
      shift
      ;;
    --reconfigure)
      RECONFIGURE=1
      shift
      ;;
    --cc)
      BUILD_CC="${2:?--cc requires a compiler path or name}"
      CLI_SET[BUILD_CC]=1
      shift 2
      ;;
    --cxx)
      BUILD_CXX="${2:?--cxx requires a compiler path or name}"
      CLI_SET[BUILD_CXX]=1
      shift 2
      ;;
    --libfuse-tag)
      LIBFUSE_TAG="${2:?--libfuse-tag requires a git ref}"
      CLI_SET[LIBFUSE_TAG]=1
      shift 2
      ;;
    --target)
      BUILD_TARGETS+=("${2:?--target requires a ninja target name}")
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "Unknown option '${1}'. Run '$0 --help' for usage."
      ;;
  esac
done

load_config_file "$CONFIG_FILE"
validate_inputs
init_state_vars

case "$SUBCMD" in
  create)
    require_root
    with_lock do_create_locked
    ;;
  release)
    require_root
    with_lock do_release_locked
    ;;
  status)
    do_status
    ;;
  run)
    run_with_swap "${RUN_CMD[@]}"
    ;;
  fast-build)
    do_fast_build
    ;;
esac

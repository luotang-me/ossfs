#!/usr/bin/env bash
# Copyright 2026 The Ossfs Authors
#
# Standalone, configurable build-swap manager & fast-dev build wrapper for ossfs2.
# Supports creating, reusing, inspecting, auto-expiring (TTL), and releasing a
# dedicated swapfile on low-memory hosts without cluttering normal workflows.
#
# Subcommands:
#   create | up       Create and activate swapfile (reuses existing matching swap)
#   release | down    Deactivate and delete swapfile (+ cancel TTL / clean fstab)
#   status            Show swapfile, memory, fstab, TTL timer, and active leases
#   run -- <cmd...>   Ensure swap is active, run <cmd>, then auto-release or set TTL
#   fast-build        Configure (if needed) & run fast-dev Ninja build with swap
#
# Configuration priority: CLI flags > environment variables > --config file > defaults.
#
# Examples:
#   # 1. Create an 8G temporary swap that auto-deletes after 2h idle
#   ./scripts/build_swap.sh create --size 8G --ttl 2h
#
#   # 2. Create an 8G persistent swap (survives reboot)
#   ./scripts/build_swap.sh create --size 8G --swappiness 10 --persistent
#
#   # 3. Inspect status
#   ./scripts/build_swap.sh status
#
#   # 4. Release & delete swapfile (also cleans fstab & cancels TTL timer)
#   ./scripts/build_swap.sh release
#
#   # 5. Run fast-dev build: auto-create swap, delete immediately after build
#   ./scripts/build_swap.sh fast-build --size 8G --auto-release --jobs 4
#
#   # 6. Run fast-dev build: reuse swap across builds, auto-delete after 2h idle
#   ./scripts/build_swap.sh fast-build --size 8G --ttl 2h --jobs 4
#
#   # 7. Wrap any custom command with temporary swap
#   ./scripts/build_swap.sh run --size 8G --auto-release -- ninja -C build -j4
set -euo pipefail

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(dirname "${SCRIPT_PATH}")"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# ---------------------------------------------------------------------------
# Defaults (overridable via --config, OSSFS_SWAP_* env vars, and CLI flags)
# ---------------------------------------------------------------------------
CONFIG_FILE="${OSSFS_SWAP_CONFIG:-}"
SWAP_PATH="${OSSFS_SWAP_FILE:-/swapfile}"
SWAP_SIZE="${OSSFS_SWAP_SIZE:-8G}"
SWAPPINESS="${OSSFS_SWAPPINESS:-10}"
SWAP_PRIORITY="${OSSFS_SWAP_PRIORITY:-}"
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

# Track whether a parameter was explicitly passed on CLI so --config won't clobber CLI/env.
declare -A CLI_SET=()
declare -A ENV_SET=()
[[ -n "${OSSFS_SWAP_FILE+x}" ]] && ENV_SET[SWAP_PATH]=1
[[ -n "${OSSFS_SWAP_SIZE+x}" ]] && ENV_SET[SWAP_SIZE]=1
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
  create | up       Create and activate swapfile (reuses active swap of same size)
  release | down    Deactivate and delete swapfile, cancel TTL timer, clean fstab
  status            Display swapfile, memory, fstab, TTL timer, and active leases
  run               Run arbitrary command after `--` with managed swap lifecycle
  fast-build        Configure (if needed) and compile ossfs2 in fast-dev mode

Swap Options:
  --config FILE              Load KEY=VALUE defaults from config file
  --path PATH                Swapfile path (default: /swapfile, env: OSSFS_SWAP_FILE)
  --size SIZE                Swap size, e.g. 4G, 8G, 8192M (default: 8G, env: OSSFS_SWAP_SIZE)
  --swappiness N|keep        Set vm.swappiness (default: 10, env: OSSFS_SWAPPINESS)
  --priority N               Optional swapon priority (env: OSSFS_SWAP_PRIORITY)
  --min-free-gb N            Keep at least N GiB free disk after allocation (default: 2)
  --only-if-ram-below-gb N   Skip swap creation if physical RAM >= N GiB (default: 0 = always)
  --persistent               Write /etc/fstab and sysctl.d for reboot persistence
  --no-persistent            Do not persist across reboots (default)
  --ttl DURATION             Auto-release after idle duration, e.g. 30m, 2h, 3600s (0 = off)
  --auto-release             (run/fast-build) Release swap immediately on exit when idle
  --keep                     (run/fast-build) Keep swap active after command completes
  --preserve-preexisting     (run/fast-build) Reuse preexisting persistent/external swap without deleting or setting TTL
  --restore-swappiness       Restore original vm.swappiness on release (default)
  --no-restore-swappiness    Leave vm.swappiness unchanged on release
  --keep-fstab               (release) Do not remove matching /etc/fstab entry
  --if-idle                  (release) Skip release if active run/fast-build holders exist
  --force                    Recreate swap if size mismatches, or bypass soft release checks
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
    SWAP_PATH, SWAP_SIZE, SWAPPINESS, SWAP_PRIORITY, MIN_FREE_GB, PERSISTENT,
    SWAP_TTL, RESTORE_SWAPPINESS, ONLY_IF_RAM_BELOW_GB, BUILD_DIR, BUILD_JOBS,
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

# ---------------------------------------------------------------------------
# Safe KEY=VALUE config file loader (no arbitrary shell execution)
# ---------------------------------------------------------------------------
apply_config_key() {
  local raw_key="$1" val="$2" key=""
  case "$raw_key" in
    SWAP_PATH|OSSFS_SWAP_FILE) key="SWAP_PATH" ;;
    SWAP_SIZE|OSSFS_SWAP_SIZE) key="SWAP_SIZE" ;;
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
      # Strip matching single or double quotes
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
  validate_swap_path "$SWAP_PATH"
  SWAP_BYTES="$(parse_size_to_bytes "$SWAP_SIZE")"
  (( SWAP_BYTES >= 64 * 1024 * 1024 )) || die "Swap size must be at least 64M (got ${SWAP_SIZE})."
  TTL_SECS="$(parse_ttl_to_seconds "$SWAP_TTL")"
  if [[ "$SWAPPINESS" != "keep" ]]; then
    [[ "$SWAPPINESS" =~ ^[0-9]+$ ]] && (( SWAPPINESS >= 0 && SWAPPINESS <= 200 )) \
      || die "Invalid --swappiness '${SWAPPINESS}' (expected 0..200 or 'keep')."
  fi
  if [[ -n "$SWAP_PRIORITY" ]]; then
    [[ "$SWAP_PRIORITY" =~ ^-?[0-9]+$ ]] || die "Invalid --priority '${SWAP_PRIORITY}'."
  fi
  [[ "$MIN_FREE_GB" =~ ^[0-9]+$ ]] || die "Invalid --min-free-gb '${MIN_FREE_GB}'."
  [[ "$ONLY_IF_RAM_BELOW_GB" =~ ^[0-9]+$ ]] || die "Invalid --only-if-ram-below-gb '${ONLY_IF_RAM_BELOW_GB}'."
  if [[ "$PERSISTENT" -eq 1 && "$TTL_SECS" -gt 0 ]]; then
    warn "--persistent and --ttl are both set; when TTL expires, swap and its fstab entry will be removed."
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
}

ensure_state_dir() {
  if [[ "$DRY_RUN" -eq 0 ]]; then
    mkdir -p "$HOLDERS_DIR"
  fi
}

is_swap_active() {
  swapon --show=NAME --noheadings 2>/dev/null | grep -Fxq "$SWAP_PATH"
}

get_swap_used_bytes() {
  swapon --show=NAME,USED --bytes --noheadings 2>/dev/null \
    | awk -v p="$SWAP_PATH" '$1 == p { print $2; found=1 } END { if (!found) print 0 }'
}

get_mem_total_bytes() {
  awk '/^MemTotal:/ { print $2 * 1024 }' /proc/meminfo
}

get_mem_avail_bytes() {
  awk '/^MemAvailable:/ { print $2 * 1024 }' /proc/meminfo
}

has_swap_signature() {
  local p="$1"
  [[ -f "$p" ]] || return 1
  if command -v blkid >/dev/null 2>&1; then
    [[ "$(blkid -o value -s TYPE "$p" 2>/dev/null || true)" == "swap" ]] && return 0
  fi
  # Linux swap magic "SWAPSPACE2" sits at page_size - 10 (typically offset 4086)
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

  local release_args=("${SCRIPT_PATH}" release --path "${SWAP_PATH}" --if-idle --quiet-if-absent)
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
        --description="Auto-release ossfs build swap ${SWAP_PATH}" \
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
# Core actions: create / release / status
# ---------------------------------------------------------------------------
SWAP_SKIPPED=0
SWAP_PRESERVED_PREEXISTING=0

is_preexisting_persistent_or_external() {
  is_swap_active || return 1
  if has_fstab_entry; then
    return 0
  fi
  if [[ ! -f "$META_FILE" ]]; then
    return 0
  fi
  local meta_persist
  meta_persist="$(awk -F= '$1=="PERSISTENT"{print $2}' "$META_FILE" 2>/dev/null || echo 0)"
  [[ "$meta_persist" == "1" ]]
}

do_create_locked() {
  SWAP_SKIPPED=0
  SWAP_PRESERVED_PREEXISTING=0

  if [[ "$PRESERVE_PREEXISTING" -eq 1 ]] && is_preexisting_persistent_or_external; then
    local cur_bytes
    cur_bytes="$(stat -c %s "$SWAP_PATH" 2>/dev/null || echo 0)"
    log "Reusing preexisting persistent/external swap ${SWAP_PATH} ($((cur_bytes / 1024 / 1024)) MiB); preserving it after exit."
    SWAP_PRESERVED_PREEXISTING=1
    return 0
  fi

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

  ensure_state_dir
  local need_alloc=1

  if is_swap_active; then
    local cur_bytes
    cur_bytes="$(stat -c %s "$SWAP_PATH" 2>/dev/null || echo 0)"
    if (( cur_bytes == SWAP_BYTES )) && [[ "$FORCE" -eq 0 ]]; then
      log "Reusing already-active swapfile ${SWAP_PATH} ($((cur_bytes / 1024 / 1024)) MiB)."
      need_alloc=0
    else
      log "Swapfile ${SWAP_PATH} size/config change requested (current=$((cur_bytes / 1024 / 1024)) MiB, target=$((SWAP_BYTES / 1024 / 1024)) MiB); recreating..."
      do_swapoff_only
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
    avail_bytes="$(df -PB1 "$parent_dir" | awk 'NR==2 { print $4 }')"
    min_free_bytes=$(( MIN_FREE_GB * 1024 * 1024 * 1024 ))
    if (( avail_bytes < SWAP_BYTES + min_free_bytes )); then
      die "Insufficient free disk space in ${parent_dir}: available=$((avail_bytes / 1024 / 1024)) MiB, need=$(( (SWAP_BYTES + min_free_bytes) / 1024 / 1024 )) MiB (swap + ${MIN_FREE_GB} GiB margin)."
    fi

    fstype="$(findmnt -no FSTYPE --target "$parent_dir" 2>/dev/null || echo unknown)"
    log "Creating ${SWAP_SIZE} swapfile at ${SWAP_PATH} (fs=${fstype})..."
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

  apply_swappiness
  apply_persistence

  if [[ "$DRY_RUN" -eq 0 ]]; then
    cat > "$META_FILE" <<EOF
SWAP_PATH=${SWAP_PATH}
SWAP_BYTES=${SWAP_BYTES}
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

  log "Swap ready: ${SWAP_PATH} (size=${SWAP_SIZE}, swappiness=$(sysctl -n vm.swappiness 2>/dev/null || echo '?'), persistent=${PERSISTENT}, ttl=${SWAP_TTL:-off})"
}

activate_swapfile() {
  local swapon_args=()
  if [[ -n "$SWAP_PRIORITY" ]]; then
    swapon_args+=(-p "$SWAP_PRIORITY")
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] swapon ${swapon_args[*]:-} ${SWAP_PATH}"
    return 0
  fi
  if ! swapon ${swapon_args[@]+"${swapon_args[@]}"} "$SWAP_PATH"; then
    # Some filesystems reject fallocate'd swapfiles with holes; retry with dd zero-fill
    warn "swapon failed on fallocate'd file; retrying with zero-filled dd..."
    rm -f "$SWAP_PATH"
    dd if=/dev/zero of="$SWAP_PATH" bs=1M count=$((SWAP_BYTES / 1024 / 1024)) status=progress
    chmod 600 "$SWAP_PATH"
    mkswap "$SWAP_PATH"
    swapon ${swapon_args[@]+"${swapon_args[@]}"} "$SWAP_PATH"
  fi
}

apply_swappiness() {
  [[ "$SWAPPINESS" == "keep" ]] && return 0
  local cur_swappiness
  cur_swappiness="$(sysctl -n vm.swappiness 2>/dev/null || echo "")"
  if [[ "$DRY_RUN" -eq 0 && ! -f "$ORIG_SWAPPINESS_FILE" && -n "$cur_swappiness" ]]; then
    echo "$cur_swappiness" > "$ORIG_SWAPPINESS_FILE"
  fi
  if [[ "$cur_swappiness" != "$SWAPPINESS" ]]; then
    log "Setting vm.swappiness=${SWAPPINESS} (was ${cur_swappiness:-unknown})"
    run_cmd sysctl -q -w "vm.swappiness=${SWAPPINESS}"
  fi
}

apply_persistence() {
  if [[ "$PERSISTENT" -eq 1 ]]; then
    if ! has_fstab_entry; then
      local opts="sw"
      [[ -n "$SWAP_PRIORITY" ]] && opts="sw,pri=${SWAP_PRIORITY}"
      log "Adding persistent entry for ${SWAP_PATH} to /etc/fstab"
      if [[ "$DRY_RUN" -eq 1 ]]; then
        echo "[dry-run] append '${SWAP_PATH} none swap ${opts} 0 0 # managed-by: ossfs-build-swap' to /etc/fstab"
      else
        printf '%s none swap %s 0 0 # managed-by: ossfs-build-swap\n' "$SWAP_PATH" "$opts" >> /etc/fstab
      fi
    fi
    if [[ "$SWAPPINESS" != "keep" ]]; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        echo "[dry-run] write 'vm.swappiness = ${SWAPPINESS}' to ${SYSCTL_FILE}"
      else
        printf '# Managed by ossfs build_swap.sh (%s)\nvm.swappiness = %s\n' "$SWAP_PATH" "$SWAPPINESS" > "$SYSCTL_FILE"
      fi
    fi
  fi
}

do_swapoff_only() {
  is_swap_active || return 0
  local used_bytes avail_bytes
  used_bytes="$(get_swap_used_bytes)"
  avail_bytes="$(get_mem_avail_bytes)"
  if (( used_bytes > 0 && used_bytes >= avail_bytes )) && [[ "$FORCE" -eq 0 ]]; then
    die "Cannot safely swapoff ${SWAP_PATH}: used=$((used_bytes / 1024 / 1024)) MiB >= MemAvailable=$((avail_bytes / 1024 / 1024)) MiB (free memory first or pass --force)."
  fi
  log "Deactivating swapfile ${SWAP_PATH} (used=$((used_bytes / 1024 / 1024)) MiB)..."
  run_cmd swapoff "$SWAP_PATH"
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
      log "Swap ${SWAP_PATH} still has ${holders} active holder(s); deferring release."
      return 0
    fi
  fi

  local existed=0
  if is_swap_active || [[ -f "$SWAP_PATH" ]] || has_fstab_entry; then
    existed=1
  fi

  if [[ "$existed" -eq 0 ]]; then
    cancel_ttl_timer
    if [[ "$QUIET_IF_ABSENT" -eq 0 ]]; then
      log "Swapfile ${SWAP_PATH} is not active or present; nothing to release."
    fi
    return 0
  fi

  cancel_ttl_timer

  if is_swap_active; then
    do_swapoff_only
  fi

  if [[ -f "$SWAP_PATH" ]]; then
    if has_swap_signature "$SWAP_PATH" || [[ -f "$META_FILE" ]] || [[ "$FORCE" -eq 1 ]]; then
      log "Deleting swapfile ${SWAP_PATH}..."
      run_cmd rm -f "$SWAP_PATH"
    else
      die "Refusing to delete ${SWAP_PATH}: does not look like a Linux swapfile (pass --force to override)."
    fi
  fi

  local was_persistent=0
  if has_fstab_entry; then
    was_persistent=1
  elif [[ -f "$META_FILE" ]] && grep -qx 'PERSISTENT=1' "$META_FILE" 2>/dev/null; then
    was_persistent=1
  fi

  if [[ "$REMOVE_FSTAB" -eq 1 ]]; then
    remove_fstab_entry
  fi

  if [[ "$was_persistent" -eq 1 && -f "$SYSCTL_FILE" ]] && ! grep -q '# managed-by: ossfs-build-swap' /etc/fstab 2>/dev/null; then
    log "Removing ${SYSCTL_FILE}"
    run_cmd rm -f "$SYSCTL_FILE"
  fi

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
  log "Released swapfile ${SWAP_PATH}."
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
  echo "=== ossfs2 Build Swap Status ==="
  echo "Swap path          : ${SWAP_PATH}"
  echo "vm.swappiness      : $(sysctl -n vm.swappiness 2>/dev/null || echo '<unavailable>')"

  if [[ -f "$SWAP_PATH" ]]; then
    local sz_bytes
    sz_bytes="$(stat -c %s "$SWAP_PATH")"
    echo "File on disk       : YES ($((sz_bytes / 1024 / 1024)) MiB)"
  else
    echo "File on disk       : NO"
  fi

  if is_swap_active; then
    local line
    line="$(swapon --show=NAME,TYPE,SIZE,USED,PRIO --noheadings | awk -v p="$SWAP_PATH" '$1 == p { print }')"
    echo "Active in kernel   : YES (${line})"
  else
    echo "Active in kernel   : NO"
  fi

  if has_fstab_entry; then
    echo "Persistent (/etc/fstab): YES"
  else
    echo "Persistent (/etc/fstab): NO"
  fi

  local holders
  holders="$(prune_and_count_holders)"
  echo "Active build leases: ${holders}"

  if [[ -f "$META_FILE" ]]; then
    local created_at
    created_at="$(awk -F= '$1=="CREATED_AT"{print $2}' "$META_FILE" 2>/dev/null || true)"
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
    log "${remaining} other build lease(s) still active; keeping swap ${SWAP_PATH}."
    return 0
  fi

  if [[ "$AUTO_RELEASE" == "1" ]]; then
    do_release_locked
  elif (( TTL_SECS > 0 )); then
    schedule_ttl_timer "$TTL_SECS"
  else
    log "Keeping swap ${SWAP_PATH} active (per --keep / --persistent)."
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
        echo "[dry-run] exec (reusing preserved swap ${SWAP_PATH}): ${cmd[*]}"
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
        log "Running fast-build with swap ${SWAP_PATH} (dir=${BUILD_DIR}, jobs=${BUILD_JOBS}, pch=${ENABLE_PCH}, ultra_fast=${ULTRA_FAST})"
      else
        log "Running command with swap ${SWAP_PATH}: ${cmd[*]}"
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
    --swappiness)
      SWAPPINESS="${2:?--swappiness requires 0..200 or keep}"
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

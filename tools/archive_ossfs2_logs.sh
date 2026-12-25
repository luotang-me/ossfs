#!/usr/bin/env bash
# P48-4: Crash-safe 5-stage S3/object-storage log archival script for ossfs2
# (inspired by TosFuse scripts/archive_tos_fuse_logs.sh).
#
# Stages:
#   1. Startup residue recovery: cleans partial .tmp / .compressing files,
#      recovers valid .uploading archives back to .gz.ready, and resumes
#      uploading leftover .gz.ready archives before scanning new logs.
#   2. Eligibility scan: skips active/currently-open logs via regular-file +
#      active-name/mtime guards; NEVER follows symlinks (-L rejected).
#   3. Atomic compression: compresses candidate rotated log to .gz.tmp ->
#      verifies with `gzip -t` -> atomically `mv` to .gz.ready.
#   4. Durable upload: invokes `--upload-cmd` on .gz.ready (moving to
#      .gz.uploading during transfer); ONLY after exit code 0 removes
#      .gz.uploading + original rotated log (on failure restores .gz.ready
#      for next retry).
#   5. Bounded local quota/retention prune: trims oldest local archives/rotated
#      logs only when exceeding `--retention-hours` or `--max-bytes`.

set -euo pipefail

LOG_DIR=""
ARCHIVE_DIR=""
UPLOAD_CMD=""
RETENTION_HOURS=168
MAX_BYTES=1073741824
MIN_AGE_SECONDS=0
ACTIVE_MTIME_GUARD=60
INTERVAL_SECONDS=30
ONCE=0
DRY_RUN=0

RECOVERED_READY=0
CLEANED_TMP=0
COMPRESSED_OK=0
COMPRESSED_FAIL=0
UPLOADED_OK=0
UPLOADED_FAIL=0
PRUNED_FILES=0
SYMLINKS_SKIPPED=0

usage() {
  cat <<'EOF'
Usage: archive_ossfs2_logs.sh --log-dir <dir> [options]

Options:
  --log-dir <dir>           Directory containing ossfs2 rotated log files (required; symlinks rejected)
  --archive-dir <dir>       Staging directory for .gz.tmp/.gz.ready archives (default: <log-dir>/.archive)
  --upload-cmd <cmd>        Upload command template (supports {file} and {name}, or receives file as $1)
                            Examples:
                              'aws s3 cp {file} s3://my-bucket/ossfs2-logs/{name}'
                              'ossutil cp {file} oss://my-bucket/ossfs2-logs/{name}'
                              '/usr/local/bin/upload_stub.sh'
  --retention-hours <N>     Delete local archives/rotated logs older than N hours (default: 168; 0 disables)
  --max-bytes <N>           Bound total local archive+rotated log bytes to N (default: 1073741824; 0 disables)
  --min-age-seconds <N>     Minimum mtime age in seconds before archiving a rotated log (default: 0)
  --interval <N>            Sleep seconds between cycles in daemon mode (default: 30)
  --once                    Execute a single 5-stage pass and exit
  --dry-run                 Print planned actions without modifying any files
  -h, --help                Show this help text
EOF
}

log_msg() {
  printf '[%s] [archive_ossfs2_logs] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*"
}

warn_msg() {
  printf '[%s] [archive_ossfs2_logs] WARN: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >&2
}

err_msg() {
  printf '[%s] [archive_ossfs2_logs] ERROR: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >&2
}

is_uint() {
  [[ "$1" =~ ^[0-9]+$ ]]
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --log-dir)
        [[ $# -ge 2 ]] || { err_msg "--log-dir requires a value"; exit 2; }
        LOG_DIR="$2"
        shift 2
        ;;
      --archive-dir)
        [[ $# -ge 2 ]] || { err_msg "--archive-dir requires a value"; exit 2; }
        ARCHIVE_DIR="$2"
        shift 2
        ;;
      --upload-cmd)
        [[ $# -ge 2 ]] || { err_msg "--upload-cmd requires a value"; exit 2; }
        UPLOAD_CMD="$2"
        shift 2
        ;;
      --retention-hours)
        [[ $# -ge 2 ]] || { err_msg "--retention-hours requires a value"; exit 2; }
        is_uint "$2" || { err_msg "--retention-hours must be a non-negative integer"; exit 2; }
        RETENTION_HOURS="$2"
        shift 2
        ;;
      --max-bytes)
        [[ $# -ge 2 ]] || { err_msg "--max-bytes requires a value"; exit 2; }
        is_uint "$2" || { err_msg "--max-bytes must be a non-negative integer"; exit 2; }
        MAX_BYTES="$2"
        shift 2
        ;;
      --min-age-seconds)
        [[ $# -ge 2 ]] || { err_msg "--min-age-seconds requires a value"; exit 2; }
        is_uint "$2" || { err_msg "--min-age-seconds must be a non-negative integer"; exit 2; }
        MIN_AGE_SECONDS="$2"
        shift 2
        ;;
      --interval)
        [[ $# -ge 2 ]] || { err_msg "--interval requires a value"; exit 2; }
        is_uint "$2" || { err_msg "--interval must be a non-negative integer"; exit 2; }
        INTERVAL_SECONDS="$2"
        shift 2
        ;;
      --once)
        ONCE=1
        shift
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        err_msg "unknown argument: $1"
        usage >&2
        exit 2
        ;;
    esac
  done

  if [[ -z "$LOG_DIR" ]]; then
    err_msg "--log-dir is required"
    exit 2
  fi
  if [[ -L "$LOG_DIR" ]]; then
    err_msg "refusing symlinked --log-dir: $LOG_DIR"
    exit 2
  fi
  if [[ ! -d "$LOG_DIR" ]]; then
    err_msg "--log-dir does not exist or is not a directory: $LOG_DIR"
    exit 2
  fi

  if [[ -z "$ARCHIVE_DIR" ]]; then
    ARCHIVE_DIR="${LOG_DIR}/.archive"
  fi
  if [[ -L "$ARCHIVE_DIR" ]]; then
    err_msg "refusing symlinked --archive-dir: $ARCHIVE_DIR"
    exit 2
  fi
  if [[ ! -d "$ARCHIVE_DIR" ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      log_msg "[dry-run] would create archive dir: $ARCHIVE_DIR"
    else
      mkdir -p -- "$ARCHIVE_DIR"
    fi
  fi
}

# Active log names that must never be archived or pruned while daemon is running.
is_active_log_name() {
  local base="$1"
  case "$base" in
    ossfs2.log|ossfs2.INFO|ossfs2.WARNING|ossfs2.ERROR|ossfs2.FATAL|\
    access.log|audit.log|current.log|*.active|*.cur)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

# Clearly rotated log names (numbered, date-stamped, .old, .rotated).
is_explicitly_rotated_name() {
  local base="$1"
  if [[ "$base" =~ \.log\.[0-9]+$ ]] || \
     [[ "$base" =~ \.log-[0-9] ]] || \
     [[ "$base" =~ _[0-9]{8}_[0-9]{6}\.log$ ]] || \
     [[ "$base" =~ \.(old|rotated)$ ]]; then
    return 0
  fi
  return 1
}

is_internal_state_name() {
  local base="$1"
  case "$base" in
    .*|*.tmp|*.compressing|*.uploading|*.gz.ready|*.gz)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

file_mtime_epoch() {
  stat -c %Y -- "$1"
}

file_size_bytes() {
  stat -c %s -- "$1"
}

# Stage 4 helper: durable upload of a verified .gz.ready archive.
# Moves .gz.ready -> .gz.uploading during transfer so SIGKILL mid-upload is
# cleanly recovered in Stage 1; restores .gz.ready on failure; deletes BOTH
# .gz.uploading and original rotated log ONLY after exit code 0.
upload_ready_archive() {
  local ready_file="$1"

  if [[ -L "$ready_file" ]]; then
    warn_msg "SKIP symlink archive: $ready_file"
    SYMLINKS_SKIPPED=$((SYMLINKS_SKIPPED + 1))
    return 0
  fi
  if [[ ! -f "$ready_file" ]]; then
    return 0
  fi

  local ready_base
  ready_base="$(basename -- "$ready_file")"
  local orig_base="${ready_base%.gz.ready}"
  local upload_name="${orig_base}.gz"
  local orig_log="${LOG_DIR}/${orig_base}"
  local uploading_file="${ARCHIVE_DIR}/${orig_base}.gz.uploading"

  if [[ -z "$UPLOAD_CMD" ]]; then
    log_msg "Stage 4: no --upload-cmd configured; retaining local archive $ready_file"
    return 0
  fi

  if [[ "$DRY_RUN" -eq 1 ]]; then
    log_msg "[dry-run] Stage 4: would upload $ready_file as $upload_name and remove $ready_file + $orig_log"
    return 0
  fi

  # Move to .gz.uploading before invoking upload command.
  mv -f -- "$ready_file" "$uploading_file"

  local cmd_to_run=""
  if [[ "$UPLOAD_CMD" == *"{file}"* || "$UPLOAD_CMD" == *"{name}"* ]]; then
    cmd_to_run="${UPLOAD_CMD//\{file\}/\"\$OSSFS_ARCHIVE_FILE\"}"
    cmd_to_run="${cmd_to_run//\{name\}/\"\$OSSFS_ARCHIVE_NAME\"}"
  else
    cmd_to_run="${UPLOAD_CMD} \"\$OSSFS_ARCHIVE_FILE\""
  fi

  local rc=0
  OSSFS_ARCHIVE_FILE="$uploading_file" \
  OSSFS_ARCHIVE_NAME="$upload_name" \
    bash -c "$cmd_to_run" || rc=$?

  if [[ "$rc" -eq 0 ]]; then
    rm -f -- "$uploading_file"
    if [[ -L "$orig_log" ]]; then
      warn_msg "SKIP removing symlinked original log: $orig_log"
      SYMLINKS_SKIPPED=$((SYMLINKS_SKIPPED + 1))
    elif [[ -f "$orig_log" ]]; then
      rm -f -- "$orig_log"
    fi
    UPLOADED_OK=$((UPLOADED_OK + 1))
    log_msg "Stage 4: uploaded $upload_name; removed local archive and rotated source $orig_base"
    return 0
  else
    # Restore .gz.ready so next cycle / restart retries upload without re-compressing.
    mv -f -- "$uploading_file" "$ready_file"
    UPLOADED_FAIL=$((UPLOADED_FAIL + 1))
    warn_msg "Stage 4: upload failed (rc=$rc) for $upload_name; retained $ready_file for retry"
    return 1
  fi
}

# Stage 1: Startup residue recovery.
stage1_recover_residue() {
  if [[ ! -d "$ARCHIVE_DIR" ]]; then
    return 0
  fi

  shopt -s nullglob
  local entry

  # 1a. Remove broken/partial .tmp and .compressing files from prior crash.
  for entry in "$ARCHIVE_DIR"/*.tmp "$ARCHIVE_DIR"/*.compressing; do
    if [[ -L "$entry" ]]; then
      warn_msg "Stage 1: SKIP symlink residue $entry"
      SYMLINKS_SKIPPED=$((SYMLINKS_SKIPPED + 1))
      continue
    fi
    if [[ -f "$entry" ]]; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        log_msg "[dry-run] Stage 1: would clean partial residue $entry"
      else
        rm -f -- "$entry"
        CLEANED_TMP=$((CLEANED_TMP + 1))
        log_msg "Stage 1: cleaned partial residue $entry"
      fi
    fi
  done

  # 1b. Recover .uploading residue from crash mid-upload.
  for entry in "$ARCHIVE_DIR"/*.uploading; do
    if [[ -L "$entry" ]]; then
      warn_msg "Stage 1: SKIP symlink residue $entry"
      SYMLINKS_SKIPPED=$((SYMLINKS_SKIPPED + 1))
      continue
    fi
    if [[ -f "$entry" ]]; then
      local base target_ready
      base="$(basename -- "$entry")"
      if [[ "$base" == *.gz.uploading ]]; then
        target_ready="${ARCHIVE_DIR}/${base%.uploading}.ready"
      else
        target_ready="${ARCHIVE_DIR}/${base%.uploading}.gz.ready"
      fi
      if gzip -t -- "$entry" 2>/dev/null; then
        if [[ "$DRY_RUN" -eq 1 ]]; then
          log_msg "[dry-run] Stage 1: would restore valid $entry -> $target_ready"
        else
          mv -f -- "$entry" "$target_ready"
          RECOVERED_READY=$((RECOVERED_READY + 1))
          log_msg "Stage 1: restored interrupted upload $entry -> $target_ready"
        fi
      else
        if [[ "$DRY_RUN" -eq 1 ]]; then
          log_msg "[dry-run] Stage 1: would remove corrupt residue $entry"
        else
          rm -f -- "$entry"
          CLEANED_TMP=$((CLEANED_TMP + 1))
          warn_msg "Stage 1: removed corrupt uploading residue $entry"
        fi
      fi
    fi
  done

  # 1c. Resume uploading already-compressed .gz.ready archives.
  for entry in "$ARCHIVE_DIR"/*.gz.ready; do
    if [[ -L "$entry" ]]; then
      warn_msg "Stage 1: SKIP symlink ready archive $entry"
      SYMLINKS_SKIPPED=$((SYMLINKS_SKIPPED + 1))
      continue
    fi
    if [[ -f "$entry" ]]; then
      if ! gzip -t -- "$entry" 2>/dev/null; then
        if [[ "$DRY_RUN" -eq 1 ]]; then
          log_msg "[dry-run] Stage 1: would remove corrupt ready archive $entry"
        else
          rm -f -- "$entry"
          CLEANED_TMP=$((CLEANED_TMP + 1))
          warn_msg "Stage 1: removed corrupt ready archive $entry"
        fi
        continue
      fi
      RECOVERED_READY=$((RECOVERED_READY + 1))
      log_msg "Stage 1: resuming upload for leftover ready archive $entry"
      upload_ready_archive "$entry" || true
    fi
  done
  shopt -u nullglob
}

# Stage 2 + Stage 3 + Stage 4: Eligibility scan, atomic compression, durable upload.
stage2_3_4_scan_compress_upload() {
  local now
  now="$(date +%s)"
  local candidates=()

  shopt -s nullglob
  local entry
  for entry in "$LOG_DIR"/*; do
    if [[ -L "$entry" ]]; then
      warn_msg "Stage 2: SKIP symlink $entry"
      SYMLINKS_SKIPPED=$((SYMLINKS_SKIPPED + 1))
      continue
    fi
    if [[ ! -f "$entry" ]]; then
      continue
    fi
    local base
    base="$(basename -- "$entry")"
    if is_internal_state_name "$base"; then
      continue
    fi
    if is_active_log_name "$base"; then
      log_msg "Stage 2: skipping active log $base"
      continue
    fi

    local mtime age
    mtime="$(file_mtime_epoch "$entry")"
    age=$((now - mtime))
    if [[ "$MIN_AGE_SECONDS" -gt 0 && "$age" -lt "$MIN_AGE_SECONDS" ]]; then
      log_msg "Stage 2: skipping recent log $base (age=${age}s < ${MIN_AGE_SECONDS}s)"
      continue
    fi
    if ! is_explicitly_rotated_name "$base" && [[ "$age" -lt "$ACTIVE_MTIME_GUARD" ]]; then
      log_msg "Stage 2: skipping unrotated recent file $base (age=${age}s < ${ACTIVE_MTIME_GUARD}s)"
      continue
    fi

    # Skip re-compression if a verified .gz.ready is already pending retry.
    if [[ -f "${ARCHIVE_DIR}/${base}.gz.ready" && ! -L "${ARCHIVE_DIR}/${base}.gz.ready" ]]; then
      log_msg "Stage 2: archive already queued for retry: ${base}.gz.ready"
      continue
    fi

    candidates+=("${mtime}"$'\t'"${entry}")
  done
  shopt -u nullglob

  if [[ "${#candidates[@]}" -eq 0 ]]; then
    return 0
  fi

  # Sort oldest-first deterministically.
  local sorted_lines=()
  mapfile -t sorted_lines < <(printf '%s\n' "${candidates[@]}" | sort -n -k1,1)

  local line src base tmp_file ready_file
  for line in "${sorted_lines[@]}"; do
    src="${line#*$'\t'}"
    # TOCTOU symlink guard right before compression.
    if [[ -L "$src" || ! -f "$src" ]]; then
      warn_msg "Stage 3: SKIP non-regular/symlink candidate $src"
      continue
    fi
    base="$(basename -- "$src")"
    tmp_file="${ARCHIVE_DIR}/${base}.gz.tmp"
    ready_file="${ARCHIVE_DIR}/${base}.gz.ready"

    if [[ "$DRY_RUN" -eq 1 ]]; then
      log_msg "[dry-run] Stage 3: would atomically compress $src -> $tmp_file -> $ready_file"
      log_msg "[dry-run] Stage 4: would upload $ready_file"
      continue
    fi

    if [[ -L "$tmp_file" || -L "$ready_file" ]]; then
      warn_msg "Stage 3: SKIP symlinked staging path for $base"
      SYMLINKS_SKIPPED=$((SYMLINKS_SKIPPED + 1))
      continue
    fi

    rm -f -- "$tmp_file"
    if ! gzip -c -- "$src" > "$tmp_file"; then
      rm -f -- "$tmp_file"
      COMPRESSED_FAIL=$((COMPRESSED_FAIL + 1))
      warn_msg "Stage 3: gzip failed for $src; original preserved"
      continue
    fi
    if ! gzip -t -- "$tmp_file" 2>/dev/null; then
      rm -f -- "$tmp_file"
      COMPRESSED_FAIL=$((COMPRESSED_FAIL + 1))
      warn_msg "Stage 3: gzip integrity check failed for $tmp_file; original preserved"
      continue
    fi
    mv -f -- "$tmp_file" "$ready_file"
    COMPRESSED_OK=$((COMPRESSED_OK + 1))
    log_msg "Stage 3: atomically compressed and verified $ready_file"

    upload_ready_archive "$ready_file" || true
  done
}

# Stage 5: Bounded local quota & retention prune.
stage5_prune_local() {
  local now
  now="$(date +%s)"
  local items=()

  shopt -s nullglob
  local entry base mtime sz

  # Collect local archives in ARCHIVE_DIR.
  if [[ -d "$ARCHIVE_DIR" ]]; then
    for entry in "$ARCHIVE_DIR"/*.gz.ready "$ARCHIVE_DIR"/*.gz; do
      if [[ -L "$entry" || ! -f "$entry" ]]; then
        continue
      fi
      mtime="$(file_mtime_epoch "$entry")"
      sz="$(file_size_bytes "$entry")"
      items+=("${mtime}"$'\t'"${sz}"$'\t'"${entry}")
    done
  fi

  # Collect remaining rotated logs in LOG_DIR (never active logs, never symlinks).
  for entry in "$LOG_DIR"/*; do
    if [[ -L "$entry" || ! -f "$entry" ]]; then
      continue
    fi
    base="$(basename -- "$entry")"
    if is_internal_state_name "$base" || is_active_log_name "$base"; then
      continue
    fi
    if ! is_explicitly_rotated_name "$base"; then
      continue
    fi
    mtime="$(file_mtime_epoch "$entry")"
    sz="$(file_size_bytes "$entry")"
    items+=("${mtime}"$'\t'"${sz}"$'\t'"${entry}")
  done
  shopt -u nullglob

  if [[ "${#items[@]}" -eq 0 ]]; then
    return 0
  fi

  local sorted_items=()
  mapfile -t sorted_items < <(printf '%s\n' "${items[@]}" | sort -n -k1,1)

  # 5a. Age-based retention prune (--retention-hours).
  local remaining=()
  local total_bytes=0
  local cutoff=0
  if [[ "$RETENTION_HOURS" -gt 0 ]]; then
    cutoff=$((now - RETENTION_HOURS * 3600))
  fi

  local line item_mtime item_sz item_path rest
  for line in "${sorted_items[@]}"; do
    item_mtime="${line%%$'\t'*}"
    rest="${line#*$'\t'}"
    item_sz="${rest%%$'\t'*}"
    item_path="${rest#*$'\t'}"

    if [[ "$RETENTION_HOURS" -gt 0 && "$item_mtime" -lt "$cutoff" ]]; then
      if [[ -L "$item_path" || ! -f "$item_path" ]]; then
        continue
      fi
      if [[ "$DRY_RUN" -eq 1 ]]; then
        log_msg "[dry-run] Stage 5: would prune expired file $item_path (mtime=$item_mtime)"
      else
        rm -f -- "$item_path"
        PRUNED_FILES=$((PRUNED_FILES + 1))
        log_msg "Stage 5: pruned expired file $item_path"
      fi
    else
      remaining+=("$line")
      total_bytes=$((total_bytes + item_sz))
    fi
  done

  # 5b. Size-based quota prune (--max-bytes), oldest first.
  if [[ "$MAX_BYTES" -gt 0 && "$total_bytes" -gt "$MAX_BYTES" ]]; then
    for line in "${remaining[@]}"; do
      if [[ "$total_bytes" -le "$MAX_BYTES" ]]; then
        break
      fi
      rest="${line#*$'\t'}"
      item_sz="${rest%%$'\t'*}"
      item_path="${rest#*$'\t'}"
      if [[ -L "$item_path" || ! -f "$item_path" ]]; then
        continue
      fi
      if [[ "$DRY_RUN" -eq 1 ]]; then
        log_msg "[dry-run] Stage 5: would prune over-quota file $item_path (size=${item_sz}, total=${total_bytes} > max=${MAX_BYTES})"
        total_bytes=$((total_bytes - item_sz))
      else
        rm -f -- "$item_path"
        PRUNED_FILES=$((PRUNED_FILES + 1))
        total_bytes=$((total_bytes - item_sz))
        log_msg "Stage 5: pruned over-quota file $item_path (remaining_bytes=${total_bytes})"
      fi
    done
  fi
}

run_cycle() {
  stage1_recover_residue
  stage2_3_4_scan_compress_upload
  stage5_prune_local
  log_msg "cycle summary: recovered_ready=${RECOVERED_READY} cleaned_tmp=${CLEANED_TMP} compressed_ok=${COMPRESSED_OK} compressed_fail=${COMPRESSED_FAIL} uploaded_ok=${UPLOADED_OK} uploaded_fail=${UPLOADED_FAIL} pruned=${PRUNED_FILES} symlinks_skipped=${SYMLINKS_SKIPPED}"
}

on_signal() {
  log_msg "received shutdown signal; exiting cleanly"
  exit 0
}

main() {
  parse_args "$@"
  trap on_signal INT TERM

  # P70 (G63-P2-11): Serialize concurrent archival runs on the same log dir via
  # flock outside ARCHIVE_DIR so ARCHIVE_DIR stays clean for callers/tests.
  if command -v flock >/dev/null 2>&1 && [[ -n "${ARCHIVE_DIR:-}" ]]; then
    local lock_hash
    lock_hash="$(printf '%s' "$ARCHIVE_DIR" | sha256sum | awk '{print substr($1,1,16)}')"
    local lock_file="${TMPDIR:-/tmp}/ossfs2_archive_logs_${lock_hash}.lock"
    exec 8>"$lock_file"
    if ! flock -n 8; then
      warn_msg "another archive_ossfs2_logs.sh instance holds ${lock_file}; exiting"
      exit 0
    fi
  fi

  if [[ "$ONCE" -eq 1 ]]; then
    run_cycle
    if [[ "$UPLOADED_FAIL" -gt 0 || "$COMPRESSED_FAIL" -gt 0 ]]; then
      exit 1
    fi
    exit 0
  fi

  while true; do
    RECOVERED_READY=0
    CLEANED_TMP=0
    COMPRESSED_OK=0
    COMPRESSED_FAIL=0
    UPLOADED_OK=0
    UPLOADED_FAIL=0
    PRUNED_FILES=0
    SYMLINKS_SKIPPED=0
    run_cycle
    sleep "$INTERVAL_SECONDS"
  done
}

main "$@"

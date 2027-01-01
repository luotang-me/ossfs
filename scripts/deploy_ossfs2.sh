#!/usr/bin/env bash
# Fast, verified, stripped + compressed deployment helper for ossfs2.
#
# Solves slow unstripped deployments (~286 MiB raw ELF) and accidental ABI/RPATH
# breakage by:
#   1. Staging a copy locally and running `strip --strip-debug` (~286 MiB -> ~26 MiB).
#   2. Patching RUNPATH to portable install RPATH (patchelf or cmake file(RPATH_CHANGE)).
#   3. Verifying ELF max required GLIBC version <= target host glibc BEFORE upload.
#   4. Streaming compressed over SSH via zstd (fallback gzip; ~26 MiB -> ~8-9 MiB wire).
#   5. Verifying remote SHA256 and running `<dest>.new --version` BEFORE stopping services.
#   6. Backing up existing binary (with rotation), pausing optional active units,
#      performing atomic cutover, restarting services, verifying findmnt, and resuming units.
set -euo pipefail

HOST_CACHE_ROOT="${OSSFS_HOST_CACHE_ROOT:-${HOME}/.cache}"
BUILD_ROOT="${OSSFS_BUILD_ROOT:-${HOST_CACHE_ROOT}/ossfs-builds}"

BIN_PATH="${BUILD_ROOT}/release/ossfs2"
TARGET_HOST="local"
SSH_PORT=""
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10)
DEST_PATH="/root/web/ossfs/bin/ossfs2"
TARGET_RPATH='$ORIGIN/../lib64/ossfs2:/usr/local/lib64/ossfs2:/opt/curl-h3/lib:$ORIGIN:/usr/lib:/usr/lib64:/usr/local/lib:/usr/local/lib64'
SERVICES_CSV=""
PAUSE_UNITS_CSV=""
P2P_UNITS=""      # "" | root | agent | all
MOUNTPOINT=""
KEEP_BACKUPS=2
COMPRESS="auto"   # auto | zstd | gzip | none
DO_STRIP=1
DO_RPATH=1
DO_RESTART=1
FORCE_GLIBC=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: scripts/deploy_ossfs2.sh [options]

Options:
  --bin PATH              Source ossfs2 binary (default: ~/.cache/ossfs-builds/release/ossfs2)
  --host TARGET           Deployment target: 'local' (default) or '[user@]host'
  --port PORT             Optional SSH port for remote host
  --ssh-opt OPT           Extra ssh option (repeatable, e.g. --ssh-opt "-i ~/.ssh/id_ed25519")
  --dest PATH             Destination binary path (default: /root/web/ossfs/bin/ossfs2)
  --rpath VALUE           Install RUNPATH to patch onto binary
  --services LIST         Comma-separated systemd services to stop/start around cutover
  --pause-units LIST      Comma-separated systemd units to pause if active, then resume
  --p2p-units MODE        Install P2P systemd units into /etc/systemd/system: root | agent | all
  --mountpoint PATH       Optional FUSE mountpoint to verify via findmnt after start
  --keep-backups N        Number of timestamped backups (<dest>.bak-*) to keep (default: 2)
  --compress MODE         Transfer compression: auto (zstd > gzip > none) | zstd | gzip | none
  --no-strip              Skip `strip --strip-debug`
  --no-rpath              Skip RUNPATH patching
  --no-restart            Install binary only without stopping/starting services
  --force-glibc           Proceed even if binary GLIBC requirement exceeds target glibc
  --dry-run               Stage locally, check ABI & compressed size, print plan without mutating target
  -h, --help              Show this help message

Examples:
  # Dry-run check against US standby VPS (shows stripped & zstd wire size + glibc check):
  ./scripts/deploy_ossfs2.sh --host root@172.235.47.73 --services ossfs2-gdrive.service \
    --pause-units move-work-to-gdrive.service --mountpoint /root/gdrive --dry-run

  # Local stripped + RPATH-patched atomic install:
  ./scripts/deploy_ossfs2.sh --host local --dest /root/web/ossfs/bin/ossfs2
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --bin) shift; BIN_PATH="${1:?--bin requires a path}" ;;
    --host) shift; TARGET_HOST="${1:?--host requires local or user@host}" ;;
    --port) shift; SSH_PORT="${1:?--port requires a port}" ;;
    --ssh-opt) shift; SSH_OPTS+=("${1:?--ssh-opt requires an argument}") ;;
    --dest) shift; DEST_PATH="${1:?--dest requires a path}" ;;
    --rpath) shift; TARGET_RPATH="${1:?--rpath requires a value}" ;;
    --services) shift; SERVICES_CSV="${1:?--services requires a comma-separated list}" ;;
    --pause-units) shift; PAUSE_UNITS_CSV="${1:?--pause-units requires a comma-separated list}" ;;
    --p2p-units) shift; P2P_UNITS="${1:?--p2p-units requires root|agent|all}" ;;
    --mountpoint) shift; MOUNTPOINT="${1:?--mountpoint requires a path}" ;;
    --keep-backups) shift; KEEP_BACKUPS="${1:?--keep-backups requires an integer}" ;;
    --compress) shift; COMPRESS="${1:?--compress requires auto|zstd|gzip|none}" ;;
    --no-strip) DO_STRIP=0 ;;
    --no-rpath) DO_RPATH=0 ;;
    --no-restart) DO_RESTART=0 ;;
    --force-glibc) FORCE_GLIBC=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

if [ ! -f "$BIN_PATH" ]; then
  echo "ERROR: source binary not found: ${BIN_PATH}" >&2
  exit 1
fi

if [ -n "$SSH_PORT" ]; then
  SSH_OPTS+=(-p "$SSH_PORT")
fi

human_mib() {
  awk -v b="$1" 'BEGIN { printf "%.2f MiB", b / 1048576.0 }'
}

run_target() {
  local cmd="$1"
  if [ "$TARGET_HOST" = "local" ]; then
    bash -c "$cmd"
  else
    ssh "${SSH_OPTS[@]}" "$TARGET_HOST" "bash -lc $(printf '%q' "$cmd")"
  fi
}

STAGING_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ossfs2-deploy.XXXXXX")"
trap 'rm -rf "$STAGING_DIR"' EXIT

STAGED_BIN="${STAGING_DIR}/ossfs2"
cp -f "$BIN_PATH" "$STAGED_BIN"
chmod 0755 "$STAGED_BIN"

RAW_BYTES="$(stat -c %s "$STAGED_BIN")"
STRIPPED_BYTES="$RAW_BYTES"

if [ "$DO_STRIP" = "1" ]; then
  if command -v strip >/dev/null 2>&1; then
    strip --strip-debug "$STAGED_BIN"
    STRIPPED_BYTES="$(stat -c %s "$STAGED_BIN")"
  else
    echo "[deploy] WARN: 'strip' not found; skipping --strip-debug" >&2
  fi
fi

if [ "$DO_RPATH" = "1" ]; then
  CUR_RPATH="$(readelf -d "$STAGED_BIN" 2>/dev/null | sed -n 's/.*Library \(rpath\|runpath\): \[\(.*\)\].*/\2/p' | head -n1 || true)"
  if [ "$CUR_RPATH" != "$TARGET_RPATH" ]; then
    if command -v patchelf >/dev/null 2>&1; then
      patchelf --set-rpath "$TARGET_RPATH" "$STAGED_BIN"
    elif command -v cmake >/dev/null 2>&1 && [ -n "$CUR_RPATH" ]; then
      PATCH_SCRIPT="${STAGING_DIR}/patch_rpath.cmake"
      cat > "$PATCH_SCRIPT" <<'CMAKE'
file(RPATH_CHANGE
  FILE "${FILE}"
  OLD_RPATH "${OLD_RPATH}"
  NEW_RPATH "${NEW_RPATH}")
CMAKE
      cmake "-DFILE=${STAGED_BIN}" "-DOLD_RPATH=${CUR_RPATH}" "-DNEW_RPATH=${TARGET_RPATH}" -P "$PATCH_SCRIPT"
    else
      echo "ERROR: cannot patch RUNPATH (neither patchelf nor existing RUNPATH + cmake available)" >&2
      exit 1
    fi
    AFTER_RPATH="$(readelf -d "$STAGED_BIN" 2>/dev/null | sed -n 's/.*Library \(rpath\|runpath\): \[\(.*\)\].*/\2/p' | head -n1 || true)"
    if [ "$AFTER_RPATH" != "$TARGET_RPATH" ]; then
      echo "ERROR: RUNPATH patch verification failed!" >&2
      echo "  expected: ${TARGET_RPATH}" >&2
      echo "  actual:   ${AFTER_RPATH}" >&2
      echo "  (Note: cmake file(RPATH_CHANGE) requires NEW_RPATH <= OLD_RPATH length; install patchelf or shorten --rpath)" >&2
      exit 1
    fi
  fi
fi

LOCAL_SHA256="$(sha256sum "$STAGED_BIN" | awk '{print $1}')"
BIN_MAX_GLIBC="$(readelf -V "$STAGED_BIN" 2>/dev/null | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' | sed 's/^GLIBC_//' | sort -V | tail -n1 || true)"
BIN_MAX_GLIBC="${BIN_MAX_GLIBC:-0.0}"

# Query target host glibc & compression capability (read-only).
TARGET_PROBE="$(run_target '
  gver="$(ldd --version 2>&1 | head -n1 | grep -oE "[0-9]+\.[0-9]+(\.[0-9]+)?$" || echo unknown)"
  has_zstd=0; command -v zstd >/dev/null 2>&1 && has_zstd=1
  has_gzip=0; command -v gzip >/dev/null 2>&1 && has_gzip=1
  printf "GLIBC=%s\nZSTD=%s\nGZIP=%s\n" "$gver" "$has_zstd" "$has_gzip"
')"

TARGET_GLIBC="$(printf '%s\n' "$TARGET_PROBE" | sed -n 's/^GLIBC=//p' | head -n1)"
TARGET_HAS_ZSTD="$(printf '%s\n' "$TARGET_PROBE" | sed -n 's/^ZSTD=//p' | head -n1)"
TARGET_HAS_GZIP="$(printf '%s\n' "$TARGET_PROBE" | sed -n 's/^GZIP=//p' | head -n1)"

GLIBC_OK=1
if [ -n "$TARGET_GLIBC" ] && [ "$TARGET_GLIBC" != "unknown" ]; then
  HIGHEST_GLIBC="$(printf '%s\n%s\n' "$BIN_MAX_GLIBC" "$TARGET_GLIBC" | sort -V | tail -n1)"
  if [ "$HIGHEST_GLIBC" != "$TARGET_GLIBC" ]; then
    GLIBC_OK=0
  fi
fi

# Resolve effective wire compression codec.
EFF_COMPRESS="$COMPRESS"
if [ "$TARGET_HOST" = "local" ] && [ "$DRY_RUN" = "0" ]; then
  EFF_COMPRESS="none"
elif [ "$EFF_COMPRESS" = "auto" ]; then
  if command -v zstd >/dev/null 2>&1 && [ "${TARGET_HAS_ZSTD:-0}" = "1" ]; then
    EFF_COMPRESS="zstd"
  elif command -v gzip >/dev/null 2>&1 && [ "${TARGET_HAS_GZIP:-0}" = "1" ]; then
    EFF_COMPRESS="gzip"
  else
    EFF_COMPRESS="none"
  fi
fi

echo "[deploy] source:    ${BIN_PATH}"
echo "[deploy] target:    ${TARGET_HOST}:${DEST_PATH}"
echo "[deploy] size:      $(human_mib "$RAW_BYTES") raw -> $(human_mib "$STRIPPED_BYTES") stripped"
echo "[deploy] sha256:    ${LOCAL_SHA256}"
echo "[deploy] glibc ABI: binary max GLIBC_${BIN_MAX_GLIBC} vs target glibc ${TARGET_GLIBC:-unknown}"
echo "[deploy] transport: ${EFF_COMPRESS}"

if [ "$GLIBC_OK" = "0" ]; then
  echo "[deploy] ERROR: binary requires GLIBC_${BIN_MAX_GLIBC} > target host glibc ${TARGET_GLIBC}!" >&2
  readelf -Ws --wide "$STAGED_BIN" 2>/dev/null | grep -E "GLIBC_2\.(3[7-9]|[4-9][0-9])" | head -n 10 >&2 || true
  echo "[deploy] Rebuild with: ./scripts/fast_build.sh configure --release --glibc236 && ./scripts/fast_build.sh build --release ossfs2" >&2
  if [ "$FORCE_GLIBC" != "1" ]; then
    exit 3
  fi
  echo "[deploy] WARN: continuing due to --force-glibc" >&2
fi

if [ "$DRY_RUN" = "1" ]; then
  WIRE_BYTES="$STRIPPED_BYTES"
  case "$EFF_COMPRESS" in
    zstd)
      zstd -q -T0 -3 -f -o "${STAGING_DIR}/ossfs2.zst" "$STAGED_BIN"
      WIRE_BYTES="$(stat -c %s "${STAGING_DIR}/ossfs2.zst")"
      ;;
    gzip)
      gzip -1 -c "$STAGED_BIN" > "${STAGING_DIR}/ossfs2.gz"
      WIRE_BYTES="$(stat -c %s "${STAGING_DIR}/ossfs2.gz")"
      ;;
  esac
  PCT="$(awk -v raw="$RAW_BYTES" -v wire="$WIRE_BYTES" 'BEGIN { if (raw > 0) printf "%.1f%%", (1.0 - wire / raw) * 100.0; else print "0.0%" }')"
  echo "[deploy] dry-run wire size: $(human_mib "$WIRE_BYTES") (${EFF_COMPRESS}, ${PCT} smaller than raw ELF)"
  echo "[deploy] dry-run plan:"
  echo "  - upload staged binary -> ${TARGET_HOST}:${DEST_PATH}.new (verify sha256 + --version)"
  [ -n "$P2P_UNITS" ] && echo "  - install P2P systemd units (${P2P_UNITS}) -> /etc/systemd/system/ + daemon-reload"
  [ -n "$PAUSE_UNITS_CSV" ] && echo "  - pause active units: ${PAUSE_UNITS_CSV}"
  [ "$DO_RESTART" = "1" ] && [ -n "$SERVICES_CSV" ] && echo "  - stop services: ${SERVICES_CSV}"
  echo "  - backup ${DEST_PATH} (keep last ${KEEP_BACKUPS}) & atomic mv ${DEST_PATH}.new -> ${DEST_PATH}"
  [ "$DO_RESTART" = "1" ] && [ -n "$SERVICES_CSV" ] && echo "  - start services: ${SERVICES_CSV}"
  [ -n "$MOUNTPOINT" ] && echo "  - verify mountpoint: ${MOUNTPOINT}"
  [ -n "$PAUSE_UNITS_CSV" ] && echo "  - resume previously-active units: ${PAUSE_UNITS_CSV}"
  exit 0
fi

DEST_DIR="$(dirname "$DEST_PATH")"
DEST_NEW="${DEST_PATH}.new.$$"

# Step 1: Transfer staged binary to ${DEST_NEW} and verify SHA256.
T0="$(date +%s)"
if [ "$TARGET_HOST" = "local" ]; then
  mkdir -p "$DEST_DIR"
  install -m 0755 "$STAGED_BIN" "$DEST_NEW"
  REMOTE_SHA256="$(sha256sum "$DEST_NEW" | awk '{print $1}')"
else
  run_target "mkdir -p $(printf '%q' "$DEST_DIR")"
  case "$EFF_COMPRESS" in
    zstd)
      REMOTE_SHA256="$(zstd -q -T0 -3 -c "$STAGED_BIN" | ssh "${SSH_OPTS[@]}" "$TARGET_HOST" \
        "set -euo pipefail; zstd -q -d -f -o $(printf '%q' "$DEST_NEW"); chmod 0755 $(printf '%q' "$DEST_NEW"); sha256sum $(printf '%q' "$DEST_NEW") | awk '{print \$1}'")"
      ;;
    gzip)
      REMOTE_SHA256="$(gzip -1 -c "$STAGED_BIN" | ssh "${SSH_OPTS[@]}" "$TARGET_HOST" \
        "set -euo pipefail; gzip -d -c > $(printf '%q' "$DEST_NEW"); chmod 0755 $(printf '%q' "$DEST_NEW"); sha256sum $(printf '%q' "$DEST_NEW") | awk '{print \$1}'")"
      ;;
    none)
      REMOTE_SHA256="$(cat "$STAGED_BIN" | ssh "${SSH_OPTS[@]}" "$TARGET_HOST" \
        "set -euo pipefail; cat > $(printf '%q' "$DEST_NEW"); chmod 0755 $(printf '%q' "$DEST_NEW"); sha256sum $(printf '%q' "$DEST_NEW") | awk '{print \$1}'")"
      ;;
    *)
      echo "ERROR: unsupported --compress mode: ${EFF_COMPRESS}" >&2
      exit 2
      ;;
  esac
fi
T1="$(date +%s)"
echo "[deploy] transferred in $((T1 - T0))s (remote sha256=${REMOTE_SHA256})"

if [ "$REMOTE_SHA256" != "$LOCAL_SHA256" ]; then
  echo "ERROR: SHA256 mismatch after transfer (expected ${LOCAL_SHA256}, got ${REMOTE_SHA256})" >&2
  run_target "rm -f $(printf '%q' "$DEST_NEW")" || true
  exit 1
fi

# Step 2: Pre-cutover smoke test (`--version`) BEFORE stopping any running service!
echo "[deploy] running pre-cutover smoke test: ${DEST_NEW} --version"
if ! VER_OUT="$(run_target "$(printf '%q' "$DEST_NEW") --version 2>&1")"; then
  echo "ERROR: pre-cutover --version check failed; aborting without touching running services!" >&2
  echo "$VER_OUT" >&2
  run_target "rm -f $(printf '%q' "$DEST_NEW")" || true
  exit 1
fi
echo "[deploy] pre-cutover --version OK: $(printf '%s' "$VER_OUT" | tr '\n' ' ' | cut -c1-160)"

# Step 3: Cutover (pause active units -> stop services -> backup -> atomic mv -> start -> verify -> resume).
CUTOVER_CMD="$(cat <<EOF
set -euo pipefail
DEST=$(printf '%q' "$DEST_PATH")
DEST_NEW=$(printf '%q' "$DEST_NEW")
SERVICES_CSV=$(printf '%q' "$SERVICES_CSV")
PAUSE_CSV=$(printf '%q' "$PAUSE_UNITS_CSV")
MOUNTPOINT=$(printf '%q' "$MOUNTPOINT")
KEEP_BACKUPS=$(printf '%q' "$KEEP_BACKUPS")
DO_RESTART=$(printf '%q' "$DO_RESTART")

PAUSED_UNITS=()
if [ -n "\$PAUSE_CSV" ]; then
  IFS=',' read -r -a _punits <<< "\$PAUSE_CSV"
  for u in "\${_punits[@]}"; do
    [ -z "\$u" ] && continue
    if systemctl is-active --quiet "\$u" 2>/dev/null; then
      echo "[target] pausing active unit: \$u"
      systemctl stop "\$u"
      PAUSED_UNITS+=("\$u")
    fi
  done
fi

if [ "\$DO_RESTART" = "1" ] && [ -n "\$SERVICES_CSV" ]; then
  IFS=',' read -r -a _sunits <<< "\$SERVICES_CSV"
  for s in "\${_sunits[@]}"; do
    [ -z "\$s" ] && continue
    echo "[target] stopping service: \$s"
    systemctl stop "\$s" || true
  done
fi

if [ -f "\$DEST" ]; then
  BAK="\${DEST}.bak-\$(date +%Y%m%d-%H%M%S)"
  cp -a "\$DEST" "\$BAK"
  echo "[target] backed up existing binary -> \$BAK"
  if [ "\$KEEP_BACKUPS" -ge 0 ] 2>/dev/null; then
    ls -1t "\${DEST}.bak-"* 2>/dev/null | tail -n +\$((KEEP_BACKUPS + 1)) | xargs -r rm -f
  fi
fi

mv -f "\$DEST_NEW" "\$DEST"
chmod 0755 "\$DEST"
echo "[target] installed \$DEST"

if [ "\$DO_RESTART" = "1" ] && [ -n "\$SERVICES_CSV" ]; then
  IFS=',' read -r -a _sunits <<< "\$SERVICES_CSV"
  for s in "\${_sunits[@]}"; do
    [ -z "\$s" ] && continue
    echo "[target] starting service: \$s"
    systemctl start "\$s"
    for _i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
      if systemctl is-active --quiet "\$s"; then
        break
      fi
      sleep 1
    done
    systemctl is-active --quiet "\$s" || { echo "ERROR: service \$s failed to become active" >&2; exit 1; }
    echo "[target] service \$s is active"
  done
fi

if [ -n "\$MOUNTPOINT" ]; then
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if findmnt "\$MOUNTPOINT" >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  findmnt "\$MOUNTPOINT"
fi

if [ "\${#PAUSED_UNITS[@]}" -gt 0 ]; then
  for u in "\${PAUSED_UNITS[@]}"; do
    echo "[target] resuming unit: \$u"
    systemctl start "\$u"
  done
fi
EOF
)"

run_target "$CUTOVER_CMD"

# Step 4: Optional P2P systemd unit installation (`--p2p-units root|agent|all`).
if [ -n "$P2P_UNITS" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
  UNIT_FILES=()
  case "$P2P_UNITS" in
    root) UNIT_FILES=("ossfs2-p2p-root.service") ;;
    agent) UNIT_FILES=("ossfs2-p2p-agent.service") ;;
    all) UNIT_FILES=("ossfs2-p2p-root.service" "ossfs2-p2p-agent.service") ;;
    *)
      echo "ERROR: unsupported --p2p-units mode: ${P2P_UNITS} (expected root|agent|all)" >&2
      exit 2
      ;;
  esac
  for ufile in "${UNIT_FILES[@]}"; do
    src_unit="${REPO_ROOT}/deploy/systemd/${ufile}"
    if [ ! -f "$src_unit" ]; then
      echo "ERROR: systemd unit not found: ${src_unit}" >&2
      exit 1
    fi
    dst_unit="/etc/systemd/system/${ufile}"
    if [ "$TARGET_HOST" = "local" ]; then
      install -m 0644 "$src_unit" "$dst_unit"
    else
      cat "$src_unit" | ssh "${SSH_OPTS[@]}" "$TARGET_HOST" \
        "set -euo pipefail; cat > $(printf '%q' "$dst_unit"); chmod 0644 $(printf '%q' "$dst_unit")"
    fi
    echo "[deploy] installed systemd unit -> ${TARGET_HOST}:${dst_unit}"
  done
  run_target "systemctl daemon-reload"
  echo "[deploy] ran systemctl daemon-reload"
fi

echo "[deploy] DONE: ${TARGET_HOST}:${DEST_PATH}"

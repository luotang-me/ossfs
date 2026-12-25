#!/usr/bin/env bash
# P0-1: Dual-mode fast development build & test driver for ossfs2.
#
# Auto-detects the fastest execution mode:
#   - Native mode: when host g++ >= 9 and libcurl headers exist (unless --docker).
#   - Persistent Docker mode: reuses a long-lived background container
#     (`ossfs-dev-builder`) with Ninja + ccache + lld + offline deps cache +
#     `--ulimit memlock=-1:-1`, eliminating per-command container startup overhead.
#
# Subcommands:
#   ./scripts/dev_build.sh configure [--fast-dev|--ultra-fast|--release|--asan|--tsan] [--pch] [--shards N] [--docker|--native]
#   ./scripts/dev_build.sh obj <src/path/file.cpp> [...]    # L1: 1-3s single-TU check
#   ./scripts/dev_build.sh build [--jobs N] [targets...]    # Default: ossfs2 ossfs2-test curl_dns_probe
#   ./scripts/dev_build.sh test [gtest_filter]              # L2 filter or L3 parallel sharded CTest
#   ./scripts/dev_build.sh deps-fanout [N]                  # Show top-N header fan-out from Ninja deps
#   ./scripts/dev_build.sh ccache-stats                     # Print ccache hit rate & storage
#   ./scripts/dev_build.sh shell                            # Open interactive shell in builder
#   ./scripts/dev_build.sh stop-container                   # Stop & remove persistent dev container
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

DEV_IMAGE="${OSSFS_DEV_IMAGE:-local/ossfs-dev-debian11:ccache-lld}"
FALLBACK_IMAGE="local/unified-io-debian11-manylinux:complete-builddeps-20260903"
CONTAINER_NAME="${OSSFS_DEV_CONTAINER:-ossfs-dev-builder}"

HOST_CACHE_ROOT="${OSSFS_HOST_CACHE_ROOT:-${HOME}/.cache}"
DEPS_CACHE_DIR="${OSSFS_DEPS_CACHE_DIR:-${HOST_CACHE_ROOT}/ossfs-deps}"
CCACHE_DIR="${OSSFS_CCACHE_DIR:-${HOST_CACHE_ROOT}/ossfs-ccache}"
BUILD_ROOT="${OSSFS_BUILD_ROOT:-${HOST_CACHE_ROOT}/ossfs-builds}"
PREBUILT_DIR="${OSSFS_PREBUILT_DIR:-${DEPS_CACHE_DIR}/prebuilt}"

MODE="auto"       # auto | native | docker
PROFILE="fast-dev" # fast-dev | ultra-fast | release | asan | tsan
ENABLE_PCH="${OSSFS_ENABLE_PCH:-OFF}"
NPROC="$(nproc 2>/dev/null || echo 8)"
# P2-1: Cap default build concurrency at 32 on >=48-core hosts to avoid
# 2-socket NUMA memory-bandwidth thrashing and shared-host CPU contention
# (empirical: -j64 inflated per-TU median from ~25s to 112s at load 67.8).
# Override anytime via `OSSFS_JOBS=N` or `--jobs N`.
DEFAULT_JOBS="$NPROC"
if [ "$NPROC" -ge 48 ]; then
  DEFAULT_JOBS=32
fi
BUILD_JOBS="${OSSFS_JOBS:-${DEFAULT_JOBS}}"
DEFAULT_SHARDS=4
if [ "$NPROC" -ge 32 ]; then
  DEFAULT_SHARDS=8
fi
TEST_SHARDS="${OSSFS_TEST_SHARDS:-${DEFAULT_SHARDS}}"

usage() {
  sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
}

detect_mode() {
  if [ "$MODE" != "auto" ]; then
    echo "$MODE"
    return
  fi
  if command -v g++ >/dev/null 2>&1; then
    local gver
    gver="$(g++ -dumpversion 2>/dev/null | cut -d. -f1 || echo 0)"
    if [ "${gver:-0}" -ge 9 ] && [ -f /usr/include/curl/curl.h -o -f /usr/include/x86_64-linux-gnu/curl/curl.h -o -f /usr/include/aarch64-linux-gnu/curl/curl.h ]; then
      echo "native"
      return
    fi
  fi
  echo "docker"
}

ensure_container() {
  mkdir -p "$DEPS_CACHE_DIR" "$CCACHE_DIR" "$BUILD_ROOT" "$PREBUILT_DIR"
  local img="$DEV_IMAGE"
  if ! docker image inspect "$img" >/dev/null 2>&1; then
    img="$FALLBACK_IMAGE"
  fi
  if docker ps --format '{{.Names}}' | grep -qx "$CONTAINER_NAME"; then
    return 0
  fi
  if docker ps -a --format '{{.Names}}' | grep -qx "$CONTAINER_NAME"; then
    docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  fi
  echo "[dev_build] Starting persistent builder container '${CONTAINER_NAME}' (image=${img})..."
  local extra_mounts=()
  if [ -d "$PREBUILT_DIR/libfuse-master" ]; then
    extra_mounts+=(-v "${PREBUILT_DIR}/libfuse-master:/prebuilt/libfuse-master:ro")
  fi
  if [ -d "$PREBUILT_DIR/curl_pfx" ]; then
    extra_mounts+=(-v "${PREBUILT_DIR}/curl_pfx:/prebuilt/curl_pfx:ro")
  fi
  docker run -d --name "$CONTAINER_NAME" \
    --ulimit memlock=-1:-1 \
    --shm-size=1g \
    -e CCACHE_DIR=/ccache \
    -e CCACHE_MAXSIZE=30G \
    -e CCACHE_COMPRESS=1 \
    -e CCACHE_COMPRESSLEVEL=1 \
    -e CCACHE_SLOPPINESS=pch_defines,time_macros,include_file_ctime,include_file_mtime \
    -e OSSFS_DEPS_CACHE_DIR=/deps_cache \
    -v "${REPO_ROOT}:/src" \
    -v "${BUILD_ROOT}:/builds" \
    -v "${CCACHE_DIR}:/ccache" \
    -v "${DEPS_CACHE_DIR}:/deps_cache:ro" \
    "${extra_mounts[@]}" \
    "$img" \
    sleep infinity >/dev/null
  docker exec "$CONTAINER_NAME" bash -c 'touch /etc/ossfs2-gtest.conf'
}

run_in_env() {
  local eff_mode="$1"
  shift
  if [ "$eff_mode" = "native" ]; then
    export CCACHE_DIR
    export CCACHE_MAXSIZE=30G
    export CCACHE_COMPRESS=1
    export CCACHE_SLOPPINESS=pch_defines,time_macros,include_file_ctime,include_file_mtime
    export OSSFS_DEPS_CACHE_DIR="$DEPS_CACHE_DIR"
    bash -c "$*"
  else
    ensure_container
    docker exec -i "$CONTAINER_NAME" bash -c "$*"
  fi
}

build_dir_for() {
  local eff_mode="$1"
  local prof="$2"
  if [ "$eff_mode" = "native" ]; then
    echo "${BUILD_ROOT}/${prof}"
  else
    echo "/builds/${prof}"
  fi
}

src_dir_for() {
  local eff_mode="$1"
  if [ "$eff_mode" = "native" ]; then
    echo "${REPO_ROOT}"
  else
    echo "/src"
  fi
}

# Parse global leading flags (optional) before or after subcommand.
SUBCMD="${1:-help}"
if [ $# -gt 0 ]; then shift; fi

ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --docker) MODE="docker" ;;
    --native) MODE="native" ;;
    --fast-dev) PROFILE="fast-dev" ;;
    --ultra-fast) PROFILE="ultra-fast" ;;
    --release) PROFILE="release" ;;
    --asan) PROFILE="asan" ;;
    --tsan) PROFILE="tsan" ;;
    --pch) ENABLE_PCH="ON" ;;
    --no-pch) ENABLE_PCH="OFF" ;;
    --jobs|-j)
      shift
      BUILD_JOBS="${1:?--jobs requires integer}"
      ;;
    --shards)
      shift
      TEST_SHARDS="${1:?--shards requires integer}"
      ;;
    --profile)
      shift
      PROFILE="${1:?--profile requires fast-dev|ultra-fast|release|asan|tsan}"
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      ARGS+=("$1")
      ;;
  esac
  shift
done

EFF_MODE="$(detect_mode)"
BDIR="$(build_dir_for "$EFF_MODE" "$PROFILE")"
SDIR="$(src_dir_for "$EFF_MODE")"

case "$SUBCMD" in
  configure)
    CMAKE_FLAGS=(
      -G Ninja
      -DENABLE_TESTING=ON
      -DENABLE_CCACHE=ON
      -DOSSFS_LINKER=auto
      -DENABLE_PCH="${ENABLE_PCH}"
      -DOSSFS_TEST_SHARDS="${TEST_SHARDS}"
    )
    case "$PROFILE" in
      fast-dev)
        CMAKE_FLAGS+=(-DCMAKE_BUILD_TYPE=RelWithDebInfo -DOSSFS_FAST_DEV_BUILD=ON)
        ;;
      ultra-fast)
        CMAKE_FLAGS+=(-DCMAKE_BUILD_TYPE=RelWithDebInfo -DOSSFS_FAST_DEV_BUILD=ON -DOSSFS_ULTRA_FAST_BUILD=ON)
        ;;
      release)
        CMAKE_FLAGS+=(-DCMAKE_BUILD_TYPE=RelWithDebInfo -DOSSFS_FAST_DEV_BUILD=OFF)
        ;;
      asan)
        CMAKE_FLAGS+=(-DCMAKE_BUILD_TYPE=RelWithDebInfo -DENABLE_ASAN=ON -DENABLE_UBSAN=ON -DOSSFS_FAST_DEV_BUILD=ON)
        ;;
      tsan)
        CMAKE_FLAGS+=(-DCMAKE_BUILD_TYPE=RelWithDebInfo -DENABLE_TSAN=ON -DOSSFS_FAST_DEV_BUILD=ON)
        ;;
      *)
        echo "ERROR: unknown profile '${PROFILE}'" >&2
        exit 2
        ;;
    esac

    if [ "$EFF_MODE" = "docker" ]; then
      CMAKE_FLAGS+=(-DOSSFS_DEPS_CACHE_DIR=/deps_cache)
      if [ -d "$PREBUILT_DIR/libfuse-master" ]; then
        CMAKE_FLAGS+=(-DOSSFS_LIBFUSE_PREFIX=/prebuilt/libfuse-master)
      fi
      if [ -d "$PREBUILT_DIR/curl_pfx" ]; then
        CMAKE_FLAGS+=(-DOSSFS_CURL_PREFIX=/prebuilt/curl_pfx)
      fi
    else
      CMAKE_FLAGS+=(-DOSSFS_DEPS_CACHE_DIR="${DEPS_CACHE_DIR}")
      if [ -d "$PREBUILT_DIR/libfuse-master" ]; then
        CMAKE_FLAGS+=(-DOSSFS_LIBFUSE_PREFIX="${PREBUILT_DIR}/libfuse-master")
      fi
      if [ -d "$PREBUILT_DIR/curl_pfx" ]; then
        CMAKE_FLAGS+=(-DOSSFS_CURL_PREFIX="${PREBUILT_DIR}/curl_pfx")
      fi
    fi

    echo "[dev_build] mode=${EFF_MODE} profile=${PROFILE} shards=${TEST_SHARDS} pch=${ENABLE_PCH} bdir=${BDIR}"
    run_in_env "$EFF_MODE" "set -e; mkdir -p '${BDIR}'; cd '${BDIR}'; cmake ${CMAKE_FLAGS[*]} ${ARGS[*]:-} '${SDIR}'"
    ;;

  obj)
    if [ "${#ARGS[@]}" -eq 0 ]; then
      echo "Usage: $0 obj [--profile ...] <src/path/file.cpp> [...]" >&2
      exit 2
    fi
    TARGETS=()
    for f in "${ARGS[@]}"; do
      rel="${f#${REPO_ROOT}/}"
      rel="${rel#./}"
      case "$rel" in
        src/main.cpp|src/options.cpp|src/fuse_adapter_ll.cpp)
          TARGETS+=("CMakeFiles/ossfs2.dir/${rel}.o")
          ;;
        src/*/test/*.cpp|src/oss/clouddrive/test/*.cpp|src/test/*.cpp)
          TARGETS+=("CMakeFiles/ossfs2-test.dir/${rel}.o")
          ;;
        *)
          TARGETS+=("CMakeFiles/ossfs2_common.dir/${rel}.o")
          ;;
      esac
    done
    echo "[dev_build] L1 single-TU compile (${EFF_MODE}/${PROFILE}, -j${BUILD_JOBS}): ${TARGETS[*]}"
    run_in_env "$EFF_MODE" "set -e; cd '${BDIR}'; ninja -j${BUILD_JOBS} ${TARGETS[*]}"
    ;;

  build)
    if [ "${#ARGS[@]}" -eq 0 ]; then
      ARGS=(ossfs2 ossfs2-test curl_dns_probe)
    fi
    echo "[dev_build] Building (${EFF_MODE}/${PROFILE}, -j${BUILD_JOBS}): ${ARGS[*]}"
    run_in_env "$EFF_MODE" "set -e; cd '${BDIR}'; ninja -j${BUILD_JOBS} ${ARGS[*]}"
    ;;

  deps-fanout)
    TOP_N="${ARGS[0]:-25}"
    run_in_env "$EFF_MODE" "python3 - '${BDIR}' '${TOP_N}' <<'PY'
import subprocess, sys
from collections import Counter
bdir, top_n = sys.argv[1], int(sys.argv[2])
out = subprocess.check_output(['ninja', '-C', bdir, '-t', 'deps'], text=True, errors='replace')
counts = Counter()
cur = None
seen = set()
tus = 0
for line in out.splitlines():
    if not line.startswith(' '):
        if cur:
            for h in seen: counts[h] += 1
        cur = line.split(':')[0].strip()
        seen = set()
        if cur.endswith('.o'): tus += 1
        else: cur = None
    elif cur:
        p = line.strip()
        for prefix in ('/src/src/', 'src/'):
            idx = p.find(prefix)
            if idx >= 0:
                seen.add(p[idx + len(prefix) - 4:])
                break
if cur:
    for h in seen: counts[h] += 1
print(f'[dev_build] Total .o TUs in {bdir}: {tus}')
for h, c in counts.most_common(top_n):
    print(f'  {c:3d} TUs <- {h}')
PY"
    ;;

  test)
    if [ "${#ARGS[@]}" -gt 0 ]; then
      FILTER="${ARGS[0]}"
      echo "[dev_build] L2 targeted GTest (${EFF_MODE}/${PROFILE}): --gtest_filter=${FILTER}"
      run_in_env "$EFF_MODE" "set -e; cd '${BDIR}'; ./ossfs2-test --gtest_brief=1 --gtest_filter='${FILTER}'"
    else
      echo "[dev_build] L3 parallel sharded CTest (${EFF_MODE}/${PROFILE}, -j${TEST_SHARDS})"
      run_in_env "$EFF_MODE" "set -e; cd '${BDIR}'; ctest --output-on-failure -j${TEST_SHARDS}"
    fi
    ;;

  ccache-stats)
    run_in_env "$EFF_MODE" "ccache -s || true"
    ;;

  shell)
    ensure_container
    exec docker exec -it "$CONTAINER_NAME" bash
    ;;

  stop-container)
    docker rm -f "$CONTAINER_NAME" 2>/dev/null || true
    echo "[dev_build] Stopped container '${CONTAINER_NAME}'."
    ;;

  *)
    usage
    exit 0
    ;;
esac

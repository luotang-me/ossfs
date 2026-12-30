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
#   ./scripts/fast_build.sh configure [--fast-dev|--ultra-fast|--release|--asan|--tsan] [--pch] [--full-debug|--compact-debug] [--glibc236] [--no-prebuilt] [--shards N] [--docker|--native]
#   ./scripts/fast_build.sh seed-prebuilt [--from-profile release|fast-dev]  # Populate shared prebuilt third-party dep cache
#   ./scripts/fast_build.sh obj <src/path/file.cpp> [...]                    # L1: 1-3s single-TU check (auto swap)
#   ./scripts/fast_build.sh build [--jobs N] [targets...]                    # Default: ossfs2 ossfs2-test curl_dns_probe (auto swap)
#   ./scripts/fast_build.sh test-clouddrive [gtest_filter]                   # Build & run fast modular CloudDrive test target
#   ./scripts/fast_build.sh test [gtest_filter]                              # L2 filter or L3 parallel sharded CTest (auto swap)
#   ./scripts/fast_build.sh deploy [deploy_ossfs2.sh args...]                # Strip + RPATH + zstd fast deploy helper
#   ./scripts/fast_build.sh deps-fanout [N]                                  # Show top-N header fan-out from Ninja deps
#   ./scripts/fast_build.sh ccache-stats                                     # Print ccache hit rate & storage
#   ./scripts/fast_build.sh swap <create|release|status|...>                 # Direct pass-through to scripts/build_swap.sh
#   ./scripts/fast_build.sh shell                                            # Open interactive shell in builder
#   ./scripts/fast_build.sh stop-container                                   # Stop & remove persistent dev container
#
# Automatic Swap Management (enabled by default for build / obj / test / test-clouddrive):
#   Uses scripts/build_swap.sh with scripts/build_swap.conf (default backend:
#   hybrid = high-priority zram + low-priority disk swapfile fallback) and
#   --preserve-preexisting so existing persistent/external swap is reused
#   without being deleted, while auto-created temporary swap expires via TTL
#   or --swap-auto-release. Disable via --no-swap or OSSFS_FAST_BUILD_SWAP=0.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SWAP_SCRIPT="${SCRIPT_DIR}/build_swap.sh"
DEPLOY_SCRIPT="${SCRIPT_DIR}/deploy_ossfs2.sh"

SWAP_ENABLED="${OSSFS_FAST_BUILD_SWAP:-1}"
SWAP_CONFIG="${OSSFS_SWAP_CONFIG:-}"
if [ -z "$SWAP_CONFIG" ] && [ -f "${SCRIPT_DIR}/build_swap.conf" ]; then
  SWAP_CONFIG="${SCRIPT_DIR}/build_swap.conf"
fi
SWAP_CLI_ARGS=()
SWAP_DRY_RUN=0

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
ENABLE_PCH="${OSSFS_ENABLE_PCH:-ON}"
USE_PREBUILT="${OSSFS_USE_PREBUILT:-1}"
COMPACT_DEBUG="${OSSFS_COMPACT_DEBUG:-auto}" # auto (ON for release) | ON | OFF
GLIBC_COMPAT_236="${OSSFS_GLIBC_COMPAT_236:-OFF}"
SEED_FROM_PROFILE=""

detect_mem_mib() {
  if [ -r /proc/meminfo ]; then
    awk '/^MemTotal:/ { printf "%d\n", $2 / 1024; exit }' /proc/meminfo 2>/dev/null || echo 32768
  else
    echo 32768
  fi
}

NPROC="$(nproc 2>/dev/null || echo 8)"
MEM_MIB="$(detect_mem_mib)"
# P2-1 + Low-RAM guard:
#   - Cap default concurrency at 32 on >=48-core hosts (NUMA contention).
#   - Combined with CMake Ninja `heavy_compile=1` & `link_pool=1` pools (which
#     serialize multi-GiB TUs and links), allow up to 3 jobs on 6-10 GiB hosts
#     (1 heavy TU + 2 light TUs -> ~2.5 GiB peak, zero swap thrash) and 2 jobs
#     on <=6 GiB hosts.
# Override anytime via `OSSFS_JOBS=N` or `--jobs N`.
DEFAULT_JOBS="$NPROC"
if [ "$DEFAULT_JOBS" -ge 48 ]; then
  DEFAULT_JOBS=32
fi
if [ "${MEM_MIB:-32768}" -le 6144 ] && [ "$DEFAULT_JOBS" -gt 2 ]; then
  DEFAULT_JOBS=2
elif [ "${MEM_MIB:-32768}" -le 10240 ] && [ "$DEFAULT_JOBS" -gt 3 ]; then
  DEFAULT_JOBS=3
elif [ "${MEM_MIB:-32768}" -le 16384 ] && [ "$DEFAULT_JOBS" -gt 4 ]; then
  DEFAULT_JOBS=4
fi
BUILD_JOBS="${OSSFS_JOBS:-${DEFAULT_JOBS}}"

DEFAULT_SHARDS=4
if [ "$NPROC" -ge 32 ]; then
  DEFAULT_SHARDS=8
elif [ "${MEM_MIB:-32768}" -le 10240 ] && [ "$NPROC" -le 4 ]; then
  DEFAULT_SHARDS=2
fi
TEST_SHARDS="${OSSFS_TEST_SHARDS:-${DEFAULT_SHARDS}}"

usage() {
  cat <<'EOF'
P0-1: Dual-mode fast development build & test driver for ossfs2.

Auto-detects the fastest execution mode:
  - Native mode: when host g++ >= 9 and libcurl headers exist (unless --docker).
  - Persistent Docker mode: reuses a long-lived background container
    (`ossfs-dev-builder`) with Ninja + ccache + lld + offline deps cache +
    `--ulimit memlock=-1:-1`, eliminating per-command container startup overhead.

Subcommands:
  ./scripts/fast_build.sh configure [--fast-dev|--ultra-fast|--release|--asan|--tsan] [--pch] [--compact-debug|--full-debug] [--glibc236] [--no-prebuilt] [--shards N] [--docker|--native]
  ./scripts/fast_build.sh seed-prebuilt [--from-profile release|fast-dev]
  ./scripts/fast_build.sh obj <src/path/file.cpp> [...]    # L1: 1-3s single-TU check (auto swap)
  ./scripts/fast_build.sh build [--jobs N] [targets...]    # Default: ossfs2 ossfs2-test curl_dns_probe (auto swap)
  ./scripts/fast_build.sh test-clouddrive [gtest_filter]   # Fast modular CloudDrive build & GTest run (auto swap)
  ./scripts/fast_build.sh test [gtest_filter]              # L2 filter or L3 parallel sharded CTest (auto swap)
  ./scripts/fast_build.sh deploy [args...]                 # Pass-through to scripts/deploy_ossfs2.sh
  ./scripts/fast_build.sh deps-fanout [N]                  # Show top-N header fan-out from Ninja deps
  ./scripts/fast_build.sh ccache-stats                     # Print ccache hit rate & storage
  ./scripts/fast_build.sh swap <create|release|status|...> # Direct pass-through to scripts/build_swap.sh
  ./scripts/fast_build.sh shell                            # Open interactive shell in builder
  ./scripts/fast_build.sh stop-container                   # Stop & remove persistent dev container

Build Options:
  --compact-debug / --full-debug  Release profile debug level: -g1 (default for --release) vs full -g
  --glibc236                      Link glibc 2.36 compat shim (--wrap=__isoc23_*) for Debian 12 targets
  --no-prebuilt                   Ignore prebuilt third-party dep cache and build deps from source
  --jobs N / -j N                 Override Ninja parallelism (default auto-capped by CPU & host RAM)

Swap Options (enabled by default for build / obj / test / test-clouddrive):
  --swap / --no-swap         Enable or disable automatic swap management (env: OSSFS_FAST_BUILD_SWAP=1|0)
  --swap-config FILE         Config file for build_swap.sh (default: scripts/build_swap.conf if present)
  --swap-backend MODE        Swap backend: hybrid (default) | zram | file (env: OSSFS_SWAP_BACKEND)
  --zram-size SIZE|PCT|auto  ZRAM size in hybrid/zram mode, e.g. 4G, 50%, auto (env: OSSFS_ZRAM_SIZE)
  --zram-algo ALGO           ZRAM compression algorithm: zstd, lz4, lzo-rle, lzo (env: OSSFS_ZRAM_ALGO)
  --zram-priority N          ZRAM swapon priority, default 100 (env: OSSFS_ZRAM_PRIORITY)
  --zram-device DEV|auto     ZRAM device path, e.g. /dev/zram0 or auto (env: OSSFS_ZRAM_DEVICE)
  --swap-size SIZE           Disk swapfile size, e.g. 8G, 4G (env: OSSFS_SWAP_SIZE)
  --swap-path PATH           Disk swapfile path (env: OSSFS_SWAP_FILE)
  --swap-priority N          Disk swapfile swapon priority (env: OSSFS_SWAP_PRIORITY)
  --swap-ttl DURATION        Idle auto-release TTL, e.g. 2h, 30m, 0 (env: OSSFS_SWAP_TTL)
  --swap-swappiness N|auto|keep  Set vm.swappiness during build (env: OSSFS_SWAPPINESS)
  --swap-auto-release        Release auto-created swap immediately when build exits
  --swap-persistent          Persist auto-created swap across reboots
  --swap-keep                Keep auto-created swap active without TTL/auto-release
  --swap-force               Pass --force to build_swap.sh
  --swap-dry-run             Pass --dry-run to build_swap.sh (shows planned swap & exec)
EOF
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
  echo "[fast_build] Starting persistent builder container '${CONTAINER_NAME}' (image=${img})..."
  local extra_mounts=()
  if [ -d "$PREBUILT_DIR" ]; then
    extra_mounts+=(-v "${PREBUILT_DIR}:/prebuilt:ro")
  fi
  docker run -d --name "$CONTAINER_NAME" \
    --ulimit memlock=-1:-1 \
    --shm-size=1g \
    -e CCACHE_DIR=/ccache \
    -e CCACHE_MAXSIZE=30G \
    -e CCACHE_COMPRESS=1 \
    -e CCACHE_COMPRESSLEVEL=1 \
    -e CCACHE_NOHASHDIR=1 \
    -e CCACHE_BASEDIR=/src \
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

run_with_optional_swap() {
  if [ "${SWAP_ENABLED}" != "1" ] || [ ! -x "${SWAP_SCRIPT}" ]; then
    "$@"
    return $?
  fi

  if [ "$(id -u)" -ne 0 ] && [ "${SWAP_DRY_RUN}" -ne 1 ]; then
    echo "[fast_build] WARN: non-root user cannot manage host swap automatically; continuing without swap (run 'sudo ./scripts/build_swap.sh create' beforehand or pass --no-swap to silence)." >&2
    "$@"
    return $?
  fi

  local swap_args=(run --preserve-preexisting)
  if [ -n "${SWAP_CONFIG}" ] && [ -f "${SWAP_CONFIG}" ]; then
    swap_args+=(--config "${SWAP_CONFIG}")
  fi
  if [ "${#SWAP_CLI_ARGS[@]}" -gt 0 ]; then
    swap_args+=("${SWAP_CLI_ARGS[@]}")
  fi

  "${SWAP_SCRIPT}" "${swap_args[@]}" -- "$@"
}

run_in_env() {
  local eff_mode="$1"
  shift
  if [ "$eff_mode" = "native" ]; then
    export CCACHE_DIR
    export CCACHE_MAXSIZE=30G
    export CCACHE_COMPRESS=1
    export CCACHE_NOHASHDIR=1
    export CCACHE_BASEDIR="${REPO_ROOT}"
    export CCACHE_SLOPPINESS=pch_defines,time_macros,include_file_ctime,include_file_mtime
    export OSSFS_DEPS_CACHE_DIR="$DEPS_CACHE_DIR"
    bash -c "$*"
  else
    ensure_container
    docker exec -i "$CONTAINER_NAME" bash -c "$*"
  fi
}

run_in_env_with_swap() {
  local eff_mode="$1"
  shift
  if [ "$eff_mode" = "native" ]; then
    export CCACHE_DIR
    export CCACHE_MAXSIZE=30G
    export CCACHE_COMPRESS=1
    export CCACHE_NOHASHDIR=1
    export CCACHE_BASEDIR="${REPO_ROOT}"
    export CCACHE_SLOPPINESS=pch_defines,time_macros,include_file_ctime,include_file_mtime
    export OSSFS_DEPS_CACHE_DIR="$DEPS_CACHE_DIR"
    run_with_optional_swap bash -c "$*"
  else
    if [ "${SWAP_DRY_RUN}" -ne 1 ]; then
      ensure_container
    fi
    run_with_optional_swap docker exec -i "$CONTAINER_NAME" bash -c "$*"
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

seed_prebuilt_cache() {
  mkdir -p "${PREBUILT_DIR}" "${DEPS_CACHE_DIR}"
  local candidates=()
  if [ -n "${SEED_FROM_PROFILE}" ]; then
    candidates+=("${BUILD_ROOT}/${SEED_FROM_PROFILE}")
  fi
  for p in release fast-dev ultra-fast; do
    local cand="${BUILD_ROOT}/${p}"
    if [ -d "$cand" ] && [[ " ${candidates[*]} " != *" ${cand} "* ]]; then
      candidates+=("$cand")
    fi
  done

  if [ "${#candidates[@]}" -eq 0 ]; then
    echo "ERROR: no existing build directories found under ${BUILD_ROOT}" >&2
    exit 1
  fi

  local seeded=()
  local d

  # 1. openssl
  for d in "${candidates[@]}"; do
    if [ -f "${d}/openssl-build/lib/libssl.a" ] && [ -f "${d}/openssl-build/lib/libcrypto.a" ] && [ -d "${d}/openssl-build/include/openssl" ]; then
      rm -rf "${PREBUILT_DIR}/openssl"
      mkdir -p "${PREBUILT_DIR}/openssl/include" "${PREBUILT_DIR}/openssl/lib"
      cp -a "${d}/openssl-build/include/openssl" "${PREBUILT_DIR}/openssl/include/"
      cp -a "${d}/openssl-build/lib/libssl.a" "${d}/openssl-build/lib/libcrypto.a" "${PREBUILT_DIR}/openssl/lib/"
      seeded+=("openssl(${d##*/})")
      break
    fi
  done

  # 2. gflags
  for d in "${candidates[@]}"; do
    if [ -f "${d}/gflags-prefix/src/gflags-build/lib/libgflags.a" ] && [ -d "${d}/gflags-prefix/src/gflags-build/include/gflags" ]; then
      rm -rf "${PREBUILT_DIR}/gflags"
      mkdir -p "${PREBUILT_DIR}/gflags/include" "${PREBUILT_DIR}/gflags/lib"
      cp -a "${d}/gflags-prefix/src/gflags-build/include/gflags" "${PREBUILT_DIR}/gflags/include/"
      cp -a "${d}/gflags-prefix/src/gflags-build/lib/libgflags.a" "${PREBUILT_DIR}/gflags/lib/"
      seeded+=("gflags(${d##*/})")
      break
    fi
  done

  # 3. aio
  for d in "${candidates[@]}"; do
    if [ -f "${d}/aio-build/lib/libaio.a" ] && [ -f "${d}/aio-build/include/libaio.h" ]; then
      rm -rf "${PREBUILT_DIR}/aio"
      mkdir -p "${PREBUILT_DIR}/aio/include" "${PREBUILT_DIR}/aio/lib"
      cp -a "${d}/aio-build/include/libaio.h" "${PREBUILT_DIR}/aio/include/"
      cp -a "${d}/aio-build/lib/libaio.a" "${PREBUILT_DIR}/aio/lib/"
      seeded+=("aio(${d##*/})")
      break
    fi
  done

  # 4. cityhash
  for d in "${candidates[@]}"; do
    if [ -f "${d}/cityhash-build/lib/libcityhash.a" ] && [ -f "${d}/cityhash-build/include/city.h" ]; then
      rm -rf "${PREBUILT_DIR}/cityhash"
      mkdir -p "${PREBUILT_DIR}/cityhash/include" "${PREBUILT_DIR}/cityhash/lib"
      cp -a "${d}/cityhash-build/include/"* "${PREBUILT_DIR}/cityhash/include/"
      cp -a "${d}/cityhash-build/lib/libcityhash.a" "${PREBUILT_DIR}/cityhash/lib/"
      seeded+=("cityhash(${d##*/})")
      break
    fi
  done

  # 5. googletest
  for d in "${candidates[@]}"; do
    local gt_bld="${d}/googletest-prefix/src/googletest-build"
    local gt_src="${d}/googletest-prefix/src/googletest"
    if [ -f "${gt_bld}/lib/libgtest.a" ] && [ -f "${gt_bld}/lib/libgmock.a" ] \
       && [ -d "${gt_src}/googletest/include/gtest" ] && [ -d "${gt_src}/googlemock/include/gmock" ]; then
      rm -rf "${PREBUILT_DIR}/googletest"
      mkdir -p "${PREBUILT_DIR}/googletest/include" "${PREBUILT_DIR}/googletest/lib"
      cp -a "${gt_src}/googletest/include/gtest" "${PREBUILT_DIR}/googletest/include/"
      cp -a "${gt_src}/googlemock/include/gmock" "${PREBUILT_DIR}/googletest/include/"
      cp -a "${gt_bld}/lib/libgtest.a" "${gt_bld}/lib/libgmock.a" "${PREBUILT_DIR}/googletest/lib/"
      seeded+=("googletest(${d##*/})")
      break
    fi
  done

  # 6. PhotonLibOS
  local photon_ref
  photon_ref="$(sed -n 's/^set(PHOTONLIBOS_REF[[:space:]]\+\([^[:space:]]\+\).*/\1/p' "${REPO_ROOT}/dependencies/CMakeLists.txt" | head -n1)"
  photon_ref="${photon_ref:-v0.10.0}"
  local align_patch="${REPO_ROOT}/dependencies/patches/photon_http_server_align.patch"
  for d in "${candidates[@]}"; do
    local ph_bld="${d}/PhotonLibOS-${photon_ref}-build"
    local ph_src="${d}/PhotonLibOS-prefix/src/PhotonLibOS"
    if [ -f "${ph_bld}/output/libphoton.a" ] && [ -f "${ph_bld}/include/photon/photon.h" ] && [ -f "${ph_src}/ecosystem/oss.cpp" ]; then
      rm -rf "${PREBUILT_DIR}/photon"
      mkdir -p "${PREBUILT_DIR}/photon/lib"
      cp -a "${ph_bld}/include" "${PREBUILT_DIR}/photon/include"
      cp -a "${ph_bld}/output/libphoton.a" "${PREBUILT_DIR}/photon/lib/libphoton.a"
      cp -a "${ph_src}" "${PREBUILT_DIR}/photon/src"
      printf '%s\n' "${photon_ref}" > "${PREBUILT_DIR}/photon/version.txt"
      if [ -f "${align_patch}" ]; then
        sha256sum "${align_patch}" | awk '{print $1}' > "${PREBUILT_DIR}/photon/http_align_patch.sha256"
      fi
      seeded+=("photon:${photon_ref}(${d##*/})")
      break
    fi
  done

  # 7. liburing-install & libfuse-master (co-locate liburing.so* into libfuse-master/lib for $ORIGIN RUNPATH)
  for d in "${candidates[@]}"; do
    if [ -d "${d}/liburing-install/lib" ] && ls "${d}/liburing-install/lib"/liburing.so* >/dev/null 2>&1; then
      rm -rf "${PREBUILT_DIR}/liburing-install"
      cp -a "${d}/liburing-install" "${PREBUILT_DIR}/liburing-install"
      seeded+=("liburing(${d##*/})")
      break
    fi
  done

  for d in "${candidates[@]}"; do
    if [ -f "${d}/libfuse-master/include/fuse3/fuse_lowlevel.h" ] && ls "${d}/libfuse-master/lib"/libfuse3.so* >/dev/null 2>&1; then
      rm -rf "${PREBUILT_DIR}/libfuse-master"
      cp -a "${d}/libfuse-master" "${PREBUILT_DIR}/libfuse-master"
      seeded+=("libfuse(${d##*/})")
      break
    fi
  done

  if [ -d "${PREBUILT_DIR}/libfuse-master/lib" ] && [ -d "${PREBUILT_DIR}/liburing-install/lib" ]; then
    cp -a "${PREBUILT_DIR}/liburing-install/lib"/liburing.so* "${PREBUILT_DIR}/libfuse-master/lib/" 2>/dev/null || true
  fi

  # Write ABI stamp using the actual compiler recorded in the seeded build's
  # CMakeCache.txt (falling back to host g++) so CMake accurately validates ABI.
  local host_arch cxx_bin cxx_major
  host_arch="$(uname -m)"
  cxx_bin=""
  for d in "${candidates[@]}"; do
    if [ -f "${d}/CMakeCache.txt" ]; then
      cxx_bin="$(sed -n 's/^CMAKE_CXX_COMPILER:FILEPATH=//p' "${d}/CMakeCache.txt" | head -n1)"
      if [ -n "${cxx_bin}" ] && [ -x "${cxx_bin}" ]; then
        break
      fi
      cxx_bin=""
    fi
  done
  if [ -n "${cxx_bin}" ]; then
    cxx_major="$("${cxx_bin}" -dumpversion 2>/dev/null | cut -d. -f1 || true)"
  else
    cxx_major="$(g++ -dumpversion 2>/dev/null | cut -d. -f1 || true)"
  fi
  {
    printf 'arch=%s\n' "${host_arch}"
    if [ -n "${cxx_major}" ]; then
      printf 'cxx_major=%s\n' "${cxx_major}"
    fi
    printf 'seeded_at=%s\n' "$(date -Is)"
  } > "${PREBUILT_DIR}/.abi_stamp"

  echo "[fast_build] Seeded prebuilt cache in ${PREBUILT_DIR}:"
  if [ "${#seeded[@]}" -gt 0 ]; then
    printf '  - %s\n' "${seeded[@]}"
  else
    echo "  (nothing found to seed from: ${candidates[*]})"
  fi
  du -sh "${PREBUILT_DIR}"/* 2>/dev/null || true
}

# Parse global leading flags (optional) before or after subcommand.
SUBCMD="${1:-help}"
if [ $# -gt 0 ]; then shift; fi

if [ "$SUBCMD" = "swap" ]; then
  if [ ! -x "${SWAP_SCRIPT}" ]; then
    echo "ERROR: swap helper not found or not executable: ${SWAP_SCRIPT}" >&2
    exit 1
  fi
  exec "${SWAP_SCRIPT}" "$@"
fi

if [ "$SUBCMD" = "deploy" ]; then
  if [ ! -x "${DEPLOY_SCRIPT}" ]; then
    echo "ERROR: deploy helper not found or not executable: ${DEPLOY_SCRIPT}" >&2
    exit 1
  fi
  exec "${DEPLOY_SCRIPT}" "$@"
fi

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
    --prebuilt) USE_PREBUILT=1 ;;
    --no-prebuilt) USE_PREBUILT=0 ;;
    --compact-debug) COMPACT_DEBUG="ON" ;;
    --full-debug) COMPACT_DEBUG="OFF" ;;
    --glibc236) GLIBC_COMPAT_236="ON" ;;
    --no-glibc236) GLIBC_COMPAT_236="OFF" ;;
    --from-profile)
      shift
      SEED_FROM_PROFILE="${1:?--from-profile requires a profile name}"
      ;;
    --swap) SWAP_ENABLED=1 ;;
    --no-swap) SWAP_ENABLED=0 ;;
    --swap-config)
      shift
      SWAP_CONFIG="${1:?--swap-config requires a file path}"
      ;;
    --swap-backend)
      shift
      SWAP_CLI_ARGS+=(--backend "${1:?--swap-backend requires hybrid|zram|file}")
      ;;
    --zram-size)
      shift
      SWAP_CLI_ARGS+=(--zram-size "${1:?--zram-size requires a size, percentage, or auto}")
      ;;
    --zram-algo)
      shift
      SWAP_CLI_ARGS+=(--zram-algo "${1:?--zram-algo requires an algorithm name}")
      ;;
    --zram-priority)
      shift
      SWAP_CLI_ARGS+=(--zram-priority "${1:?--zram-priority requires an integer}")
      ;;
    --zram-device)
      shift
      SWAP_CLI_ARGS+=(--zram-device "${1:?--zram-device requires auto or /dev/zramN}")
      ;;
    --swap-size)
      shift
      SWAP_CLI_ARGS+=(--size "${1:?--swap-size requires a size}")
      ;;
    --swap-path)
      shift
      SWAP_CLI_ARGS+=(--path "${1:?--swap-path requires a path}")
      ;;
    --swap-priority)
      shift
      SWAP_CLI_ARGS+=(--priority "${1:?--swap-priority requires an integer}")
      ;;
    --swap-ttl)
      shift
      SWAP_CLI_ARGS+=(--ttl "${1:?--swap-ttl requires a duration}")
      ;;
    --swap-swappiness)
      shift
      SWAP_CLI_ARGS+=(--swappiness "${1:?--swap-swappiness requires a value}")
      ;;
    --swap-auto-release)
      SWAP_CLI_ARGS+=(--auto-release)
      ;;
    --swap-persistent)
      SWAP_CLI_ARGS+=(--persistent)
      ;;
    --swap-keep)
      SWAP_CLI_ARGS+=(--keep)
      ;;
    --swap-force)
      SWAP_CLI_ARGS+=(--force)
      ;;
    --swap-dry-run)
      SWAP_DRY_RUN=1
      SWAP_CLI_ARGS+=(--dry-run)
      ;;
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

if [ "$SUBCMD" = "seed-prebuilt" ]; then
  seed_prebuilt_cache
  exit 0
fi

EFF_MODE="$(detect_mode)"
BDIR="$(build_dir_for "$EFF_MODE" "$PROFILE")"
SDIR="$(src_dir_for "$EFF_MODE")"

case "$SUBCMD" in
  configure)
    EFF_COMPACT_DEBUG="$COMPACT_DEBUG"
    if [ "$EFF_COMPACT_DEBUG" = "auto" ]; then
      if [ "$PROFILE" = "release" ]; then
        EFF_COMPACT_DEBUG="ON"
      else
        EFF_COMPACT_DEBUG="OFF"
      fi
    fi

    CMAKE_FLAGS=(
      -G Ninja
      -DENABLE_TESTING=ON
      -DENABLE_CCACHE=ON
      -DOSSFS_LINKER=auto
      -DENABLE_PCH="${ENABLE_PCH}"
      -DOSSFS_COMPACT_DEBUG="${EFF_COMPACT_DEBUG}"
      -DOSSFS_GLIBC_COMPAT_236="${GLIBC_COMPAT_236}"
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
      if [ "$USE_PREBUILT" = "1" ] && [ -d "$PREBUILT_DIR" ]; then
        CMAKE_FLAGS+=(-DOSSFS_PREBUILT_DEPS_DIR=/prebuilt)
      else
        CMAKE_FLAGS+=(-DOSSFS_PREBUILT_DEPS_DIR="")
      fi
    else
      CMAKE_FLAGS+=(-DOSSFS_DEPS_CACHE_DIR="${DEPS_CACHE_DIR}")
      if [ "$USE_PREBUILT" = "1" ] && [ -d "$PREBUILT_DIR" ]; then
        CMAKE_FLAGS+=(-DOSSFS_PREBUILT_DEPS_DIR="${PREBUILT_DIR}")
      else
        CMAKE_FLAGS+=(-DOSSFS_PREBUILT_DEPS_DIR="")
      fi
      # Match prebuilt archive compiler major version (e.g. gcc-13/g++-13 on
      # Debian 13 where default g++ is 14) unless caller explicitly set CC/CXX
      # or passed -DCMAKE_CXX_COMPILER=... in extra args.
      if [ -z "${CC:-}" ] && [ -z "${CXX:-}" ] && [[ " ${ARGS[*]:-} " != *"CMAKE_CXX_COMPILER"* ]]; then
        WANT_GCC_MAJOR=""
        if [ "$USE_PREBUILT" = "1" ] && [ -f "${PREBUILT_DIR}/.abi_stamp" ]; then
          WANT_GCC_MAJOR="$(sed -n 's/^cxx_major=//p' "${PREBUILT_DIR}/.abi_stamp" | head -n1 || true)"
        fi
        if [ -n "${WANT_GCC_MAJOR}" ] && command -v "gcc-${WANT_GCC_MAJOR}" >/dev/null 2>&1 && command -v "g++-${WANT_GCC_MAJOR}" >/dev/null 2>&1; then
          CMAKE_FLAGS+=(
            "-DCMAKE_C_COMPILER=$(command -v "gcc-${WANT_GCC_MAJOR}")"
            "-DCMAKE_CXX_COMPILER=$(command -v "g++-${WANT_GCC_MAJOR}")"
          )
        fi
      fi
    fi

    echo "[fast_build] mode=${EFF_MODE} profile=${PROFILE} jobs=${BUILD_JOBS} ram=${MEM_MIB}MiB shards=${TEST_SHARDS} pch=${ENABLE_PCH} compact_debug=${EFF_COMPACT_DEBUG} glibc236=${GLIBC_COMPAT_236} prebuilt=${USE_PREBUILT} bdir=${BDIR}"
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
      matched=""
      if [ "$EFF_MODE" = "native" ] && [ -f "${BDIR}/build.ninja" ]; then
        matched="$(grep -oE "CMakeFiles/[^[:space:]:]+\\.dir/${rel}\\.o" "${BDIR}/build.ninja" | head -n1 || true)"
      fi
      if [ -n "$matched" ]; then
        TARGETS+=("$matched")
      else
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
      fi
    done
    echo "[fast_build] L1 single-TU compile (${EFF_MODE}/${PROFILE}, -j${BUILD_JOBS}, swap=${SWAP_ENABLED}): ${TARGETS[*]}"
    run_in_env_with_swap "$EFF_MODE" "set -e; cd '${BDIR}'; ninja -j${BUILD_JOBS} ${TARGETS[*]}"
    ;;

  build)
    if [ "${#ARGS[@]}" -eq 0 ]; then
      ARGS=(ossfs2 ossfs2-test curl_dns_probe)
    fi
    echo "[fast_build] Building (${EFF_MODE}/${PROFILE}, -j${BUILD_JOBS}, ram=${MEM_MIB}MiB, swap=${SWAP_ENABLED}): ${ARGS[*]}"
    run_in_env_with_swap "$EFF_MODE" "set -e; cd '${BDIR}'; ninja -j${BUILD_JOBS} ${ARGS[*]}"
    ;;

  test-clouddrive)
    FILTER="${ARGS[0]:-}"
    echo "[fast_build] Building & running modular CloudDrive tests (${EFF_MODE}/${PROFILE}, -j${BUILD_JOBS}, swap=${SWAP_ENABLED})"
    if [ -n "$FILTER" ]; then
      run_in_env_with_swap "$EFF_MODE" "set -e; cd '${BDIR}'; ninja -j${BUILD_JOBS} ossfs2-test-clouddrive && ./ossfs2-test-clouddrive --config_file=/dev/null --gtest_brief=1 --gtest_filter='${FILTER}'"
    else
      run_in_env_with_swap "$EFF_MODE" "set -e; cd '${BDIR}'; ninja -j${BUILD_JOBS} ossfs2-test-clouddrive && ./ossfs2-test-clouddrive --config_file=/dev/null --gtest_brief=1"
    fi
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
print(f'[fast_build] Total .o TUs in {bdir}: {tus}')
for h, c in counts.most_common(top_n):
    print(f'  {c:3d} TUs <- {h}')
PY"
    ;;

  test)
    if [ "${#ARGS[@]}" -gt 0 ]; then
      FILTER="${ARGS[0]}"
      echo "[fast_build] L2 targeted GTest (${EFF_MODE}/${PROFILE}, swap=${SWAP_ENABLED}): --gtest_filter=${FILTER}"
      run_in_env_with_swap "$EFF_MODE" "set -e; cd '${BDIR}'; cfg=''; [ -r /etc/ossfs2-gtest.conf ] || cfg='--config_file=/dev/null'; ./ossfs2-test \${cfg} --gtest_brief=1 --gtest_filter='${FILTER}'"
    else
      echo "[fast_build] L3 parallel sharded CTest (${EFF_MODE}/${PROFILE}, -j${TEST_SHARDS}, swap=${SWAP_ENABLED})"
      run_in_env_with_swap "$EFF_MODE" "set -e; cd '${BDIR}'; ctest --output-on-failure -j${TEST_SHARDS}"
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
    echo "[fast_build] Stopped container '${CONTAINER_NAME}'."
    ;;

  *)
    usage
    exit 0
    ;;
esac

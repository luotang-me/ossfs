#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${SCRIPT_DIR}/bin"

TARGETS=(
  fiemap_example
  io_uring_example
  mem_addr_translation_example
  shm_ring_demo
  zero_copy_io_demo
  direct_io_compare_demo
)

USE_CMAKE=0
USE_ASAN=0
ACTION="all"

usage() {
  cat <<EOF
Usage: $0 [ACTION] [OPTIONS]

Actions:
  all             Build all 6 experiment demos into ./bin/ (default)
  <target_name>   Build a single demo (e.g. io_uring_example, shm_ring_demo)
  run-all         Build all demos and run a full smoke showcase
  clean           Remove ./bin/ and ./build/

Options:
  --cmake         Build via CMake instead of direct g++
  --asan          Enable -fsanitize=address,undefined
  -h, --help      Show this help

Available targets:
  ${TARGETS[*]}
EOF
}

for arg in "$@"; do
  case "$arg" in
    -h|--help) usage; exit 0 ;;
    --cmake) USE_CMAKE=1 ;;
    --asan) USE_ASAN=1 ;;
    all|run-all|clean) ACTION="$arg" ;;
    *) ACTION="$arg" ;;
  esac
done

if [[ "$ACTION" == "clean" ]]; then
  rm -rf "${OUT_DIR}" "${SCRIPT_DIR}/build"
  echo "Cleaned ${OUT_DIR} and ${SCRIPT_DIR}/build"
  exit 0
fi

build_one_gpp() {
  local name="$1"
  local src="${SCRIPT_DIR}/${name}.cpp"
  if [[ ! -f "$src" ]]; then
    echo "Source file not found: $src" >&2
    return 1
  fi
  mkdir -p "${OUT_DIR}"
  local extra_flags=(-O2 -std=c++17 -Wall -Wextra -Werror -pthread)
  if [[ "$USE_ASAN" -eq 1 ]]; then
    extra_flags+=(-g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
  fi
  if [[ "$name" == "shm_ring_demo" ]]; then
    case "$(uname -m)" in
      x86_64|amd64) extra_flags+=(-msse4.2) ;;
      aarch64|arm64) extra_flags+=(-march=armv8-a+crc) ;;
    esac
  fi
  g++ "${extra_flags[@]}" "$src" -o "${OUT_DIR}/${name}" -lrt
  echo "[built] ${OUT_DIR}/${name}"
}

build_via_cmake() {
  local bdir="${SCRIPT_DIR}/build"
  local cmake_args=(-S "${SCRIPT_DIR}" -B "${bdir}" -DCMAKE_RUNTIME_OUTPUT_DIRECTORY="${OUT_DIR}")
  if [[ "$USE_ASAN" -eq 1 ]]; then
    cmake_args+=(-DCMAKE_CXX_FLAGS="-g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all")
  fi
  cmake "${cmake_args[@]}"
  if [[ "$ACTION" == "all" || "$ACTION" == "run-all" ]]; then
    cmake --build "${bdir}" -j"$(nproc)"
  else
    cmake --build "${bdir}" --target "$ACTION" -j"$(nproc)"
  fi
}

if [[ "$USE_CMAKE" -eq 1 ]]; then
  build_via_cmake
else
  if [[ "$ACTION" == "all" || "$ACTION" == "run-all" ]]; then
    for t in "${TARGETS[@]}"; do
      build_one_gpp "$t"
    done
  else
    build_one_gpp "$ACTION"
  fi
fi

if [[ "$ACTION" == "run-all" ]]; then
  echo ""
  echo "==================== 1. fiemap_example ===================="
  "${OUT_DIR}/fiemap_example" --demo --size-mb=4 --bench=200

  echo ""
  echo "==================== 2. io_uring_example ===================="
  "${OUT_DIR}/io_uring_example" --mode=all --size-mb=8 --bs=4096 --qd=16 --ops=512

  echo ""
  echo "==================== 3. mem_addr_translation_example ===================="
  "${OUT_DIR}/mem_addr_translation_example" --mode=all --size-kb=64 --max-rows=4

  echo ""
  echo "==================== 4. shm_ring_demo ===================="
  "${OUT_DIR}/shm_ring_demo" --msgs=10000 --payload=4096 --crc-bench-mb=16

  echo ""
  echo "==================== 5. zero_copy_io_demo ===================="
  "${OUT_DIR}/zero_copy_io_demo" --size-mb=16 --bs=1048576

  echo ""
  echo "==================== 6. direct_io_compare_demo ===================="
  "${OUT_DIR}/direct_io_compare_demo" --size-mb=16 --bs=4096 --threads=2 --qd=16 --ops=512
fi

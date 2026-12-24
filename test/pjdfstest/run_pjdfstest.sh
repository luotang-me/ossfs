#!/usr/bin/env bash
# P36-4: POSIX conformance runner executing pjdfstest against a live ossfs2 mount.
#
# Usage:
#   run_pjdfstest.sh <mountpoint> [pjdfstest_dir] [subset_glob...]
#
# Examples:
#   run_pjdfstest.sh /mnt/ossfs
#   run_pjdfstest.sh /mnt/ossfs /opt/pjdfstest tests/chmod tests/unlink tests/rename
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "usage: $0 <mountpoint> [pjdfstest_dir] [subset...]" >&2
  exit 2
fi

MOUNTPOINT="$1"
PJDFSTEST_DIR="${2:-${PJDFSTEST_DIR:-/opt/pjdfstest}}"
shift 1
if [[ $# -gt 0 ]]; then
  shift 1
fi

if [[ ! -d "$MOUNTPOINT" ]]; then
  echo "ERROR: mountpoint does not exist: $MOUNTPOINT" >&2
  exit 1
fi

if [[ ! -d "$PJDFSTEST_DIR" || ! -x "$PJDFSTEST_DIR/pjdfstest" ]]; then
  echo "SKIP: pjdfstest binary not installed at $PJDFSTEST_DIR/pjdfstest" >&2
  echo "  Install with: git clone https://github.com/pjd/pjdfstest $PJDFSTEST_DIR && (cd $PJDFSTEST_DIR && autoreconf -ifs && ./configure && make pjdfstest)" >&2
  exit 0
fi

if ! command -v prove >/dev/null 2>&1; then
  echo "ERROR: perl 'prove' harness not found in PATH" >&2
  exit 1
fi

WORK_SUBDIR="$MOUNTPOINT/.pjdfstest_run_$$"
mkdir -p "$WORK_SUBDIR"
cleanup() {
  rm -rf "$WORK_SUBDIR" 2>/dev/null || true
}
trap cleanup EXIT

if [[ $# -gt 0 ]]; then
  TARGETS=()
  for sub in "$@"; do
    TARGETS+=("$PJDFSTEST_DIR/$sub")
  done
else
  # Default high-signal POSIX suites relevant to object-backed FUSE mounts.
  TARGETS=(
    "$PJDFSTEST_DIR/tests/chmod"
    "$PJDFSTEST_DIR/tests/chown"
    "$PJDFSTEST_DIR/tests/link"
    "$PJDFSTEST_DIR/tests/mkdir"
    "$PJDFSTEST_DIR/tests/open"
    "$PJDFSTEST_DIR/tests/rename"
    "$PJDFSTEST_DIR/tests/rmdir"
    "$PJDFSTEST_DIR/tests/symlink"
    "$PJDFSTEST_DIR/tests/truncate"
    "$PJDFSTEST_DIR/tests/unlink"
    "$PJDFSTEST_DIR/tests/utimensat"
  )
fi

echo "Running pjdfstest in $WORK_SUBDIR (binary=$PJDFSTEST_DIR/pjdfstest)..."
(
  cd "$WORK_SUBDIR"
  prove -r "${TARGETS[@]}"
)

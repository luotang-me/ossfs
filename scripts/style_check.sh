#!/usr/bin/env bash
# P78 (G71-P2-19): C/C++ clang-format check & format helper.
# Forces C++ language interpretation via `--assume-filename="${file}.cc"` so
# clang-format never misclassifies C++ `.h` headers as Objective-C while still
# discovering the repository `.clang-format` file from the file's directory.
#
# Usage:
#   scripts/style_check.sh [check|format] [since_commit] [clang_format_bin]
#   scripts/style_check.sh check --files <file1> [file2 ...]
set -euo pipefail

ACTION="${1:-check}"
if [ $# -gt 0 ]; then
  shift
fi

case "$ACTION" in
  check|format) ;;
  -h|--help)
    echo "Usage: scripts/style_check.sh [check|format] [since_commit] [clang_format_bin]"
    echo "       scripts/style_check.sh [check|format] --files <file1> [file2 ...]"
    exit 0
    ;;
  *)
    echo "ERROR: unknown action '${ACTION}' (expected 'check' or 'format')" >&2
    exit 2
    ;;
esac

CF_BIN="${CLANG_FORMAT_BIN:-}"
FILES=()
SINCE_COMMIT=""

if [ "${1:-}" = "--files" ]; then
  shift
  while [ $# -gt 0 ]; do
    FILES+=("$1")
    shift
  done
else
  SINCE_COMMIT="${1:-}"
  if [ $# -ge 2 ] && [ -n "$2" ]; then
    CF_BIN="$2"
  fi
fi

if [ -z "$CF_BIN" ]; then
  if command -v clang-format >/dev/null 2>&1; then
    CF_BIN="clang-format"
  else
    echo "ERROR: clang-format not found in PATH (set CLANG_FORMAT_BIN or install clang-format)" >&2
    exit 1
  fi
fi

if ! command -v "$CF_BIN" >/dev/null 2>&1; then
  echo "ERROR: clang-format binary not executable: ${CF_BIN}" >&2
  exit 1
fi

process_file() {
  local file="$1"
  local mode="$2"
  local formatted
  formatted="$(mktemp)"
  if ! "$CF_BIN" --style=file --assume-filename="${file}.cc" < "$file" > "$formatted"; then
    rm -f "$formatted"
    return 1
  fi
  local rc=0
  if [ "$mode" = "format" ]; then
    if ! cmp -s "$file" "$formatted"; then
      cp -f "$formatted" "$file"
      echo "Formatted: ${file}"
    fi
  else
    if ! diff -u "$file" "$formatted"; then
      rc=1
    fi
  fi
  rm -f "$formatted"
  return "$rc"
}

if [ "${#FILES[@]}" -eq 0 ]; then
  if [ -n "$SINCE_COMMIT" ] && git rev-parse --verify "$SINCE_COMMIT" >/dev/null 2>&1; then
    while IFS= read -r f; do
      [ -n "$f" ] && FILES+=("$f")
    done < <(git diff --name-only --diff-filter=ACM "${SINCE_COMMIT}...HEAD" -- \
      '*.c' '*.cc' '*.cpp' '*.h' '*.hpp' 2>/dev/null | grep -vE '^dependencies/' || true)
  else
    while IFS= read -r f; do
      [ -n "$f" ] && FILES+=("$f")
    done < <(git diff --name-only --diff-filter=ACM HEAD -- \
      '*.c' '*.cc' '*.cpp' '*.h' '*.hpp' 2>/dev/null | grep -vE '^dependencies/' || true)
  fi
fi

if [ "${#FILES[@]}" -eq 0 ]; then
  echo "No changed C/C++ files to ${ACTION}."
  exit 0
fi

FAILED=0
for f in "${FILES[@]}"; do
  if [ ! -f "$f" ]; then
    continue
  fi
  if ! process_file "$f" "$ACTION"; then
    echo "Style check failed: ${f}" >&2
    FAILED=1
  fi
done

if [ "$FAILED" -ne 0 ]; then
  echo "ERROR: One or more files failed clang-format style check. Run: bash scripts/style_check.sh format" >&2
  exit 1
fi
echo "Style ${ACTION} passed (${#FILES[@]} file(s))."
exit 0

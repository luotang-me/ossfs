#!/usr/bin/env bash
# P19 (P2-5): ossfs2 production sysinfo & diagnostics collector
# Collects kernel/page-size/FUSE/VDUSE/RDMA/network/cgroup/mount/UDS stats into
# a self-contained timestamped directory without modifying system state.
set -euo pipefail

OUT_DIR="${1:-/tmp/ossfs2_sysinfo_$(date +%Y%m%d_%H%M%S)}"
mkdir -p "$OUT_DIR"

echo "[1/7] Collecting kernel, CPU, page size, and memory info..."
{
  echo "=== uname ==="; uname -a
  echo "=== page_size ==="; getconf PAGESIZE
  echo "=== lscpu ==="; lscpu 2>/dev/null || true
  echo "=== meminfo ==="; head -n 30 /proc/meminfo
  echo "=== cgroup ==="; cat /proc/self/cgroup 2>/dev/null || true
} > "$OUT_DIR/host_hw.txt"

echo "[2/7] Collecting FUSE / VDUSE / RDMA kernel capabilities..."
{
  echo "=== fuse mounts ==="; mount | grep -E "fuse|virtiofs" || true
  echo "=== /dev/vduse ==="; ls -la /dev/vduse* 2>/dev/null || true
  echo "=== vdpa dev ==="; vdpa dev show 2>/dev/null || true
  echo "=== rdma link ==="; rdma link show 2>/dev/null || true
} > "$OUT_DIR/fuse_vduse_rdma.txt"

echo "[3/7] Collecting running ossfs2 processes..."
ps -ef | grep -E "ossfs2|rustfs" | grep -v grep > "$OUT_DIR/processes.txt" || true

echo "[4/7] Collecting network interfaces & socket stats..."
{
  ip -br addr 2>/dev/null || true
  ss -s 2>/dev/null || true
} > "$OUT_DIR/network.txt"

echo "[5/7] Collecting recent dmesg OOM/FUSE/VDUSE events..."
dmesg -T 2>/dev/null | grep -iE "ossfs|fuse|vduse|oom|killed process|segfault" | tail -n 200 > "$OUT_DIR/dmesg_filtered.txt" || true

echo "[6/7] Collecting live ossfs2 UDS admin snapshots & debug-bundle (if any)..."
for sock in /tmp/ossfs2*.sock /var/run/ossfs2*.sock /run/ossfs2/*.sock; do
  [ -S "$sock" ] || continue
  base="$(basename "$sock")"
  {
    echo "=== $sock: cd-mem-stats ==="
    ossfs2 admin --socket "$sock" cd-mem-stats 2>/dev/null || true
    echo "=== $sock: cd-mem-prof status ==="
    ossfs2 admin --socket "$sock" cd-mem-prof status 2>/dev/null || true
    echo "=== $sock: debug-bundle ==="
    ossfs2 admin --socket "$sock" debug-bundle 2>/dev/null || true
    echo "=== $sock: lock-list ==="
    ossfs2 admin --socket "$sock" lock-list 2>/dev/null || true
  } > "$OUT_DIR/uds_${base}.txt"
done

echo "[7/7] Collecting bounded (<=2 GiB) log archive, shm, WAL, and mount records..."
MAX_LOG_BYTES="${OSSFS2_SYSINFO_MAX_LOG_BYTES:-2147483648}"
LOG_OUT="$OUT_DIR/logs"
STATE_OUT="$OUT_DIR/state"
mkdir -p "$LOG_OUT" "$STATE_OUT"
copied_bytes=0
while IFS= read -r lfile; do
  [ -f "$lfile" ] || continue
  fsize="$(stat -c %s "$lfile" 2>/dev/null || echo 0)"
  if [ $((copied_bytes + fsize)) -le "$MAX_LOG_BYTES" ]; then
    cp -p "$lfile" "$LOG_OUT/$(basename "$lfile").${copied_bytes}" 2>/dev/null || true
    copied_bytes=$((copied_bytes + fsize))
  else
    rem=$((MAX_LOG_BYTES - copied_bytes))
    if [ "$rem" -gt 4096 ]; then
      tail -c "$rem" "$lfile" > "$LOG_OUT/$(basename "$lfile").tail" 2>/dev/null || true
      copied_bytes=$((copied_bytes + rem))
    fi
    break
  fi
done < <(find /var/log/ossfs2 /tmp -maxdepth 2 -type f -name 'ossfs2*.log*' -printf '%T@ %p\n' 2>/dev/null | sort -rn | awk '{$1=""; sub(/^ /,""); print}')
{
  echo "=== /dev/shm/ossfs* ==="
  ls -la /dev/shm/ossfs* 2>/dev/null || true
  echo "=== mount_records ==="
  ls -la /tmp/ossfs2_mounts/*.json /tmp/ossfs2_mounts_*/*.json 2>/dev/null || true
} > "$STATE_OUT/shm_and_mounts.txt"
for mf in /tmp/ossfs2_mounts/*.json /tmp/ossfs2_mounts_*/*.json /tmp/ossfs2_fdstore/*.wal /tmp/ossfs2_fdstore/*.json; do
  [ -f "$mf" ] || continue
  cp -p "$mf" "$STATE_OUT/" 2>/dev/null || true
done

echo "Done! Diagnostics saved to: $OUT_DIR (logs_collected_bytes=$copied_bytes)"

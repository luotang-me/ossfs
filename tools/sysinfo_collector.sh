#!/usr/bin/env bash
# P19 (P2-5): ossfs2 production sysinfo & diagnostics collector
# Collects kernel/page-size/FUSE/VDUSE/RDMA/network/cgroup/mount/UDS stats into
# a self-contained timestamped directory without modifying system state.
set -euo pipefail

OUT_DIR="${1:-/tmp/ossfs2_sysinfo_$(date +%Y%m%d_%H%M%S)}"
mkdir -p "$OUT_DIR"

echo "[1/6] Collecting kernel, CPU, page size, and memory info..."
{
  echo "=== uname ==="; uname -a
  echo "=== page_size ==="; getconf PAGESIZE
  echo "=== lscpu ==="; lscpu 2>/dev/null || true
  echo "=== meminfo ==="; head -n 30 /proc/meminfo
  echo "=== cgroup ==="; cat /proc/self/cgroup 2>/dev/null || true
} > "$OUT_DIR/host_hw.txt"

echo "[2/6] Collecting FUSE / VDUSE / RDMA kernel capabilities..."
{
  echo "=== fuse mounts ==="; mount | grep -E "fuse|virtiofs" || true
  echo "=== /dev/vduse ==="; ls -la /dev/vduse* 2>/dev/null || true
  echo "=== vdpa dev ==="; vdpa dev show 2>/dev/null || true
  echo "=== rdma link ==="; rdma link show 2>/dev/null || true
} > "$OUT_DIR/fuse_vduse_rdma.txt"

echo "[3/6] Collecting running ossfs2 processes..."
ps -ef | grep -E "ossfs2|rustfs" | grep -v grep > "$OUT_DIR/processes.txt" || true

echo "[4/6] Collecting network interfaces & socket stats..."
{
  ip -br addr 2>/dev/null || true
  ss -s 2>/dev/null || true
} > "$OUT_DIR/network.txt"

echo "[5/6] Collecting recent dmesg OOM/FUSE/VDUSE events..."
dmesg -T 2>/dev/null | grep -iE "ossfs|fuse|vduse|oom|killed process|segfault" | tail -n 200 > "$OUT_DIR/dmesg_filtered.txt" || true

echo "[6/6] Collecting live ossfs2 UDS admin snapshots (if any)..."
for sock in /tmp/ossfs2*.sock /var/run/ossfs2*.sock; do
  [ -S "$sock" ] || continue
  base="$(basename "$sock")"
  {
    echo "=== $sock: cd-stats ==="
    ossfs2 cd-admin --socket "$sock" cd-stats 2>/dev/null || true
    echo "=== $sock: cd-mem-prof status ==="
    ossfs2 cd-admin --socket "$sock" cd-mem-prof status 2>/dev/null || true
  } > "$OUT_DIR/uds_${base}.txt"
done

echo "Done! Diagnostics saved to: $OUT_DIR"

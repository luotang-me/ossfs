#!/usr/bin/env bash
# P19 (P2-5) + P31 (P2-2): ossfs2 production sysinfo & diagnostics collector.
# Collects kernel/page-size/FUSE/VDUSE/RDMA/network/cgroup/mount/UDS/per-TID
# kernel stacks/lsof/df-i/file-nr/vmstat/iostat/journalctl into a self-contained
# timestamped directory with a 10 GiB free-space guard before copying logs.
set -euo pipefail

OUT_DIR="${1:-/tmp/ossfs2_sysinfo_$(date +%Y%m%d_%H%M%S)}"
MIN_FREE_BYTES="${OSSFS2_SYSINFO_MIN_FREE_BYTES:-10737418240}"  # 10 GiB guard
MAX_LOG_BYTES="${OSSFS2_SYSINFO_MAX_LOG_BYTES:-2147483648}"     # 2 GiB cap
mkdir -p "$OUT_DIR"

echo "[1/9] Collecting kernel, CPU, page size, limits, and memory info..."
{
  echo "=== uname ==="; uname -a
  echo "=== page_size ==="; getconf PAGESIZE
  echo "=== lscpu ==="; lscpu 2>/dev/null || true
  echo "=== meminfo ==="; head -n 40 /proc/meminfo
  echo "=== cgroup ==="; cat /proc/self/cgroup 2>/dev/null || true
  echo "=== ulimit -a ==="; ulimit -a 2>/dev/null || true
  echo "=== file-nr ==="; cat /proc/sys/fs/file-nr 2>/dev/null || true
  echo "=== df -h ==="; df -h 2>/dev/null || true
  echo "=== df -i ==="; df -i 2>/dev/null || true
} > "$OUT_DIR/host_hw.txt"

echo "[2/9] Collecting vmstat / iostat / kernel FUSE-VDUSE-RDMA capabilities..."
{
  echo "=== vmstat ==="; vmstat 1 2 2>/dev/null || true
  echo "=== iostat ==="; iostat -xz 1 2 2>/dev/null || true
  echo "=== fuse mounts ==="; mount | grep -E "fuse|virtiofs" || true
  echo "=== /sys/fs/fuse/connections ==="
  for cdir in /sys/fs/fuse/connections/*; do
    [ -d "$cdir" ] || continue
    echo "conn $(basename "$cdir"): waiting=$(cat "$cdir/waiting" 2>/dev/null || echo ?) max_bg=$(cat "$cdir/max_background" 2>/dev/null || echo ?)"
  done
  echo "=== coredumps ==="
  ls -lh /var/lib/systemd/coredump/*ossfs* /var/crash/*ossfs* /tmp/core*ossfs* 2>/dev/null | head -n 40 || true
  echo "=== /dev/vduse ==="; ls -la /dev/vduse* /dev/hpvs_vduse* 2>/dev/null || true
  echo "=== vdpa dev ==="; vdpa dev show 2>/dev/null || true
  echo "=== rdma link ==="; rdma link show 2>/dev/null || true
} > "$OUT_DIR/fuse_vduse_rdma.txt"

echo "[3/9] Collecting running ossfs2 processes & per-TID kernel stacks..."
ps -ef | grep -E "ossfs2|rustfs" | grep -v grep > "$OUT_DIR/processes.txt" || true
STACK_DIR="$OUT_DIR/proc_stacks"
mkdir -p "$STACK_DIR"
for pid in $(pgrep -x ossfs2 2>/dev/null || true); do
  {
    echo "=== PID $pid cmdline ==="
    tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true
    echo ""
    echo "=== PID $pid status ==="
    cat "/proc/$pid/status" 2>/dev/null || true
    echo "=== PID $pid limits ==="
    cat "/proc/$pid/limits" 2>/dev/null || true
    echo "=== PID $pid per-TID kernel stacks ==="
    for tid_dir in /proc/"$pid"/task/*; do
      [ -d "$tid_dir" ] || continue
      tid="$(basename "$tid_dir")"
      comm="$(cat "$tid_dir/comm" 2>/dev/null || echo unknown)"
      state="$(grep -m1 '^State:' "$tid_dir/status" 2>/dev/null || echo '')"
      echo "--- TID $tid ($comm) $state ---"
      cat "$tid_dir/stack" 2>/dev/null || echo "(unavailable)"
    done
  } > "$STACK_DIR/pid_${pid}.txt" 2>/dev/null || true
  if command -v lsof >/dev/null 2>&1; then
    timeout 5s lsof -nP -p "$pid" 2>/dev/null | head -n 500 > "$STACK_DIR/lsof_${pid}.txt" || true
  fi
done

echo "[4/9] Collecting network interfaces & socket stats..."
{
  ip -br addr 2>/dev/null || true
  ss -s 2>/dev/null || true
} > "$OUT_DIR/network.txt"

echo "[5/9] Collecting recent dmesg OOM/FUSE/VDUSE events..."
dmesg -T 2>/dev/null | grep -iE "ossfs|fuse|vduse|oom|killed process|segfault" | tail -n 200 > "$OUT_DIR/dmesg_filtered.txt" || true

echo "[6/9] Collecting systemd journalctl for ossfs2 units..."
if command -v journalctl >/dev/null 2>&1; then
  timeout 5s journalctl -u 'ossfs2*' --no-pager -n 200 > "$OUT_DIR/journalctl_ossfs2.txt" 2>/dev/null || true
fi

echo "[7/9] Scanning cross-mount-namespace FUSE leftovers..."
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -x "$SCRIPT_DIR/force_umount.py" ] && command -v python3 >/dev/null 2>&1; then
  python3 "$SCRIPT_DIR/force_umount.py" --scan-namespaces --json > "$OUT_DIR/mount_namespaces.json" 2>/dev/null || true
fi

echo "[8/9] Collecting live ossfs2 UDS admin snapshots & debug-bundle (if any)..."
for sock in /tmp/ossfs2*.sock /var/run/ossfs2*.sock /run/ossfs2/*.sock; do
  [ -S "$sock" ] || continue
  base="$(basename "$sock")"
  # P33-21: Skip smooth-upgrade SCM_RIGHTS handoff sockets.
  case "$base" in
    *upgrade*) continue ;;
  esac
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

echo "[9/9] Collecting bounded logs with free-space guard (min_free=${MIN_FREE_BYTES}B)..."
LOG_OUT="$OUT_DIR/logs"
STATE_OUT="$OUT_DIR/state"
mkdir -p "$LOG_OUT" "$STATE_OUT"
copied_bytes=0
avail_bytes="$(df -PB1 "$OUT_DIR" 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)"
if [ "${avail_bytes:-0}" -lt "$MIN_FREE_BYTES" ]; then
  echo "SKIP log copy: available space ${avail_bytes}B < guard ${MIN_FREE_BYTES}B" > "$LOG_OUT/SKIPPED_LOW_SPACE.txt"
else
  LOG_SEARCH_DIRS=("/var/log/ossfs2" "/tmp")
  # P55 (P1-40): Dynamically discover --log_dir paths from running ossfs2 cmdlines.
  for pid in $(pgrep -x ossfs2 2>/dev/null || true); do
    ld="$(tr '\0' '\n' < "/proc/$pid/cmdline" 2>/dev/null | sed -n 's/^--log_dir=//p' | head -n1 || true)"
    if [ -n "$ld" ] && [ -d "$ld" ]; then
      LOG_SEARCH_DIRS+=("$ld")
    fi
  done
  while IFS= read -r lfile; do
    [ -f "$lfile" ] || continue
    fsize="$(stat -c %s "$lfile" 2>/dev/null || echo 0)"
    cur_avail="$(df -PB1 "$OUT_DIR" 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)"
    if [ "${cur_avail:-0}" -lt "$MIN_FREE_BYTES" ]; then
      echo "STOP log copy: available space dropped below guard (${cur_avail}B)" >> "$LOG_OUT/SKIPPED_LOW_SPACE.txt"
      break
    fi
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
  done < <(find "${LOG_SEARCH_DIRS[@]}" -maxdepth 2 -type f -name 'ossfs2*.log*' -printf '%T@ %p\n' 2>/dev/null | sort -rn | awk '{$1=""; sub(/^ /,""); print}' | awk '!seen[$0]++')
fi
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

if [ "${OSSFS2_SYSINFO_TAR:-0}" = "1" ]; then
  TAR_OUT="${OUT_DIR}.tar.gz"
  tar -czf "$TAR_OUT" -C "$(dirname "$OUT_DIR")" "$(basename "$OUT_DIR")" 2>/dev/null && \
    echo "Archive created: $TAR_OUT"
fi
echo "Done! Diagnostics saved to: $OUT_DIR (logs_collected_bytes=$copied_bytes)"

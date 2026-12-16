#!/usr/bin/env bash
# Copyright 2025 The Ossfs Authors
#
# P3-2: Helper script to inspect VDUSE / virtio-fs DAX / EROFS fscache host
# readiness and emit ready-to-run virtiofsd + QEMU DAX & EROFS recipes backed
# by an ossfs2 mountpoint.
set -euo pipefail

SHARED_DIR="${1:-/mnt/ossfs}"
SOCKET_PATH="${2:-/run/ossfs2-virtiofsd.sock}"
DAX_SIZE="${3:-4G}"

echo "=== ossfs2 VDUSE / virtio-fs DAX / EROFS Helper ==="
echo "Kernel        : $(uname -r)"
echo "Shared dir    : ${SHARED_DIR}"
echo "virtiofs sock : ${SOCKET_PATH}"
echo "DAX window    : ${DAX_SIZE}"

if [[ -e /dev/vduse/control ]]; then
  echo "[OK] /dev/vduse/control present (Linux VDUSE ready)"
else
  echo "[INFO] /dev/vduse/control absent (load kernel module 'vduse' if using VDUSE)"
fi

VIRTIOFSD_BIN="$(command -v virtiofsd || echo /usr/libexec/virtiofsd)"
if [[ -x "${VIRTIOFSD_BIN}" ]]; then
  echo "[OK] virtiofsd found: ${VIRTIOFSD_BIN}"
else
  echo "[INFO] virtiofsd not installed (install package 'virtiofsd' for QEMU/Kata VM DAX)"
fi

if grep -qw erofs /proc/filesystems 2>/dev/null; then
  echo "[OK] kernel supports erofs"
else
  echo "[INFO] erofs not loaded (try: modprobe erofs)"
fi

cat <<EOF

--- Recipe 1: Host virtiofsd exposing ossfs2 mount to VM/Kata with DAX ---
${VIRTIOFSD_BIN} \\
  --socket-path=${SOCKET_PATH} \\
  --shared-dir=${SHARED_DIR} \\
  --cache=always \\
  --announce-submounts \\
  --xattr \\
  --posix-acl \\
  --sandbox=none

--- Recipe 2: QEMU guest attachment (virtio-fs + ${DAX_SIZE} DAX window) ---
-chardev socket,id=ossfs_chr,path=${SOCKET_PATH} \\
-device vhost-user-fs-pci,queue-size=1024,chardev=ossfs_chr,tag=ossfs2,cache-size=${DAX_SIZE}
# Inside guest:
# mount -t virtiofs -o dax=always ossfs2 /mnt/ossfs

--- Recipe 3: EROFS Read-Only Dataset Export (Zero FUSE Data-Path Overhead) ---
ossfs2 erofs-export ${SHARED_DIR} -o /tmp/ossfs2-dataset.erofs --compression lz4hc
mount -t erofs -o loop,ro /tmp/ossfs2-dataset.erofs /mnt/erofs-dataset
EOF

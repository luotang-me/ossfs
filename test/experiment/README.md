# OSSFS2 Linux Storage, Cache & Memory Systems Experiments (`test/experiment/`)

Zero-dependency C++17 standalone demos exploring the low-level Linux kernel primitives behind OSSFS2's storage I/O engines (`io_uring` / `O_DIRECT`), L1 POSIX SHM cache, zero-copy data paths, extent/LBA inspection, and virtual-to-physical memory / HugePage / DMA diagnostics.

Works out of the box on both **x86_64 (4 KiB page)** and **ARM64 (4 KiB / 64 KiB page)** Linux kernels with **no external library dependencies** (no `liburing`, no PhotonLibOS, no `sudo` required for basic runs).

---

## Quick Build & Run

```bash
cd test/experiment

# Build all 6 demos into ./bin/
./build.sh all

# Build & run an end-to-end showcase of all 6 demos
./build.sh run-all

# Build a single demo
./build.sh io_uring_example

# Build via CMake or with AddressSanitizer + UBSan
./build.sh all --cmake
./build.sh run-all --asan

# Clean generated binaries and CMake build dir
./build.sh clean
```

---

## Demos & Usage Cookbook

### 1. `fiemap_example` — FIEMAP Extent, Sparse-Hole & Partition/LVM LBA Inspector
Maps file logical extents to physical offsets and disk LBAs (via `/sys/dev/block/<maj>:<min>` or optional `dmsetup` LVM translation), decodes `FIEMAP_EXTENT_*` flags (`UNWRITTEN`, `DELALLOC`, `SHARED`, `LAST`), quantifies sparse hole ratios, and benchmarks `FS_IOC_FIEMAP` ioctl latency.

```bash
# Auto-create a sparse + unwritten + hole-punched demo file and inspect it
./bin/fiemap_example --demo --size-mb=8

# Inspect existing files on ext4/xfs NVMe + emit JSON for tooling
./bin/fiemap_example /data00/cache.dat --json

# Keep a custom demo file (dense contiguous vs sparse) & benchmark ioctl latency
./bin/fiemap_example --create-demo=/tmp/sparse.dat --size-mb=16 --sparse --bench=5000

# Translate extents through an LVM logical volume (dmsetup table)
sudo ./bin/fiemap_example --lvm=vg0-data /mnt/lvm/model.safetensors
```

### 2. `io_uring_example` — Zero-Dependency Native `<linux/io_uring.h>` Storage I/O Lab
Talks directly to the Linux kernel via raw `io_uring_setup` / `io_uring_enter` / `io_uring_register` syscalls + ring `mmap` (zero `liburing` dependency), mirroring OSSFS2's `IoUringIoEngine`.

```bash
# Run all 6 sub-modes: basic (write+fdatasync+read), batch (READV/WRITEV), fixed (FixedFiles+RegBufs),
# sqpoll probe, iopoll probe + auto-fallback, and random O_DIRECT benchmark
./bin/io_uring_example

# High-QD 64 KiB random read benchmark on NVMe with JSON metrics
./bin/io_uring_example --mode=bench --file=/data00/uring_test.dat --size-mb=128 --bs=65536 --qd=32 --ops=4096 --pattern=rand --json

# Test IORING_SETUP_IOPOLL on a raw block device or NVMe file (auto-falls back if unsupported)
./bin/io_uring_example --mode=iopoll --file=/dev/nvme0n1 --direct=on

# Test FixedFiles + RegisteredBuffers only with 1 MiB blocks
./bin/io_uring_example --mode=fixed --bs=1048576 --qd=8
```

### 3. `mem_addr_translation_example` — Virtual→Physical, `mincore`, SHM, HugePage & DMA Contiguity Inspector
Dynamically detects kernel page size (`sysconf(_SC_PAGESIZE)` — accurate on both 4 KiB x86_64 and 64 KiB ARM64 kernels), shows lazy demand-paging before/after touch via `mincore()` + `/proc/self/pagemap`, inspects `/dev/shm` POSIX SHM, THP (`MADV_HUGEPAGE`), and `MAP_HUGETLB`, and counts physically contiguous PFN runs (critical for RDMA MR / SPDK DMA).

```bash
# Inspect all memory allocation modes (heap, mmap lazy vs touched, /dev/shm, THP, hugetlb)
./bin/mem_addr_translation_example --size-kb=128 --max-rows=8

# Inspect POSIX SHM with mlock and JSON summary (run with sudo to reveal non-zero PFNs)
sudo ./bin/mem_addr_translation_example --mode=shm --size-kb=256 --mlock --json

# Inspect Transparent HugePages (2 MiB+) DMA physical contiguity
sudo ./bin/mem_addr_translation_example --mode=thp --size-kb=4096

# Inspect another process's virtual address range (requires CAP_SYS_ADMIN / same-user ptrace)
sudo ./bin/mem_addr_translation_example --pid=12345 --vaddr=0x7f1234000000 --pages=4
```

### 4. `shm_ring_demo` — Cross-Process POSIX SHM + `flock` Handoff + Lock-Free SPSC Ring + HW CRC32C
Demonstrates the exact primitives powering OSSFS2's L1 SHM Cache Engine and USRBIO ring: `shm_open`/`mmap`, `flock` startup coordination, acquire/release cross-process SPSC ring transfer, and hardware-accelerated Castagnoli CRC32C (x86_64 SSE4.2 / ARM64 `HWCAP_CRC32` vs SW table benchmark + bit-rot detection).

```bash
# Self-contained fork() 2-process transfer + SW vs HW CRC32C GiB/s benchmark
./bin/shm_ring_demo --msgs=50000 --payload=4096 --crc-bench-mb=64

# Two-terminal independent cross-process IPC test:
# Terminal 1:
./bin/shm_ring_demo --role=consumer --name=/ossfs2_ipc --msgs=20000 --payload=8192
# Terminal 2:
./bin/shm_ring_demo --role=producer --name=/ossfs2_ipc --msgs=20000 --payload=8192

# Raw throughput mode without per-slot CRC32C
./bin/shm_ring_demo --msgs=100000 --payload=16384 --no-crc
```

### 5. `zero_copy_io_demo` — Linux Zero-Copy Data Path Lab
Compares userspace `pread`/`pwrite` against kernel zero-copy paths (`sendfile()`, `splice()` via 1 MiB pipe, `copy_file_range()`, and `mmap+memcpy`) with throughput (MiB/s), wall/user/sys CPU milliseconds (`getrusage`), and FNV-1a byte-exact integrity verification.

```bash
# Compare all 5 data paths on a 32 MiB file
./bin/zero_copy_io_demo

# Benchmark on NVMe with 256 MiB payload & 1 MiB chunks, JSON output
./bin/zero_copy_io_demo --dir=/data00 --size-mb=256 --bs=1048576 --json

# Test a single path (e.g. splice_pipe or copy_file_range)
./bin/zero_copy_io_demo --mode=copy_file_range --size-mb=64
```

### 6. `direct_io_compare_demo` — Storage I/O Engine Comparison (`posix_buffered` vs `posix_direct` vs `io_uring` vs `io_uring_fixed`)
Side-by-side multi-threaded comparison of buffered POSIX, `O_DIRECT`, basic `io_uring`, and `io_uring` with `FixedFiles + RegisteredBuffers`, reporting MiB/s, IOPS, and P50/P95/P99 latency (µs).

```bash
# Default 4 KiB random read comparison across all 4 engines
./bin/direct_io_compare_demo

# Multi-thread 64 KiB random NVMe comparison (mirrors ChunkBlock L2 workload)
./bin/direct_io_compare_demo --file=/data00/cmp.dat --size-mb=128 --bs=65536 --threads=4 --qd=16 --ops=4096 --pattern=rand

# 1 MiB sequential read comparison with JSON output
./bin/direct_io_compare_demo --size-mb=128 --bs=1048576 --threads=4 --qd=8 --ops=512 --pattern=seq --json
```

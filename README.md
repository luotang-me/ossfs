# OSSFS2

[OSSFS2 中文文档](https://help.aliyun.com/zh/oss/developer-reference/ossfs-2-0)

## Overview

OSSFS2 is a high-performance file client for mounting an [Alibaba Cloud OSS (Object Storage Service)](https://www.alibabacloud.com/en/product/object-storage-service) bucket as a local filesystem. It has excellent sequential read and write throughput that fully leverage the high bandwidth advantages of OSS.

It is optimized for applications with high storage performance requirements, such as AI training, inference, big data processing, autonomous driving, and other new compute-intensive workloads. These workloads primarily involve sequential and random reads, sequential (append-only) writes, and random writes (via `--temp_dir` local staging). Most use cases do not require full POSIX semantics.

OSSFS2 delivers **significant performance gains with very low CPU and memory overhead**, via the following key optimizations:
* **Redesigned filesystem engine based on the [libfuse3](https://github.com/libfuse/libfuse) Low-Level API**, avoiding the additional performance and memory overhead of the High-Level API.
* **High-performance, coroutine-based HTTP client built on [PhotonLibOS](https://github.com/alibaba/PhotonLibOS)** for efficient communication with OSS.
* **Fine-grained resource control through coroutines, memory pools, and elimination of unnecessary memory copies**, significantly lowering client-side CPU and memory consumption.
* **Efficient cross-platform CRC64 checksumming on writes**, ensuring data integrity with very low overhead.
* **Pipelined prefetching with sliding windows**, maximizing throughput and minimizing latency for sequential reads.
* **Multi-level data caching (memory + disk)**, reducing redundant OSS requests and accelerating repeated reads.
* **Random write support via local temp staging** (`--temp_dir`), enabling full POSIX write semantics when needed.

> [!NOTE] 
> The [`main`](https://github.com/aliyun/ossfs/tree/main) branch now defaults to OSSFS2. For OSSFS1, please refer to [`main-v1`](https://github.com/aliyun/ossfs/tree/main-v1) branch, which will continue to receive updates and maintenance.

## Performance Improvements

OSSFS2 delivers significant performance improvements over OSSFS1, particularly in sequential read/write operations and high-concurrency small-file reads. For detailed benchmark results, please refer to the [Performance Benchmarks](https://www.alibabacloud.com/help/en/oss/developer-reference/performance-test-of-ossfs-2-0).

All tests use a **per-thread-per-file** concurrency model (each thread reads/writes its own independent file).

Compared to OSSFS1, OSSFS2 delivers:
* **1800% higher throughput** in single-threaded sequential large-file (100 GiB) writes.
* **Over 300% higher throughput** in sequential large-file (100 GiB) reads with either 1 or 4 threads.
* **More than 2000% higher throughput** in concurrent small-file (128 KiB) reads under 128-thread workloads.

## Limitations

OSSFS2 does not support full POSIX semantics. See limitations on [OSSFS2 Overview](https://www.alibabacloud.com/help/en/oss/developer-reference/ossfs-2-0).

## Getting Started

### Installing Pre-compiled Packages

We provide packages for common Linux distributions:

* Alibaba Cloud Linux 2 (x86_64)
* Alibaba Cloud Linux 3 (x86_64 and aarch64)
* CentOS 7 and 8 (x86_64)
* Rocky Linux 9.0 or later (x86_64)
* Ubuntu 14.04 or later (x86_64)
* Debian 11 or later (x86_64)
* SLES 15 or later (x86_64)

Please select the corresponding package for download and installation from the [Releases Page](https://github.com/aliyun/ossfs/releases).

On Ubuntu, execute the following command to install:

```bash
sudo dpkg -i <your_ossfs2_package>.deb
```

On Alibaba Cloud Linux/CentOS, execute the following command to install:

```bash
sudo yum install <your_ossfs2_package>.rpm -y
```

For other Linux distributions not listed above, you can compile and install OSSFS2 from source code. Please refer to the [Building from Source](#building-from-source) section below for detailed instructions.

After installation, you can check the ossfs2 version information with the `ossfs2 --version` command.

### Mounting Your Bucket

You'll need valid OSS access credentials to mount your bucket. OSSFS2 supports the following access credential configurations:

* `OSS_ACCESS_KEY_ID` and `OSS_ACCESS_KEY_SECRET` environment variables:

```bash
export OSS_ACCESS_KEY_ID=<your_access_key_id>
export OSS_ACCESS_KEY_SECRET=<your_access_key_secret>
ossfs2 mount /path/to/mount --oss_endpoint=<your_endpoint> --oss_bucket=<your_bucket>
```

* ECSRAMRole:

```bash
ossfs2 mount /path/to/mount --oss_endpoint=<your_endpoint> --oss_bucket=<your_bucket> --ram_role=<your_ecs_ram_role>
```

* `--oss_access_key_id` and `--oss_access_key_secret` mount options:

```bash
ossfs2 mount /path/to/mount --oss_endpoint=<your_endpoint> --oss_bucket=<your_bucket> \
  --oss_access_key_id=<your_access_key_id> --oss_access_key_secret=<your_access_key_secret>
```

> [!NOTE] 
> It is strongly recommended to use ECSRAMRole or environment variables for mounting.

Now you can access OSS just like a local file system:

```bash
ls /path/to/mount
echo "123" > /path/to/mount/test.txt
cat /path/to/mount/test.txt
```

Once you have finished working with the mount point, you can unmount it with the following command:

```bash
umount /path/to/mount
```

In addition to setting parameters directly in the startup command, OSSFS2 also supports mounting using a [configuration file](https://www.alibabacloud.com/help/en/oss/developer-reference/configure-ossfs-2-0). For more details on mount options, run `ossfs2 mount --help` or visit [Mount Options Description](https://www.alibabacloud.com/help/en/oss/developer-reference/description-of-mount-options).

## Troubleshooting

For debugging purposes, you can enable debug logs by setting the `--log_level=debug` option. The logs will be written to `/tmp/ossfs2` directory by default, and this location can be changed with the `--log_dir` option.

If you are running multiple OSSFS2 processes, we strongly recommend using a dedicated `log_dir` for each one.

## Building from Source

OSSFS2 is tested and supported only on Linux with GCC 9 to 13 (inclusive). The build requires the static C++ standard library (libstdc++.a) and CMake 3.8 or higher. The compilation and installation commands are as follows:

```bash
git clone https://github.com/aliyun/ossfs.git
cd ossfs
mkdir build && cd build
cmake ..
make -j$(nproc)
make install
```

> [!NOTE] 
> For both pre-compiled packages and source compilation, aarch64 support is currently only available for Alibaba Cloud Linux 3. Other ARM-based systems are not supported.

### Fast Development Build & Testing

For rapid local iteration and parallel unit testing, use [`scripts/fast_build.sh`](scripts/fast_build.sh). It automatically detects whether the host has a supported native toolchain (`g++ >= 9` and libcurl headers) or falls back to a persistent background Docker builder container (`ossfs-dev-builder`) with Ninja, `ccache`, `lld`/`mold`, offline dependency cache, and sharded CTest enabled:

```bash
# 1. Configure (Ninja + ccache + fast linker + fast-dev symbols + STL/Photon PCH + 8 CTest shards)
./scripts/fast_build.sh configure --fast-dev --pch --shards 8

# 2. L1 single-TU syntax/type check (~1s warm)
./scripts/fast_build.sh obj src/oss/clouddrive/cd_s3.cpp

# 3. L2 incremental build & link (default -j capped at 32 on >=48-core hosts; override with --jobs N)
./scripts/fast_build.sh build ossfs2-test

# 4. Run targeted unit tests (GTest filter) or full parallel sharded CTest (~13s on 64 cores)
./scripts/fast_build.sh test "CloudDriveMockServerTest.EndToEndBaidu"
./scripts/fast_build.sh test

# 5. Inspect header fan-out, ccache statistics, swap status, open builder shell, or stop the persistent container
./scripts/fast_build.sh deps-fanout 25
./scripts/fast_build.sh ccache-stats
./scripts/fast_build.sh swap status
./scripts/fast_build.sh shell
./scripts/fast_build.sh stop-container
```

> [!NOTE]
> `scripts/fast_build.sh` enables automatic host swap management by default for `build`, `obj`, and `test` via [`scripts/build_swap.sh`](scripts/build_swap.sh) (reading [`scripts/build_swap.conf`](scripts/build_swap.conf) when present). Preexisting persistent/external swap is reused and preserved untouched on exit; auto-created temporary swap expires after idle TTL (`--swap-ttl`, default `2h`) or immediately with `--swap-auto-release`. Pass `--no-swap` (or `OSSFS_FAST_BUILD_SWAP=0`) to disable. See [`scripts/build_swap.md`](scripts/build_swap.md) for details.

#### Build Profiles & Flags

| Flag / Profile | Description |
| :--- | :--- |
| `--fast-dev` (default) | Enables `-DOSSFS_FAST_DEV_BUILD=ON` (`-O1 -g1` for `ossfs2_common`/`ossfs2`, `-O1 -g0` for all `ossfs2-test` TUs) for ~5× smaller artifacts and fast linking. |
| `--ultra-fast` | Enables `-DOSSFS_ULTRA_FAST_BUILD=ON` (`-O0 -g0`, disabled on packaging/sanitizers) for fastest syntax & logic compile loops. |
| `--release` | Full `RelWithDebInfo` (`-O2 -g`), matching production builds (`OSSFS_FAST_DEV_BUILD=OFF`). |
| `--asan` / `--tsan` | Enables AddressSanitizer + UBSan (`-DENABLE_ASAN=ON -DENABLE_UBSAN=ON`) or ThreadSanitizer (`-DENABLE_TSAN=ON`). |
| `--pch` / `--no-pch` | Toggles CMake STL + PhotonLibOS precompiled headers (`-DENABLE_PCH=ON/OFF`) on `ossfs2_common`, `ossfs2`, and `ossfs2-test`. |
| `--jobs N` / `OSSFS_JOBS` | Overrides Ninja concurrency (defaults to `min(nproc, 32)` on `>= 48`-core hosts to avoid cross-NUMA thrash). |
| `--shards N` | Sets `OSSFS_TEST_SHARDS` for parallel CTest execution (defaults to `8` on `>= 32`-core hosts, `4` otherwise). |
| `--native` / `--docker` | Forces host-native compilation or persistent Docker builder mode. |

#### Direct CMake Options & Offline Cache

You can also invoke CMake + Ninja directly without the wrapper script:

```bash
cmake -G Ninja -B build-dev \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DENABLE_TESTING=ON \
  -DENABLE_CCACHE=ON \
  -DOSSFS_LINKER=auto \
  -DOSSFS_FAST_DEV_BUILD=ON \
  -DENABLE_PCH=ON \
  -DOSSFS_TEST_SHARDS=8 \
  -DOSSFS_DEPS_CACHE_DIR="$HOME/.cache/ossfs-deps"
ninja -C build-dev -j$(nproc) ossfs2 ossfs2-test
ctest --test-dir build-dev --output-on-failure -j8
```

Key options and environment variables:
* `OSSFS_LINKER`: `auto` (default, prefers `mold` > `lld` > `gold` > `bfd`), `mold`, `lld`, `gold`, or `bfd`.
* `OSSFS_FAST_DEV_BUILD`: Uses `-O1 -g1` during local development; automatically disabled when `SEPARATE_DEBUG_SYMBOLS=ON` or `CPACK_GENERATOR` is set so release packaging is unaffected.
* `OSSFS_DEPS_CACHE_DIR`: Directory containing pre-fetched dependency tarballs (`openssl`, `PhotonLibOS`, `gflags`, `googletest`, `CLI11`, `libaio`, `cityhash`) and optional `photon_deps/{rapidjson,rapidxml,rapidyaml}-src` for fully offline CMake configuration.
* `OSSFS_DEV_IMAGE` / `OSSFS_CCACHE_DIR` / `OSSFS_BUILD_ROOT`: Override the Docker dev image (default `local/ossfs-dev-debian11:ccache-lld`), host `ccache` directory (`~/.cache/ossfs-ccache`), and out-of-tree build root (`~/.cache/ossfs-builds`).

## Composable Multi-Tier File Cache (SHM + Local SSD + P2P FS + Root FS)

`ossfs2` provides a composable multi-tier caching pipeline (`src/fs/tiered_cache/`) usable across **S3, OneDrive, Google Drive, Baidu Netdisk, and native OSS / OSS-HDFS**:

```
Local FS [SHM Mem & Local SSD/File] -> P2P FS (Agent) -> Root FS (Root Mem & SSD) -> Remote Storage
```

* **Tier 1 (Local Mem — Native SHM Cache Engine)**: Native multi-segment POSIX SHM / DRAM engine (`shm_cache_engine.{h,cpp}`), supporting 16 power-of-2 memory classes (128B..4 MiB) + Chained >4 MiB values, Key/Value separated SHM storage, reentrant LIFO UndoJournal WAL, `flock` hot-restart handoff with lazy slab reload & async `PageScanner`, lock-free cross-process read-only ShortCircuit (`--shm_cache_read_only`), 2Q/LRU/FIFO eviction, dual absolute/idle TTL + `TTLReaper`, per-scope quota isolation, online Expand/Shrink + DemandFirst rebalancing (`shm-resize`/`shm-rebalance`), cgroup memory pressure auto-shrink (`--shm_cgroup_auto_shrink`), offline `ossfs2-cache-parser --shm-cache`, and E2E Castagnoli CRC32C.
* **Tier 2 (Local SSD/File — Pluggable Cache Engine & Storage I/O Engine)**: Decouples `LocalSsdTier` into pluggable `ICacheEngine` (`src/fs/tiered_cache/engine/`) and `IStorageIoEngine` (`src/fs/tiered_cache/storage/`) layers with hardware-accelerated Castagnoli CRC32C (x86 SSE4.2 & ARMv8 `HWCAP_CRC32`), bounded batched async write-behind (`--ssd_async_writeback=true`, linearizable read-after-write & invalidation fences), `WindowedTinyLfu` admission (`--ssd_admission_policy=always|tinylfu`), 3-tier watermark reclaim + `discard`/`unmap` (`--ssd_watermark_l1_pct`/`--ssd_watermark_l2_pct`/`--ssd_enable_discard`), `Metric`/`QoS`/`SlidingBypass` I/O decorators (`--ssd_qos_fg_read_mbps`/`--ssd_qos_bg_write_mbps`), and SSE-C no-disk-persist enforcement:
  - `sparse_file` (default, `--ssd_cache_engine=sparse_file`): wraps `SparseReadCache` on ext4/xfs POSIX files, preserving zero-copy `sendfile()` P2P serving and FUSE splice / `FUSE_PASSTHROUGH` FD handoff.
  - `chunk_block` (`--ssd_cache_engine=chunk_block`): dual ping-pong 4 KiB SuperBlock (`OSS2CBK1`) + 128B `SlotMeta` + 4K-aligned Data Region, `std::shared_mutex` read path with lock-free atomic slot pins & Second-Chance Clock-LRU, single-`submit_batch()` multi-block `read_blocks_batch()` wired into `TieredCachePipeline::read_range()`, debounced `async_meta_flush`, online `ssd-scrub`, and offline `ossfs2-cache-parser --chunk-block [--verify-data] <path_or_dev>` diagnostics. Runnable over single ext4/xfs files, raw NVMe block devices (`/dev/nvme0n1`), comma-separated multi-NVMe RAID-0 stripes (`StripedChunkBlockEngine`, e.g. `--ssd_device_path=/dev/nvme0n1,/dev/nvme1n1` with per-shard fault isolation & fail-open), or userspace SPDK (`spdk:bdev:...`) via pluggable `--ssd_io_engine=auto|posix|posix_direct|libaio|io_uring|spdk|memory` (native `<linux/io_uring.h>` with `FixedFiles` / `RegisteredBuffers` / optional `SQPOLL` & startup-probed `IOPOLL`, multi-context `libaio` + `eventfd`, runtime-`dlopen` `SpdkIoEngine` with zero compile-time SPDK dependency).
* **Tier 3 (P2P FS — Agent)** & **Tier 4 (Root FS — Root)**: Inspired by `eic-p2p`, featuring IPv4+IPv6 Rendezvous Hash (`P2pRootSelector`), dynamic per-file bounded-degree tree redirection (`P2pTreeManager` returning `BUSY + Redirect`), `P2pConnectionTracer`, `TTL` loop guard (`-EDEADLK`), blacklist subtree self-healing, Root → active subtree Agent push invalidation fan-out (`--inval-fanout`), dynamic DNS/SRV Root discovery (`--root-discovery-dns dns:host:port|srv:_svc._tcp.dom`), OpenSSL 3.5 TLS/mTLS (`--tls*`) + HMAC-SHA256 timestamp+nonce anti-replay (`--auth-require-hmac`), adaptive LZ4/Zstd wire compression (`--wire-compress auto|lz4|zstd|off`), multi-block batch RPC (`GET /p2p/v1/blocks`) with adaptive sequential multi-block prefetch (`--tiered_cache_adaptive_batch_prefetch=true`), optional RoCEv2 multi-QP (`--p2p_rdma_qps=8` / `--rdma-qps 8`) one-sided zero-copy SHM-MR `IBV_WR_RDMA_READ` (`--rdma-dev mlx5_0`), TTL/ETag-validated `StatCache`, zero-copy SHM pin serving, and `/p2p/v1/metrics` Prometheus scraping.
* **Declarative Composable Topologies (`tiered_cache_chain` / `--tiered_cache_chain`)**: Compose arbitrary P2P or Non-P2P topologies across S3 / OneDrive / Google Drive / Baidu Netdisk / Native OSS:
  - Full 5-tier P2P: `"local(mem,ssd)->p2p->root->remote"` (and `"local(mem)->p2p->root->remote"`, `"p2p->root->remote"`)
  - Non-P2P local multi-tier: `"local(mem,ssd)->remote"`, `"local(mem)->remote"`, `"local(ssd)->remote"`
  - Shared Root without P2P mesh: `"local(mem,ssd)->root->remote"`, `"root->remote"`, or pure `"remote"`

### Standalone Daemons & Mount Examples

```bash
# 1. Start Tier 4 Root FS daemon (Root SHM + Local SSD -> CloudDrive/S3 or native OSS)
ossfs2 p2p-root --listen 0.0.0.0:19700 \
  --shm-size 4GiB --ssd-dir /nvme/root_cache --ssd-size 100GiB \
  --direct-children 6 --agent-children 4 --wire-compress auto --inval-fanout \
  --tls --tls-cert /etc/ossfs2/srv.pem --tls-key /etc/ossfs2/srv.key --tls-ca /etc/ossfs2/ca.pem --tls-require-client-cert \
  --auth-secret "$P2P_SECRET" --auth-require-hmac --rdma-dev mlx5_0 \
  --cloud-drive-config /etc/ossfs2/s3.json
# (Or backed by native OSS: --oss-endpoint https://oss-cn-hangzhou.aliyuncs.com --oss-bucket my-bucket --oss-access-key-id ... --oss-access-key-secret ...)

# 2. Start Tier 3 P2P FS Agent daemon (static roots or dynamic DNS/SRV discovery)
ossfs2 p2p-agent --listen 0.0.0.0:19701 --root-discovery-dns dns:p2p-root.internal:19700 \
  --chain "local(mem,ssd)->p2p->root->remote" --wire-compress auto \
  --shm-size 2GiB --ssd-dir /nvme/agent_cache --auth-secret "$P2P_SECRET" --auth-require-hmac

# 3A. Mount in Full P2P Mode (Local Mem+SSD -> P2P Agent -> Root -> Remote)
ossfs2 mount /mnt/data --oss_endpoint=... --oss_bucket=... \
  --tiered_cache=true --tiered_cache_chain="local(mem,ssd)->p2p->root->remote" \
  --shm_cache_size=2GiB --shm_cgroup_auto_shrink=true --disk_data_cache_dir=/nvme/cache \
  --p2p_listen_addr=0.0.0.0:19701 --p2p_root_addrs=10.0.0.10:19700 --p2p_auth_secret="$P2P_SECRET"

# 3B. Mount in Non-P2P Mode (Local Mem+SSD -> Remote directly, zero P2P/Root daemons needed)
ossfs2 mount /mnt/data --oss_endpoint=... --oss_bucket=... \
  --tiered_cache=true --tiered_cache_chain="local(mem,ssd)->remote" \
  --shm_cache_size=2GiB --disk_data_cache_dir=/nvme/cache

# 3C. High-Throughput NVMe ChunkBlock + native io_uring + TinyLFU admission (file, raw /dev/nvme*, CSV multi-NVMe stripe, or spdk:bdev:*)
ossfs2 mount /mnt/data --oss_endpoint=... --oss_bucket=... \
  --tiered_cache=true --tiered_cache_chain="local(mem,ssd)->remote" \
  --shm_cache_size=2GiB --ssd_cache_engine=chunk_block --ssd_io_engine=io_uring \
  --ssd_device_path=/dev/nvme0n1,/dev/nvme1n1 --disk_data_cache_size=200GiB \
  --ssd_io_queues=16 --ssd_io_depth=64 --ssd_admission_policy=tinylfu --ssd_enable_discard=true

# 4. Offline diagnostics (SHM cache or ChunkBlock file / raw NVMe block device + full HW CRC32C verification)
ossfs2-cache-parser --shm-cache /dev/shm/ossfs2_shm/my_instance
ossfs2-cache-parser --chunk-block --verify-data /dev/nvme0n1
```

Admin, observability & deployment:
* Unified UDS commands (both native OSS & CloudDrive): `tiered-cache`, `tiered-cache-chain <spec>`, `tiered-cache-roots <addrs>`, `shm-status`, `shm-allocator`, `shm-subsets`, `shm-resize <size>`, `shm-rebalance`, `ssd-status`, `ssd-scrub [max_slots]` (also accepted with `cd-` prefix).
* HTTP Admin & Prometheus endpoints on Root/Agent: `GET /p2p/v1/metrics`, `GET /p2p/v1/topology`, `POST /p2p/v1/admin/shm-resize?bytes=...`, `POST /p2p/v1/admin/shm-rebalance`.
* Systemd unit installation: `scripts/deploy_ossfs2.sh --p2p-units root|agent|all`.

## Contributing
Contributions are welcome! Please follow these steps:

1. Fork the repository
2. Create a feature branch
3. Commit your changes
4. Push to the branch
5. Create a Pull Request

Please ensure your code follows the existing style and includes appropriate tests.

## License

This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details.

## Support

For troubleshooting and common questions, consult the [OSSFS2 FAQ](https://www.alibabacloud.com/help/en/oss/developer-reference/ossfs-2-0-faq). If the issue persists, please file a report in the GitHub repository or contact the project maintainers.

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

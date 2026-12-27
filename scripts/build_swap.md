# `build_swap.sh` 使用说明

## 1. 脚本用途

在 **8 GiB** 等中小内存 Linux 主机上并发编译 `ossfs2`（C++17 + PhotonLibOS）时，单个 `g++`（`cc1plus`）进程峰值内存可达 2 GiB 以上，满核并发容易触发内核 OOM Killer。

`scripts/build_swap.sh` 是一个独立的 Swap 生命周期管理与 Fast Dev Build 包装脚本，用于：

- **按需创建并复用 Swap**：同一 Swap 文件在多次重编译间自动复用，不会重复占用额外磁盘空间。
- **灵活的回收策略**：支持**用完即删**（`--auto-release`）、**空闲过期自动删除**（`--ttl`）或**持久化保留**（`--persistent`）。
- **一键 Fast Dev Build**：自动按需配置并执行 `-DOSSFS_FAST_DEV_BUILD=ON`（`-O1 -g1`）+ `-DENABLE_PCH=ON` + `ccache` + `Ninja` 编译，在显著降低内存占用和产物体积的同时提供 Swap 兜底。
- **多方式配置**：支持命令行参数、环境变量及配置文件，按以下优先级生效：
  `命令行参数 > 环境变量 (OSSFS_SWAP_*) > --config 配置文件 > 脚本默认值`

---

## 2. 配套文件说明

| 文件 | 说明 |
| :--- | :--- |
| `scripts/build_swap.sh` | 主脚本，支持创建、释放、查看状态、包装命令及 Fast Build |
| `scripts/build_swap.conf` | 默认配置文件备份，配合 `--config scripts/build_swap.conf` 使用 |
| `scripts/ccache.conf` | `ccache` 配置备份（20G 上限、开启压缩、适配 PCH 的 `sloppiness`） |

> 注：`/etc/sysctl.d/99-ossfs-swap.conf` 无需单独静态备份，会在执行 `create --persistent`（或配置 `PERSISTENT=1`）时由 `scripts/build_swap.sh` 根据 `SWAPPINESS` 参数自动生成，并在 `release` 时自动清理。

> 新环境快速恢复 `ccache` 配置（推荐，否则开启 PCH 时 `ccache` 命中率会下降）：
> ```bash
> mkdir -p ~/.config/ccache
> cp scripts/ccache.conf ~/.config/ccache/ccache.conf
> ```

---

## 3. 快速开始（常用场景）

以下示例均在仓库根目录执行（涉及创建/释放 Swap 需 `root` 或 `sudo` 权限）：

### 场景 0：直接使用 `scripts/fast_build.sh`（已默认集成 Swap 管理）
`scripts/fast_build.sh` 在执行 `build` / `obj` / `test` 时**默认开启**自动 Swap 管理（加载 `scripts/build_swap.conf` 并启用 `--preserve-preexisting`）：
- 若主机**已有持久化/外部 `/swapfile`**：自动复用，且构建结束后**保持原样不删除、不改 TTL**；
- 若主机**没有 Swap**（或之前是本脚本创建的临时 Swap）：按 `scripts/build_swap.conf` 自动创建/复用 8G Swap，并在空闲 2 小时后自动过期释放（或传 `--swap-auto-release` 用完即删）。

```bash
# 默认自动托管 Swap（复用已有持久化 Swap，或按需创建 8G + 2h TTL）
./scripts/fast_build.sh build ossfs2

# 构建结束后立即释放自动创建的临时 Swap
./scripts/fast_build.sh build --swap-auto-release ossfs2

# 自定义临时路径与大小 / TTL
./scripts/fast_build.sh build --swap-path /var/tmp/ossfs-build.swap --swap-size 4G --swap-ttl 30m ossfs2

# 临时关闭自动 Swap 管理
./scripts/fast_build.sh build --no-swap ossfs2

# 直接通过 fast_build.sh 查看/管理 Swap（透传到 build_swap.sh）
./scripts/fast_build.sh swap status
./scripts/fast_build.sh swap release
```

### 场景 A：通过 `build_swap.sh fast-build` 用完即删（不长期占用磁盘）
```bash
./scripts/build_swap.sh fast-build --size 8G --auto-release -j4
```
- 编译前自动创建 8G Swap，编译结束后（含 `Ctrl+C` 中断）自动 `swapoff` 并删除文件。

### 场景 B：连续开发复用，空闲 2 小时自动过期删除（推荐）
```bash
./scripts/build_swap.sh fast-build --config scripts/build_swap.conf
# 或手动指定参数：
./scripts/build_swap.sh fast-build --size 8G --ttl 2h -j4
```
- 连续多次增量编译直接复用同一个 Swap 文件；每次构建完成后自动刷新 2 小时倒计时，超时无构建活动后由 `systemd` 定时器自动卸载并删除。

### 场景 C：手动创建 / 查看 / 释放 Swap
```bash
# 创建 8G 临时 Swap，30 分钟空闲后自动删除
./scripts/build_swap.sh create --size 8G --ttl 30m

# 创建 8G 持久化 Swap（写入 /etc/fstab 与 /etc/sysctl.d/99-ossfs-swap.conf，重启保留）
./scripts/build_swap.sh create --size 8G --swappiness 10 --persistent

# 查看当前 Swap 状态、内存占用、活跃构建租约与 TTL 定时器
./scripts/build_swap.sh status

# 手动停用并删除 Swap（同时取消 TTL 定时器并清理 /etc/fstab 与 sysctl 文件）
./scripts/build_swap.sh release
```

### 场景 D：包装任意自定义编译/测试命令
```bash
# 用 8G 临时 Swap 执行自定义命令，结束后自动删除
./scripts/build_swap.sh run --size 8G --auto-release -- ninja -C build -j4 ossfs2-test

# 使用独立临时路径，避免影响系统已有 /swapfile
./scripts/build_swap.sh run --path /var/tmp/ossfs-build.swap --size 4G --auto-release -- make -C build -j4
```

### 场景 E：演练模式（仅打印将执行的步骤，不做任何修改）
```bash
./scripts/build_swap.sh fast-build --config scripts/build_swap.conf --dry-run
```

---

## 4. 子命令总览

| 子命令 | 别名 | 说明 |
| :--- | :--- | :--- |
| `create` | `up`, `enable` | 创建并启用 Swap 文件；若已启用且大小一致则直接复用（并刷新 TTL） |
| `release` | `down`, `remove`, `delete`, `clean` | 取消 TTL、`swapoff`、删除文件、清理 `/etc/fstab` 与 sysctl 并恢复原 `vm.swappiness` |
| `status` | `show`, `info` | 显示文件、内核挂载、`/etc/fstab`、活跃租约、TTL 定时器及 `free -h` |
| `run` | — | 在 `--` 后执行任意命令，自动获取/释放租约 |
| `fast-build` | — | 自动检测 GCC 13、按需执行 CMake 配置（Fast Dev + PCH + ccache）并运行 Ninja 编译 |

---

## 5. 配置参数参考

### 5.1 Swap 管理参数

| CLI 参数 | 环境变量 | 配置文件键名 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `--config FILE` | `OSSFS_SWAP_CONFIG` | — | 空 | 加载 `KEY=VALUE` 配置文件 |
| `--path PATH` | `OSSFS_SWAP_FILE` | `SWAP_PATH` | `/swapfile` | Swap 文件绝对路径 |
| `--size SIZE` | `OSSFS_SWAP_SIZE` | `SWAP_SIZE` | `8G` | 大小，支持 `G` / `M` / `K` / `B`（最小 `64M`） |
| `--swappiness N\|keep` | `OSSFS_SWAPPINESS` | `SWAPPINESS` | `10` | `vm.swappiness`（`0..200` 或 `keep` 保持不变） |
| `--priority N` | `OSSFS_SWAP_PRIORITY` | `SWAP_PRIORITY` | 空 | 可选 `swapon -p` 优先级 |
| `--min-free-gb N` | `OSSFS_SWAP_MIN_FREE_GB` | `MIN_FREE_GB` | `2` | 创建前要求所在分区至少保留 N GiB 余量 |
| `--only-if-ram-below-gb N` | `OSSFS_SWAP_ONLY_IF_RAM_BELOW_GB` | `ONLY_IF_RAM_BELOW_GB` | `0` | 物理内存 ≥ N GiB 时自动跳过创建（`0` 表示总是创建） |
| `--persistent` / `--no-persistent` | `OSSFS_SWAP_PERSISTENT` | `PERSISTENT` | `0` | 是否持久化写入 `/etc/fstab` 与 `/etc/sysctl.d/99-ossfs-swap.conf` |
| `--ttl DURATION` | `OSSFS_SWAP_TTL` | `SWAP_TTL` | 空 | 空闲过期自动删除时长（如 `30m`、`2h`、`3600s`；`0` 关闭） |
| `--auto-release` / `--keep` | — | — | `run`/`fast-build` 无 TTL 且非持久化时默认释放 | 控制命令退出后立即释放还是保留 |
| `--restore-swappiness` / `--no-restore-swappiness` | `OSSFS_SWAP_RESTORE_SWAPPINESS` | `RESTORE_SWAPPINESS` | `1` | 释放时是否恢复创建前的 `vm.swappiness` |
| `--keep-fstab` | — | — | 关闭 | `release` 时不删除 `/etc/fstab` 记录 |
| `--if-idle` | — | — | 关闭 | `release` 时若仍有活跃构建租约则跳过 |
| `--force` | — | — | 关闭 | 大小不一致时强制重建，或忽略释放前的软检查 |
| `--dry-run` | — | — | 关闭 | 仅打印操作计划，不修改系统状态 |

### 5.2 `fast-build` 编译参数

| CLI 参数 | 环境变量 | 配置文件键名 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `--build-dir DIR` | `OSSFS_BUILD_DIR` | `BUILD_DIR` | `<repo>/build` | CMake 构建目录 |
| `-j`, `--jobs N` | `OSSFS_JOBS` | `BUILD_JOBS` | `nproc` | Ninja 并发任务数 |
| `--pch` / `--no-pch` | `OSSFS_ENABLE_PCH` | `ENABLE_PCH` | `1`（开启） | 是否开启 STL + PhotonLibOS 预编译头 |
| `--ultra-fast` | — | `ULTRA_FAST` | `0` | 改用 `-DOSSFS_ULTRA_FAST_BUILD=ON`（`-O0 -g0`） |
| `--ccache` / `--no-ccache` | — | `ENABLE_CCACHE` | `1`（开启） | 是否启用 `ccache` |
| `--reconfigure` | — | — | 关闭 | 即使已有 `build.ninja` 也强制重跑 CMake |
| `--cc COMPILER` | `CC` | `BUILD_CC` | 优先 `gcc-13`，否则 `gcc` | 指定 C 编译器 |
| `--cxx COMPILER` | `CXX` | `BUILD_CXX` | 优先 `g++-13`，否则 `g++` | 指定 C++ 编译器 |
| `--libfuse-tag TAG` | `OSSFS_LIBFUSE_GIT_TAG` | `LIBFUSE_TAG` | `master` | `libfuse` Git 分支/标签 |
| `--target NAME` | — | — | 全部目标 | 指定 Ninja 目标（可重复传入多个） |

---

## 6. 安全与并发保护机制

1. **多终端并发安全**：通过 `/run/ossfs-build-swap/<hash>.lock`（`flock`）串行化创建/释放，并在 `holders/` 目录记录当前 `run` / `fast-build` 的活跃 PID 租约；最后一个构建退出前不会提前删除 Swap，已退出的残留 PID 会自动清理。
2. **防误删与防打满磁盘**：
   - 拒绝相对路径、`/`、软链接及非普通文件；
   - 删除前校验目标是否为 Linux Swap 文件签名（`SWAPSPACE2`）或本脚本托管文件；
   - 创建前检查磁盘余量必须满足 `SWAP_SIZE + MIN_FREE_GB`；
   - `swapoff` 前校验 `MemAvailable > SwapUsed`，避免强行卸载导致 OOM。
3. **文件系统兼容**：`ext4`/`xfs` 优先用 `fallocate` 秒级分配，若内核拒绝带空洞的 Swap 文件则自动回退 `dd` 写零；`btrfs` 自动设置 `chattr +C`（NOCOW）并用 `dd` 分配。
4. **TTL 定时器**：优先使用 `systemd-run` 临时定时器（可通过 `journalctl -u 'ossfs-swap-ttl-*'` 查看执行日志），在无 systemd 的容器环境中自动回退为后台 `sleep` 进程。

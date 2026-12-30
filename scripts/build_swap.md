# `build_swap.sh` 使用说明

## 1. 脚本用途

在 **8 GiB** 等中小内存 Linux 主机上并发编译 `ossfs2`（C++17 + PhotonLibOS）时，单个 `g++`（`cc1plus`）进程峰值内存可达 2 GiB 以上，满核并发容易触发内核 OOM Killer。

`scripts/build_swap.sh` 是一个独立的 Swap 生命周期管理与 Fast Dev Build 包装脚本，**默认采用 `hybrid` 混合分级模式**（高优先级压缩内存 `zram` + 低优先级磁盘 Swap 兜底），支持三种后端模式：

| 后端模式（`--backend`） | 机制 | 适用场景 |
| :--- | :--- | :--- |
| **`hybrid`（默认）** | 高优先级 `zram`（默认 `4G`、`zstd`、`pri=100`）+ 低优先级磁盘 `/swapfile`（默认 `8G`、`pri=10`） | 常规内存尖峰优先在 `zram` 中高速压缩消化（零落盘、不磨 SSD），极端峰值自动溢出到磁盘兜底；若宿主机/容器无 `zram` 模块则自动降级为 `file` 模式 |
| **`zram`** | 仅启用内存压缩 `zram`（不创建磁盘文件） | 磁盘空间紧张或不想产生任何 SSD 写入的场景 |
| **`file`** | 仅启用传统磁盘 Swap 文件 | 无 `zram` 支持或希望保持纯磁盘行为的场景 |

核心特性：
- **按需创建并复用**：同一套 `zram` / Swap 文件在多次重编译间自动复用，不会重复分配或冲突。
- **灵活回收策略**：支持**用完即删**（`--auto-release`）、**空闲过期自动释放**（`--ttl`）或**重启持久化**（`--persistent`）。
- **一键 Fast Dev Build**：`scripts/fast_build.sh` 与 `scripts/build_swap.sh fast-build` 均默认开启自动 `hybrid` Swap 托管。
- **多方式配置**：优先级 `命令行参数 > 环境变量 (OSSFS_SWAP_* / OSSFS_ZRAM_*) > --config 配置文件 > 脚本默认值`。

---

## 2. 配套文件说明

| 文件 | 说明 |
| :--- | :--- |
| `scripts/build_swap.sh` | 主脚本，支持 `hybrid` / `zram` / `file` 的创建、释放、查看状态、包装命令及 Fast Build |
| `scripts/build_swap.conf` | 默认配置文件备份（默认 `SWAP_BACKEND=hybrid`、`ZRAM_SIZE=4G`、`ZRAM_ALGO=zstd`、`SWAP_SIZE=8G`、`SWAP_TTL=2h`） |
| `scripts/fast_build.sh` | 日常快速构建/测试入口，默认加载 `scripts/build_swap.conf` 自动托管 `hybrid` Swap |
| `scripts/ccache.conf` | `ccache` 配置备份（20G 上限、开启压缩、适配 PCH 的 `sloppiness`） |

> 注：`/etc/sysctl.d/99-ossfs-swap.conf` 与持久化 zram 单元 `/etc/systemd/system/ossfs-build-zram-<hash>.service` 无需静态备份，会在 `create --persistent`（或 `PERSISTENT=1`）时由脚本自动生成，并在 `release` 时自动清理。

> 新环境快速恢复 `ccache` 配置（推荐，否则开启 PCH 时 `ccache` 命中率会下降）：
> ```bash
> mkdir -p ~/.config/ccache
> cp scripts/ccache.conf ~/.config/ccache/ccache.conf
> ```

---

## 3. 快速开始（常用场景）

以下示例均在仓库根目录执行（涉及创建/释放 Swap 需 `root` 或 `sudo` 权限）：

### 场景 0：直接使用 `scripts/fast_build.sh`（默认开启 `hybrid` 自动托管）
`scripts/fast_build.sh` 在执行 `build` / `obj` / `test` / `test-clouddrive` 时**默认开启** `hybrid` 自动 Swap 管理（加载 `scripts/build_swap.conf` 并启用 `--preserve-preexisting`）：
- 若主机**没有 Swap**（或之前是本脚本创建的临时 Swap）：自动创建/复用 `4G zram (zstd, pri=100) + 8G /swapfile (pri=10)`，并在空闲 2 小时后自动过期释放；
- 若主机**已有持久化/外部 `/swapfile` 或系统自带 `zram`**：自动保留已有外部层不被删除，仅对本脚本新建的临时层执行 TTL / 自动释放。

```bash
# 默认 hybrid 模式（4G zram pri=100 + 8G /swapfile pri=10，空闲 2h 自动释放）
./scripts/fast_build.sh build ossfs2

# 构建结束后立即释放自动创建的 zram + /swapfile
./scripts/fast_build.sh build --swap-auto-release ossfs2

# 仅使用纯 zram（6G, lz4）编译，不落盘
./scripts/fast_build.sh build --swap-backend zram --zram-size 6G --zram-algo lz4 --swap-auto-release ossfs2

# 回退到纯磁盘 Swap 模式
./scripts/fast_build.sh build --swap-backend file --swap-size 8G --swap-ttl 30m ossfs2

# 临时关闭自动 Swap 管理
./scripts/fast_build.sh build --no-swap ossfs2

# 直接查看状态（含 zram 实时压缩率）或手动释放
./scripts/fast_build.sh swap status
./scripts/fast_build.sh swap release
```

### 场景 A：通过 `build_swap.sh fast-build` 用完即删
```bash
# 默认 hybrid 模式，编译完成后立即释放 zram 和 /swapfile
./scripts/build_swap.sh fast-build --auto-release -j4
```

### 场景 B：连续开发复用，空闲 2 小时自动过期释放（推荐）
```bash
./scripts/build_swap.sh fast-build --config scripts/build_swap.conf
# 或手动指定参数：
./scripts/build_swap.sh fast-build --backend hybrid --zram-size 4G --size 8G --ttl 2h -j4
```

### 场景 C：手动创建 / 查看 / 释放 Swap
```bash
# 创建默认 hybrid Swap（4G zram zstd pri=100 + 8G /swapfile pri=10），30 分钟空闲后自动释放
./scripts/build_swap.sh create --ttl 30m

# 仅创建纯 zram（按物理内存 50% 自动计算大小，lz4 压缩）
./scripts/build_swap.sh create --backend zram --zram-size auto --zram-algo lz4 --ttl 1h

# 创建持久化 hybrid Swap（写入 /etc/fstab、systemd zram 单元与 /etc/sysctl.d/99-ossfs-swap.conf）
./scripts/build_swap.sh create --backend hybrid --persistent

# 查看当前 zram 压缩比、磁盘 Swap、活跃构建租约与 TTL 定时器
./scripts/build_swap.sh status

# 手动一键释放托管的 zram + /swapfile（同时取消 TTL 并清理持久化项）
./scripts/build_swap.sh release
```

### 场景 D：包装任意自定义编译/测试命令
```bash
# 用 hybrid 临时 Swap 执行自定义命令，结束后自动释放
./scripts/build_swap.sh run --auto-release -- ninja -C build -j4 ossfs2-test

# 使用独立临时文件路径与纯 zram
./scripts/build_swap.sh run --backend zram --zram-size 4G --auto-release -- make -C build -j4
```

### 场景 E：演练模式（仅打印将执行的步骤，不做任何修改）
```bash
./scripts/build_swap.sh fast-build --config scripts/build_swap.conf --dry-run
./scripts/fast_build.sh build --swap-dry-run ossfs2
```

---

## 4. 子命令总览

| 子命令 | 别名 | 说明 |
| :--- | :--- | :--- |
| `create` | `up`, `enable` | 创建并启用 `hybrid` / `zram` / `file` Swap；若已启用且规格一致则直接复用（并刷新 TTL） |
| `release` | `down`, `remove`, `delete`, `clean` | 取消 TTL、`swapoff`、重置托管 `zram`、删除托管 Swap 文件、清理持久化配置并恢复原 `vm.swappiness` |
| `status` | `show`, `info` | 显示后端模式、`zram` 实时压缩统计、Swap 文件、`/etc/fstab`、活跃租约、TTL 定时器及 `swapon --show` / `free -h` |
| `run` | — | 在 `--` 后执行任意命令，自动获取/释放租约 |
| `fast-build` | — | 自动检测 GCC 13、按需执行 CMake 配置（Fast Dev + PCH + ccache）并运行 Ninja 编译 |

---

## 5. 配置参数参考

### 5.1 Swap 管理参数

| CLI 参数 | 环境变量 | 配置文件键名 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `--config FILE` | `OSSFS_SWAP_CONFIG` | — | 空 | 加载 `KEY=VALUE` 配置文件 |
| `--backend MODE` | `OSSFS_SWAP_BACKEND` | `SWAP_BACKEND` | `hybrid` | 后端模式：`hybrid` / `zram` / `file` |
| `--zram-size SIZE\|PCT\|auto` | `OSSFS_ZRAM_SIZE` | `ZRAM_SIZE` | `4G` | ZRAM 未压缩容量，支持 `4G`/`2048M`/`50%`/`auto`（`auto` 取物理内存 50%，范围 512M–8G） |
| `--zram-algo ALGO` | `OSSFS_ZRAM_ALGO` | `ZRAM_ALGO` | `zstd` | ZRAM 压缩算法（`zstd`/`lz4`/`lzo-rle`/`lzo`，内核不支持时自动降级回退） |
| `--zram-priority N` | `OSSFS_ZRAM_PRIORITY` | `ZRAM_PRIORITY` | `100` | ZRAM 的 `swapon -p` 优先级（高于磁盘层以确保优先压缩进内存） |
| `--zram-device DEV\|auto` | `OSSFS_ZRAM_DEVICE` | `ZRAM_DEVICE` | `auto` | 指定 `/dev/zramN` 或 `auto`（自动通过 `zramctl --find` 分配空闲设备，不干扰系统已有 zram） |
| `--path PATH` | `OSSFS_SWAP_FILE` | `SWAP_PATH` | `/swapfile` | 磁盘 Swap 文件绝对路径 |
| `--size SIZE` | `OSSFS_SWAP_SIZE` | `SWAP_SIZE` | `8G` | 磁盘 Swap 文件大小，支持 `G`/`M`/`K`/`B`（最小 `64M`） |
| `--priority N` | `OSSFS_SWAP_PRIORITY` | `SWAP_PRIORITY` | `hybrid` 下为 `10`，`file` 下不设 | 磁盘 Swap 文件的 `swapon -p` 优先级 |
| `--swappiness N\|auto\|keep` | `OSSFS_SWAPPINESS` | `SWAPPINESS` | `auto` | `auto` 在 `hybrid`/`zram` 下设为 `60`（优先压缩冷页保住头文件/PCH 页缓存），在 `file` 下设为 `10` |
| `--min-free-gb N` | `OSSFS_SWAP_MIN_FREE_GB` | `MIN_FREE_GB` | `2` | 创建磁盘 Swap 文件前要求所在分区至少保留 N GiB 余量 |
| `--only-if-ram-below-gb N` | `OSSFS_SWAP_ONLY_IF_RAM_BELOW_GB` | `ONLY_IF_RAM_BELOW_GB` | `0` | 物理内存 ≥ N GiB 时自动跳过创建（`0` 表示总是创建） |
| `--persistent` / `--no-persistent` | `OSSFS_SWAP_PERSISTENT` | `PERSISTENT` | `0` | 是否持久化（磁盘层写 `/etc/fstab`，zram 层写 `systemd` unit，sysctl 写 `99-ossfs-swap.conf`） |
| `--ttl DURATION` | `OSSFS_SWAP_TTL` | `SWAP_TTL` | 空（conf 中 `2h`） | 空闲过期自动释放时长（如 `30m`、`2h`、`3600s`；`0` 关闭） |
| `--auto-release` / `--keep` | — | — | `run`/`fast-build` 无 TTL 且非持久化时默认释放 | 控制命令退出后立即释放还是保留 |
| `--preserve-preexisting` | — | — | 关闭（`fast_build.sh` 开启） | 分别保护已有外部/持久化磁盘 Swap 或外部 zram，不删改用户原有 Swap |
| `--restore-swappiness` / `--no-restore-swappiness` | `OSSFS_SWAP_RESTORE_SWAPPINESS` | `RESTORE_SWAPPINESS` | `1` | 释放时是否恢复创建前的 `vm.swappiness` |
| `--keep-fstab` | — | — | 关闭 | `release` 时不删除 `/etc/fstab` 记录 |
| `--if-idle` | — | — | 关闭 | `release` 时若仍有活跃构建租约则跳过 |
| `--force` | — | — | 关闭 | 大小/算法不一致时强制重建，或忽略释放前的软检查 |
| `--dry-run` | — | — | 关闭 | 仅打印操作计划，不修改系统状态 |

> `scripts/fast_build.sh` 透传参数对照：`--swap-backend`、`--zram-size`、`--zram-algo`、`--zram-priority`、`--zram-device`、`--swap-size`、`--swap-path`、`--swap-priority`、`--swap-ttl`、`--swap-swappiness`、`--swap-auto-release`、`--swap-persistent`、`--swap-keep`、`--swap-force`、`--swap-dry-run`、`--no-swap`。

### 5.2 `fast-build` 编译参数

| CLI 参数 | 环境变量 | 配置文件键名 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `--build-dir DIR` | `OSSFS_BUILD_DIR` | `BUILD_DIR` | `<repo>/build` | CMake 构建目录 |
| `-j`, `--jobs N` | `OSSFS_JOBS` | `BUILD_JOBS` | `nproc` | Ninja 并发任务数 |
| `--pch` / `--no-pch` | `OSSFS_ENABLE_PCH` | `ENABLE_PCH` | `1`（开启） | 是否开启 STL + PhotonLibOS 预编译头 |
| `--ultra-fast` | — | `ULTRA_FAST` | `0` | 改用 `-DOSSFS_ULTRA_FAST_BUILD=ON`（`-O0 -g0`） |
| `--ccache` / `--no-ccache` | `ENABLE_CCACHE` | `ENABLE_CCACHE` | `1`（开启） | 是否启用 `ccache` |
| `--reconfigure` | — | — | 关闭 | 即使已有 `build.ninja` 也强制重跑 CMake |
| `--cc COMPILER` | `CC` | `BUILD_CC` | 优先 `gcc-13`，否则 `gcc` | 指定 C 编译器 |
| `--cxx COMPILER` | `CXX` | `BUILD_CXX` | 优先 `g++-13`，否则 `g++` | 指定 C++ 编译器 |
| `--libfuse-tag TAG` | `OSSFS_LIBFUSE_GIT_TAG` | `LIBFUSE_TAG` | `master` | `libfuse` Git 分支/标签 |
| `--target NAME` | — | — | 全部目标 | 指定 Ninja 目标（可重复传入多个） |

---

## 6. 安全与并发保护机制

1. **多终端并发安全**：通过 `/run/ossfs-build-swap/<hash>.lock`（`flock`）串行化创建/释放，并在 `holders/` 目录记录当前 `run` / `fast-build` 的活跃 PID 租约；最后一个构建退出前不会提前释放 Swap，已退出的残留 PID 会自动清理。
2. **保护已有系统 Swap**：
   - `zram` 默认使用 `zramctl --find` 分配空闲设备，并在 `meta` 中记录 `ZRAM_DEV` 与 `ZRAM_MANAGED=1`，绝不误重置 `systemd-zram-generator` 等系统自带 zram 设备；
   - `--preserve-preexisting` 分别检查磁盘层与 `zram` 层：若已有外部持久化 `/swapfile`，新建临时 `zram` 过期释放时只会释放临时 `zram`，原 `/swapfile` 原样保留。
3. **防误删与防打满磁盘 / OOM**：
   - 拒绝相对路径、`/`、软链接及非普通文件；
   - 释放前统计所有待关闭 Swap 层的总 `USED`，校验 `TotalSwapUsed < MemAvailable`，避免强行 `swapoff` 触发 OOM；
   - 创建磁盘层前检查分区余量满足 `SWAP_SIZE + MIN_FREE_GB`；`btrfs` 自动 `chattr +C`，`fallocate` 失败自动回退 `dd`。
4. **优雅降级**：`hybrid` 模式下若宿主机/容器无 `zram` 模块或 `zramctl`，自动打印告警并回退到磁盘 Swap 文件继续编译，不会中断构建；若内核不支持指定压缩算法（如 `zstd`），自动按 `zstd -> lz4 -> lzo-rle -> lzo` 顺序回退。
5. **TTL 定时器**：优先使用 `systemd-run` 临时定时器（可通过 `journalctl -u 'ossfs-swap-ttl-*'` 查看执行日志），在无 systemd 的容器环境中自动回退为后台 `sleep` 进程。

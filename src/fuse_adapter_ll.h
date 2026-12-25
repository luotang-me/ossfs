/*
 * Copyright 2025 The Ossfs Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <functional>
#include <unordered_map>
#include <vector>

#include "common/filesystem.h"
#include "common/fuse.h"
#include "fuse_passthrough.h"

// Readdirplus mode for FUSE_CAP_READDIRPLUS negotiation.
enum class ReaddirplusMode {
  kOff,   // Disabled: kernel uses plain READDIR.
  kOn,    // Always use READDIRPLUS (includes entry attributes).
  kAuto,  // Adaptive: kernel chooses READDIR or READDIRPLUS based on usage.
};

// Mode for FUSE-over-io_uring (Linux 6.14+ & libfuse 3.18+).
enum class FuseIoUringMode {
  kOff,
  kAuto,
  kOn,
};

struct FuseLLOptions {
  uint64_t attr_timeout = 60;
  uint64_t entry_timeout = 60;
  uint64_t negative_timeout = 0;
  ReaddirplusMode readdirplus = ReaddirplusMode::kOn;
  bool ignore_fsync = true;
  bool ignore_flush = false;
  bool replace_unresolved_uid_gid = false;
  bool enable_flock = false;
  bool direct_io = false;
  bool writeback_cache = false;
  // P0 FUSE tuning options (inspired by ByteFUSE/DADI/3FS):
  bool clone_fd = true;
  bool splice_write = true;
  bool explicit_inval_data = false;
  bool parallel_direct_writes = true;
  uint32_t max_background = 256;
  uint32_t congestion_threshold = 0;  // 0 = auto 75% of max_background
  uint32_t max_readahead = 64U * 1024U * 1024U;
  uint32_t max_write = 1024U * 1024U;
  // P1/P2 higher-kernel FUSE evolution options (Linux 6.2+/6.9+/6.14+/7.3+):
  bool passthrough = true;
  bool passthrough_write = false;
  bool no_open = false;
  bool no_opendir = false;
  bool readonly = false;
  bool handle_killpriv = false;
  FuseIoUringMode io_uring = FuseIoUringMode::kAuto;
  uint32_t io_uring_q_depth = 16;
  int32_t io_uring_async_workers = -1;
  FuseIoUringMode io_uring_bufpool = FuseIoUringMode::kAuto;
  bool no_interrupt = false;
  bool direct_io_allow_mmap = true;
  // P0 Linux FUSE evolution options (BDI, ATOMIC_O_TRUNC, EXPIRE_ONLY,
  // ALLOW_IDMAP/DONT_MASK, skip redundant FUSE_ACCESS):
  std::string mountpoint;
  int64_t bdi_read_ahead_kb = -1;
  int32_t bdi_max_ratio = -1;
  int32_t bdi_min_ratio = -1;
  int32_t bdi_strict_limit = -1;
  bool atomic_o_trunc = true;
  bool allow_idmap = false;
  bool dont_mask = false;
  bool skip_access = false;
  // P1 Linux FUSE data-plane evolution options:
  uint32_t passthrough_backing_pool_size = 128;
  bool notify_store = false;
  bool io_uring_sqpoll = false;
  bool ignore_open_flags = false;
  // P2 forward kernel data-plane options:
  FuseIoUringMode io_uring_kmbuf = FuseIoUringMode::kAuto;
  FuseIoUringMode iomap = FuseIoUringMode::kAuto;
  // P0-4 Inflight FUSE op hang monitor threshold (ms; 0 = disabled):
  uint64_t slow_req_threshold_ms = 30000;
};

struct FuseNegotiatedCaps {
  uint32_t proto_major = 0;
  uint32_t proto_minor = 0;
  uint32_t max_background = 0;
  uint32_t congestion_threshold = 0;
  uint32_t max_readahead = 0;
  uint32_t max_write = 0;
  uint32_t max_backing_stack_depth = 0;
  uint32_t io_uring_async_workers = 0;
  bool splice_read = false;
  bool splice_write = false;
  bool explicit_inval_data = false;
  bool auto_inval_data = false;
  bool async_dio = false;
  bool writeback_cache = false;
  bool direct_io_allow_mmap = false;
  bool passthrough = false;
  bool passthrough_write = false;
  bool no_open = false;
  bool no_opendir = false;
  bool handle_killpriv = false;
  bool handle_killpriv_v1 = false;
  bool handle_killpriv_v2 = false;
  bool posix_locks = false;
  bool flock_locks = false;
  bool ioctl_dir = false;
  bool io_uring = false;
  bool io_uring_bufpool = false;
  bool io_uring_single_issuer = false;
  bool no_interrupt = false;
  bool clone_fd = false;
  bool atomic_o_trunc = false;
  bool expire_only = false;
  bool allow_idmap = false;
  bool dont_mask = false;
  bool skip_access = false;
  uint32_t passthrough_backing_pool_size = 0;
  bool notify_store = false;
  bool io_uring_sqpoll = false;
  bool ignore_open_flags = false;
  bool io_uring_kmbuf = false;
  bool iomap = false;
};

struct FuseLiveHandleInfo {
  uint64_t fh = 0;
  uint64_t nodeid = 0;
  int32_t flags = 0;
  bool dead = false;
};

struct FuseLiveDirHandleInfo {
  uint64_t fh = 0;
  uint64_t nodeid = 0;
  bool dead = false;
};

FuseNegotiatedCaps get_fuse_negotiated_caps();

// P2-3: Runtime capability probe for Linux 6.9+/6.14+/6.18+/7.x FUSE features
// (FUSE_PASSTHROUGH, FUSE_OVER_IO_URING, kernel-managed io_uring bufpool/kmbuf,
// and forward FUSE_IOMAP readiness).
struct AdvancedFuseFeatures {
  int kernel_major = 0;
  int kernel_minor = 0;
  bool libfuse_passthrough_compiled = false;
  bool libfuse_io_uring_compiled = false;
  bool libfuse_kmbuf_compiled = false;
  bool libfuse_iomap_compiled = false;
  bool kernel_fuse_uring_enabled = false;
  bool kernel_kmbuf_ready = false;
  bool kernel_iomap_ready = false;
};
AdvancedFuseFeatures probe_advanced_fuse_features(
    const std::string &uring_sysfs_path =
        "/sys/module/fuse/parameters/enable_uring");

// Smooth upgrade live-handle tracking & legacy-fh remapping (files & dirs).
std::vector<FuseLiveHandleInfo> snapshot_fuse_live_handles();
void install_upgraded_fuse_handles(
    const std::unordered_map<uint64_t, void *> &remapped,
    const std::vector<FuseLiveHandleInfo> &live_info);
std::vector<FuseLiveDirHandleInfo> snapshot_fuse_live_dir_handles();
void install_upgraded_fuse_dir_handles(
    const std::unordered_map<uint64_t, void *> &remapped,
    const std::vector<FuseLiveDirHandleInfo> &live_info);
void clear_upgraded_fuse_handles();

// Checked resolution helpers (also used by unit tests to verify dead tombstones
// never fall through to dereferencing raw legacy pointers).
void *resolve_upgraded_fuse_fh_checked(uint64_t raw_fh, bool *is_dead);
void *take_upgraded_fuse_fh_checked(uint64_t raw_fh, bool *is_dead);
void *resolve_upgraded_fuse_dir_fh_checked(uint64_t raw_fh, bool *is_dead);
void *take_upgraded_fuse_dir_fh_checked(uint64_t raw_fh, bool *is_dead);

// Strict live-handle guard for systemd FDSTORE=1 crash recovery: rejects any
// raw fi->fh not opened by this process (pre-crash heap pointers) as dead
// (-ESTALE on read/write/readdir, 0 on flush/release/releasedir).
void set_fuse_strict_live_handle_guard(bool enabled);
bool is_fuse_strict_live_handle_guard_enabled();

// Optional callback invoked once FUSE_INIT finishes negotiating caps.
void set_fuse_init_complete_callback(
    std::function<void(const FuseNegotiatedCaps &)> cb);

// Smooth upgrade FUSE_PASSTHROUGH safety & state migration:
// Atomically freezes new write-passthrough attaches; returns false if any
// write-passthrough handle is currently active (caller rejects HANDOFF).
bool begin_smooth_upgrade_write_pt_freeze();
void cancel_smooth_upgrade_write_pt_freeze();
void snapshot_fuse_passthrough_for_upgrade(
    std::vector<OssFileSystem::FusePassthroughTracker::UpgradeBackingSnapshot>
        *backings,
    std::vector<OssFileSystem::FusePassthroughTracker::UpgradeHandleSnapshot>
        *handles);
void restore_fuse_passthrough_from_upgrade(
    const std::vector<
        OssFileSystem::FusePassthroughTracker::UpgradeBackingSnapshot>
        &backings,
    const std::vector<
        OssFileSystem::FusePassthroughTracker::UpgradeHandleSnapshot>
        &handles);
void drain_idle_fuse_passthrough_pool(int fuse_fd);
void enable_fuse_passthrough_fdstore_persist(const std::string &state_path);
void disable_fuse_passthrough_fdstore_persist();
void invalidate_fuse_passthrough_inode(uint64_t ino);
bool restore_fuse_passthrough_from_fdstore(const std::string &state_path,
                                           size_t *backings_restored = nullptr,
                                           size_t *handles_restored = nullptr);
OssFileSystem::FusePassthroughTracker::Stats get_fuse_passthrough_stats();

// Live FUSE transport & passthrough runtime telemetry exposed to cd-status /
// Prometheus metrics (Ch 20.3 observability: actual io_uring request ratio,
// async offload stats, bufpool/kmbuf negotiation, and backing_id pool/FD peak).
struct FuseRuntimeTelemetry {
  uint64_t uring_ops = 0;
  uint64_t dev_fuse_ops = 0;
  uint64_t uring_async_offloaded = 0;
  uint64_t uring_async_inline_fallbacks = 0;
  uint32_t uring_async_workers = 0;
  uint32_t uring_async_in_flight = 0;
  bool uring_negotiated = false;
  bool uring_bufpool_negotiated = false;
  bool uring_kmbuf_negotiated = false;
  OssFileSystem::FusePassthroughTracker::Stats passthrough;
};
FuseRuntimeTelemetry get_fuse_runtime_telemetry();

// Signals the active FUSE loop to stop cleanly for smooth upgrade handoff
// without unmounting /dev/fuse.
void request_fuse_loop_handoff(struct fuse_session *se);
bool is_fuse_loop_handoff_requested();
void reset_fuse_loop_handoff_state();
void set_fuse_loop_threads_hint(int threads);

void set_fuse_ll_fs(IFileSystemFuseLL *fs);

// G71-P1-20: Drain and shut down the asynchronous FORGET/FORGET_MULTI queue.
// Pass reply_on_close=false during recoverable takeover when pending fuse_req_t
// replies must be skipped rather than sent on a handed-over session.
void fuse_adapter_ll_shutdown_forgets(bool reply_on_close = true);

void set_fuse_ll_options(const FuseLLOptions &opts);

struct fuse_lowlevel_ops *get_fuse_ll_oper();

// Hooks for xattr and lock operations are null by default, so the kernel
// receives ENOSYS and stops sending these requests. Enable them only for
// backends that support xattr/locks (HDFS).
void enable_fuse_ll_xattr_and_lock();

// Enables read-only cloud drive metadata xattrs (getxattr/listxattr) and
// server-side copy_file_range for the cloud drive backend.
void enable_fuse_ll_cloud_drive_ops();

// Enables POSIX fcntl(2) byte-range locks and BSD flock(2) for standard OSS
// mounts (independent from xattr hooks).
void enable_fuse_ll_locks_only();

// P30 (P1): Enables native OSS POSIX xattr, copy_file_range, and advisory lock
// hooks (bringing standard OSS mounts to parity with CloudDrive/HDFS).
void enable_fuse_ll_oss_posix_ops(bool enable_xattr, bool enable_locks);

// Disables open/flush/release hooks for stateless read-only FUSE_NO_OPEN_SUPPORT.
void enable_fuse_ll_no_open();

// Disables opendir/releasedir hooks for stateless read-only
// FUSE_NO_OPENDIR_SUPPORT.
void enable_fuse_ll_no_opendir();

// Disables FUSE_ACCESS callback in non-HDFS modes so kernel VFS handles
// access(2) without userspace upcalls.
void disable_fuse_ll_access();

int fuse_session_loop_mt_with_photon(struct fuse_session *se, int threads,
                                     bool clone_fd = true,
                                     void *pre_init(void *) = nullptr,
                                     void *cleanup(void *) = nullptr,
                                     void *user_data = nullptr);

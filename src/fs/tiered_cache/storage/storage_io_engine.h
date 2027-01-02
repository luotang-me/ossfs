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

#include <errno.h>
#include <sys/types.h>
#include <sys/uio.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {
namespace tiered_cache {
namespace storage {

// Underlying storage I/O engine kind for persistent L2 disk/NVMe cache tiers.
// Decouples physical I/O execution (ext4/xfs POSIX buffered/direct, libaio,
// Linux native io_uring, runtime-loaded SPDK NVMe/bdev, or RAM test device)
// from upper cache semantics (SparseFileCacheEngine / ChunkBlockCacheEngine).
enum class StorageIoEngineKind : uint8_t {
  kAuto = 0,           // Probe: spdk:* -> SPDK; io_uring -> libaio -> posix_direct/posix
  kPosixBuffered = 1,  // ext4/xfs POSIX pread/pwrite/preadv/pwritev (PageCache + FD handoff)
  kPosixDirect = 2,    // ext4/xfs or raw block device O_DIRECT synchronous 4K I/O
  kLibAio = 3,         // Linux kernel libaio (io_setup/io_submit/io_getevents + eventfd)
  kIoUring = 4,        // Linux native io_uring (batch SQE/CQE, FixedFiles, RegBufs, SQPOLL/IOPOLL)
  kSpdk = 5,           // Userspace SPDK NVMe / bdev via runtime dlopen + DMA hugepage pool
  kMemory = 6,         // In-memory simulated block device (hermetic UT & ASan/UBSan)
};

inline const char *storage_io_engine_kind_name(StorageIoEngineKind kind) {
  switch (kind) {
    case StorageIoEngineKind::kAuto:
      return "auto";
    case StorageIoEngineKind::kPosixBuffered:
      return "posix";
    case StorageIoEngineKind::kPosixDirect:
      return "posix_direct";
    case StorageIoEngineKind::kLibAio:
      return "libaio";
    case StorageIoEngineKind::kIoUring:
      return "io_uring";
    case StorageIoEngineKind::kSpdk:
      return "spdk";
    case StorageIoEngineKind::kMemory:
      return "memory";
    default:
      return "unknown";
  }
}

inline StorageIoEngineKind parse_storage_io_engine_kind(std::string_view s) {
  if (s == "auto") return StorageIoEngineKind::kAuto;
  if (s == "posix" || s == "posix_buffered" || s == "psync" || s == "file") {
    return StorageIoEngineKind::kPosixBuffered;
  }
  if (s == "posix_direct" || s == "direct" || s == "o_direct") {
    return StorageIoEngineKind::kPosixDirect;
  }
  if (s == "libaio" || s == "aio") return StorageIoEngineKind::kLibAio;
  if (s == "io_uring" || s == "uring" || s == "iouring") {
    return StorageIoEngineKind::kIoUring;
  }
  if (s == "spdk" || s == "spdk_bdev" || s == "spdk_nvme" || s == "nvme") {
    return StorageIoEngineKind::kSpdk;
  }
  if (s == "memory" || s == "mem" || s == "ram") {
    return StorageIoEngineKind::kMemory;
  }
  return StorageIoEngineKind::kPosixBuffered;
}

// SPDK reactor polling strategy (inspired by ByteStore BlobChunkIOSystem
// busy-poll vs SataStoreChunkIOSystem interrupt-mode polling).
enum class SpdkPollMode : uint8_t {
  kHybrid = 0,     // Active micro-spin while inflight > 0, sleep when idle (default)
  kPolling = 1,    // Pure busy-poll loop for dedicated-core ultra-low tail latency
  kInterrupt = 2,  // Interrupt/event-driven polling (spdk_thread_create_interrupt / sleep wait)
};

inline const char *spdk_poll_mode_name(SpdkPollMode m) {
  switch (m) {
    case SpdkPollMode::kHybrid:
      return "hybrid";
    case SpdkPollMode::kPolling:
      return "polling";
    case SpdkPollMode::kInterrupt:
      return "interrupt";
    default:
      return "unknown";
  }
}

inline SpdkPollMode parse_spdk_poll_mode(std::string_view s) {
  if (s == "polling" || s == "poll" || s == "busy") {
    return SpdkPollMode::kPolling;
  }
  if (s == "interrupt" || s == "intr" || s == "epoll") {
    return SpdkPollMode::kInterrupt;
  }
  return SpdkPollMode::kHybrid;
}

// Per-request I/O priority class used by QosIoEngineDecorator & schedulers.
enum class IoPriority : uint8_t {
  kForegroundRead = 0,   // Highest: FUSE / P2P user read
  kForegroundWrite = 1,  // High: synchronous foreground write
  kPrefetch = 2,         // Medium: background adaptive prefetch
  kAsyncWriteback = 3,   // Low: L1->L2 async write-behind
  kBackgroundGc = 4,     // Lowest: eviction discard / compaction / scrub
};

inline const char *io_priority_name(IoPriority p) {
  switch (p) {
    case IoPriority::kForegroundRead:
      return "fg_read";
    case IoPriority::kForegroundWrite:
      return "fg_write";
    case IoPriority::kPrefetch:
      return "prefetch";
    case IoPriority::kAsyncWriteback:
      return "async_wb";
    case IoPriority::kBackgroundGc:
      return "bg_gc";
    default:
      return "unknown";
  }
}

struct IoEngineCapabilities {
  uint32_t logical_block_size = 4096;
  uint32_t dma_alignment = 4096;
  uint32_t max_io_depth = 64;
  uint32_t max_sgl_entries = 16;
  bool requires_aligned_io = false;
  bool supports_native_async = false;
  bool supports_fd_handoff = false;
  bool supports_discard = false;
  bool supports_registered_bufs = false;
  bool is_block_device = false;
};

struct StorageIoRequest {
  enum class Op : uint8_t {
    kRead = 0,
    kWrite = 1,
    kFdatasync = 2,
    kDiscard = 3,
  };

  Op op = Op::kRead;
  int64_t handle_id = 0;  // 0 for single backing file/raw block dev/SPDK; >0 for multi-file
  uint64_t offset = 0;
  void *buf = nullptr;                 // Single contiguous buffer (mutually exclusive with iov)
  const struct iovec *iov = nullptr;   // Scatter-gather iovec list
  int iovcnt = 0;
  size_t length = 0;
  IoPriority priority = IoPriority::kForegroundRead;
  int16_t fixed_buf_index = -1;  // >= 0 if buf belongs to an io_uring registered fixed slab
  uint32_t flags = 0;

  // Output fields populated on completion:
  ssize_t result = 0;       // >= 0 bytes transferred (or 0 for sync/discard), < 0 -errno
  uint64_t latency_us = 0;
  std::function<void(ssize_t)> on_done;  // Optional completion callback
};

// DMA / block-aligned buffer pool interface.
class IAlignedBufferPool {
 public:
  virtual ~IAlignedBufferPool() = default;
  virtual void *allocate(size_t bytes, int16_t *fixed_buf_idx_out = nullptr) = 0;
  virtual void deallocate(void *ptr, size_t bytes,
                          int16_t fixed_buf_idx = -1) = 0;
  virtual size_t alignment() const = 0;
  virtual size_t cached_bytes() const = 0;
};

// Generic 4 KiB-aligned POSIX buffer pool with bounded size-binned freelist.
class PosixAlignedBufferPool : public IAlignedBufferPool {
 public:
  explicit PosixAlignedBufferPool(size_t alignment = 4096,
                                  size_t max_cached_bytes = 32ULL * 1024 * 1024);
  ~PosixAlignedBufferPool() override;

  void *allocate(size_t bytes, int16_t *fixed_buf_idx_out = nullptr) override;
  void deallocate(void *ptr, size_t bytes,
                  int16_t fixed_buf_idx = -1) override;
  size_t alignment() const override { return alignment_; }
  size_t cached_bytes() const override {
    return cached_bytes_.load(std::memory_order_relaxed);
  }

 private:
  size_t alignment_;
  size_t max_cached_bytes_;
  mutable std::mutex mu_;
  std::unordered_map<size_t, std::vector<void *>> bins_;
  std::atomic<size_t> cached_bytes_{0};
};

// RAII guard for aligned bounce/DMA buffers.
class AlignedBufferGuard {
 public:
  AlignedBufferGuard() = default;
  AlignedBufferGuard(IAlignedBufferPool *pool, size_t bytes) : pool_(pool) {
    if (pool_ && bytes > 0) {
      size_ = bytes;
      ptr_ = pool_->allocate(bytes, &fixed_idx_);
    }
  }
  ~AlignedBufferGuard() { reset(); }

  AlignedBufferGuard(const AlignedBufferGuard &) = delete;
  AlignedBufferGuard &operator=(const AlignedBufferGuard &) = delete;
  AlignedBufferGuard(AlignedBufferGuard &&o) noexcept
      : pool_(o.pool_),
        ptr_(o.ptr_),
        size_(o.size_),
        fixed_idx_(o.fixed_idx_) {
    o.pool_ = nullptr;
    o.ptr_ = nullptr;
    o.size_ = 0;
    o.fixed_idx_ = -1;
  }
  AlignedBufferGuard &operator=(AlignedBufferGuard &&o) noexcept {
    if (this != &o) {
      reset();
      pool_ = o.pool_;
      ptr_ = o.ptr_;
      size_ = o.size_;
      fixed_idx_ = o.fixed_idx_;
      o.pool_ = nullptr;
      o.ptr_ = nullptr;
      o.size_ = 0;
      o.fixed_idx_ = -1;
    }
    return *this;
  }

  void reset() {
    if (pool_ && ptr_) {
      pool_->deallocate(ptr_, size_, fixed_idx_);
    }
    pool_ = nullptr;
    ptr_ = nullptr;
    size_ = 0;
    fixed_idx_ = -1;
  }

  void *data() const { return ptr_; }
  size_t size() const { return size_; }
  int16_t fixed_buf_index() const { return fixed_idx_; }
  bool valid() const { return ptr_ != nullptr; }

 private:
  IAlignedBufferPool *pool_ = nullptr;
  void *ptr_ = nullptr;
  size_t size_ = 0;
  int16_t fixed_idx_ = -1;
};

struct StorageIoEngineOptions {
  StorageIoEngineKind kind = StorageIoEngineKind::kPosixBuffered;
  std::string device_path;  // Single file (/nvme/cache.dat), raw block dev (/dev/nvme0n1), or spdk:...
  std::string base_dir;     // Directory root for multi-file POSIX mode (optional if device_path set)
  uint64_t capacity_bytes = 0;       // Target capacity for file creation / RAM device (0 = detect)
  uint32_t logical_block_size = 4096;
  uint32_t io_depth = 64;
  uint32_t num_queues = 8;           // Parallel ring/context pool width for libaio / io_uring
  bool direct_io = true;             // O_DIRECT when supported (ignored in kPosixBuffered)
  bool create_if_missing = true;
  bool preallocate = false;          // fallocate() upfront on regular files
  bool io_uring_sqpoll = false;      // IORING_SETUP_SQPOLL
  bool io_uring_iopoll = false;      // IORING_SETUP_IOPOLL (requires O_DIRECT)
  bool io_uring_register_files = true;
  bool io_uring_register_buffers = true;
  uint32_t io_uring_reg_buf_count = 16;
  size_t io_uring_reg_buf_size = 1024ULL * 1024;  // 1 MiB per registered fixed buffer
  bool libaio_use_eventfd = true;
  // SPDK runtime & dedicated reactor options:
  SpdkPollMode spdk_poll_mode = SpdkPollMode::kHybrid;
  uint32_t spdk_reactor_threads = 1;       // 1..8 dedicated SPDK reactor workers
  uint32_t spdk_mem_mb = 512;              // DPDK hugepage memory budget (MiB)
  uint64_t spdk_io_timeout_ms = 5000;      // In-flight I/O watchdog timeout (0 = off)
  uint32_t spdk_interrupt_wait_us = 200;   // Interrupt/hybrid idle wait timeout (us)
  bool spdk_enable_wrr = false;            // Enable NVMe WRR / priority channel isolation
  uint64_t qos_fg_read_mbps = 0;           // 0 = unlimited
  uint64_t qos_bg_write_mbps = 0;          // 0 = unlimited
  uint64_t bypass_slow_ms = 0;             // > 0 wraps SlidingBypassIoDecorator
  bool enable_metrics_decorator = true;
  bool allow_direct_io_fallback = true;    // Fallback to buffered if FS rejects O_DIRECT (e.g. tmpfs)
};

// Abstract pluggable Storage I/O Engine interface.
class IStorageIoEngine {
 public:
  virtual ~IStorageIoEngine() = default;

  virtual StorageIoEngineKind kind() const = 0;
  virtual std::string name() const = 0;
  virtual IoEngineCapabilities capabilities() const = 0;

  virtual int init() = 0;
  virtual void close() = 0;
  virtual bool is_open() const = 0;
  virtual uint64_t capacity_bytes() const = 0;

  // Handle lifecycle:
  // - Single-device/single-file engines use handle_id = 0 implicitly.
  // - Multi-file engines allocate positive handle IDs via open_handle().
  virtual int open_handle(const std::string &rel_path, bool create,
                          uint64_t prealloc_bytes, int64_t *handle_out) = 0;
  virtual void close_handle(int64_t handle_id) = 0;
  virtual int remove_handle(const std::string &rel_path) = 0;

  // Duplicates underlying POSIX file descriptor (O_CLOEXEC) when supported
  // (ext4/xfs POSIX file backends) for FUSE splice / FUSE_PASSTHROUGH / sendfile.
  virtual int dup_posix_fd(int64_t handle_id, int *fd_out) {
    (void)handle_id;
    (void)fd_out;
    return -EOPNOTSUPP;
  }

  // Core batched I/O submission API. Populates reqs[i].result & reqs[i].latency_us
  // and invokes reqs[i].on_done (if set) for every request in [0, count).
  // Returns number of requests attempted (count) or negative -errno on fatal setup error.
  virtual int submit_batch(StorageIoRequest *reqs, size_t count) = 0;

  // Convenience single-request helpers with automatic 4 KiB unaligned bounce
  // handling whenever capabilities().requires_aligned_io is true.
  ssize_t pread(int64_t handle, uint64_t offset, void *dst, size_t len,
                IoPriority prio = IoPriority::kForegroundRead);
  ssize_t pwrite(int64_t handle, uint64_t offset, const void *src, size_t len,
                 IoPriority prio = IoPriority::kForegroundWrite);
  int fdatasync(int64_t handle,
                IoPriority prio = IoPriority::kForegroundWrite);
  int discard(int64_t handle, uint64_t offset, uint64_t len,
              IoPriority prio = IoPriority::kBackgroundGc);

  virtual IAlignedBufferPool *buffer_pool() = 0;
  virtual std::string stats_json() const = 0;
  virtual void append_prometheus_metrics(std::string &out,
                                         const std::string &prefix) const = 0;
};

// Factory that instantiates the requested backend (with kAuto probing &
// graceful fallback) and optionally wraps Metric / QoS / SlidingBypass decorators.
std::shared_ptr<IStorageIoEngine> create_storage_io_engine(
    const StorageIoEngineOptions &opts, std::string *error_out = nullptr);

}  // namespace storage
}  // namespace tiered_cache
}  // namespace OssFileSystem

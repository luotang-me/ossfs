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

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include "common/dma_safety.h"
#include "storage_io_engine.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace storage {

enum class SpdkTargetMode : uint8_t {
  kBdev = 0,        // "spdk:bdev:<name>" or "spdk:<name>"
  kBdevJson = 1,    // "spdk:json:<config_path>:<bdev_name>"
  kNvmePcie = 2,    // "spdk:trtype:PCIe traddr:0000:81:00.0" or "spdk:nvme:0000:81:00.0"
  kBdevUring = 3,   // "spdk:uring:<dev_or_file_path>[:<block_size>]"
  kBdevAio = 4,     // "spdk:aio:<dev_or_file_path>[:<block_size>]"
  kBdevMalloc = 5,  // "spdk:malloc:<name>:<size_mb>[:<block_size>]"
};

inline const char *spdk_target_mode_name(SpdkTargetMode m) {
  switch (m) {
    case SpdkTargetMode::kBdev:
      return "bdev";
    case SpdkTargetMode::kBdevJson:
      return "bdev_json";
    case SpdkTargetMode::kNvmePcie:
      return "nvme_pcie";
    case SpdkTargetMode::kBdevUring:
      return "bdev_uring";
    case SpdkTargetMode::kBdevAio:
      return "bdev_aio";
    case SpdkTargetMode::kBdevMalloc:
      return "bdev_malloc";
    default:
      return "unknown";
  }
}

enum class SpdkEventType : int {
  kRemove = 1,      // SPDK_BDEV_EVENT_REMOVE (hot-remove / drive offline)
  kResize = 2,      // SPDK_BDEV_EVENT_RESIZE
  kMediaError = 3,  // Fatal controller / media fault
};

struct SpdkTargetSpec {
  SpdkTargetMode mode = SpdkTargetMode::kBdev;
  std::string target_name;       // bdev name (or PCIe BDF for kNvmePcie)
  std::string json_config_path;  // optional JSON config path for kBdevJson
  std::string transport_id;      // canonical SPDK trid string for kNvmePcie
  std::string backing_path;      // device/file path for kBdevUring / kBdevAio
  uint64_t malloc_size_mb = 0;   // size in MiB for kBdevMalloc
  uint32_t block_size_hint = 0;  // optional explicit block size (512/4096)
};

// Pure testable URI parser for SPDK bdev / JSON / PCIe NVMe / uring / aio / malloc specs.
bool parse_spdk_target_spec(std::string_view spec, SpdkTargetSpec *out);

// Runtime-loaded / injectable SPDK operations vtable (zero compile-time SPDK
// dependency, matching rdma_rc_transport.h's IbvLoader dlopen paradigm).
//
// Core operations (open_target, close_target, submit_read, submit_write,
// poll_completions) are mandatory. Extended operations (per-reactor context,
// native SGL readv/writev, event callback, DMA mem registration, health check)
// are optional and automatically activated when populated.
struct SpdkOps {
  using CompletionFn = void (*)(void *ctx, int status);
  using EventFn = void (*)(int event_type, void *event_ctx);

  // DMA memory allocator (spdk_dma_zmalloc / spdk_dma_free):
  void *(*dma_zmalloc)(size_t size, size_t align, uint64_t *phys_addr) = nullptr;
  void (*dma_free)(void *buf) = nullptr;

  // Optional external DMA memory registration (spdk_mem_register / unregister):
  int (*mem_register)(void *vaddr, size_t len) = nullptr;
  int (*mem_unregister)(void *vaddr, size_t len) = nullptr;

  // Unified target open/close/geometry (dispatches to spdk_bdev or spdk_nvme):
  int (*open_target)(const char *target_spec, uint32_t io_depth,
                     void **target_handle_out, uint64_t *capacity_bytes_out,
                     uint32_t *block_size_out) = nullptr;
  void (*close_target)(void *target_handle) = nullptr;

  // Optional target hot-remove / error event subscription:
  int (*set_event_cb)(void *target_handle, EventFn cb, void *cb_ctx) = nullptr;

  // Optional per-reactor thread + io_channel/qpair lifecycle (called ON reactor thread):
  void *(*create_reactor_context)(void *target_handle, uint32_t reactor_id,
                                  bool interrupt_mode, uint8_t qprio) = nullptr;
  void (*destroy_reactor_context)(void *target_handle,
                                  void *reactor_ctx) = nullptr;
  int (*poll_reactor)(void *target_handle, void *reactor_ctx,
                      uint32_t max_completions,
                      uint32_t interrupt_wait_us) = nullptr;

  // Async I/O submission + poller (offset & len in bytes, aligned to block_size):
  int (*submit_read)(void *target_handle, void *dma_buf, uint64_t offset_bytes,
                     size_t len_bytes, CompletionFn cb, void *cb_ctx) = nullptr;
  int (*submit_write)(void *target_handle, const void *dma_buf,
                      uint64_t offset_bytes, size_t len_bytes, CompletionFn cb,
                      void *cb_ctx) = nullptr;
  int (*submit_flush)(void *target_handle, CompletionFn cb,
                      void *cb_ctx) = nullptr;
  int (*submit_unmap)(void *target_handle, uint64_t offset_bytes,
                      uint64_t len_bytes, CompletionFn cb,
                      void *cb_ctx) = nullptr;
  // Polls completions on target_handle; returns number of completions processed.
  int (*poll_completions)(void *target_handle, uint32_t max_completions) = nullptr;

  // Optional native SGL (scatter-gather) submission + capability check:
  int (*submit_readv)(void *target_handle, const struct iovec *iov, int iovcnt,
                      uint64_t offset_bytes, size_t len_bytes, CompletionFn cb,
                      void *cb_ctx) = nullptr;
  int (*submit_writev)(void *target_handle, const struct iovec *iov, int iovcnt,
                       uint64_t offset_bytes, size_t len_bytes, CompletionFn cb,
                       void *cb_ctx) = nullptr;
  bool (*supports_sgl)(void *target_handle) = nullptr;

  // Optional per-reactor priority-aware submit hooks (used when reactor_ctx != nullptr):
  int (*submit_read_on_reactor)(void *target_handle, void *reactor_ctx,
                                void *dma_buf, uint64_t offset_bytes,
                                size_t len_bytes, CompletionFn cb,
                                void *cb_ctx) = nullptr;
  int (*submit_write_on_reactor)(void *target_handle, void *reactor_ctx,
                                 const void *dma_buf, uint64_t offset_bytes,
                                 size_t len_bytes, CompletionFn cb,
                                 void *cb_ctx) = nullptr;

  // Optional drive health check (0 = healthy, <0 = -errno):
  int (*health_check)(void *target_handle) = nullptr;

  bool valid() const {
    return open_target != nullptr && close_target != nullptr &&
           submit_read != nullptr && submit_write != nullptr &&
           poll_completions != nullptr;
  }
};

// Runtime dlopen loader for SPDK shared libraries (libspdk_env_dpdk.so,
// libspdk_bdev.so, libspdk_nvme.so, libspdk_thread.so, optional bdev modules).
// Safe to call on hosts without SPDK.
class SpdkLoader {
 public:
  static SpdkLoader &global();

  bool available() const { return available_; }
  bool bdev_available() const { return bdev_available_; }
  bool nvme_available() const { return nvme_available_; }
  bool env_init_available() const { return env_init_available_; }
  bool interrupt_mode_available() const { return interrupt_mode_available_; }
  bool bdev_nvme_available() const { return bdev_nvme_available_; }
  bool bdev_uring_available() const { return bdev_uring_available_; }
  bool bdev_aio_available() const { return bdev_aio_available_; }
  bool bdev_malloc_available() const { return bdev_malloc_available_; }
  bool json_config_available() const { return json_config_available_; }
  const std::string &load_error() const { return load_error_; }
  const SpdkOps &ops() const { return ops_; }

 private:
  SpdkLoader();
  bool available_ = false;
  bool bdev_available_ = false;
  bool nvme_available_ = false;
  bool env_init_available_ = false;
  bool interrupt_mode_available_ = false;
  bool bdev_nvme_available_ = false;
  bool bdev_uring_available_ = false;
  bool bdev_aio_available_ = false;
  bool bdev_malloc_available_ = false;
  bool json_config_available_ = false;
  std::string load_error_;
  SpdkOps ops_;
};

// Process-wide SPDK Runtime Environment singleton (inspired by ByteStore SpdkEnv).
// Manages:
//   1. Ref-counted DPDK/SPDK environment initialization (spdk_env_init,
//      spdk_thread_lib_init, control-plane spdk_thread, spdk_bdev_initialize)
//      and graceful teardown.
//   2. Dynamic bdev creation/removal on the control-plane thread (PCIe NVMe,
//      io_uring bdev, AIO bdev, malloc bdev).
//   3. External DMA memory region registry (e.g., L1 SHM hugepage/mmap regions)
//      so L1 SHM -> L2 SPDK transfers can execute zero-copy DMA safely.
class SpdkRuntimeEnv {
 public:
  struct Options {
    uint32_t mem_mb = 512;
    bool enable_interrupt_mode = false;
    bool enable_wrr = false;
    std::string app_name = "ossfs2_spdk";
  };

  static SpdkRuntimeEnv &global();

  // Ref-counted acquisition/release of the real SPDK/DPDK control runtime.
  int acquire(const Options &opts);
  void release();
  bool is_runtime_active() const {
    return runtime_active_.load(std::memory_order_acquire);
  }
  uint32_t ref_count() const {
    return ref_count_.load(std::memory_order_relaxed);
  }

  // Dynamic bdev registration/unregistration on the control-plane thread.
  int ensure_target_bdev(const SpdkTargetSpec &spec, std::string *bdev_name_out);
  void remove_dynamic_bdev(const SpdkTargetSpec &spec,
                           const std::string &bdev_name);

  // External DMA memory region registry (safe to call even before SPDK init;
  // retroactively invokes spdk_mem_register when runtime activates).
  int register_dma_region(void *addr, size_t len,
                          const SpdkOps *ops_override = nullptr);
  void unregister_dma_region(void *addr, size_t len,
                             const SpdkOps *ops_override = nullptr);
  bool is_dma_registered(const void *addr, size_t len) const;
  size_t registered_dma_bytes() const;
  size_t registered_dma_region_count() const;

 private:
  SpdkRuntimeEnv() = default;
  ~SpdkRuntimeEnv();
  SpdkRuntimeEnv(const SpdkRuntimeEnv &) = delete;
  SpdkRuntimeEnv &operator=(const SpdkRuntimeEnv &) = delete;

  struct DmaRegion {
    uintptr_t start = 0;
    uintptr_t end = 0;
    bool spdk_registered = false;
  };

  void control_thread_main(Options opts);

  mutable std::mutex lifecycle_mu_;
  std::atomic<uint32_t> ref_count_{0};
  std::atomic<bool> runtime_active_{false};
  std::atomic<bool> stop_requested_{false};
  std::thread control_thread_;
  std::mutex init_mu_;
  std::condition_variable init_cv_;
  bool init_finished_ = false;
  int init_rc_ = 0;
  void *control_spdk_thread_ = nullptr;
  std::vector<std::string> loaded_json_configs_;

  mutable std::shared_mutex dma_mu_;
  std::vector<DmaRegion> dma_regions_;
  std::atomic<size_t> registered_dma_bytes_{0};
};

// SPDK DMA-aligned buffer pool backed by SpdkOps::dma_zmalloc/dma_free
// (or posix_memalign fallback when custom ops omits dma_zmalloc).
// Tracks active allocations so SpdkIoEngine recognizes pool buffers as
// zero-copy DMA-safe without redundant bounce copies.
class SpdkAlignedBufferPool : public IAlignedBufferPool {
 public:
  SpdkAlignedBufferPool(const SpdkOps *ops, size_t alignment = 4096,
                        size_t max_cached_bytes = 32ULL * 1024 * 1024);
  ~SpdkAlignedBufferPool() override;

  void *allocate(size_t bytes, int16_t *fixed_buf_idx_out = nullptr) override;
  void deallocate(void *ptr, size_t bytes,
                  int16_t fixed_buf_idx = -1) override;
  size_t alignment() const override { return alignment_; }
  size_t cached_bytes() const override {
    return cached_bytes_.load(std::memory_order_relaxed);
  }
  bool owns_buffer(const void *ptr, size_t bytes) const;

 private:
  const SpdkOps *ops_ = nullptr;
  size_t alignment_ = 4096;
  size_t max_cached_bytes_ = 32ULL * 1024 * 1024;
  mutable std::mutex mu_;
  std::unordered_map<size_t, std::vector<void *>> bins_;
  mutable std::shared_mutex alloc_mu_;
  std::unordered_map<uintptr_t, size_t> live_allocs_;
  std::atomic<size_t> cached_bytes_{0};
};

// Userspace SPDK NVMe / bdev Storage I/O Engine with dedicated SPDK Reactor
// threads, priority submission lanes, Polling/Hybrid/Interrupt execution modes,
// DMA zero-copy & transparent bounce, native SGL support, hot-remove fail-open,
// and in-flight I/O watchdog timeout protection.
class SpdkIoEngine : public IStorageIoEngine {
 public:
  explicit SpdkIoEngine(StorageIoEngineOptions opts,
                        const SpdkOps *custom_ops = nullptr);
  ~SpdkIoEngine() override;

  static bool runtime_available() { return SpdkLoader::global().available(); }

  StorageIoEngineKind kind() const override {
    return StorageIoEngineKind::kSpdk;
  }
  std::string name() const override { return "spdk"; }
  IoEngineCapabilities capabilities() const override;

  int init() override;
  void close() override;
  bool is_open() const override {
    return open_.load(std::memory_order_acquire) &&
           !device_removed_.load(std::memory_order_acquire);
  }
  uint64_t capacity_bytes() const override {
    return capacity_bytes_.load(std::memory_order_relaxed);
  }

  int open_handle(const std::string &rel_path, bool create,
                  uint64_t prealloc_bytes, int64_t *handle_out) override;
  void close_handle(int64_t handle_id) override;
  int remove_handle(const std::string &rel_path) override;

  int submit_batch(StorageIoRequest *reqs, size_t count) override;

  IAlignedBufferPool *buffer_pool() override { return pool_.get(); }
  const SpdkTargetSpec &target_spec() const { return target_spec_; }
  SpdkPollMode poll_mode() const { return opts_.spdk_poll_mode; }
  uint32_t reactor_count() const {
    return static_cast<uint32_t>(reactors_.size());
  }
  int health_check() const;
  bool is_device_removed() const {
    return device_removed_.load(std::memory_order_acquire);
  }
  uint64_t inflight_ops() const {
    return inflight_ops_.load(std::memory_order_relaxed);
  }
  uint64_t dma_zero_copy_ops() const {
    return dma_zero_copy_ops_.load(std::memory_order_relaxed);
  }
  uint64_t dma_bounce_ops() const {
    return dma_bounce_ops_.load(std::memory_order_relaxed);
  }
  uint64_t native_sgl_ops() const {
    return native_sgl_ops_.load(std::memory_order_relaxed);
  }
  uint64_t priority_preempt_ops() const {
    return priority_preempt_ops_.load(std::memory_order_relaxed);
  }
  uint64_t io_timeouts() const {
    return io_timeouts_.load(std::memory_order_relaxed);
  }
  DmaTimeoutQuarantine::Stats dma_quarantine_stats() const {
    return dma_quarantine_.stats();
  }
  bool is_dma_quarantine_degraded() const {
    return dma_quarantine_.is_degraded();
  }

  std::string stats_json() const override;
  void append_prometheus_metrics(std::string &out,
                                 const std::string &prefix) const override;

 private:
  struct BatchWaiter;
  struct PendingRequest;
  struct InflightOp;
  struct ReactorWorker;

  static void on_target_event(int event_type, void *ctx);
  static void on_spdk_op_complete(void *ctx, int status);

  bool is_buffer_dma_safe(const void *buf, size_t len,
                          int16_t fixed_buf_idx) const;
  bool are_iovs_native_sgl_safe(const struct iovec *iov, int iovcnt) const;
  void reactor_loop(ReactorWorker *worker);
  void submit_one_on_reactor(ReactorWorker *worker, PendingRequest &&pr);
  void reap_and_check_timeouts(ReactorWorker *worker);

  StorageIoEngineOptions opts_;
  SpdkOps ops_;
  bool uses_custom_ops_ = false;
  bool runtime_env_acquired_ = false;
  SpdkTargetSpec target_spec_;
  std::string active_bdev_name_;
  bool owns_dynamic_bdev_ = false;

  void *target_handle_ = nullptr;
  uint32_t block_size_ = 4096;
  bool target_supports_sgl_ = false;
  std::atomic<bool> open_{false};
  std::atomic<bool> device_removed_{false};
  std::atomic<uint64_t> capacity_bytes_{0};
  std::unique_ptr<SpdkAlignedBufferPool> pool_;

  std::vector<std::unique_ptr<ReactorWorker>> reactors_;
  std::atomic<uint64_t> rr_cursor_{0};

  // Telemetry counters:
  std::atomic<uint64_t> read_ops_{0};
  std::atomic<uint64_t> write_ops_{0};
  std::atomic<uint64_t> sync_ops_{0};
  std::atomic<uint64_t> discard_ops_{0};
  std::atomic<uint64_t> sgl_ops_{0};
  std::atomic<uint64_t> native_sgl_ops_{0};
  std::atomic<uint64_t> batch_submits_{0};
  std::atomic<uint64_t> read_bytes_{0};
  std::atomic<uint64_t> write_bytes_{0};
  std::atomic<uint64_t> errors_{0};
  std::atomic<uint64_t> inflight_ops_{0};
  std::atomic<uint64_t> reactor_polls_{0};
  std::atomic<uint64_t> reactor_sleeps_{0};
  std::atomic<uint64_t> dma_zero_copy_ops_{0};
  std::atomic<uint64_t> dma_bounce_ops_{0};
  std::atomic<uint64_t> priority_preempt_ops_{0};
  std::atomic<uint64_t> io_timeouts_{0};
  DmaTimeoutQuarantine dma_quarantine_;
};

// Convenience alias matching architectural naming in Section 22.52.
using SpdkBdevIoEngine = SpdkIoEngine;

}  // namespace storage
}  // namespace tiered_cache
}  // namespace OssFileSystem

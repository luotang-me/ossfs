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
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

#include "storage_io_engine.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace storage {

// Runtime-loaded / injectable SPDK operations vtable (zero compile-time SPDK
// dependency, matching rdma_rc_transport.h's IbvLoader dlopen paradigm).
//
// Supports both:
//   - spdk_bdev mode:   device_path = "spdk:bdev:<bdev_name>"
//   - spdk_nvme mode:   device_path = "spdk:trtype:PCIe traddr:0000:81:00.0"
//   - mock/injected UT: caller passes a custom SpdkOps implementation for
//                       hermetic & ASan/UBSan verification without VFIO NVMe.
struct SpdkOps {
  using CompletionFn = void (*)(void *ctx, int status);

  // DMA memory allocator (spdk_dma_zmalloc / spdk_dma_free):
  void *(*dma_zmalloc)(size_t size, size_t align, uint64_t *phys_addr) = nullptr;
  void (*dma_free)(void *buf) = nullptr;

  // Unified target open/close/geometry (dispatches to spdk_bdev or spdk_nvme):
  int (*open_target)(const char *target_spec, uint32_t io_depth,
                     void **target_handle_out, uint64_t *capacity_bytes_out,
                     uint32_t *block_size_out) = nullptr;
  void (*close_target)(void *target_handle) = nullptr;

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

  bool valid() const {
    return open_target != nullptr && close_target != nullptr &&
           submit_read != nullptr && submit_write != nullptr &&
           poll_completions != nullptr;
  }
};

// Runtime dlopen loader for SPDK shared libraries (libspdk_env_dpdk.so,
// libspdk_bdev.so, libspdk_nvme.so). Safe to call on hosts without SPDK.
class SpdkLoader {
 public:
  static SpdkLoader &global();

  bool available() const { return available_; }
  const std::string &load_error() const { return load_error_; }
  const SpdkOps &ops() const { return ops_; }

 private:
  SpdkLoader();
  bool available_ = false;
  std::string load_error_;
  SpdkOps ops_;
};

// SPDK DMA-aligned buffer pool backed by SpdkOps::dma_zmalloc/dma_free
// (or posix_memalign fallback when custom ops omits dma_zmalloc).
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

 private:
  const SpdkOps *ops_ = nullptr;
  size_t alignment_ = 4096;
  size_t max_cached_bytes_ = 32ULL * 1024 * 1024;
  mutable std::mutex mu_;
  std::unordered_map<size_t, std::vector<void *>> bins_;
  std::atomic<size_t> cached_bytes_{0};
};

// Userspace SPDK NVMe / bdev Storage I/O Engine.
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
    return open_.load(std::memory_order_acquire);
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
  std::string stats_json() const override;
  void append_prometheus_metrics(std::string &out,
                                 const std::string &prefix) const override;

 private:
  StorageIoEngineOptions opts_;
  SpdkOps ops_;
  void *target_handle_ = nullptr;
  uint32_t block_size_ = 4096;
  std::atomic<bool> open_{false};
  std::atomic<uint64_t> capacity_bytes_{0};
  std::mutex submit_mu_;
  std::unique_ptr<SpdkAlignedBufferPool> pool_;

  std::atomic<uint64_t> read_ops_{0};
  std::atomic<uint64_t> write_ops_{0};
  std::atomic<uint64_t> sync_ops_{0};
  std::atomic<uint64_t> discard_ops_{0};
  std::atomic<uint64_t> batch_submits_{0};
  std::atomic<uint64_t> read_bytes_{0};
  std::atomic<uint64_t> write_bytes_{0};
  std::atomic<uint64_t> errors_{0};
};

}  // namespace storage
}  // namespace tiered_cache
}  // namespace OssFileSystem

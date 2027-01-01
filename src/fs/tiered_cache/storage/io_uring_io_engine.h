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
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "storage_io_engine.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace storage {

// Native Linux io_uring storage I/O engine built directly atop the kernel
// UAPI (<linux/io_uring.h> + raw io_uring_setup / io_uring_enter /
// io_uring_register syscalls) with zero external liburing-dev header dependency.
//
// Capabilities:
//   - Multi-ring pool (num_queues) for lock-partitioned high concurrency.
//   - True batched SQE submission + CQE reaping in a single io_uring_enter.
//   - IOSQE_FIXED_FILE registration for single-file / raw block device mode.
//   - IORING_REGISTER_BUFFERS fixed 4 KiB-aligned DMA buffer pool
//     (IORING_OP_READ_FIXED / IORING_OP_WRITE_FIXED zero-page-pinning path).
//   - Optional IORING_SETUP_SQPOLL & IORING_SETUP_IOPOLL with graceful
//     privilege/filesystem fallback.
class IoUringIoEngine : public IStorageIoEngine {
 public:
  explicit IoUringIoEngine(StorageIoEngineOptions opts);
  ~IoUringIoEngine() override;

  // Lightweight runtime kernel probe (returns false on pre-5.4 kernels or
  // seccomp sandboxes blocking SYS_io_uring_setup).
  static bool probe_supported();

  StorageIoEngineKind kind() const override {
    return StorageIoEngineKind::kIoUring;
  }
  std::string name() const override { return "io_uring"; }
  IoEngineCapabilities capabilities() const override;

  int init() override;
  void close() override;
  bool is_open() const override {
    return open_.load(std::memory_order_acquire);
  }
  uint64_t capacity_bytes() const override {
    return capacity_bytes_.load(std::memory_order_relaxed);
  }
  bool o_direct_active() const { return o_direct_active_; }
  bool sqpoll_active() const { return sqpoll_active_; }
  bool iopoll_active() const { return iopoll_active_; }
  bool fixed_files_active() const { return fixed_files_active_; }
  bool registered_bufs_active() const { return registered_bufs_active_; }

  int open_handle(const std::string &rel_path, bool create,
                  uint64_t prealloc_bytes, int64_t *handle_out) override;
  void close_handle(int64_t handle_id) override;
  int remove_handle(const std::string &rel_path) override;
  int dup_posix_fd(int64_t handle_id, int *fd_out) override;

  int submit_batch(StorageIoRequest *reqs, size_t count) override;

  IAlignedBufferPool *buffer_pool() override;
  std::string stats_json() const override;
  void append_prometheus_metrics(std::string &out,
                                 const std::string &prefix) const override;

 private:
  struct UringInstance;
  class RegisteredBufferPool;

  int resolve_fd(int64_t handle_id) const;
  int submit_ring_chunk(UringInstance *ring, StorageIoRequest **reqs, size_t n);

  StorageIoEngineOptions opts_;
  int single_fd_ = -1;
  bool o_direct_active_ = false;
  bool is_block_device_ = false;
  bool sqpoll_active_ = false;
  bool iopoll_active_ = false;
  bool fixed_files_active_ = false;
  bool registered_bufs_active_ = false;
  std::atomic<bool> open_{false};
  std::atomic<uint64_t> capacity_bytes_{0};

  mutable std::mutex handles_mu_;
  int64_t next_handle_id_ = 1;
  std::unordered_map<int64_t, int> handles_;

  std::vector<std::unique_ptr<UringInstance>> rings_;
  std::atomic<uint64_t> ring_rr_{0};
  std::unique_ptr<RegisteredBufferPool> reg_pool_;
  PosixAlignedBufferPool fallback_pool_;

  std::atomic<uint64_t> read_ops_{0};
  std::atomic<uint64_t> write_ops_{0};
  std::atomic<uint64_t> fixed_buf_ops_{0};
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

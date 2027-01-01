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
#include <mutex>
#include <string>
#include <unordered_map>

#include "storage_io_engine.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace storage {

// POSIX ext4/xfs file & raw block device I/O engine supporting both:
//   - kPosixBuffered: PageCache-backed pread/pwrite/preadv/pwritev + dup_posix_fd()
//                     for FUSE splice / FUSE_PASSTHROUGH / P2P sendfile().
//   - kPosixDirect:   O_DIRECT 4 KiB-aligned synchronous direct I/O on ext4/xfs
//                     or raw NVMe block devices (inspired by lavafs KernelDevice).
class PosixFileIoEngine : public IStorageIoEngine {
 public:
  explicit PosixFileIoEngine(StorageIoEngineOptions opts);
  ~PosixFileIoEngine() override;

  StorageIoEngineKind kind() const override {
    return direct_mode_ ? StorageIoEngineKind::kPosixDirect
                        : StorageIoEngineKind::kPosixBuffered;
  }
  std::string name() const override {
    return direct_mode_ ? "posix_direct" : "posix_buffered";
  }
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

  int open_handle(const std::string &rel_path, bool create,
                  uint64_t prealloc_bytes, int64_t *handle_out) override;
  void close_handle(int64_t handle_id) override;
  int remove_handle(const std::string &rel_path) override;
  int dup_posix_fd(int64_t handle_id, int *fd_out) override;

  int submit_batch(StorageIoRequest *reqs, size_t count) override;

  IAlignedBufferPool *buffer_pool() override { return &pool_; }
  std::string stats_json() const override;
  void append_prometheus_metrics(std::string &out,
                                 const std::string &prefix) const override;

 private:
  int open_path_fd(const std::string &full_path, bool create,
                   uint64_t prealloc_bytes, bool *is_blk_out,
                   bool *direct_used_out, uint64_t *size_out);
  int resolve_fd(int64_t handle_id) const;
  int execute_one(StorageIoRequest *req);

  StorageIoEngineOptions opts_;
  bool direct_mode_ = false;
  bool o_direct_active_ = false;
  bool is_block_device_ = false;
  int single_fd_ = -1;
  std::atomic<bool> open_{false};
  std::atomic<uint64_t> capacity_bytes_{0};

  mutable std::mutex handles_mu_;
  int64_t next_handle_id_ = 1;
  std::unordered_map<int64_t, int> handles_;

  PosixAlignedBufferPool pool_;

  std::atomic<uint64_t> read_ops_{0};
  std::atomic<uint64_t> write_ops_{0};
  std::atomic<uint64_t> sync_ops_{0};
  std::atomic<uint64_t> discard_ops_{0};
  std::atomic<uint64_t> read_bytes_{0};
  std::atomic<uint64_t> write_bytes_{0};
  std::atomic<uint64_t> errors_{0};
};

}  // namespace storage
}  // namespace tiered_cache
}  // namespace OssFileSystem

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

#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <vector>

#include "oss/clouddrive/cd_cache_bypass.h"
#include "storage_io_engine.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace storage {

// In-memory simulated block device enforcing strict 4 KiB alignment and
// supporting deterministic fault/corruption injection for hermetic unit tests.
class MemoryBlockIoEngine : public IStorageIoEngine {
 public:
  explicit MemoryBlockIoEngine(uint64_t capacity_bytes,
                               uint32_t block_size = 4096,
                               bool require_aligned = true);
  ~MemoryBlockIoEngine() override = default;

  StorageIoEngineKind kind() const override {
    return StorageIoEngineKind::kMemory;
  }
  std::string name() const override { return "memory_block"; }
  IoEngineCapabilities capabilities() const override;

  int init() override;
  void close() override;
  bool is_open() const override {
    return open_.load(std::memory_order_acquire);
  }
  uint64_t capacity_bytes() const override { return capacity_bytes_; }

  int open_handle(const std::string &rel_path, bool create,
                  uint64_t prealloc_bytes, int64_t *handle_out) override;
  void close_handle(int64_t handle_id) override;
  int remove_handle(const std::string &rel_path) override;

  int submit_batch(StorageIoRequest *reqs, size_t count) override;

  IAlignedBufferPool *buffer_pool() override { return &pool_; }
  std::string stats_json() const override;
  void append_prometheus_metrics(std::string &out,
                                 const std::string &prefix) const override;

  // Test fault-injection helpers:
  void set_inject_error(int err_code) {
    inject_error_.store(err_code, std::memory_order_release);
  }
  void set_inject_latency_us(uint64_t lat_us) {
    inject_latency_us_.store(lat_us, std::memory_order_release);
  }
  void corrupt_byte(uint64_t offset);
  uint64_t discard_calls() const {
    return discard_ops_.load(std::memory_order_relaxed);
  }
  uint64_t batch_submits() const {
    return batch_submits_.load(std::memory_order_relaxed);
  }

 private:
  uint64_t capacity_bytes_;
  uint32_t block_size_;
  bool require_aligned_;
  std::atomic<bool> open_{false};
  mutable std::shared_mutex data_mu_;
  std::vector<uint8_t> storage_;
  PosixAlignedBufferPool pool_;

  std::atomic<int> inject_error_{0};
  std::atomic<uint64_t> inject_latency_us_{0};
  std::atomic<uint64_t> read_ops_{0};
  std::atomic<uint64_t> write_ops_{0};
  std::atomic<uint64_t> sync_ops_{0};
  std::atomic<uint64_t> discard_ops_{0};
  std::atomic<uint64_t> batch_submits_{0};
  std::atomic<uint64_t> read_bytes_{0};
  std::atomic<uint64_t> write_bytes_{0};
};

// Base forwarding decorator for composing cross-cutting I/O policies
// (Metrics -> QoS -> SlidingBypass -> Concrete Backend, inspired by
// bytestore::ChunkIOSystem & lavafs::BlockDevice::Env).
class ForwardingIoEngineDecorator : public IStorageIoEngine {
 public:
  explicit ForwardingIoEngineDecorator(std::shared_ptr<IStorageIoEngine> inner)
      : inner_(std::move(inner)) {}

  StorageIoEngineKind kind() const override { return inner_->kind(); }
  std::string name() const override { return inner_->name(); }
  IoEngineCapabilities capabilities() const override {
    return inner_->capabilities();
  }
  int init() override { return inner_->init(); }
  void close() override { inner_->close(); }
  bool is_open() const override { return inner_->is_open(); }
  uint64_t capacity_bytes() const override { return inner_->capacity_bytes(); }
  int open_handle(const std::string &rel_path, bool create,
                  uint64_t prealloc_bytes, int64_t *handle_out) override {
    return inner_->open_handle(rel_path, create, prealloc_bytes, handle_out);
  }
  void close_handle(int64_t handle_id) override {
    inner_->close_handle(handle_id);
  }
  int remove_handle(const std::string &rel_path) override {
    return inner_->remove_handle(rel_path);
  }
  int dup_posix_fd(int64_t handle_id, int *fd_out) override {
    return inner_->dup_posix_fd(handle_id, fd_out);
  }
  IAlignedBufferPool *buffer_pool() override { return inner_->buffer_pool(); }
  std::shared_ptr<IStorageIoEngine> inner() const { return inner_; }

 protected:
  std::shared_ptr<IStorageIoEngine> inner_;
};

// Metrics decorator tracking per-op/per-priority counts, bytes, errors, and
// an 8-bucket latency histogram exported to JSON & Prometheus.
class MetricIoEngineDecorator : public ForwardingIoEngineDecorator {
 public:
  explicit MetricIoEngineDecorator(std::shared_ptr<IStorageIoEngine> inner);

  int submit_batch(StorageIoRequest *reqs, size_t count) override;
  std::string stats_json() const override;
  void append_prometheus_metrics(std::string &out,
                                 const std::string &prefix) const override;

  uint64_t total_ops() const {
    return total_ops_.load(std::memory_order_relaxed);
  }
  uint64_t total_errors() const {
    return total_errors_.load(std::memory_order_relaxed);
  }
  uint64_t priority_ops(IoPriority p) const {
    const size_t idx = static_cast<size_t>(p);
    return idx < prio_ops_.size()
               ? prio_ops_[idx].load(std::memory_order_relaxed)
               : 0;
  }

 private:
  static size_t latency_bucket(uint64_t us);

  std::atomic<uint64_t> total_ops_{0};
  std::atomic<uint64_t> total_errors_{0};
  std::atomic<uint64_t> total_batches_{0};
  std::atomic<uint64_t> read_bytes_{0};
  std::atomic<uint64_t> write_bytes_{0};
  std::array<std::atomic<uint64_t>, 5> prio_ops_{};
  // Buckets: <=100us, <=500us, <=1ms, <=5ms, <=20ms, <=100ms, <=500ms, >500ms
  std::array<std::atomic<uint64_t>, 8> lat_hist_{};
};

// Priority-aware token-bucket QoS decorator (inspired by eic-doccache
// qos_unified & bytestore QosChunkIOSystem) protecting foreground FUSE reads
// from background async writeback / prefetch / GC traffic.
class QosIoEngineDecorator : public ForwardingIoEngineDecorator {
 public:
  struct Options {
    uint64_t fg_read_mbps = 0;   // 0 = unlimited
    uint64_t bg_write_mbps = 0;  // Applies to kPrefetch, kAsyncWriteback, kBackgroundGc
  };

  QosIoEngineDecorator(std::shared_ptr<IStorageIoEngine> inner, Options opts);

  int submit_batch(StorageIoRequest *reqs, size_t count) override;
  std::string stats_json() const override;
  void append_prometheus_metrics(std::string &out,
                                 const std::string &prefix) const override;

  uint64_t throttled_ops() const {
    return throttled_ops_.load(std::memory_order_relaxed);
  }
  uint64_t throttled_us() const {
    return throttled_us_.load(std::memory_order_relaxed);
  }

 private:
  struct TokenBucket {
    std::mutex mu;
    double bytes_per_us = 0.0;
    double max_burst = 0.0;
    double tokens = 0.0;
    uint64_t last_us = 0;

    void init(uint64_t mbps);
    uint64_t consume_wait_us(size_t bytes);
  };

  Options opts_;
  TokenBucket fg_read_tb_;
  TokenBucket bg_write_tb_;
  std::atomic<uint64_t> throttled_ops_{0};
  std::atomic<uint64_t> throttled_us_{0};
};

// Fail-open circuit-breaker decorator wrapping SlidingCacheBypass so slow or
// failing local NVMe/SSD devices trip cleanly without stalling foreground FUSE.
class SlidingBypassIoDecorator : public ForwardingIoEngineDecorator {
 public:
  SlidingBypassIoDecorator(std::shared_ptr<IStorageIoEngine> inner,
                           uint64_t slow_threshold_ms = 250);

  int submit_batch(StorageIoRequest *reqs, size_t count) override;
  std::string stats_json() const override;
  void append_prometheus_metrics(std::string &out,
                                 const std::string &prefix) const override;

  uint64_t bypass_trips() const {
    return bypass_trips_.load(std::memory_order_relaxed);
  }

 private:
  clouddrive::SlidingCacheBypass bypass_;
  std::atomic<uint64_t> bypass_trips_{0};
};

}  // namespace storage
}  // namespace tiered_cache
}  // namespace OssFileSystem

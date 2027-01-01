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

#include "io_engine_decorators.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <sstream>
#include <thread>

namespace OssFileSystem {
namespace tiered_cache {
namespace storage {

namespace {

uint64_t steady_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

size_t request_bytes(const StorageIoRequest &r) {
  if (r.iov && r.iovcnt > 0) {
    size_t sum = 0;
    for (int i = 0; i < r.iovcnt; ++i) sum += r.iov[i].iov_len;
    return sum;
  }
  return r.length;
}

clouddrive::SlidingCacheBypass::Config make_io_bypass_cfg(uint64_t slow_ms) {
  clouddrive::SlidingCacheBypass::Config c;
  c.slow_threshold_us = (slow_ms > 0 ? slow_ms : 250) * 1000ULL;
  c.min_samples = 6;
  c.cooldown_ms = 10000;
  return c;
}

}  // namespace

// ==================== MemoryBlockIoEngine ====================

MemoryBlockIoEngine::MemoryBlockIoEngine(uint64_t capacity_bytes,
                                         uint32_t block_size,
                                         bool require_aligned)
    : capacity_bytes_(capacity_bytes),
      block_size_(block_size >= 512 ? block_size : 4096u),
      require_aligned_(require_aligned),
      pool_(block_size_) {}

IoEngineCapabilities MemoryBlockIoEngine::capabilities() const {
  IoEngineCapabilities caps;
  caps.logical_block_size = block_size_;
  caps.dma_alignment = block_size_;
  caps.max_io_depth = 256;
  caps.max_sgl_entries = 64;
  caps.requires_aligned_io = require_aligned_;
  caps.supports_native_async = true;
  caps.supports_fd_handoff = false;
  caps.supports_discard = true;
  caps.supports_registered_bufs = false;
  caps.is_block_device = true;
  return caps;
}

int MemoryBlockIoEngine::init() {
  if (open_.load(std::memory_order_acquire)) return 0;
  if (capacity_bytes_ == 0) return -EINVAL;
  std::unique_lock<std::shared_mutex> lk(data_mu_);
  storage_.assign(static_cast<size_t>(capacity_bytes_), 0);
  open_.store(true, std::memory_order_release);
  return 0;
}

void MemoryBlockIoEngine::close() {
  open_.store(false, std::memory_order_release);
}

int MemoryBlockIoEngine::open_handle(const std::string & /*rel_path*/,
                                     bool /*create*/,
                                     uint64_t /*prealloc_bytes*/,
                                     int64_t *handle_out) {
  if (!handle_out) return -EINVAL;
  *handle_out = 0;
  return 0;
}

void MemoryBlockIoEngine::close_handle(int64_t /*handle_id*/) {}

int MemoryBlockIoEngine::remove_handle(const std::string & /*rel_path*/) {
  return -EOPNOTSUPP;
}

void MemoryBlockIoEngine::corrupt_byte(uint64_t offset) {
  std::unique_lock<std::shared_mutex> lk(data_mu_);
  if (offset < storage_.size()) {
    storage_[static_cast<size_t>(offset)] ^= 0xFFu;
  }
}

int MemoryBlockIoEngine::submit_batch(StorageIoRequest *reqs, size_t count) {
  if (!open_.load(std::memory_order_acquire)) return -EBADF;
  if (count == 0) return 0;
  if (!reqs) return -EINVAL;

  batch_submits_.fetch_add(1, std::memory_order_relaxed);
  const int inj_err = inject_error_.load(std::memory_order_acquire);
  const uint64_t inj_lat = inject_latency_us_.load(std::memory_order_acquire);
  if (inj_lat > 0) {
    std::this_thread::sleep_for(std::chrono::microseconds(inj_lat));
  }

  for (size_t i = 0; i < count; ++i) {
    StorageIoRequest *r = &reqs[i];
    const uint64_t t0 = steady_now_us();
    if (inj_err != 0) {
      r->result = inj_err;
      r->latency_us = steady_now_us() - t0;
      if (r->on_done) r->on_done(r->result);
      continue;
    }

    if (r->op == StorageIoRequest::Op::kFdatasync) {
      sync_ops_.fetch_add(1, std::memory_order_relaxed);
      r->result = 0;
    } else if (r->op == StorageIoRequest::Op::kDiscard) {
      discard_ops_.fetch_add(1, std::memory_order_relaxed);
      std::unique_lock<std::shared_mutex> lk(data_mu_);
      if (r->offset < storage_.size()) {
        size_t n = std::min<size_t>(
            r->length, storage_.size() - static_cast<size_t>(r->offset));
        std::memset(storage_.data() + r->offset, 0, n);
      }
      r->result = 0;
    } else if (r->op == StorageIoRequest::Op::kRead) {
      read_ops_.fetch_add(1, std::memory_order_relaxed);
      const size_t total = request_bytes(*r);
      if (require_aligned_ &&
          ((r->offset % block_size_) != 0 || (total % block_size_) != 0 ||
           (!r->iov && (reinterpret_cast<uintptr_t>(r->buf) % block_size_) != 0))) {
        r->result = -EINVAL;
      } else {
        std::shared_lock<std::shared_mutex> lk(data_mu_);
        if (r->offset >= storage_.size()) {
          r->result = 0;
        } else {
          const size_t avail = std::min<size_t>(
              total, storage_.size() - static_cast<size_t>(r->offset));
          if (r->iov && r->iovcnt > 0) {
            size_t done = 0;
            for (int k = 0; k < r->iovcnt && done < avail; ++k) {
              size_t take = std::min<size_t>(r->iov[k].iov_len, avail - done);
              std::memcpy(r->iov[k].iov_base,
                          storage_.data() + r->offset + done, take);
              done += take;
            }
            r->result = static_cast<ssize_t>(done);
          } else {
            std::memcpy(r->buf, storage_.data() + r->offset, avail);
            r->result = static_cast<ssize_t>(avail);
          }
          read_bytes_.fetch_add(static_cast<uint64_t>(r->result),
                                std::memory_order_relaxed);
        }
      }
    } else if (r->op == StorageIoRequest::Op::kWrite) {
      write_ops_.fetch_add(1, std::memory_order_relaxed);
      const size_t total = request_bytes(*r);
      if (require_aligned_ &&
          ((r->offset % block_size_) != 0 || (total % block_size_) != 0 ||
           (!r->iov && (reinterpret_cast<uintptr_t>(r->buf) % block_size_) != 0))) {
        r->result = -EINVAL;
      } else {
        std::unique_lock<std::shared_mutex> lk(data_mu_);
        if (r->offset + total > storage_.size()) {
          r->result = -ENOSPC;
        } else {
          if (r->iov && r->iovcnt > 0) {
            size_t done = 0;
            for (int k = 0; k < r->iovcnt; ++k) {
              std::memcpy(storage_.data() + r->offset + done,
                          r->iov[k].iov_base, r->iov[k].iov_len);
              done += r->iov[k].iov_len;
            }
            r->result = static_cast<ssize_t>(done);
          } else {
            std::memcpy(storage_.data() + r->offset, r->buf, total);
            r->result = static_cast<ssize_t>(total);
          }
          write_bytes_.fetch_add(static_cast<uint64_t>(r->result),
                                 std::memory_order_relaxed);
        }
      }
    }

    r->latency_us = steady_now_us() - t0;
    if (r->on_done) r->on_done(r->result);
  }
  return static_cast<int>(count);
}

std::string MemoryBlockIoEngine::stats_json() const {
  std::ostringstream os;
  os << "{\"engine\":\"memory_block\""
     << ",\"capacity_bytes\":" << capacity_bytes_
     << ",\"read_ops\":" << read_ops_.load(std::memory_order_relaxed)
     << ",\"write_ops\":" << write_ops_.load(std::memory_order_relaxed)
     << ",\"batch_submits\":" << batch_submits_.load(std::memory_order_relaxed)
     << ",\"discard_ops\":" << discard_ops_.load(std::memory_order_relaxed)
     << ",\"read_bytes\":" << read_bytes_.load(std::memory_order_relaxed)
     << ",\"write_bytes\":" << write_bytes_.load(std::memory_order_relaxed)
     << "}";
  return os.str();
}

void MemoryBlockIoEngine::append_prometheus_metrics(
    std::string &out, const std::string &prefix) const {
  std::ostringstream os;
  os << prefix << "_io_engine_read_ops_total{engine=\"memory_block\"} "
     << read_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_write_ops_total{engine=\"memory_block\"} "
     << write_ops_.load(std::memory_order_relaxed) << "\n";
  out.append(os.str());
}

// ==================== MetricIoEngineDecorator ====================

MetricIoEngineDecorator::MetricIoEngineDecorator(
    std::shared_ptr<IStorageIoEngine> inner)
    : ForwardingIoEngineDecorator(std::move(inner)) {
  for (auto &a : prio_ops_) a.store(0, std::memory_order_relaxed);
  for (auto &a : lat_hist_) a.store(0, std::memory_order_relaxed);
}

size_t MetricIoEngineDecorator::latency_bucket(uint64_t us) {
  if (us <= 100) return 0;
  if (us <= 500) return 1;
  if (us <= 1000) return 2;
  if (us <= 5000) return 3;
  if (us <= 20000) return 4;
  if (us <= 100000) return 5;
  if (us <= 500000) return 6;
  return 7;
}

int MetricIoEngineDecorator::submit_batch(StorageIoRequest *reqs,
                                          size_t count) {
  total_batches_.fetch_add(1, std::memory_order_relaxed);
  int rc = inner_->submit_batch(reqs, count);
  if (rc < 0) {
    total_errors_.fetch_add(1, std::memory_order_relaxed);
    return rc;
  }
  for (size_t i = 0; i < count; ++i) {
    total_ops_.fetch_add(1, std::memory_order_relaxed);
    const size_t pi = static_cast<size_t>(reqs[i].priority);
    if (pi < prio_ops_.size()) {
      prio_ops_[pi].fetch_add(1, std::memory_order_relaxed);
    }
    lat_hist_[latency_bucket(reqs[i].latency_us)].fetch_add(
        1, std::memory_order_relaxed);
    if (reqs[i].result < 0) {
      total_errors_.fetch_add(1, std::memory_order_relaxed);
    } else if (reqs[i].op == StorageIoRequest::Op::kRead) {
      read_bytes_.fetch_add(static_cast<uint64_t>(reqs[i].result),
                            std::memory_order_relaxed);
    } else if (reqs[i].op == StorageIoRequest::Op::kWrite) {
      write_bytes_.fetch_add(static_cast<uint64_t>(reqs[i].result),
                             std::memory_order_relaxed);
    }
  }
  return rc;
}

std::string MetricIoEngineDecorator::stats_json() const {
  std::ostringstream os;
  os << "{\"decorator\":\"metrics\""
     << ",\"total_ops\":" << total_ops_.load(std::memory_order_relaxed)
     << ",\"total_batches\":" << total_batches_.load(std::memory_order_relaxed)
     << ",\"total_errors\":" << total_errors_.load(std::memory_order_relaxed)
     << ",\"read_bytes\":" << read_bytes_.load(std::memory_order_relaxed)
     << ",\"write_bytes\":" << write_bytes_.load(std::memory_order_relaxed)
     << ",\"inner\":" << inner_->stats_json() << "}";
  return os.str();
}

void MetricIoEngineDecorator::append_prometheus_metrics(
    std::string &out, const std::string &prefix) const {
  inner_->append_prometheus_metrics(out, prefix);
  std::ostringstream os;
  os << prefix << "_io_decorator_total_ops "
     << total_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_decorator_total_batches "
     << total_batches_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_decorator_total_errors "
     << total_errors_.load(std::memory_order_relaxed) << "\n";
  for (size_t p = 0; p < prio_ops_.size(); ++p) {
    os << prefix << "_io_decorator_priority_ops_total{priority=\""
       << io_priority_name(static_cast<IoPriority>(p)) << "\"} "
       << prio_ops_[p].load(std::memory_order_relaxed) << "\n";
  }
  out.append(os.str());
}

// ==================== QosIoEngineDecorator ====================

void QosIoEngineDecorator::TokenBucket::init(uint64_t mbps) {
  if (mbps == 0) {
    bytes_per_us = 0.0;
    return;
  }
  bytes_per_us = static_cast<double>(mbps) * 1024.0 * 1024.0 / 1000000.0;
  // Allow up to 25ms burst (minimum 1 MiB) so single 1 MiB blocks don't stall.
  max_burst = std::max<double>(1024.0 * 1024.0, bytes_per_us * 25000.0);
  tokens = max_burst;
  last_us = steady_now_us();
}

uint64_t QosIoEngineDecorator::TokenBucket::consume_wait_us(size_t bytes) {
  if (bytes_per_us <= 0.0 || bytes == 0) return 0;
  std::lock_guard<std::mutex> lk(mu);
  const uint64_t now = steady_now_us();
  if (now > last_us) {
    tokens = std::min(max_burst,
                      tokens + static_cast<double>(now - last_us) * bytes_per_us);
    last_us = now;
  }
  tokens -= static_cast<double>(bytes);
  if (tokens >= 0.0) return 0;
  const double deficit = -tokens;
  return static_cast<uint64_t>(deficit / bytes_per_us) + 1ULL;
}

QosIoEngineDecorator::QosIoEngineDecorator(
    std::shared_ptr<IStorageIoEngine> inner, Options opts)
    : ForwardingIoEngineDecorator(std::move(inner)), opts_(opts) {
  fg_read_tb_.init(opts_.fg_read_mbps);
  bg_write_tb_.init(opts_.bg_write_mbps);
}

int QosIoEngineDecorator::submit_batch(StorageIoRequest *reqs, size_t count) {
  if (reqs && count > 0) {
    size_t fg_read_bytes = 0;
    size_t bg_bytes = 0;
    for (size_t i = 0; i < count; ++i) {
      const size_t b = request_bytes(reqs[i]);
      if (reqs[i].priority == IoPriority::kForegroundRead &&
          reqs[i].op == StorageIoRequest::Op::kRead) {
        fg_read_bytes += b;
      } else if (reqs[i].priority == IoPriority::kPrefetch ||
                 reqs[i].priority == IoPriority::kAsyncWriteback ||
                 reqs[i].priority == IoPriority::kBackgroundGc) {
        bg_bytes += b;
      }
    }
    uint64_t wait_us = 0;
    if (fg_read_bytes > 0) {
      wait_us = std::max(wait_us, fg_read_tb_.consume_wait_us(fg_read_bytes));
    }
    if (bg_bytes > 0) {
      wait_us = std::max(wait_us, bg_write_tb_.consume_wait_us(bg_bytes));
    }
    if (wait_us > 0) {
      throttled_ops_.fetch_add(count, std::memory_order_relaxed);
      throttled_us_.fetch_add(wait_us, std::memory_order_relaxed);
      std::this_thread::sleep_for(std::chrono::microseconds(wait_us));
    }
  }
  return inner_->submit_batch(reqs, count);
}

std::string QosIoEngineDecorator::stats_json() const {
  std::ostringstream os;
  os << "{\"decorator\":\"qos\""
     << ",\"fg_read_mbps\":" << opts_.fg_read_mbps
     << ",\"bg_write_mbps\":" << opts_.bg_write_mbps
     << ",\"throttled_ops\":" << throttled_ops_.load(std::memory_order_relaxed)
     << ",\"throttled_us\":" << throttled_us_.load(std::memory_order_relaxed)
     << ",\"inner\":" << inner_->stats_json() << "}";
  return os.str();
}

void QosIoEngineDecorator::append_prometheus_metrics(
    std::string &out, const std::string &prefix) const {
  inner_->append_prometheus_metrics(out, prefix);
  std::ostringstream os;
  os << prefix << "_io_qos_throttled_ops_total "
     << throttled_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_qos_throttled_microseconds_total "
     << throttled_us_.load(std::memory_order_relaxed) << "\n";
  out.append(os.str());
}

// ==================== SlidingBypassIoDecorator ====================

SlidingBypassIoDecorator::SlidingBypassIoDecorator(
    std::shared_ptr<IStorageIoEngine> inner, uint64_t slow_threshold_ms)
    : ForwardingIoEngineDecorator(std::move(inner)),
      bypass_(make_io_bypass_cfg(slow_threshold_ms)) {}

int SlidingBypassIoDecorator::submit_batch(StorageIoRequest *reqs,
                                           size_t count) {
  static const std::string kKey = "storage_io";
  if (bypass_.should_bypass(kKey)) {
    bypass_trips_.fetch_add(1, std::memory_order_relaxed);
    for (size_t i = 0; i < count; ++i) {
      reqs[i].result = -EIO;
      if (reqs[i].on_done) reqs[i].on_done(-EIO);
    }
    return static_cast<int>(count);
  }
  const uint64_t t0 = steady_now_us();
  int rc = inner_->submit_batch(reqs, count);
  const uint64_t elapsed = steady_now_us() - t0;
  bool all_ok = (rc >= 0);
  if (all_ok) {
    for (size_t i = 0; i < count; ++i) {
      if (reqs[i].result < 0) {
        all_ok = false;
        break;
      }
    }
  }
  bypass_.record(all_ok, elapsed);
  return rc;
}

std::string SlidingBypassIoDecorator::stats_json() const {
  std::ostringstream os;
  os << "{\"decorator\":\"sliding_bypass\""
     << ",\"bypass_trips\":" << bypass_trips_.load(std::memory_order_relaxed)
     << ",\"inner\":" << inner_->stats_json() << "}";
  return os.str();
}

void SlidingBypassIoDecorator::append_prometheus_metrics(
    std::string &out, const std::string &prefix) const {
  inner_->append_prometheus_metrics(out, prefix);
  std::ostringstream os;
  os << prefix << "_io_sliding_bypass_trips_total "
     << bypass_trips_.load(std::memory_order_relaxed) << "\n";
  out.append(os.str());
}

}  // namespace storage
}  // namespace tiered_cache
}  // namespace OssFileSystem

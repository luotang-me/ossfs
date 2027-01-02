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
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <utility>

namespace OssFileSystem {

// Generation-gated RDMA receive connection fence (inspired by UniStore
// RdmaReceiveFence):
//   - Transport timeout/error is NOT permission to immediately reuse external
//     or pinned receive memory, because a remote RDMA Write / local RDMA Read
//     DMA transfer may still be in flight on the NIC.
//   - `fence(expected_gen)` retires the current generation BEFORE invoking the
//     reset callback (e.g. transitioning QP to IBV_QPS_ERR / closing socket),
//     guaranteeing that cascading error completions from overlapping RPCs on
//     the old connection cannot reset a freshly created replacement connection.
class RdmaReceiveFence {
 public:
  explicit RdmaReceiveFence(std::function<void()> reset_cb = {})
      : reset_cb_(std::move(reset_cb)) {}

  void set_reset_callback(std::function<void()> reset_cb) {
    std::lock_guard<std::mutex> lk(mu_);
    reset_cb_ = std::move(reset_cb);
  }

  uint64_t generation() const {
    return generation_.load(std::memory_order_acquire);
  }

  // Fences the connection if and only if `expected_gen` matches the current
  // generation. Increments generation BEFORE running `reset_cb_` so re-entrant
  // or sibling completions observing the old generation are safely skipped.
  bool fence(uint64_t expected_gen) {
    std::function<void()> cb;
    {
      std::lock_guard<std::mutex> lk(mu_);
      const uint64_t cur = generation_.load(std::memory_order_relaxed);
      if (expected_gen != cur) {
        fence_skips_.fetch_add(1, std::memory_order_relaxed);
        return false;
      }
      generation_.store(cur + 1, std::memory_order_release);
      fence_resets_.fetch_add(1, std::memory_order_relaxed);
      cb = reset_cb_;
    }
    if (cb) cb();
    return true;
  }

  uint64_t fence_resets() const {
    return fence_resets_.load(std::memory_order_relaxed);
  }
  uint64_t fence_skips() const {
    return fence_skips_.load(std::memory_order_relaxed);
  }

 private:
  mutable std::mutex mu_;
  std::function<void()> reset_cb_;
  std::atomic<uint64_t> generation_{0};
  std::atomic<uint64_t> fence_resets_{0};
  std::atomic<uint64_t> fence_skips_{0};
};

// Timed-out async DMA buffer quarantine & silent-degrade health breaker
// (inspired by UniStore TLSVesalTimeoutIOBufMgr + QATHealthChecker):
//   - When an async hardware operation (SPDK NVMe / RDMA / offload DMA) times
//     out before the hardware completion arrives, freeing or recycling the
//     DMA buffer immediately risks silent memory corruption / UAF from late
//     hardware writes.
//   - `quarantine()` pins the buffer/op holder until `is_hw_done()` turns true
//     (or explicit `force_drain_all()` after device/QP teardown guarantees no
//     more hardware writes can arrive), and tracks active quarantined count &
//     bytes.
//   - When active quarantined entries reach `degrade_threshold`, activates a
//     silent-bypass health breaker so upper tiers can fail open cleanly.
class DmaTimeoutQuarantine {
 public:
  struct Config {
    size_t degrade_threshold = 32;        // Active quarantined ops -> degraded
    uint64_t hard_grace_ttl_ms = 60000;   // Optional force-reclaim TTL (0=never)
  };

  struct Stats {
    size_t active_entries = 0;
    uint64_t active_bytes = 0;
    uint64_t total_quarantined = 0;
    uint64_t total_reclaimed = 0;
    uint64_t total_grace_reclaimed = 0;
    bool degraded = false;
  };

  explicit DmaTimeoutQuarantine(const Config &cfg) : cfg_(cfg) {}
  DmaTimeoutQuarantine() : DmaTimeoutQuarantine(Config{}) {}

  // Pins `holder` (representing `bytes` of DMA memory) until `is_hw_done()`
  // returns true.
  void quarantine(std::shared_ptr<void> holder, size_t bytes,
                  std::function<bool()> is_hw_done,
                  uint64_t now_override_ms = 0) {
    if (!holder) return;
    const uint64_t now_ms =
        now_override_ms > 0 ? now_override_ms : steady_now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    entries_.push_back(Entry{std::move(holder), bytes, std::move(is_hw_done),
                             now_ms});
    active_bytes_ += bytes;
    ++total_quarantined_;
    if (cfg_.degrade_threshold > 0 &&
        entries_.size() >= cfg_.degrade_threshold) {
      degraded_.store(true, std::memory_order_release);
    }
  }

  // Reclaims all entries whose hardware completion has arrived (or optionally
  // exceeded `hard_grace_ttl_ms` when `allow_grace_reclaim=true`).
  // Returns number of reclaimed entries.
  size_t reap(bool allow_grace_reclaim = false, uint64_t now_override_ms = 0) {
    const uint64_t now_ms =
        now_override_ms > 0 ? now_override_ms : steady_now_ms();
    std::deque<std::shared_ptr<void>> to_drop;
    size_t reclaimed = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      std::deque<Entry> keep;
      while (!entries_.empty()) {
        Entry e = std::move(entries_.front());
        entries_.pop_front();
        const bool hw_done = e.is_hw_done && e.is_hw_done();
        const bool grace_expired =
            allow_grace_reclaim && cfg_.hard_grace_ttl_ms > 0 &&
            now_ms >= e.quarantined_ms &&
            (now_ms - e.quarantined_ms) >= cfg_.hard_grace_ttl_ms;
        if (hw_done || grace_expired) {
          if (active_bytes_ >= e.bytes) {
            active_bytes_ -= e.bytes;
          } else {
            active_bytes_ = 0;
          }
          ++total_reclaimed_;
          if (!hw_done && grace_expired) ++total_grace_reclaimed_;
          ++reclaimed;
          to_drop.push_back(std::move(e.holder));
        } else {
          keep.push_back(std::move(e));
        }
      }
      entries_ = std::move(keep);
      if (cfg_.degrade_threshold > 0 &&
          entries_.size() < cfg_.degrade_threshold) {
        degraded_.store(false, std::memory_order_release);
      }
    }
    // Destroy holders outside mutex to avoid lock inversion.
    to_drop.clear();
    return reclaimed;
  }

  // Called ONLY after hardware target/QP teardown guarantees no further DMA
  // writes can occur. Releases all remaining quarantined holders safely.
  size_t force_drain_after_hw_teardown() {
    std::deque<std::shared_ptr<void>> to_drop;
    size_t drained = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      drained = entries_.size();
      while (!entries_.empty()) {
        to_drop.push_back(std::move(entries_.front().holder));
        entries_.pop_front();
      }
      active_bytes_ = 0;
      total_reclaimed_ += drained;
      degraded_.store(false, std::memory_order_release);
    }
    to_drop.clear();
    return drained;
  }

  bool is_degraded() const {
    return degraded_.load(std::memory_order_acquire);
  }

  Stats stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    Stats s;
    s.active_entries = entries_.size();
    s.active_bytes = active_bytes_;
    s.total_quarantined = total_quarantined_;
    s.total_reclaimed = total_reclaimed_;
    s.total_grace_reclaimed = total_grace_reclaimed_;
    s.degraded = degraded_.load(std::memory_order_acquire);
    return s;
  }

 private:
  struct Entry {
    std::shared_ptr<void> holder;
    size_t bytes = 0;
    std::function<bool()> is_hw_done;
    uint64_t quarantined_ms = 0;
  };

  static uint64_t steady_now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  Config cfg_;
  mutable std::mutex mu_;
  std::deque<Entry> entries_;
  uint64_t active_bytes_ = 0;
  uint64_t total_quarantined_ = 0;
  uint64_t total_reclaimed_ = 0;
  uint64_t total_grace_reclaimed_ = 0;
  std::atomic<bool> degraded_{false};
};

}  // namespace OssFileSystem

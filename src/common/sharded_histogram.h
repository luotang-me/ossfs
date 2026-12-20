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

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <thread>
#include <vector>

namespace OssFileSystem {

// 8-shard cache-line-isolated latency histogram with thread-local batching
// (inspired by ByteFuse ShardedTlsHistogram). Eliminates atomic cache-line
// ping-pong across high-concurrency FUSE / io_uring worker threads while
// keeping stack-allocated instances lifetime-safe via weak_ptr on TLS flush.
class ShardedLatencyHistogram {
 public:
  static constexpr size_t kNumShards = 8;
  static constexpr size_t kNumBuckets = 16;
  static constexpr size_t kTlsBatchSize = 32;

  static constexpr std::array<uint64_t, kNumBuckets> kBucketUpperUs = {
      100,     250,     500,     1000,    2000,    5000,     10000,    25000,
      50000,   100000,  250000,  500000,  1000000, 2500000,  5000000,
      UINT64_MAX};

  struct Snapshot {
    std::array<uint64_t, kNumBuckets> buckets{};
    uint64_t total_count = 0;
    uint64_t sum_us = 0;

    uint64_t percentile_us(double p) const {
      if (total_count == 0) return 0;
      uint64_t target = static_cast<uint64_t>(
          static_cast<double>(total_count) * std::clamp(p, 0.0, 1.0));
      if (target == 0) target = 1;
      uint64_t acc = 0;
      for (size_t i = 0; i < kNumBuckets; ++i) {
        acc += buckets[i];
        if (acc >= target) {
          return (i + 1 < kNumBuckets) ? kBucketUpperUs[i] : 10000000ULL;
        }
      }
      return 10000000ULL;
    }

    uint64_t p50_us() const {
      return percentile_us(0.50);
    }
    uint64_t p99_us() const {
      return percentile_us(0.99);
    }
  };

  ShardedLatencyHistogram() : state_(std::make_shared<State>()) {}

  static size_t bucket_index(uint64_t latency_us) {
    for (size_t i = 0; i + 1 < kNumBuckets; ++i) {
      if (latency_us < kBucketUpperUs[i]) return i;
    }
    return kNumBuckets - 1;
  }

  // Hot-path recording: accumulates up to kTlsBatchSize samples in thread-local
  // storage before flushing in one relaxed atomic batch to this thread's shard.
  // Supports up to kMaxTlsSlots distinct histograms per thread without thrash.
  void record(uint64_t latency_us) {
    auto &slot = tls_cache().find_or_bind(state_);
    slot.counts[bucket_index(latency_us)]++;
    slot.pending++;
    slot.pending_sum += latency_us;
    if (slot.pending >= kTlsBatchSize ||
        state_->shards[slot.shard_idx].total.load(std::memory_order_relaxed) <
            kTlsBatchSize) {
      slot.flush();
    }
  }

  // Flushes any buffered TLS samples on the calling thread into the shared
  // shard counters immediately.
  void flush_thread() {
    tls_cache().flush_for(state_.get());
  }

  // Immediate shard-direct record (visible immediately in snapshot()).
  void record_direct(uint64_t latency_us) {
    thread_local size_t shard_idx =
        std::hash<std::thread::id>{}(std::this_thread::get_id()) % kNumShards;
    auto &sh = state_->shards[shard_idx];
    sh.buckets[bucket_index(latency_us)].fetch_add(1,
                                                   std::memory_order_relaxed);
    sh.total.fetch_add(1, std::memory_order_relaxed);
    sh.sum_us.fetch_add(latency_us, std::memory_order_relaxed);
  }

  Snapshot snapshot() const {
    Snapshot snap;
    for (size_t s = 0; s < kNumShards; ++s) {
      for (size_t b = 0; b < kNumBuckets; ++b) {
        snap.buckets[b] +=
            state_->shards[s].buckets[b].load(std::memory_order_relaxed);
      }
      snap.total_count +=
          state_->shards[s].total.load(std::memory_order_relaxed);
      snap.sum_us += state_->shards[s].sum_us.load(std::memory_order_relaxed);
    }
    return snap;
  }

 private:
  struct alignas(64) Shard {
    std::array<std::atomic<uint64_t>, kNumBuckets> buckets{};
    std::atomic<uint64_t> total{0};
    std::atomic<uint64_t> sum_us{0};
  };

  struct State {
    std::array<Shard, kNumShards> shards;

    void flush_batch(size_t shard_idx,
                     const std::array<uint32_t, kNumBuckets> &counts,
                     uint32_t pending, uint64_t pending_sum) {
      auto &sh = shards[shard_idx];
      for (size_t b = 0; b < kNumBuckets; ++b) {
        if (counts[b] > 0) {
          sh.buckets[b].fetch_add(counts[b], std::memory_order_relaxed);
        }
      }
      sh.total.fetch_add(pending, std::memory_order_relaxed);
      sh.sum_us.fetch_add(pending_sum, std::memory_order_relaxed);
    }
  };

  static constexpr size_t kMaxTlsSlots = 8;

  struct TlsSlot {
    std::weak_ptr<State> owner;
    const State *owner_raw = nullptr;
    size_t shard_idx = 0;
    uint32_t pending = 0;
    uint64_t pending_sum = 0;
    std::array<uint32_t, kNumBuckets> counts{};

    void flush() {
      if (pending == 0) return;
      if (auto st = owner.lock()) {
        st->flush_batch(shard_idx, counts, pending, pending_sum);
      }
      counts.fill(0);
      pending = 0;
      pending_sum = 0;
    }
  };

  struct TlsCache {
    std::array<TlsSlot, kMaxTlsSlots> slots{};
    size_t shard_idx =
        std::hash<std::thread::id>{}(std::this_thread::get_id()) % kNumShards;
    size_t evict_cursor = 0;

    ~TlsCache() {
      for (auto &s : slots) {
        s.flush();
      }
    }

    TlsSlot &find_or_bind(const std::shared_ptr<State> &st) {
      const State *raw = st.get();
      TlsSlot *empty_slot = nullptr;
      for (auto &s : slots) {
        if (s.owner_raw == raw) return s;
        if (!empty_slot && s.owner_raw == nullptr) empty_slot = &s;
      }
      TlsSlot *target = empty_slot;
      if (!target) {
        target = &slots[evict_cursor % kMaxTlsSlots];
        evict_cursor++;
        target->flush();
      }
      target->owner = st;
      target->owner_raw = raw;
      target->shard_idx = shard_idx;
      return *target;
    }

    void flush_for(const State *raw) {
      for (auto &s : slots) {
        if (s.owner_raw == raw) {
          s.flush();
          return;
        }
      }
    }
  };

  static TlsCache &tls_cache() {
    thread_local TlsCache c;
    return c;
  }

  std::shared_ptr<State> state_;
};

}  // namespace OssFileSystem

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
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {

// 8-shard lazily-allocated cache-line-isolated latency histogram with
// thread-local batching and 138 log-linear buckets + linear interpolation
// (inspired by ByteFuse ShardedTlsHistogram).
//
// Bucket layout (138 buckets total):
//   - Buckets [0..15]:  exact 1 us linear steps [0..15] us
//   - Buckets [16..135]: 15 power-of-two octaves (2^4 .. 2^19 us, i.e. 16 us
//     to ~1.05 s -> extended through 2^26 us ~67 s via 15 octaves * 8 sub-
//     buckets? Actually 15 octaves * 8 sub-buckets = 120 buckets covering
//     [16 us .. 2^19 us = 524 ms]? Let's cover up to 2^27 us (~134 s) using
//     16 exact [0..15] + 15 octaves of 8 sub-buckets or 4 sub-buckets!
//     Specifically:
//     - Buckets [0..7]:    exact 1 us steps [0, 8)
//     - Buckets [8..136]:  32? Let's do:
//       - Buckets [0..15]:  1 us linear steps [0, 16)
//       - Buckets [16..135]: 24 octaves x 5? No, powers of 2 with bit shift
//         are branchless O(1) via __builtin_clzll!
//       - With 4 sub-buckets per power-of-two octave (25% -> max ~12.5% width,
//         <= 6% error after linear interpolation):
//         - Buckets [0..15]: exact 1 us steps [0..15] (16 buckets)
//         - Octaves exp = 4..33 (30 octaves, 16 us .. 17,179 s) * 4 sub-buckets
//           = 120 buckets -> indices [16..135] (136 buckets)
//         - Bucket 136: [2^34 .. 2^35)
//         - Bucket 137: overflow [2^35 .. UINT64_MAX]
//         Total = 138 buckets, O(1) branchless __builtin_clzll indexing!
class ShardedLatencyHistogram {
 public:
  static constexpr size_t kNumShards = 8;
  static constexpr size_t kNumBuckets = 138;
  static constexpr size_t kTlsBatchSize = 32;

  static uint64_t bucket_lower_us(size_t idx) {
    if (idx < 16) return idx;
    if (idx == kNumBuckets - 2) return (1ULL << 34);
    if (idx >= kNumBuckets - 1) return (1ULL << 35);
    size_t rel = idx - 16;
    unsigned exp = 4u + static_cast<unsigned>(rel >> 2);  // 4..33
    unsigned sub = static_cast<unsigned>(rel & 3u);       // 0..3
    uint64_t base = 1ULL << exp;
    return base + ((base >> 2) * sub);
  }

  static uint64_t bucket_upper_us(size_t idx) {
    if (idx + 1 >= kNumBuckets) return UINT64_MAX;
    return bucket_lower_us(idx + 1);
  }

  static size_t bucket_index(uint64_t latency_us) {
    if (latency_us < 16) return static_cast<size_t>(latency_us);
    unsigned msb = 63u - static_cast<unsigned>(__builtin_clzll(latency_us));
    // P34-8: Reach bucket 136 ([2^34 .. 2^35)) instead of skipping to 137.
    if (msb == 34u) return kNumBuckets - 2;
    if (msb >= 35u) return kNumBuckets - 1;
    // msb is in [4..33]; top 2 bits below msb select sub-bucket [0..3].
    unsigned sub = static_cast<unsigned>((latency_us >> (msb - 2u)) & 3u);
    size_t idx = 16u + static_cast<size_t>(msb - 4u) * 4u + sub;
    return (idx < kNumBuckets - 2) ? idx : (kNumBuckets - 2);
  }

  struct Snapshot {
    std::array<uint64_t, kNumBuckets> buckets{};
    uint64_t total_count = 0;
    uint64_t sum_us = 0;
    uint64_t min_us = 0;
    uint64_t max_us = 0;
    double sum_sq_us = 0.0;

    // P34-8 + P69 (G63-P1-20) + P76 (G71-P1-27): Compute windowed delta between
    // two snapshots (`this - prev`) for fresh scrape-interval P99/P999/stddev,
    // deriving windowed `min_us`/`max_us` strictly from delta buckets (never
    // leaking stale lifetime `max_us`!).
    Snapshot delta_since(const Snapshot &prev) const {
      Snapshot d;
      size_t first_b = kNumBuckets;
      size_t last_b = 0;
      for (size_t i = 0; i < kNumBuckets; ++i) {
        d.buckets[i] =
            (buckets[i] >= prev.buckets[i]) ? (buckets[i] - prev.buckets[i]) : 0;
        if (d.buckets[i] > 0) {
          if (first_b == kNumBuckets) first_b = i;
          last_b = i;
        }
        d.total_count += d.buckets[i];
      }
      d.sum_us = (sum_us >= prev.sum_us) ? (sum_us - prev.sum_us) : 0;
      d.sum_sq_us =
          (sum_sq_us >= prev.sum_sq_us) ? (sum_sq_us - prev.sum_sq_us) : 0.0;
      if (d.total_count > 0 && first_b < kNumBuckets) {
        d.min_us = bucket_lower_us(first_b);
        uint64_t hi = bucket_upper_us(last_b);
        if (hi == UINT64_MAX) {
          d.max_us = (max_us > bucket_lower_us(last_b))
                         ? max_us
                         : bucket_lower_us(last_b);
        } else {
          uint64_t upper_est = (hi > 0) ? (hi - 1ULL) : 0ULL;
          d.max_us = (max_us > 0 && upper_est > max_us) ? max_us : upper_est;
        }
      }
      return d;
    }

    // Linearly interpolated percentile inside the matched log-linear bucket.
    uint64_t percentile_us(double p) const {
      if (total_count == 0) return 0;
      double clamped = std::clamp(p, 0.0, 1.0);
      double target = static_cast<double>(total_count) * clamped;
      if (target <= 0.0) target = 1.0;
      uint64_t prev_acc = 0;
      for (size_t i = 0; i < kNumBuckets; ++i) {
        uint64_t cnt = buckets[i];
        uint64_t acc = prev_acc + cnt;
        if (static_cast<double>(acc) >= target && cnt > 0) {
          uint64_t lo = bucket_lower_us(i);
          if (i + 1 >= kNumBuckets) return lo;
          uint64_t hi = bucket_upper_us(i);
          if (hi <= lo + 1) return lo;
          double frac =
              std::clamp((target - static_cast<double>(prev_acc)) /
                             static_cast<double>(cnt),
                         0.0, 1.0);
          uint64_t est =
              lo + static_cast<uint64_t>(frac * static_cast<double>(hi - lo));
          if (max_us > 0 && est > max_us) est = max_us;
          if (min_us > 0 && est < min_us) est = min_us;
          return est;
        }
        prev_acc = acc;
      }
      return bucket_lower_us(kNumBuckets - 1);
    }

    uint64_t p50_us() const { return percentile_us(0.50); }
    uint64_t p90_us() const { return percentile_us(0.90); }
    uint64_t p99_us() const { return percentile_us(0.99); }
    uint64_t p999_us() const { return percentile_us(0.999); }
    double mean_us() const {
      return total_count > 0
                 ? (static_cast<double>(sum_us) /
                    static_cast<double>(total_count))
                 : 0.0;
    }
    double stddev_us() const {
      if (total_count <= 1) return 0.0;
      double m = mean_us();
      double mean_sq = sum_sq_us / static_cast<double>(total_count);
      double var = mean_sq - m * m;
      return (var > 0.0) ? std::sqrt(var) : 0.0;
    }
  };

  ShardedLatencyHistogram() : state_(std::make_shared<State>()) {}

  // Returns how many of the 8 shards have been lazily allocated so far.
  size_t allocated_shards() const { return state_->allocated_shard_count(); }

  // Hot-path recording: accumulates up to kTlsBatchSize samples in a
  // State-tracked thread-local buffer before flushing in one relaxed batch.
  // P76 (G71-P1-27): Because each active TLS buffer is registered with `State`,
  // `snapshot()` drains ALL worker threads' buffered samples (zero stranding!).
  void record(uint64_t latency_us) {
    auto &slot = tls_cache().find_or_bind(state_);
    std::array<uint64_t, kTlsBatchSize> to_flush{};
    size_t flush_n = 0;
    size_t shard_idx = 0;
    {
      auto &buf = *slot.buf;
      std::lock_guard<std::mutex> lk(buf.mu);
      shard_idx = buf.shard_idx;
      buf.samples[buf.count++] = latency_us;
      if (buf.count >= kTlsBatchSize ||
          state_->shard_total_relaxed(shard_idx) < kTlsBatchSize) {
        flush_n = buf.count;
        for (size_t i = 0; i < flush_n; ++i) to_flush[i] = buf.samples[i];
        buf.count = 0;
      }
    }
    if (flush_n > 0) {
      state_->flush_samples(shard_idx, to_flush.data(), flush_n);
    }
  }

  // Flushes any buffered TLS samples on the calling thread into the shared
  // shard counters immediately.
  void flush_thread() { tls_cache().flush_for(state_->id); }

  // Immediate shard-direct record (visible immediately in snapshot()).
  void record_direct(uint64_t latency_us) {
    thread_local size_t shard_idx =
        std::hash<std::thread::id>{}(std::this_thread::get_id()) % kNumShards;
    Shard *sh = state_->get_or_alloc_shard(shard_idx);
    sh->buckets[bucket_index(latency_us)].fetch_add(1,
                                                    std::memory_order_relaxed);
    sh->total.fetch_add(1, std::memory_order_relaxed);
    sh->sum_us.fetch_add(latency_us, std::memory_order_relaxed);
    sh->update_extrema_and_sq(
        latency_us, latency_us,
        static_cast<double>(latency_us) * static_cast<double>(latency_us));
  }

  // P39-2: Batch-accurate recording preserving exact total_count and sum_us
  // (never collapsing `count` ops into a single mean sample!).
  void record_batch_direct(uint64_t count, uint64_t sum_us,
                           uint64_t representative_us) {
    if (count == 0) return;
    thread_local size_t shard_idx =
        std::hash<std::thread::id>{}(std::this_thread::get_id()) % kNumShards;
    Shard *sh = state_->get_or_alloc_shard(shard_idx);
    sh->buckets[bucket_index(representative_us)].fetch_add(
        count, std::memory_order_relaxed);
    sh->total.fetch_add(count, std::memory_order_relaxed);
    sh->sum_us.fetch_add(sum_us, std::memory_order_relaxed);
    sh->update_extrema_and_sq(
        representative_us, representative_us,
        static_cast<double>(count) * static_cast<double>(representative_us) *
            static_cast<double>(representative_us));
  }

  Snapshot snapshot() const {
    // P69 (G63-P1-20) + P76 (G71-P1-27): Drain ALL registered worker threads'
    // buffered TLS samples (not just the calling scraper thread!) before
    // aggregating shards.
    state_->drain_all_tls_buffers();
    Snapshot snap;
    uint64_t global_min = std::numeric_limits<uint64_t>::max();
    uint64_t global_max = 0;
    for (size_t s = 0; s < kNumShards; ++s) {
      const Shard *sh = state_->shards[s].load(std::memory_order_acquire);
      if (!sh) continue;
      for (size_t b = 0; b < kNumBuckets; ++b) {
        uint64_t v = sh->buckets[b].load(std::memory_order_relaxed);
        if (v) snap.buckets[b] += v;
      }
      snap.total_count += sh->total.load(std::memory_order_relaxed);
      snap.sum_us += sh->sum_us.load(std::memory_order_relaxed);
      uint64_t smin = sh->min_us.load(std::memory_order_relaxed);
      uint64_t smax = sh->max_us.load(std::memory_order_relaxed);
      if (smin < global_min) global_min = smin;
      if (smax > global_max) global_max = smax;
      snap.sum_sq_us += sh->load_sum_sq();
    }
    if (snap.total_count > 0) {
      snap.min_us =
          (global_min == std::numeric_limits<uint64_t>::max()) ? 0 : global_min;
      snap.max_us = global_max;
    }
    return snap;
  }

 private:
  struct alignas(64) Shard {
    std::array<std::atomic<uint64_t>, kNumBuckets> buckets{};
    std::atomic<uint64_t> total{0};
    std::atomic<uint64_t> sum_us{0};
    std::atomic<uint64_t> min_us{std::numeric_limits<uint64_t>::max()};
    std::atomic<uint64_t> max_us{0};
    std::atomic<uint64_t> sum_sq_bits{0};

    void update_extrema_and_sq(uint64_t mn, uint64_t mx, double sq_add) {
      if (mn != std::numeric_limits<uint64_t>::max()) {
        uint64_t cur = min_us.load(std::memory_order_relaxed);
        while (mn < cur &&
               !min_us.compare_exchange_weak(cur, mn, std::memory_order_relaxed,
                                             std::memory_order_relaxed)) {
        }
      }
      {
        uint64_t cur = max_us.load(std::memory_order_relaxed);
        while (mx > cur &&
               !max_us.compare_exchange_weak(cur, mx, std::memory_order_relaxed,
                                             std::memory_order_relaxed)) {
        }
      }
      if (sq_add > 0.0) {
        uint64_t cur_bits = sum_sq_bits.load(std::memory_order_relaxed);
        while (true) {
          double cur_val = 0.0;
          std::memcpy(&cur_val, &cur_bits, sizeof(cur_val));
          double next_val = cur_val + sq_add;
          uint64_t next_bits = 0;
          std::memcpy(&next_bits, &next_val, sizeof(next_bits));
          if (sum_sq_bits.compare_exchange_weak(
                  cur_bits, next_bits, std::memory_order_relaxed,
                  std::memory_order_relaxed)) {
            break;
          }
        }
      }
    }

    double load_sum_sq() const {
      uint64_t bits = sum_sq_bits.load(std::memory_order_relaxed);
      double v = 0.0;
      std::memcpy(&v, &bits, sizeof(v));
      return v;
    }
  };

  struct State;

  struct TlsBuffer {
    std::weak_ptr<State> owner;
    size_t shard_idx = 0;
    std::mutex mu;
    std::array<uint64_t, kTlsBatchSize> samples{};
    size_t count = 0;
  };

  struct State {
    static uint64_t next_state_id() {
      static std::atomic<uint64_t> seq{1};
      return seq.fetch_add(1, std::memory_order_relaxed);
    }
    const uint64_t id = next_state_id();
    std::array<std::atomic<Shard *>, kNumShards> shards{};
    mutable std::mutex tls_mu;
    std::vector<std::weak_ptr<TlsBuffer>> tls_buffers;

    State() {
      for (auto &p : shards) p.store(nullptr, std::memory_order_relaxed);
    }
    ~State() {
      for (auto &p : shards) {
        delete p.load(std::memory_order_relaxed);
      }
    }

    void register_tls_buffer(const std::shared_ptr<TlsBuffer> &buf) {
      std::lock_guard<std::mutex> lk(tls_mu);
      // Opportunistically prune expired weak_ptrs from exited threads.
      for (auto it = tls_buffers.begin(); it != tls_buffers.end();) {
        if (it->expired()) {
          it = tls_buffers.erase(it);
        } else {
          ++it;
        }
      }
      tls_buffers.emplace_back(buf);
    }

    void drain_all_tls_buffers() {
      std::vector<std::shared_ptr<TlsBuffer>> live;
      {
        std::lock_guard<std::mutex> lk(tls_mu);
        live.reserve(tls_buffers.size());
        for (auto it = tls_buffers.begin(); it != tls_buffers.end();) {
          if (auto sp = it->lock()) {
            live.push_back(std::move(sp));
            ++it;
          } else {
            it = tls_buffers.erase(it);
          }
        }
      }
      std::array<uint64_t, kTlsBatchSize> local{};
      for (auto &buf : live) {
        size_t n = 0;
        size_t sidx = 0;
        {
          std::lock_guard<std::mutex> lk(buf->mu);
          n = buf->count;
          if (n > 0) {
            sidx = buf->shard_idx;
            for (size_t i = 0; i < n; ++i) local[i] = buf->samples[i];
            buf->count = 0;
          }
        }
        if (n > 0) {
          flush_samples(sidx, local.data(), n);
        }
      }
    }

    Shard *get_or_alloc_shard(size_t idx) {
      Shard *sh = shards[idx].load(std::memory_order_acquire);
      if (sh) return sh;
      auto *fresh = new Shard();
      Shard *expected = nullptr;
      if (!shards[idx].compare_exchange_strong(expected, fresh,
                                               std::memory_order_acq_rel,
                                               std::memory_order_acquire)) {
        delete fresh;
        return expected;
      }
      return fresh;
    }

    uint64_t shard_total_relaxed(size_t idx) const {
      const Shard *sh = shards[idx].load(std::memory_order_acquire);
      return sh ? sh->total.load(std::memory_order_relaxed) : 0;
    }

    size_t allocated_shard_count() const {
      size_t n = 0;
      for (size_t i = 0; i < kNumShards; ++i) {
        if (shards[i].load(std::memory_order_acquire) != nullptr) ++n;
      }
      return n;
    }

    void flush_samples(size_t shard_idx, const uint64_t *samples, size_t n) {
      if (n == 0 || !samples) return;
      Shard *sh = get_or_alloc_shard(shard_idx);
      uint64_t sum = 0;
      uint64_t mn = std::numeric_limits<uint64_t>::max();
      uint64_t mx = 0;
      double sum_sq = 0.0;
      for (size_t i = 0; i < n; ++i) {
        uint64_t v = samples[i];
        sh->buckets[bucket_index(v)].fetch_add(1, std::memory_order_relaxed);
        sum += v;
        if (v < mn) mn = v;
        if (v > mx) mx = v;
        sum_sq += static_cast<double>(v) * static_cast<double>(v);
      }
      sh->total.fetch_add(n, std::memory_order_relaxed);
      sh->sum_us.fetch_add(sum, std::memory_order_relaxed);
      sh->update_extrema_and_sq(mn, mx, sum_sq);
    }
  };

  // P69 (G63-P1-20): Widen TLS slot cache from 8 to 32 to eliminate thrashing
  // when a thread records into multiple per-op / per-stage histograms.
  static constexpr size_t kMaxTlsSlots = 32;

  struct TlsSlot {
    uint64_t owner_id = 0;
    std::shared_ptr<TlsBuffer> buf;

    void flush() {
      if (!buf) return;
      std::array<uint64_t, kTlsBatchSize> local{};
      size_t n = 0;
      size_t sidx = 0;
      std::shared_ptr<State> st;
      {
        std::lock_guard<std::mutex> lk(buf->mu);
        n = buf->count;
        if (n > 0) {
          st = buf->owner.lock();
          sidx = buf->shard_idx;
          for (size_t i = 0; i < n; ++i) local[i] = buf->samples[i];
          buf->count = 0;
        }
      }
      if (n > 0 && st) {
        st->flush_samples(sidx, local.data(), n);
      }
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
        s.buf.reset();
        s.owner_id = 0;
      }
    }

    TlsSlot &find_or_bind(const std::shared_ptr<State> &st) {
      const uint64_t sid = st->id;
      for (auto &s : slots) {
        if (s.owner_id == sid && s.buf) {
          return s;
        }
      }
      TlsSlot *empty_slot = nullptr;
      for (auto &s : slots) {
        if (s.owner_id != 0 && (!s.buf || s.buf->owner.expired())) {
          s.flush();
          s.buf.reset();
          s.owner_id = 0;
        }
        if (!empty_slot && s.owner_id == 0) empty_slot = &s;
      }
      TlsSlot *target = empty_slot;
      if (!target) {
        target = &slots[evict_cursor % kMaxTlsSlots];
        evict_cursor++;
        target->flush();
        target->buf.reset();
      }
      auto fresh_buf = std::make_shared<TlsBuffer>();
      fresh_buf->owner = st;
      fresh_buf->shard_idx = shard_idx;
      st->register_tls_buffer(fresh_buf);
      target->buf = std::move(fresh_buf);
      target->owner_id = sid;
      return *target;
    }

    void flush_for(uint64_t sid) {
      for (auto &s : slots) {
        if (s.owner_id == sid) {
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

// P19 (P2-3): Lightweight 32-sample TLS ring buffer (only 256 B per thread,
// deferring bucket_index() hashing until flush) + idle metric series TTL
// reclaimer so dynamic per-path/per-op histograms never leak unbounded memory.
class TlsSampleRing32 {
 public:
  static constexpr size_t kCap = 32;

  explicit TlsSampleRing32(ShardedLatencyHistogram *target = nullptr)
      : target_(target) {}
  ~TlsSampleRing32() { flush(); }

  void bind(ShardedLatencyHistogram *target) {
    if (target_ != target) {
      flush();
      target_ = target;
    }
  }

  void push(uint64_t sample_us) {
    buf_[count_++] = sample_us;
    if (count_ >= kCap) flush();
  }

  size_t buffered() const { return count_; }
  uint64_t flush_count() const { return flushes_; }

  void flush() {
    if (count_ == 0 || !target_) {
      count_ = 0;
      return;
    }
    for (size_t i = 0; i < count_; ++i) {
      target_->record_direct(buf_[i]);
    }
    count_ = 0;
    flushes_++;
  }

 private:
  ShardedLatencyHistogram *target_ = nullptr;
  std::array<uint64_t, kCap> buf_{};
  size_t count_ = 0;
  uint64_t flushes_ = 0;
};

class MetricSeriesTtlRegistry {
 public:
  static constexpr uint64_t kDefaultIdleTtlMs = 300000;

  explicit MetricSeriesTtlRegistry(uint64_t idle_ttl_ms = kDefaultIdleTtlMs)
      : idle_ttl_ms_(idle_ttl_ms) {}

  void record(const std::string &series_key, uint64_t latency_us,
              uint64_t override_now_ms = 0) {
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    std::shared_ptr<Entry> ent;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto &sp = series_[series_key];
      if (!sp) sp = std::make_shared<Entry>();
      ent = sp;
    }
    ent->last_touch_ms.store(now, std::memory_order_release);
    ent->hist.record_direct(latency_us);
  }

  // P39-2: Preserves exact batch op count and total latency sum.
  void record_batch(const std::string &series_key, uint64_t count,
                    uint64_t sum_us, uint64_t max_us = 0,
                    uint64_t override_now_ms = 0) {
    if (count == 0) return;
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    std::shared_ptr<Entry> ent;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto &sp = series_[series_key];
      if (!sp) sp = std::make_shared<Entry>();
      ent = sp;
    }
    ent->last_touch_ms.store(now, std::memory_order_release);
    const uint64_t avg_us = sum_us / count;
    if (count == 1) {
      ent->hist.record_direct(sum_us);
    } else if (max_us > avg_us) {
      // Preserve both exact total count/sum AND tail peak visibility.
      ent->hist.record_batch_direct(count - 1, sum_us - max_us, avg_us);
      ent->hist.record_direct(max_us);
    } else {
      ent->hist.record_batch_direct(count, sum_us, avg_us);
    }
  }

  size_t reclaim_idle(uint64_t override_now_ms = 0,
                      std::vector<std::string> *reclaimed_keys_out = nullptr) {
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    size_t reclaimed = 0;
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = series_.begin(); it != series_.end();) {
      uint64_t last = it->second->last_touch_ms.load(std::memory_order_acquire);
      if (now >= last && (now - last) >= idle_ttl_ms_) {
        if (reclaimed_keys_out) reclaimed_keys_out->push_back(it->first);
        it = series_.erase(it);
        reclaimed++;
      } else {
        ++it;
      }
    }
    if (series_.empty()) {
      // P55 (P1-32): Swap-shrink empty hash table so peak bucket array RAM is
      // returned to the allocator after high-cardinality series expire.
      std::unordered_map<std::string, std::shared_ptr<Entry>> empty_map;
      series_.swap(empty_map);
    }
    reclaimed_total_.fetch_add(reclaimed, std::memory_order_relaxed);
    return reclaimed;
  }

  size_t active_series() const {
    std::lock_guard<std::mutex> lk(mu_);
    return series_.size();
  }
  uint64_t reclaimed_total() const {
    return reclaimed_total_.load(std::memory_order_relaxed);
  }

  bool snapshot_series(const std::string &series_key,
                       ShardedLatencyHistogram::Snapshot *out) const {
    std::shared_ptr<Entry> ent;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = series_.find(series_key);
      if (it == series_.end()) return false;
      ent = it->second;
    }
    if (out) *out = ent->hist.snapshot();
    return true;
  }

  // P35-9: Snapshot all active dynamic series for bounded Prometheus export.
  std::vector<std::pair<std::string, ShardedLatencyHistogram::Snapshot>>
  snapshot_all_series(size_t max_series = 256) const {
    std::vector<std::pair<std::string, std::shared_ptr<Entry>>> entries;
    {
      std::lock_guard<std::mutex> lk(mu_);
      entries.reserve(std::min(series_.size(), max_series));
      for (const auto &kv : series_) {
        if (entries.size() >= max_series) break;
        entries.emplace_back(kv.first, kv.second);
      }
    }
    std::vector<std::pair<std::string, ShardedLatencyHistogram::Snapshot>> out;
    out.reserve(entries.size());
    for (const auto &kv : entries) {
      out.emplace_back(kv.first, kv.second->hist.snapshot());
    }
    return out;
  }

 private:
  struct Entry {
    std::atomic<uint64_t> last_touch_ms{0};
    ShardedLatencyHistogram hist;
  };
  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  uint64_t idle_ttl_ms_;
  mutable std::mutex mu_;
  std::unordered_map<std::string, std::shared_ptr<Entry>> series_;
  std::atomic<uint64_t> reclaimed_total_{0};
};

}  // namespace OssFileSystem

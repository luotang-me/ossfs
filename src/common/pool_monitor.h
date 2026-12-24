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
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <string>
#include <vector>

namespace OssFileSystem {

// Worker-pool stall detector & interval-delta Jain's Fairness Index monitor
// (inspired by TosFuse CalculateThreadPoolProgress / JainBalanceScore):
// - Tracks BOTH submitted and completed counters per lane so periodic scrapes
//   compute interval-delta `submit_jain_fairness` & `consume_jain_fairness`
//   (exposing late-onset lane skew that lifetime totals mask).
// - Tracks both `max_no_progress_ms` (in-flight execution stall) and
//   `max_pending_no_progress_us` (queued-without-consume starvation).
class PoolHealthMonitor {
 public:
  // P30 (P1): Raised from 64 -> 256 so default --fuse_threads=128+ has zero
  // monitoring blind spots, plus stalled lane indices & signed pending diff.
  static constexpr size_t kMaxLanes = 256;

  struct Snapshot {
    size_t lanes = 0;
    uint64_t total_submitted = 0;
    uint64_t total_completed = 0;
    int64_t pending_accounting_diff = 0;
    size_t active_lanes = 0;
    size_t stalled_lanes = 0;
    std::vector<size_t> stalled_lane_indices;
    uint64_t max_no_progress_ms = 0;
    uint64_t max_pending_no_progress_us = 0;
    // Cumulative Jain's Fairness Index across completed work [0.0, 1.0].
    double jain_fairness = 1.0;
    // Interval-delta Jain's Fairness Index (submit vs consume) since last
    // interval scrape (defaults to cumulative on non-advancing snapshot()).
    double submit_jain_fairness = 1.0;
    double consume_jain_fairness = 1.0;
    uint64_t interval_submitted = 0;
    uint64_t interval_completed = 0;
  };

  static PoolHealthMonitor &global() {
    static PoolHealthMonitor inst;
    return inst;
  }

  // Computes Jain's Fairness Index for any non-negative lane distribution.
  static double compute_jain_fairness(const std::vector<uint64_t> &counts) {
    if (counts.empty()) return 1.0;
    double sum = 0.0;
    double sum_sq = 0.0;
    for (uint64_t c : counts) {
      double v = static_cast<double>(c);
      sum += v;
      sum_sq += v * v;
    }
    if (sum_sq <= 0.0) return 1.0;
    return (sum * sum) / (static_cast<double>(counts.size()) * sum_sq);
  }

  void configure_lanes(size_t num_lanes) {
    size_t clamped = num_lanes > kMaxLanes ? kMaxLanes : num_lanes;
    num_lanes_.store(clamped, std::memory_order_release);
  }

  // Records a work item enqueued onto `lane_idx` (tracks oldest pending wait).
  void mark_submitted(size_t lane_idx) {
    if (lane_idx >= kMaxLanes) return;
    lanes_[lane_idx].submitted.fetch_add(1, std::memory_order_relaxed);
    uint64_t expected = 0;
    uint64_t now = steady_now_ns();
    if (lanes_[lane_idx].pending_since_ns.load(std::memory_order_relaxed) ==
        0) {
      (void)lanes_[lane_idx].pending_since_ns.compare_exchange_strong(
          expected, now, std::memory_order_release, std::memory_order_relaxed);
    }
  }

  void mark_busy(size_t lane_idx) {
    if (lane_idx >= kMaxLanes) return;
    uint64_t now = steady_now_ns();
    lanes_[lane_idx].pending_since_ns.store(0, std::memory_order_release);
    lanes_[lane_idx].busy_since_ns.store(now, std::memory_order_release);
  }

  void mark_done(size_t lane_idx) {
    if (lane_idx >= kMaxLanes) return;
    lanes_[lane_idx].busy_since_ns.store(0, std::memory_order_release);
    lanes_[lane_idx].completed.fetch_add(1, std::memory_order_relaxed);
    // If submitted > completed, a queued item may still be waiting.
    uint64_t sub = lanes_[lane_idx].submitted.load(std::memory_order_relaxed);
    uint64_t comp = lanes_[lane_idx].completed.load(std::memory_order_relaxed);
    if (sub <= comp) {
      lanes_[lane_idx].pending_since_ns.store(0, std::memory_order_release);
    } else {
      lanes_[lane_idx].pending_since_ns.store(steady_now_ns(),
                                              std::memory_order_release);
    }
  }

  // Non-advancing read-only snapshot (preserves interval baseline).
  Snapshot snapshot(uint64_t stall_threshold_ms = 60000) const {
    return collect_snapshot(stall_threshold_ms, /*advance_interval=*/false);
  }

  // Advances the interval baseline so subsequent calls compute true
  // interval-delta Jain fairness for both submit and consume paths.
  Snapshot snapshot_interval(uint64_t stall_threshold_ms = 60000) {
    return collect_snapshot(stall_threshold_ms, /*advance_interval=*/true);
  }

  void reset() {
    std::lock_guard<std::mutex> lk(interval_mu_);
    for (size_t i = 0; i < kMaxLanes; ++i) {
      lanes_[i].submitted.store(0, std::memory_order_relaxed);
      lanes_[i].completed.store(0, std::memory_order_relaxed);
      lanes_[i].busy_since_ns.store(0, std::memory_order_relaxed);
      lanes_[i].pending_since_ns.store(0, std::memory_order_relaxed);
      prev_submitted_[i] = 0;
      prev_completed_[i] = 0;
    }
    num_lanes_.store(0, std::memory_order_release);
  }

 private:
  struct alignas(64) Lane {
    std::atomic<uint64_t> submitted{0};
    std::atomic<uint64_t> completed{0};
    std::atomic<uint64_t> busy_since_ns{0};
    std::atomic<uint64_t> pending_since_ns{0};
  };

  static uint64_t steady_now_ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  Snapshot collect_snapshot(uint64_t stall_threshold_ms,
                            bool advance_interval) const {
    Snapshot s;
    size_t n = num_lanes_.load(std::memory_order_acquire);
    if (n == 0) {
      for (size_t i = 0; i < kMaxLanes; ++i) {
        if (lanes_[i].completed.load(std::memory_order_relaxed) > 0 ||
            lanes_[i].submitted.load(std::memory_order_relaxed) > 0 ||
            lanes_[i].busy_since_ns.load(std::memory_order_relaxed) > 0 ||
            lanes_[i].pending_since_ns.load(std::memory_order_relaxed) > 0) {
          n = i + 1;
        }
      }
    }
    s.lanes = n;
    if (n == 0) return s;

    const uint64_t now = steady_now_ns();
    std::vector<uint64_t> cum_completed;
    std::vector<uint64_t> delta_submitted;
    std::vector<uint64_t> delta_completed;
    cum_completed.reserve(n);
    delta_submitted.reserve(n);
    delta_completed.reserve(n);

    std::lock_guard<std::mutex> lk(interval_mu_);
    for (size_t i = 0; i < n; ++i) {
      uint64_t sub = lanes_[i].submitted.load(std::memory_order_relaxed);
      uint64_t comp = lanes_[i].completed.load(std::memory_order_relaxed);
      cum_completed.push_back(comp);
      s.total_submitted += sub;
      s.total_completed += comp;

      uint64_t dsub = sub >= prev_submitted_[i] ? (sub - prev_submitted_[i]) : 0;
      uint64_t dcomp =
          comp >= prev_completed_[i] ? (comp - prev_completed_[i]) : 0;
      delta_submitted.push_back(dsub);
      delta_completed.push_back(dcomp);
      s.interval_submitted += dsub;
      s.interval_completed += dcomp;
      if (advance_interval) {
        prev_submitted_[i] = sub;
        prev_completed_[i] = comp;
      }

      uint64_t busy_ns = lanes_[i].busy_since_ns.load(std::memory_order_acquire);
      if (busy_ns != 0) {
        s.active_lanes++;
        if (now >= busy_ns) {
          uint64_t elapsed_ms = (now - busy_ns) / 1000000ULL;
          if (elapsed_ms > s.max_no_progress_ms) {
            s.max_no_progress_ms = elapsed_ms;
          }
          if (stall_threshold_ms > 0 && elapsed_ms >= stall_threshold_ms) {
            s.stalled_lanes++;
            s.stalled_lane_indices.push_back(i);
          }
        }
      }
      uint64_t pend_ns =
          lanes_[i].pending_since_ns.load(std::memory_order_acquire);
      if (pend_ns != 0 && now >= pend_ns) {
        uint64_t pend_us = (now - pend_ns) / 1000ULL;
        if (pend_us > s.max_pending_no_progress_us) {
          s.max_pending_no_progress_us = pend_us;
        }
      }
    }
    s.pending_accounting_diff =
        static_cast<int64_t>(s.total_submitted) -
        static_cast<int64_t>(s.total_completed);
    s.jain_fairness = compute_jain_fairness(cum_completed);
    s.submit_jain_fairness = compute_jain_fairness(delta_submitted);
    s.consume_jain_fairness = compute_jain_fairness(delta_completed);
    return s;
  }

  std::atomic<size_t> num_lanes_{0};
  Lane lanes_[kMaxLanes];
  mutable std::mutex interval_mu_;
  mutable uint64_t prev_submitted_[kMaxLanes]{};
  mutable uint64_t prev_completed_[kMaxLanes]{};
};

// Double-buffered 5-minute rolling 257-bucket quantile tracker for operation
// amplification ratios (e.g. remote RPCs per logical directory rename / list /
// stat), avoiding unbounded sample buffers while reporting p50/p90/p99/max.
class RollingAmpHistogram {
 public:
  // Buckets 0..255 store exact values 0..255; bucket 256 stores >= 256.
  static constexpr size_t kNumBuckets = 257;
  static constexpr uint64_t kDefaultWindowSec = 300;  // 5 minutes

  struct Quantiles {
    uint64_t count = 0;
    uint64_t p50 = 0;
    uint64_t p90 = 0;
    uint64_t p99 = 0;
    uint64_t max_val = 0;
  };

  explicit RollingAmpHistogram(uint64_t window_sec = kDefaultWindowSec)
      : window_sec_(window_sec > 0 ? window_sec : kDefaultWindowSec),
        active_start_sec_(now_sec()) {}

  void record(uint64_t value, uint64_t override_now_sec = 0) {
    maybe_rotate(override_now_sec > 0 ? override_now_sec : now_sec());
    size_t idx = active_idx_.load(std::memory_order_acquire) & 1u;
    size_t b = value < 256 ? static_cast<size_t>(value) : 256;
    bufs_[idx].buckets[b].fetch_add(1, std::memory_order_relaxed);
    bufs_[idx].total.fetch_add(1, std::memory_order_relaxed);
    uint64_t cur_max = bufs_[idx].max_val.load(std::memory_order_relaxed);
    while (value > cur_max &&
           !bufs_[idx].max_val.compare_exchange_weak(
               cur_max, value, std::memory_order_relaxed)) {
    }
  }

  Quantiles quantiles(uint64_t override_now_sec = 0) {
    uint64_t now = override_now_sec > 0 ? override_now_sec : now_sec();
    maybe_rotate(now);
    // Combine active + previous window if previous is within 2x window_sec
    // so rotation boundaries never show an empty 0-count blip.
    std::array<uint64_t, kNumBuckets> merged{};
    uint64_t total = 0;
    uint64_t mx = 0;
    size_t active = active_idx_.load(std::memory_order_acquire) & 1u;
    auto add_buf = [&](const Buffer &buf) {
      total += buf.total.load(std::memory_order_relaxed);
      uint64_t bmax = buf.max_val.load(std::memory_order_relaxed);
      if (bmax > mx) mx = bmax;
      for (size_t i = 0; i < kNumBuckets; ++i) {
        merged[i] += buf.buckets[i].load(std::memory_order_relaxed);
      }
    };
    add_buf(bufs_[active]);
    uint64_t prev_age =
        now >= active_start_sec_.load(std::memory_order_relaxed)
            ? (now - active_start_sec_.load(std::memory_order_relaxed))
            : 0;
    if (prev_age < window_sec_) {
      add_buf(bufs_[active ^ 1u]);
    }

    Quantiles q;
    q.count = total;
    q.max_val = mx;
    if (total == 0) return q;
    auto pct = [&](double p) -> uint64_t {
      uint64_t target = static_cast<uint64_t>(static_cast<double>(total) * p);
      if (target == 0) target = 1;
      uint64_t acc = 0;
      for (size_t i = 0; i < kNumBuckets; ++i) {
        acc += merged[i];
        if (acc >= target) {
          return (i < 256) ? i : mx;
        }
      }
      return mx;
    };
    q.p50 = pct(0.50);
    q.p90 = pct(0.90);
    q.p99 = pct(0.99);
    return q;
  }

  void reset(uint64_t override_now_sec = 0) {
    std::lock_guard<std::mutex> lk(rot_mu_);
    for (auto &buf : bufs_) buf.clear();
    active_idx_.store(0, std::memory_order_release);
    active_start_sec_.store(
        override_now_sec > 0 ? override_now_sec : now_sec(),
        std::memory_order_release);
  }

 private:
  struct Buffer {
    std::array<std::atomic<uint64_t>, kNumBuckets> buckets{};
    std::atomic<uint64_t> total{0};
    std::atomic<uint64_t> max_val{0};

    void clear() {
      for (auto &b : buckets) b.store(0, std::memory_order_relaxed);
      total.store(0, std::memory_order_relaxed);
      max_val.store(0, std::memory_order_relaxed);
    }
  };

  static uint64_t now_sec() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  void maybe_rotate(uint64_t now) {
    uint64_t start = active_start_sec_.load(std::memory_order_acquire);
    if (now < start + window_sec_) return;
    std::lock_guard<std::mutex> lk(rot_mu_);
    start = active_start_sec_.load(std::memory_order_relaxed);
    if (now < start + window_sec_) return;
    size_t cur = active_idx_.load(std::memory_order_relaxed) & 1u;
    size_t next = cur ^ 1u;
    if (now >= start + 2 * window_sec_) {
      // Both buffers expired: clear both.
      bufs_[cur].clear();
    }
    bufs_[next].clear();
    active_idx_.store(next, std::memory_order_release);
    active_start_sec_.store(now, std::memory_order_release);
  }

  uint64_t window_sec_;
  std::atomic<size_t> active_idx_{0};
  std::atomic<uint64_t> active_start_sec_{0};
  mutable std::mutex rot_mu_;
  Buffer bufs_[2];
};

// Zero-allocation lock-free operation amplification recorder with double-buffered
// 5-minute rolling quantile tracking (inspired by TosFuse OpAmplificationRecorder).
class OpAmplificationRecorder {
 public:
  struct Snapshot {
    uint64_t list_calls = 0;
    uint64_t list_entries = 0;
    uint64_t head_calls = 0;
    uint64_t stat_ops = 0;
    uint64_t rename_calls = 0;
    uint64_t rename_dirs = 0;
    RollingAmpHistogram::Quantiles list_calls_q;
    RollingAmpHistogram::Quantiles head_calls_q;
    RollingAmpHistogram::Quantiles rename_calls_q;
  };

  static OpAmplificationRecorder &global() {
    static OpAmplificationRecorder inst;
    return inst;
  }

  void record_list(uint64_t calls, uint64_t entries) {
    if (calls) {
      list_calls_.fetch_add(calls, std::memory_order_relaxed);
      list_hist_.record(calls);
    }
    if (entries) list_entries_.fetch_add(entries, std::memory_order_relaxed);
  }
  void record_stat(uint64_t head_calls, uint64_t stat_ops = 1) {
    if (head_calls) {
      head_calls_.fetch_add(head_calls, std::memory_order_relaxed);
    }
    if (stat_ops) {
      stat_ops_.fetch_add(stat_ops, std::memory_order_relaxed);
      head_hist_.record(head_calls);
    }
  }
  void record_rename_dir(uint64_t remote_calls) {
    rename_dirs_.fetch_add(1, std::memory_order_relaxed);
    if (remote_calls) {
      rename_calls_.fetch_add(remote_calls, std::memory_order_relaxed);
    }
    rename_hist_.record(remote_calls);
  }

  Snapshot snapshot() const {
    return Snapshot{
        list_calls_.load(std::memory_order_relaxed),
        list_entries_.load(std::memory_order_relaxed),
        head_calls_.load(std::memory_order_relaxed),
        stat_ops_.load(std::memory_order_relaxed),
        rename_calls_.load(std::memory_order_relaxed),
        rename_dirs_.load(std::memory_order_relaxed),
        list_hist_.quantiles(),
        head_hist_.quantiles(),
        rename_hist_.quantiles(),
    };
  }

  std::string format_json(uint64_t stall_threshold_ms = 60000) const {
    auto ps = PoolHealthMonitor::global().snapshot(stall_threshold_ms);
    auto as = snapshot();
    char jbuf[32], sjbuf[32], cjbuf[32];
    std::snprintf(jbuf, sizeof(jbuf), "%.4f", ps.jain_fairness);
    std::snprintf(sjbuf, sizeof(sjbuf), "%.4f", ps.submit_jain_fairness);
    std::snprintf(cjbuf, sizeof(cjbuf), "%.4f", ps.consume_jain_fairness);
    auto qjson = [](const RollingAmpHistogram::Quantiles &q) {
      return "{\"count\":" + std::to_string(q.count) +
             ",\"p50\":" + std::to_string(q.p50) +
             ",\"p90\":" + std::to_string(q.p90) +
             ",\"p99\":" + std::to_string(q.p99) +
             ",\"max\":" + std::to_string(q.max_val) + "}";
    };
    return "{\"lanes\":" + std::to_string(ps.lanes) +
           ",\"total_submitted\":" + std::to_string(ps.total_submitted) +
           ",\"total_completed\":" + std::to_string(ps.total_completed) +
           ",\"active_lanes\":" + std::to_string(ps.active_lanes) +
           ",\"stalled_lanes\":" + std::to_string(ps.stalled_lanes) +
           ",\"max_no_progress_ms\":" + std::to_string(ps.max_no_progress_ms) +
           ",\"max_pending_no_progress_us\":" +
           std::to_string(ps.max_pending_no_progress_us) +
           ",\"jain_fairness\":" + std::string(jbuf) +
           ",\"submit_jain_fairness\":" + std::string(sjbuf) +
           ",\"consume_jain_fairness\":" + std::string(cjbuf) +
           ",\"amp\":{\"list_calls\":" + std::to_string(as.list_calls) +
           ",\"list_entries\":" + std::to_string(as.list_entries) +
           ",\"head_calls\":" + std::to_string(as.head_calls) +
           ",\"stat_ops\":" + std::to_string(as.stat_ops) +
           ",\"rename_calls\":" + std::to_string(as.rename_calls) +
           ",\"rename_dirs\":" + std::to_string(as.rename_dirs) +
           ",\"rolling_5m\":{\"list_calls\":" + qjson(as.list_calls_q) +
           ",\"head_calls\":" + qjson(as.head_calls_q) +
           ",\"rename_calls\":" + qjson(as.rename_calls_q) + "}}}";
  }

 private:
  std::atomic<uint64_t> list_calls_{0};
  std::atomic<uint64_t> list_entries_{0};
  std::atomic<uint64_t> head_calls_{0};
  std::atomic<uint64_t> stat_ops_{0};
  std::atomic<uint64_t> rename_calls_{0};
  std::atomic<uint64_t> rename_dirs_{0};
  mutable RollingAmpHistogram list_hist_;
  mutable RollingAmpHistogram head_hist_;
  mutable RollingAmpHistogram rename_hist_;
};

}  // namespace OssFileSystem

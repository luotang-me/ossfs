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
#include <cstdint>
#include <string>
#include <vector>

namespace OssFileSystem {

// Worker-pool stall detector & Jain's Fairness Index monitor (inspired by
// TosFuse CalculateThreadPoolProgress / JainBalanceScore in thread.cc:278-356).
class PoolHealthMonitor {
 public:
  static constexpr size_t kMaxLanes = 64;

  struct Snapshot {
    size_t lanes = 0;
    uint64_t total_completed = 0;
    size_t active_lanes = 0;
    size_t stalled_lanes = 0;
    uint64_t max_no_progress_ms = 0;
    // Jain's Fairness Index in [0.0, 1.0]: (sum x_i)^2 / (N * sum x_i^2).
    // 1.0 = perfectly balanced across active lanes; approaches 1/N on skew.
    double jain_fairness = 1.0;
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

  void mark_busy(size_t lane_idx) {
    if (lane_idx >= kMaxLanes) return;
    uint64_t now = steady_now_ns();
    lanes_[lane_idx].busy_since_ns.store(now, std::memory_order_release);
  }

  void mark_done(size_t lane_idx) {
    if (lane_idx >= kMaxLanes) return;
    lanes_[lane_idx].busy_since_ns.store(0, std::memory_order_release);
    lanes_[lane_idx].completed.fetch_add(1, std::memory_order_relaxed);
  }

  Snapshot snapshot(uint64_t stall_threshold_ms = 60000) const {
    Snapshot s;
    size_t n = num_lanes_.load(std::memory_order_acquire);
    if (n == 0) {
      // Auto-detect touched lanes if configure_lanes() wasn't explicitly set.
      for (size_t i = 0; i < kMaxLanes; ++i) {
        if (lanes_[i].completed.load(std::memory_order_relaxed) > 0 ||
            lanes_[i].busy_since_ns.load(std::memory_order_relaxed) > 0) {
          n = i + 1;
        }
      }
    }
    s.lanes = n;
    if (n == 0) return s;

    const uint64_t now = steady_now_ns();
    std::vector<uint64_t> counts;
    counts.reserve(n);
    for (size_t i = 0; i < n; ++i) {
      uint64_t c = lanes_[i].completed.load(std::memory_order_relaxed);
      counts.push_back(c);
      s.total_completed += c;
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
          }
        }
      }
    }
    s.jain_fairness = compute_jain_fairness(counts);
    return s;
  }

  void reset() {
    for (size_t i = 0; i < kMaxLanes; ++i) {
      lanes_[i].completed.store(0, std::memory_order_relaxed);
      lanes_[i].busy_since_ns.store(0, std::memory_order_relaxed);
    }
    num_lanes_.store(0, std::memory_order_release);
  }

 private:
  struct alignas(64) Lane {
    std::atomic<uint64_t> completed{0};
    std::atomic<uint64_t> busy_since_ns{0};
  };

  static uint64_t steady_now_ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  std::atomic<size_t> num_lanes_{0};
  Lane lanes_[kMaxLanes];
};

// Zero-allocation lock-free operation amplification recorder (inspired by
// TosFuse OpAmplificationRecorder in op_amplification_metrics.{h,cc}).
class OpAmplificationRecorder {
 public:
  struct Snapshot {
    uint64_t list_calls = 0;
    uint64_t list_entries = 0;
    uint64_t head_calls = 0;
    uint64_t stat_ops = 0;
    uint64_t rename_calls = 0;
    uint64_t rename_dirs = 0;
  };

  static OpAmplificationRecorder &global() {
    static OpAmplificationRecorder inst;
    return inst;
  }

  void record_list(uint64_t calls, uint64_t entries) {
    if (calls) list_calls_.fetch_add(calls, std::memory_order_relaxed);
    if (entries) list_entries_.fetch_add(entries, std::memory_order_relaxed);
  }
  void record_stat(uint64_t head_calls, uint64_t stat_ops = 1) {
    if (head_calls) head_calls_.fetch_add(head_calls, std::memory_order_relaxed);
    if (stat_ops) stat_ops_.fetch_add(stat_ops, std::memory_order_relaxed);
  }
  void record_rename_dir(uint64_t remote_calls) {
    rename_dirs_.fetch_add(1, std::memory_order_relaxed);
    if (remote_calls) {
      rename_calls_.fetch_add(remote_calls, std::memory_order_relaxed);
    }
  }

  Snapshot snapshot() const {
    return Snapshot{
        list_calls_.load(std::memory_order_relaxed),
        list_entries_.load(std::memory_order_relaxed),
        head_calls_.load(std::memory_order_relaxed),
        stat_ops_.load(std::memory_order_relaxed),
        rename_calls_.load(std::memory_order_relaxed),
        rename_dirs_.load(std::memory_order_relaxed),
    };
  }

  std::string format_json(uint64_t stall_threshold_ms = 60000) const {
    auto ps = PoolHealthMonitor::global().snapshot(stall_threshold_ms);
    auto as = snapshot();
    char jbuf[32];
    std::snprintf(jbuf, sizeof(jbuf), "%.4f", ps.jain_fairness);
    return "{\"lanes\":" + std::to_string(ps.lanes) +
           ",\"total_completed\":" + std::to_string(ps.total_completed) +
           ",\"active_lanes\":" + std::to_string(ps.active_lanes) +
           ",\"stalled_lanes\":" + std::to_string(ps.stalled_lanes) +
           ",\"max_no_progress_ms\":" + std::to_string(ps.max_no_progress_ms) +
           ",\"jain_fairness\":" + std::string(jbuf) +
           ",\"amp\":{\"list_calls\":" + std::to_string(as.list_calls) +
           ",\"list_entries\":" + std::to_string(as.list_entries) +
           ",\"head_calls\":" + std::to_string(as.head_calls) +
           ",\"stat_ops\":" + std::to_string(as.stat_ops) +
           ",\"rename_calls\":" + std::to_string(as.rename_calls) +
           ",\"rename_dirs\":" + std::to_string(as.rename_dirs) + "}}";
  }

 private:
  std::atomic<uint64_t> list_calls_{0};
  std::atomic<uint64_t> list_entries_{0};
  std::atomic<uint64_t> head_calls_{0};
  std::atomic<uint64_t> stat_ops_{0};
  std::atomic<uint64_t> rename_calls_{0};
  std::atomic<uint64_t> rename_dirs_{0};
};

}  // namespace OssFileSystem

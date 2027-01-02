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
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace OssFileSystem {

// Monotonic steady-clock microsecond timestamp helper.
inline uint64_t steady_clock_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

// Shared per-request monotonic deadline budget propagated across hops, retries,
// redirects, and offload queues so chained calls never multiply tail timeouts
// and already-expired requests are pruned before taking locks or entering QoS.
struct DeadlineBudget {
  uint64_t deadline_us = 0;  // 0 = unbounded

  static DeadlineBudget unbounded() { return DeadlineBudget{0}; }
  static DeadlineBudget from_timeout_ms(uint64_t timeout_ms,
                                        uint64_t now_us = 0) {
    if (timeout_ms == 0) return unbounded();
    const uint64_t base = now_us > 0 ? now_us : steady_clock_now_us();
    return DeadlineBudget{base + timeout_ms * 1000ULL};
  }

  bool active() const { return deadline_us > 0; }

  bool is_expired(uint64_t now_us = 0) const {
    if (deadline_us == 0) return false;
    const uint64_t cur = now_us > 0 ? now_us : steady_clock_now_us();
    return cur >= deadline_us;
  }

  uint64_t remaining_us(uint64_t now_us = 0) const {
    if (deadline_us == 0) return UINT64_MAX;
    const uint64_t cur = now_us > 0 ? now_us : steady_clock_now_us();
    return (cur >= deadline_us) ? 0 : (deadline_us - cur);
  }

  uint64_t remaining_ms(uint64_t default_ms, uint64_t now_us = 0) const {
    if (deadline_us == 0) return default_ms;
    const uint64_t rem_us = remaining_us(now_us);
    if (rem_us == 0) return 0;
    const uint64_t rem_ms = (rem_us + 999ULL) / 1000ULL;
    return default_ms > 0 ? std::min(default_ms, rem_ms) : rem_ms;
  }

  // Intersects this budget with an additional child timeout cap.
  DeadlineBudget tightened(uint64_t cap_timeout_ms, uint64_t now_us = 0) const {
    if (cap_timeout_ms == 0) return *this;
    const uint64_t base = now_us > 0 ? now_us : steady_clock_now_us();
    const uint64_t cap_dl = base + cap_timeout_ms * 1000ULL;
    if (deadline_us == 0 || cap_dl < deadline_us) {
      return DeadlineBudget{cap_dl};
    }
    return *this;
  }
};

// Per-worker-thread CPU busy admission controller (inspired by UniStore
// WorkThreadBusyAdmission):
//   - Accounts busy microseconds within a sliding window against a configured
//     busy budget so overloaded worker/vCPU threads shed excess work early.
//   - High-priority foreground requests may borrow debt up to
//     `high_debt_limit_us` to avoid tail stalls on transient bursts.
//   - Low-priority background requests get a guaranteed starvation floor
//     (`low_starvation_interval`: at least 1 admission after N consecutive
//     low-priority rejections) so background compaction/prefetch never stalls
//     indefinitely.
//   - Performs early `deadline_us` expiry pruning BEFORE acquiring locks or
//     consuming CPU budget.
class WorkThreadBusyAdmission {
 public:
  enum class Priority : uint8_t {
    kHigh = 0,
    kNormal = 1,
    kLow = 2,
  };

  enum class Verdict : uint8_t {
    kAdmitted = 0,
    kDebtAdmitted = 1,
    kFloorAdmitted = 2,
    kRejectedBusy = 3,
    kExpired = 4,
  };

  struct Config {
    uint64_t window_us = 10000;            // 10 ms accounting window
    uint64_t busy_budget_us = 8000;        // 80% busy budget per window
    uint64_t high_debt_limit_us = 2000;    // High-priority borrow ceiling
    uint32_t low_starvation_interval = 8;  // Guaranteed 1 low admit after N rejects
  };

  struct Stats {
    uint64_t admitted = 0;
    uint64_t debt_admitted = 0;
    uint64_t floor_admitted = 0;
    uint64_t rejected_busy = 0;
    uint64_t expired_pruned = 0;
    uint64_t busy_us_in_window = 0;
    uint64_t debt_us = 0;
  };

  explicit WorkThreadBusyAdmission(const Config &cfg);
  WorkThreadBusyAdmission() : WorkThreadBusyAdmission(Config{}) {}

  // Thread-local default instance for lock-free per-worker admission.
  static WorkThreadBusyAdmission &thread_local_instance();

  Verdict try_admit(Priority prio, uint64_t est_cost_us,
                    uint64_t deadline_us = 0, uint64_t now_override_us = 0);

  // Records actual execution duration so the busy budget stays closed-loop.
  void record_actual_cost_us(uint64_t actual_us, uint64_t now_override_us = 0);

  void reset();
  Stats stats() const;
  const Config &config() const { return cfg_; }

  static bool is_admitted(Verdict v) {
    return v == Verdict::kAdmitted || v == Verdict::kDebtAdmitted ||
           v == Verdict::kFloorAdmitted;
  }

 private:
  void advance_window(uint64_t now_us);

  Config cfg_;
  uint64_t window_start_us_ = 0;
  uint64_t busy_us_ = 0;
  uint64_t debt_us_ = 0;
  uint32_t consecutive_low_rejects_ = 0;

  uint64_t admitted_ = 0;
  uint64_t debt_admitted_ = 0;
  uint64_t floor_admitted_ = 0;
  uint64_t rejected_busy_ = 0;
  uint64_t expired_pruned_ = 0;
};

// Dedicated OS compute-offload pool for CPU-heavy kernels (LZ4/Zstd block
// compression & decompression, large-block CRC32C/SHA-256, sorting/scanning)
// inspired by UniStore's Coroutine Compute Offload Invariant:
//   - Keeps PhotonLibOS vCPU event loops free from multi-millisecond CPU stalls
//     by offloading payloads >= `min_offload_bytes` to dedicated OS workers.
//   - Cooperatively yields calling Photon coroutines (`photon::CURRENT !=
//     nullptr`) without blocking the host vCPU thread, while using zero-spin
//     `std::condition_variable` waits for regular OS threads.
//   - Enforces pre-enqueue & pre-execute deadline pruning (`-ETIMEDOUT`) and
//     post-yield state/generation revalidation (`-ECANCELED`).
//   - Bounded queue depth sheds load cleanly (`-EAGAIN` or inline fallback)
//     instead of unbounded memory growth.
class ComputeOffloadPool {
 public:
  enum class Priority : uint8_t {
    kHigh = 0,
    kNormal = 1,
    kBackground = 2,
  };

  struct Options {
    size_t num_workers = 0;               // 0 = auto (clamp(hw/4, 2, 8))
    size_t max_queue_depth = 1024;        // Bounded queue cap
    size_t min_offload_bytes = 64 * 1024; // Below threshold, run inline
  };

  struct Stats {
    size_t workers = 0;
    size_t queue_depth = 0;
    size_t max_queue_depth = 0;
    uint64_t offloaded_total = 0;
    uint64_t inline_total = 0;
    uint64_t rejected_full = 0;
    uint64_t expired_before_run = 0;
    uint64_t revalidation_cancelled = 0;
    uint64_t total_queue_wait_us = 0;
    uint64_t total_exec_us = 0;
  };

  explicit ComputeOffloadPool(const Options &opts);
  ComputeOffloadPool() : ComputeOffloadPool(Options{}) {}
  ~ComputeOffloadPool();

  ComputeOffloadPool(const ComputeOffloadPool &) = delete;
  ComputeOffloadPool &operator=(const ComputeOffloadPool &) = delete;

  // Process-wide lazily started compute offload pool.
  static ComputeOffloadPool &global();

  void start();
  void stop();
  bool running() const { return running_.load(std::memory_order_acquire); }

  size_t min_offload_bytes() const { return opts_.min_offload_bytes; }

  // Submits `work` onto an OS compute worker and waits until completion
  // (cooperatively yielding when on a Photon coroutine).
  // Returns:
  //   0          : work completed and `revalidate_fn` (if given) returned true
  //   -ETIMEDOUT : deadline expired before enqueue or before execution started
  //   -EAGAIN    : queue is full (caller may fall back inline or fail fast)
  //   -ECANCELED : pool stopped or post-yield `revalidate_fn()` returned false
  int submit_and_wait(Priority prio, uint64_t deadline_us,
                      std::function<void()> work,
                      std::function<bool()> revalidate_fn = {});

  // Smart helper: runs inline when `payload_bytes < min_offload_bytes` or pool
  // is not started, otherwise offloads onto compute workers (optionally
  // falling back inline if the queue is saturated when `fallback_inline=true`).
  int run_or_offload(size_t payload_bytes, Priority prio, uint64_t deadline_us,
                     std::function<void()> work,
                     std::function<bool()> revalidate_fn = {},
                     bool fallback_inline_on_full = true);

  Stats stats() const;
  std::string stats_json() const;

 private:
  struct TaskState {
    std::function<void()> work;
    uint64_t enqueue_us = 0;
    uint64_t deadline_us = 0;
    std::mutex mu;
    std::condition_variable cv;
    std::atomic<bool> done{false};
    int rc = 0;
  };

  void worker_loop();
  bool pop_task_locked(std::shared_ptr<TaskState> *out);

  Options opts_;
  std::atomic<bool> running_{false};
  std::atomic<bool> stopping_{false};
  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::deque<std::shared_ptr<TaskState>> queues_[3];
  size_t queued_total_ = 0;
  std::vector<std::thread> workers_;

  std::atomic<uint64_t> offloaded_total_{0};
  std::atomic<uint64_t> inline_total_{0};
  std::atomic<uint64_t> rejected_full_{0};
  std::atomic<uint64_t> expired_before_run_{0};
  std::atomic<uint64_t> revalidation_cancelled_{0};
  std::atomic<uint64_t> total_queue_wait_us_{0};
  std::atomic<uint64_t> total_exec_us_{0};
};

}  // namespace OssFileSystem

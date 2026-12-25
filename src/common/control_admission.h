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

#include <errno.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_set>

namespace OssFileSystem {

// P56 (P0-B02) + P74 (G71-P0-28): Unified Control-Plane Admission Gate & 10s
// Sliding Operation Stats (shared by both HTTP-over-UDS controller and
// Photon UDS admin server, replacing the previously split implementations):
//   - Per-target exclusivity -> -EBUSY / HTTP 409 Conflict
//   - Global inflight concurrency cap -> -EAGAIN / HTTP 429 Too Many Requests
//     (exempting health/metrics endpoints: `/metrics`, `/healthz`, `/readyz`,
//      `cd-status`, `ping`)
//   - Graceful SIGTERM / hot-upgrade fence -> -ESHUTDOWN / HTTP 503 + wait drain
//   - 10-second sliding operation stats window (mount/umount/switchbackend)
class ControlAdmissionGate {
 public:
  static constexpr size_t kDefaultMaxInflight = 64;

  enum class Verdict : uint16_t {
    kAdmitted = 200,
    kConflict = 409,
    kTooManyRequests = 429,
    kShuttingDown = 503,
  };

  struct OpSample {
    uint64_t ts_ms = 0;
    std::string op;
    uint64_t latency_us = 0;
    bool ok = true;
  };

  struct SlidingStats {
    uint64_t window_ms = 10000;
    uint64_t total_ops = 0;
    uint64_t failed_ops = 0;
    uint64_t avg_latency_us = 0;
    uint64_t max_latency_us = 0;
    uint64_t active_inflight = 0;
    uint64_t rejected_409 = 0;
    uint64_t rejected_429 = 0;
    uint64_t rejected_503 = 0;
    bool fenced = false;
  };

  struct Stats {
    size_t active_inflight = 0;
    size_t active_mutating = 0;
    size_t max_inflight = kDefaultMaxInflight;
    bool fenced = false;
    uint64_t admitted_total = 0;
    uint64_t exempt_total = 0;
    uint64_t rejected_busy_total = 0;
    uint64_t rejected_inflight_total = 0;
    uint64_t rejected_fenced_total = 0;
  };

  using CooperativeSleepUsFn = bool (*)(uint64_t sleep_us);

  static void register_cooperative_sleep_hook(CooperativeSleepUsFn fn) {
    cooperative_sleep_hook().store(fn, std::memory_order_release);
  }

  class Lease {
   public:
    Lease() = default;
    Lease(ControlAdmissionGate *g, std::string target_key, std::string op,
          uint64_t start_us, bool mutating = true,
          bool counted_inflight = true, bool record_sample = true)
        : gate_(g),
          target_key_(std::move(target_key)),
          op_(std::move(op)),
          start_us_(start_us),
          mutating_(mutating),
          counted_inflight_(counted_inflight),
          record_sample_(record_sample) {}
    ~Lease() { release(true); }
    Lease(const Lease &) = delete;
    Lease &operator=(const Lease &) = delete;
    Lease(Lease &&o) noexcept
        : gate_(o.gate_),
          target_key_(std::move(o.target_key_)),
          op_(std::move(o.op_)),
          start_us_(o.start_us_),
          mutating_(o.mutating_),
          counted_inflight_(o.counted_inflight_),
          record_sample_(o.record_sample_) {
      o.gate_ = nullptr;
      o.mutating_ = false;
      o.counted_inflight_ = false;
      o.record_sample_ = false;
    }
    Lease &operator=(Lease &&o) noexcept {
      if (this != &o) {
        release(true);
        gate_ = o.gate_;
        target_key_ = std::move(o.target_key_);
        op_ = std::move(o.op_);
        start_us_ = o.start_us_;
        mutating_ = o.mutating_;
        counted_inflight_ = o.counted_inflight_;
        record_sample_ = o.record_sample_;
        o.gate_ = nullptr;
        o.mutating_ = false;
        o.counted_inflight_ = false;
        o.record_sample_ = false;
      }
      return *this;
    }

    bool valid() const { return gate_ != nullptr; }
    explicit operator bool() const { return valid(); }
    void release(bool ok = true) {
      if (!gate_) return;
      auto *g = gate_;
      std::string tk = std::move(target_key_);
      std::string op = std::move(op_);
      uint64_t lat = steady_us() - start_us_;
      bool mut = mutating_;
      bool cnt = counted_inflight_;
      bool rec = record_sample_;
      gate_ = nullptr;
      mutating_ = false;
      counted_inflight_ = false;
      record_sample_ = false;
      g->release_internal(tk, op, lat, ok, mut, cnt, rec);
    }

   private:
    ControlAdmissionGate *gate_ = nullptr;
    std::string target_key_;
    std::string op_;
    uint64_t start_us_ = 0;
    bool mutating_ = true;
    bool counted_inflight_ = true;
    bool record_sample_ = true;
  };

  explicit ControlAdmissionGate(size_t max_inflight = kDefaultMaxInflight,
                                uint64_t stats_window_ms = 10000)
      : max_inflight_(max_inflight > 0 ? max_inflight : 1),
        stats_window_ms_(stats_window_ms > 0 ? stats_window_ms : 10000) {}

  static ControlAdmissionGate &global() {
    static ControlAdmissionGate gate(kDefaultMaxInflight, 10000);
    return gate;
  }

  static bool is_exempt_endpoint(std::string_view endpoint_or_action) {
    auto q = endpoint_or_action.find('?');
    if (q != std::string_view::npos) {
      endpoint_or_action = endpoint_or_action.substr(0, q);
    }
    return endpoint_or_action == "/metrics" ||
           endpoint_or_action == "/healthz" ||
           endpoint_or_action == "/readyz" ||
           endpoint_or_action == "metrics" ||
           endpoint_or_action == "cd-status" ||
           endpoint_or_action == "ping";
  }

  static int errno_to_http_status(int rc) {
    if (rc == 0) return 200;
    if (rc == -EBUSY) return 409;
    if (rc == -EAGAIN) return 429;
    if (rc == -ESHUTDOWN) return 503;
    return 500;
  }

  void set_max_inflight(size_t max_inflight) {
    std::lock_guard<std::mutex> lk(mu_);
    max_inflight_ = (max_inflight > 0) ? max_inflight : 1;
  }

  size_t max_inflight() const {
    std::lock_guard<std::mutex> lk(mu_);
    return max_inflight_;
  }

  // HTTP controller admission interface (Verdict + 10s sliding stats).
  Verdict try_admit(const std::string &target_key, const std::string &op,
                    Lease *lease_out) {
    if (lease_out) lease_out->release(true);
    std::lock_guard<std::mutex> lk(mu_);
    if (fenced_) {
      rejected_503_++;
      return Verdict::kShuttingDown;
    }
    if (!target_key.empty() && active_targets_.count(target_key) > 0) {
      rejected_409_++;
      return Verdict::kConflict;
    }
    if (active_inflight_ >= max_inflight_) {
      rejected_429_++;
      return Verdict::kTooManyRequests;
    }
    if (!target_key.empty()) active_targets_.insert(target_key);
    active_inflight_++;
    active_mutating_++;
    admitted_total_++;
    if (lease_out) {
      *lease_out = Lease(this, target_key, op, steady_us(), /*mutating=*/true,
                         /*counted_inflight=*/true, /*record_sample=*/true);
    }
    return Verdict::kAdmitted;
  }

  // UDS / generic control admission interface (-EBUSY / -EAGAIN / -ESHUTDOWN,
  // with health/metrics exemption and mutating vs read-only differentiation).
  int try_acquire(std::string_view endpoint_or_action,
                  std::string_view mount_key, bool mutating, Lease *lease_out) {
    if (lease_out) lease_out->release(true);
    std::lock_guard<std::mutex> lk(mu_);
    if (is_exempt_endpoint(endpoint_or_action)) {
      ++exempt_total_;
      if (lease_out) {
        *lease_out = Lease(this, std::string(), std::string(endpoint_or_action),
                           steady_us(), /*mutating=*/false,
                           /*counted_inflight=*/false, /*record_sample=*/false);
      }
      return 0;
    }
    if (fenced_ && mutating) {
      ++rejected_503_;
      return -ESHUTDOWN;
    }
    if (active_inflight_ >= max_inflight_) {
      ++rejected_429_;
      return -EAGAIN;
    }
    std::string mkey(mount_key);
    if (mutating && !mkey.empty()) {
      if (active_targets_.count(mkey) != 0) {
        ++rejected_409_;
        return -EBUSY;
      }
      active_targets_.insert(mkey);
    }
    ++active_inflight_;
    if (mutating) ++active_mutating_;
    ++admitted_total_;
    if (lease_out) {
      *lease_out = Lease(this, std::move(mkey), std::string(endpoint_or_action),
                         steady_us(), mutating, /*counted_inflight=*/true,
                         /*record_sample=*/false);
    }
    return 0;
  }

  void fence() {
    std::lock_guard<std::mutex> lk(mu_);
    fenced_ = true;
  }

  void unfence() {
    std::lock_guard<std::mutex> lk(mu_);
    fenced_ = false;
  }

  bool is_fenced() const {
    std::lock_guard<std::mutex> lk(mu_);
    return fenced_;
  }

  bool wait_drained(uint64_t timeout_ms = 5000) {
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeout_ms);
    std::unique_lock<std::mutex> lk(mu_);
    while (active_inflight_ > 0 || active_mutating_ > 0) {
      if (timeout_ms == 0) return false;
      auto now = std::chrono::steady_clock::now();
      if (now >= deadline) return false;
      auto hook = cooperative_sleep_hook().load(std::memory_order_acquire);
      if (hook != nullptr) {
        uint64_t rem_us = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(deadline - now)
                .count());
        uint64_t sleep_us = std::min<uint64_t>(rem_us, 1000ULL);
        lk.unlock();
        bool yielded = hook(std::max<uint64_t>(1ULL, sleep_us));
        lk.lock();
        if (yielded) continue;
      }
      drain_cv_.wait_until(lk, deadline, [this]() {
        return active_inflight_ == 0 && active_mutating_ == 0;
      });
    }
    return true;
  }

  // SIGTERM fence + drain: reject new requests with 503 and wait up to
  // `timeout_ms` for all active control operations to complete.
  bool fence_and_drain(uint64_t timeout_ms = 5000) {
    fence();
    return wait_drained(timeout_ms);
  }

  Stats stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    Stats s;
    s.active_inflight = active_inflight_;
    s.active_mutating = active_mutating_;
    s.max_inflight = max_inflight_;
    s.fenced = fenced_;
    s.admitted_total = admitted_total_;
    s.exempt_total = exempt_total_;
    s.rejected_busy_total = rejected_409_;
    s.rejected_inflight_total = rejected_429_;
    s.rejected_fenced_total = rejected_503_;
    return s;
  }

  void reset_for_test() {
    std::lock_guard<std::mutex> lk(mu_);
    max_inflight_ = kDefaultMaxInflight;
    active_inflight_ = 0;
    active_mutating_ = 0;
    fenced_ = false;
    active_targets_.clear();
    samples_.clear();
    admitted_total_ = 0;
    exempt_total_ = 0;
    rejected_409_ = 0;
    rejected_429_ = 0;
    rejected_503_ = 0;
  }

  SlidingStats snapshot_stats(uint64_t now_override_ms = 0) {
    std::lock_guard<std::mutex> lk(mu_);
    const uint64_t now = now_override_ms ? now_override_ms : steady_ms();
    prune_locked(now);
    SlidingStats s;
    s.window_ms = stats_window_ms_;
    s.active_inflight = active_inflight_;
    s.rejected_409 = rejected_409_;
    s.rejected_429 = rejected_429_;
    s.rejected_503 = rejected_503_;
    s.fenced = fenced_;
    uint64_t sum = 0;
    for (const auto &smp : samples_) {
      s.total_ops++;
      if (!smp.ok) s.failed_ops++;
      sum += smp.latency_us;
      if (smp.latency_us > s.max_latency_us) s.max_latency_us = smp.latency_us;
    }
    if (s.total_ops > 0) s.avg_latency_us = sum / s.total_ops;
    return s;
  }

  std::string format_stats_json() {
    auto s = snapshot_stats();
    std::ostringstream oss;
    oss << "{\"window_ms\":" << s.window_ms << ",\"total_ops\":" << s.total_ops
        << ",\"failed_ops\":" << s.failed_ops
        << ",\"avg_latency_us\":" << s.avg_latency_us
        << ",\"max_latency_us\":" << s.max_latency_us
        << ",\"active_inflight\":" << s.active_inflight
        << ",\"rejected_409\":" << s.rejected_409
        << ",\"rejected_429\":" << s.rejected_429
        << ",\"rejected_503\":" << s.rejected_503
        << ",\"fenced\":" << (s.fenced ? "true" : "false") << "}";
    return oss.str();
  }

 private:
  static std::atomic<CooperativeSleepUsFn> &cooperative_sleep_hook() {
    static std::atomic<CooperativeSleepUsFn> fn{nullptr};
    return fn;
  }

  static uint64_t steady_us() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }
  static uint64_t steady_ms() { return steady_us() / 1000ULL; }

  void prune_locked(uint64_t now_ms) {
    while (!samples_.empty() && now_ms >= samples_.front().ts_ms &&
           (now_ms - samples_.front().ts_ms) > stats_window_ms_) {
      samples_.pop_front();
    }
  }

  void release_internal(const std::string &target_key, const std::string &op,
                        uint64_t lat_us, bool ok, bool mutating,
                        bool counted_inflight, bool record_sample) {
    if (!counted_inflight) return;
    bool should_notify = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (mutating) {
        if (!target_key.empty()) active_targets_.erase(target_key);
        if (active_mutating_ > 0) active_mutating_--;
      }
      if (active_inflight_ > 0) active_inflight_--;
      if (record_sample) {
        const uint64_t now = steady_ms();
        prune_locked(now);
        samples_.push_back(OpSample{now, op, lat_us, ok});
        if (samples_.size() > 4096) samples_.pop_front();
      }
      should_notify = (active_inflight_ == 0 || active_mutating_ == 0);
    }
    if (should_notify) drain_cv_.notify_all();
  }

  size_t max_inflight_;
  uint64_t stats_window_ms_;
  mutable std::mutex mu_;
  std::condition_variable drain_cv_;
  bool fenced_ = false;
  size_t active_inflight_ = 0;
  size_t active_mutating_ = 0;
  uint64_t admitted_total_ = 0;
  uint64_t exempt_total_ = 0;
  uint64_t rejected_409_ = 0;
  uint64_t rejected_429_ = 0;
  uint64_t rejected_503_ = 0;
  std::unordered_set<std::string> active_targets_;
  std::deque<OpSample> samples_;
};

}  // namespace OssFileSystem

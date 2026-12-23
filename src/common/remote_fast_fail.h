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

#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

namespace OssFileSystem {

// P18 (P1-10): 60-second RemoteFastFail circuit breaker + last backend
// request-id diagnostics (inspired by TosFuse RemoteFastFail).
//
// Trips open after `trip_threshold` consecutive hard unreachable / terminal
// auth errors (`-ECONNREFUSED`, `-EHOSTUNREACH`, `-ENETUNREACH`, `-ETIMEDOUT`,
// or persistent 401/403 auth failure), failing subsequent callers immediately
// for `window_ms` (default 60s) before admitting a single half-open probe.
class RemoteFastFail {
 public:
  static constexpr uint64_t kDefaultWindowMs = 60000;
  static constexpr uint32_t kDefaultTripThreshold = 5;

  struct Stats {
    uint64_t fast_fails = 0;
    uint64_t trips = 0;
    uint64_t recoveries = 0;
    uint32_t consecutive_failures = 0;
    bool open = false;
    int last_errno = 0;
    std::string last_request_id;
    std::string last_host_id;
    std::string last_error_code;
  };

  explicit RemoteFastFail(uint64_t window_ms = kDefaultWindowMs,
                          uint32_t trip_threshold = kDefaultTripThreshold)
      : window_ms_(window_ms), trip_threshold_(trip_threshold) {}

  void configure(uint64_t window_ms,
                 uint32_t trip_threshold = kDefaultTripThreshold) {
    window_ms_.store(window_ms, std::memory_order_release);
    trip_threshold_.store(trip_threshold > 0 ? trip_threshold : 1,
                          std::memory_order_release);
  }

  // Returns 0 if caller may proceed, or negative cached errno if circuit is open.
  int check_before_rpc(uint64_t override_now_ms = 0) {
    const uint64_t win = window_ms_.load(std::memory_order_acquire);
    if (win == 0) return 0;
    const uint64_t open_until = open_until_ms_.load(std::memory_order_acquire);
    if (open_until == 0) return 0;
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    if (now < open_until) {
      fast_fails_.fetch_add(1, std::memory_order_relaxed);
      int err = last_errno_.load(std::memory_order_acquire);
      return err < 0 ? err : -EIO;
    }
    // Half-open: admit one probe; others continue fast-failing until probe ends.
    bool expected = false;
    if (half_open_probe_.compare_exchange_strong(expected, true,
                                                 std::memory_order_acq_rel)) {
      return 0;
    }
    fast_fails_.fetch_add(1, std::memory_order_relaxed);
    int err = last_errno_.load(std::memory_order_acquire);
    return err < 0 ? err : -EIO;
  }

  void record_success() {
    consecutive_failures_.store(0, std::memory_order_release);
    uint64_t prev = open_until_ms_.exchange(0, std::memory_order_acq_rel);
    half_open_probe_.store(false, std::memory_order_release);
    if (prev != 0) {
      recoveries_.fetch_add(1, std::memory_order_relaxed);
    }
  }

  void record_hard_failure(int neg_errno, std::string_view req_id = {},
                           std::string_view host_id = {},
                           std::string_view err_code = {},
                           uint64_t override_now_ms = 0) {
    if (!req_id.empty() || !host_id.empty() || !err_code.empty()) {
      record_request_diagnostics(req_id, host_id, err_code);
    }
    const uint64_t win = window_ms_.load(std::memory_order_acquire);
    if (win == 0) return;
    last_errno_.store(neg_errno < 0 ? neg_errno : -EIO,
                      std::memory_order_release);
    const uint32_t consec =
        consecutive_failures_.fetch_add(1, std::memory_order_acq_rel) + 1;
    const uint32_t thresh = trip_threshold_.load(std::memory_order_acquire);
    const bool was_probe =
        half_open_probe_.exchange(false, std::memory_order_acq_rel);
    if (was_probe || consec >= thresh) {
      const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
      uint64_t prev =
          open_until_ms_.exchange(now + win, std::memory_order_acq_rel);
      if (prev == 0 || was_probe) {
        trips_.fetch_add(1, std::memory_order_relaxed);
      }
    }
  }

  void record_request_diagnostics(std::string_view req_id,
                                  std::string_view host_id,
                                  std::string_view err_code) {
    std::lock_guard<std::mutex> lk(diag_mu_);
    if (!req_id.empty()) last_request_id_.assign(req_id.data(), req_id.size());
    if (!host_id.empty()) last_host_id_.assign(host_id.data(), host_id.size());
    if (!err_code.empty()) {
      last_error_code_.assign(err_code.data(), err_code.size());
    }
  }

  void reset() {
    consecutive_failures_.store(0, std::memory_order_release);
    open_until_ms_.store(0, std::memory_order_release);
    half_open_probe_.store(false, std::memory_order_release);
    last_errno_.store(0, std::memory_order_release);
  }

  Stats stats(uint64_t override_now_ms = 0) const {
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    Stats s;
    s.fast_fails = fast_fails_.load(std::memory_order_relaxed);
    s.trips = trips_.load(std::memory_order_relaxed);
    s.recoveries = recoveries_.load(std::memory_order_relaxed);
    s.consecutive_failures =
        consecutive_failures_.load(std::memory_order_acquire);
    const uint64_t until = open_until_ms_.load(std::memory_order_acquire);
    s.open = (until > 0 && now < until);
    s.last_errno = last_errno_.load(std::memory_order_acquire);
    std::lock_guard<std::mutex> lk(diag_mu_);
    s.last_request_id = last_request_id_;
    s.last_host_id = last_host_id_;
    s.last_error_code = last_error_code_;
    return s;
  }

  static bool is_trip_worthy_errno(int neg_errno) {
    return neg_errno == -ECONNREFUSED || neg_errno == -EHOSTUNREACH ||
           neg_errno == -ENETUNREACH || neg_errno == -ETIMEDOUT;
  }

 private:
  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  std::atomic<uint64_t> window_ms_{kDefaultWindowMs};
  std::atomic<uint32_t> trip_threshold_{kDefaultTripThreshold};
  std::atomic<uint32_t> consecutive_failures_{0};
  std::atomic<uint64_t> open_until_ms_{0};
  std::atomic<bool> half_open_probe_{false};
  std::atomic<int> last_errno_{0};
  std::atomic<uint64_t> fast_fails_{0};
  std::atomic<uint64_t> trips_{0};
  std::atomic<uint64_t> recoveries_{0};
  mutable std::mutex diag_mu_;
  std::string last_request_id_;
  std::string last_host_id_;
  std::string last_error_code_;
};

// P18 (P1-9): 30-second parent-directory metadata mutation coalescer.
// Prevents high-rate child create/unlink/mkdir storms from issuing O(N) remote
// parent-marker PUTs by coalescing repeated parent mtime/nlink touches per dir.
class ParentDirMetaCoalescer {
 public:
  static constexpr uint64_t kDefaultCoalesceMs = 30000;

  explicit ParentDirMetaCoalescer(uint64_t window_ms = kDefaultCoalesceMs)
      : window_ms_(window_ms) {}

  // Returns true if the caller should execute a remote parent metadata refresh
  // now (at most once per `window_ms_` per directory), or false if coalesced.
  bool should_flush_now(std::string_view dir_path,
                        uint64_t override_now_ms = 0) {
    if (dir_path.empty() || dir_path == "/") return false;
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    std::string key(dir_path);
    auto it = last_flushed_ms_.find(key);
    if (it != last_flushed_ms_.end() && (now - it->second) < window_ms_) {
      coalesced_skips_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    if (last_flushed_ms_.size() >= 16384 && it == last_flushed_ms_.end()) {
      last_flushed_ms_.clear();
    }
    last_flushed_ms_[std::move(key)] = now;
    flushes_admitted_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  uint64_t flushes_admitted() const {
    return flushes_admitted_.load(std::memory_order_relaxed);
  }
  uint64_t coalesced_skips() const {
    return coalesced_skips_.load(std::memory_order_relaxed);
  }

 private:
  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  uint64_t window_ms_;
  mutable std::mutex mu_;
  std::unordered_map<std::string, uint64_t> last_flushed_ms_;
  std::atomic<uint64_t> flushes_admitted_{0};
  std::atomic<uint64_t> coalesced_skips_{0};
};

}  // namespace OssFileSystem

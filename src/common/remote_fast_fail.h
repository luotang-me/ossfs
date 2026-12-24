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
#include <time.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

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
    uint64_t inconclusive_probe_releases = 0;
    uint32_t consecutive_failures = 0;
    bool open = false;
    bool half_open_probe_inflight = false;
    int last_errno = 0;
    std::string last_request_id;
    std::string last_host_id;
    std::string last_error_code;
  };

  // P20 (P0-2): RAII guard ensuring half_open_probe_ is ALWAYS released if a
  // probe fails with a non-trip errno, HTTP 5xx, cancellation, or early return.
  class HalfOpenProbeGuard {
   public:
    HalfOpenProbeGuard() = default;
    HalfOpenProbeGuard(RemoteFastFail *owner, bool is_probe)
        : owner_(owner), is_probe_(is_probe) {}
    ~HalfOpenProbeGuard() { release_inconclusive(); }
    HalfOpenProbeGuard(const HalfOpenProbeGuard &) = delete;
    HalfOpenProbeGuard &operator=(const HalfOpenProbeGuard &) = delete;
    HalfOpenProbeGuard(HalfOpenProbeGuard &&o) noexcept
        : owner_(o.owner_), is_probe_(o.is_probe_) {
      o.owner_ = nullptr;
      o.is_probe_ = false;
    }
    HalfOpenProbeGuard &operator=(HalfOpenProbeGuard &&o) noexcept {
      if (this != &o) {
        release_inconclusive();
        owner_ = o.owner_;
        is_probe_ = o.is_probe_;
        o.owner_ = nullptr;
        o.is_probe_ = false;
      }
      return *this;
    }
    void disarm() { is_probe_ = false; }
    bool is_probe() const { return is_probe_; }
    void release_inconclusive() {
      if (owner_ && is_probe_) {
        owner_->release_half_open_probe();
        is_probe_ = false;
      }
    }

   private:
    RemoteFastFail *owner_ = nullptr;
    bool is_probe_ = false;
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
  // When `admitted_as_probe_out` is non-null, sets it to true iff this caller
  // claimed the exclusive half-open probe slot.
  int check_before_rpc(bool *admitted_as_probe_out,
                       uint64_t override_now_ms = 0) {
    if (admitted_as_probe_out) *admitted_as_probe_out = false;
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
      if (admitted_as_probe_out) *admitted_as_probe_out = true;
      return 0;
    }
    fast_fails_.fetch_add(1, std::memory_order_relaxed);
    int err = last_errno_.load(std::memory_order_acquire);
    return err < 0 ? err : -EIO;
  }

  int check_before_rpc(uint64_t override_now_ms = 0) {
    return check_before_rpc(nullptr, override_now_ms);
  }

  HalfOpenProbeGuard acquire_probe_guard(int *err_out,
                                         uint64_t override_now_ms = 0) {
    bool is_probe = false;
    int err = check_before_rpc(&is_probe, override_now_ms);
    if (err_out) *err_out = err;
    return HalfOpenProbeGuard(this, err == 0 && is_probe);
  }

  void release_half_open_probe() {
    if (half_open_probe_.exchange(false, std::memory_order_acq_rel)) {
      inconclusive_probe_releases_.fetch_add(1, std::memory_order_relaxed);
    }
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
    s.inconclusive_probe_releases =
        inconclusive_probe_releases_.load(std::memory_order_relaxed);
    s.consecutive_failures =
        consecutive_failures_.load(std::memory_order_acquire);
    const uint64_t until = open_until_ms_.load(std::memory_order_acquire);
    s.open = (until > 0 && now < until);
    s.half_open_probe_inflight =
        half_open_probe_.load(std::memory_order_acquire);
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

  // Only 2xx/3xx and expected conditional/missing/EOF statuses count as backend
  // reachability+auth success. 401/403/429/5xx must NEVER reset the breaker.
  static bool is_success_status(int http_status) {
    return (http_status >= 200 && http_status < 400) || http_status == 404 ||
           http_status == 412 || http_status == 416;
  }

  // Terminal authentication/authorization errors trip the breaker on persistent
  // failure instead of falsely calling record_success().
  // P23 (P0-7): Bodyless HTTP 403 on HEAD is the standard S3/OSS/RustFS
  // response for non-existent keys when IAM omits s3:ListBucket, so it must
  // NEVER trip the mount-wide circuit breaker.
  static bool is_auth_failure_status(int http_status,
                                     std::string_view err_code = {},
                                     bool is_head = false) {
    if (http_status == 401) return true;
    if (http_status != 403) return false;
    if (err_code.empty()) return !is_head;
    // P37-12: RequestTimeTooSkewed is a recoverable clock-skew condition (auto-
    // calibrated from server Date/<ServerTime>), NOT a terminal auth failure.
    return err_code == "InvalidAccessKeyId" ||
           err_code == "SignatureDoesNotMatch" ||
           err_code == "AccessDenied" || err_code == "ExpiredToken" ||
           err_code == "InvalidToken" || err_code == "AccountProblem" ||
           err_code == "InvalidSecurity";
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
  std::atomic<uint64_t> inconclusive_probe_releases_{0};
  mutable std::mutex diag_mu_;
  std::string last_request_id_;
  std::string last_host_id_;
  std::string last_error_code_;
};

// P18 (P1-9) / P21 (P1-3): 30-second parent-directory metadata mutation
// coalescer with pending dirty-parent tracking and periodic / unmount drain.
// Prevents high-rate child create/unlink/mkdir storms from issuing O(N) remote
// parent-marker PUTs by coalescing repeated parent mtime/nlink touches per dir.
class ParentDirMetaCoalescer {
 public:
  static constexpr uint64_t kDefaultCoalesceMs = 30000;

  explicit ParentDirMetaCoalescer(uint64_t window_ms = kDefaultCoalesceMs)
      : window_ms_(window_ms) {}

  // Marks `dir_path` dirty (child added/removed/renamed) and returns true if
  // an immediate flush is admitted right now (first mutation or window
  // elapsed), or false if deferred for periodic / unmount batch drain.
  // P30 (P1) + P41-12: Normalize trailing `/` consistently across ALL methods,
  // enqueue EVERY dirty parent into `dirty_since_ms_` (so isolated/first child
  // mutations are never dropped when callers defer remote set_times to
  // flush_parent_meta_coalescer), and expire RYOW overlays once flushed.
  bool record_dirty_parent(std::string_view dir_path,
                           uint64_t override_now_ms = 0,
                           const struct timespec *mutation_mtime = nullptr) {
    if (dir_path.empty() || dir_path == "/") return false;
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    std::string key = normalize_dir_key(dir_path);
    if (key.empty() || key == "/") return false;
    std::lock_guard<std::mutex> lk(mu_);
    struct timespec eff_mt {};
    if (mutation_mtime && mutation_mtime->tv_sec > 0) {
      eff_mt = *mutation_mtime;
    } else {
      ::clock_gettime(CLOCK_REALTIME, &eff_mt);
    }
    auto &ov = ryow_overlay_[key];
    // Child mutation supersedes any previous explicit utimensat pin.
    ov.mtime = eff_mt;
    ov.explicit_utimens = false;
    ov.recorded_ms = now;
    auto it = last_flushed_ms_.find(key);
    if (it != last_flushed_ms_.end() && (now - it->second) < window_ms_) {
      if (dirty_since_ms_.size() < 16384 &&
          dirty_since_ms_.find(key) == dirty_since_ms_.end()) {
        dirty_since_ms_[key] = now;
      }
      coalesced_skips_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    if (last_flushed_ms_.size() >= 16384 && it == last_flushed_ms_.end()) {
      last_flushed_ms_.clear();
      ryow_overlay_.clear();
    }
    if (dirty_since_ms_.size() < 16384) {
      dirty_since_ms_[key] = now;
    }
    last_flushed_ms_[key] = now;
    flushes_admitted_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  // P30 (P1): Records an explicit `utimensat()` timestamp on `dir_path` so
  // subsequent background coalesced drains honor the user-specified mtime
  // instead of clobbering it with wall-clock time.
  void record_explicit_utimens(std::string_view dir_path,
                               const struct timespec &explicit_mtime,
                               uint64_t override_now_ms = 0) {
    if (dir_path.empty() || dir_path == "/") return;
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    std::string key = normalize_dir_key(dir_path);
    if (key.empty() || key == "/") return;
    std::lock_guard<std::mutex> lk(mu_);
    auto &ov = ryow_overlay_[key];
    ov.mtime = explicit_mtime;
    ov.explicit_utimens = true;
    ov.recorded_ms = now;
    dirty_since_ms_.erase(key);
    last_flushed_ms_[std::move(key)] = now;
  }

  // P30 (P1) + P41-12: RYOW mtime lookup for getattr()/stat() on a coalesced
  // directory; automatically expires flushed non-pending overlays past 2x the
  // coalesce window so remote refreshes from sibling mounts are never pinned
  // behind stale local mtimes forever.
  bool peek_ryow_mtime(std::string_view dir_path, struct timespec *out,
                       bool *is_explicit_utimens = nullptr,
                       uint64_t override_now_ms = 0) const {
    if (dir_path.empty()) return false;
    std::string key = normalize_dir_key(dir_path);
    if (key.empty()) return false;
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = ryow_overlay_.find(key);
    if (it == ryow_overlay_.end()) return false;
    const bool pending_dirty = (dirty_since_ms_.find(key) != dirty_since_ms_.end());
    if (!pending_dirty && !it->second.explicit_utimens &&
        it->second.recorded_ms > 0 && now >= it->second.recorded_ms &&
        (now - it->second.recorded_ms) > std::max<uint64_t>(window_ms_ * 2, 10000ULL)) {
      return false;
    }
    if (out) *out = it->second.mtime;
    if (is_explicit_utimens) *is_explicit_utimens = it->second.explicit_utimens;
    return true;
  }

  void clear_ryow_overlay(std::string_view dir_path) {
    if (dir_path.empty()) return;
    std::string key = normalize_dir_key(dir_path);
    std::lock_guard<std::mutex> lk(mu_);
    if (dirty_since_ms_.find(key) == dirty_since_ms_.end()) {
      ryow_overlay_.erase(key);
    }
  }

  // P30 (P1): Migrates pending dirty state, flush windows, and RYOW mtime
  // overlays across directory renames (matching prefix and all descendants).
  void relocate_prefix(std::string_view old_prefix,
                       std::string_view new_prefix) {
    if (old_prefix.empty() || new_prefix.empty() || old_prefix == new_prefix) {
      return;
    }
    std::string old_s(old_prefix);
    std::string new_s(new_prefix);
    while (old_s.size() > 1 && old_s.back() == '/') old_s.pop_back();
    while (new_s.size() > 1 && new_s.back() == '/') new_s.pop_back();
    const std::string old_slash = old_s + "/";
    auto remap_map = [&](auto &m) {
      std::vector<std::pair<std::string, typename std::decay_t<decltype(m)>::mapped_type>>
          moved;
      for (auto it = m.begin(); it != m.end();) {
        if (it->first == old_s) {
          moved.emplace_back(new_s, std::move(it->second));
          it = m.erase(it);
        } else if (it->first.size() > old_slash.size() &&
                   it->first.compare(0, old_slash.size(), old_slash) == 0) {
          std::string dst = new_s + "/" + it->first.substr(old_slash.size());
          moved.emplace_back(std::move(dst), std::move(it->second));
          it = m.erase(it);
        } else {
          ++it;
        }
      }
      for (auto &kv : moved) {
        m[std::move(kv.first)] = std::move(kv.second);
      }
    };
    std::lock_guard<std::mutex> lk(mu_);
    remap_map(last_flushed_ms_);
    remap_map(dirty_since_ms_);
    remap_map(ryow_overlay_);
  }

  // P38-5: Remove deleted directories from coalescer state on rmdir().
  void erase(std::string_view dir_path) {
    if (dir_path.empty()) return;
    std::string key(dir_path);
    while (key.size() > 1 && key.back() == '/') key.pop_back();
    std::lock_guard<std::mutex> lk(mu_);
    last_flushed_ms_.erase(key);
    dirty_since_ms_.erase(key);
    ryow_overlay_.erase(key);
  }

  // Backward-compatible alias for record_dirty_parent().
  bool should_flush_now(std::string_view dir_path,
                        uint64_t override_now_ms = 0) {
    return record_dirty_parent(dir_path, override_now_ms);
  }

  // Returns all dirty parent directories whose coalesce window has expired (or
  // all pending dirty parents when `force_all == true`, e.g. on unmount) and
  // advances their last-flushed timestamps.
  std::vector<std::string> drain_due_parents(bool force_all = false,
                                             uint64_t override_now_ms = 0) {
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    std::vector<std::string> due;
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = dirty_since_ms_.begin(); it != dirty_since_ms_.end();) {
      auto fit = last_flushed_ms_.find(it->first);
      const uint64_t last = (fit != last_flushed_ms_.end()) ? fit->second : 0;
      if (force_all || now < last || (now - last) >= window_ms_) {
        due.push_back(it->first);
        last_flushed_ms_[it->first] = now;
        it = dirty_since_ms_.erase(it);
      } else {
        ++it;
      }
    }
    if (!due.empty()) {
      drained_batches_.fetch_add(1, std::memory_order_relaxed);
      flushes_admitted_.fetch_add(due.size(), std::memory_order_relaxed);
    }
    return due;
  }

  size_t pending_dirty_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return dirty_since_ms_.size();
  }
  uint64_t flushes_admitted() const {
    return flushes_admitted_.load(std::memory_order_relaxed);
  }
  uint64_t coalesced_skips() const {
    return coalesced_skips_.load(std::memory_order_relaxed);
  }
  uint64_t drained_batches() const {
    return drained_batches_.load(std::memory_order_relaxed);
  }

 private:
  struct RyowOverlay {
    struct timespec mtime {};
    bool explicit_utimens = false;
    uint64_t recorded_ms = 0;
  };
  static std::string normalize_dir_key(std::string_view p) {
    std::string key(p);
    while (key.size() > 1 && key.back() == '/') key.pop_back();
    return key;
  }
  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  uint64_t window_ms_;
  mutable std::mutex mu_;
  std::unordered_map<std::string, uint64_t> last_flushed_ms_;
  std::unordered_map<std::string, uint64_t> dirty_since_ms_;
  std::unordered_map<std::string, RyowOverlay> ryow_overlay_;
  std::atomic<uint64_t> flushes_admitted_{0};
  std::atomic<uint64_t> coalesced_skips_{0};
  std::atomic<uint64_t> drained_batches_{0};
};

}  // namespace OssFileSystem

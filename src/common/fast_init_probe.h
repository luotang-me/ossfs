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
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <photon/thread/thread.h>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include "common/logger.h"

namespace OssFileSystem {

// P21 (P1-8, TosFuse fast-init probe + 3h cache + PrefixPreparationDeadlineQueue)
// + P47-6 (length-prefixed collision-proof keys, true LRU eviction, bounded
// doubling TTL 3h->6h->12h->24h, and 1/sec sampled InitSpan slow-start logging):
// Isolates mount-startup backend probes with strict short timeouts (1s connect /
// 4s request), caches validated bucket/prefix probes with bounded doubling TTL
// (3h base -> 24h max), and bounds concurrent prefix-preparation waiters
// (1024/mount, 8192 global) with deadline-driven expiration so slow mounts
// never exhaust worker threads.

struct FastInitProbeConfig {
  uint64_t connect_timeout_ms = 1000;
  uint64_t request_timeout_ms = 4000;
  uint64_t cache_ttl_sec = 3ULL * 3600;       // 3 hours base TTL
  uint64_t max_cache_ttl_sec = 24ULL * 3600;  // 24 hours max doubled TTL
  uint32_t max_retries = 1;
};

struct InitProbeEntry {
  bool reachable = false;
  bool bucket_versioned = false;
  bool versioning_checked = false;
  int last_err = 0;
  uint64_t cached_at_ms = 0;
  uint64_t ttl_ms = 0;  // 0 => cache assigns configured base/doubled TTL
  uint32_t consecutive_successes = 0;
  std::string region;
};

// P47-6 (TosFuse InitSpan): RAII slow-start breakdown timer helper with 1/sec
// process-wide rate-limited sampling (`log_if_slow`) recording per-stage
// latencies (`dns_ms`, `head_bucket_ms`, `versioning_ms`, `total_ms`).
class InitSpan {
 public:
  static constexpr uint64_t kDefaultSlowThresholdMs = 50;
  static constexpr uint64_t kDefaultRateLimitMs = 1000;

  struct Breakdown {
    uint64_t dns_ms = 0;
    uint64_t head_bucket_ms = 0;
    uint64_t versioning_ms = 0;
    uint64_t total_ms = 0;
  };

  class StageGuard {
   public:
    StageGuard(uint64_t *target_ms, uint64_t start_us)
        : target_ms_(target_ms), start_us_(start_us) {}
    StageGuard(const StageGuard &) = delete;
    StageGuard &operator=(const StageGuard &) = delete;
    StageGuard(StageGuard &&other) noexcept
        : target_ms_(other.target_ms_), start_us_(other.start_us_) {
      other.target_ms_ = nullptr;
    }
    StageGuard &operator=(StageGuard &&other) noexcept {
      if (this != &other) {
        finish();
        target_ms_ = other.target_ms_;
        start_us_ = other.start_us_;
        other.target_ms_ = nullptr;
      }
      return *this;
    }
    ~StageGuard() { finish(); }

    void finish() {
      if (!target_ms_) return;
      const uint64_t end_us = InitSpan::steady_now_us();
      const uint64_t dt_us = (end_us >= start_us_) ? (end_us - start_us_) : 0;
      *target_ms_ += dt_us / 1000ULL;
      target_ms_ = nullptr;
    }

   private:
    uint64_t *target_ms_ = nullptr;
    uint64_t start_us_ = 0;
  };

  explicit InitSpan(std::string context = {},
                    uint64_t slow_threshold_ms = kDefaultSlowThresholdMs,
                    bool auto_log_on_destroy = false,
                    uint64_t start_ms_override = 0)
      : context_(std::move(context)),
        slow_threshold_ms_(slow_threshold_ms),
        auto_log_on_destroy_(auto_log_on_destroy),
        start_us_(start_ms_override > 0 ? start_ms_override * 1000ULL
                                        : steady_now_us()) {}

  ~InitSpan() {
    if (auto_log_on_destroy_ && !logged_) {
      (void)log_if_slow();
    }
  }

  InitSpan(const InitSpan &) = delete;
  InitSpan &operator=(const InitSpan &) = delete;

  StageGuard scope_dns() {
    return StageGuard(&breakdown_.dns_ms, steady_now_us());
  }
  StageGuard scope_head_bucket() {
    return StageGuard(&breakdown_.head_bucket_ms, steady_now_us());
  }
  StageGuard scope_versioning() {
    return StageGuard(&breakdown_.versioning_ms, steady_now_us());
  }

  void set_dns_ms(uint64_t ms) { breakdown_.dns_ms = ms; }
  void set_head_bucket_ms(uint64_t ms) { breakdown_.head_bucket_ms = ms; }
  void set_versioning_ms(uint64_t ms) { breakdown_.versioning_ms = ms; }
  void set_total_ms(uint64_t ms) {
    breakdown_.total_ms = ms;
    has_explicit_total_ = true;
  }

  void finish(uint64_t override_now_ms = 0) {
    if (finished_) return;
    finished_ = true;
    if (!has_explicit_total_) {
      const uint64_t now_us =
          override_now_ms > 0 ? override_now_ms * 1000ULL : steady_now_us();
      breakdown_.total_ms =
          (now_us >= start_us_) ? ((now_us - start_us_) / 1000ULL) : 0;
    }
  }

  Breakdown snapshot(uint64_t override_now_ms = 0) const {
    Breakdown b = breakdown_;
    if (!finished_ && !has_explicit_total_) {
      const uint64_t now_us =
          override_now_ms > 0 ? override_now_ms * 1000ULL : steady_now_us();
      b.total_ms = (now_us >= start_us_) ? ((now_us - start_us_) / 1000ULL) : 0;
    }
    return b;
  }

  uint64_t dns_ms() const { return breakdown_.dns_ms; }
  uint64_t head_bucket_ms() const { return breakdown_.head_bucket_ms; }
  uint64_t versioning_ms() const { return breakdown_.versioning_ms; }
  uint64_t total_ms() const { return snapshot().total_ms; }

  // Emits a structured slow-start breakdown line when total_ms >= threshold
  // and rate-limited to at most 1 log per `rate_limit_ms` (default 1000ms).
  // Returns true if a log line was emitted, false if fast or rate-limited.
  bool log_if_slow(uint64_t override_threshold_ms = 0,
                   uint64_t override_now_ms = 0,
                   std::string *formatted_out = nullptr,
                   std::atomic<uint64_t> *custom_last_log_ms = nullptr,
                   uint64_t rate_limit_ms = kDefaultRateLimitMs) {
    logged_ = true;
    const uint64_t now_ms =
        override_now_ms > 0 ? override_now_ms : (steady_now_us() / 1000ULL);
    finish(override_now_ms);
    const uint64_t threshold =
        override_threshold_ms > 0 ? override_threshold_ms : slow_threshold_ms_;
    if (breakdown_.total_ms < threshold) return false;

    std::atomic<uint64_t> &gate =
        custom_last_log_ms ? *custom_last_log_ms : default_last_log_ms();
    const uint64_t stamp = (now_ms == 0) ? 1ULL : now_ms;
    uint64_t prev = gate.load(std::memory_order_relaxed);
    while (true) {
      if (prev != 0 && stamp >= prev && (stamp - prev) < rate_limit_ms) {
        return false;
      }
      if (gate.compare_exchange_weak(prev, stamp, std::memory_order_acq_rel,
                                     std::memory_order_relaxed)) {
        break;
      }
    }

    std::string line;
    line.reserve(context_.size() + 112);
    line += "slow_init context=";
    line += log_escaped(context_);
    line += " dns_ms=";
    line += std::to_string(breakdown_.dns_ms);
    line += " head_bucket_ms=";
    line += std::to_string(breakdown_.head_bucket_ms);
    line += " versioning_ms=";
    line += std::to_string(breakdown_.versioning_ms);
    line += " total_ms=";
    line += std::to_string(breakdown_.total_ms);
    if (formatted_out) *formatted_out = line;
    LOG_WARN("`", line);
    return true;
  }

  static void reset_rate_limit_for_test() {
    default_last_log_ms().store(0, std::memory_order_release);
  }

 private:
  static std::atomic<uint64_t> &default_last_log_ms() {
    static std::atomic<uint64_t> last_ms{0};
    return last_ms;
  }

  static uint64_t steady_now_us() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  std::string context_;
  uint64_t slow_threshold_ms_ = kDefaultSlowThresholdMs;
  bool auto_log_on_destroy_ = false;
  uint64_t start_us_ = 0;
  bool finished_ = false;
  bool has_explicit_total_ = false;
  bool logged_ = false;
  Breakdown breakdown_{};
};

class InitProbeCache {
 public:
  static constexpr size_t kDefaultCapacity = 4096;
  static constexpr uint64_t kDefaultBaseTtlMs = 3ULL * 3600 * 1000;  // 3h
  static constexpr uint64_t kDefaultMaxTtlMs = 24ULL * 3600 * 1000;  // 24h

  struct Stats {
    uint64_t hits = 0;
    uint64_t misses = 0;
    uint64_t expirations = 0;
    uint64_t singleflight_coalesced = 0;
    size_t entries = 0;
    uint64_t evictions = 0;
  };

  explicit InitProbeCache(size_t max_entries = kDefaultCapacity,
                          uint64_t base_ttl_ms = kDefaultBaseTtlMs,
                          uint64_t max_ttl_ms = kDefaultMaxTtlMs)
      : max_entries_(max_entries > 0 ? max_entries : kDefaultCapacity),
        base_ttl_ms_(base_ttl_ms > 0 ? base_ttl_ms : kDefaultBaseTtlMs),
        max_ttl_ms_(std::max(max_ttl_ms, base_ttl_ms_)) {}

  static InitProbeCache &global() {
    static InitProbeCache inst;
    return inst;
  }

  void set_ttl_bounds(uint64_t base_ttl_ms, uint64_t max_ttl_ms) {
    std::lock_guard<std::mutex> lk(mu_);
    base_ttl_ms_ = base_ttl_ms > 0 ? base_ttl_ms : kDefaultBaseTtlMs;
    max_ttl_ms_ = std::max(max_ttl_ms, base_ttl_ms_);
  }

  uint64_t base_ttl_ms() const {
    std::lock_guard<std::mutex> lk(mu_);
    return base_ttl_ms_;
  }

  uint64_t max_ttl_ms() const {
    std::lock_guard<std::mutex> lk(mu_);
    return max_ttl_ms_;
  }

  size_t max_entries() const { return max_entries_; }

  // P29 (P0-13) + P47-6: Collision-proof length-prefixed key (`len:val|...`)
  // across `(endpoint, bucket, prefix, auth_fingerprint)` so components
  // containing `|` or `:` can never collide.
  static std::string make_key(std::string_view endpoint,
                              std::string_view bucket,
                              std::string_view prefix = {},
                              std::string_view auth_fingerprint = {}) {
    std::string k;
    k.reserve(endpoint.size() + bucket.size() + prefix.size() +
              auth_fingerprint.size() + 48);
    auto append_part = [&k](std::string_view part) {
      if (!k.empty()) k.push_back('|');
      k += std::to_string(part.size());
      k.push_back(':');
      k.append(part.data(), part.size());
    };
    append_part(endpoint);
    append_part(bucket);
    append_part(prefix);
    append_part(auth_fingerprint);
    return k;
  }

  bool lookup(const std::string &key, InitProbeEntry *out,
              uint64_t override_now_ms = 0) {
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(key);
    if (it == entries_.end()) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    const auto &ent = it->second->entry;
    if (now >= ent.cached_at_ms && (now - ent.cached_at_ms) >= ent.ttl_ms) {
      // Preserve streak state across expiry so a matching re-validation
      // doubles TTL (3h -> 6h -> 12h -> 24h), while erasing the expired entry.
      lru_.erase(it->second);
      entries_.erase(it);
      expirations_.fetch_add(1, std::memory_order_relaxed);
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    lru_.splice(lru_.begin(), lru_, it->second);
    if (out) *out = it->second->entry;
    hits_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  void record(const std::string &key, InitProbeEntry entry,
              uint64_t override_now_ms = 0) {
    (void)record_impl(key, &entry, override_now_ms);
  }

  // P47-6: Records a probe failure, evicting any cached entry and resetting
  // the bounded doubling TTL streak back to `base_ttl_ms_`.
  void record_failure(const std::string &key) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(key);
    if (it != entries_.end()) {
      lru_.erase(it->second);
      entries_.erase(it);
    }
    streaks_.erase(key);
  }

  // P24 (P1-7) + P47-6: Cold-mount single-flight coalescing with true LRU
  // promotion and bounded doubling TTL on consecutive successful re-validations
  // (resetting to base TTL on probe failure or metadata mismatch).
  int lookup_or_probe(const std::string &key,
                      const std::function<int(InitProbeEntry *)> &probe_fn,
                      InitProbeEntry *out, uint64_t override_now_ms = 0,
                      bool require_versioning_checked = false) {
    if (!probe_fn) return -EINVAL;
    while (true) {
      std::shared_ptr<InflightFlight> flight;
      bool is_leader = false;
      {
        const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
        std::lock_guard<std::mutex> lk(mu_);
        auto it = entries_.find(key);
        if (it != entries_.end()) {
          const auto &ent = it->second->entry;
          if (now >= ent.cached_at_ms &&
              (now - ent.cached_at_ms) >= ent.ttl_ms) {
            lru_.erase(it->second);
            entries_.erase(it);
            expirations_.fetch_add(1, std::memory_order_relaxed);
          } else if (!require_versioning_checked || ent.versioning_checked) {
            lru_.splice(lru_.begin(), lru_, it->second);
            if (out) *out = it->second->entry;
            hits_.fetch_add(1, std::memory_order_relaxed);
            return 0;
          }
        }
        auto fit = inflight_.find(key);
        if (fit != inflight_.end()) {
          flight = fit->second;
          singleflight_coalesced_.fetch_add(1, std::memory_order_relaxed);
        } else {
          misses_.fetch_add(1, std::memory_order_relaxed);
          flight = std::make_shared<InflightFlight>();
          inflight_[key] = flight;
          is_leader = true;
        }
      }

      if (!is_leader) {
        if (photon::CURRENT != nullptr) {
          while (!flight->done.load(std::memory_order_acquire)) {
            photon::thread_usleep(1000);
          }
        } else {
          std::unique_lock<std::mutex> flk(flight->mu);
          flight->cv.wait(flk, [&]() {
            return flight->done.load(std::memory_order_acquire);
          });
        }
        if (flight->err == 0 &&
            (!require_versioning_checked ||
             flight->entry.versioning_checked)) {
          if (out) *out = flight->entry;
          return 0;
        }
        if (flight->err != 0) return flight->err;
        continue;
      }

      InitProbeEntry probed;
      int rc = probe_fn(&probed);
      if (rc == 0) {
        (void)record_impl(key, &probed, override_now_ms);
      } else {
        record_failure(key);
      }
      {
        std::lock_guard<std::mutex> lk(mu_);
        inflight_.erase(key);
      }
      {
        std::lock_guard<std::mutex> flk(flight->mu);
        flight->err = rc;
        flight->entry = probed;
        flight->done.store(true, std::memory_order_release);
      }
      flight->cv.notify_all();
      if (rc == 0 && out) *out = std::move(probed);
      return rc;
    }
  }

  void invalidate(const std::string &key) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(key);
    if (it != entries_.end()) {
      lru_.erase(it->second);
      entries_.erase(it);
    }
    streaks_.erase(key);
  }

  void clear() {
    std::lock_guard<std::mutex> lk(mu_);
    lru_.clear();
    entries_.clear();
    streaks_.clear();
  }

  Stats stats() const {
    Stats s;
    s.hits = hits_.load(std::memory_order_relaxed);
    s.misses = misses_.load(std::memory_order_relaxed);
    s.expirations = expirations_.load(std::memory_order_relaxed);
    s.singleflight_coalesced =
        singleflight_coalesced_.load(std::memory_order_relaxed);
    s.evictions = evictions_.load(std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(mu_);
    s.entries = entries_.size();
    return s;
  }

 private:
  struct LruNode {
    std::string key;
    InitProbeEntry entry;
  };

  struct StreakState {
    bool bucket_versioned = false;
    std::string region;
    uint32_t consecutive_successes = 0;
    uint64_t last_ttl_ms = 0;
  };

  struct InflightFlight {
    std::mutex mu;
    std::condition_variable cv;
    std::atomic<bool> done{false};
    int err = 0;
    InitProbeEntry entry;
  };

  uint64_t record_impl(const std::string &key, InitProbeEntry *entry,
                       uint64_t override_now_ms) {
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    const uint64_t entry_base =
        (entry->ttl_ms > 0) ? entry->ttl_ms : base_ttl_ms_;
    const uint64_t cap_ttl = std::max(max_ttl_ms_, entry_base);

    if (!entry->reachable || entry->last_err != 0) {
      // Failure entry: reset doubling TTL streak to base TTL.
      streaks_.erase(key);
      entry->ttl_ms = entry_base;
      entry->consecutive_successes = 0;
    } else {
      auto sit = streaks_.find(key);
      if (sit != streaks_.end() && sit->second.consecutive_successes > 0 &&
          sit->second.bucket_versioned == entry->bucket_versioned &&
          sit->second.region == entry->region) {
        const uint64_t prev_ttl = sit->second.last_ttl_ms;
        uint64_t doubled = (prev_ttl >= cap_ttl / 2)
                               ? cap_ttl
                               : std::min<uint64_t>(prev_ttl * 2ULL, cap_ttl);
        doubled = std::max<uint64_t>(doubled, entry_base);
        entry->ttl_ms = doubled;
        entry->consecutive_successes = sit->second.consecutive_successes + 1;
      } else {
        // First successful probe or metadata mismatch -> reset to base TTL.
        entry->ttl_ms = entry_base;
        entry->consecutive_successes = 1;
      }
      streaks_[key] = StreakState{entry->bucket_versioned, entry->region,
                                  entry->consecutive_successes, entry->ttl_ms};
      if (streaks_.size() > max_entries_ * 2) {
        for (auto it = streaks_.begin(); it != streaks_.end();) {
          if (entries_.find(it->first) == entries_.end() && it->first != key) {
            it = streaks_.erase(it);
          } else {
            ++it;
          }
        }
      }
    }
    entry->cached_at_ms = now;

    auto it = entries_.find(key);
    if (it != entries_.end()) {
      it->second->entry = *entry;
      lru_.splice(lru_.begin(), lru_, it->second);
      return entry->ttl_ms;
    }
    while (lru_.size() >= max_entries_) {
      const std::string &victim = lru_.back().key;
      entries_.erase(victim);
      streaks_.erase(victim);
      lru_.pop_back();
      evictions_.fetch_add(1, std::memory_order_relaxed);
    }
    lru_.push_front(LruNode{key, *entry});
    entries_[key] = lru_.begin();
    return entry->ttl_ms;
  }

  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  size_t max_entries_;
  uint64_t base_ttl_ms_;
  uint64_t max_ttl_ms_;
  mutable std::mutex mu_;
  std::list<LruNode> lru_;
  std::unordered_map<std::string, std::list<LruNode>::iterator> entries_;
  std::unordered_map<std::string, StreakState> streaks_;
  std::unordered_map<std::string, std::shared_ptr<InflightFlight>> inflight_;
  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> misses_{0};
  std::atomic<uint64_t> expirations_{0};
  std::atomic<uint64_t> singleflight_coalesced_{0};
  std::atomic<uint64_t> evictions_{0};
};

// Bounded prefix-preparation waiter queue (1024/mount, 8192 global) matching
// TosFuse PrefixPreparationDeadlineQueue semantics.
class PrefixPreparationDeadlineQueue {
 public:
  static constexpr size_t kDefaultPerMountCap = 1024;
  static constexpr size_t kDefaultGlobalCap = 8192;

  using CompleteCb = std::function<void(int status)>;
  using CancelCb = std::function<void()>;

  struct Stats {
    size_t pending_global = 0;
    uint64_t admitted = 0;
    uint64_t rejected_mount_cap = 0;
    uint64_t rejected_global_cap = 0;
    uint64_t completed_ready = 0;
    uint64_t expired_timeouts = 0;
  };

  explicit PrefixPreparationDeadlineQueue(
      size_t per_mount_cap = kDefaultPerMountCap,
      size_t global_cap = kDefaultGlobalCap)
      : per_mount_cap_(per_mount_cap), global_cap_(global_cap) {}

  ~PrefixPreparationDeadlineQueue() { stop_watchdog(); }

  // P30 (P1): Background watchdog thread that automatically expires overdue
  // prefix-preparation waiters so callers are never stranded if no external
  // poller runs.
  void start_watchdog(uint64_t poll_interval_ms = 200) {
    std::lock_guard<std::mutex> lk(wd_mu_);
    if (wd_running_) return;
    wd_poll_ms_ = std::max<uint64_t>(5, poll_interval_ms);
    wd_stop_ = false;
    wd_running_ = true;
    wd_thread_ = std::thread([this]() { watchdog_loop(); });
  }

  void stop_watchdog() {
    std::thread th;
    {
      std::lock_guard<std::mutex> lk(wd_mu_);
      if (!wd_running_) return;
      wd_stop_ = true;
      wd_running_ = false;
      wd_cv_.notify_all();
      th = std::move(wd_thread_);
    }
    if (th.joinable()) th.join();
  }

  bool watchdog_running() const {
    std::lock_guard<std::mutex> lk(wd_mu_);
    return wd_running_;
  }

  static PrefixPreparationDeadlineQueue &global() {
    static PrefixPreparationDeadlineQueue inst;
    return inst;
  }

  // Enqueues a waiter for `(mount_id, prefix)` until `deadline_ms`.
  // Returns 0 on admission, -EAGAIN when per-mount or global cap is reached,
  // or immediately calls `cb(0)` if the prefix is already marked ready.
  int enqueue(const std::string &mount_id, const std::string &prefix,
              uint64_t deadline_ms, CompleteCb cb,
              CancelCb on_timeout_cancel = nullptr) {
    if (!cb) return -EINVAL;
    bool already_ready = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      const std::string pkey = make_prefix_key(mount_id, prefix);
      if (ready_prefixes_.count(pkey) > 0) {
        already_ready = true;
      } else {
        if (total_pending_ >= global_cap_) {
          rejected_global_cap_.fetch_add(1, std::memory_order_relaxed);
          return -EAGAIN;
        }
        size_t &m_cnt = per_mount_pending_[mount_id];
        if (m_cnt >= per_mount_cap_) {
          rejected_mount_cap_.fetch_add(1, std::memory_order_relaxed);
          return -EAGAIN;
        }
        waiters_[pkey].push_back(Waiter{mount_id, deadline_ms, std::move(cb),
                                        std::move(on_timeout_cancel)});
        m_cnt++;
        total_pending_++;
        admitted_.fetch_add(1, std::memory_order_relaxed);
        return 0;
      }
    }
    if (already_ready) {
      completed_ready_.fetch_add(1, std::memory_order_relaxed);
      cb(0);
    }
    return 0;
  }

  // Marks `(mount_id, prefix)` prepared and wakes all queued waiters with 0
  // (or `err` if preparation failed).
  size_t complete_prefix(const std::string &mount_id, const std::string &prefix,
                         int err = 0) {
    std::deque<Waiter> woken;
    {
      std::lock_guard<std::mutex> lk(mu_);
      const std::string pkey = make_prefix_key(mount_id, prefix);
      if (err == 0) {
        if (ready_prefixes_.size() >= kMaxReadyPrefixes &&
            ready_prefixes_.find(pkey) == ready_prefixes_.end()) {
          ready_prefixes_.erase(ready_prefixes_.begin());
        }
        ready_prefixes_[pkey] = true;
      }
      auto it = waiters_.find(pkey);
      if (it != waiters_.end()) {
        woken.swap(it->second);
        waiters_.erase(it);
        auto mit = per_mount_pending_.find(mount_id);
        if (mit != per_mount_pending_.end()) {
          mit->second =
              (mit->second > woken.size()) ? (mit->second - woken.size()) : 0;
          if (mit->second == 0) per_mount_pending_.erase(mit);
        }
        total_pending_ =
            (total_pending_ > woken.size()) ? (total_pending_ - woken.size()) : 0;
      }
    }
    for (auto &w : woken) {
      if (err == 0) completed_ready_.fetch_add(1, std::memory_order_relaxed);
      w.cb(err);
    }
    return woken.size();
  }

  // Expires all waiters whose `deadline_ms <= now_ms` with `-ETIMEDOUT`,
  // invoking any attached `on_timeout_cancel` to abort the in-flight probe.
  size_t expire_overdue(uint64_t override_now_ms = 0) {
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    std::vector<std::pair<CompleteCb, CancelCb>> expired;
    {
      std::lock_guard<std::mutex> lk(mu_);
      for (auto it = waiters_.begin(); it != waiters_.end();) {
        auto &dq = it->second;
        for (auto wit = dq.begin(); wit != dq.end();) {
          if (wit->deadline_ms > 0 && now >= wit->deadline_ms) {
            auto mit = per_mount_pending_.find(wit->mount_id);
            if (mit != per_mount_pending_.end() && mit->second > 0) {
              mit->second--;
              if (mit->second == 0) per_mount_pending_.erase(mit);
            }
            if (total_pending_ > 0) total_pending_--;
            expired.emplace_back(std::move(wit->cb),
                                 std::move(wit->on_timeout_cancel));
            wit = dq.erase(wit);
          } else {
            ++wit;
          }
        }
        if (dq.empty()) {
          it = waiters_.erase(it);
        } else {
          ++it;
        }
      }
    }
    for (auto &pair : expired) {
      expired_timeouts_.fetch_add(1, std::memory_order_relaxed);
      if (pair.second) pair.second();
      pair.first(-ETIMEDOUT);
    }
    return expired.size();
  }

  void reset_prefix(const std::string &mount_id, const std::string &prefix) {
    std::lock_guard<std::mutex> lk(mu_);
    ready_prefixes_.erase(make_prefix_key(mount_id, prefix));
  }

  Stats stats() const {
    Stats s;
    {
      std::lock_guard<std::mutex> lk(mu_);
      s.pending_global = total_pending_;
    }
    s.admitted = admitted_.load(std::memory_order_relaxed);
    s.rejected_mount_cap = rejected_mount_cap_.load(std::memory_order_relaxed);
    s.rejected_global_cap =
        rejected_global_cap_.load(std::memory_order_relaxed);
    s.completed_ready = completed_ready_.load(std::memory_order_relaxed);
    s.expired_timeouts = expired_timeouts_.load(std::memory_order_relaxed);
    return s;
  }

 private:
  struct Waiter {
    std::string mount_id;
    uint64_t deadline_ms = 0;
    CompleteCb cb;
    CancelCb on_timeout_cancel;
  };

  static std::string make_prefix_key(std::string_view mount_id,
                                     std::string_view prefix) {
    std::string k;
    k.reserve(mount_id.size() + prefix.size() + 24);
    k += std::to_string(mount_id.size());
    k.push_back(':');
    k.append(mount_id.data(), mount_id.size());
    k.push_back('|');
    k += std::to_string(prefix.size());
    k.push_back(':');
    k.append(prefix.data(), prefix.size());
    return k;
  }

  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  void watchdog_loop() {
    while (true) {
      uint64_t interval_ms = 200;
      {
        std::unique_lock<std::mutex> lk(wd_mu_);
        interval_ms = wd_poll_ms_;
        if (wd_cv_.wait_for(lk, std::chrono::milliseconds(interval_ms),
                            [this]() { return wd_stop_; })) {
          break;
        }
      }
      (void)expire_overdue();
    }
  }

  static constexpr size_t kMaxReadyPrefixes = 16384;
  size_t per_mount_cap_;
  size_t global_cap_;
  mutable std::mutex mu_;
  std::unordered_map<std::string, bool> ready_prefixes_;
  std::unordered_map<std::string, std::deque<Waiter>> waiters_;
  std::unordered_map<std::string, size_t> per_mount_pending_;
  size_t total_pending_ = 0;
  std::atomic<uint64_t> admitted_{0};
  std::atomic<uint64_t> rejected_mount_cap_{0};
  std::atomic<uint64_t> rejected_global_cap_{0};
  std::atomic<uint64_t> completed_ready_{0};
  std::atomic<uint64_t> expired_timeouts_{0};

  mutable std::mutex wd_mu_;
  std::condition_variable wd_cv_;
  bool wd_running_ = false;
  bool wd_stop_ = false;
  uint64_t wd_poll_ms_ = 200;
  std::thread wd_thread_;
};

}  // namespace OssFileSystem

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
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <photon/thread/thread.h>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {

// P21 (P1-8, TosFuse fast-init probe + 3h cache + PrefixPreparationDeadlineQueue):
// Isolates mount-startup backend probes with strict short timeouts (1s connect /
// 4s request), caches validated bucket/prefix probes for 3 hours, and bounds
// concurrent prefix-preparation waiters (1024/mount, 8192 global) with
// deadline-driven expiration so slow mounts never exhaust worker threads.

struct FastInitProbeConfig {
  uint64_t connect_timeout_ms = 1000;
  uint64_t request_timeout_ms = 4000;
  uint64_t cache_ttl_sec = 3ULL * 3600;  // 3 hours
  uint32_t max_retries = 1;
};

struct InitProbeEntry {
  bool reachable = false;
  bool bucket_versioned = false;
  bool versioning_checked = false;
  int last_err = 0;
  uint64_t cached_at_ms = 0;
  uint64_t ttl_ms = 3ULL * 3600 * 1000;
  std::string region;
};

class InitProbeCache {
 public:
  struct Stats {
    uint64_t hits = 0;
    uint64_t misses = 0;
    uint64_t expirations = 0;
    uint64_t singleflight_coalesced = 0;
    size_t entries = 0;
  };

  static InitProbeCache &global() {
    static InitProbeCache inst;
    return inst;
  }

  // P29 (P0-13): Include optional credential/SSE fingerprint in the cache key
  // so distinct credentials or encryption configs on the same bucket never
  // share cached reachability probes!
  static std::string make_key(std::string_view endpoint,
                              std::string_view bucket,
                              std::string_view prefix = {},
                              std::string_view auth_fingerprint = {}) {
    std::string k;
    k.reserve(endpoint.size() + bucket.size() + prefix.size() +
              auth_fingerprint.size() + 6);
    k.append(endpoint.data(), endpoint.size());
    k.push_back('|');
    k.append(bucket.data(), bucket.size());
    k.push_back('|');
    k.append(prefix.data(), prefix.size());
    if (!auth_fingerprint.empty()) {
      k.push_back('|');
      k.append(auth_fingerprint.data(), auth_fingerprint.size());
    }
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
    if (now >= it->second.cached_at_ms &&
        (now - it->second.cached_at_ms) >= it->second.ttl_ms) {
      entries_.erase(it);
      expirations_.fetch_add(1, std::memory_order_relaxed);
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    if (out) *out = it->second;
    hits_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  void record(const std::string &key, InitProbeEntry entry,
              uint64_t override_now_ms = 0) {
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    entry.cached_at_ms = now;
    if (entry.ttl_ms == 0) entry.ttl_ms = 3ULL * 3600 * 1000;
    std::lock_guard<std::mutex> lk(mu_);
    if (entries_.size() >= 4096 && entries_.find(key) == entries_.end()) {
      entries_.clear();
    }
    entries_[key] = std::move(entry);
  }

  // P24 (P1-7): Cold-mount single-flight coalescing. Concurrent mounts targeting
  // the same `(endpoint, bucket, prefix)` share one live backend probe instead
  // of firing redundant HEAD storms, using cooperative Photon yield when inside
  // a Photon fiber.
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
          if (now >= it->second.cached_at_ms &&
              (now - it->second.cached_at_ms) >= it->second.ttl_ms) {
            entries_.erase(it);
            expirations_.fetch_add(1, std::memory_order_relaxed);
          } else if (!require_versioning_checked ||
                     it->second.versioning_checked) {
            if (out) *out = it->second;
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
        record(key, probed, override_now_ms);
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
    entries_.erase(key);
  }

  void clear() {
    std::lock_guard<std::mutex> lk(mu_);
    entries_.clear();
  }

  Stats stats() const {
    Stats s;
    s.hits = hits_.load(std::memory_order_relaxed);
    s.misses = misses_.load(std::memory_order_relaxed);
    s.expirations = expirations_.load(std::memory_order_relaxed);
    s.singleflight_coalesced =
        singleflight_coalesced_.load(std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(mu_);
    s.entries = entries_.size();
    return s;
  }

 private:
  struct InflightFlight {
    std::mutex mu;
    std::condition_variable cv;
    std::atomic<bool> done{false};
    int err = 0;
    InitProbeEntry entry;
  };

  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  mutable std::mutex mu_;
  std::unordered_map<std::string, InitProbeEntry> entries_;
  std::unordered_map<std::string, std::shared_ptr<InflightFlight>> inflight_;
  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> misses_{0};
  std::atomic<uint64_t> expirations_{0};
  std::atomic<uint64_t> singleflight_coalesced_{0};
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
      const std::string pkey = mount_id + "|" + prefix;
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
      const std::string pkey = mount_id + "|" + prefix;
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
    ready_prefixes_.erase(mount_id + "|" + prefix);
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

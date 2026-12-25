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
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>
#ifdef __linux__
#include <pthread.h>
#endif

namespace OssFileSystem {

// P53 (P1-19, TosFuse prefetch.h:133-231): Per-handle CAS-epoch isolated
// prefetch feedback with TrackConfiguredRead seek-recovery hysteresis so old
// seek prefetches never poison new sequential streams (nor cross-contaminate
// sibling handles/mounts).
class CompatiblePrefetchFeedback {
 public:
  struct Snapshot {
    uint64_t epoch = 0;
    uint64_t seq_reads = 0;
    uint64_t rand_reads = 0;
    uint64_t hits = 0;
    uint64_t misses = 0;
    bool prefetch_enabled = true;
  };

  explicit CompatiblePrefetchFeedback(uint32_t disable_after_rand = 4,
                                      uint32_t recover_after_seq = 3)
      : disable_after_rand_(disable_after_rand),
        recover_after_seq_(recover_after_seq) {}

  uint64_t current_epoch() const {
    return epoch_.load(std::memory_order_acquire);
  }

  // Called on every foreground read(offset, len); tracks sequential vs random
  // seek pattern and bumps CAS epoch whenever a seek discontinuity occurs.
  bool track_configured_read(uint64_t offset, uint64_t len) {
    std::lock_guard<std::mutex> lk(mu_);
    constexpr uint64_t kMaxSeqGap = (2ULL << 20);
    const uint64_t max_seq_off =
        (last_end_ > std::numeric_limits<uint64_t>::max() - kMaxSeqGap)
            ? std::numeric_limits<uint64_t>::max()
            : (last_end_ + kMaxSeqGap);
    const bool is_seq =
        (!has_last_) || (offset >= last_end_ && offset <= max_seq_off);
    has_last_ = true;
    last_end_ = (len > std::numeric_limits<uint64_t>::max() - offset)
                    ? std::numeric_limits<uint64_t>::max()
                    : (offset + len);
    if (is_seq) {
      seq_reads_++;
      rand_streak_ = 0;
      seq_streak_++;
      if (!enabled_.load(std::memory_order_relaxed) &&
          seq_streak_ >= recover_after_seq_) {
        epoch_hits_ = 0;
        epoch_misses_ = 0;
        hit_rate_ewma_ = 1.0;
        enabled_.store(true, std::memory_order_release);
      }
    } else {
      rand_reads_++;
      seq_streak_ = 0;
      rand_streak_++;
      epoch_hits_ = 0;
      epoch_misses_ = 0;
      hit_rate_ewma_ = 1.0;
      epoch_.fetch_add(1, std::memory_order_acq_rel);
      if (rand_streak_ >= disable_after_rand_) {
        enabled_.store(false, std::memory_order_release);
      }
    }
    return enabled_.load(std::memory_order_acquire);
  }

  // Only records prefetch hit/miss if the chunk's capture epoch matches current
  // handle epoch (preventing stale pre-seek prefetches from polluting stats).
  // G71-P1-14: Drives EWMA hit-rate hysteresis so sustained cache misses
  // disable wasteful prefetch and recovered hits re-enable it.
  bool record_outcome_if_epoch(uint64_t captured_epoch, bool hit) {
    if (epoch_.load(std::memory_order_acquire) != captured_epoch) {
      return false;
    }
    std::lock_guard<std::mutex> lk(mu_);
    if (epoch_.load(std::memory_order_acquire) != captured_epoch) {
      return false;
    }
    if (hit) {
      hits_.fetch_add(1, std::memory_order_relaxed);
      epoch_hits_++;
    } else {
      misses_.fetch_add(1, std::memory_order_relaxed);
      epoch_misses_++;
    }
    hit_rate_ewma_ = 0.75 * hit_rate_ewma_ + 0.25 * (hit ? 1.0 : 0.0);
    const uint64_t total_epoch_samples = epoch_hits_ + epoch_misses_;
    if (enabled_.load(std::memory_order_relaxed)) {
      if (total_epoch_samples >= 8 && hit_rate_ewma_ < 0.20) {
        seq_streak_ = 0;
        enabled_.store(false, std::memory_order_release);
      }
    } else if (hit && hit_rate_ewma_ >= 0.60) {
      enabled_.store(true, std::memory_order_release);
    }
    return true;
  }

  bool prefetch_enabled() const {
    return enabled_.load(std::memory_order_acquire);
  }

  void reset() {
    std::lock_guard<std::mutex> lk(mu_);
    has_last_ = false;
    last_end_ = 0;
    seq_streak_ = 0;
    rand_streak_ = 0;
    epoch_hits_ = 0;
    epoch_misses_ = 0;
    hit_rate_ewma_ = 1.0;
    epoch_.fetch_add(1, std::memory_order_acq_rel);
    enabled_.store(true, std::memory_order_release);
  }

  Snapshot snapshot() const {
    std::lock_guard<std::mutex> lk(mu_);
    return Snapshot{epoch_.load(std::memory_order_acquire),
                    seq_reads_,
                    rand_reads_,
                    hits_.load(std::memory_order_relaxed),
                    misses_.load(std::memory_order_relaxed),
                    enabled_.load(std::memory_order_acquire)};
  }

 private:
  uint32_t disable_after_rand_;
  uint32_t recover_after_seq_;
  mutable std::mutex mu_;
  bool has_last_ = false;
  uint64_t last_end_ = 0;
  uint64_t seq_reads_ = 0;
  uint64_t rand_reads_ = 0;
  uint32_t seq_streak_ = 0;
  uint32_t rand_streak_ = 0;
  uint64_t epoch_hits_ = 0;
  uint64_t epoch_misses_ = 0;
  double hit_rate_ewma_ = 1.0;
  std::atomic<uint64_t> epoch_{1};
  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> misses_{0};
  std::atomic<bool> enabled_{true};
};

// P53 (P1-20, TosFuse shared_loop_registry.h): Shared O(1)-thread maintenance
// loop multiplexing periodic callbacks across N active mounts instead of
// spawning O(N) OS threads per mount.
class SharedLoopRegistry {
 public:
  static SharedLoopRegistry &global() {
    static SharedLoopRegistry inst;
    return inst;
  }

  ~SharedLoopRegistry() { stop(); }

  uint64_t register_task(std::string name, uint64_t interval_ms,
                         std::function<void()> fn) {
    if (!fn) return 0;
    std::lock_guard<std::mutex> lk(mu_);
    if (!ensure_started_locked()) return 0;
    uint64_t id = next_id_++;
    uint64_t now = now_ms();
    uint64_t clamped_interval = std::max<uint64_t>(10, interval_ms);
    tasks_[id] = Task{id, std::move(name), clamped_interval,
                      now + clamped_interval, std::move(fn)};
    wake_gen_++;
    cv_.notify_all();
    return id;
  }

  // P63 (G63-P0-05): Synchronize with any in-flight invocation of `id` before
  // returning so callers can safely destroy captured objects (no teardown UAF).
  void unregister_task(uint64_t id) {
    std::unique_lock<std::mutex> lk(mu_);
    tasks_.erase(id);
    wake_gen_++;
    cv_.notify_all();
    if (active_task_id_ == id && std::this_thread::get_id() != loop_tid_) {
      done_cv_.wait(lk, [this, id]() { return active_task_id_ != id; });
    }
  }

  size_t task_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return tasks_.size();
  }

  size_t thread_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return running_ ? 1u : 0u;
  }

  void stop() {
    std::thread th;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!running_) return;
      stopping_ = true;
      running_ = false;
      wake_gen_++;
      th = std::move(worker_);
    }
    cv_.notify_all();
    if (th.joinable()) {
      if (th.get_id() == std::this_thread::get_id()) {
        th.detach();
      } else {
        th.join();
      }
    }
  }

 private:
  struct Task {
    uint64_t id = 0;
    std::string name;
    uint64_t interval_ms = 1000;
    uint64_t next_due_ms = 0;
    std::function<void()> fn;
  };

  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  bool ensure_started_locked() {
    if (running_) return true;
    stopping_ = false;
    try {
      // G71-P1-23: Construct std::thread inside try/catch BEFORE marking
      // running_ = true so EAGAIN spawn failures never wedge the registry.
      std::thread th([this]() { loop(); });
      worker_ = std::move(th);
      running_ = true;
      return true;
    } catch (const std::system_error &) {
      running_ = false;
      return false;
    }
  }

  void loop() {
#ifdef __linux__
    (void)::pthread_setname_np(::pthread_self(), "ossfs2-shloop");
#endif
    {
      std::lock_guard<std::mutex> lk(mu_);
      loop_tid_ = std::this_thread::get_id();
    }
    while (true) {
      uint64_t run_id = 0;
      std::function<void()> run_fn;
      {
        std::unique_lock<std::mutex> lk(mu_);
        if (stopping_) return;
        const uint64_t obs_gen = wake_gen_;
        uint64_t now = now_ms();
        uint64_t earliest = now + 200;

        // G71-P1-23: Fair round-robin dispatch among due tasks (one per
        // scheduling step, advancing next_due_ms AFTER execution) so a single
        // slow task cannot monopolize the shared loop and starve peers.
        auto pick_due = [&](bool after_cursor) -> uint64_t {
          uint64_t chosen = 0;
          uint64_t chosen_due = std::numeric_limits<uint64_t>::max();
          for (const auto &kv : tasks_) {
            if (after_cursor && kv.first <= last_dispatched_id_) continue;
            if (!after_cursor && kv.first > last_dispatched_id_) continue;
            if (kv.second.next_due_ms <= now) {
              if (chosen == 0 || kv.second.next_due_ms < chosen_due) {
                chosen = kv.first;
                chosen_due = kv.second.next_due_ms;
              }
            }
          }
          return chosen;
        };

        for (const auto &kv : tasks_) {
          if (kv.second.next_due_ms < earliest) {
            earliest = kv.second.next_due_ms;
          }
        }
        run_id = pick_due(/*after_cursor=*/true);
        if (run_id == 0) run_id = pick_due(/*after_cursor=*/false);
        if (run_id == 0) {
          uint64_t sleep_ms = (earliest > now) ? (earliest - now) : 10;
          cv_.wait_for(lk, std::chrono::milliseconds(sleep_ms),
                       [this, obs_gen]() {
                         return stopping_ || wake_gen_ != obs_gen;
                       });
          continue;
        }
        auto it = tasks_.find(run_id);
        if (it == tasks_.end()) continue;
        run_fn = it->second.fn;
        last_dispatched_id_ = run_id;
        active_task_id_ = run_id;
      }
      try {
        run_fn();
      } catch (...) {
      }
      {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = tasks_.find(run_id);
        if (it != tasks_.end()) {
          it->second.next_due_ms = now_ms() + it->second.interval_ms;
        }
        active_task_id_ = 0;
      }
      done_cv_.notify_all();
    }
  }

  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::condition_variable done_cv_;
  std::map<uint64_t, Task> tasks_;
  uint64_t next_id_ = 1;
  uint64_t wake_gen_ = 0;
  uint64_t active_task_id_ = 0;
  uint64_t last_dispatched_id_ = 0;
  std::thread::id loop_tid_{};
  bool running_ = false;
  bool stopping_ = false;
  std::thread worker_;
};

// P53 (P2-17, TosFuse quota_retry.h): Separates forward-progress retry resets
// from true no-progress deadlock termination under tight staging quotas.
class QuotaRetryPolicy {
 public:
  explicit QuotaRetryPolicy(uint32_t max_no_progress = 8,
                            uint32_t max_total_attempts = 64)
      : max_no_progress_(std::max<uint32_t>(1, max_no_progress)),
        max_total_attempts_(std::max<uint32_t>(1, max_total_attempts)) {}

  bool on_attempt(bool made_progress) {
    total_attempts_++;
    if (total_attempts_ > max_total_attempts_) return false;
    if (made_progress) {
      no_progress_streak_ = 0;
      return true;
    }
    no_progress_streak_++;
    return no_progress_streak_ <= max_no_progress_;
  }

  uint32_t total_attempts() const { return total_attempts_; }
  uint32_t no_progress_streak() const { return no_progress_streak_; }

 private:
  uint32_t max_no_progress_;
  uint32_t max_total_attempts_;
  uint32_t total_attempts_ = 0;
  uint32_t no_progress_streak_ = 0;
};

// P53 (P2-22): Structured User-Agent builder embedding version, mount_id, and
// optional deployment user_agent_tag cleanly without leaking secrets.
inline std::string build_structured_user_agent(
    std::string_view product_ver, std::string_view mount_id,
    std::string_view user_agent_tag = {}) {
  std::string ua(product_ver.empty() ? "ossfs2" : product_ver);
  auto append_safe = [&](std::string_view key, std::string_view val) {
    if (val.empty()) return;
    ua += " ";
    ua.append(key.data(), key.size());
    ua.push_back('=');
    size_t n = std::min<size_t>(val.size(), 64);
    for (size_t i = 0; i < n; ++i) {
      unsigned char c = static_cast<unsigned char>(val[i]);
      if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
          (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
        ua.push_back(static_cast<char>(c));
      } else {
        ua.push_back('_');
      }
    }
  };
  append_safe("mount_id", mount_id);
  append_safe("tag", user_agent_tag);
  return ua;
}

// P53 (P2-23, TosFuse prefix_mount_options.def): Declarative X-macro per-prefix
// mount options supporting configurable PrefixPreparationDeadline & recovery mode.
#define OSSFS_PREFIX_MOUNT_OPTIONS(X)                                     \
  X(bool, is_recovery, false)                                             \
  X(uint64_t, prefix_prep_deadline_ms, 15000ULL)                          \
  X(bool, defer_preflight_on_recovery, true)                              \
  X(uint64_t, attr_timeout_sec, 60ULL)                                    \
  X(bool, readonly, false)

struct PrefixMountOptions {
#define OSSFS_DECLARE_PMO_FIELD(type, name, defval) type name = defval;
  OSSFS_PREFIX_MOUNT_OPTIONS(OSSFS_DECLARE_PMO_FIELD)
#undef OSSFS_DECLARE_PMO_FIELD

  static bool parse_u64_strict(std::string_view val, uint64_t *out) {
    if (val.empty() || !out) return false;
    uint64_t v = 0;
    for (char c : val) {
      if (c < '0' || c > '9') return false;
      const uint64_t digit = static_cast<uint64_t>(c - '0');
      if (v > (std::numeric_limits<uint64_t>::max() - digit) / 10ULL) {
        return false;
      }
      v = v * 10ULL + digit;
    }
    *out = v;
    return true;
  }

  static bool parse_bool_strict(std::string_view val, bool *out) {
    if (!out) return false;
    if (val == "1" || val == "true") {
      *out = true;
      return true;
    }
    if (val == "0" || val == "false") {
      *out = false;
      return true;
    }
    return false;
  }

  bool apply_kv(std::string_view key, std::string_view val) {
    if (key == "is_recovery") {
      return parse_bool_strict(val, &is_recovery);
    }
    if (key == "prefix_prep_deadline_ms") {
      uint64_t v = 0;
      if (!parse_u64_strict(val, &v) || v < 100 || v > 300000) return false;
      prefix_prep_deadline_ms = v;
      return true;
    }
    if (key == "defer_preflight_on_recovery") {
      return parse_bool_strict(val, &defer_preflight_on_recovery);
    }
    if (key == "attr_timeout_sec") {
      uint64_t v = 0;
      if (!parse_u64_strict(val, &v)) return false;
      attr_timeout_sec = v;
      return true;
    }
    if (key == "readonly") {
      return parse_bool_strict(val, &readonly);
    }
    return false;
  }

  bool should_defer_cold_preflight() const {
    return is_recovery && defer_preflight_on_recovery;
  }
};

}  // namespace OssFileSystem

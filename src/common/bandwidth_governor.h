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

#include <photon/thread/thread.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

namespace OssFileSystem {

// P18 (P1-11): Zero-sleep foreground virtual-timeline BandwidthGovernor
// (inspired by ByteFuse BandwidthGovernor):
//   - Foreground reads NEVER sleep; they simply advance the shared virtual
//     bandwidth timeline so foreground I/O latency is untouched.
//   - Background prefetch requests consult the virtual timeline and adapt
//     their delay using prefetch hit-ratio feedback (low hit ratio < 0.25
//     doubles throttling; zero limit_bps => pass-through with zero overhead).
class BandwidthGovernor {
 public:
  struct Stats {
    uint64_t limit_bps = 0;
    uint64_t fg_bytes = 0;
    uint64_t bg_bytes = 0;
    uint64_t bg_throttled_ops = 0;
    uint64_t bg_throttled_us = 0;
    double prefetch_hit_ratio = 0.75;
    uint64_t prefetch_hits = 0;
    uint64_t prefetch_misses = 0;
  };

  static BandwidthGovernor &global() {
    static BandwidthGovernor inst;
    return inst;
  }

  explicit BandwidthGovernor(uint64_t limit_bps = 0) : limit_bps_(limit_bps) {}

  void set_limit_bps(uint64_t bps) {
    limit_bps_.store(bps, std::memory_order_release);
  }
  uint64_t limit_bps() const {
    return limit_bps_.load(std::memory_order_acquire);
  }

  static uint64_t mount_id_from_key(const std::string &mount_key) {
    // Deterministic 64-bit FNV-1a hash mapping string mount keys into
    // `mount_budgets_` cleanly without heap lookups on hot numeric paths.
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : mount_key) {
      h ^= static_cast<uint64_t>(c);
      h *= 1099511628211ULL;
    }
    return h;
  }

  // P27 (P1-6): Per-mount bandwidth cap coexisting with process-wide global
  // limit (`max(mount_delay, global_delay)`).
  void set_mount_limit_bps(uint64_t mount_id, uint64_t bps) {
    std::lock_guard<std::mutex> lk(mu_);
    if (bps == 0) {
      mount_budgets_.erase(mount_id);
    } else {
      mount_budgets_[mount_id].limit_bps = bps;
    }
    has_mount_budgets_.store(!mount_budgets_.empty(),
                             std::memory_order_release);
  }

  void set_mount_limit_bps(const std::string &mount_id, uint64_t bps) {
    set_mount_limit_bps(mount_id_from_key(mount_id), bps);
  }

  uint64_t mount_limit_bps(uint64_t mount_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = mount_budgets_.find(mount_id);
    return it == mount_budgets_.end() ? 0 : it->second.limit_bps;
  }

  uint64_t mount_limit_bps(const std::string &mount_id) const {
    return mount_limit_bps(mount_id_from_key(mount_id));
  }

  // P27 (P1-6): BeginTransfer start-time anchoring prevents fast bursts from
  // escaping virtual-timeline pacing; supports both mount + global pacing.
  uint64_t begin_transfer_anchor_us(uint64_t override_now_us = 0) const {
    return override_now_us > 0 ? override_now_us : now_us();
  }

  uint64_t throttle_background_for_mount_us(uint64_t mount_id, uint64_t bytes,
                                            double hit_ratio = 1.0,
                                            uint64_t anchor_us = 0) {
    const uint64_t now = anchor_us > 0 ? anchor_us : now_us();
    uint64_t global_delay =
        throttle_background_delay_us_impl(bytes, hit_ratio, now,
                                          /*record_sample=*/false);
    uint64_t mount_delay = 0;
    std::shared_ptr<PrefetchConcurrencyLimiter> mount_lim;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = mount_budgets_.find(mount_id);
      if (it != mount_budgets_.end() && it->second.limit_bps > 0) {
        double scale =
            (hit_ratio < 0.25) ? 0.25 : (hit_ratio < 0.75 ? 0.60 : 1.0);
        uint64_t eff_bps = std::max<uint64_t>(
            1, static_cast<uint64_t>(
                   static_cast<double>(it->second.limit_bps) * scale));
        uint64_t cost_us = bytes_to_us(bytes, eff_bps);
        if (it->second.virtual_next_us > now) {
          mount_delay = it->second.virtual_next_us - now;
        }
        // G71-P0-19: Clamp per-mount virtual clock at 30s (matching global)
        // so low per-mount bandwidth caps retain accurate pacing precision.
        it->second.virtual_next_us = std::min<uint64_t>(
            std::max(now, it->second.virtual_next_us) + cost_us,
            now + 30000000ULL);
      }
      auto lit = mount_conc_limiters_.find(mount_id);
      if (lit != mount_conc_limiters_.end()) {
        mount_lim = lit->second;
      }
    }
    const uint64_t delay = std::max(global_delay, mount_delay);
    if (mount_delay > global_delay) {
      if (global_delay == 0) {
        bg_throttled_ops_.fetch_add(1, std::memory_order_relaxed);
      }
      bg_throttled_us_.fetch_add(mount_delay - global_delay,
                                 std::memory_order_relaxed);
    }
    // P38-5 + G71-P0-19: Sample the per-mount PrefetchConcurrencyLimiter when
    // registered (isolating sibling mounts), falling back to global limiter
    // only for callers without per-mount limiters.
    if (mount_lim) {
      (void)mount_lim->on_sample(delay, hit_ratio);
    } else {
      (void)conc_limiter_.on_sample(delay, hit_ratio);
    }
    return delay;
  }

  uint64_t throttle_background_for_mount_us(const std::string &mount_id,
                                            uint64_t bytes,
                                            double hit_ratio = 1.0,
                                            uint64_t anchor_us = 0) {
    return throttle_background_for_mount_us(mount_id_from_key(mount_id), bytes,
                                            hit_ratio, anchor_us);
  }

  // P46-10: Pure READ-ONLY pacing delay query for sequential fallback demand
  // reads. Inspects current global and per-mount virtual timeline deficit
  // WITHOUT advancing either virtual clock or recording samples, preventing
  // double-debit when `account_foreground*()` charges actual bytes on
  // completion.
  uint64_t pace_sequential_fallback_us(uint64_t mount_id, uint64_t bytes,
                                       uint64_t anchor_us = 0) const {
    (void)bytes;
    const uint64_t global_bps = limit_bps_.load(std::memory_order_acquire);
    if (global_bps == 0 &&
        !has_mount_budgets_.load(std::memory_order_acquire)) {
      return 0;
    }
    const uint64_t now = anchor_us > 0 ? anchor_us : now_us();
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t global_delay = 0;
    if (global_bps > 0 && virtual_next_us_ > now) {
      global_delay = virtual_next_us_ - now;
    }
    uint64_t mount_delay = 0;
    auto it = mount_budgets_.find(mount_id);
    if (it != mount_budgets_.end() && it->second.limit_bps > 0 &&
        it->second.virtual_next_us > now) {
      mount_delay = it->second.virtual_next_us - now;
    }
    return std::max(global_delay, mount_delay);
  }

  uint64_t pace_sequential_fallback_us(const std::string &mount_id,
                                       uint64_t bytes,
                                       uint64_t anchor_us = 0) const {
    return pace_sequential_fallback_us(mount_id_from_key(mount_id), bytes,
                                       anchor_us);
  }

  // P30 (P1) + P68 (G63-P1-07): Cancellable cooperative throttle wait (10ms
  // slices checking `is_cancelled()` without the old 250ms hard cap that
  // defeated low-bandwidth 1 MiB/s throttles by 16x).
  static bool wait_throttle_cancellable_us(
      uint64_t delay_us, const std::function<bool()> &is_cancelled = nullptr) {
    if (delay_us == 0) return true;
    constexpr uint64_t kMaxSingleCapUs = 10000000ULL;
    constexpr uint64_t kSliceUs = 10000ULL;
    uint64_t remaining = std::min<uint64_t>(delay_us, kMaxSingleCapUs);
    while (remaining > 0) {
      if (is_cancelled && is_cancelled()) return false;
      uint64_t step = std::min<uint64_t>(remaining, kSliceUs);
      if (photon::CURRENT != nullptr) {
        photon::thread_usleep(step);
      } else {
        std::this_thread::sleep_for(std::chrono::microseconds(step));
      }
      remaining -= step;
    }
    return !(is_cancelled && is_cancelled());
  }

  // P27 (P1-6): Adaptive PrefetchConcurrencyLimiter (proportional step-down on
  // throttling / low hit ratio; 2 consecutive healthy samples to step up).
  class PrefetchConcurrencyLimiter {
   public:
    explicit PrefetchConcurrencyLimiter(uint32_t max_conc = 8,
                                        uint32_t min_conc = 1)
        : max_conc_(std::max<uint32_t>(1, max_conc)),
          min_conc_(std::clamp<uint32_t>(min_conc, 1, max_conc_)),
          cur_conc_(max_conc_) {}

    uint32_t current() const {
      return cur_conc_.load(std::memory_order_acquire);
    }

    // P38-5: Allow runtime wiring of `--prefetch_concurrency_per_file` so
    // PrefetchConcurrencyLimiter never imposes a hard 16 ceiling when higher
    // per-file concurrency is explicitly configured.
    void set_max_concurrency(uint32_t max_conc) {
      std::lock_guard<std::mutex> lk(mu_);
      max_conc_ = std::max<uint32_t>(min_conc_, std::max<uint32_t>(1, max_conc));
      cur_conc_.store(max_conc_, std::memory_order_release);
      healthy_streak_ = 0;
    }

    uint32_t max_concurrency() const {
      std::lock_guard<std::mutex> lk(mu_);
      return max_conc_;
    }

    uint32_t on_sample(uint64_t delay_us, double hit_ratio) {
      std::lock_guard<std::mutex> lk(mu_);
      uint32_t cur = cur_conc_.load(std::memory_order_relaxed);
      if (delay_us >= 50000ULL || hit_ratio < 0.25) {
        healthy_streak_ = 0;
        uint32_t next = std::max(min_conc_, cur > 1 ? cur / 2 : min_conc_);
        cur_conc_.store(next, std::memory_order_release);
        return next;
      }
      if (delay_us == 0 && hit_ratio >= 0.70) {
        if (++healthy_streak_ >= 2 && cur < max_conc_) {
          healthy_streak_ = 0;
          uint32_t next = std::min(max_conc_, cur + 1);
          cur_conc_.store(next, std::memory_order_release);
          return next;
        }
      } else {
        healthy_streak_ = 0;
      }
      return cur;
    }

    // P53 (P1-18, TosFuse PrefetchConcurrencyLimiter): Real measured-throughput
    // proportional control with >1.10x / <0.90x deadband over 500ms / budget
    // windows. Callers should only sleep worker threads when concurrency == 1!
    uint32_t on_throughput_sample(uint64_t bytes, uint64_t target_bps,
                                  uint64_t now_override_us = 0) {
      std::lock_guard<std::mutex> lk(mu_);
      const uint64_t now = now_override_us > 0
                               ? now_override_us
                               : static_cast<uint64_t>(
                                     std::chrono::duration_cast<
                                         std::chrono::microseconds>(
                                         std::chrono::steady_clock::now()
                                             .time_since_epoch())
                                         .count());
      if (window_start_us_ == 0) {
        window_start_us_ = now;
        window_bytes_ = bytes;
        return cur_conc_.load(std::memory_order_relaxed);
      }
      window_bytes_ += bytes;
      const uint64_t elapsed_us =
          (now > window_start_us_) ? (now - window_start_us_) : 0;
      const uint64_t budget_bytes =
          (target_bps > 0) ? std::max<uint64_t>(target_bps / 2ULL, 1ULL << 20)
                           : (64ULL << 20);
      if (elapsed_us < 500000ULL && window_bytes_ < budget_bytes) {
        return cur_conc_.load(std::memory_order_relaxed);
      }
      const uint64_t eff_us = std::max<uint64_t>(elapsed_us, 1000ULL);
      const double measured_bps =
          (static_cast<double>(window_bytes_) * 1000000.0) /
          static_cast<double>(eff_us);
      window_start_us_ = now;
      window_bytes_ = 0;

      uint32_t cur = cur_conc_.load(std::memory_order_relaxed);
      if (target_bps == 0) return cur;
      const double ratio = measured_bps / static_cast<double>(target_bps);
      uint32_t next = cur;
      if (ratio > 1.10) {
        healthy_streak_ = 0;
        uint32_t scaled =
            static_cast<uint32_t>(static_cast<double>(cur) / ratio);
        next = std::clamp<uint32_t>(scaled, min_conc_,
                                    cur > min_conc_ ? cur - 1 : min_conc_);
      } else if (ratio < 0.90) {
        if (++healthy_streak_ >= 2 && cur < max_conc_) {
          healthy_streak_ = 0;
          next = std::min<uint32_t>(max_conc_, cur + 1);
        }
      } else {
        healthy_streak_ = 0;
      }
      cur_conc_.store(next, std::memory_order_release);
      return next;
    }

    bool should_sleep_on_throttle() const {
      return cur_conc_.load(std::memory_order_acquire) <= min_conc_;
    }

   private:
    uint32_t max_conc_;
    uint32_t min_conc_;
    std::atomic<uint32_t> cur_conc_;
    uint32_t healthy_streak_ = 0;
    uint64_t window_start_us_ = 0;
    uint64_t window_bytes_ = 0;
    mutable std::mutex mu_;
  };

  // Process-wide closed-loop PrefetchConcurrencyLimiter shared across readers.
  PrefetchConcurrencyLimiter &concurrency_limiter() { return conc_limiter_; }
  const PrefetchConcurrencyLimiter &concurrency_limiter() const {
    return conc_limiter_;
  }

  // P53 (P1-18): Per-mount isolated PrefetchConcurrencyLimiter so one random-
  // read mount never collapses sequential prefetch concurrency on sibling mounts.
  std::shared_ptr<PrefetchConcurrencyLimiter> concurrency_limiter_for_mount(
      uint64_t mount_id, uint32_t default_max_conc = 16) {
    std::lock_guard<std::mutex> lk(mu_);
    auto &ptr = mount_conc_limiters_[mount_id];
    if (!ptr) {
      ptr = std::make_shared<PrefetchConcurrencyLimiter>(default_max_conc, 1);
    }
    return ptr;
  }

  void remove_mount_limiter(uint64_t mount_id) {
    std::lock_guard<std::mutex> lk(mu_);
    mount_conc_limiters_.erase(mount_id);
  }

  // P21 (P1-3): Live EWMA prefetch hit-ratio tracker so background throttling
  // adapts to real sequential vs random workload usefulness (replaces fixed 0.75).
  void record_prefetch_outcome(bool hit) {
    if (hit) {
      prefetch_hits_.fetch_add(1, std::memory_order_relaxed);
    } else {
      prefetch_misses_.fetch_add(1, std::memory_order_relaxed);
    }
    const uint64_t sample = hit ? 10000ULL : 0ULL;
    uint64_t cur = ewma_hit_bps_.load(std::memory_order_relaxed);
    // alpha = 1/16 EWMA in basis points [0..10000].
    uint64_t next = (cur * 15ULL + sample) / 16ULL;
    ewma_hit_bps_.store(next, std::memory_order_relaxed);
  }

  double current_prefetch_hit_ratio() const {
    return static_cast<double>(ewma_hit_bps_.load(std::memory_order_relaxed)) /
           10000.0;
  }

  // Zero-sleep foreground bandwidth accounting: advances virtual timeline only.
  void account_foreground(uint64_t bytes, uint64_t override_now_us = 0) {
    if (bytes == 0) return;
    fg_bytes_.fetch_add(bytes, std::memory_order_relaxed);
    const uint64_t bps = limit_bps_.load(std::memory_order_acquire);
    if (bps == 0) return;
    const uint64_t now = override_now_us > 0 ? override_now_us : now_us();
    const uint64_t cost_us = bytes_to_us(bytes, bps);
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t base = std::max(now, virtual_next_us_);
    // P58 (N-P1-03): Raise virtual debt window ceiling to 30s so low bandwidth
    // limits (<1 MiB/s) retain exact pacing precision without premature clamping.
    virtual_next_us_ = std::min<uint64_t>(base + cost_us, now + 30000000ULL);
  }

  // P46-10: Per-mount + global zero-sleep foreground bandwidth accounting.
  // Advances BOTH the global virtual timeline and the mount's own budget
  // timeline so foreground demand bursts properly pace subsequent background
  // prefetch and sequential fallback queries on that mount.
  void account_foreground_for_mount(uint64_t mount_id, uint64_t bytes,
                                    uint64_t override_now_us = 0) {
    if (bytes == 0) return;
    fg_bytes_.fetch_add(bytes, std::memory_order_relaxed);
    const uint64_t global_bps = limit_bps_.load(std::memory_order_acquire);
    const bool check_mounts =
        has_mount_budgets_.load(std::memory_order_acquire);
    if (global_bps == 0 && !check_mounts) return;
    const uint64_t now = override_now_us > 0 ? override_now_us : now_us();
    std::lock_guard<std::mutex> lk(mu_);
    if (global_bps > 0) {
      const uint64_t cost_us = bytes_to_us(bytes, global_bps);
      uint64_t base = std::max(now, virtual_next_us_);
      virtual_next_us_ = std::min<uint64_t>(base + cost_us, now + 30000000ULL);
    }
    if (check_mounts) {
      auto it = mount_budgets_.find(mount_id);
      if (it != mount_budgets_.end() && it->second.limit_bps > 0) {
        const uint64_t m_cost_us = bytes_to_us(bytes, it->second.limit_bps);
        uint64_t m_base = std::max(now, it->second.virtual_next_us);
        it->second.virtual_next_us =
            std::min<uint64_t>(m_base + m_cost_us, now + 30000000ULL);
      }
    }
  }

  void account_foreground_for_mount(const std::string &mount_id, uint64_t bytes,
                                    uint64_t override_now_us = 0) {
    account_foreground_for_mount(mount_id_from_key(mount_id), bytes,
                                 override_now_us);
  }

  // Computes cooperative delay in microseconds for a background prefetch chunk,
  // applying hit-ratio feedback (0.0..1.0) and advancing the virtual timeline.
  uint64_t throttle_background_delay_us(uint64_t bytes, double hit_ratio = 1.0,
                                        uint64_t override_now_us = 0) {
    return throttle_background_delay_us_impl(bytes, hit_ratio, override_now_us,
                                             /*record_sample=*/true);
  }

  uint64_t throttle_background_delay_us_impl(uint64_t bytes, double hit_ratio,
                                             uint64_t override_now_us,
                                             bool record_sample) {
    if (bytes == 0) return 0;
    bg_bytes_.fetch_add(bytes, std::memory_order_relaxed);
    const uint64_t bps = limit_bps_.load(std::memory_order_acquire);
    if (bps == 0) return 0;

    // Hit-ratio adaptive effective rate for background prefetch:
    //   >= 0.75 -> 100% of remaining bandwidth
    //   [0.25, 0.75) -> 60%
    //   < 0.25 -> 25% (aggressively yield when prefetch isn't paying off)
    double scale = 1.0;
    if (hit_ratio < 0.25) {
      scale = 0.25;
    } else if (hit_ratio < 0.75) {
      scale = 0.60;
    }
    uint64_t eff_bps = std::max<uint64_t>(
        1, static_cast<uint64_t>(static_cast<double>(bps) * scale));
    const uint64_t now = override_now_us > 0 ? override_now_us : now_us();
    const uint64_t cost_us = bytes_to_us(bytes, eff_bps);

    uint64_t delay = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (virtual_next_us_ > now) {
        delay = virtual_next_us_ - now;
      }
      virtual_next_us_ = std::max(now, virtual_next_us_) + cost_us;
      if (virtual_next_us_ > now + 30000000ULL) {
        virtual_next_us_ = now + 30000000ULL;
      }
    }
    if (delay > 0) {
      bg_throttled_ops_.fetch_add(1, std::memory_order_relaxed);
      bg_throttled_us_.fetch_add(delay, std::memory_order_relaxed);
    }
    // P35-5 / P38-5: Close the feedback loop into PrefetchConcurrencyLimiter
    // strictly once per transfer.
    if (record_sample) {
      (void)conc_limiter_.on_sample(delay, hit_ratio);
    }
    return delay;
  }

  void reset() {
    std::lock_guard<std::mutex> lk(mu_);
    virtual_next_us_ = 0;
    mount_budgets_.clear();
    has_mount_budgets_.store(false, std::memory_order_release);
    fg_bytes_.store(0, std::memory_order_relaxed);
    bg_bytes_.store(0, std::memory_order_relaxed);
    bg_throttled_ops_.store(0, std::memory_order_relaxed);
    bg_throttled_us_.store(0, std::memory_order_relaxed);
    ewma_hit_bps_.store(7500, std::memory_order_relaxed);
    prefetch_hits_.store(0, std::memory_order_relaxed);
    prefetch_misses_.store(0, std::memory_order_relaxed);
  }

  Stats stats() const {
    Stats s;
    s.limit_bps = limit_bps_.load(std::memory_order_acquire);
    s.fg_bytes = fg_bytes_.load(std::memory_order_relaxed);
    s.bg_bytes = bg_bytes_.load(std::memory_order_relaxed);
    s.bg_throttled_ops = bg_throttled_ops_.load(std::memory_order_relaxed);
    s.bg_throttled_us = bg_throttled_us_.load(std::memory_order_relaxed);
    s.prefetch_hit_ratio = current_prefetch_hit_ratio();
    s.prefetch_hits = prefetch_hits_.load(std::memory_order_relaxed);
    s.prefetch_misses = prefetch_misses_.load(std::memory_order_relaxed);
    return s;
  }

 private:
  static uint64_t now_us() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  static uint64_t bytes_to_us(uint64_t bytes, uint64_t bps) {
    if (bps == 0) return 0;
    // Use 128-bit arithmetic to avoid overflow on large chunks.
    unsigned __int128 num = static_cast<unsigned __int128>(bytes) * 1000000ULL;
    uint64_t us = static_cast<uint64_t>(num / bps);
    return std::max<uint64_t>(1, us);
  }

  struct MountBudget {
    uint64_t limit_bps = 0;
    uint64_t virtual_next_us = 0;
  };
  std::atomic<uint64_t> limit_bps_{0};
  std::atomic<bool> has_mount_budgets_{false};
  mutable std::mutex mu_;
  uint64_t virtual_next_us_ = 0;
  std::unordered_map<uint64_t, MountBudget> mount_budgets_;
  std::unordered_map<uint64_t, std::shared_ptr<PrefetchConcurrencyLimiter>>
      mount_conc_limiters_;
  std::atomic<uint64_t> fg_bytes_{0};
  std::atomic<uint64_t> bg_bytes_{0};
  std::atomic<uint64_t> bg_throttled_ops_{0};
  std::atomic<uint64_t> bg_throttled_us_{0};
  std::atomic<uint64_t> ewma_hit_bps_{7500};
  std::atomic<uint64_t> prefetch_hits_{0};
  std::atomic<uint64_t> prefetch_misses_{0};
  PrefetchConcurrencyLimiter conc_limiter_{16, 1};
};

}  // namespace OssFileSystem

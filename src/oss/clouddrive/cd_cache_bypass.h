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
#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string_view>

namespace OssFileSystem {
namespace clouddrive {

// Sliding-window progressive cache circuit breaker (inspired by ByteFuse
// DataCache::CacheBypass). Smoothly transitions between:
//   kNone    -> 100% traffic uses cache
//   kPartial -> deterministic hash-bucket probe ratio (default 25%) passes to
//               detect recovery while shielding the majority of foreground I/O
//   kAll     -> 100% bypassed until cooldown elapses, then drops to kPartial
class SlidingCacheBypass {
 public:
  enum class State : uint32_t {
    kNone = 0,
    kPartial = 1,
    kAll = 2,
  };

  struct Config {
    uint64_t window_ms = 5000;
    uint64_t cooldown_ms = 10000;
    uint64_t slow_threshold_us = 80000;  // 80 ms default
    uint32_t min_samples = 8;
    double fail_ratio_to_partial = 0.25;
    double fail_ratio_to_all = 0.60;
    double slow_ratio_to_partial = 0.50;
    uint32_t partial_probe_percent = 25;  // 25% traffic allowed in kPartial
  };

  explicit SlidingCacheBypass(const Config &cfg)
      : cfg_(cfg), window_start_ms_(now_ms()) {}
  SlidingCacheBypass() : SlidingCacheBypass(Config{}) {}

  bool should_bypass(std::string_view key, uint64_t now_override_ms = 0) {
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    // P55 (P2-03): Check manual admin TTL override first.
    if (manual_override_active_.load(std::memory_order_acquire)) {
      const uint64_t exp =
          manual_override_expire_ms_.load(std::memory_order_acquire);
      if (exp > 0 && now >= exp) {
        clear_override();
      } else {
        const State ov = manual_override_state_.load(std::memory_order_acquire);
        if (ov == State::kNone) return false;
        if (ov == State::kAll) {
          skips_.fetch_add(1, std::memory_order_relaxed);
          return true;
        }
        // kPartial override: fall through to hash bucket below.
        uint64_t h = 14695981039346656037ULL;
        for (unsigned char c : key) {
          h ^= c;
          h *= 1099511628211ULL;
        }
        if ((h % 100ULL) >= cfg_.partial_probe_percent) {
          skips_.fetch_add(1, std::memory_order_relaxed);
          return true;
        }
        return false;
      }
    }
    State st = state_.load(std::memory_order_acquire);
    if (st == State::kNone) return false;

    if (st == State::kAll) {
      std::lock_guard<std::mutex> lk(mu_);
      if (state_.load(std::memory_order_relaxed) == State::kAll &&
          now >= state_entered_ms_ + cfg_.cooldown_ms) {
        transition_locked(State::kPartial, now);
      }
      st = state_.load(std::memory_order_relaxed);
      if (st == State::kAll) {
        skips_.fetch_add(1, std::memory_order_relaxed);
        return true;
      }
    }

    // kPartial: deterministic FNV-1a bucket probe so recovery can be measured.
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : key) {
      h ^= c;
      h *= 1099511628211ULL;
    }
    const uint32_t bucket = static_cast<uint32_t>(
        (h ^ (probe_epoch_.load(std::memory_order_relaxed) * 2654435761ULL)) %
        100ULL);
    if (bucket >= cfg_.partial_probe_percent) {
      skips_.fetch_add(1, std::memory_order_relaxed);
      return true;
    }
    return false;
  }

  void record(bool ok, uint64_t latency_us, uint64_t now_override_ms = 0) {
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    if (now >= window_start_ms_ + cfg_.window_ms) {
      evaluate_locked(now);
      reset_window_locked(now);
    }
    win_total_++;
    if (!ok) win_fail_++;
    if (latency_us >= cfg_.slow_threshold_us) win_slow_++;
    if (win_total_ >= cfg_.min_samples) {
      evaluate_locked(now);
    }
  }

  bool suppress_prefetch() const {
    return state_.load(std::memory_order_acquire) != State::kNone;
  }

  State state() const {
    return state_.load(std::memory_order_acquire);
  }
  static const char *state_name(State s) {
    switch (s) {
      case State::kNone:
        return "none";
      case State::kPartial:
        return "partial";
      case State::kAll:
        return "all";
    }
    return "unknown";
  }
  uint64_t skips() const {
    return skips_.load(std::memory_order_relaxed);
  }
  uint64_t transitions() const {
    return transitions_.load(std::memory_order_relaxed);
  }

  // P55 (P2-03): Runtime UDS manual bypass override with optional TTL expiry.
  void force_override(State mode, uint64_t keep_sec = 0,
                      uint64_t now_override_ms = 0) {
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    const uint64_t exp = (keep_sec > 0) ? (now + keep_sec * 1000ULL) : 0ULL;
    manual_override_state_.store(mode, std::memory_order_release);
    manual_override_expire_ms_.store(exp, std::memory_order_release);
    manual_override_active_.store(true, std::memory_order_release);
  }

  void clear_override() {
    manual_override_active_.store(false, std::memory_order_release);
    manual_override_expire_ms_.store(0, std::memory_order_release);
  }

  bool is_override_active(uint64_t now_override_ms = 0) const {
    if (!manual_override_active_.load(std::memory_order_acquire)) return false;
    const uint64_t exp =
        manual_override_expire_ms_.load(std::memory_order_acquire);
    if (exp == 0) return true;
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    return now < exp;
  }

  State effective_state(uint64_t now_override_ms = 0) const {
    if (is_override_active(now_override_ms)) {
      return manual_override_state_.load(std::memory_order_acquire);
    }
    return state_.load(std::memory_order_acquire);
  }

  static SlidingCacheBypass &global_control() {
    static SlidingCacheBypass inst;
    return inst;
  }

 private:
  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  void reset_window_locked(uint64_t now) {
    window_start_ms_ = now;
    win_total_ = 0;
    win_fail_ = 0;
    win_slow_ = 0;
  }

  void transition_locked(State next, uint64_t now) {
    if (state_.load(std::memory_order_relaxed) == next) return;
    state_.store(next, std::memory_order_release);
    state_entered_ms_ = now;
    transitions_.fetch_add(1, std::memory_order_relaxed);
    probe_epoch_.fetch_add(1, std::memory_order_relaxed);
    reset_window_locked(now);
  }

  void evaluate_locked(uint64_t now) {
    if (win_total_ < cfg_.min_samples) return;
    const double fail_r =
        static_cast<double>(win_fail_) / static_cast<double>(win_total_);
    const double slow_r =
        static_cast<double>(win_slow_) / static_cast<double>(win_total_);
    const State cur = state_.load(std::memory_order_relaxed);

    if (fail_r >= cfg_.fail_ratio_to_all) {
      transition_locked(State::kAll, now);
    } else if (fail_r >= cfg_.fail_ratio_to_partial ||
               slow_r >= cfg_.slow_ratio_to_partial) {
      if (cur == State::kNone) {
        transition_locked(State::kPartial, now);
      } else if (cur == State::kPartial &&
                 fail_r >= cfg_.fail_ratio_to_all * 0.8) {
        transition_locked(State::kAll, now);
      }
    } else if (cur == State::kPartial &&
               fail_r < cfg_.fail_ratio_to_partial * 0.5 &&
               slow_r < cfg_.slow_ratio_to_partial * 0.5) {
      transition_locked(State::kNone, now);
    }
  }

  Config cfg_;
  std::mutex mu_;
  uint64_t window_start_ms_ = 0;
  uint64_t state_entered_ms_ = 0;
  uint64_t win_total_ = 0;
  uint64_t win_fail_ = 0;
  uint64_t win_slow_ = 0;

  std::atomic<State> state_{State::kNone};
  std::atomic<bool> manual_override_active_{false};
  std::atomic<State> manual_override_state_{State::kNone};
  std::atomic<uint64_t> manual_override_expire_ms_{0};
  std::atomic<uint64_t> skips_{0};
  std::atomic<uint64_t> transitions_{0};
  std::atomic<uint64_t> probe_epoch_{0};
};

// P30 (P1): 10-level read/write-split CacheBypass with background canary
// SAMPLING state (inspired by ByteFuse DataCache::CacheBypass):
//   - Level 0..10 bypasses 0%..100% of requests deterministically by key hash.
//   - Separate independent state machines for Read and Write lanes so slow
//     cache writes never degrade read hit rate (and vice versa).
//   - When fully bypassed (level == 10), enters `Mode::kSampling` after
//     cooldown so background canary probes test cache health OFF foreground P99!
class LayeredCacheBypass {
 public:
  enum class Lane : uint8_t {
    kRead = 0,
    kWrite = 1,
  };

  enum class Mode : uint8_t {
    kNormal = 0,
    kDegraded = 1,
    kBypassed = 2,
    kSampling = 3,
  };

  struct Config {
    uint64_t window_ms = 5000;
    uint64_t cooldown_ms = 10000;
    uint64_t slow_threshold_us = 80000;
    uint32_t min_samples = 8;
    double escalate_error_ratio = 0.20;
    double escalate_slow_ratio = 0.45;
    double recover_error_ratio = 0.05;
    double recover_slow_ratio = 0.15;
    uint32_t canary_required_successes = 3;
  };

  struct LaneSnapshot {
    Mode mode = Mode::kNormal;
    uint32_t level = 0;  // 0..10 (level * 10% bypassed)
    uint64_t skips = 0;
    uint64_t transitions = 0;
    uint64_t canary_probes = 0;
    uint64_t canary_successes = 0;
  };

  explicit LayeredCacheBypass(const Config &cfg) : cfg_(cfg) {
    uint64_t now = now_ms();
    lanes_[0].window_start_ms = now;
    lanes_[1].window_start_ms = now;
  }
  LayeredCacheBypass() : LayeredCacheBypass(Config{}) {}

  bool should_bypass(Lane lane, std::string_view key,
                     uint64_t now_override_ms = 0) {
    auto &l = lanes_[static_cast<size_t>(lane)];
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    uint32_t lvl = l.level.load(std::memory_order_acquire);
    if (lvl == 0) return false;

    if (lvl >= 10) {
      Mode m = l.mode.load(std::memory_order_acquire);
      if (m == Mode::kBypassed) {
        std::lock_guard<std::mutex> lk(l.mu);
        if (l.mode.load(std::memory_order_relaxed) == Mode::kBypassed &&
            now >= l.mode_entered_ms + cfg_.cooldown_ms) {
          l.mode.store(Mode::kSampling, std::memory_order_release);
          l.mode_entered_ms = now;
          l.canary_streak = 0;
          l.transitions.fetch_add(1, std::memory_order_relaxed);
        }
      }
      // Foreground traffic remains 100% bypassed during BOTH kBypassed and
      // kSampling so canary probing never pollutes foreground P99 latency.
      l.skips.fetch_add(1, std::memory_order_relaxed);
      return true;
    }

    // Level 1..9: deterministic FNV-1a bucket in [0, 100).
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : key) {
      h ^= c;
      h *= 1099511628211ULL;
    }
    const uint32_t bucket = static_cast<uint32_t>(
        (h ^ (l.epoch.load(std::memory_order_relaxed) * 2654435761ULL)) %
        100ULL);
    if (bucket < lvl * 10u) {
      l.skips.fetch_add(1, std::memory_order_relaxed);
      return true;
    }
    return false;
  }

  void record(Lane lane, bool ok, uint64_t latency_us,
              uint64_t now_override_ms = 0) {
    auto &l = lanes_[static_cast<size_t>(lane)];
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    std::lock_guard<std::mutex> lk(l.mu);
    if (now >= l.window_start_ms + cfg_.window_ms) {
      evaluate_locked(l, now);
      reset_window_locked(l, now);
    }
    l.win_total++;
    if (!ok) l.win_fail++;
    if (latency_us >= cfg_.slow_threshold_us) l.win_slow++;
    if (l.win_total >= cfg_.min_samples) {
      evaluate_locked(l, now);
      reset_window_locked(l, now);
    }
  }

  // Returns true when background canary thread should execute a lightweight
  // health probe for `lane`.
  bool should_run_canary(Lane lane, uint64_t now_override_ms = 0) {
    auto &l = lanes_[static_cast<size_t>(lane)];
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    Mode m = l.mode.load(std::memory_order_acquire);
    if (m == Mode::kSampling) return true;
    if (m == Mode::kBypassed) {
      std::lock_guard<std::mutex> lk(l.mu);
      if (l.mode.load(std::memory_order_relaxed) == Mode::kBypassed &&
          now >= l.mode_entered_ms + cfg_.cooldown_ms) {
        l.mode.store(Mode::kSampling, std::memory_order_release);
        l.mode_entered_ms = now;
        l.canary_streak = 0;
        l.transitions.fetch_add(1, std::memory_order_relaxed);
        return true;
      }
    }
    return false;
  }

  // Records the outcome of a background canary probe. After
  // `canary_required_successes` consecutive fast/healthy probes, drops bypass
  // level from 10 to 5 (`kDegraded`) to gradually re-admit traffic. A failed
  // or slow probe returns immediately to `kBypassed` for another cooldown.
  void record_canary_result(Lane lane, bool ok, uint64_t latency_us,
                            uint64_t now_override_ms = 0) {
    auto &l = lanes_[static_cast<size_t>(lane)];
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    std::lock_guard<std::mutex> lk(l.mu);
    l.canary_probes.fetch_add(1, std::memory_order_relaxed);
    if (l.mode.load(std::memory_order_relaxed) != Mode::kSampling) return;
    if (ok && latency_us < cfg_.slow_threshold_us) {
      l.canary_successes.fetch_add(1, std::memory_order_relaxed);
      l.canary_streak++;
      if (l.canary_streak >= cfg_.canary_required_successes) {
        set_level_locked(l, 5, Mode::kDegraded, now);
        l.canary_streak = 0;
      }
    } else {
      l.canary_streak = 0;
      set_level_locked(l, 10, Mode::kBypassed, now);
    }
  }

  LaneSnapshot snapshot(Lane lane) const {
    const auto &l = lanes_[static_cast<size_t>(lane)];
    return LaneSnapshot{
        l.mode.load(std::memory_order_acquire),
        l.level.load(std::memory_order_acquire),
        l.skips.load(std::memory_order_relaxed),
        l.transitions.load(std::memory_order_relaxed),
        l.canary_probes.load(std::memory_order_relaxed),
        l.canary_successes.load(std::memory_order_relaxed),
    };
  }

 private:
  struct LaneState {
    std::mutex mu;
    uint64_t window_start_ms = 0;
    uint64_t mode_entered_ms = 0;
    uint64_t win_total = 0;
    uint64_t win_fail = 0;
    uint64_t win_slow = 0;
    uint32_t canary_streak = 0;
    std::atomic<Mode> mode{Mode::kNormal};
    std::atomic<uint32_t> level{0};
    std::atomic<uint64_t> skips{0};
    std::atomic<uint64_t> transitions{0};
    std::atomic<uint64_t> epoch{0};
    std::atomic<uint64_t> canary_probes{0};
    std::atomic<uint64_t> canary_successes{0};
  };

  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  static void reset_window_locked(LaneState &l, uint64_t now) {
    l.window_start_ms = now;
    l.win_total = 0;
    l.win_fail = 0;
    l.win_slow = 0;
  }

  static void set_level_locked(LaneState &l, uint32_t next_lvl, Mode next_mode,
                               uint64_t now) {
    const uint32_t prev_lvl = l.level.load(std::memory_order_relaxed);
    const Mode prev_mode = l.mode.load(std::memory_order_relaxed);
    if (prev_lvl == next_lvl && prev_mode == next_mode) return;
    l.level.store(next_lvl, std::memory_order_release);
    l.mode.store(next_mode, std::memory_order_release);
    l.mode_entered_ms = now;
    l.transitions.fetch_add(1, std::memory_order_relaxed);
    l.epoch.fetch_add(1, std::memory_order_relaxed);
  }

  void evaluate_locked(LaneState &l, uint64_t now) {
    if (l.win_total < cfg_.min_samples) return;
    const double fail_r =
        static_cast<double>(l.win_fail) / static_cast<double>(l.win_total);
    const double slow_r =
        static_cast<double>(l.win_slow) / static_cast<double>(l.win_total);
    const uint32_t cur = l.level.load(std::memory_order_relaxed);
    if (fail_r >= cfg_.escalate_error_ratio ||
        slow_r >= cfg_.escalate_slow_ratio) {
      uint32_t step = (fail_r >= cfg_.escalate_error_ratio * 2.5) ? 3u : 1u;
      uint32_t nxt = std::min<uint32_t>(10u, cur + step);
      set_level_locked(l, nxt, (nxt >= 10u) ? Mode::kBypassed : Mode::kDegraded,
                       now);
    } else if (cur > 0 && cur < 10u && fail_r <= cfg_.recover_error_ratio &&
               slow_r <= cfg_.recover_slow_ratio) {
      uint32_t nxt = cur - 1u;
      set_level_locked(l, nxt, (nxt == 0u) ? Mode::kNormal : Mode::kDegraded,
                       now);
    }
  }

  Config cfg_;
  LaneState lanes_[2];
};

}  // namespace clouddrive
}  // namespace OssFileSystem

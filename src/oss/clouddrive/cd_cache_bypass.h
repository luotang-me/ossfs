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
  std::atomic<uint64_t> skips_{0};
  std::atomic<uint64_t> transitions_{0};
  std::atomic<uint64_t> probe_epoch_{0};
};

}  // namespace clouddrive
}  // namespace OssFileSystem

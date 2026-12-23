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
    // Cap virtual debt window at 2s so bursty foreground reads never stall bg
    // indefinitely after foreground traffic stops.
    virtual_next_us_ = std::min<uint64_t>(base + cost_us, now + 2000000ULL);
  }

  // Computes cooperative delay in microseconds for a background prefetch chunk,
  // applying hit-ratio feedback (0.0..1.0) and advancing the virtual timeline.
  uint64_t throttle_background_delay_us(uint64_t bytes, double hit_ratio = 1.0,
                                        uint64_t override_now_us = 0) {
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
      if (virtual_next_us_ > now + 2000000ULL) {
        virtual_next_us_ = now + 2000000ULL;
      }
    }
    if (delay > 0) {
      bg_throttled_ops_.fetch_add(1, std::memory_order_relaxed);
      bg_throttled_us_.fetch_add(delay, std::memory_order_relaxed);
    }
    return delay;
  }

  void reset() {
    std::lock_guard<std::mutex> lk(mu_);
    virtual_next_us_ = 0;
    fg_bytes_.store(0, std::memory_order_relaxed);
    bg_bytes_.store(0, std::memory_order_relaxed);
    bg_throttled_ops_.store(0, std::memory_order_relaxed);
    bg_throttled_us_.store(0, std::memory_order_relaxed);
  }

  Stats stats() const {
    Stats s;
    s.limit_bps = limit_bps_.load(std::memory_order_acquire);
    s.fg_bytes = fg_bytes_.load(std::memory_order_relaxed);
    s.bg_bytes = bg_bytes_.load(std::memory_order_relaxed);
    s.bg_throttled_ops = bg_throttled_ops_.load(std::memory_order_relaxed);
    s.bg_throttled_us = bg_throttled_us_.load(std::memory_order_relaxed);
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

  std::atomic<uint64_t> limit_bps_{0};
  std::mutex mu_;
  uint64_t virtual_next_us_ = 0;
  std::atomic<uint64_t> fg_bytes_{0};
  std::atomic<uint64_t> bg_bytes_{0};
  std::atomic<uint64_t> bg_throttled_ops_{0};
  std::atomic<uint64_t> bg_throttled_us_{0};
};

}  // namespace OssFileSystem

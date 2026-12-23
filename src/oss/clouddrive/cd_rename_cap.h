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
#include <string>
#include <unordered_map>

namespace OssFileSystem {
namespace clouddrive {

// Per-bucket native-rename capability cache with exponential backoff and
// single-flight revalidation (inspired by TosFuse RenameCapabilityCache).
// Prevents repeated 403/501/405 native-rename probes against S3/RustFS buckets
// that require CopyObject + DeleteObject fallback.
class RenameCapabilityCache {
 public:
  enum class Decision {
    kTryNative,
    kFallbackCopyDelete,
  };

  struct Config {
    uint64_t unsupported_ttl_ms = 10ULL * 60 * 1000;  // 10 min
    uint64_t denied_initial_backoff_ms = 1000;        // 1 s
    uint64_t denied_max_backoff_ms = 3600ULL * 1000;  // 1 h
  };

  explicit RenameCapabilityCache(const Config &cfg) : cfg_(cfg) {}
  RenameCapabilityCache() : RenameCapabilityCache(Config{}) {}

  // Decides whether caller should attempt native rename or jump straight to
  // Copy+Delete fallback. Sets *is_probe_out = true if this caller holds the
  // single-flight revalidation slot (must call record_* afterwards).
  Decision decide(const std::string &bucket, bool *is_probe_out,
                  uint64_t now_override_ms = 0) {
    if (is_probe_out) *is_probe_out = false;
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = buckets_.find(bucket);
    if (it == buckets_.end()) {
      auto &e = buckets_[bucket];
      e.revalidation_in_flight = true;
      if (is_probe_out) *is_probe_out = true;
      return Decision::kTryNative;
    }
    auto &e = it->second;
    if (e.state == State::kSupported) {
      return Decision::kTryNative;
    }
    if (now < e.retry_after_ms) {
      skipped_probes_.fetch_add(1, std::memory_order_relaxed);
      return Decision::kFallbackCopyDelete;
    }
    // Backoff/TTL expired: admit exactly ONE single-flight revalidation probe.
    if (e.revalidation_in_flight) {
      skipped_probes_.fetch_add(1, std::memory_order_relaxed);
      return Decision::kFallbackCopyDelete;
    }
    e.revalidation_in_flight = true;
    if (is_probe_out) *is_probe_out = true;
    return Decision::kTryNative;
  }

  void record_supported(const std::string &bucket) {
    std::lock_guard<std::mutex> lk(mu_);
    auto &e = buckets_[bucket];
    e.state = State::kSupported;
    e.retry_after_ms = 0;
    e.denied_streak = 0;
    e.revalidation_in_flight = false;
  }

  void record_unsupported(const std::string &bucket,
                          uint64_t now_override_ms = 0) {
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto &e = buckets_[bucket];
    e.state = State::kUnsupported;
    e.retry_after_ms = now + cfg_.unsupported_ttl_ms;
    e.denied_streak = 0;
    e.revalidation_in_flight = false;
  }

  void record_denied(const std::string &bucket, uint64_t now_override_ms = 0) {
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto &e = buckets_[bucket];
    e.state = State::kDeniedBackoff;
    uint32_t shift = std::min<uint32_t>(e.denied_streak, 20U);
    uint64_t delay = std::min<uint64_t>(cfg_.denied_initial_backoff_ms << shift,
                                        cfg_.denied_max_backoff_ms);
    e.denied_streak = std::min<uint32_t>(e.denied_streak + 1, 20U);
    e.retry_after_ms = now + delay;
    e.revalidation_in_flight = false;
  }

  void release_probe_without_update(const std::string &bucket) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = buckets_.find(bucket);
    if (it != buckets_.end()) {
      it->second.revalidation_in_flight = false;
    }
  }

  // P23 (P0-7): Cancels cached denied/fallback backoff when a fallback
  // Copy+Delete also fails with 403, preventing transient policy glitches from
  // permanently suppressing native rename.
  void cancel_revalidation(const std::string &bucket) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = buckets_.find(bucket);
    if (it != buckets_.end()) {
      it->second.state = State::kUnknown;
      it->second.retry_after_ms = 0;
      it->second.denied_streak = 0;
      it->second.revalidation_in_flight = false;
    }
  }

  // P23 (P0-7, TosFuse HiddenCopyFrozen): 1-hour circuit breaker for hidden
  // namespace CopyObject 403 denials so repeated overwrite-retain attempts
  // fail fast without hammering S3.
  bool is_hidden_copy_frozen(const std::string &bucket,
                             uint64_t now_override_ms = 0) const {
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = hidden_copy_frozen_until_.find(bucket);
    return it != hidden_copy_frozen_until_.end() && now < it->second;
  }

  void record_hidden_copy_denied(const std::string &bucket,
                                 uint64_t now_override_ms = 0,
                                 uint64_t freeze_ms = 3600ULL * 1000) {
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    hidden_copy_frozen_until_[bucket] = now + freeze_ms;
  }

  uint64_t skipped_probes() const {
    return skipped_probes_.load(std::memory_order_relaxed);
  }

 private:
  enum class State { kUnknown, kSupported, kUnsupported, kDeniedBackoff };
  struct Entry {
    State state = State::kUnknown;
    uint64_t retry_after_ms = 0;
    uint32_t denied_streak = 0;
    bool revalidation_in_flight = false;
  };

  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  Config cfg_;
  mutable std::mutex mu_;
  std::unordered_map<std::string, Entry> buckets_;
  std::unordered_map<std::string, uint64_t> hidden_copy_frozen_until_;
  std::atomic<uint64_t> skipped_probes_{0};
};

}  // namespace clouddrive
}  // namespace OssFileSystem

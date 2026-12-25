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

  enum class HiddenCopyOp {
    kSingle = 0,
    kMultipart = 1,
  };

  // P29 (NEW-P0-12): RAII guard ensuring a single-flight probe slot is always
  // released on early return/exception without disturbing a newer generation.
  class ProbeGuard {
   public:
    ProbeGuard() = default;
    ProbeGuard(RenameCapabilityCache *cache, std::string bucket, uint64_t gen)
        : cache_(cache), bucket_(std::move(bucket)), gen_(gen) {}
    ~ProbeGuard() { release(); }
    ProbeGuard(ProbeGuard &&o) noexcept
        : cache_(o.cache_), bucket_(std::move(o.bucket_)), gen_(o.gen_) {
      o.cache_ = nullptr;
      o.gen_ = 0;
    }
    ProbeGuard &operator=(ProbeGuard &&o) noexcept {
      if (this != &o) {
        release();
        cache_ = o.cache_;
        bucket_ = std::move(o.bucket_);
        gen_ = o.gen_;
        o.cache_ = nullptr;
        o.gen_ = 0;
      }
      return *this;
    }
    ProbeGuard(const ProbeGuard &) = delete;
    ProbeGuard &operator=(const ProbeGuard &) = delete;

    void disarm() { cache_ = nullptr; }
    uint64_t generation() const { return gen_; }
    void release() {
      if (cache_ && gen_ != 0) {
        cache_->release_probe_without_update(bucket_, gen_);
      }
      cache_ = nullptr;
    }

   private:
    RenameCapabilityCache *cache_ = nullptr;
    std::string bucket_;
    uint64_t gen_ = 0;
  };

  // Decides whether caller should attempt native rename or jump straight to
  // Copy+Delete fallback. Sets *is_probe_out = true if this caller holds the
  // single-flight revalidation slot (must call record_* afterwards).
  // P49 (P0-A25, TosFuse tos_handler.cc:94-97): On cold cache (`kUnknown`),
  // never block concurrent initial renames behind `revalidation_in_flight`
  // (which caused a false Copy+Delete storm on buckets supporting native
  // rename!). `revalidation_in_flight` is strictly reserved for expired
  // `kUnsupported`/`kDeniedBackoff` single-flight revalidation.
  Decision decide(const std::string &bucket, bool *is_probe_out,
                  uint64_t now_override_ms = 0,
                  uint64_t *probe_gen_out = nullptr,
                  bool allow_denied_backoff = true) {
    if (is_probe_out) *is_probe_out = false;
    if (probe_gen_out) *probe_gen_out = 0;
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = buckets_.find(bucket);
    if (it == buckets_.end()) {
      if (!allow_denied_backoff) {
        return Decision::kTryNative;
      }
      auto &e = buckets_[bucket];
      e.state = State::kUnknown;
      e.revalidation_in_flight = false;
      e.probe_generation++;
      if (is_probe_out) *is_probe_out = true;
      if (probe_gen_out) *probe_gen_out = e.probe_generation;
      return Decision::kTryNative;
    }
    auto &e = it->second;
    if (e.state == State::kSupported) {
      return Decision::kTryNative;
    }
    if (e.state == State::kDeniedBackoff && !allow_denied_backoff) {
      // Hidden/rollback moves must not inherit or poison AccessDenied backoff.
      return Decision::kTryNative;
    }
    if (e.state == State::kUnknown) {
      if (!allow_denied_backoff) {
        return Decision::kTryNative;
      }
      // Cold bucket whose first probe hasn't settled yet: allow concurrent
      // callers to try native rename with the SAME probe_generation so they
      // cannot double-extend denied_streak on settlement.
      if (e.probe_generation == 0) e.probe_generation = 1;
      if (is_probe_out) *is_probe_out = true;
      if (probe_gen_out) *probe_gen_out = e.probe_generation;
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
    if (!allow_denied_backoff) {
      // Expired kUnsupported for hidden move: allow trying native without
      // mutating revalidation_in_flight/denied_streak.
      return Decision::kTryNative;
    }
    e.revalidation_in_flight = true;
    e.probe_generation++;
    if (is_probe_out) *is_probe_out = true;
    if (probe_gen_out) *probe_gen_out = e.probe_generation;
    return Decision::kTryNative;
  }

  void record_supported(const std::string &bucket, uint64_t expected_gen = 0) {
    std::lock_guard<std::mutex> lk(mu_);
    auto &e = buckets_[bucket];
    if (expected_gen != 0 && e.probe_generation != expected_gen) return;
    e.state = State::kSupported;
    e.retry_after_ms = 0;
    e.denied_streak = 0;
    e.revalidation_in_flight = false;
    e.probe_generation++;
  }

  void record_unsupported(const std::string &bucket,
                          uint64_t now_override_ms = 0,
                          uint64_t expected_gen = 0) {
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto &e = buckets_[bucket];
    if (expected_gen != 0 && e.probe_generation != expected_gen) return;
    e.state = State::kUnsupported;
    e.retry_after_ms = now + cfg_.unsupported_ttl_ms;
    e.denied_streak = 0;
    e.revalidation_in_flight = false;
    e.probe_generation++;
  }

  void record_denied(const std::string &bucket, uint64_t now_override_ms = 0,
                     uint64_t expected_gen = 0) {
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto &e = buckets_[bucket];
    if (expected_gen != 0 && e.probe_generation != expected_gen) return;
    e.state = State::kDeniedBackoff;
    uint32_t shift = std::min<uint32_t>(e.denied_streak, 20U);
    uint64_t delay = std::min<uint64_t>(cfg_.denied_initial_backoff_ms << shift,
                                        cfg_.denied_max_backoff_ms);
    e.denied_streak = std::min<uint32_t>(e.denied_streak + 1, 20U);
    e.retry_after_ms = now + delay;
    e.revalidation_in_flight = false;
    e.probe_generation++;
  }

  void release_probe_without_update(const std::string &bucket,
                                    uint64_t expected_gen = 0) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = buckets_.find(bucket);
    if (it != buckets_.end()) {
      if (expected_gen != 0 && it->second.probe_generation != expected_gen) {
        return;
      }
      it->second.revalidation_in_flight = false;
    }
  }

  // P23 (P0-7) + P29 (NEW-P0-12): Cancels cached denied/fallback backoff when
  // a fallback Copy+Delete also fails with 403, WITHOUT clearing a concurrently
  // running new revalidation probe (`revalidation_in_flight`).
  void cancel_revalidation(const std::string &bucket) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = buckets_.find(bucket);
    if (it != buckets_.end()) {
      if (it->second.revalidation_in_flight) return;
      it->second.state = State::kUnknown;
      it->second.retry_after_ms = 0;
      it->second.denied_streak = 0;
    }
  }

  // P23 (P0-7) + P29 (NEW-P0-12): 1-hour circuit breaker for hidden namespace
  // CopyObject 403 denials, split cleanly between single-shot CopyObject and
  // multipart UploadPartCopy, and NEVER extending an active freeze window.
  bool is_hidden_copy_frozen(const std::string &bucket,
                             uint64_t now_override_ms = 0,
                             HiddenCopyOp op = HiddenCopyOp::kSingle) const {
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    const auto &tbl = (op == HiddenCopyOp::kMultipart)
                          ? hidden_multipart_copy_frozen_until_
                          : hidden_copy_frozen_until_;
    auto it = tbl.find(bucket);
    return it != tbl.end() && now < it->second;
  }

  void record_hidden_copy_denied(const std::string &bucket,
                                 uint64_t now_override_ms = 0,
                                 uint64_t freeze_ms = 3600ULL * 1000,
                                 HiddenCopyOp op = HiddenCopyOp::kSingle) {
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto &tbl = (op == HiddenCopyOp::kMultipart)
                    ? hidden_multipart_copy_frozen_until_
                    : hidden_copy_frozen_until_;
    auto it = tbl.find(bucket);
    // Do NOT extend an already-active freeze window!
    if (it != tbl.end() && now < it->second) return;
    tbl[bucket] = now + freeze_ms;
  }

  uint64_t skipped_probes() const {
    return skipped_probes_.load(std::memory_order_relaxed);
  }

  bool is_unsupported(const std::string &bucket,
                      uint64_t now_override_ms = 0) const {
    const uint64_t now = now_override_ms ? now_override_ms : now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = buckets_.find(bucket);
    return it != buckets_.end() && it->second.state == State::kUnsupported &&
           now < it->second.retry_after_ms;
  }

 private:
  enum class State { kUnknown, kSupported, kUnsupported, kDeniedBackoff };
  struct Entry {
    State state = State::kUnknown;
    uint64_t retry_after_ms = 0;
    uint32_t denied_streak = 0;
    bool revalidation_in_flight = false;
    uint64_t probe_generation = 0;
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
  std::unordered_map<std::string, uint64_t> hidden_multipart_copy_frozen_until_;
  std::atomic<uint64_t> skipped_probes_{0};
};

}  // namespace clouddrive
}  // namespace OssFileSystem

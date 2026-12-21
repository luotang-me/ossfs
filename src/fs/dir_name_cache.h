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
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace OssFileSystem {

// Per-directory CompleteNameSet cache (inspired by ByteFuse DirectoryNameCache):
// Tracks the complete set of child entry names in a directory with monotonic
// (generation, revision) versioning and a steady-clock TTL:
//   - Newly mkdir()'d directories immediately call mark_empty(ttl_ms),
//     eliminating 404 HEAD storms during mkdir + batch file creation.
//   - Full readdir() scans use ReaddirGuard to capture (start_gen, start_rev)
//     and atomically publish the complete name set only if no concurrent
//     mutation raced during listing.
//   - lookup() queries return kDefinitelyAbsent + remaining TTL so FUSE replies
//     ENOENT with ZERO remote HEAD and clamps negative entry_timeout to the
//     remaining cache TTL.
class DirectoryNameCache {
 public:
  static constexpr size_t kMaxTrackedNames = 65536;

  enum class QueryResult : uint8_t {
    kUnknown = 0,
    kPresent = 1,
    kDefinitelyAbsent = 2,
  };

  struct StateSnapshot {
    bool complete = false;
    uint64_t generation = 0;
    uint64_t revision = 0;
    size_t entry_count = 0;
    uint64_t remaining_ms = 0;
  };

  class ReaddirGuard {
   public:
    explicit ReaddirGuard(DirectoryNameCache *cache) : cache_(cache) {
      if (cache_) {
        std::lock_guard<std::mutex> lk(cache_->mu_);
        start_gen_ = cache_->generation_;
        start_rev_ = cache_->revision_;
        active_ = true;
      }
    }

    bool add_entry(std::string_view name) {
      if (!active_ || overflowed_) return false;
      if (collected_.size() >= kMaxTrackedNames) {
        overflowed_ = true;
        collected_.clear();
        return false;
      }
      collected_.emplace(name);
      return true;
    }

    // Publishes the collected complete name set if and only if no concurrent
    // mutation or invalidation changed (generation, revision) during the scan.
    bool commit(uint64_t ttl_ms) {
      if (!active_ || !cache_ || overflowed_ || ttl_ms == 0) {
        active_ = false;
        return false;
      }
      bool committed = false;
      {
        std::lock_guard<std::mutex> lk(cache_->mu_);
        if (cache_->generation_ == start_gen_ &&
            cache_->revision_ == start_rev_) {
          cache_->names_ = std::move(collected_);
          cache_->complete_ = true;
          cache_->generation_++;
          cache_->revision_++;
          cache_->expire_ms_ = now_ms() + ttl_ms;
          committed = true;
        }
      }
      active_ = false;
      return committed;
    }

    void abort() {
      active_ = false;
      collected_.clear();
    }

    bool is_overflowed() const { return overflowed_; }

   private:
    DirectoryNameCache *cache_ = nullptr;
    uint64_t start_gen_ = 0;
    uint64_t start_rev_ = 0;
    bool active_ = false;
    bool overflowed_ = false;
    std::unordered_set<std::string> collected_;
  };

  // Marks a freshly created directory (mkdir) as known-empty for `ttl_ms`.
  void mark_empty(uint64_t ttl_ms) {
    if (ttl_ms == 0) return;
    std::lock_guard<std::mutex> lk(mu_);
    names_.clear();
    complete_ = true;
    generation_++;
    revision_++;
    expire_ms_ = now_ms() + ttl_ms;
  }

  // Records a newly added child name (create / mkdir / symlink / rename-in /
  // lookup hit). Maintains completeness if already complete and within cap.
  void record_add(std::string_view name) {
    if (name.empty()) return;
    std::lock_guard<std::mutex> lk(mu_);
    revision_++;
    if (!complete_) return;
    if (names_.size() >= kMaxTrackedNames) {
      complete_ = false;
      names_.clear();
      generation_++;
      return;
    }
    names_.emplace(name);
  }

  // Records a removed child name (unlink / rmdir / rename-out).
  void record_remove(std::string_view name) {
    if (name.empty()) return;
    std::lock_guard<std::mutex> lk(mu_);
    revision_++;
    if (!complete_) return;
    names_.erase(std::string(name));
  }

  // Invalidates completeness immediately (e.g. external event or cache drop).
  void invalidate() {
    std::lock_guard<std::mutex> lk(mu_);
    complete_ = false;
    names_.clear();
    generation_++;
    revision_++;
    expire_ms_ = 0;
  }

  QueryResult query(std::string_view name,
                    uint64_t *remaining_ms_out = nullptr) const {
    if (remaining_ms_out) *remaining_ms_out = 0;
    const uint64_t now = now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    if (!complete_ || now >= expire_ms_) {
      return QueryResult::kUnknown;
    }
    const uint64_t rem = expire_ms_ - now;
    if (remaining_ms_out) *remaining_ms_out = rem;
    if (names_.find(std::string(name)) != names_.end()) {
      return QueryResult::kPresent;
    }
    return QueryResult::kDefinitelyAbsent;
  }

  StateSnapshot snapshot() const {
    StateSnapshot s;
    const uint64_t now = now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    s.generation = generation_;
    s.revision = revision_;
    s.complete = complete_ && (now < expire_ms_);
    s.entry_count = names_.size();
    s.remaining_ms = s.complete ? (expire_ms_ - now) : 0;
    return s;
  }

 private:
  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  mutable std::mutex mu_;
  bool complete_ = false;
  uint64_t generation_ = 0;
  uint64_t revision_ = 0;
  uint64_t expire_ms_ = 0;
  std::unordered_set<std::string> names_;
};

}  // namespace OssFileSystem

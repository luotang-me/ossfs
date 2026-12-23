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
#include <list>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace OssFileSystem {

class DirectoryNameCache;

// P18 (P1-5): Mount-wide LRU budget controller enforcing global `max_dirs` and
// `max_names` across all DirectoryNameCache instances (lock order: budget_mu_
// -> cache->mu_; cache methods NEVER hold cache->mu_ when notifying budget).
class DirectoryNameCacheBudget {
 public:
  static constexpr size_t kDefaultMaxDirs = 8192;
  static constexpr size_t kDefaultMaxNames = 500000;

  struct Stats {
    size_t tracked_dirs = 0;
    size_t total_names = 0;
    size_t max_dirs = 0;
    size_t max_names = 0;
    uint64_t lru_evictions = 0;
    uint64_t positive_conflicts = 0;
  };

  explicit DirectoryNameCacheBudget(size_t max_dirs = kDefaultMaxDirs,
                                    size_t max_names = kDefaultMaxNames)
      : max_dirs_(max_dirs > 0 ? max_dirs : 1),
        max_names_(max_names > 0 ? max_names : 1) {}

  void configure(size_t max_dirs, size_t max_names) {
    std::lock_guard<std::mutex> lk(mu_);
    max_dirs_ = max_dirs > 0 ? max_dirs : 1;
    max_names_ = max_names > 0 ? max_names : 1;
  }

  void on_cache_updated(DirectoryNameCache *cache, size_t new_name_count,
                        bool active);
  void unregister(DirectoryNameCache *cache);
  void record_positive_conflict_stat() {
    positive_conflicts_.fetch_add(1, std::memory_order_relaxed);
  }

  Stats stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    Stats s;
    s.tracked_dirs = lru_.size();
    s.total_names = total_names_;
    s.max_dirs = max_dirs_;
    s.max_names = max_names_;
    s.lru_evictions = lru_evictions_.load(std::memory_order_relaxed);
    s.positive_conflicts = positive_conflicts_.load(std::memory_order_relaxed);
    return s;
  }

 private:
  struct Node {
    DirectoryNameCache *cache = nullptr;
    size_t names = 0;
  };
  mutable std::mutex mu_;
  size_t max_dirs_;
  size_t max_names_;
  size_t total_names_ = 0;
  std::list<Node> lru_;
  std::unordered_map<DirectoryNameCache *, std::list<Node>::iterator> index_;
  std::atomic<uint64_t> lru_evictions_{0};
  std::atomic<uint64_t> positive_conflicts_{0};
};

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

  DirectoryNameCache() = default;
  ~DirectoryNameCache() {
    if (budget_) budget_->unregister(this);
  }
  DirectoryNameCache(const DirectoryNameCache &) = delete;
  DirectoryNameCache &operator=(const DirectoryNameCache &) = delete;

  void attach_budget(DirectoryNameCacheBudget *budget) {
    if (budget_ == budget) return;
    if (budget_) budget_->unregister(this);
    budget_ = budget;
  }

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
      size_t new_cnt = 0;
      {
        std::lock_guard<std::mutex> lk(cache_->mu_);
        if (cache_->generation_ == start_gen_ &&
            cache_->revision_ == start_rev_) {
          cache_->names_ = std::move(collected_);
          cache_->complete_ = true;
          cache_->generation_++;
          cache_->revision_++;
          cache_->expire_ms_ = now_ms() + ttl_ms;
          new_cnt = cache_->names_.size();
          committed = true;
        }
      }
      if (committed && cache_->budget_) {
        cache_->budget_->on_cache_updated(cache_, new_cnt, /*active=*/true);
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
    {
      std::lock_guard<std::mutex> lk(mu_);
      names_.clear();
      complete_ = true;
      generation_++;
      revision_++;
      expire_ms_ = now_ms() + ttl_ms;
    }
    if (budget_) budget_->on_cache_updated(this, 0, /*active=*/true);
  }

  // Records a newly added child name (create / mkdir / symlink / rename-in /
  // lookup hit). Maintains completeness if already complete and within cap.
  void record_add(std::string_view name) {
    if (name.empty()) return;
    bool notify = false;
    bool active = false;
    size_t cnt = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      revision_++;
      if (!complete_) return;
      if (names_.size() >= kMaxTrackedNames) {
        complete_ = false;
        names_.clear();
        generation_++;
        notify = true;
        active = false;
        cnt = 0;
      } else {
        names_.emplace(name);
        notify = true;
        active = true;
        cnt = names_.size();
      }
    }
    if (notify && budget_) budget_->on_cache_updated(this, cnt, active);
  }

  // Records a removed child name (unlink / rmdir / rename-out).
  void record_remove(std::string_view name) {
    if (name.empty()) return;
    bool notify = false;
    size_t cnt = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      revision_++;
      if (!complete_) return;
      if (names_.erase(std::string(name)) > 0) {
        notify = true;
        cnt = names_.size();
      }
    }
    if (notify && budget_) budget_->on_cache_updated(this, cnt, /*active=*/true);
  }

  // P18 (P1-5): Positive-conflict eviction — when cache reported kPresent for
  // `name` yet remote stat returned -ENOENT, immediately invalidate the entire
  // directory snapshot so stale negative caching is prevented.
  void record_positive_conflict(std::string_view /*name*/) {
    invalidate();
    positive_conflicts_.fetch_add(1, std::memory_order_relaxed);
    if (budget_) budget_->record_positive_conflict_stat();
  }

  // Invalidates completeness immediately (e.g. external event or cache drop).
  void invalidate() {
    {
      std::lock_guard<std::mutex> lk(mu_);
      complete_ = false;
      names_.clear();
      generation_++;
      revision_++;
      expire_ms_ = 0;
    }
    if (budget_) budget_->on_cache_updated(this, 0, /*active=*/false);
  }

  // Invoked exclusively by DirectoryNameCacheBudget under budget_mu_ during LRU
  // eviction (never calls back into budget_).
  void invalidate_from_budget() {
    std::lock_guard<std::mutex> lk(mu_);
    complete_ = false;
    names_.clear();
    generation_++;
    revision_++;
    expire_ms_ = 0;
  }

  uint64_t positive_conflicts() const {
    return positive_conflicts_.load(std::memory_order_relaxed);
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
  DirectoryNameCacheBudget *budget_ = nullptr;
  std::atomic<uint64_t> positive_conflicts_{0};
};

inline void DirectoryNameCacheBudget::on_cache_updated(
    DirectoryNameCache *cache, size_t new_name_count, bool active) {
  if (!cache) return;
  std::lock_guard<std::mutex> lk(mu_);
  auto it = index_.find(cache);
  if (!active) {
    if (it != index_.end()) {
      total_names_ -= it->second->names;
      lru_.erase(it->second);
      index_.erase(it);
    }
    return;
  }
  if (it != index_.end()) {
    total_names_ -= it->second->names;
    it->second->names = new_name_count;
    total_names_ += new_name_count;
    lru_.splice(lru_.begin(), lru_, it->second);
  } else {
    lru_.push_front(Node{cache, new_name_count});
    index_[cache] = lru_.begin();
    total_names_ += new_name_count;
  }
  // Evict least-recently-used directories until both max_dirs_ and max_names_
  // budgets are satisfied (never evicting the just-updated entry at front).
  while (lru_.size() > 1 &&
         (lru_.size() > max_dirs_ || total_names_ > max_names_)) {
    auto victim = lru_.back();
    total_names_ -= victim.names;
    index_.erase(victim.cache);
    lru_.pop_back();
    victim.cache->invalidate_from_budget();
    lru_evictions_.fetch_add(1, std::memory_order_relaxed);
  }
}

inline void DirectoryNameCacheBudget::unregister(DirectoryNameCache *cache) {
  if (!cache) return;
  std::lock_guard<std::mutex> lk(mu_);
  auto it = index_.find(cache);
  if (it != index_.end()) {
    total_names_ -= it->second->names;
    lru_.erase(it->second);
    index_.erase(it);
  }
}

}  // namespace OssFileSystem

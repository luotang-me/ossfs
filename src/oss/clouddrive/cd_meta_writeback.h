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
#include <sys/types.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace OssFileSystem {
namespace clouddrive {

// Full-fidelity metadata writeback payload (timestamps, mode, uid/gid, xattrs,
// and directory markers) with per-field monotonic generation guards so newer
// edits are never clobbered by earlier async flush completions.
struct FullMetaDelta {
  bool has_times = false;
  int64_t mtime_ms = 0;
  int64_t atime_ms = 0;
  uint64_t times_gen = 0;

  bool has_ctime = false;
  int64_t ctime_ms = 0;
  uint64_t ctime_gen = 0;

  bool has_mode = false;
  mode_t mode = 0;
  uint64_t mode_gen = 0;

  bool has_owner = false;
  uid_t uid = 0;
  gid_t gid = 0;
  uint64_t owner_gen = 0;

  bool has_dir_marker = false;
  uint64_t dir_marker_gen = 0;

  std::unordered_map<std::string, std::string> xattr_sets;
  std::unordered_set<std::string> xattr_removes;
  uint64_t xattr_gen = 0;
};

// Lazy directory st_nlink reconciliation tracker: adjusts local cached
// directory link counts immediately on mkdir/rmdir/rename-dir and reconciles
// cleanly against authoritative remote directory listings.
class DirectoryNlinkTracker {
 public:
  static constexpr size_t kMaxTrackedDirs = 65536;

  void set_baseline(const std::string &dir_path, uint64_t subdirs) {
    std::lock_guard<std::mutex> lk(mu_);
    evict_if_over_cap_locked();
    auto &e = entries_[dir_path];
    e.remote_subdirs = subdirs;
    e.local_delta = 0;
    e.reconciled = true;
    e.mutation_epoch++;
    e.touch_seq = ++touch_seq_;
  }

  // P38-4: Initialize directory baseline only when no entry/delta exists yet
  // so delayed directory-marker materialization never wipes pre-marker mkdir
  // subdir deltas!
  void set_baseline_if_absent(const std::string &dir_path, uint64_t subdirs) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(dir_path);
    if (it != entries_.end()) return;
    evict_if_over_cap_locked();
    auto &e = entries_[dir_path];
    e.remote_subdirs = subdirs;
    e.local_delta = 0;
    e.reconciled = true;
    e.mutation_epoch++;
    e.touch_seq = ++touch_seq_;
  }

  void adjust_subdir_delta(const std::string &dir_path, int64_t delta) {
    std::lock_guard<std::mutex> lk(mu_);
    evict_if_over_cap_locked();
    auto &e = entries_[dir_path];
    e.local_delta += delta;
    e.mutation_epoch++;
    e.touch_seq = ++touch_seq_;
  }

  // P23 (P0-12): Snapshot per-directory mutation_epoch before paginated
  // readdir starts so concurrent mkdir/rmdir deltas are never clobbered by a
  // stale listing snapshot.
  uint64_t snapshot_mutation_epoch(const std::string &dir_path) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(dir_path);
    return (it == entries_.end()) ? 0 : it->second.mutation_epoch;
  }

  // Reconciles against a fresh remote listing count ONLY if `mutation_epoch`
  // has not advanced since `start_epoch` (pass UINT64_MAX to force).
  uint64_t reconcile_from_listing_if_epoch(const std::string &dir_path,
                                           uint64_t remote_subdirs,
                                           uint64_t start_epoch) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(dir_path);
    if (start_epoch != UINT64_MAX && it != entries_.end() &&
        it->second.mutation_epoch != start_epoch) {
      stale_skips_.fetch_add(1, std::memory_order_relaxed);
      int64_t total = static_cast<int64_t>(it->second.remote_subdirs) +
                      it->second.local_delta;
      return 2ULL + static_cast<uint64_t>(total > 0 ? total : 0);
    }
    evict_if_over_cap_locked();
    auto &e = entries_[dir_path];
    e.remote_subdirs = remote_subdirs;
    e.local_delta = 0;
    e.reconciled = true;
    e.touch_seq = ++touch_seq_;
    uncertain_parents_.erase(dir_path);
    reconciliations_.fetch_add(1, std::memory_order_relaxed);
    return 2 + remote_subdirs;
  }

  // P49/P52 (P1-11, TosFuse directory-metadata-writeback-20261107): Mark a
  // parent directory's cached nlink uncertain after an ambiguous mkdir/rmdir
  // error so the next full readdir forces reconciliation.
  void mark_parent_uncertain(const std::string &dir_path) {
    if (dir_path.empty()) return;
    std::lock_guard<std::mutex> lk(mu_);
    if (uncertain_parents_.size() >= 16384 &&
        uncertain_parents_.find(dir_path) == uncertain_parents_.end()) {
      uncertain_parents_.erase(uncertain_parents_.begin());
    }
    uncertain_parents_.insert(dir_path);
  }

  bool is_parent_uncertain(const std::string &dir_path) const {
    std::lock_guard<std::mutex> lk(mu_);
    return uncertain_parents_.count(dir_path) != 0;
  }

  // Reconciles against a fresh remote listing count and clears pending deltas.
  uint64_t reconcile_from_listing(const std::string &dir_path,
                                  uint64_t remote_subdirs) {
    return reconcile_from_listing_if_epoch(dir_path, remote_subdirs,
                                           UINT64_MAX);
  }

  // Migrates tracked nlink counters across directory renames (including nested
  // subdirectories under old_prefix).
  void rename_prefix(const std::string &old_prefix,
                     const std::string &new_prefix) {
    if (old_prefix.empty() || new_prefix.empty() || old_prefix == new_prefix) {
      return;
    }
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<std::pair<std::string, Entry>> moved;
    const std::string old_slash =
        (old_prefix.back() == '/') ? old_prefix : (old_prefix + "/");
    for (auto it = entries_.begin(); it != entries_.end();) {
      if (it->first == old_prefix) {
        Entry e = it->second;
        e.mutation_epoch++;
        e.touch_seq = ++touch_seq_;
        moved.emplace_back(new_prefix, e);
        it = entries_.erase(it);
      } else if (it->first.size() > old_slash.size() &&
                 it->first.compare(0, old_slash.size(), old_slash) == 0) {
        std::string suffix = it->first.substr(old_slash.size());
        std::string dst = (new_prefix.back() == '/') ? (new_prefix + suffix)
                                                     : (new_prefix + "/" + suffix);
        Entry e = it->second;
        e.mutation_epoch++;
        e.touch_seq = ++touch_seq_;
        moved.emplace_back(std::move(dst), e);
        it = entries_.erase(it);
      } else {
        ++it;
      }
    }
    for (auto &kv : moved) {
      entries_[std::move(kv.first)] = kv.second;
    }
  }

  // P30 (P1): Strict paginated nlink validation (TosFuse DirectoryNlinkCount):
  // checks stalled continuation tokens, enforces monotonic lexical order within
  // and across pages, deduplicates cross-page directory names, and clamps final
  // subdir count safely to UINT32_MAX - 2.
  struct PaginationValidationState {
    std::string last_page_token;
    std::string last_entry_name;
    std::unordered_set<std::string> seen_subdirs;
    uint64_t unique_subdirs = 0;
    bool valid = true;
  };

  static bool validate_pagination_page(
      const std::string &next_token,
      const std::vector<std::pair<std::string, bool>> &entries_name_is_dir,
      PaginationValidationState *st) {
    if (!st || !st->valid) return false;
    if (!next_token.empty() && !st->last_page_token.empty() &&
        next_token == st->last_page_token) {
      st->valid = false;
      return false;  // Stalled pagination token!
    }
    for (const auto &[name, is_dir] : entries_name_is_dir) {
      if (name.empty()) continue;
      if (!st->last_entry_name.empty() && name < st->last_entry_name) {
        st->valid = false;
        return false;  // Non-monotonic lexical order!
      }
      st->last_entry_name = name;
      if (is_dir && st->seen_subdirs.insert(name).second) {
        if (st->unique_subdirs < (UINT32_MAX - 2ULL)) {
          st->unique_subdirs++;
        }
      }
    }
    st->last_page_token = next_token;
    return true;
  }

  // Returns effective POSIX st_nlink (2 + max(0, remote_subdirs + delta)).
  uint64_t effective_nlink(const std::string &dir_path) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(dir_path);
    if (it == entries_.end()) return 2;
    int64_t total =
        static_cast<int64_t>(it->second.remote_subdirs) + it->second.local_delta;
    return 2ULL + static_cast<uint64_t>(total > 0 ? total : 0);
  }

  uint64_t reconciliations() const {
    return reconciliations_.load(std::memory_order_relaxed);
  }
  uint64_t stale_skips() const {
    return stale_skips_.load(std::memory_order_relaxed);
  }
  size_t tracked_dirs() const {
    std::lock_guard<std::mutex> lk(mu_);
    return entries_.size();
  }

 private:
  struct Entry {
    uint64_t remote_subdirs = 0;
    int64_t local_delta = 0;
    uint64_t mutation_epoch = 0;
    uint64_t touch_seq = 0;
    bool reconciled = false;
  };
  void evict_if_over_cap_locked() {
    if (entries_.size() < kMaxTrackedDirs) return;
    // Evict oldest ~10% by touch_seq to keep memory strictly bounded.
    std::vector<std::pair<uint64_t, std::string>> ages;
    ages.reserve(entries_.size());
    for (const auto &kv : entries_) {
      ages.emplace_back(kv.second.touch_seq, kv.first);
    }
    size_t drop = std::max<size_t>(1, entries_.size() / 10);
    std::nth_element(ages.begin(), ages.begin() + drop, ages.end());
    for (size_t i = 0; i < drop; ++i) {
      entries_.erase(ages[i].second);
    }
  }

  mutable std::mutex mu_;
  std::unordered_map<std::string, Entry> entries_;
  std::unordered_set<std::string> uncertain_parents_;
  uint64_t touch_seq_ = 0;
  std::atomic<uint64_t> reconciliations_{0};
  std::atomic<uint64_t> stale_skips_{0};
};

// P21 (P1-13, TosFuse DirectoryScheduler):
// Process-shared directory rename concurrency quota so concurrent directory
// renames share a single bounded worker pool instead of multiplying threads
// per rename, plus nested subdirectory marker barriers and live-open fallback.
class DirectoryRenamePool {
 public:
  explicit DirectoryRenamePool(size_t max_workers = 16)
      : max_workers_(std::max<size_t>(1, max_workers)) {}

  static DirectoryRenamePool &global() {
    static DirectoryRenamePool inst(16);
    return inst;
  }

  void set_max_workers(size_t n) {
    std::lock_guard<std::mutex> lk(mu_);
    max_workers_ = std::max<size_t>(1, n);
    cv_.notify_all();
  }

  size_t max_workers() const {
    std::lock_guard<std::mutex> lk(mu_);
    return max_workers_;
  }

  size_t acquire_slot() {
    std::unique_lock<std::mutex> lk(mu_);
    uint64_t backoff_us = 250;
    while (active_ >= max_workers_) {
      if (photon::CURRENT != nullptr) {
        lk.unlock();
        photon::thread_usleep(backoff_us);
        backoff_us = std::min<uint64_t>(backoff_us * 2ULL, 4000ULL);
        lk.lock();
      } else {
        cv_.wait(lk, [&]() { return active_ < max_workers_; });
      }
    }
    active_++;
    if (active_ > peak_active_) peak_active_ = active_;
    total_acquired_.fetch_add(1, std::memory_order_relaxed);
    return active_;
  }

  void release_slot() {
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (active_ > 0) active_--;
    }
    cv_.notify_one();
  }

  void set_readdir_max_workers(size_t n) {
    std::lock_guard<std::mutex> lk(readdir_mu_);
    readdir_max_workers_ = std::max<size_t>(1, n);
    readdir_cv_.notify_all();
  }

  size_t readdir_max_workers() const {
    std::lock_guard<std::mutex> lk(readdir_mu_);
    return readdir_max_workers_;
  }

  // P30 (P1): Isolated readdir concurrency pool so heavy concurrent directory
  // renames never starve interactive readdir/readdirplus calls.
  size_t acquire_readdir_slot() {
    std::unique_lock<std::mutex> lk(readdir_mu_);
    uint64_t backoff_us = 250;
    while (readdir_active_ >= readdir_max_workers_) {
      if (photon::CURRENT != nullptr) {
        lk.unlock();
        photon::thread_usleep(backoff_us);
        backoff_us = std::min<uint64_t>(backoff_us * 2ULL, 4000ULL);
        lk.lock();
      } else {
        readdir_cv_.wait(lk, [&]() {
          return readdir_active_ < readdir_max_workers_;
        });
      }
    }
    readdir_active_++;
    if (readdir_active_ > readdir_peak_active_) {
      readdir_peak_active_ = readdir_active_;
    }
    readdir_acquired_.fetch_add(1, std::memory_order_relaxed);
    return readdir_active_;
  }

  void release_readdir_slot() {
    {
      std::lock_guard<std::mutex> lk(readdir_mu_);
      if (readdir_active_ > 0) readdir_active_--;
    }
    readdir_cv_.notify_one();
  }

  class ScopedReaddirSlot {
   public:
    explicit ScopedReaddirSlot(DirectoryRenamePool *pool) : pool_(pool) {
      if (pool_) pool_->acquire_readdir_slot();
    }
    ~ScopedReaddirSlot() {
      if (pool_) pool_->release_readdir_slot();
    }
    ScopedReaddirSlot(const ScopedReaddirSlot &) = delete;
    ScopedReaddirSlot &operator=(const ScopedReaddirSlot &) = delete;

   private:
    DirectoryRenamePool *pool_ = nullptr;
  };

  // P30 (P1): Ancestor/descendant prefix pipeline barrier serializing
  // overlapping directory renames cleanly without deadlocking unrelated trees.
  static bool prefixes_overlap(const std::string &a, const std::string &b) {
    auto norm = [](const std::string &p) {
      std::string s = p;
      while (s.size() > 1 && s.back() == '/') s.pop_back();
      return s;
    };
    const std::string na = norm(a);
    const std::string nb = norm(b);
    if (na == nb) return true;
    if (na == "/" || nb == "/") return true;
    if (na.size() < nb.size()) {
      return nb.compare(0, na.size(), na) == 0 && nb[na.size()] == '/';
    }
    return na.compare(0, nb.size(), nb) == 0 && na[nb.size()] == '/';
  }

  void enter_pipeline_barrier(const std::string &prefix) {
    if (prefix.empty()) return;
    std::unique_lock<std::mutex> lk(barrier_mu_);
    auto has_conflict = [&]() {
      for (const auto &act : active_barriers_) {
        if (prefixes_overlap(act, prefix)) return true;
      }
      return false;
    };
    uint64_t backoff_us = 250;
    while (has_conflict()) {
      barrier_waits_.fetch_add(1, std::memory_order_relaxed);
      if (photon::CURRENT != nullptr) {
        lk.unlock();
        photon::thread_usleep(backoff_us);
        backoff_us = std::min<uint64_t>(backoff_us * 2ULL, 4000ULL);
        lk.lock();
      } else {
        barrier_cv_.wait(lk, [&]() { return !has_conflict(); });
      }
    }
    active_barriers_.push_back(prefix);
  }

  void leave_pipeline_barrier(const std::string &prefix) {
    if (prefix.empty()) return;
    {
      std::lock_guard<std::mutex> lk(barrier_mu_);
      for (auto it = active_barriers_.begin(); it != active_barriers_.end();
           ++it) {
        if (*it == prefix) {
          active_barriers_.erase(it);
          break;
        }
      }
    }
    barrier_cv_.notify_all();
  }

  void enter_pipeline_barriers(const std::string &p1, const std::string &p2) {
    if (p1.empty() && p2.empty()) return;
    if (p2.empty()) {
      enter_pipeline_barrier(p1);
      return;
    }
    if (p1.empty()) {
      enter_pipeline_barrier(p2);
      return;
    }
    std::unique_lock<std::mutex> lk(barrier_mu_);
    auto has_conflict = [&]() {
      for (const auto &act : active_barriers_) {
        if (prefixes_overlap(act, p1) || prefixes_overlap(act, p2)) return true;
      }
      return false;
    };
    uint64_t backoff_us = 250;
    while (has_conflict()) {
      barrier_waits_.fetch_add(1, std::memory_order_relaxed);
      if (photon::CURRENT != nullptr) {
        lk.unlock();
        photon::thread_usleep(backoff_us);
        backoff_us = std::min<uint64_t>(backoff_us * 2ULL, 4000ULL);
        lk.lock();
      } else {
        barrier_cv_.wait(lk, [&]() { return !has_conflict(); });
      }
    }
    active_barriers_.push_back(p1);
    if (p2 != p1) active_barriers_.push_back(p2);
  }

  void leave_pipeline_barriers(const std::string &p1, const std::string &p2) {
    if (p1.empty() && p2.empty()) return;
    {
      std::lock_guard<std::mutex> lk(barrier_mu_);
      auto erase_one = [&](const std::string &p) {
        if (p.empty()) return;
        for (auto it = active_barriers_.begin(); it != active_barriers_.end();
             ++it) {
          if (*it == p) {
            active_barriers_.erase(it);
            break;
          }
        }
      };
      erase_one(p1);
      if (p2 != p1) erase_one(p2);
    }
    barrier_cv_.notify_all();
  }

  class ScopedPipelineBarrier {
   public:
    ScopedPipelineBarrier(DirectoryRenamePool *pool, std::string prefix)
        : pool_(pool), prefix_(std::move(prefix)) {
      if (pool_ && !prefix_.empty()) pool_->enter_pipeline_barrier(prefix_);
    }
    ScopedPipelineBarrier(DirectoryRenamePool *pool, std::string prefix1,
                          std::string prefix2)
        : pool_(pool),
          prefix_(std::move(prefix1)),
          prefix2_(std::move(prefix2)) {
      if (pool_ && (!prefix_.empty() || !prefix2_.empty())) {
        pool_->enter_pipeline_barriers(prefix_, prefix2_);
      }
    }
    ~ScopedPipelineBarrier() {
      if (!pool_) return;
      if (!prefix2_.empty()) {
        pool_->leave_pipeline_barriers(prefix_, prefix2_);
      } else if (!prefix_.empty()) {
        pool_->leave_pipeline_barrier(prefix_);
      }
    }
    ScopedPipelineBarrier(const ScopedPipelineBarrier &) = delete;
    ScopedPipelineBarrier &operator=(const ScopedPipelineBarrier &) = delete;

   private:
    DirectoryRenamePool *pool_ = nullptr;
    std::string prefix_;
    std::string prefix2_;
  };

  size_t readdir_peak_active() const {
    std::lock_guard<std::mutex> lk(readdir_mu_);
    return readdir_peak_active_;
  }
  uint64_t readdir_acquired() const {
    return readdir_acquired_.load(std::memory_order_relaxed);
  }
  uint64_t barrier_waits() const {
    return barrier_waits_.load(std::memory_order_relaxed);
  }

  size_t peak_active() const {
    std::lock_guard<std::mutex> lk(mu_);
    return peak_active_;
  }
  uint64_t total_acquired() const {
    return total_acquired_.load(std::memory_order_relaxed);
  }
  void reset_stats_for_test() {
    {
      std::lock_guard<std::mutex> lk(mu_);
      peak_active_ = 0;
      total_acquired_.store(0, std::memory_order_relaxed);
    }
    {
      std::lock_guard<std::mutex> lk(readdir_mu_);
      readdir_peak_active_ = 0;
      readdir_acquired_.store(0, std::memory_order_relaxed);
    }
    barrier_waits_.store(0, std::memory_order_relaxed);
  }

  // Tracks directory paths currently undergoing rename while having live open
  // descendant FDs so S3Api::move() on a background Photon vCPU can engage
  // DirectoryRenameScheduler's synchronous sequential fallback cleanly.
  class ScopedLiveOpenPrefix {
   public:
    ScopedLiveOpenPrefix(DirectoryRenamePool *pool, std::string path)
        : pool_(pool), path_(std::move(path)) {
      if (pool_ && !path_.empty()) pool_->add_live_open_prefix(path_);
    }
    ~ScopedLiveOpenPrefix() {
      if (pool_ && !path_.empty()) pool_->remove_live_open_prefix(path_);
    }
    ScopedLiveOpenPrefix(const ScopedLiveOpenPrefix &) = delete;
    ScopedLiveOpenPrefix &operator=(const ScopedLiveOpenPrefix &) = delete;

   private:
    DirectoryRenamePool *pool_ = nullptr;
    std::string path_;
  };

  void add_live_open_prefix(const std::string &path) {
    std::lock_guard<std::mutex> lk(mu_);
    live_open_prefixes_[path]++;
  }
  void remove_live_open_prefix(const std::string &path) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = live_open_prefixes_.find(path);
    if (it != live_open_prefixes_.end()) {
      if (it->second <= 1) {
        live_open_prefixes_.erase(it);
      } else {
        it->second--;
      }
    }
  }
  bool has_live_open_prefix(const std::string &path) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = live_open_prefixes_.find(path);
    if (it != live_open_prefixes_.end() && it->second > 0) return true;
    // Also match normalized without/with trailing slash.
    if (!path.empty() && path.back() == '/') {
      std::string trimmed = path.substr(0, path.size() - 1);
      auto it2 = live_open_prefixes_.find(trimmed);
      if (it2 != live_open_prefixes_.end() && it2->second > 0) return true;
    }
    return false;
  }

 private:
  mutable std::mutex mu_;
  std::condition_variable cv_;
  size_t max_workers_;
  size_t active_ = 0;
  size_t peak_active_ = 0;
  std::atomic<uint64_t> total_acquired_{0};
  std::unordered_map<std::string, uint32_t> live_open_prefixes_;

  mutable std::mutex readdir_mu_;
  std::condition_variable readdir_cv_;
  size_t readdir_max_workers_ = 32;
  size_t readdir_active_ = 0;
  size_t readdir_peak_active_ = 0;
  std::atomic<uint64_t> readdir_acquired_{0};

  mutable std::mutex barrier_mu_;
  std::condition_variable barrier_cv_;
  std::vector<std::string> active_barriers_;
  std::atomic<uint64_t> barrier_waits_{0};
};

// Bounded directory rename scheduler (K = max(1, W/4) concurrent workers with
// strict marker barriers, nested subdirectory marker ordering, and live-open
// descendant synchronous fallback):
//   Barrier 1: Ensure destination root & nested subdirectory markers exist
//              (shallow-to-deep) BEFORE moving children.
//   Phase 2:   Move children concurrently using process-shared worker quota
//              (or synchronously if live open descendants exist).
//   Barrier 3: Delete nested source subdirectory markers (deep-to-shallow)
//              and source root marker ONLY AFTER all children succeed.
class DirectoryRenameScheduler {
 public:
  static size_t compute_worker_bound(size_t total_workers) {
    return std::max<size_t>(1, total_workers / 4);
  }

  struct Result {
    int err = 0;
    size_t children_moved = 0;
    size_t max_concurrency_used = 0;
    bool dst_marker_created = false;
    bool src_marker_deleted = false;
    size_t nested_dst_markers_created = 0;
    size_t nested_src_markers_deleted = 0;
    bool sync_fallback_used = false;
  };

  using MarkerFn = std::function<int(const std::string &marker_key)>;
  using MoveChildFn =
      std::function<int(const std::string &src_key, const std::string &dst_key)>;
  using ParallelRunFn =
      std::function<void(size_t worker_count, const std::function<void()> &fn)>;

  static Result execute(
      const std::string &src_marker, const std::string &dst_marker,
      const std::vector<std::pair<std::string, std::string>> &child_moves,
      size_t total_workers, const MarkerFn &create_dst_marker,
      const MoveChildFn &move_child, const MarkerFn &delete_src_marker,
      const ParallelRunFn &parallel_run = nullptr);

  static Result execute_with_nested_barriers(
      const std::string &src_marker, const std::string &dst_marker,
      const std::vector<std::pair<std::string, std::string>> &nested_dir_markers,
      const std::vector<std::pair<std::string, std::string>> &child_moves,
      size_t total_workers, bool has_live_open_descendants,
      const MarkerFn &create_dst_marker, const MoveChildFn &move_child,
      const MarkerFn &delete_src_marker,
      DirectoryRenamePool *shared_pool = nullptr,
      const ParallelRunFn &parallel_run = nullptr);
};

// Coalescing async full-fidelity metadata writeback cache (inspired by
// TosFuse MetadataWritebackCache):
//   - Buffers timestamps (mtime/atime), chmod (mode), chown (uid/gid), xattrs,
//     and directory markers with per-field monotonic generation guards.
//   - 80% active entry / 20% in-flight memory budget guard.
//   - Strict namespace barriers: drain_path() / retire_path().
//   - 5-second no-progress unmount drain escape hatch so a dead backend never
//     hangs clean unmount indefinitely.
class MetadataWritebackCache {
 public:
  static constexpr uint64_t kDefaultDrainNoProgressEscapeMs = 5000;

  using FlushFn = std::function<int(const std::string &path, int64_t mtime_ms,
                                    int64_t atime_ms)>;
  using FullFlushFn =
      std::function<int(const std::string &path, const FullMetaDelta &delta)>;
  using ThreadWrapFn = std::function<void(std::function<void()>)>;

  struct Stats {
    uint64_t enqueued = 0;
    uint64_t coalesced = 0;
    uint64_t flushed = 0;
    uint64_t flush_errors = 0;
    uint64_t retired = 0;
    uint64_t drain_escapes = 0;
    size_t pending_entries = 0;
    uint64_t entry_bytes = 0;
    uint64_t retried = 0;
    uint64_t inflight_bytes = 0;
  };

  MetadataWritebackCache(FlushFn flush_fn, uint64_t flush_delay_ms = 200,
                         uint64_t max_memory_bytes = 16ULL * 1024 * 1024,
                         ThreadWrapFn thread_wrap = nullptr);
  ~MetadataWritebackCache();

  MetadataWritebackCache(const MetadataWritebackCache &) = delete;
  MetadataWritebackCache &operator=(const MetadataWritebackCache &) = delete;

  void set_full_flush_fn(FullFlushFn fn);
  void set_retry_base_ms_for_test(uint64_t base_ms) {
    std::lock_guard<std::mutex> lk(mu_);
    retry_base_ms_ = std::max<uint64_t>(1, base_ms);
  }

  // Enqueues/coalesces timestamp delta (backward-compatible API).
  bool enqueue_times(const std::string &path, int64_t mtime_ms,
                     int64_t atime_ms);

  // Full-fidelity metadata writeback entrypoints (per-field generation guards).
  bool enqueue_mode(const std::string &path, mode_t mode);
  bool enqueue_owner(const std::string &path, uid_t uid, gid_t gid);
  bool enqueue_xattr_set(const std::string &path, const std::string &key,
                         const std::string &value);
  bool enqueue_xattr_remove(const std::string &path, const std::string &key);
  bool enqueue_dir_marker(const std::string &path);

  // Returns latest merged pending/in-flight delta for `path` (RYOW).
  bool peek_pending(const std::string &path, FullMetaDelta *out) const;

  // P37-11: Returns ONLY newer queued (not yet in-flight) mutations for `path`
  // so a late async flush Ack never clobbers edits queued during its HTTP RTT.
  bool peek_queued_only(const std::string &path, FullMetaDelta *out) const;

  // P29 (NEW-P0-10) + P49 (P0-A10) + P57 (N-P0-04): Atomically wait (bounded)
  // for any in-flight flush on `path`, advance data epoch, and freeze & extract
  // queued metadata delta so data upload can merge/re-apply it without racing
  // a concurrent CopyObject REPLACE. Use mark_data_dirty / mark_data_clean to
  // hold off background flushes while PutObject/MPU is in flight, and
  // restore_frozen_delta ONLY after upload completes/fails!
  bool freeze_for_put(const std::string &path, FullMetaDelta *frozen_out,
                      uint64_t *new_data_epoch_out = nullptr,
                      uint64_t timeout_ms = 30000);
  void mark_data_dirty(const std::string &path);
  void mark_data_clean(const std::string &path);
  void restore_frozen_delta(const std::string &path,
                            const FullMetaDelta &frozen,
                            bool include_times = true);

  // P29 (NEW-P0-10): Monotonic data-write epoch fence so concurrent PutObject
  // writes invalidate/fence older metadata-only writeback flushes.
  uint64_t advance_data_epoch(const std::string &path);
  uint64_t current_data_epoch(const std::string &path) const;

  int drain_path(const std::string &path, uint64_t timeout_ms = 30000);
  int drain_prefix(const std::string &prefix, uint64_t timeout_ms = 30000);
  void retire_path(const std::string &path);
  void retire_prefix(const std::string &prefix);
  void relocate_path(const std::string &old_path, const std::string &new_path);
  void relocate_prefix(const std::string &old_prefix,
                       const std::string &new_prefix);
  // P49 (P0-A10): Two-phase rename barrier so dst metadata is NEVER retired
  // before remote rename commits.
  int begin_rename(const std::string &src_path, const std::string &dst_path,
                   bool is_dir, uint64_t timeout_ms = 30000);
  void end_rename(const std::string &src_path, const std::string &dst_path,
                  bool is_dir, bool succeeded, bool uncertain = false);

  // Drains all pending entries with a bounded no-progress escape hatch
  // (default 5s) so unreachable backends cannot wedge unmount forever.
  // Returns true if fully drained, false if no-progress escape hatch fired.
  bool drain_all(uint64_t no_progress_escape_ms =
                     kDefaultDrainNoProgressEscapeMs);

  // Stops the background writeback worker and joins it. If `drain_all()`
  // previously hit its no-progress escape timeout (`abort_on_stop_ == true`),
  // the worker exits immediately without issuing synchronous RPCs per
  // remaining entry against an unreachable backend.
  void stop();
  bool abort_on_stop() const {
    return abort_on_stop_.load(std::memory_order_acquire);
  }

  DirectoryNlinkTracker &nlink_tracker() { return nlink_tracker_; }
  Stats stats() const;

 private:
  static constexpr uint64_t kMaxRetryBackoffMs = 30000;

  struct PendingDelta {
    FullMetaDelta meta;
    uint64_t generation = 0;
    uint64_t data_epoch = 0;
    uint64_t due_ms = 0;
    uint64_t est_bytes = 0;
    uint32_t retries = 0;
  };

  static uint64_t steady_now_ms();
  static bool is_transient_flush_error(int err);
  void restore_after_failure_locked(const std::string &path,
                                    const FullMetaDelta &failed_meta,
                                    uint64_t failed_est_bytes,
                                    uint32_t failed_retries,
                                    uint64_t failed_data_epoch);
  void worker_loop();
  bool enqueue_delta_locked(const std::string &path,
                            const std::function<void(FullMetaDelta &)> &apply,
                            uint64_t extra_bytes);

  FlushFn flush_fn_;
  FullFlushFn full_flush_fn_;
  uint64_t flush_delay_ms_;
  uint64_t retry_base_ms_ = 100ULL;
  uint64_t entry_budget_bytes_;
  uint64_t inflight_budget_bytes_;

  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::condition_variable done_cv_;
  std::unordered_map<std::string, PendingDelta> pending_;
  std::unordered_map<std::string, uint64_t> inflight_gen_;
  // P29 (NEW-P0-10): Preserve in-flight metadata delta for RYOW during HTTP RTT.
  std::unordered_map<std::string, FullMetaDelta> inflight_meta_;
  std::unordered_map<std::string, uint64_t> data_epochs_;
  std::unordered_map<std::string, int> last_error_;
  // P41-12: Active retirement tombstones so in-flight jobs that fail
  // transiently while retire_path() is waiting NEVER resurrect deleted paths!
  std::unordered_map<std::string, uint64_t> retired_gen_;
  // P57 (N-P0-04 / N-P0-05): Active data-upload fences (MarkDataDirty) and
  // two-phase rename barriers blocking worker flushes on src/dst during rename.
  std::unordered_map<std::string, uint32_t> data_dirty_paths_;
  struct RenameBlock {
    std::string src;
    std::string dst;
    bool is_dir = false;
  };
  std::vector<RenameBlock> active_renames_;
  std::unordered_map<std::string, uint64_t> uncertain_seal_gen_;
  bool is_path_blocked_by_rename_locked(const std::string &path) const;
  uint64_t entry_bytes_ = 0;
  uint64_t inflight_bytes_ = 0;
  uint64_t next_gen_ = 1;
  bool stopping_ = false;
  std::atomic<bool> abort_on_stop_{false};
  std::thread worker_;
  DirectoryNlinkTracker nlink_tracker_;

  std::atomic<uint64_t> enqueued_{0};
  std::atomic<uint64_t> coalesced_{0};
  std::atomic<uint64_t> flushed_{0};
  std::atomic<uint64_t> flush_errors_{0};
  std::atomic<uint64_t> retired_{0};
  std::atomic<uint64_t> drain_escapes_{0};
  std::atomic<uint64_t> retried_{0};
};

}  // namespace clouddrive
}  // namespace OssFileSystem

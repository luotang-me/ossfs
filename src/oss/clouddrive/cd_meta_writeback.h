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
  void set_baseline(const std::string &dir_path, uint64_t subdirs) {
    std::lock_guard<std::mutex> lk(mu_);
    auto &e = entries_[dir_path];
    e.remote_subdirs = subdirs;
    e.local_delta = 0;
    e.reconciled = true;
  }

  void adjust_subdir_delta(const std::string &dir_path, int64_t delta) {
    std::lock_guard<std::mutex> lk(mu_);
    entries_[dir_path].local_delta += delta;
  }

  // Reconciles against a fresh remote listing count and clears pending deltas.
  uint64_t reconcile_from_listing(const std::string &dir_path,
                                  uint64_t remote_subdirs) {
    std::lock_guard<std::mutex> lk(mu_);
    auto &e = entries_[dir_path];
    e.remote_subdirs = remote_subdirs;
    e.local_delta = 0;
    e.reconciled = true;
    reconciliations_.fetch_add(1, std::memory_order_relaxed);
    return 2 + remote_subdirs;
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
        moved.emplace_back(new_prefix, it->second);
        it = entries_.erase(it);
      } else if (it->first.size() > old_slash.size() &&
                 it->first.compare(0, old_slash.size(), old_slash) == 0) {
        std::string suffix = it->first.substr(old_slash.size());
        std::string dst = (new_prefix.back() == '/') ? (new_prefix + suffix)
                                                     : (new_prefix + "/" + suffix);
        moved.emplace_back(std::move(dst), it->second);
        it = entries_.erase(it);
      } else {
        ++it;
      }
    }
    for (auto &kv : moved) {
      entries_[std::move(kv.first)] = kv.second;
    }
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

 private:
  struct Entry {
    uint64_t remote_subdirs = 0;
    int64_t local_delta = 0;
    bool reconciled = false;
  };
  mutable std::mutex mu_;
  std::unordered_map<std::string, Entry> entries_;
  std::atomic<uint64_t> reconciliations_{0};
};

// Bounded directory rename scheduler (K = max(1, W/4) concurrent workers with
// strict marker barriers):
//   Barrier 1: Ensure destination directory marker exists BEFORE moving children.
//   Phase 2:   Move children concurrently using at most K = max(1, W/4) workers.
//   Barrier 3: Delete source directory marker ONLY AFTER all children succeed.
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
  };

  using MarkerFn = std::function<int(const std::string &marker_key)>;
  using MoveChildFn =
      std::function<int(const std::string &src_key, const std::string &dst_key)>;
  // Optional worker runner (e.g. Photon coroutines when invoked from a Photon
  // vCPU); defaults to std::thread pool when unset.
  using ParallelRunFn =
      std::function<void(size_t worker_count, const std::function<void()> &fn)>;

  static Result execute(
      const std::string &src_marker, const std::string &dst_marker,
      const std::vector<std::pair<std::string, std::string>> &child_moves,
      size_t total_workers, const MarkerFn &create_dst_marker,
      const MoveChildFn &move_child, const MarkerFn &delete_src_marker,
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
  };

  MetadataWritebackCache(FlushFn flush_fn, uint64_t flush_delay_ms = 200,
                         uint64_t max_memory_bytes = 16ULL * 1024 * 1024,
                         ThreadWrapFn thread_wrap = nullptr);
  ~MetadataWritebackCache();

  MetadataWritebackCache(const MetadataWritebackCache &) = delete;
  MetadataWritebackCache &operator=(const MetadataWritebackCache &) = delete;

  void set_full_flush_fn(FullFlushFn fn);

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

  // Returns latest merged pending delta for `path` (read-your-own-writes).
  bool peek_pending(const std::string &path, FullMetaDelta *out) const;

  int drain_path(const std::string &path);
  void retire_path(const std::string &path);

  // Drains all pending entries with a bounded no-progress escape hatch
  // (default 5s) so unreachable backends cannot wedge unmount forever.
  // Returns true if fully drained, false if no-progress escape hatch fired.
  bool drain_all(uint64_t no_progress_escape_ms =
                     kDefaultDrainNoProgressEscapeMs);

  DirectoryNlinkTracker &nlink_tracker() { return nlink_tracker_; }
  Stats stats() const;

 private:
  struct PendingDelta {
    FullMetaDelta meta;
    uint64_t generation = 0;
    uint64_t due_ms = 0;
    uint64_t est_bytes = 0;
  };

  static uint64_t steady_now_ms();
  void worker_loop();
  bool enqueue_delta_locked(const std::string &path,
                            const std::function<void(FullMetaDelta &)> &apply,
                            uint64_t extra_bytes);

  FlushFn flush_fn_;
  FullFlushFn full_flush_fn_;
  uint64_t flush_delay_ms_;
  uint64_t entry_budget_bytes_;

  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::condition_variable done_cv_;
  std::unordered_map<std::string, PendingDelta> pending_;
  std::unordered_map<std::string, uint64_t> inflight_gen_;
  std::unordered_map<std::string, int> last_error_;
  uint64_t entry_bytes_ = 0;
  uint64_t next_gen_ = 1;
  bool stopping_ = false;
  std::thread worker_;
  DirectoryNlinkTracker nlink_tracker_;

  std::atomic<uint64_t> enqueued_{0};
  std::atomic<uint64_t> coalesced_{0};
  std::atomic<uint64_t> flushed_{0};
  std::atomic<uint64_t> flush_errors_{0};
  std::atomic<uint64_t> retired_{0};
  std::atomic<uint64_t> drain_escapes_{0};
};

}  // namespace clouddrive
}  // namespace OssFileSystem

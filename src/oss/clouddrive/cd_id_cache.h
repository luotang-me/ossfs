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
#include <cstdint>
#include <functional>
#include <list>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "cd_util.h"

namespace OssFileSystem {
namespace clouddrive {

struct DriveChange;

// Maps normalized ossfs paths ("/a/b") to cloud drive items.
//
// Folder entries live longer than file entries: folder IDs rarely change and
// resolving a deep path costs one request per uncached component, while file
// sizes/versions must stay fresh. A stale entry is harmless for correctness:
// requests on a vanished ID fail with -ENOENT and the store re-resolves.
//
// Shared by all per-vCPU store instances. The mutex is never held across
// network I/O.
class IdPathCache {
 public:
  enum class LookupStatus { kMiss, kHit, kNegative };

  IdPathCache(uint64_t dir_ttl_us, uint64_t file_ttl_us,
              size_t max_entries = 1 << 20, bool retain_expired = false,
              bool case_insensitive = false, uint64_t negative_ttl_us = 0,
              bool block_norm_dupes = false, uint64_t max_bytes = 0);

  LookupStatus lookup(const std::string &path, DriveItem *out);
  bool get(const std::string &path, DriveItem *out);
  // Returns an expired positive entry that carries an HTTP etag for conditional
  // GET revalidation (If-None-Match -> 304 Not Modified).
  bool get_stale(const std::string &path, DriveItem *out);
  // Returns any positive entry (fresh or expired, even without ETag) for
  // offline fallback mode.
  bool get_stale_any(const std::string &path, DriveItem *out);
  // Returns all cached positive direct children of dir_path (even expired) for
  // offline fallback directory listings.
  bool list_cached_dir_any(const std::string &dir_path,
                           std::vector<DriveItem> *out);
  // Case-insensitive lookup among live cached direct children of parent_path.
  bool lookup_case_insensitive(const std::string &parent_path,
                               std::string_view name,
                               std::string *matched_path_out, DriveItem *out);
  void put(const std::string &path, const DriveItem &item,
           bool bump_dir_gen = true);
  // Writes item only if its parent directory's mutation generation still equals
  // expected_parent_gen (without bumping the generation). Prevents in-flight
  // paginated listings from overwriting concurrent creates/writes.
  bool put_if_gen(const std::string &path, const DriveItem &item,
                  uint64_t expected_parent_gen);
  // P4-2: Batched put_if_gen acquiring unique_lock ONCE per ListObjectsV2 page
  // and enabling the 10% Readdir reserve budget.
  size_t put_batch_if_gen(
      const std::string &parent_dir,
      const std::vector<std::pair<std::string, DriveItem>> &entries,
      uint64_t expected_parent_gen, bool is_readdir = true);
  // Caches a negative entry for path. When check_gen is true, skips caching
  // and returns false if the parent directory's mutation generation changed
  // since expected_parent_gen (preventing stale ENOENT lookups from masking
  // concurrent creates). When check_gen is false (local delete/rename), bumps
  // the parent directory's mutation generation.
  bool put_negative(const std::string &path, uint64_t expected_parent_gen = 0,
                    bool check_gen = false);

  // Returns the monotonic mutation generation for dir_path (at least
  // global_gen_). Capture before issuing remote directory listings/lookups and
  // pass to sync_dir_children()/put_negative()/put_if_gen() on commit.
  uint64_t dir_generation(const std::string &dir_path);

  // Removes only path, drops its parent's complete-dir snapshot unless
  // preserve_parent_complete is true (safe for local single-item unlinks and
  // renames of non-disambiguated names), drops path's own complete-dir
  // snapshot if path is a directory, and bumps generations.
  void erase(const std::string &path, bool preserve_parent_complete = false);
  // Removes path and all of its descendants. When preserve_parent_complete is
  // true, keeps the parent directory's complete-dir snapshot intact while
  // still clearing path's own complete-dir subtree and parent new_dir_set.
  void erase_subtree(const std::string &path,
                     bool preserve_parent_complete = false);
  // Re-keys path and its descendants under a new path, replacing anything
  // cached under the destination.
  void move_subtree(const std::string &from, const std::string &to);
  // Replaces the cached direct children of dir_path with children, pruning
  // any previously cached child subtrees absent from the fresh listing, and
  // marks dir_path's listing complete for file_ttl_us. When check_gen is true
  // and dir_path's mutation generation changed since expected_dir_gen, skips
  // the stale sync and returns false.
  bool sync_dir_children(const std::string &dir_path,
                         const std::vector<DriveItem> &children,
                         uint64_t expected_dir_gen = 0,
                         bool check_gen = false);
  // Marks dir_path (e.g. a freshly created empty directory) as having a
  // complete cached child set for file_ttl_us so absent child probes resolve
  // negatively without a remote lookup.
  void mark_dir_complete(const std::string &dir_path);

  // P0-2 (ByteFuse CompleteNameSet): Marks a freshly created directory as
  // owning a complete local filename set for new_dir_complete_ttl_us_ (default
  // 60s), independent of short file_ttl_us_. Subsequent create/mkdir inside
  // dir_path extends the set monotonically; any unlink/rename/remote listing
  // invalidates the whole directory so stale negative hits can never occur.
  void set_new_dir_complete_ttl_sec(uint64_t ttl_sec);
  void mark_new_dir_complete(const std::string &dir_path);
  uint64_t new_dir_negative_hits() const {
    return new_dir_neg_hits_.load(std::memory_order_relaxed);
  }
  size_t new_dir_complete_count();

  // P1-3 (ByteFuse nodetable-exact): Non-blocking read-only peek that never
  // mutates cache state or blocks on writers.
  enum class PeekStatus { kPresent, kNegative, kExpired, kAbsent, kLockBusy };
  PeekStatus try_peek_readonly(const std::string &path, DriveItem *out,
                               bool *in_new_dir_set_out = nullptr);

  // P1-2 (ByteFuse NodeTableBudget): Percentage of max_entries / max_bytes
  // reserved exclusively for Readdir (sync_dir_children) so ls / rm -rf can
  // still run when normal creates hit the soft cap (default 10%).
  void set_readdir_reserve_percent(uint32_t pct);
  uint64_t readdir_reserve_admissions() const {
    return readdir_reserve_admissions_.load(std::memory_order_relaxed);
  }

  // If dir_path has a live complete-directory snapshot, fills *out with all
  // non-negative direct children and returns true.
  bool list_complete_dir(const std::string &dir_path,
                         std::vector<DriveItem> *out);
  // Stale-while-revalidate variant: returns true if dir_path has a fresh OR
  // recently-expired complete listing (within stale_grace_us), setting
  // *is_stale_out = true when background refresh should be triggered.
  bool list_complete_dir_stale(const std::string &dir_path,
                               std::vector<DriveItem> *out,
                               bool *is_stale_out,
                               uint64_t stale_grace_us = 300ULL * 1000 * 1000);

  // Collects up to max_items live, non-negative cached direct children of
  // dir_path (even if the directory is not marked complete). Used for lazy
  // batch prefetching (e.g. Baidu filemetas dlink warm-up).
  void list_cached_dir_children(const std::string &dir_path,
                                std::vector<DriveItem> *out,
                                size_t max_items = 100);

  // Collects up to max_items live, non-negative cached direct children of
  // dir_path whose name is strictly greater than after_name, returned in
  // lexicographical name order without scanning earlier entries or nested
  // subdirectories.
  void list_cached_dir_children_after(const std::string &dir_path,
                                      const std::string &after_name,
                                      std::vector<DriveItem> *out,
                                      size_t max_items = 100);

  // Collects up to max_items expired (stale) positive direct children of
  // dir_path that are eligible for ID-based revalidation (have HTTP ETag or
  // Baidu fs_id > 0). Used to piggyback sibling stat refreshes into a single
  // provider batch RPC.
  void list_stale_dir_children(
      const std::string &dir_path,
      std::vector<std::pair<std::string, DriveItem>> *out,
      size_t max_items = 20);

  // Applies a single incremental remote change event using the item-ID reverse
  // index, updating/invalidating affected cached paths and complete-dir
  // snapshots. Appends affected mount paths to *invalidated_paths when non-null.
  // When is_protected_path returns true for a path (e.g. dirty/uploading in
  // UploadJournal), that path's local RYOW entry is preserved and not
  // invalidated by stale remote change events.
  // Returns false when the event is a verified unchanged self-echo of an
  // already-cached item at the same path (TTL refreshed in-place with zero
  // eviction/invalidation), or true when cache state changed or callers should
  // invalidate auxiliary caches (download URLs / read cache).
  bool apply_remote_change(
      const DriveChange &ch, bool provider_allows_dups,
      std::vector<std::string> *invalidated_paths = nullptr,
      const std::function<bool(const std::string &)> &is_protected_path =
          nullptr);

  // Clears all cached entries except "/" (used on delta resyncRequired reset).
  void clear_keeping_root();

  // Atomically persists non-negative, non-expired entries, complete-dir marks,
  // and optional remote change_token to a compact binary snapshot with CRC32
  // (mode 0600). Never holds mu_ during disk I/O.
  int save_snapshot(const std::string &file_path, Provider provider,
                    const std::string &scope_key,
                    const std::string &change_token);

  // Loads a previously saved snapshot matching provider and scope_key.
  // When allow_delta_resume is true and the snapshot carries a non-empty
  // change_token, restores entries regardless of wall-clock age so the caller
  // can immediately catch up via poll_changes(*change_token_out). Otherwise
  // rejects snapshots older than max_age_sec. Returns loaded entry count (>= 0)
  // or negative errno (-ENOENT if missing, -EIO on corruption/mismatch).
  int load_snapshot(const std::string &file_path, Provider provider,
                    const std::string &scope_key, uint64_t max_age_sec,
                    bool allow_delta_resume, std::string *change_token_out);

  // Looks up the cached normalized path for a remote item ID via reverse index.
  bool find_path_by_id(const std::string &id, std::string *path_out);

  void clear();
  size_t size();
  // Trims expired/negative entries first, then up to evict_fraction of cached
  // non-root file entries (preserving "/" and directories) under memory
  // pressure. Returns the number of evicted entries.
  size_t trim_for_memory_pressure(double evict_fraction = 0.25);
  uint64_t estimated_bytes();
  uint64_t max_bytes() const {
    return max_bytes_;
  }
  uint64_t total_cached_file_bytes();
  uint64_t mutation_version() const {
    return mutation_version_.load(std::memory_order_relaxed);
  }

 private:
  struct Entry {
    DriveItem item;
    uint64_t expire_at_us;
    bool is_negative = false;
  };

  static uint64_t now_us();
  static uint64_t estimate_entry_bytes(const std::string &path, const Entry &e);
  void ensure_capacity_locked(const std::string &path, uint64_t now,
                              bool is_readdir = false);
  void erase_id_index_locked(const std::string &path, const Entry &e);
  void put_locked(const std::string &path, const DriveItem &item, uint64_t now,
                  bool is_readdir = false);
  void erase_entry_locked(std::map<std::string, Entry>::iterator it);
  void erase_subtree_locked(const std::string &path,
                            bool preserve_parent_complete = false);
  void move_subtree_locked(const std::string &from, const std::string &to);
  void erase_complete_dirs_subtree_locked(const std::string &path);
  void drop_complete_dir_for_parent_locked(const std::string &path);
  void erase_new_dir_set_locked(std::string_view dir_path);
  void erase_new_dir_sets_subtree_locked(const std::string &path);
  void record_new_dir_child_locked(const std::string &child_path, uint64_t now);
  void trim_new_dir_sets_locked(uint64_t now);
  uint64_t dir_gen_locked(std::string_view dir_path) const;
  void bump_dir_gen_locked(std::string_view dir_path);
  void bump_parent_dir_gen_locked(const std::string &path);
  void bump_subtree_dir_gen_locked(const std::string &path);
  void bump_global_gen_locked();

  uint64_t complete_dir_ttl_us() const {
    return (dir_ttl_us_ > 0 && file_ttl_us_ > 0)
               ? std::max(dir_ttl_us_, file_ttl_us_)
               : 0;
  }

  const uint64_t dir_ttl_us_;
  const uint64_t file_ttl_us_;
  const uint64_t negative_ttl_us_;
  const size_t max_entries_;
  const uint64_t max_bytes_;
  const bool retain_expired_;
  const bool case_insensitive_;
  const bool block_norm_dupes_;

  std::shared_mutex mu_;
  uint64_t estimated_bytes_ = 0;
  std::map<std::string, Entry> map_;
  // Reverse index: immutable remote item ID -> cached normalized path.
  std::unordered_map<std::string, std::string> id_to_path_;
  // Reverse index: shortcut target ID -> cached normalized shortcut paths.
  std::unordered_map<std::string, std::unordered_set<std::string>>
      shortcut_target_to_paths_;
  // Directories whose full direct-child set is cached in map_ until the stored
  // steady_clock deadline (bounded by complete_dir_ttl_us()). Transparent
  // std::less<> allows zero-allocation std::string_view lookups on hot paths.
  std::map<std::string, uint64_t, std::less<>> complete_dirs_;
  // Per-directory monotonic mutation generations for stale listing/negative
  // rejection (M11). Every dir's effective generation is max(global_gen_,
  // dir_gen_[dir]).
  uint64_t gen_seq_ = 0;
  uint64_t global_gen_ = 0;
  std::map<std::string, uint64_t, std::less<>> dir_gen_;
  std::atomic<uint64_t> mutation_version_{0};

  // P0-2: Bounded FIFO CompleteNameSet for newly created directories.
  static constexpr size_t kMaxNewCompleteDirs = 10000;
  static constexpr size_t kMaxNewCompleteNamesTotal = 1000000;
  static constexpr size_t kMaxNewCompleteNamesPerDir = 10000;
  struct NewDirSet {
    uint64_t expire_at_us = 0;
    uint64_t generation = 0;
    std::unordered_set<std::string> names;
    std::list<std::string>::iterator fifo_it;
  };
  uint64_t new_dir_complete_ttl_us_ = 60ULL * 1000000ULL;
  std::list<std::string> new_dir_fifo_;
  std::unordered_map<std::string, NewDirSet> new_dir_sets_;
  size_t new_dir_total_names_ = 0;
  mutable std::atomic<uint64_t> new_dir_neg_hits_{0};

  // P1-2: Readdir escape reserve percentage (default 10%).
  uint32_t readdir_reserve_percent_ = 10;
  std::atomic<uint64_t> readdir_reserve_admissions_{0};
};

}  // namespace clouddrive
}  // namespace OssFileSystem

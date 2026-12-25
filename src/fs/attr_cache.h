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

#include <sys/stat.h>
#include <time.h>

#include <atomic>
#include <cstdint>
#include <functional>

namespace OssFileSystem {

// P18 (P1-6): Versioned AttrCache publication guard & ordered parent timestamp
// updater (inspired by ByteFuse/TosFuse lock-free remote getattr + TryInsertAttr
// anti-ABA guard).
//
// Callers capture an `AttrFetchToken` under a short shared lock before releasing
// `inode_lock` for remote HEAD/stat I/O. Upon return, `try_commit()` re-checks
// `(pub_version, object_epoch, binding_epoch)` under exclusive lock so stale
// remote responses that raced with concurrent writes/setattrs/renames are
// silently discarded instead of clobbering newer local metadata.
struct AttrFetchToken {
  uint64_t pub_version = 0;
  uint64_t object_epoch = 0;
  uint64_t binding_epoch = 0;
};

// P33-20 (ByteFuse 4806445de): Distinguish generic attr refresh from identical
// consecutive read-only Open replies so concurrent read-only opens preserve
// kernel page cache (`keep_cache`) without redundant purges, and separate
// `data_cache_dirty` from `attr_cache_dirty`.
enum class AttrPublishMode : uint8_t {
  kGeneral = 0,
  kReadOnlyOpen = 1,
};

struct AttrPublishResult {
  bool accepted = false;
  bool data_cache_dirty = false;
  bool attr_cache_dirty = false;
  bool keep_page_cache = true;
};

struct AttrCacheStats {
  uint64_t commits = 0;
  uint64_t stale_aborts = 0;
  uint64_t ro_open_keep_cache_hits = 0;
  uint64_t parent_time_updates = 0;
  uint64_t parent_time_skipped = 0;
};

class VersionedAttrCacheCoordinator {
 public:
  static VersionedAttrCacheCoordinator &global() {
    static VersionedAttrCacheCoordinator inst;
    return inst;
  }

  template <typename InodeT>
  static AttrFetchToken begin_fetch(const InodeT &inode) {
    AttrFetchToken tok;
    tok.pub_version = inode.attr_pub_version.load(std::memory_order_acquire);
    tok.object_epoch = inode.object_epoch.load(std::memory_order_acquire);
    tok.binding_epoch = inode.binding_epoch.load(std::memory_order_acquire);
    return tok;
  }

  template <typename T, typename = void>
  struct HasRoOpenInterval : std::false_type {};
  template <typename T>
  struct HasRoOpenInterval<
      T, std::void_t<decltype(std::declval<T &>().unchanged_ro_open_base_version),
                     decltype(std::declval<T &>().unchanged_ro_open_end_version)>>
      : std::true_type {};

  // Must be called with exclusive lock held on `inode.inode_lock`.
  // Returns true if the remote stat is still current and `apply_fn()` was run;
  // returns false if a concurrent local mutation superseded the fetch.
  template <typename InodeT, typename ApplyFn>
  bool try_commit(InodeT &inode, const AttrFetchToken &tok, ApplyFn &&apply_fn) {
    if (inode.is_stale.load(std::memory_order_acquire) ||
        inode.attr_pub_version.load(std::memory_order_acquire) !=
            tok.pub_version ||
        inode.object_epoch.load(std::memory_order_acquire) !=
            tok.object_epoch ||
        inode.binding_epoch.load(std::memory_order_acquire) !=
            tok.binding_epoch) {
      stale_aborts_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    apply_fn();
    inode.attr_pub_version.fetch_add(1, std::memory_order_acq_rel);
    if constexpr (HasRoOpenInterval<InodeT>::value) {
      inode.unchanged_ro_open_base_version = 0;
      inode.unchanged_ro_open_end_version = 0;
    }
    commits_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  // P33-20 (ByteFuse 4806445de): Extended commit supporting consecutive
  // identical `kReadOnlyOpen` runs (`[unchanged_ro_open_base_version,
  // unchanged_ro_open_end_version]`) and separate data vs attr invalidation.
  template <typename InodeT, typename ApplyFn>
  AttrPublishResult try_commit_ex(InodeT &inode, const AttrFetchToken &tok,
                                  AttrPublishMode mode, bool data_changed,
                                  bool attr_changed, ApplyFn &&apply_fn) {
    AttrPublishResult res{};
    if (inode.is_stale.load(std::memory_order_acquire) ||
        inode.object_epoch.load(std::memory_order_acquire) !=
            tok.object_epoch ||
        inode.binding_epoch.load(std::memory_order_acquire) !=
            tok.binding_epoch) {
      stale_aborts_.fetch_add(1, std::memory_order_relaxed);
      res.keep_page_cache = false;
      return res;
    }
    const uint64_t cur_v =
        inode.attr_pub_version.load(std::memory_order_acquire);
    const bool exact_match = (cur_v == tok.pub_version);
    const bool ro_run_match =
        (mode == AttrPublishMode::kReadOnlyOpen && !data_changed &&
         !attr_changed && inode.unchanged_ro_open_base_version != 0 &&
         tok.pub_version >= inode.unchanged_ro_open_base_version &&
         cur_v == inode.unchanged_ro_open_end_version);
    if (!exact_match && !ro_run_match) {
      stale_aborts_.fetch_add(1, std::memory_order_relaxed);
      res.keep_page_cache = false;
      return res;
    }
    apply_fn();
    const uint64_t new_v =
        inode.attr_pub_version.fetch_add(1, std::memory_order_acq_rel) + 1;
    res.accepted = true;
    res.data_cache_dirty = data_changed;
    res.attr_cache_dirty = attr_changed || data_changed;
    res.keep_page_cache = !data_changed;
    if (mode == AttrPublishMode::kReadOnlyOpen && !data_changed &&
        !attr_changed) {
      if (inode.unchanged_ro_open_base_version == 0 ||
          cur_v != inode.unchanged_ro_open_end_version) {
        inode.unchanged_ro_open_base_version = tok.pub_version;
      }
      inode.unchanged_ro_open_end_version = new_v;
      ro_open_keep_cache_hits_.fetch_add(1, std::memory_order_relaxed);
    } else {
      inode.unchanged_ro_open_base_version = 0;
      inode.unchanged_ro_open_end_version = 0;
    }
    commits_.fetch_add(1, std::memory_order_relaxed);
    return res;
  }

  static int compare_timespec(const struct timespec &a,
                              const struct timespec &b) {
    if (a.tv_sec != b.tv_sec) return (a.tv_sec < b.tv_sec) ? -1 : 1;
    if (a.tv_nsec != b.tv_nsec) return (a.tv_nsec < b.tv_nsec) ? -1 : 1;
    return 0;
  }

  template <typename T, typename = void>
  struct HasPosixCtimeUpdate : std::false_type {};
  template <typename T>
  struct HasPosixCtimeUpdate<
      T, std::void_t<decltype(std::declval<T &>().ensure_posix_ext()),
                     decltype(std::declval<T &>().set_ctime(
                         std::declval<struct timespec>()))>> : std::true_type {};

  // Orders asynchronous parent directory mtime updates by monotonic timestamp
  // so out-of-order background refreshes never regress parent directory mtime,
  // while authoritative local mutating ops (`is_local_mutation = true`)
  // unconditionally apply current wall-clock mtime & ctime even after an
  // explicit future utime(now+86400s) or prior chown/chmod setting posix_ext.
  template <typename InodeT>
  bool try_update_parent_time_ordered(InodeT &parent_inode,
                                      const struct timespec &candidate_mtime,
                                      bool is_local_mutation = false) {
    if (candidate_mtime.tv_sec <= 0) {
      parent_time_skipped_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    if (!is_local_mutation &&
        compare_timespec(candidate_mtime, parent_inode.attr.mtime) < 0) {
      parent_time_skipped_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    parent_inode.update_attr(parent_inode.attr.size, candidate_mtime);
    if constexpr (HasPosixCtimeUpdate<InodeT>::value) {
      if (is_local_mutation) {
        parent_inode.ensure_posix_ext();
        parent_inode.set_ctime(candidate_mtime);
      }
    }
    parent_time_updates_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  AttrCacheStats stats() const {
    AttrCacheStats s;
    s.commits = commits_.load(std::memory_order_relaxed);
    s.stale_aborts = stale_aborts_.load(std::memory_order_relaxed);
    s.ro_open_keep_cache_hits =
        ro_open_keep_cache_hits_.load(std::memory_order_relaxed);
    s.parent_time_updates =
        parent_time_updates_.load(std::memory_order_relaxed);
    s.parent_time_skipped =
        parent_time_skipped_.load(std::memory_order_relaxed);
    return s;
  }

  void reset_stats_for_test() {
    commits_.store(0, std::memory_order_relaxed);
    stale_aborts_.store(0, std::memory_order_relaxed);
    ro_open_keep_cache_hits_.store(0, std::memory_order_relaxed);
    parent_time_updates_.store(0, std::memory_order_relaxed);
    parent_time_skipped_.store(0, std::memory_order_relaxed);
  }

 private:
  std::atomic<uint64_t> commits_{0};
  std::atomic<uint64_t> stale_aborts_{0};
  std::atomic<uint64_t> ro_open_keep_cache_hits_{0};
  std::atomic<uint64_t> parent_time_updates_{0};
  std::atomic<uint64_t> parent_time_skipped_{0};
};

}  // namespace OssFileSystem

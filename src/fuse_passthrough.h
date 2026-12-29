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

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <functional>
#include <list>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {

// Parses Linux sysfs boolean values such as /sys/module/fuse/parameters/enable_uring
// ("1", "Y", "y", "true" -> true; "0", "N", "n", "false", empty -> false).
inline bool parse_fuse_uring_sysfs_value(std::string_view raw) {
  while (!raw.empty() &&
         (raw.front() == ' ' || raw.front() == '\t' || raw.front() == '\r' ||
          raw.front() == '\n')) {
    raw.remove_prefix(1);
  }
  while (!raw.empty() &&
         (raw.back() == ' ' || raw.back() == '\t' || raw.back() == '\r' ||
          raw.back() == '\n')) {
    raw.remove_suffix(1);
  }
  if (raw.empty()) return false;
  return raw == "1" || raw == "Y" || raw == "y" || raw == "true" ||
         raw == "TRUE";
}

// Probes whether the running Linux kernel has FUSE-over-io_uring enabled
// (Linux 6.14+ /sys/module/fuse/parameters/enable_uring == 1/Y).
inline bool is_kernel_fuse_uring_enabled(
    const char *sysfs_path = "/sys/module/fuse/parameters/enable_uring") {
  if (!sysfs_path || !*sysfs_path) return false;
  std::ifstream in(sysfs_path);
  if (!in.is_open()) return false;
  std::string line;
  std::getline(in, line);
  return parse_fuse_uring_sysfs_value(line);
}

// Tracks per-inode shared backing_id (Linux 6.9+ FUSE_PASSTHROUGH) and
// per-handle open modes across concurrent FUSE workers.
//
// Kernel invariants enforced:
//  1. At most one active backing_id per inode, reused across concurrent
//     read-only opens of the same content version.
//  2. Mutual exclusion with concurrent non-passthrough opens on the same
//     inode (Linux 6.9+ rejects mixing FUSE_I_CACHE_IO and FUSE_I_PASSTHROUGH
//     with -EBUSY).
//  3. Exact refcounting: close_backing_fn is invoked exactly once when the
//     last passthrough handle for an inode is released (or on open rollback).
//  4. Content invalidation on write/setattr/unlink/rename prevents new opens
//     from attaching to a stale backing_id while active readers keep reading
//     their consistent snapshot until close.
//  5. Graceful mount-wide auto-disable if the kernel rejects
//     FUSE_DEV_IOC_BACKING_OPEN with EPERM/EACCES/ENOTSUP/ENOSYS/EOPNOTSUPP.
class FusePassthroughTracker {
 public:
  // Callback signature to register a backing fd with the kernel:
  // sets *backing_id_out (> 0 on success) and *errno_out on failure.
  // Returns true on success.
  using OpenBackingFn =
      std::function<bool(int32_t *backing_id_out, int *errno_out)>;
  // Callback signature to release a kernel backing_id (FUSE_DEV_IOC_BACKING_CLOSE).
  using CloseBackingFn = std::function<void(int32_t backing_id)>;

  struct Stats {
    uint64_t attach_hits = 0;
    uint64_t attach_reuses = 0;
    uint64_t attach_misses = 0;
    uint64_t active_backing_ids = 0;
    uint64_t pooled_backing_ids = 0;
    uint64_t pool_reuses = 0;
    uint64_t pool_evictions = 0;
    bool disabled = false;
    uint64_t active_handles = 0;
    uint64_t peak_active_backing_ids = 0;
    uint64_t peak_active_handles = 0;
    uint64_t fdstore_reuses = 0;
    uint64_t conflict_ebusy = 0;
  };

  struct UpgradeBackingSnapshot {
    uint64_t nodeid = 0;
    int32_t backing_id = 0;
    std::string version;
    bool invalidated = false;
  };

  struct UpgradeHandleSnapshot {
    uint64_t fh = 0;
    uint64_t nodeid = 0;
    bool is_passthrough = false;
    bool is_write_passthrough = false;
  };

  void set_idle_pool_capacity(size_t cap,
                              const CloseBackingFn &close_backing_fn = {}) {
    std::vector<int32_t> to_close;
    {
      std::lock_guard<std::mutex> lk(mu_);
      idle_pool_capacity_ = cap;
      while (idle_lru_.size() > idle_pool_capacity_) {
        auto &back = idle_lru_.back();
        if (back.backing_id > 0) to_close.push_back(back.backing_id);
        idle_index_.erase(back.ino);
        idle_lru_.pop_back();
        pool_evictions_.fetch_add(1, std::memory_order_relaxed);
      }
    }
    if (close_backing_fn) {
      for (int32_t bid : to_close) close_backing_fn(bid);
    }
  }

  size_t idle_pool_capacity() const {
    std::lock_guard<std::mutex> lk(mu_);
    return idle_pool_capacity_;
  }

  // Evicts any idle pooled RO backing_id for ino and closes it outside mu_.
  void evict_idle_inode(uint64_t ino, const CloseBackingFn &close_backing_fn) {
    int32_t bid_to_close = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto iit = idle_index_.find(ino);
      if (iit != idle_index_.end()) {
        bid_to_close = iit->second->backing_id;
        idle_lru_.erase(iit->second);
        idle_index_.erase(iit);
        pool_evictions_.fetch_add(1, std::memory_order_relaxed);
      }
    }
    if (bid_to_close > 0) {
      if (close_backing_fn) close_backing_fn(bid_to_close);
      maybe_persist_fdstore();
    }
  }

  // Drains all idle pooled RO backing_ids (e.g. before smooth upgrade handoff).
  void drain_idle_pool(const CloseBackingFn &close_backing_fn) {
    std::vector<int32_t> to_close;
    {
      std::lock_guard<std::mutex> lk(mu_);
      to_close.reserve(idle_lru_.size());
      for (const auto &e : idle_lru_) {
        if (e.backing_id > 0) to_close.push_back(e.backing_id);
      }
      idle_lru_.clear();
      idle_index_.clear();
    }
    if (close_backing_fn) {
      for (int32_t bid : to_close) close_backing_fn(bid);
    }
  }

  void reset() {
    {
      std::lock_guard<std::mutex> lk(mu_);
      inodes_.clear();
      handles_.clear();
      idle_lru_.clear();
      idle_index_.clear();
      conflict_cooldown_until_.clear();
      active_backing_ids_ = 0;
      total_write_passthrough_opens_ = 0;
      write_pt_frozen_ = false;
      disabled_.store(false, std::memory_order_relaxed);
      attach_hits_.store(0, std::memory_order_relaxed);
      attach_reuses_.store(0, std::memory_order_relaxed);
      attach_misses_.store(0, std::memory_order_relaxed);
      pool_reuses_.store(0, std::memory_order_relaxed);
      pool_evictions_.store(0, std::memory_order_relaxed);
      fdstore_reuses_.store(0, std::memory_order_relaxed);
      conflict_ebusy_.store(0, std::memory_order_relaxed);
      peak_active_backing_ids_ = 0;
      peak_active_handles_ = 0;
    }
    release_cv_.notify_all();
  }

  static constexpr uint64_t kDefaultConflictCooldownMs = 120000;

  // Records a passthrough/non-passthrough open conflict (-EBUSY). When ino != 0,
  // places that inode in a bounded read-only passthrough cooldown so POSIX
  // reader+writer patterns (e.g. `rsync --inplace` opening O_RDONLY then
  // O_WRONLY on the same inode) succeed cleanly on retry instead of looping on
  // EBUSY forever.
  void record_conflict_ebusy(uint64_t ino = 0,
                             uint64_t cooldown_ms_override = 0) {
    conflict_ebusy_.fetch_add(1, std::memory_order_relaxed);
    if (ino == 0) return;
    std::lock_guard<std::mutex> lk(mu_);
    const uint64_t cd_ms = (cooldown_ms_override > 0) ? cooldown_ms_override
                                                      : conflict_cooldown_ms_;
    if (cd_ms > 0) {
      const auto now = std::chrono::steady_clock::now();
      if (conflict_cooldown_until_.size() >= 4096) {
        for (auto it = conflict_cooldown_until_.begin();
             it != conflict_cooldown_until_.end();) {
          if (now >= it->second) {
            it = conflict_cooldown_until_.erase(it);
          } else {
            ++it;
          }
        }
        if (conflict_cooldown_until_.size() >= 4096) {
          conflict_cooldown_until_.erase(conflict_cooldown_until_.begin());
        }
      }
      conflict_cooldown_until_[ino] = now + std::chrono::milliseconds(cd_ms);
    }
    auto it = inodes_.find(ino);
    if (it != inodes_.end()) {
      it->second.invalidated = true;
    }
  }

  void set_conflict_cooldown_ms(uint64_t cooldown_ms) {
    std::lock_guard<std::mutex> lk(mu_);
    conflict_cooldown_ms_ = cooldown_ms;
  }

  bool is_in_conflict_cooldown(uint64_t ino) const {
    std::lock_guard<std::mutex> lk(mu_);
    return is_in_conflict_cooldown_locked(ino);
  }

  void set_fdstore_persist_path(const std::string &path) {
    {
      std::lock_guard<std::mutex> lk(persist_mu_);
      persist_path_ = path;
      persist_enabled_.store(!path.empty(), std::memory_order_release);
    }
    if (!path.empty()) {
      maybe_persist_fdstore();
    }
  }

  bool is_disabled() const {
    return disabled_.load(std::memory_order_relaxed);
  }

  bool has_active_passthrough(uint64_t ino) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = inodes_.find(ino);
    return it != inodes_.end() && it->second.passthrough_opens > 0;
  }

  bool has_active_write_passthrough() const {
    std::lock_guard<std::mutex> lk(mu_);
    return total_write_passthrough_opens_ > 0;
  }

  // Smooth upgrade write-passthrough freeze: atomically refuses new
  // write-passthrough attaches if no write-passthrough handles are active.
  // P34-7: Enforces a 3-second auto-thaw lease so a crashed upgrade peer can
  // never permanently wedge write-passthrough on the surviving live mount.
  bool try_begin_write_pt_freeze(uint64_t lease_ms = 3000) {
    std::lock_guard<std::mutex> lk(mu_);
    if (total_write_passthrough_opens_ > 0) {
      return false;
    }
    write_pt_frozen_ = true;
    write_pt_freeze_deadline_ =
        std::chrono::steady_clock::now() +
        std::chrono::milliseconds(std::max<uint64_t>(1, lease_ms));
    return true;
  }

  void cancel_write_pt_freeze() {
    std::lock_guard<std::mutex> lk(mu_);
    write_pt_frozen_ = false;
  }

  bool is_write_pt_frozen() const {
    std::lock_guard<std::mutex> lk(mu_);
    return is_write_pt_frozen_locked();
  }

  // Waits up to timeout_ms for active passthrough handles on ino to finish
  // their asynchronous FUSE_RELEASE and drop to 0. Returns true if drained.
  bool wait_for_passthrough_drain(uint64_t ino, int timeout_ms) {
    std::unique_lock<std::mutex> lk(mu_);
    auto is_drained = [this, ino]() {
      auto it = inodes_.find(ino);
      return it == inodes_.end() || it->second.passthrough_opens == 0;
    };
    if (is_drained()) return true;
    if (timeout_ms <= 0) return false;
    return release_cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                                is_drained);
  }

  // Atomically reserves an upcoming mutating/non-RO open on ino BEFORE the
  // filesystem executes O_TRUNC/open(), preventing any concurrent RO open from
  // attaching FOPEN_PASSTHROUGH in the window before fh is registered.
  // Fails (returning false without mutating state) if active passthrough
  // handles currently exist on ino; evicts any idle pooled RO backing_id.
  bool try_reserve_mutating_open(uint64_t ino,
                                 const CloseBackingFn &close_backing_fn = {}) {
    int32_t idle_bid_to_close = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = inodes_.find(ino);
      if (it != inodes_.end() && it->second.passthrough_opens > 0) {
        return false;
      }
      auto pit = idle_index_.find(ino);
      if (pit != idle_index_.end()) {
        idle_bid_to_close = pit->second->backing_id;
        idle_lru_.erase(pit->second);
        idle_index_.erase(pit);
        pool_evictions_.fetch_add(1, std::memory_order_relaxed);
      }
      auto &st = inodes_[ino];
      st.pending_non_pt_opens++;
      st.invalidated = true;
    }
    if (idle_bid_to_close > 0) {
      if (close_backing_fn) close_backing_fn(idle_bid_to_close);
      maybe_persist_fdstore();
    }
    return true;
  }

  void release_mutating_open_reservation(uint64_t ino) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = inodes_.find(ino);
    if (it == inodes_.end()) return;
    auto &st = it->second;
    if (st.pending_non_pt_opens > 0) st.pending_non_pt_opens--;
    if (st.passthrough_opens == 0 && st.non_passthrough_opens == 0 &&
        st.pending_non_pt_opens == 0) {
      inodes_.erase(it);
    }
  }

  // Attempts to reuse an already-active read-only passthrough backing_id on
  // ino (even if the local cache file was evicted after the first open).
  // If expected_version is non-empty, requires exact version match.
  // Does not mutate state on false return.
  bool try_reuse_active_ro(uint64_t ino, uint64_t fh,
                           const std::string &expected_version,
                           int32_t *backing_id_out) {
    if (!backing_id_out) return false;
    *backing_id_out = 0;
    bool reused = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (is_in_conflict_cooldown_locked(ino)) return false;
      auto it = inodes_.find(ino);
      if (it == inodes_.end()) return false;
      auto &st = it->second;
      if (st.non_passthrough_opens == 0 && st.pending_non_pt_opens == 0 &&
          st.passthrough_opens > 0 && !st.is_write_passthrough &&
          !st.invalidated && st.backing_id > 0 &&
          (expected_version.empty() || st.version == expected_version)) {
        st.passthrough_opens++;
        handles_[fh] = HandleEntry{ino, true, false};
        record_peaks_locked();
        *backing_id_out = st.backing_id;
        attach_hits_.fetch_add(1, std::memory_order_relaxed);
        attach_reuses_.fetch_add(1, std::memory_order_relaxed);
        if (st.from_fdstore) {
          fdstore_reuses_.fetch_add(1, std::memory_order_relaxed);
        }
        reused = true;
      }
    }
    if (reused) {
      maybe_persist_fdstore();
    }
    return reused;
  }

  // Atomically records fh as a non-passthrough open ONLY if no passthrough
  // handles are active on ino (Linux 6.9+/7.x rejects mixing passthrough and
  // non-passthrough opens with -EIO). Returns false without mutating state
  // if passthrough handles are active on ino.
  bool try_register_non_passthrough(
      uint64_t ino, uint64_t fh,
      const CloseBackingFn &close_backing_fn = {}) {
    int32_t idle_bid_to_close = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (handles_.count(fh) > 0) return true;
      auto it = inodes_.find(ino);
      if (it != inodes_.end() && it->second.passthrough_opens > 0) {
        return false;
      }
      auto iit = idle_index_.find(ino);
      if (iit != idle_index_.end()) {
        idle_bid_to_close = iit->second->backing_id;
        idle_lru_.erase(iit->second);
        idle_index_.erase(iit);
        pool_evictions_.fetch_add(1, std::memory_order_relaxed);
      }
      auto &st = inodes_[ino];
      st.non_passthrough_opens++;
      handles_[fh] = HandleEntry{ino, false, false};
    }
    if (idle_bid_to_close > 0) {
      if (close_backing_fn) close_backing_fn(idle_bid_to_close);
      maybe_persist_fdstore();
    }
    return true;
  }

  // Records a non-passthrough open handle (e.g., writable open, cache miss,
  // or direct_io) so subsequent concurrent opens on the same inode will not
  // attempt to attach FOPEN_PASSTHROUGH and trigger kernel -EBUSY/-EIO.
  void on_non_passthrough_open(uint64_t ino, uint64_t fh) {
    std::lock_guard<std::mutex> lk(mu_);
    if (handles_.count(fh) > 0) return;
    auto &st = inodes_[ino];
    st.non_passthrough_opens++;
    handles_[fh] = HandleEntry{ino, false, false};
  }

  // Attempts to attach (or reuse) a kernel backing_id for handle fh.
  // Returns true with *backing_id_out > 0 on passthrough attach.
  // When conflict_with_active_pt_out != nullptr:
  //   - On false return, fh is NOT inserted into handles_ (caller handles
  //     conflict drain/EBUSY or explicit try_register_non_passthrough).
  //   - *conflict_with_active_pt_out is set true iff an active incompatible
  //     passthrough handle on ino prevented attaching.
  // When conflict_with_active_pt_out == nullptr (legacy mode):
  //   - On false return, fh is recorded as a non-passthrough open.
  bool try_attach(uint64_t ino, uint64_t fh, const std::string &version,
                  const OpenBackingFn &open_backing_fn,
                  const CloseBackingFn &close_backing_fn,
                  int32_t *backing_id_out, bool is_write_pt = false,
                  bool *conflict_with_active_pt_out = nullptr) {
    if (conflict_with_active_pt_out) *conflict_with_active_pt_out = false;
    if (!backing_id_out) return false;
    *backing_id_out = 0;
    const bool strict_conflict = (conflict_with_active_pt_out != nullptr);

    if (disabled_.load(std::memory_order_relaxed) || version.empty()) {
      if (strict_conflict) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = inodes_.find(ino);
        if (it != inodes_.end() && it->second.passthrough_opens > 0) {
          *conflict_with_active_pt_out = true;
        }
      } else {
        on_non_passthrough_open(ino, fh);
      }
      return false;
    }

    int32_t stale_pooled_bid = 0;
    bool reused_fastpath = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if ((is_write_pt && is_write_pt_frozen_locked()) ||
          (!is_write_pt && is_in_conflict_cooldown_locked(ino))) {
        auto it = inodes_.find(ino);
        if (strict_conflict && it != inodes_.end() &&
            it->second.passthrough_opens > 0) {
          *conflict_with_active_pt_out = true;
        }
        if (!strict_conflict) {
          auto &st = inodes_[ino];
          st.non_passthrough_opens++;
          handles_[fh] = HandleEntry{ino, false, false};
        }
        attach_misses_.fetch_add(1, std::memory_order_relaxed);
        return false;
      }
      auto it = inodes_.find(ino);
      if (it != inodes_.end()) {
        auto &st = it->second;
        const bool blocked_by_pending =
            (!is_write_pt && st.pending_non_pt_opens > 0) ||
            (is_write_pt && st.pending_non_pt_opens > 1);
        if (st.non_passthrough_opens > 0 || blocked_by_pending) {
          if (!strict_conflict) {
            st.non_passthrough_opens++;
            handles_[fh] = HandleEntry{ino, false, false};
          }
          attach_misses_.fetch_add(1, std::memory_order_relaxed);
          return false;
        }
        if (st.passthrough_opens > 0) {
          if (!is_write_pt && !st.is_write_passthrough && !st.invalidated &&
              st.backing_id > 0 && st.version == version) {
            st.passthrough_opens++;
            handles_[fh] = HandleEntry{ino, true, false};
            record_peaks_locked();
            *backing_id_out = st.backing_id;
            attach_hits_.fetch_add(1, std::memory_order_relaxed);
            attach_reuses_.fetch_add(1, std::memory_order_relaxed);
            if (st.from_fdstore) {
              fdstore_reuses_.fetch_add(1, std::memory_order_relaxed);
            }
            reused_fastpath = true;
          } else {
            // Existing passthrough opens belong to an older/invalidated version
            // or incompatible write-passthrough; cannot attach a second
            // backing_id or mix non-passthrough concurrently on the same inode.
            if (strict_conflict) {
              *conflict_with_active_pt_out = true;
            } else {
              st.non_passthrough_opens++;
              handles_[fh] = HandleEntry{ino, false, false};
            }
            attach_misses_.fetch_add(1, std::memory_order_relaxed);
            return false;
          }
        }
      }
      if (!reused_fastpath) {
      // P1-1: Fast-path reuse from bounded idle RO backing_id LRU pool (skips
      // FUSE_DEV_IOC_BACKING_OPEN kernel ioctl on repeated sequential opens).
      auto pit = idle_index_.find(ino);
      if (pit != idle_index_.end()) {
        IdleBacking pooled = *pit->second;
        idle_lru_.erase(pit->second);
        idle_index_.erase(pit);
        if (!is_write_pt && pooled.backing_id > 0 && pooled.version == version) {
          auto &st = inodes_[ino];
          set_inode_backing_id_locked(st, pooled.backing_id);
          st.version = std::move(pooled.version);
          st.invalidated = false;
          st.is_write_passthrough = false;
          st.from_fdstore = pooled.from_fdstore;
          st.passthrough_opens = 1;
          handles_[fh] = HandleEntry{ino, true, false};
          record_peaks_locked();
          *backing_id_out = st.backing_id;
          attach_hits_.fetch_add(1, std::memory_order_relaxed);
          attach_reuses_.fetch_add(1, std::memory_order_relaxed);
          pool_reuses_.fetch_add(1, std::memory_order_relaxed);
          if (st.from_fdstore) {
            fdstore_reuses_.fetch_add(1, std::memory_order_relaxed);
          }
          reused_fastpath = true;
        } else {
          // Version changed or writable open requested: evict stale pooled id.
          stale_pooled_bid = pooled.backing_id;
          pool_evictions_.fetch_add(1, std::memory_order_relaxed);
        }
      }
      }
    }
    if (reused_fastpath) {
      maybe_persist_fdstore();
      return true;
    }
    if (stale_pooled_bid > 0 && close_backing_fn) {
      close_backing_fn(stale_pooled_bid);
    }

    // No active opens on this inode; perform backing registration outside mu_.
    int32_t new_bid = 0;
    int err = 0;
    bool ok = open_backing_fn && open_backing_fn(&new_bid, &err);
    if (!ok || new_bid <= 0) {
      if (err == EPERM || err == EACCES || err == ENOTSUP || err == ENOSYS ||
          err == EOPNOTSUPP) {
        disabled_.store(true, std::memory_order_relaxed);
      }
      if (strict_conflict) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = inodes_.find(ino);
        if (it != inodes_.end() && it->second.passthrough_opens > 0) {
          *conflict_with_active_pt_out = true;
        }
      } else {
        on_non_passthrough_open(ino, fh);
      }
      attach_misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }

    int32_t redundant_bid_to_close = 0;
    int32_t raced_idle_bid_to_close = 0;
    bool attached = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto &st = inodes_[ino];
      if ((is_write_pt && is_write_pt_frozen_locked()) ||
          (!is_write_pt && is_in_conflict_cooldown_locked(ino))) {
        redundant_bid_to_close = new_bid;
        if (strict_conflict && st.passthrough_opens > 0) {
          *conflict_with_active_pt_out = true;
        } else if (!strict_conflict) {
          st.non_passthrough_opens++;
          handles_[fh] = HandleEntry{ino, false, false};
        }
        if (st.passthrough_opens == 0 && st.non_passthrough_opens == 0 &&
            st.pending_non_pt_opens == 0) {
          inodes_.erase(ino);
        }
      } else if (st.non_passthrough_opens > 0 ||
                 (!is_write_pt && st.pending_non_pt_opens > 0) ||
                 (is_write_pt && st.pending_non_pt_opens > 1)) {
        // Another thread opened non-passthrough or reserved a mutating open
        // while we ran the ioctl.
        redundant_bid_to_close = new_bid;
        if (!strict_conflict) {
          st.non_passthrough_opens++;
          handles_[fh] = HandleEntry{ino, false, false};
        }
      } else if (st.passthrough_opens > 0) {
        if (!is_write_pt && !st.is_write_passthrough && !st.invalidated &&
            st.backing_id > 0 && st.version == version) {
          // Another thread registered the same version first; share its ID.
          redundant_bid_to_close = new_bid;
          st.passthrough_opens++;
          handles_[fh] = HandleEntry{ino, true, false};
          record_peaks_locked();
          *backing_id_out = st.backing_id;
          attached = true;
          attach_reuses_.fetch_add(1, std::memory_order_relaxed);
        } else {
          redundant_bid_to_close = new_bid;
          if (strict_conflict) {
            *conflict_with_active_pt_out = true;
          } else {
            st.non_passthrough_opens++;
            handles_[fh] = HandleEntry{ino, false, false};
          }
        }
      } else {
        // Evict any idle pooled backing_id that raced into idle_index_[ino]
        // while open_backing_fn ran outside mu_ (H12).
        auto pit = idle_index_.find(ino);
        if (pit != idle_index_.end()) {
          raced_idle_bid_to_close = pit->second->backing_id;
          idle_lru_.erase(pit->second);
          idle_index_.erase(pit);
          pool_evictions_.fetch_add(1, std::memory_order_relaxed);
        }
        set_inode_backing_id_locked(st, new_bid);
        st.version = version;
        st.invalidated = false;
        st.is_write_passthrough = is_write_pt;
        st.passthrough_opens = 1;
        if (is_write_pt) total_write_passthrough_opens_++;
        handles_[fh] = HandleEntry{ino, true, is_write_pt};
        record_peaks_locked();
        *backing_id_out = new_bid;
        attached = true;
      }
    }

    if (raced_idle_bid_to_close > 0 && close_backing_fn) {
      close_backing_fn(raced_idle_bid_to_close);
    }
    if (redundant_bid_to_close > 0 && close_backing_fn) {
      close_backing_fn(redundant_bid_to_close);
    }
    if (attached) {
      attach_hits_.fetch_add(1, std::memory_order_relaxed);
      maybe_persist_fdstore();
    } else {
      attach_misses_.fetch_add(1, std::memory_order_relaxed);
    }
    return attached;
  }

  // Releases handle fh (from ossfs2_release or interrupted fuse_reply_open).
  // Retains clean RO backing_ids in the bounded idle LRU pool when enabled;
  // invokes close_backing_fn outside mu_ on write-pt release, invalidation,
  // disabled pool, or LRU eviction.
  void on_release(uint64_t fh, const CloseBackingFn &close_backing_fn,
                  bool allow_pool = true) {
    // P65 (G63-P0-24): Collect ALL evicted/replaced backing_ids in a vector so
    // replacing an existing idle entry AND evicting the LRU tail never leaks a
    // second kernel backing_id.
    std::vector<int32_t> bids_to_close;
    bool drained_passthrough = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto hit = handles_.find(fh);
      if (hit == handles_.end()) return;
      const HandleEntry he = hit->second;
      handles_.erase(hit);

      auto iit = inodes_.find(he.ino);
      if (iit != inodes_.end()) {
        auto &st = iit->second;
        if (he.is_passthrough) {
          if (st.passthrough_opens > 0) st.passthrough_opens--;
          if (he.is_write_passthrough && total_write_passthrough_opens_ > 0) {
            total_write_passthrough_opens_--;
          }
          if (st.passthrough_opens == 0) {
            drained_passthrough = true;
            const bool was_write_pt = st.is_write_passthrough;
            st.is_write_passthrough = false;
            if (st.backing_id > 0) {
              if (allow_pool && !was_write_pt && !st.invalidated &&
                  !write_pt_frozen_ && idle_pool_capacity_ > 0 &&
                  !st.version.empty() && st.non_passthrough_opens == 0 &&
                  st.pending_non_pt_opens == 0) {
                auto old_pit = idle_index_.find(he.ino);
                if (old_pit != idle_index_.end()) {
                  if (old_pit->second->backing_id > 0) {
                    bids_to_close.push_back(old_pit->second->backing_id);
                  }
                  idle_lru_.erase(old_pit->second);
                  idle_index_.erase(old_pit);
                }
                idle_lru_.push_front(IdleBacking{he.ino, st.backing_id,
                                                 std::move(st.version),
                                                 st.from_fdstore});
                idle_index_[he.ino] = idle_lru_.begin();
                while (idle_lru_.size() > idle_pool_capacity_) {
                  auto &evicted = idle_lru_.back();
                  if (evicted.backing_id > 0) {
                    bids_to_close.push_back(evicted.backing_id);
                  }
                  idle_index_.erase(evicted.ino);
                  idle_lru_.pop_back();
                  pool_evictions_.fetch_add(1, std::memory_order_relaxed);
                }
              } else {
                bids_to_close.push_back(st.backing_id);
              }
              set_inode_backing_id_locked(st, 0);
              st.version.clear();
              st.invalidated = false;
            }
          }
        } else {
          if (st.non_passthrough_opens > 0) st.non_passthrough_opens--;
        }
        if (st.passthrough_opens == 0 && st.non_passthrough_opens == 0 &&
            st.pending_non_pt_opens == 0) {
          inodes_.erase(iit);
        }
      }
    }
    if (close_backing_fn) {
      for (int32_t bid : bids_to_close) {
        if (bid > 0) close_backing_fn(bid);
      }
    }
    if (drained_passthrough) {
      release_cv_.notify_all();
    }
    maybe_persist_fdstore();
  }

  // Prevents any future open from reusing an existing backing_id for ino,
  // and evicts any idle pooled RO backing_id for ino immediately.
  void invalidate_inode(uint64_t ino,
                        const CloseBackingFn &close_backing_fn = {}) {
    int32_t idle_bid_to_close = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = inodes_.find(ino);
      if (it != inodes_.end()) {
        it->second.invalidated = true;
      }
      auto pit = idle_index_.find(ino);
      if (pit != idle_index_.end()) {
        idle_bid_to_close = pit->second->backing_id;
        idle_lru_.erase(pit->second);
        idle_index_.erase(pit);
        pool_evictions_.fetch_add(1, std::memory_order_relaxed);
      }
    }
    if (idle_bid_to_close > 0 && close_backing_fn) {
      close_backing_fn(idle_bid_to_close);
    }
    maybe_persist_fdstore();
  }

  // Exports active backing_ids and handle bindings for smooth upgrade handoff.
  void snapshot_for_upgrade(std::vector<UpgradeBackingSnapshot> *backings,
                            std::vector<UpgradeHandleSnapshot> *handles) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (backings) {
      backings->clear();
      for (const auto &kv : inodes_) {
        if (kv.second.backing_id > 0 && kv.second.passthrough_opens > 0) {
          backings->push_back(UpgradeBackingSnapshot{
              kv.first, kv.second.backing_id, kv.second.version,
              kv.second.invalidated});
        }
      }
    }
    if (handles) {
      handles->clear();
      handles->reserve(handles_.size());
      for (const auto &kv : handles_) {
        handles->push_back(UpgradeHandleSnapshot{
            kv.first, kv.second.ino, kv.second.is_passthrough,
            kv.second.is_write_passthrough});
      }
    }
  }

  // Restores kernel-owned backing_ids and handle refcounts in the new process
  // immediately after replay_fuse_init_for_upgrade().
  void restore_from_upgrade(const std::vector<UpgradeBackingSnapshot> &backings,
                            const std::vector<UpgradeHandleSnapshot> &handles,
                            const CloseBackingFn &close_backing_fn = {}) {
    std::vector<int32_t> orphan_bids;
    {
      std::lock_guard<std::mutex> lk(mu_);
      inodes_.clear();
      handles_.clear();
      total_write_passthrough_opens_ = 0;
      write_pt_frozen_ = false;
      for (const auto &b : backings) {
        if (b.backing_id <= 0) continue;
        auto &st = inodes_[b.nodeid];
        if (st.backing_id > 0 && st.backing_id != b.backing_id) {
          orphan_bids.push_back(st.backing_id);
        }
        st.backing_id = b.backing_id;
        st.version = b.version;
        st.invalidated = b.invalidated;
        st.passthrough_opens = 0;
        st.non_passthrough_opens = 0;
        st.is_write_passthrough = false;
      }
      for (const auto &h : handles) {
        if (handles_.count(h.fh) > 0) continue;
        auto &st = inodes_[h.nodeid];
        if (h.is_passthrough && st.backing_id > 0) {
          st.passthrough_opens++;
          if (h.is_write_passthrough) {
            st.is_write_passthrough = true;
            total_write_passthrough_opens_++;
          }
          handles_[h.fh] =
              HandleEntry{h.nodeid, true, h.is_write_passthrough};
        } else {
          st.non_passthrough_opens++;
          handles_[h.fh] = HandleEntry{h.nodeid, false, false};
        }
      }
      for (auto it = inodes_.begin(); it != inodes_.end();) {
        if (it->second.passthrough_opens == 0 &&
            it->second.non_passthrough_opens == 0) {
          if (it->second.backing_id > 0) {
            orphan_bids.push_back(it->second.backing_id);
          }
          it = inodes_.erase(it);
        } else {
          ++it;
        }
      }
      recount_active_backing_ids_locked();
    }
    if (close_backing_fn) {
      for (int32_t bid : orphan_bids) {
        if (bid > 0) close_backing_fn(bid);
      }
    }
  }

  // Persists active + idle pooled backing_ids and handle bindings atomically
  // so systemd FDSTORE=1 SIGKILL recovery reuses live kernel backing_ids
  // (preventing Linux 7.x fuse_inode_backing_set -EBUSY / -EIO conflicts when
  // pre-crash held_fd remains open across restart).
  bool save_fdstore_state_file(const std::string &path) const {
    if (path.empty()) return false;
    std::ostringstream oss;
    oss << "OSSFS2_PT_FDSTORE_V1\n";
    {
      std::lock_guard<std::mutex> lk(mu_);
      for (const auto &kv : inodes_) {
        if (kv.second.backing_id > 0 && kv.second.passthrough_opens > 0) {
          oss << "A " << kv.first << ' ' << kv.second.backing_id << ' '
              << (kv.second.invalidated ? 1 : 0) << ' ' << kv.second.version
              << '\n';
        }
      }
      for (const auto &ib : idle_lru_) {
        if (ib.backing_id > 0) {
          oss << "I " << ib.ino << ' ' << ib.backing_id << ' ' << ib.version
              << '\n';
        }
      }
      for (const auto &kv : handles_) {
        oss << "H " << kv.first << ' ' << kv.second.ino << ' '
            << (kv.second.is_passthrough ? 1 : 0) << ' '
            << (kv.second.is_write_passthrough ? 1 : 0) << '\n';
      }
    }
    const std::string data = oss.str();
    static std::atomic<uint64_t> tmp_seq{0};
    const std::string tmp =
        path + ".tmp." + std::to_string(static_cast<long>(::getpid())) + "." +
        std::to_string(tmp_seq.fetch_add(1, std::memory_order_relaxed));
    std::lock_guard<std::mutex> plk(persist_io_mu_);
    // P73 (G71-P0-21): O_EXCL | O_NOFOLLOW + fstat(S_ISREG) prevents /tmp
    // symlink clobber attacks on fdstore state files.
    int fd = ::open(tmp.c_str(),
                    O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return false;
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
      ::close(fd);
      ::unlink(tmp.c_str());
      return false;
    }
    size_t off = 0;
    while (off < data.size()) {
      ssize_t n = ::write(fd, data.data() + off, data.size() - off);
      if (n < 0) {
        if (errno == EINTR) continue;
        ::close(fd);
        ::unlink(tmp.c_str());
        return false;
      }
      off += static_cast<size_t>(n);
    }
    if (::fdatasync(fd) != 0) {
      ::close(fd);
      ::unlink(tmp.c_str());
      return false;
    }
    if (::close(fd) != 0) {
      ::unlink(tmp.c_str());
      return false;
    }
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
      ::unlink(tmp.c_str());
      return false;
    }
    return true;
  }

  bool load_fdstore_state_file(const std::string &path,
                               size_t *backings_restored = nullptr,
                               size_t *handles_restored = nullptr,
                               const CloseBackingFn &close_backing_fn = {}) {
    if (backings_restored) *backings_restored = 0;
    if (handles_restored) *handles_restored = 0;
    if (path.empty()) return false;
    // P73 (G71-P0-21): Reject symlinks/FIFOs via O_NOFOLLOW + fstat(S_ISREG).
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
      ::close(fd);
      return false;
    }
    static constexpr size_t kMaxStateBytes = 16ULL * 1024 * 1024;
    if (st.st_size < 0 || static_cast<uint64_t>(st.st_size) > kMaxStateBytes) {
      ::close(fd);
      return false;
    }
    std::string raw;
    raw.reserve(static_cast<size_t>(st.st_size));
    char buf[4096];
    while (true) {
      ssize_t rn = ::read(fd, buf, sizeof(buf));
      if (rn < 0) {
        if (errno == EINTR) continue;
        ::close(fd);
        return false;
      }
      if (rn == 0) break;
      if (raw.size() + static_cast<size_t>(rn) > kMaxStateBytes) {
        ::close(fd);
        return false;
      }
      raw.append(buf, static_cast<size_t>(rn));
    }
    ::close(fd);
    std::istringstream in(raw);
    std::string header;
    if (!std::getline(in, header) || header != "OSSFS2_PT_FDSTORE_V1") {
      return false;
    }
    std::vector<UpgradeBackingSnapshot> active_backings;
    std::vector<IdleBacking> idle_backings;
    std::vector<UpgradeHandleSnapshot> handles;
    std::string line;
    while (std::getline(in, line)) {
      if (line.empty()) continue;
      std::istringstream iss(line);
      char kind = 0;
      iss >> kind;
      if (kind == 'A') {
        UpgradeBackingSnapshot b;
        int inv = 0;
        if (iss >> b.nodeid >> b.backing_id >> inv) {
          b.invalidated = (inv != 0);
          std::string rest;
          std::getline(iss, rest);
          if (!rest.empty() && rest[0] == ' ') rest.erase(0, 1);
          b.version = std::move(rest);
          if (b.backing_id > 0) active_backings.push_back(std::move(b));
        }
      } else if (kind == 'I') {
        IdleBacking ib;
        if (iss >> ib.ino >> ib.backing_id) {
          std::string rest;
          std::getline(iss, rest);
          if (!rest.empty() && rest[0] == ' ') rest.erase(0, 1);
          ib.version = std::move(rest);
          ib.from_fdstore = true;
          if (ib.backing_id > 0) idle_backings.push_back(std::move(ib));
        }
      } else if (kind == 'H') {
        UpgradeHandleSnapshot h;
        int is_pt = 0, is_wpt = 0;
        if (iss >> h.fh >> h.nodeid >> is_pt >> is_wpt) {
          h.is_passthrough = (is_pt != 0);
          h.is_write_passthrough = (is_wpt != 0);
          handles.push_back(h);
        }
      }
    }

    std::vector<int32_t> orphan_bids;
    {
      std::lock_guard<std::mutex> lk(mu_);
      inodes_.clear();
      handles_.clear();
      idle_lru_.clear();
      idle_index_.clear();
      total_write_passthrough_opens_ = 0;
      write_pt_frozen_ = false;
      size_t b_cnt = 0;
      size_t h_cnt = 0;
      for (const auto &b : active_backings) {
        auto &st = inodes_[b.nodeid];
        if (st.backing_id > 0 && st.backing_id != b.backing_id) {
          orphan_bids.push_back(st.backing_id);
        }
        st.backing_id = b.backing_id;
        st.version = b.version;
        st.invalidated = b.invalidated;
        st.from_fdstore = true;
        st.passthrough_opens = 0;
        st.non_passthrough_opens = 0;
        st.is_write_passthrough = false;
        ++b_cnt;
      }
      for (const auto &h : handles) {
        if (handles_.count(h.fh) > 0) continue;
        auto &st = inodes_[h.nodeid];
        if (h.is_passthrough && st.backing_id > 0) {
          st.passthrough_opens++;
          if (h.is_write_passthrough) {
            st.is_write_passthrough = true;
            total_write_passthrough_opens_++;
          }
          handles_[h.fh] =
              HandleEntry{h.nodeid, true, h.is_write_passthrough};
          ++h_cnt;
        } else {
          st.non_passthrough_opens++;
          handles_[h.fh] = HandleEntry{h.nodeid, false, false};
          ++h_cnt;
        }
      }
      for (auto it = inodes_.begin(); it != inodes_.end();) {
        if (it->second.passthrough_opens == 0 &&
            it->second.non_passthrough_opens == 0) {
          if (it->second.backing_id > 0) {
            orphan_bids.push_back(it->second.backing_id);
          }
          if (b_cnt > 0) --b_cnt;
          it = inodes_.erase(it);
        } else {
          ++it;
        }
      }
      for (const auto &ib : idle_backings) {
        if (inodes_.count(ib.ino) > 0 || idle_index_.count(ib.ino) > 0) {
          if (ib.backing_id > 0) orphan_bids.push_back(ib.backing_id);
          continue;
        }
        if (idle_pool_capacity_ == 0 ||
            idle_lru_.size() >= idle_pool_capacity_) {
          if (ib.backing_id > 0) orphan_bids.push_back(ib.backing_id);
          continue;
        }
        idle_lru_.push_back(ib);
        auto last = std::prev(idle_lru_.end());
        idle_index_[ib.ino] = last;
        ++b_cnt;
      }
      recount_active_backing_ids_locked();
      record_peaks_locked();
      if (backings_restored) *backings_restored = b_cnt;
      if (handles_restored) *handles_restored = h_cnt;
    }
    if (close_backing_fn) {
      for (int32_t bid : orphan_bids) {
        if (bid > 0) close_backing_fn(bid);
      }
    }
    return true;
  }

  Stats stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    return Stats{
        attach_hits_.load(std::memory_order_relaxed),
        attach_reuses_.load(std::memory_order_relaxed),
        attach_misses_.load(std::memory_order_relaxed),
        active_backing_ids_,
        idle_lru_.size(),
        pool_reuses_.load(std::memory_order_relaxed),
        pool_evictions_.load(std::memory_order_relaxed),
        disabled_.load(std::memory_order_relaxed),
        handles_.size(),
        peak_active_backing_ids_,
        peak_active_handles_,
        fdstore_reuses_.load(std::memory_order_relaxed),
        conflict_ebusy_.load(std::memory_order_relaxed),
    };
  }

 private:
  void maybe_persist_fdstore() {
    if (!persist_enabled_.load(std::memory_order_acquire)) return;
    std::string p;
    {
      std::lock_guard<std::mutex> lk(persist_mu_);
      p = persist_path_;
    }
    if (!p.empty()) {
      (void)save_fdstore_state_file(p);
    }
  }
  void record_peaks_locked() {
    const uint64_t total_bids = active_backing_ids_ + idle_lru_.size();
    if (total_bids > peak_active_backing_ids_) {
      peak_active_backing_ids_ = total_bids;
    }
    if (handles_.size() > peak_active_handles_) {
      peak_active_handles_ = handles_.size();
    }
  }
  struct IdleBacking {
    uint64_t ino = 0;
    int32_t backing_id = 0;
    std::string version;
    bool from_fdstore = false;
  };
  struct InodeState {
    int32_t backing_id = 0;
    std::string version;
    uint32_t passthrough_opens = 0;
    uint32_t non_passthrough_opens = 0;
    uint32_t pending_non_pt_opens = 0;
    bool invalidated = false;
    bool is_write_passthrough = false;
    bool from_fdstore = false;
  };
  void set_inode_backing_id_locked(InodeState &st, int32_t new_bid) {
    const bool had = (st.backing_id > 0);
    const bool has = (new_bid > 0);
    st.backing_id = new_bid;
    if (!had && has) {
      active_backing_ids_++;
    } else if (had && !has && active_backing_ids_ > 0) {
      active_backing_ids_--;
    }
  }
  void recount_active_backing_ids_locked() {
    uint64_t active = 0;
    for (const auto &kv : inodes_) {
      if (kv.second.backing_id > 0) active++;
    }
    active_backing_ids_ = active;
  }
  struct HandleEntry {
    uint64_t ino = 0;
    bool is_passthrough = false;
    bool is_write_passthrough = false;
  };

  mutable std::mutex mu_;
  mutable std::mutex persist_mu_;
  mutable std::mutex persist_io_mu_;
  std::string persist_path_;
  std::atomic<bool> persist_enabled_{false};
  std::condition_variable release_cv_;
  std::unordered_map<uint64_t, InodeState> inodes_;
  std::unordered_map<uint64_t, HandleEntry> handles_;
  // Idle RO backing_id pool defaults to 0 for standalone tracker instances;
  // ossfs2_init() sets it from --fuse_passthrough_backing_pool_size (default 128).
  size_t idle_pool_capacity_ = 0;
  std::list<IdleBacking> idle_lru_;
  std::unordered_map<uint64_t, std::list<IdleBacking>::iterator> idle_index_;
  bool is_write_pt_frozen_locked() const {
    if (!write_pt_frozen_) return false;
    if (std::chrono::steady_clock::now() > write_pt_freeze_deadline_) {
      write_pt_frozen_ = false;
      return false;
    }
    return true;
  }
  bool is_in_conflict_cooldown_locked(uint64_t ino) const {
    auto it = conflict_cooldown_until_.find(ino);
    if (it == conflict_cooldown_until_.end()) return false;
    if (std::chrono::steady_clock::now() >= it->second) {
      conflict_cooldown_until_.erase(it);
      return false;
    }
    return true;
  }

  mutable std::unordered_map<uint64_t, std::chrono::steady_clock::time_point>
      conflict_cooldown_until_;
  uint64_t conflict_cooldown_ms_ = kDefaultConflictCooldownMs;

  uint32_t total_write_passthrough_opens_ = 0;
  uint64_t active_backing_ids_ = 0;
  mutable bool write_pt_frozen_ = false;
  mutable std::chrono::steady_clock::time_point write_pt_freeze_deadline_{};
  std::atomic<bool> disabled_{false};
  std::atomic<uint64_t> attach_hits_{0};
  std::atomic<uint64_t> attach_reuses_{0};
  std::atomic<uint64_t> attach_misses_{0};
  std::atomic<uint64_t> pool_reuses_{0};
  std::atomic<uint64_t> pool_evictions_{0};
  std::atomic<uint64_t> fdstore_reuses_{0};
  std::atomic<uint64_t> conflict_ebusy_{0};
  uint64_t peak_active_backing_ids_ = 0;
  uint64_t peak_active_handles_ = 0;
};

}  // namespace OssFileSystem

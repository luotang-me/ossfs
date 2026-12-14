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

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <fstream>
#include <functional>
#include <mutex>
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
    bool disabled = false;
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

  void reset() {
    {
      std::lock_guard<std::mutex> lk(mu_);
      inodes_.clear();
      handles_.clear();
      total_write_passthrough_opens_ = 0;
      write_pt_frozen_ = false;
      disabled_.store(false, std::memory_order_relaxed);
      attach_hits_.store(0, std::memory_order_relaxed);
      attach_reuses_.store(0, std::memory_order_relaxed);
      attach_misses_.store(0, std::memory_order_relaxed);
    }
    release_cv_.notify_all();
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
  // Returns false (without setting freeze) if any write-pt handle is open.
  bool try_begin_write_pt_freeze() {
    std::lock_guard<std::mutex> lk(mu_);
    if (total_write_passthrough_opens_ > 0) {
      return false;
    }
    write_pt_frozen_ = true;
    return true;
  }

  void cancel_write_pt_freeze() {
    std::lock_guard<std::mutex> lk(mu_);
    write_pt_frozen_ = false;
  }

  bool is_write_pt_frozen() const {
    std::lock_guard<std::mutex> lk(mu_);
    return write_pt_frozen_;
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

  // Attempts to reuse an already-active read-only passthrough backing_id on
  // ino (even if the local cache file was evicted after the first open).
  // If expected_version is non-empty, requires exact version match.
  // Does not mutate state on false return.
  bool try_reuse_active_ro(uint64_t ino, uint64_t fh,
                           const std::string &expected_version,
                           int32_t *backing_id_out) {
    if (!backing_id_out) return false;
    *backing_id_out = 0;
    std::lock_guard<std::mutex> lk(mu_);
    auto it = inodes_.find(ino);
    if (it == inodes_.end()) return false;
    auto &st = it->second;
    if (st.non_passthrough_opens == 0 && st.passthrough_opens > 0 &&
        !st.is_write_passthrough && !st.invalidated && st.backing_id > 0 &&
        (expected_version.empty() || st.version == expected_version)) {
      st.passthrough_opens++;
      handles_[fh] = HandleEntry{ino, true, false};
      *backing_id_out = st.backing_id;
      attach_hits_.fetch_add(1, std::memory_order_relaxed);
      attach_reuses_.fetch_add(1, std::memory_order_relaxed);
      return true;
    }
    return false;
  }

  // Atomically records fh as a non-passthrough open ONLY if no passthrough
  // handles are active on ino (Linux 6.9+/7.x rejects mixing passthrough and
  // non-passthrough opens with -EIO). Returns false without mutating state
  // if passthrough handles are active on ino.
  bool try_register_non_passthrough(uint64_t ino, uint64_t fh) {
    std::lock_guard<std::mutex> lk(mu_);
    if (handles_.count(fh) > 0) return true;
    auto it = inodes_.find(ino);
    if (it != inodes_.end() && it->second.passthrough_opens > 0) {
      return false;
    }
    auto &st = inodes_[ino];
    st.non_passthrough_opens++;
    handles_[fh] = HandleEntry{ino, false, false};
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

    {
      std::lock_guard<std::mutex> lk(mu_);
      if (is_write_pt && write_pt_frozen_) {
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
        if (st.non_passthrough_opens > 0) {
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
            *backing_id_out = st.backing_id;
            attach_hits_.fetch_add(1, std::memory_order_relaxed);
            attach_reuses_.fetch_add(1, std::memory_order_relaxed);
            return true;
          }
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
    bool attached = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto &st = inodes_[ino];
      if (is_write_pt && write_pt_frozen_) {
        redundant_bid_to_close = new_bid;
        if (strict_conflict && st.passthrough_opens > 0) {
          *conflict_with_active_pt_out = true;
        } else if (!strict_conflict) {
          st.non_passthrough_opens++;
          handles_[fh] = HandleEntry{ino, false, false};
        }
        if (st.passthrough_opens == 0 && st.non_passthrough_opens == 0) {
          inodes_.erase(ino);
        }
      } else if (st.non_passthrough_opens > 0) {
        // Another thread opened non-passthrough while we ran the ioctl.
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
        st.backing_id = new_bid;
        st.version = version;
        st.invalidated = false;
        st.is_write_passthrough = is_write_pt;
        st.passthrough_opens = 1;
        if (is_write_pt) total_write_passthrough_opens_++;
        handles_[fh] = HandleEntry{ino, true, is_write_pt};
        *backing_id_out = new_bid;
        attached = true;
      }
    }

    if (redundant_bid_to_close > 0 && close_backing_fn) {
      close_backing_fn(redundant_bid_to_close);
    }
    if (attached) {
      attach_hits_.fetch_add(1, std::memory_order_relaxed);
    } else {
      attach_misses_.fetch_add(1, std::memory_order_relaxed);
    }
    return attached;
  }

  // Releases handle fh (from ossfs2_release or interrupted fuse_reply_open).
  // Invokes close_backing_fn outside mu_ if this was the last passthrough open.
  void on_release(uint64_t fh, const CloseBackingFn &close_backing_fn) {
    int32_t bid_to_close = 0;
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
            st.is_write_passthrough = false;
            if (st.backing_id > 0) {
              bid_to_close = st.backing_id;
              st.backing_id = 0;
              st.version.clear();
              st.invalidated = false;
            }
          }
        } else {
          if (st.non_passthrough_opens > 0) st.non_passthrough_opens--;
        }
        if (st.passthrough_opens == 0 && st.non_passthrough_opens == 0) {
          inodes_.erase(iit);
        }
      }
    }
    if (bid_to_close > 0 && close_backing_fn) {
      close_backing_fn(bid_to_close);
    }
    if (drained_passthrough) {
      release_cv_.notify_all();
    }
  }

  // Prevents any future open from reusing an existing backing_id for ino.
  // Existing open passthrough handles remain valid until their release().
  void invalidate_inode(uint64_t ino) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = inodes_.find(ino);
    if (it != inodes_.end()) {
      it->second.invalidated = true;
    }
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
                            const std::vector<UpgradeHandleSnapshot> &handles) {
    std::lock_guard<std::mutex> lk(mu_);
    inodes_.clear();
    handles_.clear();
    total_write_passthrough_opens_ = 0;
    write_pt_frozen_ = false;
    for (const auto &b : backings) {
      if (b.backing_id <= 0) continue;
      auto &st = inodes_[b.nodeid];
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
        it = inodes_.erase(it);
      } else {
        ++it;
      }
    }
  }

  Stats stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t active = 0;
    for (const auto &kv : inodes_) {
      if (kv.second.backing_id > 0) active++;
    }
    return Stats{
        attach_hits_.load(std::memory_order_relaxed),
        attach_reuses_.load(std::memory_order_relaxed),
        attach_misses_.load(std::memory_order_relaxed),
        active,
        disabled_.load(std::memory_order_relaxed),
    };
  }

 private:
  struct InodeState {
    int32_t backing_id = 0;
    std::string version;
    uint32_t passthrough_opens = 0;
    uint32_t non_passthrough_opens = 0;
    bool invalidated = false;
    bool is_write_passthrough = false;
  };
  struct HandleEntry {
    uint64_t ino = 0;
    bool is_passthrough = false;
    bool is_write_passthrough = false;
  };

  mutable std::mutex mu_;
  std::condition_variable release_cv_;
  std::unordered_map<uint64_t, InodeState> inodes_;
  std::unordered_map<uint64_t, HandleEntry> handles_;
  uint32_t total_write_passthrough_opens_ = 0;
  bool write_pt_frozen_ = false;
  std::atomic<bool> disabled_{false};
  std::atomic<uint64_t> attach_hits_{0};
  std::atomic<uint64_t> attach_reuses_{0};
  std::atomic<uint64_t> attach_misses_{0};
};

}  // namespace OssFileSystem

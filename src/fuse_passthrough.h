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
#include <cstdint>
#include <fstream>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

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

  void reset() {
    std::lock_guard<std::mutex> lk(mu_);
    inodes_.clear();
    handles_.clear();
    disabled_.store(false, std::memory_order_relaxed);
    attach_hits_.store(0, std::memory_order_relaxed);
    attach_reuses_.store(0, std::memory_order_relaxed);
    attach_misses_.store(0, std::memory_order_relaxed);
  }

  bool is_disabled() const {
    return disabled_.load(std::memory_order_relaxed);
  }

  // Records a non-passthrough open handle (e.g., writable open, cache miss,
  // or direct_io) so subsequent concurrent opens on the same inode will not
  // attempt to attach FOPEN_PASSTHROUGH and trigger kernel -EBUSY.
  void on_non_passthrough_open(uint64_t ino, uint64_t fh) {
    std::lock_guard<std::mutex> lk(mu_);
    auto &st = inodes_[ino];
    st.non_passthrough_opens++;
    handles_[fh] = HandleEntry{ino, false};
  }

  // Attempts to attach (or reuse) a kernel backing_id for read-only handle fh.
  // Returns true with *backing_id_out > 0 on passthrough attach; returns false
  // and records fh as a normal non-passthrough open otherwise.
  bool try_attach(uint64_t ino, uint64_t fh, const std::string &version,
                  const OpenBackingFn &open_backing_fn,
                  const CloseBackingFn &close_backing_fn,
                  int32_t *backing_id_out) {
    if (!backing_id_out) return false;
    *backing_id_out = 0;

    if (disabled_.load(std::memory_order_relaxed) || version.empty()) {
      on_non_passthrough_open(ino, fh);
      return false;
    }

    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = inodes_.find(ino);
      if (it != inodes_.end()) {
        auto &st = it->second;
        if (st.non_passthrough_opens > 0) {
          st.non_passthrough_opens++;
          handles_[fh] = HandleEntry{ino, false};
          attach_misses_.fetch_add(1, std::memory_order_relaxed);
          return false;
        }
        if (st.passthrough_opens > 0) {
          if (!st.invalidated && st.backing_id > 0 && st.version == version) {
            st.passthrough_opens++;
            handles_[fh] = HandleEntry{ino, true};
            *backing_id_out = st.backing_id;
            attach_hits_.fetch_add(1, std::memory_order_relaxed);
            attach_reuses_.fetch_add(1, std::memory_order_relaxed);
            return true;
          }
          // Existing passthrough opens belong to an older/invalidated version;
          // cannot attach a second backing_id concurrently on the same inode.
          st.non_passthrough_opens++;
          handles_[fh] = HandleEntry{ino, false};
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
      on_non_passthrough_open(ino, fh);
      attach_misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }

    int32_t redundant_bid_to_close = 0;
    bool attached = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto &st = inodes_[ino];
      if (st.non_passthrough_opens > 0) {
        // Another thread opened non-passthrough while we ran the ioctl.
        redundant_bid_to_close = new_bid;
        st.non_passthrough_opens++;
        handles_[fh] = HandleEntry{ino, false};
      } else if (st.passthrough_opens > 0) {
        if (!st.invalidated && st.backing_id > 0 && st.version == version) {
          // Another thread registered the same version first; share its ID.
          redundant_bid_to_close = new_bid;
          st.passthrough_opens++;
          handles_[fh] = HandleEntry{ino, true};
          *backing_id_out = st.backing_id;
          attached = true;
          attach_reuses_.fetch_add(1, std::memory_order_relaxed);
        } else {
          redundant_bid_to_close = new_bid;
          st.non_passthrough_opens++;
          handles_[fh] = HandleEntry{ino, false};
        }
      } else {
        st.backing_id = new_bid;
        st.version = version;
        st.invalidated = false;
        st.passthrough_opens = 1;
        handles_[fh] = HandleEntry{ino, true};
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
          if (st.passthrough_opens == 0 && st.backing_id > 0) {
            bid_to_close = st.backing_id;
            st.backing_id = 0;
            st.version.clear();
            st.invalidated = false;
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
  };
  struct HandleEntry {
    uint64_t ino = 0;
    bool is_passthrough = false;
  };

  mutable std::mutex mu_;
  std::unordered_map<uint64_t, InodeState> inodes_;
  std::unordered_map<uint64_t, HandleEntry> handles_;
  std::atomic<bool> disabled_{false};
  std::atomic<uint64_t> attach_hits_{0};
  std::atomic<uint64_t> attach_reuses_{0};
  std::atomic<uint64_t> attach_misses_{0};
};

}  // namespace OssFileSystem

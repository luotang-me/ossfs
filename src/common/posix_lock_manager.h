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
#include <photon/thread/thread.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <limits>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "common/async_path_lock.h"
#include "common/oplog_persist_engine.h"

namespace OssFileSystem {

// P16-D: Full POSIX Byte-Range Lock Engine (fcntl F_GETLK / F_SETLK / F_SETLKW)
// with Coalesced Lease Renewal (inspired by ByteFuse PosixLockManager):
//   - Supports F_RDLCK (shared), F_WRLCK (exclusive), and F_UNLCK with exact
//     range splitting, merging, upgrades, and downgrades per (ino, lock_owner).
//   - Non-blocking F_SETLK returns -EAGAIN immediately on conflict; blocking
//     F_SETLKW waits on condition_variable until conflicting owners unlock or
//     timeout/cancel fires.
//   - `release_owner(ino, owner)` automatically clears all locks held by a
//     closing process/owner on FUSE flush()/release().
//   - `renew_coalesced_leases()` batches all active locked inodes due for
//     renewal into ONE coalesced callback invocation per renewal epoch instead
//     of O(N) per-lock heartbeats.
class PosixLockManager {
 public:
  static constexpr uint64_t kEndOfFile = std::numeric_limits<uint64_t>::max();
  static constexpr uint64_t kDefaultLeaseMs = 30000;
  static constexpr uint64_t kPersistMagic = 0x4F53504C4B303031ULL;  // "OSPLK001"
  static constexpr uint32_t kPersistVersion = 1;
  static constexpr size_t kPersistHeaderBytes = 48;
  static constexpr size_t kPersistRecordBytes = 48;

  using LeaseRenewFn = std::function<bool(const std::vector<uint64_t> &)>;

  struct LockRange {
    uint64_t owner = 0;
    pid_t pid = 0;
    int16_t type = F_UNLCK;  // F_RDLCK or F_WRLCK
    uint64_t start = 0;      // inclusive
    uint64_t end = 0;        // inclusive (kEndOfFile = EOF)
  };

  struct Stats {
    size_t active_inodes = 0;
    size_t active_ranges = 0;
    size_t active_flocks = 0;
    uint64_t getlk_ops = 0;
    uint64_t setlk_ops = 0;
    uint64_t flock_ops = 0;
    uint64_t conflicts = 0;
    uint64_t blocking_waits = 0;
    uint64_t interrupted_waits = 0;
    uint64_t cooperative_yields = 0;
    uint64_t coalesced_renew_batches = 0;
    uint64_t leases_renewed = 0;
    uint64_t lease_renew_errors = 0;
    uint64_t persist_writes = 0;
    uint64_t persist_errors = 0;
  };

  struct PersistedLockRecord {
    uint64_t ino = 0;
    uint64_t owner = 0;
    pid_t pid = 0;
    int16_t type = F_UNLCK;
    uint64_t start = 0;
    uint64_t end = kEndOfFile;
    bool is_flock = false;
  };

  static PosixLockManager &global() {
    static PosixLockManager inst;
    return inst;
  }

  // Converts POSIX struct flock (SEEK_SET) into inclusive [start, end].
  // P47-5: Normalizes POSIX negative l_len (< 0) into
  // [l_start + l_len, l_start - 1] per fcntl(2), rejecting underflow
  // (l_start == 0 or l_start + l_len < 0) with -EINVAL.
  static bool flock_to_range(const struct flock &fl, uint64_t *start_out,
                             uint64_t *end_out) {
    if (!start_out || !end_out) return false;
    if (fl.l_start < 0) return false;
    if (fl.l_len < 0) {
      if (fl.l_start == 0) return false;
      const int64_t norm_start =
          static_cast<int64_t>(fl.l_start) + static_cast<int64_t>(fl.l_len);
      if (norm_start < 0) return false;
      *start_out = static_cast<uint64_t>(norm_start);
      *end_out = static_cast<uint64_t>(fl.l_start) - 1ULL;
      return true;
    }
    const uint64_t s = static_cast<uint64_t>(fl.l_start);
    if (fl.l_len == 0) {
      *start_out = s;
      *end_out = kEndOfFile;
      return true;
    }
    const uint64_t len_m1 = static_cast<uint64_t>(fl.l_len) - 1ULL;
    if (s > kEndOfFile - len_m1) return false;
    *start_out = s;
    *end_out = s + len_m1;
    return true;
  }

  // P47-5: Checksum-protected crash persistence so active POSIX & flock locks
  // survive SIGKILL and recover deterministically without split-brain.
  int open_persist_file(const std::string &path, bool recover_existing = true) {
    if (path.empty()) return -EINVAL;
    std::lock_guard<std::mutex> lk(mu_);
    struct stat st {};
    const bool exists = (::lstat(path.c_str(), &st) == 0);
    if (exists) {
      if (!S_ISREG(st.st_mode)) return -EINVAL;
      if (recover_existing && st.st_size > 0) {
        int rr = recover_from_persist_file_locked(path);
        if (rr != 0) return rr;
        persist_path_ = path;
        persist_enabled_ = true;
        return 0;
      }
    } else if (errno != ENOENT) {
      return -errno;
    }
    persist_path_ = path;
    persist_enabled_ = true;
    int pr = persist_locked();
    if (pr != 0) {
      persist_enabled_ = false;
      persist_path_.clear();
      return pr;
    }
    return 0;
  }

  int recover_from_persist_file(const std::string &path = {}) {
    std::lock_guard<std::mutex> lk(mu_);
    const std::string target = path.empty() ? persist_path_ : path;
    if (target.empty()) return -EINVAL;
    int rr = recover_from_persist_file_locked(target);
    if (rr == 0 && !path.empty()) {
      persist_path_ = path;
      persist_enabled_ = true;
    }
    return rr;
  }

  void close_persist_file() {
    std::lock_guard<std::mutex> lk(mu_);
    persist_enabled_ = false;
    persist_path_.clear();
  }

  bool persist_enabled() const {
    std::lock_guard<std::mutex> lk(mu_);
    return persist_enabled_;
  }

  std::string persist_path() const {
    std::lock_guard<std::mutex> lk(mu_);
    return persist_path_;
  }

  void set_lease_renew_fn(LeaseRenewFn fn) {
    std::lock_guard<std::mutex> lk(mu_);
    lease_renew_fn_ = std::move(fn);
  }

  bool has_lease_renew_fn() const {
    std::lock_guard<std::mutex> lk(mu_);
    return static_cast<bool>(lease_renew_fn_);
  }

  std::vector<PersistedLockRecord> locks_for_inode(uint64_t ino) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<PersistedLockRecord> out;
    auto it = locks_.find(ino);
    if (it != locks_.end()) {
      for (const auto &r : it->second) {
        out.push_back(PersistedLockRecord{ino, r.owner, r.pid, r.type, r.start,
                                          r.end, false});
      }
    }
    auto fit = flocks_.find(ino);
    if (fit != flocks_.end()) {
      for (const auto &r : fit->second) {
        out.push_back(PersistedLockRecord{ino, r.owner, r.pid, r.type, r.start,
                                          r.end, true});
      }
    }
    return out;
  }

  // Implements F_GETLK: populates `*fl` with the first conflicting lock from a
  // different owner, or sets `fl->l_type = F_UNLCK` when no conflict exists.
  int getlk(uint64_t ino, uint64_t owner, struct flock *fl) {
    if (!fl) return -EINVAL;
    getlk_ops_.fetch_add(1, std::memory_order_relaxed);
    if (fl->l_type == F_UNLCK) return 0;
    if (fl->l_type != F_RDLCK && fl->l_type != F_WRLCK) return -EINVAL;

    uint64_t s = 0, e = 0;
    if (!flock_to_range(*fl, &s, &e)) return -EINVAL;

    std::lock_guard<std::mutex> lk(mu_);
    const LockRange *conflict = find_conflict_locked(ino, owner, fl->l_type, s, e);
    if (!conflict) {
      fl->l_type = F_UNLCK;
      return 0;
    }
    conflicts_.fetch_add(1, std::memory_order_relaxed);
    fl->l_type = conflict->type;
    fl->l_whence = SEEK_SET;
    fl->l_start = static_cast<off_t>(conflict->start);
    if (conflict->end == kEndOfFile) {
      fl->l_len = 0;
    } else {
      const uint64_t span = conflict->end - conflict->start;
      constexpr uint64_t kMaxOffLen =
          static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
      fl->l_len = (span >= kMaxOffLen)
                      ? static_cast<off_t>(kMaxOffLen)
                      : static_cast<off_t>(span + 1ULL);
    }
    fl->l_pid = conflict->pid;
    return 0;
  }

  // Implements F_SETLK (`sleep == false`) and F_SETLKW (`sleep == true`).
  // `wait_timeout_ms == 0` waits until conflict clears or `cancel` fires
  // (-EINTR); non-zero returns -EAGAIN if the timeout expires.
  // P20 (P0-3): Uses cooperative Photon yields when running on a Photon vCPU
  // so conflicting blocking locks NEVER freeze an OS worker thread, and checks
  // `cancel` (FUSE_INTERRUPT) on every wake slice.
  int setlk(uint64_t ino, uint64_t owner, const struct flock &fl, bool sleep,
            uint64_t wait_timeout_ms = 0,
            const FuseInterruptTokenPtr &cancel = nullptr) {
    setlk_ops_.fetch_add(1, std::memory_order_relaxed);
    if (fl.l_type != F_RDLCK && fl.l_type != F_WRLCK && fl.l_type != F_UNLCK) {
      return -EINVAL;
    }
    uint64_t s = 0, e = 0;
    if (!flock_to_range(fl, &s, &e)) return -EINVAL;

    std::unique_lock<std::mutex> lk(mu_);
    if (fl.l_type == F_UNLCK) {
      apply_unlock_locked(ino, owner, s, e);
      (void)persist_locked();
      cv_.notify_all();
      return 0;
    }

    const bool has_deadline = (sleep && wait_timeout_ms > 0);
    const auto deadline =
        has_deadline ? (std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(wait_timeout_ms))
                     : std::chrono::steady_clock::time_point::max();
    uint64_t backoff_us = 500;

    // G71-P2-15: Track active wait-for edges so blocking F_SETLKW detects
    // AB-BA / multi-hop deadlocks and returns -EDEADLK before parking.
    struct WaitEdgeGuard {
      PosixLockManager *mgr;
      std::unique_lock<std::mutex> *lk_ptr;
      uint64_t wait_id = 0;
      ~WaitEdgeGuard() {
        if (wait_id != 0) {
          if (!lk_ptr->owns_lock()) lk_ptr->lock();
          mgr->active_waits_.erase(wait_id);
        }
      }
    } wait_guard{this, &lk, 0};

    std::vector<uint64_t> blockers;
    while (collect_conflicts_locked(ino, owner, fl.l_type, s, e, &blockers)) {
      conflicts_.fetch_add(1, std::memory_order_relaxed);
      if (!sleep) return -EAGAIN;
      if (cancel && cancel->is_cancelled()) {
        interrupted_waits_.fetch_add(1, std::memory_order_relaxed);
        return -EINTR;
      }
      if (has_deadline && std::chrono::steady_clock::now() >= deadline) {
        return -EAGAIN;
      }
      if (would_deadlock_locked(owner, blockers, wait_guard.wait_id)) {
        return -EDEADLK;
      }
      if (wait_guard.wait_id == 0) {
        wait_guard.wait_id = next_wait_id_++;
        if (wait_guard.wait_id == 0) wait_guard.wait_id = next_wait_id_++;
      }
      active_waits_[wait_guard.wait_id] = WaitEdge{owner, blockers};
      blocking_waits_.fetch_add(1, std::memory_order_relaxed);
      int wr = wait_slice_locked(lk, has_deadline, deadline, &backoff_us, cancel);
      if (wr < 0) return wr;
    }
    if (wait_guard.wait_id != 0) {
      active_waits_.erase(wait_guard.wait_id);
      wait_guard.wait_id = 0;
    }

    std::vector<LockRange> saved_ino_locks;
    bool had_ino = false;
    if (persist_enabled_) {
      auto it = locks_.find(ino);
      if (it != locks_.end()) {
        had_ino = true;
        saved_ino_locks = it->second;
      }
    }
    apply_lock_locked(ino, owner, fl.l_pid, fl.l_type, s, e);
    if (persist_enabled_) {
      int pr = persist_locked();
      if (pr != 0) {
        if (had_ino) {
          locks_[ino] = std::move(saved_ino_locks);
        } else {
          locks_.erase(ino);
          if (flocks_.count(ino) == 0) lease_renewed_ms_.erase(ino);
        }
        return pr;
      }
    }
    touch_lease_locked(ino);
    cv_.notify_all();
    return 0;
  }

  void notify_interrupt() { cv_.notify_all(); }

  // P63 (G63-P0-07): Distributed lock lease-loss I/O fencing (`CheckLockIo`
  // aligned with ByteFuse nas_filesystem.cc:2512). When lease renewal fails
  // for `(ino, owner)`, I/O on that fenced inode/owner fails closed with -EIO
  // until the lock is explicitly released or successfully re-acquired/renewed.
  void mark_lease_lost(uint64_t ino, uint64_t owner = 0) {
    std::lock_guard<std::mutex> lk(mu_);
    lease_lost_inodes_[ino].insert(owner);
    active_fenced_inodes_.store(lease_lost_inodes_.size(),
                                std::memory_order_release);
    lease_loss_fences_.fetch_add(1, std::memory_order_relaxed);
  }
  void clear_lease_lost(uint64_t ino, uint64_t owner = 0) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = lease_lost_inodes_.find(ino);
    if (it == lease_lost_inodes_.end()) return;
    if (owner == 0) {
      lease_lost_inodes_.erase(it);
    } else {
      it->second.erase(owner);
      if (it->second.empty()) lease_lost_inodes_.erase(it);
    }
    active_fenced_inodes_.store(lease_lost_inodes_.size(),
                                std::memory_order_release);
  }
  int check_lock_io(uint64_t ino, uint64_t owner = 0) const {
    // G71-P1-22: Fast-path on live fenced inode count instead of monotonic
    // historical fence counter so cleared fences restore lock-free I/O.
    if (active_fenced_inodes_.load(std::memory_order_acquire) == 0) return 0;
    std::lock_guard<std::mutex> lk(mu_);
    auto it = lease_lost_inodes_.find(ino);
    if (it == lease_lost_inodes_.end() || it->second.empty()) return 0;
    if (owner == 0 || it->second.count(owner) > 0 || it->second.count(0) > 0) {
      return -EIO;
    }
    return 0;
  }

  // Releases all locks held by `owner` on `ino` (POSIX close/flush semantics).
  size_t release_owner(uint64_t ino, uint64_t owner) {
    std::lock_guard<std::mutex> lk(mu_);
    auto lit = lease_lost_inodes_.find(ino);
    if (lit != lease_lost_inodes_.end()) {
      lit->second.erase(owner);
      if (lit->second.empty()) lease_lost_inodes_.erase(lit);
      active_fenced_inodes_.store(lease_lost_inodes_.size(),
                                  std::memory_order_release);
    }
    auto it = locks_.find(ino);
    if (it == locks_.end()) return 0;
    auto &vec = it->second;
    size_t before = vec.size();
    vec.erase(std::remove_if(vec.begin(), vec.end(),
                             [owner](const LockRange &r) {
                               return r.owner == owner;
                             }),
              vec.end());
    size_t removed = before - vec.size();
    if (vec.empty()) {
      locks_.erase(it);
      if (flocks_.count(ino) == 0) lease_renewed_ms_.erase(ino);
    }
    if (removed > 0) {
      (void)persist_locked();
      cv_.notify_all();
    }
    return removed;
  }

  // Coalesced lease renewal: scans all active locked inodes (POSIX & flock)
  // whose lease is due (`now - last_renew >= renew_interval_ms`) and invokes
  // `batch_renew_fn` (or the registered `LeaseRenewFn`) ONCE with the
  // coalesced sorted vector of inode IDs.
  size_t renew_coalesced_leases(
      uint64_t renew_interval_ms,
      const LeaseRenewFn &batch_renew_fn = {},
      uint64_t override_now_ms = 0) {
    LeaseRenewFn fn = batch_renew_fn;
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    std::vector<uint64_t> due;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!fn) fn = lease_renew_fn_;
      if (!fn) return 0;
      for (const auto &[ino, vec] : locks_) {
        if (vec.empty()) continue;
        uint64_t last = lease_renewed_ms_[ino];
        if (now >= last + renew_interval_ms) {
          due.push_back(ino);
        }
      }
      for (const auto &[ino, vec] : flocks_) {
        if (vec.empty()) continue;
        uint64_t last = lease_renewed_ms_[ino];
        if (now >= last + renew_interval_ms) {
          due.push_back(ino);
        }
      }
    }
    if (due.empty()) return 0;
    std::sort(due.begin(), due.end());
    due.erase(std::unique(due.begin(), due.end()), due.end());
    if (!fn(due)) {
      lease_renew_errors_.fetch_add(1, std::memory_order_relaxed);
      return 0;
    }
    {
      std::lock_guard<std::mutex> lk(mu_);
      for (uint64_t ino : due) {
        if (locks_.count(ino) != 0 || flocks_.count(ino) != 0) {
          lease_renewed_ms_[ino] = now;
        }
      }
    }
    coalesced_renew_batches_.fetch_add(1, std::memory_order_relaxed);
    leases_renewed_.fetch_add(due.size(), std::memory_order_relaxed);
    return due.size();
  }

  // P18 (P1-2) / P20 (P0-3): Separate BSD flock(2) domain (FUSE_LK_FLOCK)
  // with cooperative Photon yielding and FUSE_INTERRUPT (-EINTR) cancellation.
  int flock_op(uint64_t ino, uint64_t owner, pid_t pid, int16_t type,
               bool sleep, uint64_t wait_timeout_ms = 0,
               const FuseInterruptTokenPtr &cancel = nullptr) {
    flock_ops_.fetch_add(1, std::memory_order_relaxed);
    if (type != F_RDLCK && type != F_WRLCK && type != F_UNLCK) {
      return -EINVAL;
    }
    std::unique_lock<std::mutex> lk(mu_);
    if (type == F_UNLCK) {
      if (remove_flock_owner_locked(ino, owner) > 0) {
        (void)persist_locked();
      }
      cv_.notify_all();
      return 0;
    }
    const bool has_deadline = (sleep && wait_timeout_ms > 0);
    const auto deadline =
        has_deadline ? (std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(wait_timeout_ms))
                     : std::chrono::steady_clock::time_point::max();
    uint64_t backoff_us = 500;
    while (has_flock_conflict_locked(ino, owner, type)) {
      conflicts_.fetch_add(1, std::memory_order_relaxed);
      if (!sleep) return -EAGAIN;
      if (cancel && cancel->is_cancelled()) {
        interrupted_waits_.fetch_add(1, std::memory_order_relaxed);
        return -EINTR;
      }
      if (has_deadline && std::chrono::steady_clock::now() >= deadline) {
        return -EAGAIN;
      }
      blocking_waits_.fetch_add(1, std::memory_order_relaxed);
      int wr = wait_slice_locked(lk, has_deadline, deadline, &backoff_us, cancel);
      if (wr < 0) return wr;
    }
    std::vector<LockRange> saved_flocks;
    bool had_flock = false;
    if (persist_enabled_) {
      auto fit = flocks_.find(ino);
      if (fit != flocks_.end()) {
        had_flock = true;
        saved_flocks = fit->second;
      }
    }
    remove_flock_owner_locked(ino, owner);
    flocks_[ino].push_back(LockRange{owner, pid, type, 0, kEndOfFile});
    if (persist_enabled_) {
      int pr = persist_locked();
      if (pr != 0) {
        if (had_flock) {
          flocks_[ino] = std::move(saved_flocks);
        } else {
          flocks_.erase(ino);
          if (locks_.count(ino) == 0) lease_renewed_ms_.erase(ino);
        }
        return pr;
      }
    }
    touch_lease_locked(ino);
    cv_.notify_all();
    return 0;
  }

  // P52 (P2-14) + G71-P0-23: Photon coroutine-safe caller PID scope.
  // When running on a Photon coroutine (`photon::CURRENT != nullptr`), binds
  // the caller PID to `photon::CURRENT` in a sharded map so coroutine yields
  // never leak caller PIDs across concurrent requests sharing an OS thread.
  // Falls back to OS `thread_local` when invoked outside Photon.
  static pid_t tls_caller_pid() {
    if (void *cur = static_cast<void *>(photon::CURRENT); cur != nullptr) {
      auto &store = coro_pid_store();
      if (store.active_count.load(std::memory_order_acquire) == 0) return 0;
      auto &sh = store.shard_for(cur);
      std::lock_guard<std::mutex> lk(sh.mu);
      auto it = sh.pids.find(cur);
      return (it != sh.pids.end()) ? it->second : 0;
    }
    return os_tls_caller_pid();
  }
  struct ScopedCallerPid {
    void *coro_key = nullptr;
    pid_t prev = 0;
    bool had_prev = false;

    explicit ScopedCallerPid(pid_t p)
        : coro_key(static_cast<void *>(photon::CURRENT)) {
      if (coro_key != nullptr) {
        auto &store = coro_pid_store();
        auto &sh = store.shard_for(coro_key);
        std::lock_guard<std::mutex> lk(sh.mu);
        auto it = sh.pids.find(coro_key);
        if (it != sh.pids.end()) {
          had_prev = true;
          prev = it->second;
          it->second = p;
        } else {
          sh.pids.emplace(coro_key, p);
          store.active_count.fetch_add(1, std::memory_order_release);
        }
      } else {
        prev = os_tls_caller_pid();
        os_tls_caller_pid() = p;
      }
    }
    ~ScopedCallerPid() {
      if (coro_key != nullptr) {
        auto &store = coro_pid_store();
        auto &sh = store.shard_for(coro_key);
        std::lock_guard<std::mutex> lk(sh.mu);
        if (had_prev) {
          sh.pids[coro_key] = prev;
        } else {
          if (sh.pids.erase(coro_key) > 0) {
            store.active_count.fetch_sub(1, std::memory_order_release);
          }
        }
      } else {
        os_tls_caller_pid() = prev;
      }
    }
    ScopedCallerPid(const ScopedCallerPid &) = delete;
    ScopedCallerPid &operator=(const ScopedCallerPid &) = delete;
  };

  // Convenience overload accepting BSD flock(2) bitmask (`LOCK_SH|LOCK_EX|LOCK_UN|LOCK_NB`).
  int flock_op(uint64_t ino, uint64_t owner, int flock_flags,
               const FuseInterruptTokenPtr &cancel = nullptr,
               uint64_t wait_timeout_ms = 0, pid_t caller_pid = 0) {
    const int real_op = flock_flags & ~LOCK_NB;
    const bool sleep = ((flock_flags & LOCK_NB) == 0) && (real_op != LOCK_UN);
    int16_t type = F_UNLCK;
    if (real_op == LOCK_SH) {
      type = F_RDLCK;
    } else if (real_op == LOCK_EX) {
      type = F_WRLCK;
    } else if (real_op == LOCK_UN) {
      type = F_UNLCK;
    } else {
      return -EINVAL;
    }
    // When a cancellation token is supplied, allow unbounded POSIX blocking
    // wait terminated cleanly by unlock or FUSE_INTERRUPT (-EINTR).
    const uint64_t eff_timeout =
        !sleep ? 0ULL
               : (wait_timeout_ms > 0 ? wait_timeout_ms
                                      : (cancel ? 0ULL : 30000ULL));
    const pid_t eff_pid =
        (caller_pid > 0)
            ? caller_pid
            : (tls_caller_pid() > 0 ? tls_caller_pid() : ::getpid());
    return flock_op(ino, owner, eff_pid, type, sleep, eff_timeout, cancel);
  }

  size_t release_flock_owner(uint64_t ino, uint64_t owner) {
    std::lock_guard<std::mutex> lk(mu_);
    size_t removed = remove_flock_owner_locked(ino, owner);
    if (removed > 0) {
      (void)persist_locked();
      cv_.notify_all();
    }
    return removed;
  }

  // P18 (P1-7): Snapshot/restore all active POSIX & flock locks for hot upgrade
  // / OFDS v2 migration durability.
  std::vector<PersistedLockRecord> export_all_locks() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<PersistedLockRecord> out;
    for (const auto &[ino, vec] : locks_) {
      for (const auto &r : vec) {
        out.push_back(
            PersistedLockRecord{ino, r.owner, r.pid, r.type, r.start, r.end, false});
      }
    }
    for (const auto &[ino, vec] : flocks_) {
      for (const auto &r : vec) {
        out.push_back(
            PersistedLockRecord{ino, r.owner, r.pid, r.type, r.start, r.end, true});
      }
    }
    return out;
  }

  size_t import_all_locks(const std::vector<PersistedLockRecord> &recs) {
    std::lock_guard<std::mutex> lk(mu_);
    size_t imported = 0;
    for (const auto &r : recs) {
      if (r.type != F_RDLCK && r.type != F_WRLCK) continue;
      if (r.is_flock) {
        remove_flock_owner_locked(r.ino, r.owner);
        flocks_[r.ino].push_back(
            LockRange{r.owner, r.pid, r.type, 0, kEndOfFile});
      } else {
        apply_lock_locked(r.ino, r.owner, r.pid, r.type, r.start, r.end);
      }
      touch_lease_locked(r.ino);
      ++imported;
    }
    if (imported > 0) {
      (void)persist_locked();
    }
    cv_.notify_all();
    return imported;
  }

  // P29 (NEW-P0-18): Compact text serialization for native FUSE smooth-upgrade
  // state handoff (`FuseUpgradeState::posix_locks_blob`).
  std::string serialize_state() const {
    auto recs = export_all_locks();
    if (recs.empty()) return {};
    std::string out;
    out.reserve(recs.size() * 64);
    for (const auto &r : recs) {
      char buf[160];
      int n = std::snprintf(
          buf, sizeof(buf), "%llu,%llu,%lld,%d,%llu,%llu,%d;",
          static_cast<unsigned long long>(r.ino),
          static_cast<unsigned long long>(r.owner),
          static_cast<long long>(r.pid), static_cast<int>(r.type),
          static_cast<unsigned long long>(r.start),
          static_cast<unsigned long long>(r.end), r.is_flock ? 1 : 0);
      if (n > 0) out.append(buf, static_cast<size_t>(n));
    }
    return out;
  }

  size_t deserialize_state(std::string_view blob) {
    if (blob.empty()) return 0;
    std::vector<PersistedLockRecord> recs;
    size_t pos = 0;
    while (pos < blob.size()) {
      size_t semi = blob.find(';', pos);
      if (semi == std::string_view::npos) semi = blob.size();
      std::string item(blob.substr(pos, semi - pos));
      pos = semi + 1;
      if (item.empty()) continue;
      unsigned long long ino = 0, owner = 0, start = 0, end = 0;
      long long pid = 0;
      int type = 0, is_flock = 0;
      if (std::sscanf(item.c_str(), "%llu,%llu,%lld,%d,%llu,%llu,%d", &ino,
                      &owner, &pid, &type, &start, &end, &is_flock) == 7) {
        PersistedLockRecord rec;
        rec.ino = static_cast<uint64_t>(ino);
        rec.owner = static_cast<uint64_t>(owner);
        rec.pid = static_cast<pid_t>(pid);
        rec.type = static_cast<int16_t>(type);
        rec.start = static_cast<uint64_t>(start);
        rec.end = static_cast<uint64_t>(end);
        rec.is_flock = (is_flock != 0);
        recs.push_back(rec);
      }
    }
    return import_all_locks(recs);
  }

  void clear() {
    std::lock_guard<std::mutex> lk(mu_);
    locks_.clear();
    flocks_.clear();
    lease_renewed_ms_.clear();
    lease_lost_inodes_.clear();
    active_fenced_inodes_.store(0, std::memory_order_release);
    (void)persist_locked();
    cv_.notify_all();
  }

  Stats stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    Stats s;
    s.active_inodes = locks_.size();
    for (const auto &[ino, vec] : locks_) {
      (void)ino;
      s.active_ranges += vec.size();
    }
    for (const auto &[ino, vec] : flocks_) {
      (void)ino;
      s.active_flocks += vec.size();
    }
    s.getlk_ops = getlk_ops_.load(std::memory_order_relaxed);
    s.setlk_ops = setlk_ops_.load(std::memory_order_relaxed);
    s.flock_ops = flock_ops_.load(std::memory_order_relaxed);
    s.conflicts = conflicts_.load(std::memory_order_relaxed);
    s.blocking_waits = blocking_waits_.load(std::memory_order_relaxed);
    s.interrupted_waits = interrupted_waits_.load(std::memory_order_relaxed);
    s.cooperative_yields = cooperative_yields_.load(std::memory_order_relaxed);
    s.coalesced_renew_batches =
        coalesced_renew_batches_.load(std::memory_order_relaxed);
    s.leases_renewed = leases_renewed_.load(std::memory_order_relaxed);
    s.lease_renew_errors = lease_renew_errors_.load(std::memory_order_relaxed);
    s.persist_writes = persist_writes_.load(std::memory_order_relaxed);
    s.persist_errors = persist_errors_.load(std::memory_order_relaxed);
    return s;
  }

 private:
  struct CoroPidShard {
    std::mutex mu;
    std::unordered_map<void *, pid_t> pids;
  };
  struct CoroPidStore {
    static constexpr size_t kShards = 32;
    std::array<CoroPidShard, kShards> shards;
    std::atomic<size_t> active_count{0};
    CoroPidShard &shard_for(void *key) {
      uintptr_t h = reinterpret_cast<uintptr_t>(key);
      h ^= (h >> 16);
      h *= 0x45d9f3bU;
      h ^= (h >> 16);
      return shards[h % kShards];
    }
  };
  static CoroPidStore &coro_pid_store() {
    static CoroPidStore store;
    return store;
  }
  static pid_t &os_tls_caller_pid() {
    static thread_local pid_t pid = 0;
    return pid;
  }

  struct WaitEdge {
    uint64_t waiter_owner = 0;
    std::vector<uint64_t> blocking_owners;
  };

  bool collect_conflicts_locked(uint64_t ino, uint64_t owner, int16_t type,
                                uint64_t s, uint64_t e,
                                std::vector<uint64_t> *blockers_out) const {
    blockers_out->clear();
    auto it = locks_.find(ino);
    if (it == locks_.end()) return false;
    for (const auto &r : it->second) {
      if (r.owner == owner) continue;
      if (!ranges_overlap(r.start, r.end, s, e)) continue;
      if (type == F_WRLCK || r.type == F_WRLCK) {
        if (std::find(blockers_out->begin(), blockers_out->end(), r.owner) ==
            blockers_out->end()) {
          blockers_out->push_back(r.owner);
        }
      }
    }
    return !blockers_out->empty();
  }

  bool would_deadlock_locked(uint64_t waiter_owner,
                             const std::vector<uint64_t> &direct_blockers,
                             uint64_t self_wait_id) const {
    if (direct_blockers.empty() || active_waits_.empty()) return false;
    std::unordered_set<uint64_t> visited;
    std::vector<uint64_t> stack = direct_blockers;
    while (!stack.empty()) {
      uint64_t cur = stack.back();
      stack.pop_back();
      if (cur == waiter_owner) return true;
      if (!visited.insert(cur).second) continue;
      for (const auto &[wid, edge] : active_waits_) {
        if (wid == self_wait_id) continue;
        if (edge.waiter_owner != cur) continue;
        for (uint64_t next : edge.blocking_owners) {
          if (next == waiter_owner) return true;
          if (visited.find(next) == visited.end()) {
            stack.push_back(next);
          }
        }
      }
    }
    return false;
  }

  static void fsync_parent_dir(const std::string &path) {
    size_t slash = path.rfind('/');
    std::string dir = (slash == std::string::npos)
                          ? std::string(".")
                          : (slash == 0 ? std::string("/")
                                        : path.substr(0, slash));
    int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
      (void)::fsync(dfd);
      ::close(dfd);
    }
  }

  int persist_locked() {
    if (!persist_enabled_ || persist_path_.empty()) return 0;
    std::vector<PersistedLockRecord> recs;
    for (const auto &[ino, vec] : locks_) {
      for (const auto &r : vec) {
        recs.push_back(PersistedLockRecord{ino, r.owner, r.pid, r.type, r.start,
                                           r.end, false});
      }
    }
    for (const auto &[ino, vec] : flocks_) {
      for (const auto &r : vec) {
        recs.push_back(PersistedLockRecord{ino, r.owner, r.pid, r.type, r.start,
                                           r.end, true});
      }
    }

    const size_t total_bytes =
        kPersistHeaderBytes + recs.size() * kPersistRecordBytes;
    std::vector<uint8_t> buf(total_bytes, 0);
    for (size_t i = 0; i < recs.size(); ++i) {
      uint8_t *p = buf.data() + kPersistHeaderBytes + i * kPersistRecordBytes;
      const auto &r = recs[i];
      oplog_le::put_u64(p + 0, r.ino);
      oplog_le::put_u64(p + 8, r.owner);
      oplog_le::put_u64(p + 16, r.start);
      oplog_le::put_u64(p + 24, r.end);
      oplog_le::put_u64(p + 32, static_cast<uint64_t>(static_cast<int64_t>(r.pid)));
      oplog_le::put_u16(p + 40, static_cast<uint16_t>(r.type));
      oplog_le::put_u16(p + 42, r.is_flock ? 1u : 0u);
      oplog_le::put_u32(p + 44, 0u);
    }
    const uint32_t payload_crc =
        recs.empty()
            ? 0u
            : oplog_le::crc32c_sw(buf.data() + kPersistHeaderBytes,
                                  recs.size() * kPersistRecordBytes);
    const uint64_t next_seq = persist_seq_ + 1;
    uint8_t *h = buf.data();
    oplog_le::put_u64(h + 0, kPersistMagic);
    oplog_le::put_u32(h + 8, kPersistVersion);
    oplog_le::put_u32(h + 12, 0u);
    oplog_le::put_u64(h + 16, next_seq);
    oplog_le::put_u64(h + 24, static_cast<uint64_t>(recs.size()));
    oplog_le::put_u32(h + 32, payload_crc);
    const uint32_t hdr_crc = oplog_le::crc32c_sw(h, kPersistHeaderBytes);
    oplog_le::put_u32(h + 12, hdr_crc);

    const std::string tmp_path =
        persist_path_ + ".tmp." + std::to_string(::getpid());
    int fd = ::open(tmp_path.c_str(),
                    O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
      persist_errors_.fetch_add(1, std::memory_order_relaxed);
      return -errno;
    }
    size_t off = 0;
    while (off < buf.size()) {
      ssize_t wn = ::write(fd, buf.data() + off, buf.size() - off);
      if (wn < 0) {
        if (errno == EINTR) continue;
        int err = -errno;
        ::close(fd);
        (void)::unlink(tmp_path.c_str());
        persist_errors_.fetch_add(1, std::memory_order_relaxed);
        return err;
      }
      if (wn == 0) {
        ::close(fd);
        (void)::unlink(tmp_path.c_str());
        persist_errors_.fetch_add(1, std::memory_order_relaxed);
        return -EIO;
      }
      off += static_cast<size_t>(wn);
    }
    while (::fdatasync(fd) != 0) {
      if (errno == EINTR) continue;
      if (errno == EINVAL) break;
      int err = -errno;
      ::close(fd);
      (void)::unlink(tmp_path.c_str());
      persist_errors_.fetch_add(1, std::memory_order_relaxed);
      return err;
    }
    if (::close(fd) != 0) {
      int err = -errno;
      (void)::unlink(tmp_path.c_str());
      persist_errors_.fetch_add(1, std::memory_order_relaxed);
      return err;
    }
    if (::rename(tmp_path.c_str(), persist_path_.c_str()) != 0) {
      int err = -errno;
      (void)::unlink(tmp_path.c_str());
      persist_errors_.fetch_add(1, std::memory_order_relaxed);
      return err;
    }
    fsync_parent_dir(persist_path_);
    persist_seq_ = next_seq;
    persist_writes_.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }

  int recover_from_persist_file_locked(const std::string &path) {
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -errno;
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
      int err = (errno != 0) ? -errno : -EINVAL;
      ::close(fd);
      return err;
    }
    if (st.st_size < static_cast<off_t>(kPersistHeaderBytes)) {
      ::close(fd);
      return -EILSEQ;
    }
    const size_t fsize = static_cast<size_t>(st.st_size);
    void *mapped = ::mmap(nullptr, fsize, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapped == MAP_FAILED) {
      int err = -errno;
      ::close(fd);
      return err;
    }
    const auto *raw = static_cast<const uint8_t *>(mapped);
    int rc = 0;
    uint64_t seq = 0;
    uint64_t rec_cnt = 0;
    std::vector<PersistedLockRecord> recs;

    if (oplog_le::get_u64(raw + 0) != kPersistMagic ||
        oplog_le::get_u32(raw + 8) != kPersistVersion) {
      rc = -EILSEQ;
    } else {
      const uint32_t stored_hcrc = oplog_le::get_u32(raw + 12);
      uint8_t htmp[kPersistHeaderBytes];
      std::memcpy(htmp, raw, kPersistHeaderBytes);
      oplog_le::put_u32(htmp + 12, 0u);
      if (oplog_le::crc32c_sw(htmp, kPersistHeaderBytes) != stored_hcrc) {
        rc = -EILSEQ;
      } else {
        seq = oplog_le::get_u64(raw + 16);
        rec_cnt = oplog_le::get_u64(raw + 24);
        const uint32_t stored_pcrc = oplog_le::get_u32(raw + 32);
        if (rec_cnt >
                (std::numeric_limits<size_t>::max() - kPersistHeaderBytes) /
                    kPersistRecordBytes ||
            kPersistHeaderBytes + static_cast<size_t>(rec_cnt) *
                                      kPersistRecordBytes !=
                fsize) {
          rc = -EILSEQ;
        } else {
          const uint32_t calc_pcrc =
              (rec_cnt == 0)
                  ? 0u
                  : oplog_le::crc32c_sw(
                        raw + kPersistHeaderBytes,
                        static_cast<size_t>(rec_cnt) * kPersistRecordBytes);
          if (calc_pcrc != stored_pcrc) {
            rc = -EILSEQ;
          } else {
            recs.reserve(static_cast<size_t>(rec_cnt));
            for (size_t i = 0; i < static_cast<size_t>(rec_cnt); ++i) {
              const uint8_t *p =
                  raw + kPersistHeaderBytes + i * kPersistRecordBytes;
              PersistedLockRecord r;
              r.ino = oplog_le::get_u64(p + 0);
              r.owner = oplog_le::get_u64(p + 8);
              r.start = oplog_le::get_u64(p + 16);
              r.end = oplog_le::get_u64(p + 24);
              r.pid = static_cast<pid_t>(static_cast<int64_t>(
                  oplog_le::get_u64(p + 32)));
              r.type = static_cast<int16_t>(oplog_le::get_u16(p + 40));
              r.is_flock = (oplog_le::get_u16(p + 42) & 1u) != 0;
              if (r.type != F_RDLCK && r.type != F_WRLCK) {
                rc = -EILSEQ;
                break;
              }
              if (r.end < r.start) {
                rc = -EILSEQ;
                break;
              }
              recs.push_back(r);
            }
          }
        }
      }
    }

    (void)::munmap(mapped, fsize);
    ::close(fd);
    if (rc != 0) return rc;

    locks_.clear();
    flocks_.clear();
    lease_renewed_ms_.clear();
    for (const auto &r : recs) {
      if (r.is_flock) {
        remove_flock_owner_locked(r.ino, r.owner);
        flocks_[r.ino].push_back(
            LockRange{r.owner, r.pid, r.type, 0, kEndOfFile});
      } else {
        apply_lock_locked(r.ino, r.owner, r.pid, r.type, r.start, r.end);
      }
      touch_lease_locked(r.ino);
    }
    persist_seq_ = seq;
    cv_.notify_all();
    return 0;
  }
  int wait_slice_locked(std::unique_lock<std::mutex> &lk, bool has_deadline,
                        std::chrono::steady_clock::time_point deadline,
                        uint64_t *backoff_us,
                        const FuseInterruptTokenPtr &cancel) {
    if (photon::CURRENT != nullptr) {
      uint64_t sleep_us = *backoff_us;
      if (has_deadline) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return -EAGAIN;
        uint64_t rem_us = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(deadline - now)
                .count());
        if (rem_us == 0) return -EAGAIN;
        if (sleep_us > rem_us) sleep_us = rem_us;
      }
      *backoff_us = std::min<uint64_t>(*backoff_us * 2ULL, 5000ULL);
      cooperative_yields_.fetch_add(1, std::memory_order_relaxed);
      lk.unlock();
      photon::thread_usleep(sleep_us);
      lk.lock();
    } else {
      auto slice_until =
          std::chrono::steady_clock::now() + std::chrono::milliseconds(10);
      if (has_deadline && deadline < slice_until) slice_until = deadline;
      cv_.wait_until(lk, slice_until);
    }
    if (cancel && cancel->is_cancelled()) {
      interrupted_waits_.fetch_add(1, std::memory_order_relaxed);
      return -EINTR;
    }
    return 0;
  }
  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  static bool ranges_overlap(uint64_t a_s, uint64_t a_e, uint64_t b_s,
                             uint64_t b_e) {
    return a_s <= b_e && b_s <= a_e;
  }

  const LockRange *find_conflict_locked(uint64_t ino, uint64_t owner,
                                        int16_t type, uint64_t s,
                                        uint64_t e) const {
    auto it = locks_.find(ino);
    if (it == locks_.end()) return nullptr;
    for (const auto &r : it->second) {
      if (r.owner == owner) continue;
      if (!ranges_overlap(r.start, r.end, s, e)) continue;
      if (type == F_WRLCK || r.type == F_WRLCK) {
        return &r;
      }
    }
    return nullptr;
  }

  void apply_unlock_locked(uint64_t ino, uint64_t owner, uint64_t s,
                           uint64_t e) {
    auto it = locks_.find(ino);
    if (it == locks_.end()) return;
    std::vector<LockRange> next;
    next.reserve(it->second.size() + 1);
    for (const auto &r : it->second) {
      if (r.owner != owner || !ranges_overlap(r.start, r.end, s, e)) {
        next.push_back(r);
        continue;
      }
      // Left remainder before s.
      if (r.start < s) {
        LockRange left = r;
        left.end = s - 1ULL;
        next.push_back(left);
      }
      // Right remainder after e.
      if (e != kEndOfFile && r.end > e) {
        LockRange right = r;
        right.start = e + 1ULL;
        next.push_back(right);
      }
    }
    if (next.empty()) {
      locks_.erase(it);
      if (flocks_.count(ino) == 0) lease_renewed_ms_.erase(ino);
    } else {
      it->second.swap(next);
    }
  }

  void apply_lock_locked(uint64_t ino, uint64_t owner, pid_t pid, int16_t type,
                         uint64_t s, uint64_t e) {
    // First carve out any overlapping segments owned by the same owner
    // (handles split, upgrade, downgrade uniformly).
    apply_unlock_locked(ino, owner, s, e);
    auto &vec = locks_[ino];
    vec.push_back(LockRange{owner, pid, type, s, e});
    // Coalesce adjacent same-owner same-type ranges.
    std::sort(vec.begin(), vec.end(),
              [](const LockRange &a, const LockRange &b) {
                if (a.owner != b.owner) return a.owner < b.owner;
                return a.start < b.start;
              });
    std::vector<LockRange> merged;
    merged.reserve(vec.size());
    for (const auto &r : vec) {
      if (!merged.empty() && merged.back().owner == r.owner &&
          merged.back().type == r.type && merged.back().end != kEndOfFile &&
          merged.back().end + 1ULL >= r.start) {
        merged.back().end = std::max(merged.back().end, r.end);
      } else {
        merged.push_back(r);
      }
    }
    vec.swap(merged);
  }

  void touch_lease_locked(uint64_t ino) {
    if (lease_renewed_ms_.find(ino) == lease_renewed_ms_.end()) {
      lease_renewed_ms_[ino] = now_ms();
    }
  }

  bool has_flock_conflict_locked(uint64_t ino, uint64_t owner,
                                 int16_t type) const {
    auto it = flocks_.find(ino);
    if (it == flocks_.end()) return false;
    for (const auto &r : it->second) {
      if (r.owner == owner) continue;
      if (type == F_WRLCK || r.type == F_WRLCK) return true;
    }
    return false;
  }

  size_t remove_flock_owner_locked(uint64_t ino, uint64_t owner) {
    auto it = flocks_.find(ino);
    if (it == flocks_.end()) return 0;
    auto &vec = it->second;
    size_t before = vec.size();
    vec.erase(std::remove_if(vec.begin(), vec.end(),
                             [owner](const LockRange &r) {
                               return r.owner == owner;
                             }),
              vec.end());
    size_t removed = before - vec.size();
    if (vec.empty()) {
      flocks_.erase(it);
      if (locks_.count(ino) == 0) lease_renewed_ms_.erase(ino);
    }
    return removed;
  }

  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::unordered_map<uint64_t, std::vector<LockRange>> locks_;
  std::unordered_map<uint64_t, std::vector<LockRange>> flocks_;
  std::unordered_map<uint64_t, uint64_t> lease_renewed_ms_;
  std::unordered_map<uint64_t, std::unordered_set<uint64_t>> lease_lost_inodes_;
  std::atomic<size_t> active_fenced_inodes_{0};
  std::atomic<uint64_t> lease_loss_fences_{0};
  uint64_t next_wait_id_ = 1;
  std::unordered_map<uint64_t, WaitEdge> active_waits_;
  LeaseRenewFn lease_renew_fn_;
  std::string persist_path_;
  bool persist_enabled_ = false;
  uint64_t persist_seq_ = 0;
  std::atomic<uint64_t> getlk_ops_{0};
  std::atomic<uint64_t> setlk_ops_{0};
  std::atomic<uint64_t> flock_ops_{0};
  std::atomic<uint64_t> conflicts_{0};
  std::atomic<uint64_t> blocking_waits_{0};
  std::atomic<uint64_t> interrupted_waits_{0};
  std::atomic<uint64_t> cooperative_yields_{0};
  std::atomic<uint64_t> coalesced_renew_batches_{0};
  std::atomic<uint64_t> leases_renewed_{0};
  std::atomic<uint64_t> lease_renew_errors_{0};
  std::atomic<uint64_t> persist_writes_{0};
  std::atomic<uint64_t> persist_errors_{0};
};

}  // namespace OssFileSystem

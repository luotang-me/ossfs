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

// clang-format off
// photon/common/string-keyed.h needs this file in gcc 10, remove
// this after upgraded photon
#include <stdlib.h>
// clang-format on

#include <fcntl.h>
#include <photon/common/range-lock.h>
#include <photon/thread/thread.h>
#include <stdint.h>
#include <time.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>

#include "cache.h"
#include "common/compact_etag.h"
#include "common/logger.h"
#include "common/macros.h"
#include "dir_name_cache.h"
#include "random_write_context.h"

namespace OssFileSystem {

class OssFileHandle;
static constexpr int64_t kMountPointNodeId = 1;

enum InodeType : uint8_t {
  kFile = 0,
  kDir = 1,
  kSymlink = 2,
};

struct Attribute {
  uint64_t size;
  struct timespec mtime;

  static blksize_t DEFAULT_BLKSIZE;

  Attribute() : size(0), mtime{} {}

  Attribute(uint64_t file_size, struct timespec file_mtime)
      : size(file_size), mtime(file_mtime) {}

  bool operator==(const struct Attribute &attr) const {
    if (size != attr.size || mtime.tv_nsec != attr.mtime.tv_nsec ||
        mtime.tv_sec != attr.mtime.tv_sec) {
      return false;
    }

    return true;
  }

  static mode_t get_file_type_bits(InodeType type) {
    switch (type) {
      case InodeType::kDir:
        return S_IFDIR;
      case InodeType::kSymlink:
        return S_IFLNK;
      default:
        return S_IFREG;
    }
  }

  static mode_t get_default_full_mode(InodeType type) {
    switch (type) {
      case InodeType::kDir:
        return S_IFDIR | DEFAULT_DIR_MODE;
      case InodeType::kSymlink:
        return S_IFLNK | 0777;
      default:
        return S_IFREG | DEFAULT_FILE_MODE;
    }
  }

  static mode_t build_mode(InodeType type, mode_t perm) {
    return get_file_type_bits(type) | perm;
  }

  static void set_default_gid_uid(gid_t gid, uid_t uid) {
    DEFAULT_GID = gid;
    DEFAULT_UID = uid;
  }

  static void set_default_mode(mode_t dir_mode, mode_t file_mode) {
    DEFAULT_DIR_MODE = dir_mode;
    DEFAULT_FILE_MODE = file_mode;
  }

  static gid_t DEFAULT_GID;
  static uid_t DEFAULT_UID;
  static mode_t DEFAULT_DIR_MODE;
  static mode_t DEFAULT_FILE_MODE;
};

// Posix extended attributes (mode/uid/gid/atime/ctime/rdev).
// P30 (P1): Explicit `uid_set`/`gid_set` preserve explicit `uid=0`/`gid=0`
// (root) distinctly from "unset / inherit mount default".
struct PosixExtAttr {
  mode_t mode = 0;
  bool mode_set = false;
  uid_t uid = 0;
  gid_t gid = 0;
  bool uid_set = false;
  bool gid_set = false;
  dev_t rdev = 0;
  struct timespec atime = {};
  struct timespec ctime = {};
  bool has_ctime = false;
};

// P20 (P0-10) + P33-10 + P36: Snapshot of stat + xattrs + symlink target
// retained on an open/O_PATH inode after unlink() with explicit `has_xattrs`
// degradation flag, global byte-budget cap, and `final_release_seen` fence.
struct RetainedDetachedMeta {
  static constexpr size_t kDefaultXattrBudgetBytes = 64ULL * 1024 * 1024;
  static std::atomic<size_t> &global_xattr_bytes() {
    static std::atomic<size_t> g{0};
    return g;
  }
  static std::atomic<size_t> &global_xattr_budget_bytes() {
    static std::atomic<size_t> g{kDefaultXattrBudgetBytes};
    return g;
  }

  bool active = false;
  bool has_xattrs = false;
  bool local_xattr_modified = false;
  bool final_release_seen = false;
  size_t accounted_xattr_bytes = 0;
  struct stat st {};
  std::map<std::string, std::string> xattrs;
  std::string symlink_target;
  uint64_t owner_generation = 0;

  ~RetainedDetachedMeta() { release_xattr_budget(); }

  void release_xattr_budget() {
    if (accounted_xattr_bytes > 0) {
      size_t cur = global_xattr_bytes().load(std::memory_order_relaxed);
      while (cur > 0) {
        size_t next = (cur > accounted_xattr_bytes)
                          ? (cur - accounted_xattr_bytes)
                          : 0;
        if (global_xattr_bytes().compare_exchange_weak(
                cur, next, std::memory_order_acq_rel,
                std::memory_order_relaxed)) {
          break;
        }
      }
      accounted_xattr_bytes = 0;
    }
  }

  void release_xattr_bytes(size_t bytes) {
    if (bytes == 0 || accounted_xattr_bytes == 0) return;
    size_t delta = std::min(bytes, accounted_xattr_bytes);
    size_t cur = global_xattr_bytes().load(std::memory_order_relaxed);
    while (cur > 0) {
      size_t next = (cur > delta) ? (cur - delta) : 0;
      if (global_xattr_bytes().compare_exchange_weak(
              cur, next, std::memory_order_acq_rel,
              std::memory_order_relaxed)) {
        break;
      }
    }
    accounted_xattr_bytes -= delta;
  }

  bool try_charge_xattr_budget(size_t bytes) {
    if (bytes == 0) return true;
    const size_t cap =
        global_xattr_budget_bytes().load(std::memory_order_acquire);
    size_t cur = global_xattr_bytes().load(std::memory_order_relaxed);
    while (true) {
      if (cur + bytes > cap) return false;
      if (global_xattr_bytes().compare_exchange_weak(
              cur, cur + bytes, std::memory_order_acq_rel,
              std::memory_order_relaxed)) {
        accounted_xattr_bytes += bytes;
        return true;
      }
    }
  }
};

struct Inode {
  const uint64_t nodeid;
  std::string name;
  struct Attribute attr;
  const InodeType type = InodeType::kFile;

  // Once is_stale is set to true, it won't be false again.
  // If an inode is stale, its parent-child relationship will be remained.
  std::atomic<bool> is_stale = ATOMIC_VAR_INIT(false);

  // Renamed to ".fuse_hiddenXXX" by hide_inode; removed on last release.
  // Atomic so OssFileHandle::pread() can check lock-free without double-locking
  // inode_lock on every read (P4-1).
  std::atomic<bool> is_hidden{false};
  // P64 (G63-P0-17): IsolateUncertainUnlink fence set when a hidden-move or
  // post-retention rename fails with an uncertain network/I/O error so no
  // subsequent mutation/read can proceed against an ambiguous remote object.
  std::atomic<bool> uncertain_unlink{false};

  // Monotonic ByteFuse-style epochs (P4-1): object_epoch bumps on remote
  // content/overwrite/truncate mutations; binding_epoch bumps on rename/unlink
  // so stale async GETATTR/READDIRPLUS responses cannot overwrite newer state.
  std::atomic<uint64_t> object_epoch{1};
  std::atomic<uint64_t> binding_epoch{1};
  // P18 (P1-6): Monotonic publication version guarding lock-free remote getattr
  // commits against ABA races with concurrent setattr/write/truncate/rename.
  std::atomic<uint64_t> attr_pub_version{1};
  // P33-20 (ByteFuse 4806445de): Consecutive unchanged read-only Open run
  // `[unchanged_ro_open_base_version, unchanged_ro_open_end_version]` guarded
  // under `inode_lock` so concurrent identical read-only opens preserve kernel
  // page cache (`keep_cache`) without redundant purges.
  uint64_t unchanged_ro_open_base_version = 0;
  uint64_t unchanged_ro_open_end_version = 0;
  // Authoritative st_nlink reported by backend (e.g. CloudDriveStore
  // dir_nlink_tracker for directories and HardlinkRegistry for files);
  // 0 falls back to default (2 for dirs, 1 for files).
  uint32_t cached_nlink = 0;
  // P7-2 / P17 (P0-5): Inode-level empty xattr hints. `security_cap_known_absent`
  // is strictly scoped to `security.capability` probes so a missing capability
  // xattr NEVER cross-poisons `system.posix_acl_*` or `security.selinux`.
  std::atomic<bool> xattrs_known_empty{false};
  std::atomic<bool> sys_xattrs_known_empty{false};
  std::atomic<bool> security_cap_known_absent{false};
  std::atomic<bool> saw_security_capability_xattr{false};
  // P26 (P0-15): Monotonic observation timestamps (ms) bounding empty-xattr
  // fast paths to `attr_timeout` so remotely added xattrs/capabilities become
  // visible once the attribute TTL expires.
  std::atomic<uint64_t> xattr_empty_observed_ms_{0};
  std::atomic<uint64_t> security_cap_absent_observed_ms_{0};
  // P16-D: Lock-free fast-path indicator for FUSE_WRITE_KILL_PRIV SUID/SGID
  // clearing (0 overhead on the 99.9999% non-setuid/setgid write path).
  std::atomic<bool> has_suid_sgid{false};

  static uint64_t steady_now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  void mark_xattrs_known_empty(bool v) {
    if (v) {
      xattr_empty_observed_ms_.store(steady_now_ms(),
                                     std::memory_order_release);
      xattrs_known_empty.store(true, std::memory_order_release);
    } else {
      xattrs_known_empty.store(false, std::memory_order_release);
      xattr_empty_observed_ms_.store(0, std::memory_order_release);
    }
  }

  void mark_security_cap_known_absent(bool v) {
    if (v) {
      security_cap_absent_observed_ms_.store(steady_now_ms(),
                                             std::memory_order_release);
      security_cap_known_absent.store(true, std::memory_order_release);
    } else {
      security_cap_known_absent.store(false, std::memory_order_release);
      security_cap_absent_observed_ms_.store(0, std::memory_order_release);
    }
  }

  bool is_xattrs_known_empty_fresh(uint64_t ttl_sec) const {
    if (ttl_sec == 0 || !xattrs_known_empty.load(std::memory_order_acquire)) {
      return false;
    }
    const uint64_t obs =
        xattr_empty_observed_ms_.load(std::memory_order_acquire);
    if (obs == 0) return false;
    const uint64_t now = steady_now_ms();
    return now >= obs && (now - obs) < ttl_sec * 1000ULL;
  }

  bool is_security_cap_known_absent_fresh(uint64_t ttl_sec) const {
    if (ttl_sec == 0 ||
        !security_cap_known_absent.load(std::memory_order_acquire)) {
      return false;
    }
    const uint64_t obs =
        security_cap_absent_observed_ms_.load(std::memory_order_acquire);
    if (obs == 0) return false;
    const uint64_t now = steady_now_ms();
    return now >= obs && (now - obs) < ttl_sec * 1000ULL;
  }

  void clear_xattr_empty_hints() {
    xattrs_known_empty.store(false, std::memory_order_release);
    sys_xattrs_known_empty.store(false, std::memory_order_release);
    security_cap_known_absent.store(false, std::memory_order_release);
    xattr_empty_observed_ms_.store(0, std::memory_order_release);
    security_cap_absent_observed_ms_.store(0, std::memory_order_release);
  }

  uint64_t renew_object_epoch() {
    clear_xattr_empty_hints();
    return object_epoch.fetch_add(1, std::memory_order_acq_rel) + 1;
  }
  uint64_t renew_binding_epoch() {
    return binding_epoch.fetch_add(1, std::memory_order_acq_rel) + 1;
  }
  uint64_t current_object_epoch() const {
    return object_epoch.load(std::memory_order_acquire);
  }
  uint64_t current_binding_epoch() const {
    return binding_epoch.load(std::memory_order_acquire);
  }
  bool is_object_epoch_current(uint64_t expected) const {
    return object_epoch.load(std::memory_order_acquire) == expected;
  }

  // pathlock == 0: no lock
  // pathlock == PATHLOCK_WRITE(-1): held write lock
  // pathlock > 0: held read lock
  // pathlock < -1(PATHLOCK_WAIT_OFFSET + n): held read lock and some write op
  // is waiting
  // Placed here to fill the alignment hole before attr_time.
  int pathlock = 0;  // access only in global map lock scope

  time_t attr_time = 0;

  // The authoritative source is the libfuse documentation, which states that
  // any op that returns fuse_reply_entry fuse_reply_create implicitly
  // increments lookup_cnt: create, lookup, mkdir, symlink, link, readdirplus
  // root node implicitly increments at first.
  uint64_t lookup_cnt = 0;
  int open_ref_cnt = 0;

  // increment: get_inode_ref
  // decrement: return_inode_ref or modify it with global map lock held
  int ref_ctr = 0;

  // For reverse lookup, such as get_full_path.
  uint64_t parent_nodeid = 0;
  Inode *parent = nullptr;

  // Sibling link in the parent's DirChildren index; never touched elsewhere.
  Inode *child_next = nullptr;

  std::shared_mutex inode_lock;

  std::unique_ptr<PosixExtAttr> posix_ext;
  std::unique_ptr<RetainedDetachedMeta> retained_meta;
  // P23 (P0-9) + G71-P0-09: Extra hardlink `(parent_nodeid, name)` bindings
  // sharing this exact Inode / st_ino for BOTH regular files and symlinks
  // (primary link remains in parent_nodeid/name).
  std::vector<std::pair<uint64_t, std::string>> hardlink_aliases;
  // P30 (P1) + G71-P0-09: `KnownLinkCountAt` single-link fast-path helper
  // available on both files and symlinks.
  uint32_t known_link_count_at(uint64_t observed_binding_epoch) const {
    if (binding_epoch.load(std::memory_order_acquire) !=
        observed_binding_epoch) {
      return 0;  // Epoch moved; caller must re-check.
    }
    uint32_t local_links =
        1u + static_cast<uint32_t>(hardlink_aliases.size());
    return std::max<uint32_t>(local_links, cached_nlink > 0 ? cached_nlink : 1u);
  }
  // P29 (P0-4): Atomic publication flag so lock-free / map-lock callers (such
  // as get_inode_ref() and write()/write_buf() hot path) never dereference
  // `retained_meta` without holding `inode_lock`.
  std::atomic<bool> has_retained_meta_{false};

  bool has_retained_detached_meta() const {
    return retained_meta != nullptr && retained_meta->active;
  }
  bool has_retained_detached_meta_atomic() const {
    return has_retained_meta_.load(std::memory_order_acquire);
  }
  void set_retained_meta(std::unique_ptr<RetainedDetachedMeta> rm) {
    const bool active = (rm != nullptr && rm->active);
    retained_meta = std::move(rm);
    has_retained_meta_.store(active, std::memory_order_release);
  }
  void clear_retained_meta() {
    has_retained_meta_.store(false, std::memory_order_release);
    retained_meta.reset();
  }

  Inode(uint64_t file_ino, std::string_view file_name, uint64_t file_size,
        struct timespec file_mtime, InodeType type, uint64_t parent_id,
        Inode *parent_node)
      : nodeid(file_ino),
        name(file_name.data(), file_name.size()),
        attr(file_size, file_mtime),
        type(type),
        attr_time(time(nullptr)),
        parent_nodeid(parent_id),
        parent(parent_node) {}

  virtual ~Inode() = default;

  virtual bool is_attr_valid(uint64_t timeout) const {
    return attr_time > 0 && ::difftime(time(nullptr), attr_time) < timeout;
  }

  virtual bool can_be_invalidated() const;

  bool is_dir() const {
    return type == InodeType::kDir;
  }
  bool is_file() const {
    return type == InodeType::kFile;
  }
  bool is_symlink() const {
    return type == InodeType::kSymlink;
  }

  void increment_lookupcnt() {
    lookup_cnt++;
  }

  void decrement_lookupcnt(uint64_t n) {
    // P49 (P0-A07, ByteFuse tos_filesystem.cc:9675-9710): Guard malformed
    // FORGET/BATCH_FORGET counts (0, UINT64_MAX, or > lookup_cnt) safely
    // without aborting the daemon via RELEASE_ASSERT.
    if (n == 0 || n == std::numeric_limits<uint64_t>::max()) {
      LOG_WARN("ignore malformed forget nlookup=` for nodeid=` (lookup_cnt=`)",
               n, nodeid, lookup_cnt);
      return;
    }
    if (n > lookup_cnt) {
      LOG_ERROR("forget nlookup=` exceeds lookup_cnt=` for nodeid=`; clamping to 0",
                n, lookup_cnt, nodeid);
      lookup_cnt = 0;
      return;
    }
    lookup_cnt -= n;
  }

  void update_attr(uint64_t file_size, struct timespec file_mtime,
                   struct timespec file_atime = {});
  void fill_statbuf(struct stat *stbuf) const;

  PosixExtAttr *ensure_posix_ext() {
    if (!posix_ext) {
      posix_ext = std::make_unique<PosixExtAttr>();
      posix_ext->mode = Attribute::get_default_full_mode(type);
      posix_ext->uid = Attribute::DEFAULT_UID;
      posix_ext->gid = Attribute::DEFAULT_GID;
      posix_ext->atime = attr.mtime;
    }
    return posix_ext.get();
  }

  mode_t get_mode() const {
    return posix_ext ? posix_ext->mode : Attribute::get_default_full_mode(type);
  }
  uid_t get_uid() const {
    return posix_ext ? posix_ext->uid : Attribute::DEFAULT_UID;
  }
  gid_t get_gid() const {
    return posix_ext ? posix_ext->gid : Attribute::DEFAULT_GID;
  }
  struct timespec get_atime() const {
    return posix_ext ? posix_ext->atime : attr.mtime;
  }
  struct timespec get_ctime() const {
    return (posix_ext && posix_ext->has_ctime) ? posix_ext->ctime : attr.mtime;
  }
  void set_ctime(struct timespec ts) {
    if (posix_ext) {
      posix_ext->ctime = ts;
      posix_ext->has_ctime = true;
    }
    attr_pub_version.fetch_add(1, std::memory_order_acq_rel);
  }
  dev_t get_rdev() const {
    return posix_ext ? posix_ext->rdev : 0;
  }
  void set_rdev(dev_t rdev) {
    if (posix_ext) posix_ext->rdev = rdev;
    attr_pub_version.fetch_add(1, std::memory_order_acq_rel);
  }
  struct timespec get_mtime() const {
    return attr.mtime;
  }

  void set_mode(mode_t mode) {
    if (posix_ext) {
      posix_ext->mode = mode;
      posix_ext->mode_set = true;
    }
    has_suid_sgid.store((mode & (S_ISUID | S_ISGID)) != 0,
                        std::memory_order_release);
    attr_pub_version.fetch_add(1, std::memory_order_acq_rel);
  }
  bool has_explicit_mode() const {
    return posix_ext != nullptr && posix_ext->mode_set;
  }
  bool clear_suid_sgid_bits_locked() {
    if (!posix_ext) {
      has_suid_sgid.store(false, std::memory_order_release);
      return false;
    }
    mode_t mode = posix_ext->mode;
    mode_t kill_bits = S_ISUID;
    if ((mode & S_ISGID) && (mode & S_IXGRP)) {
      kill_bits |= S_ISGID;
    }
    mode_t next = mode & ~kill_bits;
    bool changed = (next != mode);
    if (changed) {
      posix_ext->mode = next;
      attr_pub_version.fetch_add(1, std::memory_order_acq_rel);
    }
    has_suid_sgid.store((next & (S_ISUID | S_ISGID)) != 0,
                        std::memory_order_release);
    return changed;
  }
  void set_uid(uid_t uid) {
    if (posix_ext) {
      posix_ext->uid = uid;
      posix_ext->uid_set = true;
    }
    attr_pub_version.fetch_add(1, std::memory_order_acq_rel);
  }
  void set_gid(gid_t gid) {
    if (posix_ext) {
      posix_ext->gid = gid;
      posix_ext->gid_set = true;
    }
    attr_pub_version.fetch_add(1, std::memory_order_acq_rel);
  }
  bool has_explicit_uid() const {
    return posix_ext != nullptr && posix_ext->uid_set;
  }
  bool has_explicit_gid() const {
    return posix_ext != nullptr && posix_ext->gid_set;
  }

  // P30 (P1) + P33-3 (TosFuse 79b946d43): `MergeLatestNonWriteAttrs` — merges
  // non-write attributes (mode/uid/gid/nlink/rdev/atime) from a newer remote
  // stat while preserving local dirty size & mtime. Explicitly supports
  // updating uid/gid back to 0 (root) and explicit 0000 permissions.
  void merge_latest_non_write_attrs(const struct stat &remote_st,
                                    bool preserve_local_size_and_mtime,
                                    bool remote_has_mode = true,
                                    bool remote_has_uid = true,
                                    bool remote_has_gid = true) {
    ensure_posix_ext();
    if (remote_has_mode) {
      const mode_t ft = (remote_st.st_mode & S_IFMT) != 0
                            ? (remote_st.st_mode & S_IFMT)
                            : Attribute::get_file_type_bits(type);
      posix_ext->mode = (remote_st.st_mode & 07777) | ft;
      posix_ext->mode_set = true;
      has_suid_sgid.store((posix_ext->mode & (S_ISUID | S_ISGID)) != 0,
                          std::memory_order_release);
    }
    if (remote_has_uid) {
      posix_ext->uid = remote_st.st_uid;
      posix_ext->uid_set = true;
    }
    if (remote_has_gid) {
      posix_ext->gid = remote_st.st_gid;
      posix_ext->gid_set = true;
    }
    if (remote_st.st_rdev != 0) {
      posix_ext->rdev = remote_st.st_rdev;
    }
    if (remote_st.st_nlink > 0) {
      cached_nlink = static_cast<uint32_t>(remote_st.st_nlink);
    }
    if (remote_st.st_atim.tv_sec > 0) {
      posix_ext->atime = remote_st.st_atim;
    }
    if (!preserve_local_size_and_mtime) {
      attr.size = static_cast<uint64_t>(remote_st.st_size);
      attr.mtime = remote_st.st_mtim;
    }
    attr_pub_version.fetch_add(1, std::memory_order_acq_rel);
  }
  void set_atime(struct timespec atime) {
    if (posix_ext) posix_ext->atime = atime;
    attr_pub_version.fetch_add(1, std::memory_order_acq_rel);
  }
  void set_mtime(struct timespec mtime) {
    attr.mtime = mtime;
    attr_pub_version.fetch_add(1, std::memory_order_acq_rel);
  }
  void touch_ctime() {
    auto *ext = ensure_posix_ext();
    clock_gettime(CLOCK_REALTIME, &ext->ctime);
    ext->has_ctime = true;
    attr_pub_version.fetch_add(1, std::memory_order_acq_rel);
  }
  void set_size(uint64_t new_size) {
    attr.size = new_size;
    attr_pub_version.fetch_add(1, std::memory_order_acq_rel);
  }

  static InodeType dirent_type_to_inode_type(unsigned char dtype);
  static InodeType mode_to_inode_type(mode_t mode);
  static std::string inode_type_to_string(InodeType type);
};  // struct Inode

struct FileInode final : public Inode {
  bool is_dirty = false;
  bool invalidate_data_cache = false;
  // True for anonymous O_TMPFILE inodes that are never linked into a directory
  // and must discard local staging without uploading to remote on final close.
  bool is_unlinked_tmpfile = false;
  // P4-5 (TosFuse pending_create): True when created via creat() and not yet
  // flushed to remote storage; unlinking before first flush aborts with zero
  // remote PUT/RENAME/DELETE RPCs.
  bool pending_create = false;
  // Deferred futimens/utimensat timestamp recorded while the file is dirty in
  // CloudDrive mode and applied right after upload commit.
  bool has_pending_mtime = false;
  int64_t pending_mtime_ms = 0;
  struct timespec pending_mtime_ts = {0, 0};
  bool has_pending_atime = false;
  int64_t pending_atime_ms = 0;
  struct timespec pending_atime_ts = {0, 0};
  // P23 (P0-8): Deferred chmod/chown/xattr mutations recorded while the file
  // is dirty or pending_create and persisted immediately after upload flush.
  bool has_pending_mode = false;
  bool has_pending_owner = false;
  int pending_owner_flags = 0;
  struct PendingXattrOp {
    std::string name;
    std::string value;
    int flags = 0;
    bool is_remove = false;
  };
  std::vector<PendingXattrOp> pending_xattr_ops;
  // P23 (P0-6): Hidden object key promoted from OverwriteRetentionTable when
  // a late open(O_RDONLY) activates a retained overwritten inode so LRU
  // eviction cannot delete the backing S3 object while this fd is open.
  std::string promoted_hidden_path;
  // P29 (P0-4): Atomic publication flag for lock-free reads under map lock.
  std::atomic<bool> has_promoted_hidden_{false};
  void set_promoted_hidden_path(std::string p) {
    promoted_hidden_path = std::move(p);
    has_promoted_hidden_.store(!promoted_hidden_path.empty(),
                               std::memory_order_release);
  }
  std::string take_promoted_hidden_path() {
    has_promoted_hidden_.store(false, std::memory_order_release);
    std::string out = std::move(promoted_hidden_path);
    promoted_hidden_path.clear();
    return out;
  }
  bool has_promoted_hidden_path_atomic() const {
    return has_promoted_hidden_.load(std::memory_order_acquire);
  }
  // P18 (P1-1): Deferred inherited POSIX.1e access ACL for files created via
  // creat() whose remote object does not exist until first writer flush().
  std::string pending_access_acl;
  // P41-1: Authoritative check for any deferred POSIX metadata not yet flushed.
  bool has_pending_meta() const {
    return has_pending_mode || (has_pending_owner && pending_owner_flags != 0) ||
           has_pending_mtime || has_pending_atime ||
           !pending_xattr_ops.empty() || !pending_access_acl.empty();
  }
  // P41-1 + P45-1: Inode-owned flush coalescing & serialization state (pinned
  // by InodeRef for the entire duration of fdatasync()/release(), eliminating
  // raw rw_ctx pointer UAF and off-wlock flush_unlocked_upload TOCTOU).
  std::mutex flush_mu;
  std::condition_variable flush_cv;
  bool flush_in_progress = false;
  std::atomic<bool> flush_in_progress_atomic{false};
  uint64_t flush_gen = 0;
  int last_flush_err = 0;

  // Wait until any in-flight flush_unlocked_upload() or release flush completes.
  // Caller MUST NOT hold `inode_lock` across this wait.
  void wait_flush_idle_unlocked() {
    if (!flush_in_progress_atomic.load(std::memory_order_acquire)) return;
    std::unique_lock<std::mutex> fl(flush_mu);
    while (flush_in_progress) {
      if (photon::CURRENT != nullptr) {
        fl.unlock();
        photon::thread_usleep(1000);
        fl.lock();
      } else {
        flush_cv.wait(fl, [&]() { return !flush_in_progress; });
      }
    }
  }
  // P17 (P0-9): True once cold-open has hydrated full POSIX metadata via HEAD
  // (or the file was created locally).
  bool posix_meta_hydrated = false;

  // P1-3 FUSE_NOTIFY_STORE reuse & auto-backoff tracking (lock-free).
  std::atomic<bool> notify_store_injected{false};
  std::atomic<bool> notify_store_read_seen{false};
  std::atomic<bool> notify_store_full_file{false};
  std::atomic<uint64_t> notify_store_injected_at_us{0};

  // Per-mode write runtime state sharing one slot (write mode is fixed per
  // mount): dirty_fh (Streaming/Appendable), rw_ctx (Random, owning),
  // hdfs_dirty_count (HDFS).
  union {
    OssFileHandle *dirty_fh = nullptr;
    int64_t hdfs_dirty_count;
    RandomWriteContext *rw_ctx;
  };

  CompactEtag etag;

  std::shared_ptr<ICache> cache;

  FileInode(uint64_t file_ino, std::string_view file_name, uint64_t file_size,
            struct timespec file_mtime, InodeType type, bool is_dirty,
            uint64_t parent_id, Inode *parent_node, CompactEtag etag)
      : Inode(file_ino, file_name, file_size, file_mtime, type, parent_id,
              parent_node),
        is_dirty(is_dirty),
        invalidate_data_cache(false),
        dirty_fh(nullptr),
        etag(std::move(etag)) {}

  bool is_attr_valid(uint64_t timeout) const override {
    // G71-P0-08: Deferred pending_create / pending-meta files remain
    // locally authoritative even when attr_timeout expires or is 0.
    if (is_dirty || pending_create || has_pending_meta()) return true;

    return Inode::is_attr_valid(timeout);
  }

  // P26 (P0-1): Pin pending_create, dirty, and open file inodes across
  // FUSE_FORGET so deferred creation / xattr / mode state is never silently
  // evicted or dropped before flush/release completes.
  bool can_be_invalidated() const override {
    if (pending_create || is_dirty || has_pending_meta() || open_ref_cnt > 0) {
      return false;
    }
    return Inode::can_be_invalidated();
  }

  // Compare against the remote stat, mark the page cache for invalidation if
  // data changed, then adopt the remote etag.
  void refresh_etag(const struct stat *stbuf, const CompactEtag &remote_etag);

  bool is_dirty_file() const {
    return is_dirty;
  }

  // P30 (P1): `CommitDataBeforeFinalMetadata` invariant check — returns true
  // when buffered dirty data must be flushed to remote storage before final
  // chmod/chown/utimens/xattr metadata can be committed.
  bool requires_data_commit_before_metadata() const {
    return is_dirty || pending_create;
  }

  // P18 (P1-11): Active writable open count (guarded by inode_lock) for
  // multi-writer keep_cache auto-downgrade protection.
  int active_writer_cnt = 0;

  bool is_data_changed(const struct stat *stbuf,
                       const CompactEtag &remote_etag) const;
};  // FileInode

// Per-directory child index. Non-owning: inodes live in the global map, this
// only references them. Names are read live via Inode::name, so a caller must
// erase a child before renaming it.
class DirChildren {
 public:
  DirChildren() = default;
  ~DirChildren();

  DirChildren(const DirChildren &) = delete;
  DirChildren &operator=(const DirChildren &) = delete;

  bool empty() const {
    std::lock_guard<std::mutex> lk(mu_);
    return count_ == 0;
  }
  size_t size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return count_;
  }

  Inode *find(std::string_view name) const;

  void insert_replace(Inode *inode);
  void insert_unique(Inode *inode);

  void erase(std::string_view name, uint64_t nodeid);

  // Order is unspecified. P29 (P0-4): Snapshots child pointers under leaf `mu_`
  // so concurrent cross-dir hardlink promotion or bucket reallocations never
  // cause iterator/bucket UAF even if `fn` locks child inodes or mutates maps.
  template <class Fn>
  void for_each(Fn &&fn) const {
    std::vector<Inode *> snap;
    {
      std::lock_guard<std::mutex> lk(mu_);
      snap.reserve(count_);
      for (size_t i = 0; i < chain_count(); i++) {
        for (Inode *e = chain_head(i); e != nullptr; e = e->child_next) {
          snap.push_back(e);
        }
      }
    }
    for (Inode *e : snap) {
      fn(e);
    }
  }

  // Same walk contract as for_each.
  template <class Pred>
  Inode *find_if(Pred &&pred) const {
    std::vector<Inode *> snap;
    {
      std::lock_guard<std::mutex> lk(mu_);
      snap.reserve(count_);
      for (size_t i = 0; i < chain_count(); i++) {
        for (Inode *e = chain_head(i); e != nullptr; e = e->child_next) {
          snap.push_back(e);
        }
      }
    }
    for (Inode *e : snap) {
      if (pred(e)) return e;
    }
    return nullptr;
  }

 private:
  // The gap between the two watermarks is hysteresis, so a dir hovering near
  // either boundary never thrashes the array. kMinBuckets keeps the first
  // bucketed dir at load <= 1.0.
  static constexpr size_t kBucketizeAbove = 8;
  static constexpr size_t kFlattenBelow = kBucketizeAbove / 2;
  static constexpr size_t kMinBuckets = 2 * kBucketizeAbove;

  static size_t hash_name(std::string_view name);
  static size_t bucket_of(size_t hash, size_t nbuckets);

  bool bucketed() const {
    return nbuckets_ != 0;
  }

  // Chains to visit for a full iteration: every bucket, or the single list.
  size_t chain_count() const {
    return bucketed() ? nbuckets_ : 1;
  }
  Inode *chain_head(size_t i) const {
    return bucketed() ? buckets_[i] : head_;
  }

  Inode **find_slot(std::string_view name);
  void attach(Inode **slot, Inode *inode);
  void detach(Inode **slot);
  void build_buckets();
  void shrink_after_erase();
  void flatten_to_list();
  void grow_buckets();
  void merge_buckets();

  mutable std::mutex mu_;
  Inode *head_ = nullptr;
  // Raw calloc/realloc, not a vector: std::allocator cannot grow in place, and
  // realloc lets glibc extend an mmap'd array by remapping pages instead.
  Inode **buckets_ = nullptr;
  size_t nbuckets_ = 0;
  size_t count_ = 0;
};  // class DirChildren

struct DirInode final : public Inode {
  DirChildren children;
  // P23 (P0-9) + P29 (P0-4): Hardlink secondary aliases pointing to a shared
  // FileInode* guarded by leaf `alias_mu` so cross-directory unlink/rename/
  // invalidation never races with concurrent `find_child_node`/`is_dir_empty`.
  mutable std::mutex alias_mu;
  std::unordered_map<std::string, Inode *> alias_children;

  void set_alias_child(std::string_view n, Inode *ino) {
    std::lock_guard<std::mutex> lk(alias_mu);
    alias_children[std::string(n)] = ino;
  }
  void erase_alias_child(std::string_view n, Inode *expected = nullptr) {
    std::lock_guard<std::mutex> lk(alias_mu);
    auto it = alias_children.find(std::string(n));
    if (it != alias_children.end() &&
        (expected == nullptr || it->second == expected)) {
      alias_children.erase(it);
    }
  }
  bool has_alias_child(std::string_view n, Inode *expected) const {
    std::lock_guard<std::mutex> lk(alias_mu);
    auto it = alias_children.find(std::string(n));
    return it != alias_children.end() && it->second == expected;
  }
  bool alias_children_empty() const {
    std::lock_guard<std::mutex> lk(alias_mu);
    return alias_children.empty();
  }
  DirectoryNameCache name_cache;
  // P38-4 + P41-10 (ByteFuse ObserveName negative-cache fence): Initialized to
  // 1 (not 0!) so the very first child mutation in every fresh directory bumps
  // 1 -> 2 and activates `pre_name_epoch != 0` checks cleanly.
  std::atomic<uint64_t> name_mutation_epoch{1};
  std::chrono::steady_clock::time_point kernel_readdir_cache_time = {};
  // Fast-path EOF offset cache for stateless FUSE_NO_OPENDIR_SUPPORT reads.
  std::atomic<int64_t> stateless_eof_off{-1};
  std::atomic<uint64_t> stateless_eof_ms{0};
  // G71-P1-08: True once DirectoryNlinkTracker holds an authoritative baseline
  // (from mkdir or full readdir reconciliation) so getattr() can honor nlink
  // decrements as well as increments.
  std::atomic<bool> nlink_tracker_authoritative{false};

  DirInode(uint64_t file_ino, std::string_view file_name,
           struct timespec file_mtime, uint64_t parent_id, Inode *parent_node)
      : Inode(file_ino, file_name, 0, file_mtime, InodeType::kDir, parent_id,
              parent_node) {}

  bool can_be_invalidated() const override;
  bool is_dir_empty(std::string *child_name = nullptr) const;
  void add_child_node(Inode *inode);
  void add_child_node_directly(Inode *inode);
  Inode *find_child_node(std::string_view name) const;
  void erase_child_node(std::string_view name, const uint64_t noid);

  bool is_kernel_readdir_cache_valid(int64_t timeout) const {
    auto elapsed =
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - kernel_readdir_cache_time)
            .count();
    return elapsed < timeout;
  }

  void update_kernel_readdir_cache_status() {
    kernel_readdir_cache_time = std::chrono::steady_clock::now();
  }

  bool is_children_empty() const {
    return children.empty();
  }
};  // DirInode

struct InodeRef {
  Inode *inode = nullptr;
  std::string inode_path;
  bool acquire_write_path = false;
};

struct ParentRef {
  DirInode *parent = nullptr;
  Inode *inode = nullptr;
  std::string parent_path;
};

struct ParentRef2 {
  ParentRef ref1;
  ParentRef ref2;
  int err = 0;
};

struct DentryView {
  uint64_t parent;
  uint64_t nodeid;
  std::string_view name;
};

inline std::string inode_number_to_string(uint64_t inode) {
  return std::to_string(inode);
}

}  // namespace OssFileSystem

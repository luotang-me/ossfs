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

#include <photon/fs/filesystem.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

// Reserved uid/gid for unresolved names (nobody user).
// Used by backend when username/groupname resolution fails.
constexpr uid_t kReservedUnresolvedUid = 99;
constexpr gid_t kReservedUnresolvedGid = 99;

// Permission bits mask (lower 9 bits: rwxrwxrwx).
constexpr mode_t kPermMask = 0777;

// Test-only mapping table for uid/gid <-> username/groupname.
// Used by FAULT_INJECTION(FI_Hdfs_UserGroup_Mapping) to mock NSS lookups
// in unit tests without requiring real system users/groups.
struct UserGroupMapping {
  std::unordered_map<uid_t, std::string> uid_to_name;
  std::unordered_map<std::string, uid_t> name_to_uid;
  std::unordered_map<gid_t, std::string> gid_to_name;
  std::unordered_map<std::string, gid_t> name_to_gid;
  // gid -> list of usernames in that group (simulates gr_mem)
  std::unordered_map<gid_t, std::vector<std::string>> group_members;
};
extern UserGroupMapping g_test_user_mapping;

// Resolve uid to username string. Returns empty string on failure.
// Uses FI_Hdfs_UserGroup_Mapping for test mocking when enabled.
std::string uid_to_username(uid_t uid);

// Resolve gid to groupname string. Returns empty string on failure.
// Uses FI_Hdfs_UserGroup_Mapping for test mocking when enabled.
std::string gid_to_groupname(gid_t gid);

// Replace reserved unresolved uid/gid with the requesting user's ids.
// Must be applied both when replying to the kernel and before any local
// permission check, so that both see the same owner.
void resolve_unresolved_uid_gid(struct stat *stbuf, uid_t req_uid,
                                gid_t req_gid);

// HDFS permission check. Uses OR check for loose pre-checking.
// Supplementary group membership is checked via getgrgid_r + gr_mem.
int check_hdfs_access(const struct stat *stbuf, int mask, uid_t current_uid,
                      gid_t current_gid);

// P41-10 (ByteFuse AccessMask): Strict POSIX exclusive permission-class check
// (root -> owner -> group -> other) honoring root X_OK on non-executable files
// and reading per-process supplementary groups from /proc/<pid>/status when
// caller_pid > 0.
int check_posix_access(const struct stat *stbuf, int mask, uid_t current_uid,
                       gid_t current_gid, pid_t caller_pid = 0);

// Checks whether caller (primary gid, /proc/<pid>/status supplementary groups,
// or NSS gr_mem fallback) belongs to target_gid.
bool is_caller_in_group(uid_t current_uid, gid_t current_gid, pid_t caller_pid,
                        gid_t target_gid);

// Permission check operation types.
// Covers all operations that VFS default_permissions would check.
// The actual permission enforcement strategy is backend-specific:
// some backends may implement all checks at the store layer,
// while others rely on VFS default_permissions for most operations.
enum class PermOp : int {
  // File content access.
  Open,       // open() - R/W based on flags
  Truncate,   // truncate() - W_OK on file
  Ftruncate,  // ftruncate() - W_OK on file
  // Metadata modification.
  Chmod,      // chmod() - owner or CAP_FOWNER
  Chown,      // chown() - CAP_CHOWN
  Utimensat,  // utimensat() - owner/W_OK/EPERM
  Setxattr,   // setxattr() - owner check
  // Directory operations (parent dir W_OK+X_OK)
  Mkdir,
  Rmdir,
  Mknod,
  Create,  // open(O_CREAT)
  Link,
  Symlink,
  // Removal / rename
  Unlink,
  Rename,
};

struct fuse_bufvec;
struct fuse_buf;
struct fuse_session;

//
// Fuse ensures that no further operations are performed
// on a file handle after it has been released. Implement a
// custom delete function within the release method to facilitate
// better lifecycle management and good performance.
//
// The fuse_release of file handle might be executed before
// the unpin().
//
class IFileHandleFuseLL {
 public:
  virtual int open() = 0;
  virtual int close() = 0;
  virtual void release() = 0;

  virtual int fsync() = 0;
  virtual int fdatasync() = 0;

  virtual ssize_t pread(void *buf, size_t count, off_t offset) = 0;
  virtual ssize_t pwrite(const void *buf, size_t count, off_t offset) = 0;

  virtual ssize_t pin(off_t offset, size_t count, void **buf) = 0;
  virtual void unpin(off_t offset) = 0;

  virtual ssize_t write_buf(struct fuse_bufvec *bufv, off_t offset) = 0;

  virtual int ftruncate(off_t length) = 0;
  virtual int fallocate(off_t offset, off_t length) = 0;

  virtual void *get_inode() = 0;

 protected:
  virtual ~IFileHandleFuseLL() {}
};

class IFileSystemFuseLL {
 public:
  IFileSystemFuseLL() = default;
  virtual ~IFileSystemFuseLL() = default;

  void set_fuse_session(struct fuse_session *fuse_se) {
    fuse_se_ = fuse_se;
  }

  // Idempotently stops all background workers that invoke libfuse notify_*
  // callbacks on fuse_se_ and detaches fuse_se_ before fuse_session_destroy().
  virtual void detach_fuse_session() {
    fuse_se_ = nullptr;
  }

  void set_fuse_expire_only(bool enabled) {
    fuse_expire_only_enabled_ = enabled;
  }

  void set_passthrough_invalidation_callback(
      std::function<void(uint64_t)> cb) {
    std::lock_guard<std::mutex> lk(passthrough_inval_mu_);
    passthrough_inval_cb_ = std::move(cb);
  }

  void notify_passthrough_invalidate(uint64_t nodeid) {
    std::function<void(uint64_t)> cb;
    {
      std::lock_guard<std::mutex> lk(passthrough_inval_mu_);
      cb = passthrough_inval_cb_;
    }
    if (cb) cb(nodeid);
  }

  virtual int lookup(uint64_t parent, std::string_view name, uint64_t *nodeid,
                     struct stat *stbuf) = 0;
  // Optional remaining TTL clamp (in seconds) returned by DirectoryNameCache
  // when the last lookup on this thread answered -ENOENT from CompleteNameSet.
  // Returns < 0.0 when no clamp applies.
  virtual double consume_lookup_negative_ttl_clamp_sec() const { return -1.0; }
  virtual void set_shutdown_requests_drained(bool drained) { (void)drained; }
  virtual int forget(uint64_t nodeid, uint64_t nlookup) = 0;
  virtual int getattr(uint64_t nodeid, struct stat *stbuf) = 0;
  // Extended attribute lookup for FUSE_STATX (libfuse 3.18+ / Linux 6.14+).
  // When dont_sync is true (AT_STATX_DONT_SYNC), returns cached inode attrs
  // without issuing remote RPCs. Sets *has_btime_out = true and populates
  // *btime_out when backend birth time is cached.
  virtual int getattr_statx(uint64_t nodeid, struct stat *stbuf, bool dont_sync,
                            struct timespec *btime_out, bool *has_btime_out) {
    (void)dont_sync;
    if (has_btime_out) *has_btime_out = false;
    if (btime_out) *btime_out = {};
    return getattr(nodeid, stbuf);
  }
  virtual int setattr(uint64_t nodeid, struct stat *stbuf, int to_set,
                      struct fuse_file_info *fi = nullptr, uid_t caller_uid = 0,
                      gid_t caller_gid = 0) = 0;
  virtual int statfs(struct statvfs *stbuf) = 0;
  virtual int rename(uint64_t old_parent, std::string_view old_name,
                     uint64_t new_parent, std::string_view new_name,
                     unsigned int flags) = 0;
  virtual int unlink(uint64_t parent, std::string_view name,
                     uid_t caller_uid = 0, gid_t caller_gid = 0) = 0;

  virtual int open(uint64_t nodeid, int flags, void **fh,
                   bool *keep_page_cache) = 0;
  // P33-16: Pre-dispatch symlink epoch snapshot & validation entry points so
  // `ossfs2_open()` samples the symlink fence BEFORE async worker queueing or
  // path locking.
  virtual uint64_t snapshot_symlink_node_epoch(uint64_t nodeid) const {
    (void)nodeid;
    return 0;
  }
  virtual uint64_t snapshot_symlink_global_epoch() const { return 0; }
  virtual int open_with_symlink_epoch(uint64_t nodeid, int flags, void **fh,
                                      bool *keep_page_cache,
                                      uint64_t entry_node_sym_epoch,
                                      uint64_t entry_global_sym_epoch) {
    (void)entry_node_sym_epoch;
    (void)entry_global_sym_epoch;
    return open(nodeid, flags, fh, keep_page_cache);
  }
  virtual int creat(uint64_t parent, std::string_view name, int flags,
                    mode_t mode, uid_t uid, gid_t gid, mode_t umask,
                    uint64_t *nodeid, struct stat *stbuf, void **fh) = 0;
  // Anonymous unlinked temporary file (O_TMPFILE, libfuse 3.18+).
  virtual int tmpfile(uint64_t parent, int flags, mode_t mode, uid_t uid,
                      gid_t gid, mode_t umask, uint64_t *nodeid,
                      struct stat *stbuf, void **fh) {
    (void)parent;
    (void)flags;
    (void)mode;
    (void)uid;
    (void)gid;
    (void)umask;
    (void)nodeid;
    (void)stbuf;
    (void)fh;
    return -ENOSYS;
  }
  // Sparse file seek (SEEK_DATA / SEEK_HOLE).
  virtual off_t lseek(uint64_t nodeid, void *fh, off_t off, int whence) {
    (void)nodeid;
    (void)fh;
    (void)off;
    (void)whence;
    return -ENOSYS;
  }
  virtual ssize_t read(uint64_t nodeid, void *fh, size_t size, off_t off,
                       std::function<void(void *buf, size_t size)> read_cb) = 0;
  // Optional zero-copy direct-into-caller-buffer read (used under FUSE_IO_URING
  // to read directly into libfuse's pinned ring_ent->op_payload, avoiding both
  // data_buffers_ allocation and memcpy in send_reply_uring()).
  virtual ssize_t read_into(uint64_t nodeid, void *fh, char *dst_buf,
                            size_t size, off_t off) {
    (void)nodeid;
    (void)fh;
    (void)dst_buf;
    (void)size;
    (void)off;
    return -ENOSYS;
  }
  // Optional zero-copy splice read fast path (FUSE_BUF_IS_FD): returns >= 0
  // byte length and caller-owned O_CLOEXEC *fd_out on local cache hit, or < 0.
  virtual ssize_t try_get_read_cache_fd(uint64_t nodeid, void *fh, size_t size,
                                        off_t off, int *fd_out,
                                        off_t *fd_off_out) {
    (void)nodeid;
    (void)fh;
    (void)size;
    (void)off;
    (void)fd_out;
    (void)fd_off_out;
    return -ENOSYS;
  }
  // Optional Linux 6.9+ FUSE_PASSTHROUGH backing-FD handoff on read-only open:
  // returns 0 with caller-owned O_CLOEXEC *fd_out and immutable *version_out
  // when the entire file is locally cached, or < 0 on miss / unsupported.
  virtual int try_open_passthrough_backing_fd(uint64_t nodeid, void *fh,
                                              int *fd_out,
                                              std::string *version_out) {
    (void)nodeid;
    (void)fh;
    (void)fd_out;
    (void)version_out;
    return -ENOSYS;
  }
  // Optional Linux 6.9+ write-path FUSE_PASSTHROUGH backing-FD handoff on
  // newly created/truncated staging write handles: returns 0 with a dup'd R/W
  // O_CLOEXEC staging *fd_out and unique *version_out, or < 0 if ineligible.
  virtual int try_open_write_passthrough_backing_fd(uint64_t nodeid, void *fh,
                                                    int flags, int *fd_out,
                                                    std::string *version_out) {
    (void)nodeid;
    (void)fh;
    (void)flags;
    (void)fd_out;
    (void)version_out;
    return -ENOSYS;
  }
  virtual void disable_write_passthrough(uint64_t nodeid, void *fh) {
    (void)nodeid;
    (void)fh;
  }
  // P1-3 / M2: Trigger asynchronous FUSE_NOTIFY_STORE injection AFTER open
  // finishes passthrough / direct_io negotiation so we never waste 256 KiB
  // page-cache writes on passthrough or direct_io handles.
  virtual void maybe_notify_store_on_open(uint64_t nodeid, int flags) {
    (void)nodeid;
    (void)flags;
  }
  virtual ssize_t write(uint64_t nodeid, void *fh, const char *buf, size_t size,
                        off_t off) = 0;
  virtual ssize_t write_buf(uint64_t nodeid, void *fh, struct fuse_bufvec *bufv,
                            off_t off) = 0;
  // P34-5 + P61 (N-P1-21): True when write_with_kill_priv() already clears
  // SUID/SGID/security.capability internally (avoiding double kill_priv).
  virtual bool handles_write_kill_priv() const { return false; }
  virtual ssize_t write_with_kill_priv(uint64_t nodeid, void *fh,
                                       const char *buf, size_t size, off_t off,
                                       bool kill_priv) {
    (void)kill_priv;
    return write(nodeid, fh, buf, size, off);
  }
  virtual ssize_t write_buf_with_kill_priv(uint64_t nodeid, void *fh,
                                           struct fuse_bufvec *bufv, off_t off,
                                           bool kill_priv) {
    (void)kill_priv;
    return write_buf(nodeid, fh, bufv, off);
  }
  virtual int fsync(uint64_t nodeid, void *fh, bool datasync) = 0;
  virtual int flush(uint64_t nodeid, void *fh) = 0;
  virtual int release(uint64_t nodeid, void *fh) = 0;

  virtual int opendir(uint64_t nodeid, struct fuse_file_info *fi) = 0;
  virtual int readdir(uint64_t nodeid, off_t off, void *dh,
                      int (*filler)(void *ctx, uint64_t nodeid,
                                    const char *name, const struct stat *stbuf,
                                    off_t off),
                      void *filler_ctx, int (*is_interrupted)(void *ctx),
                      bool readdirplus, void *interrupted_ctx) = 0;
  virtual int releasedir(uint64_t nodeid, void *dh) = 0;
  virtual int mkdir(uint64_t parent, std::string_view name, mode_t mode,
                    uid_t uid, gid_t gid, mode_t umask, uint64_t *nodeid,
                    struct stat *stbuf) = 0;
  virtual int rmdir(uint64_t parent, std::string_view name) = 0;

  virtual int symlink(uint64_t parent, std::string_view name,
                      std::string_view link, uid_t uid, gid_t gid,
                      uint64_t *nodeid, struct stat *stbuf) = 0;
  virtual ssize_t readlink(uint64_t nodeid, char *buf, size_t size) = 0;

  // TODO: Mark functions below as pure virtual.
  virtual int mknod(uint64_t parent, std::string_view name, mode_t mode,
                    uid_t uid, gid_t gid, uint64_t *nodeid,
                    struct stat *stbuf, dev_t rdev = 0) {
    (void)parent;
    (void)name;
    (void)mode;
    (void)uid;
    (void)gid;
    (void)nodeid;
    (void)stbuf;
    (void)rdev;
    return -ENOSYS;
  }

  virtual int link(uint64_t ino, uint64_t newparent, std::string_view newname,
                   uint64_t *nodeid, struct stat *stbuf) {
    (void)ino;
    (void)newparent;
    (void)newname;
    (void)nodeid;
    (void)stbuf;
    return -ENOSYS;
  }

  virtual int access(uint64_t nodeid, int mask, uid_t caller_uid,
                     gid_t caller_gid) {
    return -ENOSYS;
  }

  virtual int fallocate(uint64_t nodeid, off_t offset, off_t length, void *fh) {
    return -ENOSYS;
  }

  // P21 (P1-7): Mode-aware fallocate supporting FALLOC_FL_KEEP_SIZE,
  // FALLOC_FL_PUNCH_HOLE, and FALLOC_FL_ZERO_RANGE in random-write mode.
  virtual int fallocate_mode(uint64_t nodeid, int mode, off_t offset,
                             off_t length, void *fh) {
    if (mode != 0) return -EOPNOTSUPP;
    return fallocate(nodeid, offset, length, fh);
  }

  virtual int flock(uint64_t nodeid, void *fh, int op, uint64_t lock_owner) {
    return -ENOSYS;
  }

  // P60 (N-P0-21): Route POSIX fcntl byte-range locks (GETLK/SETLK/SETLKW)
  // through the filesystem so distributed backends (e.g. OssHdfsStore) handle
  // locks remotely while OSS/CloudDrive fall back to PosixLockManager.
  virtual int getlk(uint64_t nodeid, void *fh, struct flock *lock,
                    uint64_t lock_owner) {
    (void)nodeid;
    (void)fh;
    (void)lock;
    (void)lock_owner;
    return -ENOSYS;
  }
  virtual int setlk(uint64_t nodeid, void *fh, const struct flock *lock,
                    bool sleep, uint64_t lock_owner) {
    (void)nodeid;
    (void)fh;
    (void)lock;
    (void)sleep;
    (void)lock_owner;
    return -ENOSYS;
  }

  virtual int setxattr(uint64_t nodeid, const char *name, const char *value,
                       size_t size, int flags) {
    return -ENOSYS;
  }
  virtual int getxattr(uint64_t nodeid, const char *name, char *value,
                       size_t size) {
    return -ENOSYS;
  }
  virtual int listxattr(uint64_t nodeid, char *list, size_t size) {
    return -ENOSYS;
  }
  virtual int removexattr(uint64_t nodeid, const char *name) {
    return -ENOSYS;
  }

  virtual ssize_t copy_file_range(uint64_t nodeid_in, off_t off_in, void *fh_in,
                                  uint64_t nodeid_out, off_t off_out,
                                  void *fh_out, size_t len, int flags) {
    (void)nodeid_in;
    (void)off_in;
    (void)fh_in;
    (void)nodeid_out;
    (void)off_out;
    (void)fh_out;
    (void)len;
    (void)flags;
    return -EOPNOTSUPP;
  }

  struct fuse_session *fuse_se_ = nullptr;
  bool fuse_expire_only_enabled_ = false;
  std::mutex passthrough_inval_mu_;
  std::function<void(uint64_t)> passthrough_inval_cb_;
};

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

#include "common/control_error.h"
#include "fs/vduse_bridge.h"
#include "fs/hidden_namespace.h"
#include "fs/mmap_node_table.h"
#include "fs/premount_guard.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/fuse.h>
#include <photon/io/fd-events.h>
#include <photon/photon.h>
#include <photon/thread/thread11.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>

#include "common/access_log.h"
#include "common/async_path_lock.h"
#include "common/fsx_ioctl.h"
#include "common/fuse.h"
#include "common/logger.h"
#include "common/mountpoint_qos.h"
#include "common/op_amplification.h"
#include "common/posix_lock_manager.h"
#include "fs/dir.h"
#include "metric/metrics_server.h"

namespace OssFileSystem {

namespace {

#ifndef FS_IOC_GETFLAGS
#define FS_IOC_GETFLAGS _IOR('f', 1, long)
#endif
#ifndef FS_IOC_GETVERSION
#define FS_IOC_GETVERSION _IOR('v', 1, long)
#endif
#ifndef FS_IOC32_GETFLAGS
#define FS_IOC32_GETFLAGS _IOR('f', 1, int)
#endif
#ifndef FS_IOC32_GETVERSION
#define FS_IOC32_GETVERSION _IOR('v', 1, int)
#endif
#ifndef FOPEN_CACHE_DIR
#define FOPEN_CACHE_DIR (1u << 3)
#endif

// P47-10: Safe read-only FUSE_IOCTL whitelist (FS_IOC_GETFLAGS and
// FS_IOC_GETVERSION in 64-bit & 32-bit compat forms). Rejects unknown or
// mutating ioctls with -ENOTTY (never -ENOSYS, which disables kernel ioctl).
int handle_fuse_ioctl_cmd(uint32_t cmd, uint32_t flags, uint32_t out_size,
                          void *out_payload, size_t out_cap, size_t *out_len) {
  if (out_len) *out_len = 0;
  if ((flags & FUSE_IOCTL_UNRESTRICTED) != 0) {
    return -ENOTTY;
  }
  const bool is_getflags =
      (cmd == static_cast<uint32_t>(FS_IOC_GETFLAGS)) ||
      (cmd == static_cast<uint32_t>(FS_IOC32_GETFLAGS));
  const bool is_getversion =
      (cmd == static_cast<uint32_t>(FS_IOC_GETVERSION)) ||
      (cmd == static_cast<uint32_t>(FS_IOC32_GETVERSION));
  if (!is_getflags && !is_getversion) {
    return -ENOTTY;
  }
  if (out_size < sizeof(uint32_t)) {
    return -EINVAL;
  }
  const size_t reply_sz = std::min<size_t>(out_size, sizeof(unsigned long));
  if (!out_payload || out_cap < sizeof(struct fuse_ioctl_out) + reply_sz) {
    return -ERANGE;
  }
  struct fuse_ioctl_out ioo {};
  ioo.result = 0;
  unsigned long zero_val = 0;
  std::memcpy(out_payload, &ioo, sizeof(ioo));
  std::memcpy(static_cast<uint8_t *>(out_payload) + sizeof(ioo), &zero_val,
              reply_sz);
  if (out_len) *out_len = sizeof(ioo) + reply_sz;
  return 0;
}

bool is_oplog_mutating_opcode(uint32_t opcode) {
  return opcode == FUSE_UNLINK || opcode == FUSE_RMDIR ||
         opcode == FUSE_RENAME || opcode == FUSE_RENAME2 ||
         opcode == FUSE_CREATE || opcode == FUSE_MKDIR ||
         opcode == FUSE_SYMLINK || opcode == FUSE_MKNOD ||
         opcode == FUSE_LINK;
}

void fill_fuse_attr(const struct stat &st, struct fuse_attr *a) {
  std::memset(a, 0, sizeof(*a));
  a->ino = st.st_ino;
  a->size = static_cast<uint64_t>(st.st_size);
  a->blocks = static_cast<uint64_t>(st.st_blocks);
  a->atime = static_cast<uint64_t>(st.st_atim.tv_sec);
  a->atimensec = static_cast<uint32_t>(st.st_atim.tv_nsec);
  a->mtime = static_cast<uint64_t>(st.st_mtim.tv_sec);
  a->mtimensec = static_cast<uint32_t>(st.st_mtim.tv_nsec);
  a->ctime = static_cast<uint64_t>(st.st_ctim.tv_sec);
  a->ctimensec = static_cast<uint32_t>(st.st_ctim.tv_nsec);
  a->mode = st.st_mode;
  a->nlink = static_cast<uint32_t>(st.st_nlink);
  a->uid = st.st_uid;
  a->gid = st.st_gid;
  a->rdev = static_cast<uint32_t>(st.st_rdev);
  a->blksize = static_cast<uint32_t>(st.st_blksize > 0 ? st.st_blksize : 4096);
}

void fill_fuse_entry_out(uint64_t nodeid, const struct stat &st,
                         struct fuse_entry_out *eo, uint64_t entry_valid = 1,
                         uint64_t attr_valid = 1) {
  std::memset(eo, 0, sizeof(*eo));
  eo->nodeid = nodeid;
  // P73 (G71-P0-22): Linux FUSE requires `generation` to remain strictly
  // immutable for the lifetime of a nodeid (mutable ctime triggers kernel
  // fuse_iget -> fuse_make_bad -> -EIO/-ESTALE). Monotonic nodeids are never
  // recycled, so use fixed immutable 1ULL for live nodeids (0 for negative).
  eo->generation = (nodeid != 0) ? 1ULL : 0ULL;
  eo->entry_valid = entry_valid;
  eo->attr_valid = attr_valid;
  fill_fuse_attr(st, &eo->attr);
}

std::string_view extract_cstr(const void *p, size_t len) {
  const char *s = static_cast<const char *>(p);
  size_t n = 0;
  while (n < len && s[n] != '\0') ++n;
  return std::string_view(s, n);
}

struct ReaddirPackCtx {
  uint8_t *buf = nullptr;
  size_t cap = 0;
  size_t pos = 0;
  bool plus = false;
  uint64_t entry_valid = 1;
  uint64_t attr_valid = 1;
  const PreMountGuardFs *pmg = nullptr;
  off_t last_off = 0;
  bool has_entries = false;
  std::vector<uint64_t> plus_nodeids;
};

int virtio_readdir_filler(void *ctx_ptr, uint64_t nodeid, const char *name,
                          const struct stat *stbuf, off_t off) {
  auto *ctx = static_cast<ReaddirPackCtx *>(ctx_ptr);
  size_t namelen = std::strlen(name);
  const uint64_t wire_nodeid =
      (ctx->pmg && nodeid > PreMountGuardFs::kRootNodeId)
          ? ctx->pmg->translate_out_nodeid(nodeid)
          : nodeid;
  struct stat wire_st {};
  const struct stat *eff_st = stbuf;
  if (stbuf && ctx->pmg && stbuf->st_ino > PreMountGuardFs::kRootNodeId) {
    wire_st = *stbuf;
    wire_st.st_ino = ctx->pmg->translate_out_nodeid(stbuf->st_ino);
    eff_st = &wire_st;
  }
  if (!ctx->plus) {
    size_t ent_size = FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET + namelen);
    if (ctx->pos + ent_size > ctx->cap) return -ENOSPC;
    auto *de = reinterpret_cast<struct fuse_dirent *>(ctx->buf + ctx->pos);
    std::memset(de, 0, ent_size);
    de->ino = eff_st ? eff_st->st_ino : wire_nodeid;
    de->off = static_cast<uint64_t>(off);
    de->namelen = static_cast<uint32_t>(namelen);
    de->type = eff_st ? ((eff_st->st_mode & S_IFMT) >> 12) : 0;
    std::memcpy(de->name, name, namelen);
    ctx->pos += ent_size;
    ctx->last_off = off;
    ctx->has_entries = true;
    return 0;
  }
  size_t ent_size = FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET_DIRENTPLUS + namelen);
  if (ctx->pos + ent_size > ctx->cap) return -ENOSPC;
  auto *dp = reinterpret_cast<struct fuse_direntplus *>(ctx->buf + ctx->pos);
  std::memset(dp, 0, ent_size);
  if (eff_st) {
    const uint64_t ev = (wire_nodeid == 0) ? 0 : ctx->entry_valid;
    const uint64_t av = (wire_nodeid == 0) ? 0 : ctx->attr_valid;
    fill_fuse_entry_out(wire_nodeid, *eff_st, &dp->entry_out, ev, av);
  }
  dp->dirent.ino = eff_st ? eff_st->st_ino : wire_nodeid;
  dp->dirent.off = static_cast<uint64_t>(off);
  dp->dirent.namelen = static_cast<uint32_t>(namelen);
  dp->dirent.type = eff_st ? ((eff_st->st_mode & S_IFMT) >> 12) : 0;
  std::memcpy(dp->dirent.name, name, namelen);
  ctx->pos += ent_size;
  ctx->last_off = off;
  ctx->has_entries = true;
  if (nodeid > 0 && name != nullptr &&
      !(name[0] == '.' &&
        (name[1] == '\0' || (name[1] == '.' && name[2] == '\0')))) {
    // Store BACKEND nodeid so rollback forget() releases the real inode ref.
    ctx->plus_nodeids.push_back(nodeid);
  }
  return 0;
}

int never_interrupted(void *) { return 0; }

TrackedFuseOp fuse_opcode_to_tracked(uint32_t opcode) {
  switch (opcode) {
    case FUSE_LOOKUP:
      return TrackedFuseOp::kLookup;
    case FUSE_GETATTR:
      return TrackedFuseOp::kGetattr;
    case FUSE_SETATTR:
      return TrackedFuseOp::kSetattr;
    case FUSE_OPEN:
      return TrackedFuseOp::kOpen;
    case FUSE_READ:
      return TrackedFuseOp::kRead;
    case FUSE_WRITE:
      return TrackedFuseOp::kWrite;
    case FUSE_FLUSH:
      return TrackedFuseOp::kFlush;
    case FUSE_RELEASE:
      return TrackedFuseOp::kRelease;
    case FUSE_FSYNC:
      return TrackedFuseOp::kFsync;
    case FUSE_CREATE:
      return TrackedFuseOp::kCreate;
    case FUSE_MKDIR:
      return TrackedFuseOp::kMkdir;
    case FUSE_UNLINK:
      return TrackedFuseOp::kUnlink;
    case FUSE_RMDIR:
      return TrackedFuseOp::kRmdir;
    case FUSE_RENAME:
    case FUSE_RENAME2:
      return TrackedFuseOp::kRename;
    case FUSE_READDIR:
    case FUSE_READDIRPLUS:
      return TrackedFuseOp::kReaddir;
    case FUSE_STATFS:
      return TrackedFuseOp::kStatfs;
    default:
      return (opcode == 52u) ? TrackedFuseOp::kStatx : TrackedFuseOp::kUnknown;
  }
}

class VirtioAccessLogGuard {
 public:
  VirtioAccessLogGuard(uint32_t opcode, uint64_t nodeid, uint64_t req_bytes)
      : active_(FuseAccessLog::global().is_active()),
        op_(active_ ? fuse_opcode_to_tracked(opcode) : TrackedFuseOp::kUnknown),
        nodeid_(nodeid),
        bytes_(req_bytes),
        t0_(active_ ? std::chrono::steady_clock::now()
                    : std::chrono::steady_clock::time_point{}) {}

  void finish(int rc, uint64_t resp_bytes, bool skip = false) {
    if (!active_ || committed_ || skip) return;
    committed_ = true;
    uint64_t us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - t0_)
            .count());
    FuseAccessLog::global().record(op_, nodeid_,
                                   resp_bytes > 0 ? resp_bytes : bytes_, us,
                                   rc);
  }

  ~VirtioAccessLogGuard() { finish(0, 0, true); }

 private:
  bool active_ = false;
  bool committed_ = false;
  TrackedFuseOp op_ = TrackedFuseOp::kUnknown;
  uint64_t nodeid_ = 0;
  uint64_t bytes_ = 0;
  std::chrono::steady_clock::time_point t0_{};
};

// Linux 6.14+ FUSE 7.39 FUSE_STATX wire ABI (defined locally so older
// userspace <linux/fuse.h> headers compile identically without conflicts).
constexpr uint32_t kFuseOpSyncfs = 50;
constexpr uint32_t kFuseOpTmpfile = 51;
constexpr uint32_t kFuseOpStatx = 52;
constexpr uint32_t kStatxDontSync = 0x4000u;
constexpr uint32_t kStatxBasicStats = 0x000007ffu;
constexpr uint32_t kStatxBtime = 0x00000800u;
constexpr uint32_t kFuseWriteKillPriv = (1u << 2);
constexpr uint32_t kFattrCtime = (1u << 10);
constexpr uint32_t kFattrKillSuidgid = (1u << 11);

void maybe_kill_priv_on_write(IFileSystemFuseLL *fs,
                              const virtiofs::FuseInHeader &in_hdr,
                              uint32_t write_flags) {
  if (!fs || (write_flags & kFuseWriteKillPriv) == 0) return;
  struct stat st {};
  if (fs->getattr(in_hdr.nodeid, &st) != 0) return;
  if (!S_ISREG(st.st_mode)) return;
  mode_t kill_bits = S_ISUID;
  if ((st.st_mode & S_ISGID) && (st.st_mode & S_IXGRP)) {
    kill_bits |= S_ISGID;
  }
  if ((st.st_mode & kill_bits) != 0) {
    st.st_mode &= ~kill_bits;
    (void)fs->setattr(in_hdr.nodeid, &st,
                      FUSE_SET_ATTR_MODE | FUSE_SET_ATTR_KILL_SUIDGID, nullptr,
                      in_hdr.uid, in_hdr.gid);
  }
  // P17 (P0-4) + P42-7: Clear `security.capability` best-effort under
  // KILLPRIV_V2, skipping the synchronous removexattr() RPC on OssFs mounts
  // that have never observed a `security.capability` xattr.
  if (auto *oss_fs = dynamic_cast<OssFs *>(fs)) {
    if (!oss_fs->mount_saw_security_capability_xattr()) return;
  }
  (void)fs->removexattr(in_hdr.nodeid, "security.capability");
}

void fuse_lock_to_flock(const struct fuse_file_lock &flk, struct flock *out) {
  std::memset(out, 0, sizeof(*out));
  out->l_type = static_cast<short>(flk.type);
  out->l_whence = SEEK_SET;
  out->l_start = static_cast<off_t>(flk.start);
  if (flk.end >= 0x7fffffffffffffffULL || flk.end < flk.start) {
    out->l_len = 0;
  } else {
    out->l_len = static_cast<off_t>(flk.end - flk.start + 1ULL);
  }
  out->l_pid = static_cast<pid_t>(flk.pid);
}

void flock_to_fuse_lock(const struct flock &fl, struct fuse_file_lock *out) {
  std::memset(out, 0, sizeof(*out));
  out->type = static_cast<uint32_t>(fl.l_type);
  out->start = static_cast<uint64_t>(fl.l_start >= 0 ? fl.l_start : 0);
  if (fl.l_len == 0) {
    out->end = 0x7fffffffffffffffULL;
  } else {
    out->end = out->start + static_cast<uint64_t>(fl.l_len) - 1ULL;
  }
  out->pid = static_cast<uint32_t>(fl.l_pid);
}

struct VirtioFuseSxTime {
  int64_t tv_sec = 0;
  uint32_t tv_nsec = 0;
  int32_t reserved = 0;
};
static_assert(sizeof(VirtioFuseSxTime) == 16, "VirtioFuseSxTime must be 16B");

struct VirtioFuseStatx {
  uint32_t mask = 0;
  uint32_t blksize = 0;
  uint64_t attributes = 0;
  uint32_t nlink = 0;
  uint32_t uid = 0;
  uint32_t gid = 0;
  uint16_t mode = 0;
  uint16_t spare0[1] = {};
  uint64_t ino = 0;
  uint64_t size = 0;
  uint64_t blocks = 0;
  uint64_t attributes_mask = 0;
  VirtioFuseSxTime atime;
  VirtioFuseSxTime btime;
  VirtioFuseSxTime ctime;
  VirtioFuseSxTime mtime;
  uint32_t rdev_major = 0;
  uint32_t rdev_minor = 0;
  uint32_t dev_major = 0;
  uint32_t dev_minor = 0;
  uint64_t spare2[14] = {};
};
static_assert(sizeof(VirtioFuseStatx) == 256, "VirtioFuseStatx must be 256B");

struct VirtioFuseStatxIn {
  uint32_t getattr_flags = 0;
  uint32_t reserved = 0;
  uint64_t fh = 0;
  uint32_t sx_flags = 0;
  uint32_t sx_mask = 0;
};
static_assert(sizeof(VirtioFuseStatxIn) == 24, "VirtioFuseStatxIn must be 24B");

struct VirtioFuseStatxOut {
  uint64_t attr_valid = 0;
  uint32_t attr_valid_nsec = 0;
  uint32_t flags = 0;
  uint64_t spare[2] = {};
  VirtioFuseStatx stat;
};
static_assert(sizeof(VirtioFuseStatxOut) == 288,
              "VirtioFuseStatxOut must be 288B");

size_t read_bytes_from_iovs(const struct iovec *iov, int iovcnt, size_t skip,
                            void *dst, size_t len) {
  uint8_t *out = static_cast<uint8_t *>(dst);
  size_t got = 0;
  size_t rem_skip = skip;
  for (int i = 0; i < iovcnt && got < len; ++i) {
    if (rem_skip >= iov[i].iov_len) {
      rem_skip -= iov[i].iov_len;
      continue;
    }
    size_t avail = iov[i].iov_len - rem_skip;
    size_t take = std::min(avail, len - got);
    std::memcpy(out + got,
                static_cast<const uint8_t *>(iov[i].iov_base) + rem_skip, take);
    got += take;
    rem_skip = 0;
  }
  return got;
}

size_t write_bytes_to_iovs(const struct iovec *iov, int iovcnt, const void *src,
                           size_t len, int *idx_io, size_t *off_io) {
  const uint8_t *in = static_cast<const uint8_t *>(src);
  size_t pos = 0;
  int idx = idx_io ? *idx_io : 0;
  size_t off = off_io ? *off_io : 0;
  while (pos < len && idx < iovcnt) {
    size_t avail = iov[idx].iov_len - off;
    size_t take = std::min(avail, len - pos);
    if (take > 0) {
      std::memcpy(static_cast<uint8_t *>(iov[idx].iov_base) + off, in + pos,
                  take);
      off += take;
      pos += take;
    }
    if (off == iov[idx].iov_len) {
      idx++;
      off = 0;
    }
  }
  if (idx_io) *idx_io = idx;
  if (off_io) *off_io = off;
  return pos;
}

std::string hex_encode_str(std::string_view s) {
  if (s.empty()) return "-";
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(s.size() * 2);
  for (unsigned char c : s) {
    out.push_back(kHex[(c >> 4) & 0x0F]);
    out.push_back(kHex[c & 0x0F]);
  }
  return out;
}

bool hex_decode_str(std::string_view hex, std::string *out) {
  if (!out) return false;
  if (hex == "-") {
    out->clear();
    return true;
  }
  if ((hex.size() & 1u) != 0) return false;
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::string decoded;
  decoded.reserve(hex.size() / 2);
  for (size_t i = 0; i < hex.size(); i += 2) {
    int hi = nib(hex[i]);
    int lo = nib(hex[i + 1]);
    if (hi < 0 || lo < 0) return false;
    decoded.push_back(static_cast<char>((hi << 4) | lo));
  }
  *out = std::move(decoded);
  return true;
}

}  // namespace

OssFsVirtioBridge::OssFsVirtioBridge(IFileSystemFuseLL *fs)
    : fs_(fs), oss_fs_(dynamic_cast<OssFs *>(fs)) {
  if (oss_fs_) {
    const auto &opts = oss_fs_->get_options();
    entry_timeout_sec_.store(opts.attr_timeout, std::memory_order_release);
    attr_timeout_sec_.store(opts.attr_timeout, std::memory_order_release);
    negative_timeout_sec_.store(opts.oss_negative_cache_timeout,
                                std::memory_order_release);
  }
}

OssFsVirtioBridge::~OssFsVirtioBridge() { stop(); }

uint64_t OssFsVirtioBridge::track_file_open(uint64_t nodeid, int flags,
                                            void *live_ptr) {
  uint64_t ext_fh = reinterpret_cast<uint64_t>(live_ptr);
  std::unique_lock<std::shared_mutex> lk(handles_mu_);
  if (remapping_active_.load(std::memory_order_acquire) &&
      (ext_fh == 0 || live_files_.count(ext_fh) > 0)) {
    do {
      ext_fh = next_synth_fh_.fetch_add(1, std::memory_order_relaxed);
    } while (ext_fh == 0 || live_files_.count(ext_fh) > 0);
  }
  live_files_[ext_fh] = TrackedFileHandle{nodeid, flags, live_ptr, false};
  return ext_fh;
}

bool OssFsVirtioBridge::resolve_file_fh(uint64_t ext_fh, void **out_ptr,
                                        bool *is_dead) const {
  if (!remapping_active_.load(std::memory_order_acquire)) {
    *out_ptr = reinterpret_cast<void *>(ext_fh);
    *is_dead = false;
    return true;
  }
  if (ext_fh == 0) {
    *out_ptr = nullptr;
    *is_dead = false;
    return true;
  }
  std::shared_lock<std::shared_mutex> lk(handles_mu_);
  auto it = live_files_.find(ext_fh);
  if (it == live_files_.end() || it->second.dead) {
    *out_ptr = nullptr;
    *is_dead = true;
    return false;
  }
  *out_ptr = it->second.live_ptr;
  *is_dead = false;
  return true;
}

bool OssFsVirtioBridge::take_file_release(uint64_t ext_fh, void **out_ptr,
                                          bool *is_dead) {
  std::unique_lock<std::shared_mutex> lk(handles_mu_);
  auto it = live_files_.find(ext_fh);
  if (it != live_files_.end()) {
    const bool dead = it->second.dead;
    void *ptr = it->second.live_ptr;
    live_files_.erase(it);
    *out_ptr = dead ? nullptr : ptr;
    *is_dead = dead;
    return !dead;
  }
  if (remapping_active_.load(std::memory_order_acquire) && ext_fh != 0) {
    *out_ptr = nullptr;
    *is_dead = true;
    return false;
  }
  *out_ptr = reinterpret_cast<void *>(ext_fh);
  *is_dead = false;
  return true;
}

uint64_t OssFsVirtioBridge::track_dir_open(uint64_t nodeid, void *live_ptr) {
  uint64_t ext_fh = reinterpret_cast<uint64_t>(live_ptr);
  std::unique_lock<std::shared_mutex> lk(handles_mu_);
  if (remapping_active_.load(std::memory_order_acquire) &&
      (ext_fh == 0 || live_dirs_.count(ext_fh) > 0)) {
    do {
      ext_fh = next_synth_fh_.fetch_add(1, std::memory_order_relaxed);
    } while (ext_fh == 0 || live_dirs_.count(ext_fh) > 0);
  }
  live_dirs_[ext_fh] = TrackedDirHandle{nodeid, live_ptr, false};
  return ext_fh;
}

bool OssFsVirtioBridge::resolve_dir_fh(uint64_t ext_fh, void **out_ptr,
                                       bool *is_dead) const {
  if (!remapping_active_.load(std::memory_order_acquire)) {
    *out_ptr = reinterpret_cast<void *>(ext_fh);
    *is_dead = false;
    return true;
  }
  if (ext_fh == 0) {
    *out_ptr = nullptr;
    *is_dead = false;
    return true;
  }
  std::shared_lock<std::shared_mutex> lk(handles_mu_);
  auto it = live_dirs_.find(ext_fh);
  if (it == live_dirs_.end() || it->second.dead) {
    *out_ptr = nullptr;
    *is_dead = true;
    return false;
  }
  *out_ptr = it->second.live_ptr;
  *is_dead = false;
  return true;
}

void OssFsVirtioBridge::update_dir_cursor(uint64_t ext_fh, off_t cursor_off) {
  std::unique_lock<std::shared_mutex> lk(handles_mu_);
  auto it = live_dirs_.find(ext_fh);
  if (it != live_dirs_.end() && !it->second.dead) {
    it->second.last_readdir_offset = cursor_off;
  }
}

off_t OssFsVirtioBridge::get_dir_cursor(uint64_t ext_fh) const {
  std::shared_lock<std::shared_mutex> lk(handles_mu_);
  auto it = live_dirs_.find(ext_fh);
  return (it != live_dirs_.end()) ? it->second.last_readdir_offset : 0;
}

bool OssFsVirtioBridge::take_dir_release(uint64_t ext_fh, void **out_ptr,
                                         bool *is_dead) {
  std::unique_lock<std::shared_mutex> lk(handles_mu_);
  auto it = live_dirs_.find(ext_fh);
  if (it != live_dirs_.end()) {
    const bool dead = it->second.dead;
    void *ptr = it->second.live_ptr;
    live_dirs_.erase(it);
    *out_ptr = dead ? nullptr : ptr;
    *is_dead = dead;
    return !dead;
  }
  if (remapping_active_.load(std::memory_order_acquire) && ext_fh != 0) {
    *out_ptr = nullptr;
    *is_dead = true;
    return false;
  }
  *out_ptr = reinterpret_cast<void *>(ext_fh);
  *is_dead = false;
  return true;
}

size_t OssFsVirtioBridge::tracked_file_handle_count() const {
  std::shared_lock<std::shared_mutex> lk(handles_mu_);
  return live_files_.size();
}

size_t OssFsVirtioBridge::tracked_dir_handle_count() const {
  std::shared_lock<std::shared_mutex> lk(handles_mu_);
  return live_dirs_.size();
}

bool OssFsVirtioBridge::save_handles_state(const std::string &path) const {
  if (path.empty()) return false;
  std::ostringstream oss;
  oss << "VDFH1\n";
  {
    std::shared_lock<std::shared_mutex> lk(handles_mu_);
    for (const auto &kv : live_files_) {
      oss << "F " << kv.first << ' ' << kv.second.nodeid << ' '
          << kv.second.flags << ' ' << (kv.second.dead ? 1 : 0) << '\n';
    }
    for (const auto &kv : live_dirs_) {
      oss << "D " << kv.first << ' ' << kv.second.nodeid << ' '
          << (kv.second.dead ? 1 : 0) << '\n';
    }
  }
  const std::string data = oss.str();
  static std::atomic<uint64_t> tmp_seq{0};
  const std::string tmp =
      path + ".tmp." + std::to_string(::getpid()) + "." +
      std::to_string(tmp_seq.fetch_add(1, std::memory_order_relaxed));
  // P73 (G71-P0-21): O_EXCL | O_NOFOLLOW + fstat(S_ISREG) blocks /tmp symlink
  // clobber attacks on handle state checkpoints.
  int fd = ::open(tmp.c_str(),
                  O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0) return false;
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    ::close(fd);
    ::unlink(tmp.c_str());
    return false;
  }
  (void)::fchmod(fd, 0600);
  size_t off = 0;
  while (off < data.size()) {
    ssize_t wn = ::write(fd, data.data() + off, data.size() - off);
    if (wn < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      ::unlink(tmp.c_str());
      return false;
    }
    off += static_cast<size_t>(wn);
  }
  if (::fsync(fd) != 0) {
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

size_t OssFsVirtioBridge::restore_handles_state(const std::string &path,
                                                size_t *tombstoned_out,
                                                bool enable_strict_guard) {
  if (tombstoned_out) *tombstoned_out = 0;
  if (enable_strict_guard) {
    remapping_active_.store(true, std::memory_order_release);
  }
  if (!fs_ || path.empty()) return 0;

  // P73 (G71-P0-21): Reject symlinks/FIFOs via O_NOFOLLOW + fstat(S_ISREG).
  int rfd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (rfd < 0) return 0;
  struct stat st {};
  if (::fstat(rfd, &st) != 0 || !S_ISREG(st.st_mode)) {
    ::close(rfd);
    return 0;
  }
  static constexpr size_t kMaxHandlesStateBytes = 64ULL * 1024 * 1024;
  if (st.st_size < 0 ||
      static_cast<uint64_t>(st.st_size) > kMaxHandlesStateBytes) {
    ::close(rfd);
    return 0;
  }
  std::string raw;
  raw.reserve(static_cast<size_t>(st.st_size));
  char rbuf[4096];
  while (true) {
    ssize_t rn = ::read(rfd, rbuf, sizeof(rbuf));
    if (rn < 0) {
      if (errno == EINTR) continue;
      ::close(rfd);
      return 0;
    }
    if (rn == 0) break;
    if (raw.size() + static_cast<size_t>(rn) > kMaxHandlesStateBytes) {
      ::close(rfd);
      return 0;
    }
    raw.append(rbuf, static_cast<size_t>(rn));
  }
  ::close(rfd);
  std::istringstream ifs(raw);
  std::string hdr;
  if (!std::getline(ifs, hdr) || hdr != "VDFH1") return 0;

  struct RawFileRec {
    uint64_t ext_fh = 0;
    uint64_t nodeid = 0;
    int flags = 0;
    bool dead = false;
  };
  struct RawDirRec {
    uint64_t ext_fh = 0;
    uint64_t nodeid = 0;
    bool dead = false;
  };
  std::vector<RawFileRec> file_recs;
  std::vector<RawDirRec> dir_recs;
  std::string line;
  while (std::getline(ifs, line)) {
    if (line.empty()) continue;
    std::istringstream iss(line);
    char kind = 0;
    iss >> kind;
    if (kind == 'F') {
      RawFileRec r;
      int dead_i = 0;
      if (iss >> r.ext_fh >> r.nodeid >> r.flags >> dead_i) {
        r.dead = (dead_i != 0);
        file_recs.push_back(r);
      }
    } else if (kind == 'D') {
      RawDirRec r;
      int dead_i = 0;
      if (iss >> r.ext_fh >> r.nodeid >> dead_i) {
        r.dead = (dead_i != 0);
        dir_recs.push_back(r);
      }
    }
  }
  if (file_recs.empty() && dir_recs.empty()) return 0;

  // P26 (P0-5): Heap-owned wait state eliminates stack UAF if reopen times out
  // or stop() interrupts before the Photon worker finishes.
  struct ReopenWaitState {
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    bool caller_timed_out = false;
    std::unordered_map<uint64_t, TrackedFileHandle> files;
    std::unordered_map<uint64_t, TrackedDirHandle> dirs;
    size_t reopened = 0;
    size_t tombstoned = 0;
  };
  auto ws = std::make_shared<ReopenWaitState>();

  auto release_maps_in_photon =
      [this](std::unordered_map<uint64_t, TrackedFileHandle> files,
             std::unordered_map<uint64_t, TrackedDirHandle> dirs) {
        if (!fs_ || (files.empty() && dirs.empty())) return;
        auto do_close = [fs = fs_, f = std::move(files),
                         d = std::move(dirs)]() mutable {
          for (auto &kv : f) {
            if (!kv.second.dead && kv.second.live_ptr) {
              (void)fs->release(kv.second.nodeid, kv.second.live_ptr);
            }
          }
          for (auto &kv : d) {
            if (!kv.second.dead && kv.second.live_ptr) {
              (void)fs->releasedir(kv.second.nodeid, kv.second.live_ptr);
            }
          }
        };
        if (photon::CURRENT != nullptr) {
          do_close();
        } else if (running_.load(std::memory_order_acquire) &&
                   !workers_.empty()) {
          struct CloseWait {
            std::mutex mu;
            std::condition_variable cv;
            bool done = false;
          };
          auto cw = std::make_shared<CloseWait>();
          auto sp = std::make_shared<decltype(do_close)>(std::move(do_close));
          submit_async([cw, sp]() {
            (*sp)();
            {
              std::lock_guard<std::mutex> lk(cw->mu);
              cw->done = true;
            }
            cw->cv.notify_one();
          });
          std::unique_lock<std::mutex> lk(cw->mu);
          for (int iter = 0; iter < 100 && !cw->done; ++iter) {
            if (cw->cv.wait_for(lk, std::chrono::milliseconds(50),
                                [&]() { return cw->done; })) {
              break;
            }
            if (!running_.load(std::memory_order_acquire)) break;
          }
        } else {
          std::thread close_th([sp = std::make_shared<decltype(do_close)>(
                                    std::move(do_close))]() {
            photon::block_all_signal();
            photon::init(photon::INIT_EVENT_EPOLL, photon::INIT_IO_NONE);
            DEFER(photon::fini());
            (*sp)();
          });
          close_th.join();
        }
      };

  auto do_reopen = [this, ws, file_recs_copy = std::move(file_recs),
                    dir_recs_copy = std::move(dir_recs)]() {
    for (const auto &rec : file_recs_copy) {
      int clean_flags = rec.flags & ~(O_CREAT | O_EXCL | O_TRUNC);
      if (rec.dead) {
        ws->files[rec.ext_fh] =
            TrackedFileHandle{rec.nodeid, clean_flags, nullptr, true};
        ++ws->tombstoned;
        continue;
      }
      void *new_fh = nullptr;
      bool keep_cache = false;
      int orr = fs_->open(rec.nodeid, clean_flags, &new_fh, &keep_cache);
      if (orr == 0 && new_fh != nullptr) {
        ws->files[rec.ext_fh] =
            TrackedFileHandle{rec.nodeid, clean_flags, new_fh, false};
        ++ws->reopened;
      } else {
        ws->files[rec.ext_fh] =
            TrackedFileHandle{rec.nodeid, clean_flags, nullptr, true};
        ++ws->tombstoned;
        LOG_WARN(
            "VirtioBridge reconnect failed to reopen file handle old_fh=` nodeid=` err=`; installed dead tombstone",
            rec.ext_fh, rec.nodeid, orr);
      }
    }
    for (const auto &rec : dir_recs_copy) {
      if (rec.dead) {
        ws->dirs[rec.ext_fh] = TrackedDirHandle{rec.nodeid, nullptr, true};
        ++ws->tombstoned;
        continue;
      }
      struct fuse_file_info dfi {};
      int drr = fs_->opendir(rec.nodeid, &dfi);
      if (drr == 0 && dfi.fh != 0) {
        ws->dirs[rec.ext_fh] = TrackedDirHandle{
            rec.nodeid, reinterpret_cast<void *>(dfi.fh), false};
        ++ws->reopened;
      } else {
        ws->dirs[rec.ext_fh] = TrackedDirHandle{rec.nodeid, nullptr, true};
        ++ws->tombstoned;
        LOG_WARN(
            "VirtioBridge reconnect failed to reopen dir handle old_fh=` nodeid=` err=`; installed dead tombstone",
            rec.ext_fh, rec.nodeid, drr);
      }
    }
  };

  if (photon::CURRENT != nullptr) {
    do_reopen();
  } else if (running_.load(std::memory_order_acquire) && !workers_.empty()) {
    submit_async([this, ws, do_reopen = std::move(do_reopen)]() mutable {
      do_reopen();
      bool orphaned = false;
      std::unordered_map<uint64_t, TrackedFileHandle> orphan_files;
      std::unordered_map<uint64_t, TrackedDirHandle> orphan_dirs;
      {
        std::lock_guard<std::mutex> lk(ws->mu);
        ws->done = true;
        if (ws->caller_timed_out) {
          orphaned = true;
          orphan_files.swap(ws->files);
          orphan_dirs.swap(ws->dirs);
        }
      }
      ws->cv.notify_one();
      if (orphaned && fs_) {
        for (auto &kv : orphan_files) {
          if (!kv.second.dead && kv.second.live_ptr) {
            (void)fs_->release(kv.second.nodeid, kv.second.live_ptr);
          }
        }
        for (auto &kv : orphan_dirs) {
          if (!kv.second.dead && kv.second.live_ptr) {
            (void)fs_->releasedir(kv.second.nodeid, kv.second.live_ptr);
          }
        }
      }
    });
    std::unique_lock<std::mutex> lk(ws->mu);
    for (int iter = 0; iter < 200 && !ws->done; ++iter) {
      if (ws->cv.wait_for(lk, std::chrono::milliseconds(50),
                          [&]() { return ws->done; })) {
        break;
      }
      if (!running_.load(std::memory_order_acquire)) break;
    }
    if (!ws->done) {
      ws->caller_timed_out = true;
      return 0;
    }
  } else {
    std::thread reopen_th([do_reopen = std::move(do_reopen)]() mutable {
      photon::block_all_signal();
      photon::init(photon::INIT_EVENT_EPOLL, photon::INIT_IO_NONE);
      DEFER(photon::fini());
      do_reopen();
    });
    reopen_th.join();
  }

  // P23 (P0-14) + P26 (P0-5): Atomically swap restored handle maps and release
  // previously live handles inside Photon so non-Photon control threads never
  // crash with photon::CURRENT == nullptr.
  std::unordered_map<uint64_t, TrackedFileHandle> old_files;
  std::unordered_map<uint64_t, TrackedDirHandle> old_dirs;
  {
    std::unique_lock<std::shared_mutex> lk(handles_mu_);
    old_files.swap(live_files_);
    old_dirs.swap(live_dirs_);
    live_files_ = std::move(ws->files);
    live_dirs_ = std::move(ws->dirs);
    remapping_active_.store(true, std::memory_order_release);
  }
  release_maps_in_photon(std::move(old_files), std::move(old_dirs));
  if (tombstoned_out) *tombstoned_out = ws->tombstoned;
  return ws->reopened;
}

namespace {
TrackedFuseOp virtio_opcode_to_tracked_op(uint32_t opcode) {
  switch (opcode) {
    case FUSE_LOOKUP:
      return TrackedFuseOp::kLookup;
    case FUSE_GETATTR:
      return TrackedFuseOp::kGetattr;
    case FUSE_SETATTR:
      return TrackedFuseOp::kSetattr;
    case FUSE_READ:
      return TrackedFuseOp::kRead;
    case FUSE_WRITE:
      return TrackedFuseOp::kWrite;
    case FUSE_OPEN:
      return TrackedFuseOp::kOpen;
    case FUSE_CREATE:
      return TrackedFuseOp::kCreate;
    case FUSE_FLUSH:
      return TrackedFuseOp::kFlush;
    case FUSE_FSYNC:
      return TrackedFuseOp::kFsync;
    case FUSE_RELEASE:
      return TrackedFuseOp::kRelease;
    case FUSE_MKDIR:
      return TrackedFuseOp::kMkdir;
    case FUSE_UNLINK:
      return TrackedFuseOp::kUnlink;
    case FUSE_RMDIR:
      return TrackedFuseOp::kRmdir;
    case FUSE_RENAME:
    case FUSE_RENAME2:
      return TrackedFuseOp::kRename;
    case FUSE_READDIR:
    case FUSE_READDIRPLUS:
      return TrackedFuseOp::kReaddir;
    case FUSE_STATFS:
      return TrackedFuseOp::kStatfs;
#ifdef FUSE_STATX
    case FUSE_STATX:
      return TrackedFuseOp::kStatx;
#endif
    default:
      return TrackedFuseOp::kUnknown;
  }
}

uint32_t snapshot_crc32(std::string_view data) {
  static const uint32_t kTab[256] = {
      0x00000000u, 0x77073096u, 0xEE0E612Cu, 0x990951BAu, 0x076DC419u, 0x706AF48Fu, 0xE963A535u, 0x9E6495A3u,
      0x0EDB8832u, 0x79DCB8A4u, 0xE0D5E91Eu, 0x97D2D988u, 0x09B64C2Bu, 0x7EB17CBDu, 0xE7B82D07u, 0x90BF1D91u,
      0x1DB71064u, 0x6AB020F2u, 0xF3B97148u, 0x84BE41DEu, 0x1ADAD47Du, 0x6DDDE4EBu, 0xF4D4B551u, 0x83D385C7u,
      0x136C9856u, 0x646BA8C0u, 0xFD62F97Au, 0x8A65C9ECu, 0x14015C4Fu, 0x63066CD9u, 0xFA0F3D63u, 0x8D080DF5u,
      0x3B6E20C8u, 0x4C69105Eu, 0xD56041E4u, 0xA2677172u, 0x3C03E4D1u, 0x4B04D447u, 0xD20D85FDu, 0xA50AB56Bu,
      0x35B5A8FAu, 0x42B2986Cu, 0xDBBBC9D6u, 0xACBCF940u, 0x32D86CE3u, 0x45DF5C75u, 0xDCD60DCFu, 0xABD13D59u,
      0x26D930ACu, 0x51DE003Au, 0xC8D75180u, 0xBFD06116u, 0x21B4F4B5u, 0x56B3C423u, 0xCFBA9599u, 0xB8BDA50Fu,
      0x2802B89Eu, 0x5F058808u, 0xC60CD9B2u, 0xB10BE924u, 0x2F6F7C87u, 0x58684C11u, 0xC1611DABu, 0xB6662D3Du,
      0x76DC4190u, 0x01DB7106u, 0x98D220BCu, 0xEFD5102Au, 0x71B18589u, 0x06B6B51Fu, 0x9FBFE4A5u, 0xE8B8D433u,
      0x7807C9A2u, 0x0F00F934u, 0x9609A88Eu, 0xE10E9818u, 0x7F6A0DBBu, 0x086D3D2Du, 0x91646C97u, 0xE6635C01u,
      0x6B6B51F4u, 0x1C6C6162u, 0x856530D8u, 0xF262004Eu, 0x6C0695EDu, 0x1B01A57Bu, 0x8208F4C1u, 0xF50FC457u,
      0x65B0D9C6u, 0x12B7E950u, 0x8BBEB8EAu, 0xFCB9887Cu, 0x62DD1DDFu, 0x15DA2D49u, 0x8CD37CF3u, 0xFBD44C65u,
      0x4DB26158u, 0x3AB551CEu, 0xA3BC0074u, 0xD4BB30E2u, 0x4ADFA541u, 0x3DD895D7u, 0xA4D1C46Du, 0xD3D6F4FBu,
      0x4369E96Au, 0x346ED9FCu, 0xAD678846u, 0xDA60B8D0u, 0x44042D73u, 0x33031DE5u, 0xAA0A4C5Fu, 0xDD0D7CC9u,
      0x5005713Cu, 0x270241AAu, 0xBE0B1010u, 0xC90C2086u, 0x5768B525u, 0x206F85B3u, 0xB966D409u, 0xCE61E49Fu,
      0x5EDEF90Eu, 0x29D9C998u, 0xB0D09822u, 0xC7D7A8B4u, 0x59B33D17u, 0x2EB40D81u, 0xB7BD5C3Bu, 0xC0BA6CADu,
      0xEDB88320u, 0x9ABFB3B6u, 0x03B6E20Cu, 0x74B1D29Au, 0xEAD54739u, 0x9DD277AFu, 0x04DB2615u, 0x73DC1683u,
      0xE3630B12u, 0x94643B84u, 0x0D6D6A3Eu, 0x7A6A5AA8u, 0xE40ECF0Bu, 0x9309FF9Du, 0x0A00AE27u, 0x7D079EB1u,
      0xF00F9344u, 0x8708A3D2u, 0x1E01F268u, 0x6906C2FEu, 0xF762575Du, 0x806567CBu, 0x196C3671u, 0x6E6B06E7u,
      0xFED41B76u, 0x89D32BE0u, 0x10DA7A5Au, 0x67DD4ACCu, 0xF9B9DF6Fu, 0x8EBEEFF9u, 0x17B7BE43u, 0x60B08ED5u,
      0xD6D6A3E8u, 0xA1D1937Eu, 0x38D8C2C4u, 0x4FDFF252u, 0xD1BB67F1u, 0xA6BC5767u, 0x3FB506DDu, 0x48B2364Bu,
      0xD80D2BDAu, 0xAF0A1B4Cu, 0x36034AF6u, 0x41047A60u, 0xDF60EFC3u, 0xA867DF55u, 0x316E8EEFu, 0x4669BE79u,
      0xCB61B38Cu, 0xBC66831Au, 0x256FD2A0u, 0x5268E236u, 0xCC0C7795u, 0xBB0B4703u, 0x220216B9u, 0x5505262Fu,
      0xC5BA3BBEu, 0xB2BD0B28u, 0x2BB45A92u, 0x5CB36A04u, 0xC2D7FFA7u, 0xB5D0CF31u, 0x2CD99E8Bu, 0x5BDEAE1Du,
      0x9B64C2B0u, 0xEC63F226u, 0x756AA39Cu, 0x026D930Au, 0x9C0906A9u, 0xEB0E363Fu, 0x72076785u, 0x05005713u,
      0x95BF4A82u, 0xE2B87A14u, 0x7BB12BAEu, 0x0CB61B38u, 0x92D28E9Bu, 0xE5D5BE0Du, 0x7CDCEFB7u, 0x0BDBDF21u,
      0x86D3D2D4u, 0xF1D4E242u, 0x68DDB3F8u, 0x1FDA836Eu, 0x81BE16CDu, 0xF6B9265Bu, 0x6FB077E1u, 0x18B74777u,
      0x88085AE6u, 0xFF0F6A70u, 0x66063BCAu, 0x11010B5Cu, 0x8F659EFFu, 0xF862AE69u, 0x616BFFD3u, 0x166CCF45u,
      0xA00AE278u, 0xD70DD2EEu, 0x4E048354u, 0x3903B3C2u, 0xA7672661u, 0xD06016F7u, 0x4969474Du, 0x3E6E77DBu,
      0xAED16A4Au, 0xD9D65ADCu, 0x40DF0B66u, 0x37D83BF0u, 0xA9BCAE53u, 0xDEBB9EC5u, 0x47B2CF7Fu, 0x30B5FFE9u,
      0xBDBDF21Cu, 0xCABAC28Au, 0x53B39330u, 0x24B4A3A6u, 0xBAD03605u, 0xCDD70693u, 0x54DE5729u, 0x23D967BFu,
      0xB3667A2Eu, 0xC4614AB8u, 0x5D681B02u, 0x2A6F2B94u, 0xB40BBE37u, 0xC30C8EA1u, 0x5A05DF1Bu, 0x2D02EF8Du};
  uint32_t crc = 0xFFFFFFFFu;
  for (unsigned char b : data) {
    crc = kTab[(crc ^ b) & 0xFFu] ^ (crc >> 8);
  }
  return crc ^ 0xFFFFFFFFu;
}

const char *snapshot_arch_name() {
#if defined(__aarch64__)
  return "aarch64";
#elif defined(__x86_64__)
  return "x86_64";
#else
  return "other";
#endif
}

// P24 (P1-4): RAII lookup_cnt rollback guard for VirtioFS reply builders.
struct VirtioReplyLookupGuard {
  IFileSystemFuseLL *fs = nullptr;
  uint64_t nodeid = 0;
  bool committed = false;
  VirtioReplyLookupGuard(IFileSystemFuseLL *f, uint64_t ino)
      : fs(f), nodeid(ino) {}
  ~VirtioReplyLookupGuard() {
    if (!committed && fs != nullptr && nodeid > 1) {
      (void)fs->forget(nodeid, 1);
    }
  }
  void commit() { committed = true; }
};

// P24 (P1-3) + P65 (G63-P0-27): Enforce per-mount MountpointQosController
// emergency write-disable guards (-ENOSPC per ByteFuse QoS spec) and
// token-bucket rate limits uniformly across VirtioFS / VDUSE / vhost-user.
int enforce_virtio_qos(const std::string &mount_id, uint32_t opcode,
                       size_t io_bytes, int open_flags = 0) {
  auto mount_qos =
      mount_id.empty() ? nullptr : MountpointQosController::for_mount(mount_id);
  auto &global_qos = MountpointQosController::global();
  auto data_write_disabled = [&]() -> bool {
    if (ShardedRollbackSealGate::global().is_any_sealed()) return true;
    return global_qos.is_data_write_disabled() ||
           (mount_qos && mount_qos->is_data_write_disabled());
  };
  auto meta_write_disabled = [&]() -> bool {
    if (ShardedRollbackSealGate::global().is_any_sealed()) return true;
    return global_qos.is_metadata_write_disabled() ||
           (mount_qos && mount_qos->is_metadata_write_disabled());
  };
  auto acquire_single_both = [&](MountpointQosController::Dim d, uint64_t n) {
    if (mount_qos && mount_qos->any_enabled()) {
      mount_qos->acquire_single(d, n);
    }
    if (global_qos.any_enabled()) {
      global_qos.acquire_single(d, n);
    }
  };
  auto acquire_dual_both = [&](MountpointQosController::Dim d1, uint64_t n1,
                               MountpointQosController::Dim d2, uint64_t n2) {
    if (mount_qos && mount_qos->any_enabled()) {
      mount_qos->acquire_dual(d1, n1, d2, n2);
    }
    if (global_qos.any_enabled()) {
      global_qos.acquire_dual(d1, n1, d2, n2);
    }
  };
  switch (opcode) {
    case FUSE_WRITE:
    case FUSE_FALLOCATE:
#ifdef FUSE_COPY_FILE_RANGE
    case FUSE_COPY_FILE_RANGE:
#endif
    case 53:  // FUSE_COPY_FILE_RANGE_64
      if (data_write_disabled()) return -ENOSPC;
      acquire_dual_both(MountpointQosController::Dim::kWriteIops, 1,
                        MountpointQosController::Dim::kWriteBw,
                        std::max<size_t>(io_bytes, 1));
      if (data_write_disabled()) return -ENOSPC;
      return 0;
    case FUSE_OPEN:
      if (((open_flags & O_ACCMODE) != O_RDONLY || (open_flags & O_TRUNC)) &&
          data_write_disabled()) {
        return -ENOSPC;
      }
      acquire_single_both(MountpointQosController::Dim::kMetaReadIops, 1);
      if (((open_flags & O_ACCMODE) != O_RDONLY || (open_flags & O_TRUNC)) &&
          data_write_disabled()) {
        return -ENOSPC;
      }
      return 0;
    case FUSE_CREATE:
    case 51:  // FUSE_TMPFILE
      if (data_write_disabled() || meta_write_disabled()) {
        return -ENOSPC;
      }
      acquire_single_both(MountpointQosController::Dim::kMetaWriteIops, 1);
      if (data_write_disabled() || meta_write_disabled()) {
        return -ENOSPC;
      }
      return 0;
    case FUSE_MKDIR:
    case FUSE_UNLINK:
    case FUSE_RMDIR:
    case FUSE_RENAME:
    case FUSE_RENAME2:
    case FUSE_LINK:
    case FUSE_SYMLINK:
    case FUSE_MKNOD:
    case FUSE_SETATTR:
    case FUSE_SETXATTR:
    case FUSE_REMOVEXATTR:
      if (meta_write_disabled()) return -ENOSPC;
      acquire_single_both(MountpointQosController::Dim::kMetaWriteIops, 1);
      if (meta_write_disabled()) return -ENOSPC;
      return 0;
    case FUSE_READ:
      acquire_dual_both(MountpointQosController::Dim::kReadIops, 1,
                        MountpointQosController::Dim::kReadBw,
                        std::max<size_t>(io_bytes, 1));
      return 0;
    case FUSE_READDIR:
    case FUSE_READDIRPLUS:
      acquire_single_both(MountpointQosController::Dim::kReaddirIops, 1);
      return 0;
    case FUSE_LOOKUP:
    case FUSE_GETATTR:
    case FUSE_GETXATTR:
    case FUSE_LISTXATTR:
    case FUSE_READLINK:
    case 52:  // FUSE_STATX
      acquire_single_both(MountpointQosController::Dim::kMetaReadIops, 1);
      return 0;
    default:
      return 0;
  }
}

bool zlib_compress_payload(std::string_view raw, std::string *out) {
  if (!out) return false;
  uLongf dest_len = ::compressBound(static_cast<uLong>(raw.size()));
  out->resize(static_cast<size_t>(dest_len));
  int zr = ::compress2(reinterpret_cast<Bytef *>(out->data()), &dest_len,
                       reinterpret_cast<const Bytef *>(raw.data()),
                       static_cast<uLong>(raw.size()), Z_BEST_SPEED);
  if (zr != Z_OK) {
    out->clear();
    return false;
  }
  out->resize(static_cast<size_t>(dest_len));
  return true;
}

bool zlib_decompress_payload(std::string_view comp, size_t expected_raw_len,
                             std::string *out) {
  static constexpr size_t kMaxDecompressedSnapshotBytes = 256ULL * 1024 * 1024;
  if (!out || expected_raw_len == 0 ||
      expected_raw_len > kMaxDecompressedSnapshotBytes) {
    return false;
  }
  out->resize(expected_raw_len);
  uLongf dest_len = static_cast<uLongf>(expected_raw_len);
  int zr = ::uncompress(reinterpret_cast<Bytef *>(out->data()), &dest_len,
                        reinterpret_cast<const Bytef *>(comp.data()),
                        static_cast<uLong>(comp.size()));
  if (zr != Z_OK || static_cast<size_t>(dest_len) != expected_raw_len) {
    out->clear();
    return false;
  }
  return true;
}
}  // namespace

std::string OssFsVirtioBridge::serialize_full_state_archive(
    bool force_compress) const {
  // P20 (P0-12) + P65 (G63-P0-25): Flush all dirty inodes BEFORE capturing
  // live-migration state and FAIL CLOSED if flush fails or times out so we
  // never emit a snapshot archive missing buffered local writes!
  if (auto *oss_fs = dynamic_cast<OssFs *>(fs_)) {
    int flush_rc = 0;
    bool flush_completed = true;
    if (photon::CURRENT != nullptr) {
      flush_rc = oss_fs->flush_all_dirty_inodes();
    } else if (running_.load(std::memory_order_acquire) && !workers_.empty()) {
      struct FlushWait {
        std::mutex mu;
        std::condition_variable cv;
        bool done = false;
        int rc = 0;
      };
      auto fw = std::make_shared<FlushWait>();
      bool submitted =
          const_cast<OssFsVirtioBridge *>(this)->submit_async([fw, oss_fs]() {
            int r = oss_fs->flush_all_dirty_inodes();
            {
              std::lock_guard<std::mutex> lk(fw->mu);
              fw->rc = r;
              fw->done = true;
            }
            fw->cv.notify_one();
          });
      if (!submitted) {
        flush_completed = false;
      } else {
        std::unique_lock<std::mutex> lk(fw->mu);
        for (int iter = 0; iter < 200 && !fw->done; ++iter) {
          if (fw->cv.wait_for(lk, std::chrono::milliseconds(50),
                              [&]() { return fw->done; })) {
            break;
          }
          if (!running_.load(std::memory_order_acquire)) break;
        }
        flush_completed = fw->done;
        flush_rc = fw->rc;
      }
    }
    if (!flush_completed || flush_rc < 0) {
      LOG_ERROR(
          "serialize_full_state_archive aborted: pre-snapshot dirty flush "
          "failed (completed=` rc=`)",
          flush_completed ? 1 : 0, flush_rc);
      return {};
    }
  }

  std::ostringstream oss;
  oss << "BFSNAP01\n";
  oss << "MANIFEST " << hex_encode_str(snapshot_bucket_) << ' '
      << hex_encode_str(snapshot_prefix_) << ' ' << snapshot_arch_name()
      << " 3\n";
  const uint32_t f1 = init_flags_.load(std::memory_order_acquire);
  const uint32_t f2 = init_flags2_.load(std::memory_order_acquire);
  if (f1 != 0 || f2 != 0) {
    oss << "INIT " << f1 << ' ' << f2 << '\n';
  }

  if (auto *oss_fs = dynamic_cast<OssFs *>(fs_)) {
    std::vector<OssFs::UpgradeInodeSnapshot> snaps;
    uint64_t next_nodeid = 2;
    oss_fs->export_upgrade_inodes(&snaps, &next_nodeid);
    oss << "NEXT_NODEID " << next_nodeid << '\n';
    for (const auto &s : snaps) {
      oss << "I " << s.nodeid << ' ' << s.parent_nodeid << ' '
          << static_cast<unsigned>(s.type) << ' ' << s.size << ' '
          << s.mtime_sec << ' ' << s.mtime_nsec << ' ' << s.mode << ' '
          << s.uid << ' ' << s.gid << ' ' << s.lookup_cnt << ' '
          << hex_encode_str(s.name) << ' ' << hex_encode_str(s.etag) << '\n';
      if (s.is_hidden || s.is_unlinked_tmpfile || s.object_epoch > 0 ||
          s.binding_epoch > 0 || s.has_retained_meta) {
        oss << "IX " << s.nodeid << ' ' << (s.is_hidden ? 1 : 0) << ' '
            << (s.is_unlinked_tmpfile ? 1 : 0) << ' ' << s.object_epoch << ' '
            << s.binding_epoch << ' ' << (s.has_retained_meta ? 1 : 0) << ' '
            << hex_encode_str(s.retained_symlink_target) << ' '
            << s.retained_xattrs.size();
        for (const auto &xkv : s.retained_xattrs) {
          oss << ' ' << hex_encode_str(xkv.first) << ' '
              << hex_encode_str(xkv.second);
        }
        oss << '\n';
      }
    }
    if (oss_fs->unlink_intent_journal().is_open()) {
      auto pending = oss_fs->unlink_intent_journal().recover_uncommitted();
      for (const auto &k : pending) {
        oss << "U " << hex_encode_str(k) << '\n';
      }
    }
  }

  {
    std::shared_lock<std::shared_mutex> lk(handles_mu_);
    for (const auto &kv : live_files_) {
      oss << "F " << kv.first << ' ' << kv.second.nodeid << ' '
          << kv.second.flags << ' ' << (kv.second.dead ? 1 : 0) << '\n';
    }
    for (const auto &kv : live_dirs_) {
      oss << "D " << kv.first << ' ' << kv.second.nodeid << ' '
          << (kv.second.dead ? 1 : 0) << ' ' << kv.second.last_readdir_offset
          << '\n';
      // P24 (P1-6): Persist ReadDirSessionCache pagination cookies alongside
      // live directory handles so seekdir/readdir survives migration/restart.
      if (!kv.second.dead && kv.second.live_ptr != nullptr &&
          dynamic_cast<OssFs *>(fs_) != nullptr) {
        auto *odh = static_cast<OssDirHandle *>(kv.second.live_ptr);
        if (odh && odh->session_cache()) {
          std::string ck = odh->session_cache()->serialize_cookies();
          if (ck.size() > 8) {
            oss << "DC " << kv.first << ' ' << hex_encode_str(ck) << '\n';
          }
        }
      }
    }
  }
  // P18 (P1-7): Persist active POSIX fcntl + BSD flock advisory locks across
  // daemon upgrade / vhost-user OFDS v2 migration.
  for (const auto &lk : PosixLockManager::global().export_all_locks()) {
    oss << "L " << lk.ino << ' ' << (lk.is_flock ? 1 : 0) << ' '
        << lk.owner << ' ' << lk.pid << ' ' << lk.type << ' ' << lk.start
        << ' ' << lk.end << '\n';
  }
  std::string body = oss.str();
  uint32_t crc = snapshot_crc32(body);
  char crc_line[32];
  std::snprintf(crc_line, sizeof(crc_line), "CRC32 %08x\n", crc);
  body.append(crc_line);

  // P24 (P1-6): Auto-compress snapshots >= 64 KiB (or when requested) using
  // zlib inside `BFSNAPZ1` envelope to scale past 100k+ inodes within 64 MiB.
  if (force_compress || body.size() >= 65536) {
    std::string comp;
    if (zlib_compress_payload(body, &comp)) {
      std::string env;
      char zhdr[96];
      std::snprintf(zhdr, sizeof(zhdr), "BFSNAPZ1 %zu %08x\n", body.size(),
                    snapshot_crc32(body));
      env.append(zhdr);
      env.append(comp);
      uint32_t ocrc = snapshot_crc32(env);
      char ocrc_line[32];
      std::snprintf(ocrc_line, sizeof(ocrc_line), "\nZCRC32 %08x\n", ocrc);
      env.append(ocrc_line);
      return env;
    }
  }
  return body;
}

bool OssFsVirtioBridge::restore_full_state_archive(
    std::string_view archive, size_t *restored_handles_out,
    size_t *tombstoned_out, size_t *restored_inodes_out) {
  if (restored_handles_out) *restored_handles_out = 0;
  if (tombstoned_out) *tombstoned_out = 0;
  if (restored_inodes_out) *restored_inodes_out = 0;
  if (archive.empty() || archive.size() > kMaxSnapshotArchiveBytes) {
    return false;
  }

  std::string decompressed_storage;
  if (archive.size() >= 9 && archive.compare(0, 9, "BFSNAPZ1 ") == 0) {
    size_t zcrc_pos = archive.rfind("\nZCRC32 ");
    if (zcrc_pos == std::string_view::npos) return false;
    std::string_view outer_body = archive.substr(0, zcrc_pos);
    std::string_view zcrc_str = archive.substr(zcrc_pos + 8);
    while (!zcrc_str.empty() &&
           (zcrc_str.back() == '\n' || zcrc_str.back() == '\r')) {
      zcrc_str.remove_suffix(1);
    }
    if (zcrc_str.size() != 8) return false;
    uint32_t expected_outer = 0;
    for (char c : zcrc_str) {
      expected_outer <<= 4;
      if (c >= '0' && c <= '9') {
        expected_outer |= static_cast<uint32_t>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        expected_outer |= static_cast<uint32_t>(c - 'a' + 10);
      } else if (c >= 'A' && c <= 'F') {
        expected_outer |= static_cast<uint32_t>(c - 'A' + 10);
      } else {
        return false;
      }
    }
    if (snapshot_crc32(outer_body) != expected_outer) return false;
    size_t nl = outer_body.find('\n');
    if (nl == std::string_view::npos) return false;
    std::istringstream zss(std::string(outer_body.substr(0, nl)));
    std::string zmagic, raw_crc_hex;
    size_t raw_len = 0;
    if (!(zss >> zmagic >> raw_len >> raw_crc_hex) || zmagic != "BFSNAPZ1" ||
        raw_crc_hex.size() != 8) {
      return false;
    }
    std::string_view comp_bytes = outer_body.substr(nl + 1);
    if (!zlib_decompress_payload(comp_bytes, raw_len, &decompressed_storage)) {
      return false;
    }
    uint32_t expected_raw_crc = 0;
    for (char c : raw_crc_hex) {
      expected_raw_crc <<= 4;
      if (c >= '0' && c <= '9') {
        expected_raw_crc |= static_cast<uint32_t>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        expected_raw_crc |= static_cast<uint32_t>(c - 'a' + 10);
      } else if (c >= 'A' && c <= 'F') {
        expected_raw_crc |= static_cast<uint32_t>(c - 'A' + 10);
      } else {
        return false;
      }
    }
    if (snapshot_crc32(decompressed_storage) != expected_raw_crc) return false;
    archive = decompressed_storage;
  }

  std::string_view payload = archive;
  const bool is_bfsnap = (archive.size() >= 9 &&
                          archive.compare(0, 9, "BFSNAP01\n") == 0);
  if (is_bfsnap) {
    // Verify mandatory trailing `CRC32 <hex>\n` BEFORE parsing or touching live state.
    size_t crc_pos = archive.rfind("CRC32 ");
    if (crc_pos == std::string_view::npos) return false;
    std::string_view body = archive.substr(0, crc_pos);
    std::string_view crc_str = archive.substr(crc_pos + 6);
    while (!crc_str.empty() &&
           (crc_str.back() == '\n' || crc_str.back() == '\r')) {
      crc_str.remove_suffix(1);
    }
    if (crc_str.size() != 8) return false;
    uint32_t expected_crc = 0;
    for (char c : crc_str) {
      expected_crc <<= 4;
      if (c >= '0' && c <= '9') {
        expected_crc |= static_cast<uint32_t>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        expected_crc |= static_cast<uint32_t>(c - 'a' + 10);
      } else if (c >= 'A' && c <= 'F') {
        expected_crc |= static_cast<uint32_t>(c - 'A' + 10);
      } else {
        return false;
      }
    }
    if (snapshot_crc32(body) != expected_crc) return false;
    payload = body;
  }

  std::istringstream iss{std::string(payload)};
  std::string hdr;
  if (!std::getline(iss, hdr) ||
      (hdr != "OFDS_BRIDGE_V1" && hdr != "BFSNAP01")) {
    return false;
  }

  struct RawFileRec {
    uint64_t ext_fh = 0;
    uint64_t nodeid = 0;
    int flags = 0;
    bool dead = false;
  };
  struct RawDirRec {
    uint64_t ext_fh = 0;
    uint64_t nodeid = 0;
    bool dead = false;
    off_t last_readdir_offset = 0;
  };

  uint64_t next_nodeid = 2;
  bool saw_manifest = false;
  uint32_t restored_init_flags = 0;
  uint32_t restored_init_flags2 = 0;
  bool has_init_flags = false;
  std::vector<OssFs::UpgradeInodeSnapshot> inodes;
  std::unordered_map<uint64_t, size_t> inode_idx_by_id;
  std::vector<RawFileRec> file_recs;
  std::vector<RawDirRec> dir_recs;
  std::unordered_map<uint64_t, std::string> dir_cookies_by_fh;
  std::vector<std::string> unlink_keys;
  std::vector<PosixLockManager::PersistedLockRecord> lock_recs;

  std::string line;
  while (std::getline(iss, line)) {
    if (line.empty()) continue;
    std::istringstream lss(line);
    std::string tag;
    if (!(lss >> tag)) continue;
    if (tag == "MANIFEST") {
      std::string hex_bucket, hex_prefix, arch;
      uint32_t ver = 0;
      if (!(lss >> hex_bucket >> hex_prefix >> arch >> ver) || ver == 0) {
        return false;
      }
      std::string bucket, prefix;
      if (!hex_decode_str(hex_bucket, &bucket) ||
          !hex_decode_str(hex_prefix, &prefix)) {
        return false;
      }
      if (!snapshot_bucket_.empty() && !bucket.empty() &&
          bucket != snapshot_bucket_) {
        LOG_ERROR("BFSNAP01 bucket mismatch: snapshot=` local=`", bucket,
                  snapshot_bucket_);
        return false;
      }
      if (!snapshot_prefix_.empty() && !prefix.empty() &&
          prefix != snapshot_prefix_) {
        LOG_ERROR("BFSNAP01 prefix mismatch: snapshot=` local=`", prefix,
                  snapshot_prefix_);
        return false;
      }
      if (arch != snapshot_arch_name()) {
        LOG_ERROR("BFSNAP01 arch mismatch: snapshot=` local=`", arch,
                  snapshot_arch_name());
        return false;
      }
      saw_manifest = true;
    } else if (tag == "INIT") {
      if (!(lss >> restored_init_flags >> restored_init_flags2)) return false;
      has_init_flags = true;
    } else if (tag == "NEXT_NODEID") {
      if (!(lss >> next_nodeid)) return false;
    } else if (tag == "I") {
      OssFs::UpgradeInodeSnapshot s;
      unsigned type_u = 0;
      std::string hex_name, hex_etag;
      if (!(lss >> s.nodeid >> s.parent_nodeid >> type_u >> s.size >>
            s.mtime_sec >> s.mtime_nsec >> s.mode >> s.uid >> s.gid >>
            s.lookup_cnt >> hex_name >> hex_etag)) {
        return false;
      }
      s.type = static_cast<uint8_t>(type_u);
      if (!hex_decode_str(hex_name, &s.name) ||
          !hex_decode_str(hex_etag, &s.etag)) {
        return false;
      }
      inode_idx_by_id[s.nodeid] = inodes.size();
      inodes.push_back(std::move(s));
    } else if (tag == "IX") {
      uint64_t nid = 0, obj_ep = 0, bind_ep = 0;
      int hid_i = 0, tmp_i = 0, ret_i = 0;
      std::string hex_sym;
      size_t xcnt = 0;
      if (!(lss >> nid >> hid_i >> tmp_i >> obj_ep >> bind_ep >> ret_i >>
            hex_sym >> xcnt)) {
        return false;
      }
      auto it = inode_idx_by_id.find(nid);
      if (it == inode_idx_by_id.end()) return false;
      auto &s = inodes[it->second];
      s.is_hidden = (hid_i != 0);
      s.is_unlinked_tmpfile = (tmp_i != 0);
      s.object_epoch = obj_ep;
      s.binding_epoch = bind_ep;
      s.has_retained_meta = (ret_i != 0);
      if (!hex_decode_str(hex_sym, &s.retained_symlink_target)) return false;
      if (xcnt > 4096) return false;
      s.retained_xattrs.clear();
      s.retained_xattrs.reserve(xcnt);
      for (size_t xi = 0; xi < xcnt; ++xi) {
        std::string hk, hv, dk, dv;
        if (!(lss >> hk >> hv) || !hex_decode_str(hk, &dk) ||
            !hex_decode_str(hv, &dv)) {
          return false;
        }
        s.retained_xattrs.emplace_back(std::move(dk), std::move(dv));
      }
    } else if (tag == "F") {
      RawFileRec r;
      int dead_i = 0;
      if (!(lss >> r.ext_fh >> r.nodeid >> r.flags >> dead_i)) return false;
      r.dead = (dead_i != 0);
      file_recs.push_back(r);
    } else if (tag == "D") {
      RawDirRec r;
      int dead_i = 0;
      if (!(lss >> r.ext_fh >> r.nodeid >> dead_i)) return false;
      r.dead = (dead_i != 0);
      off_t cursor_off = 0;
      if (lss >> cursor_off) r.last_readdir_offset = cursor_off;
      dir_recs.push_back(r);
    } else if (tag == "DC") {
      uint64_t dfh = 0;
      std::string hck, ck;
      if (!(lss >> dfh >> hck) || !hex_decode_str(hck, &ck)) return false;
      dir_cookies_by_fh[dfh] = std::move(ck);
    } else if (tag == "L") {
      PosixLockManager::PersistedLockRecord lr;
      int flock_i = 0;
      if (!(lss >> lr.ino >> flock_i >> lr.owner >> lr.pid >> lr.type >>
            lr.start >> lr.end)) {
        return false;
      }
      lr.is_flock = (flock_i != 0);
      lock_recs.push_back(lr);
    } else if (tag == "U") {
      std::string hex_key, key;
      if (!(lss >> hex_key) || !hex_decode_str(hex_key, &key)) return false;
      if (!key.empty()) unlink_keys.push_back(std::move(key));
    } else {
      return false;
    }
  }
  if (is_bfsnap && !saw_manifest) return false;

  // P65 (G63-P0-25): Defer mutating live init_flags, locks, unlink_keys, and
  // remapping_active until handle reopening succeeds so a reopen timeout never
  // leaves live bridge state half-clobbered!
  size_t restored_inodes = 0;
  if (auto *oss_fs = dynamic_cast<OssFs *>(fs_)) {
    if (!inodes.empty()) {
      restored_inodes = oss_fs->import_upgrade_inodes(inodes, next_nodeid);
    }
  }
  if (restored_inodes_out) *restored_inodes_out = restored_inodes;

  auto commit_metadata_state = [&]() {
    if (has_init_flags) {
      set_negotiated_init_flags(restored_init_flags, restored_init_flags2);
    }
    if (auto *oss_fs = dynamic_cast<OssFs *>(fs_)) {
      for (const auto &k : unlink_keys) {
        if (oss_fs->unlink_intent_journal().is_open()) {
          (void)oss_fs->unlink_intent_journal().record_prepare(k);
        }
        oss_fs->hidden_delete_queue().enqueue(k);
      }
    }
    if (!lock_recs.empty()) {
      PosixLockManager::global().import_all_locks(lock_recs);
    }
  };

  if (!fs_ || (file_recs.empty() && dir_recs.empty())) {
    commit_metadata_state();
    remapping_active_.store(true, std::memory_order_release);
    return true;
  }

  std::unordered_map<uint64_t, TrackedFileHandle> restored_files;
  std::unordered_map<uint64_t, TrackedDirHandle> restored_dirs;
  size_t reopened = 0;
  size_t tombstoned = 0;

  auto do_reopen = [&]() {
    for (const auto &rec : file_recs) {
      int clean_flags = rec.flags & ~(O_CREAT | O_EXCL | O_TRUNC);
      if (rec.dead) {
        restored_files[rec.ext_fh] =
            TrackedFileHandle{rec.nodeid, clean_flags, nullptr, true};
        ++tombstoned;
        continue;
      }
      void *new_fh = nullptr;
      bool keep_cache = false;
      int orr = fs_->open(rec.nodeid, clean_flags, &new_fh, &keep_cache);
      if (orr == 0 && new_fh != nullptr) {
        restored_files[rec.ext_fh] =
            TrackedFileHandle{rec.nodeid, clean_flags, new_fh, false};
        ++reopened;
      } else {
        restored_files[rec.ext_fh] =
            TrackedFileHandle{rec.nodeid, clean_flags, nullptr, true};
        ++tombstoned;
      }
    }
    for (const auto &rec : dir_recs) {
      if (rec.dead) {
        restored_dirs[rec.ext_fh] =
            TrackedDirHandle{rec.nodeid, nullptr, true, rec.last_readdir_offset};
        ++tombstoned;
        continue;
      }
      struct fuse_file_info dfi {};
      int drr = fs_->opendir(rec.nodeid, &dfi);
      if (drr == 0 && dfi.fh != 0) {
        void *live_dh_ptr = reinterpret_cast<void *>(dfi.fh);
        auto ckit = dir_cookies_by_fh.find(rec.ext_fh);
        if (ckit != dir_cookies_by_fh.end() &&
            dynamic_cast<OssFs *>(fs_) != nullptr) {
          auto *odh = static_cast<OssDirHandle *>(live_dh_ptr);
          if (odh && odh->session_cache_mutable()) {
            (void)odh->session_cache_mutable()->restore_cookies(ckit->second);
          }
        }
        restored_dirs[rec.ext_fh] = TrackedDirHandle{
            rec.nodeid, live_dh_ptr, false, rec.last_readdir_offset};
        ++reopened;
      } else {
        restored_dirs[rec.ext_fh] =
            TrackedDirHandle{rec.nodeid, nullptr, true, rec.last_readdir_offset};
        ++tombstoned;
      }
    }
  };

  if (photon::CURRENT != nullptr) {
    do_reopen();
  } else if (running_.load(std::memory_order_acquire) && !workers_.empty()) {
    struct ArchiveReopenWait {
      std::mutex mu;
      std::condition_variable cv;
      bool done = false;
      bool caller_timed_out = false;
      std::unordered_map<uint64_t, TrackedFileHandle> files;
      std::unordered_map<uint64_t, TrackedDirHandle> dirs;
      size_t reopened = 0;
      size_t tombstoned = 0;
    };
    auto aw = std::make_shared<ArchiveReopenWait>();
    submit_async([this, aw, f_recs = file_recs, d_recs = dir_recs,
                  cookies = dir_cookies_by_fh]() {
      for (const auto &rec : f_recs) {
        int clean_flags = rec.flags & ~(O_CREAT | O_EXCL | O_TRUNC);
        if (rec.dead) {
          aw->files[rec.ext_fh] =
              TrackedFileHandle{rec.nodeid, clean_flags, nullptr, true};
          ++aw->tombstoned;
          continue;
        }
        void *new_fh = nullptr;
        bool keep_cache = false;
        int orr = fs_->open(rec.nodeid, clean_flags, &new_fh, &keep_cache);
        if (orr == 0 && new_fh != nullptr) {
          aw->files[rec.ext_fh] =
              TrackedFileHandle{rec.nodeid, clean_flags, new_fh, false};
          ++aw->reopened;
        } else {
          aw->files[rec.ext_fh] =
              TrackedFileHandle{rec.nodeid, clean_flags, nullptr, true};
          ++aw->tombstoned;
        }
      }
      for (const auto &rec : d_recs) {
        if (rec.dead) {
          aw->dirs[rec.ext_fh] = TrackedDirHandle{rec.nodeid, nullptr, true,
                                                  rec.last_readdir_offset};
          ++aw->tombstoned;
          continue;
        }
        struct fuse_file_info dfi {};
        int drr = fs_->opendir(rec.nodeid, &dfi);
        if (drr == 0 && dfi.fh != 0) {
          void *live_dh_ptr = reinterpret_cast<void *>(dfi.fh);
          auto ckit = cookies.find(rec.ext_fh);
          if (ckit != cookies.end() && dynamic_cast<OssFs *>(fs_) != nullptr) {
            auto *odh = static_cast<OssDirHandle *>(live_dh_ptr);
            if (odh && odh->session_cache_mutable()) {
              (void)odh->session_cache_mutable()->restore_cookies(ckit->second);
            }
          }
          aw->dirs[rec.ext_fh] = TrackedDirHandle{rec.nodeid, live_dh_ptr,
                                                  false, rec.last_readdir_offset};
          ++aw->reopened;
        } else {
          aw->dirs[rec.ext_fh] = TrackedDirHandle{rec.nodeid, nullptr, true,
                                                  rec.last_readdir_offset};
          ++aw->tombstoned;
        }
      }
      bool orphaned = false;
      std::unordered_map<uint64_t, TrackedFileHandle> orphan_files;
      std::unordered_map<uint64_t, TrackedDirHandle> orphan_dirs;
      {
        std::lock_guard<std::mutex> lk(aw->mu);
        aw->done = true;
        if (aw->caller_timed_out) {
          orphaned = true;
          orphan_files.swap(aw->files);
          orphan_dirs.swap(aw->dirs);
        }
      }
      aw->cv.notify_one();
      if (orphaned && fs_) {
        for (auto &kv : orphan_files) {
          if (!kv.second.dead && kv.second.live_ptr) {
            (void)fs_->release(kv.second.nodeid, kv.second.live_ptr);
          }
        }
        for (auto &kv : orphan_dirs) {
          if (!kv.second.dead && kv.second.live_ptr) {
            (void)fs_->releasedir(kv.second.nodeid, kv.second.live_ptr);
          }
        }
      }
    });
    std::unique_lock<std::mutex> lk(aw->mu);
    for (int iter = 0; iter < 200 && !aw->done; ++iter) {
      if (aw->cv.wait_for(lk, std::chrono::milliseconds(50),
                          [&]() { return aw->done; })) {
        break;
      }
      if (!running_.load(std::memory_order_acquire)) break;
    }
    if (!aw->done) {
      aw->caller_timed_out = true;
      return false;
    }
    restored_files = std::move(aw->files);
    restored_dirs = std::move(aw->dirs);
    reopened = aw->reopened;
    tombstoned = aw->tombstoned;
  } else {
    std::thread reopen_th([&]() {
      photon::block_all_signal();
      photon::init(photon::INIT_EVENT_EPOLL, photon::INIT_IO_NONE);
      DEFER(photon::fini());
      do_reopen();
    });
    reopen_th.join();
  }

  commit_metadata_state();
  // P23 (P0-14) + P26 (P0-5): Atomically swap restored handle maps and close
  // previously live handles inside Photon so ctrl_event_loop never hits
  // photon::CURRENT == nullptr SIGSEGV.
  std::unordered_map<uint64_t, TrackedFileHandle> old_files;
  std::unordered_map<uint64_t, TrackedDirHandle> old_dirs;
  {
    std::unique_lock<std::shared_mutex> lk(handles_mu_);
    old_files.swap(live_files_);
    old_dirs.swap(live_dirs_);
    live_files_ = std::move(restored_files);
    live_dirs_ = std::move(restored_dirs);
    remapping_active_.store(true, std::memory_order_release);
  }
  if (fs_ && (!old_files.empty() || !old_dirs.empty())) {
    auto close_old = [fs = fs_, f = std::move(old_files),
                      d = std::move(old_dirs)]() mutable {
      for (auto &kv : f) {
        if (!kv.second.dead && kv.second.live_ptr) {
          (void)fs->release(kv.second.nodeid, kv.second.live_ptr);
        }
      }
      for (auto &kv : d) {
        if (!kv.second.dead && kv.second.live_ptr) {
          (void)fs->releasedir(kv.second.nodeid, kv.second.live_ptr);
        }
      }
    };
    if (photon::CURRENT != nullptr) {
      close_old();
    } else if (running_.load(std::memory_order_acquire) && !workers_.empty()) {
      struct CloseWait {
        std::mutex mu;
        std::condition_variable cv;
        bool done = false;
      };
      auto cw = std::make_shared<CloseWait>();
      auto sp = std::make_shared<decltype(close_old)>(std::move(close_old));
      submit_async([cw, sp]() {
        (*sp)();
        {
          std::lock_guard<std::mutex> lk(cw->mu);
          cw->done = true;
        }
        cw->cv.notify_one();
      });
      std::unique_lock<std::mutex> lk(cw->mu);
      for (int iter = 0; iter < 100 && !cw->done; ++iter) {
        if (cw->cv.wait_for(lk, std::chrono::milliseconds(50),
                            [&]() { return cw->done; })) {
          break;
        }
        if (!running_.load(std::memory_order_acquire)) break;
      }
    } else {
      std::thread close_th([sp = std::make_shared<decltype(close_old)>(
                                std::move(close_old))]() {
        photon::block_all_signal();
        photon::init(photon::INIT_EVENT_EPOLL, photon::INIT_IO_NONE);
        DEFER(photon::fini());
        (*sp)();
      });
      close_th.join();
    }
  }
  if (restored_handles_out) *restored_handles_out = reopened;
  if (tombstoned_out) *tombstoned_out = tombstoned;
  return true;
}

bool OssFsVirtioBridge::serialize_full_state_to_gz_file(
    const std::string &path) const {
  if (path.empty()) return false;
  std::string raw = serialize_full_state_archive(/*force_compress=*/false);
  if (raw.empty()) return false;
  // P27 (P1-9): statvfs free-space pre-check + O_NOFOLLOW + streaming gzdopen +
  // atomic rename swap so large snapshots never corrupt existing archives on
  // ENOSPC.
  std::string parent_dir = ".";
  size_t sl = path.rfind('/');
  if (sl != std::string::npos) {
    parent_dir = (sl == 0) ? "/" : path.substr(0, sl);
  }
  struct statvfs svfs {};
  if (::statvfs(parent_dir.c_str(), &svfs) == 0) {
    uint64_t fr = svfs.f_frsize > 0 ? svfs.f_frsize : svfs.f_bsize;
    uint64_t avail = static_cast<uint64_t>(svfs.f_bavail) * fr;
    if (avail < raw.size() + 1024ULL * 1024ULL) {
      return false;
    }
  }
  static std::atomic<uint64_t> gz_seq{1};
  std::string tmp =
      path + ".tmp." + std::to_string(::getpid()) + "." +
      std::to_string(gz_seq.fetch_add(1, std::memory_order_relaxed));
  int fd = ::open(tmp.c_str(),
                  O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) return false;
  gzFile gzf = ::gzdopen(fd, "wb1");
  if (!gzf) {
    ::close(fd);
    ::unlink(tmp.c_str());
    return false;
  }
  size_t off = 0;
  bool ok = true;
  while (off < raw.size()) {
    unsigned int chunk = static_cast<unsigned int>(
        std::min<size_t>(raw.size() - off, 1ULL << 20));
    int wn = ::gzwrite(gzf, raw.data() + off, chunk);
    if (wn <= 0) {
      ok = false;
      break;
    }
    off += static_cast<size_t>(wn);
  }
  if (::gzclose(gzf) != Z_OK) ok = false;
  if (!ok) {
    ::unlink(tmp.c_str());
    return false;
  }
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    ::unlink(tmp.c_str());
    return false;
  }
  return true;
}

bool OssFsVirtioBridge::restore_full_state_from_gz_file(
    const std::string &path, size_t *restored_handles_out,
    size_t *tombstoned_out, size_t *restored_inodes_out) {
  if (path.empty()) return false;
  int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return false;
  gzFile gzf = ::gzdopen(fd, "rb");
  if (!gzf) {
    ::close(fd);
    return false;
  }
  std::string raw;
  char buf[65536];
  bool overflow = false;
  while (true) {
    int rn = ::gzread(gzf, buf, sizeof(buf));
    if (rn < 0) {
      ::gzclose(gzf);
      return false;
    }
    if (rn == 0) break;
    if (raw.size() + static_cast<size_t>(rn) > kMaxSnapshotArchiveBytes) {
      overflow = true;
      break;
    }
    raw.append(buf, static_cast<size_t>(rn));
  }
  (void)::gzclose(gzf);
  if (overflow || raw.empty()) return false;
  return restore_full_state_archive(raw, restored_handles_out, tombstoned_out,
                                    restored_inodes_out);
}

void OssFsVirtioBridge::start(uint32_t num_workers) {
  if (running_.exchange(true, std::memory_order_acq_rel)) return;
  uint32_t n = std::clamp<uint32_t>(num_workers, 1, 16);
  workers_.clear();
  workers_.reserve(n);
  for (uint32_t i = 0; i < n; ++i) {
    auto w = std::make_unique<Worker>();
    w->wake_fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    Worker *wraw = w.get();
    w->th = std::thread([this, wraw]() { worker_loop(wraw); });
    workers_.push_back(std::move(w));
  }
}

void OssFsVirtioBridge::stop() {
  if (!running_.exchange(false, std::memory_order_acq_rel)) return;
  for (auto &w : workers_) {
    if (w->wake_fd >= 0) {
      uint64_t one = 1;
      ssize_t wn = ::write(w->wake_fd, &one, sizeof(one));
      (void)wn;
    }
  }
  for (auto &w : workers_) {
    if (w->th.joinable()) w->th.join();
    if (w->wake_fd >= 0) {
      ::close(w->wake_fd);
      w->wake_fd = -1;
    }
  }
  workers_.clear();
}

bool OssFsVirtioBridge::submit_async(std::function<void()> task) {
  if (!running_.load(std::memory_order_acquire) || workers_.empty()) {
    return false;
  }
  size_t idx = rr_idx_.fetch_add(1, std::memory_order_relaxed) % workers_.size();
  Worker *w = workers_[idx].get();
  {
    std::lock_guard<std::mutex> lk(w->mu);
    if (!running_.load(std::memory_order_acquire)) return false;
    w->queue.push_back(std::move(task));
  }
  if (w->wake_fd >= 0) {
    uint64_t one = 1;
    ssize_t wn = ::write(w->wake_fd, &one, sizeof(one));
    (void)wn;
  }
  return true;
}

void OssFsVirtioBridge::worker_loop(Worker *w) {
  photon::block_all_signal();
  photon::init(photon::INIT_EVENT_EPOLL, photon::INIT_IO_NONE);
  DEFER(photon::fini());

  while (true) {
    std::deque<std::function<void()>> batch;
    {
      std::lock_guard<std::mutex> lk(w->mu);
      batch.swap(w->queue);
    }
    for (auto &fn : batch) {
      w->active_coros.fetch_add(1, std::memory_order_acq_rel);
      auto *heap_fn = new std::function<void()>(std::move(fn));
      photon::thread_create11(
          [w, heap_fn]() {
            (*heap_fn)();
            delete heap_fn;
            w->active_coros.fetch_sub(1, std::memory_order_release);
          });
    }
    if (!running_.load(std::memory_order_acquire)) {
      std::lock_guard<std::mutex> lk(w->mu);
      if (w->queue.empty()) break;
      continue;
    }
    if (batch.empty() && w->wake_fd >= 0) {
      (void)photon::wait_for_fd_readable(w->wake_fd, photon::Timeout(20000));
      uint64_t drained = 0;
      while (::read(w->wake_fd, &drained, sizeof(drained)) > 0) {
      }
    } else {
      photon::thread_yield();
    }
  }

  while (w->active_coros.load(std::memory_order_acquire) > 0) {
    photon::thread_usleep(1000);
  }
}

bool OssFsVirtioBridge::try_reconstruct_oplog_entry_reply(
    const virtiofs::FuseInHeader &in_hdr, const void *in_payload, size_t in_len,
    void *out_payload, size_t out_cap, size_t *out_len, uint64_t prior_nodeid,
    uint64_t prior_gen, int *rc_out) {
  if (!fs_ || !rc_out) return false;
  const uint64_t entry_ttl = entry_timeout_sec_.load(std::memory_order_acquire);
  const uint64_t attr_ttl = attr_timeout_sec_.load(std::memory_order_acquire);

  auto lookup_or_getattr = [&](std::string_view name, uint64_t *nid_out,
                               struct stat *st_out,
                               bool *took_lookup_ref) -> bool {
    *took_lookup_ref = false;
    if (!name.empty() && fs_->lookup(in_hdr.nodeid, name, nid_out, st_out) == 0) {
      *took_lookup_ref = true;
      return true;
    }
    if (prior_nodeid != 0 && fs_->getattr(prior_nodeid, st_out) == 0) {
      *nid_out = prior_nodeid;
      return true;
    }
    return false;
  };

  if (in_hdr.opcode == FUSE_MKDIR || in_hdr.opcode == FUSE_MKNOD ||
      in_hdr.opcode == FUSE_LINK || in_hdr.opcode == FUSE_SYMLINK) {
    size_t prefix = 0;
    if (in_hdr.opcode == FUSE_MKDIR) {
      prefix = sizeof(struct fuse_mkdir_in);
    } else if (in_hdr.opcode == FUSE_MKNOD) {
      prefix = sizeof(struct fuse_mknod_in);
    } else if (in_hdr.opcode == FUSE_LINK) {
      prefix = sizeof(struct fuse_link_in);
    }
    std::string_view name;
    if (in_payload && in_len > prefix) {
      name = extract_cstr(static_cast<const uint8_t *>(in_payload) + prefix,
                          in_len - prefix);
    }
    uint64_t nid = 0;
    struct stat st {};
    bool took_ref = false;
    if (!lookup_or_getattr(name, &nid, &st, &took_ref)) {
      return false;
    }
    if (!out_payload || out_cap < sizeof(struct fuse_entry_out)) {
      if (took_ref) fs_->forget(nid, 1);
      if (out_len) *out_len = 0;
      *rc_out = -ERANGE;
      return true;
    }
    struct fuse_entry_out eo {};
    fill_fuse_entry_out(nid, st, &eo, entry_ttl, attr_ttl);
    if (prior_gen != 0) eo.generation = prior_gen;
    std::memcpy(out_payload, &eo, sizeof(eo));
    if (out_len) *out_len = sizeof(eo);
    *rc_out = 0;
    return true;
  }

  if (in_hdr.opcode == FUSE_CREATE) {
    if (!in_payload || in_len <= sizeof(struct fuse_create_in)) return false;
    struct fuse_create_in ci {};
    std::memcpy(&ci, in_payload, sizeof(ci));
    std::string_view name = extract_cstr(
        static_cast<const uint8_t *>(in_payload) + sizeof(ci),
        in_len - sizeof(ci));
    uint64_t nid = 0;
    struct stat st {};
    bool took_ref = false;
    if (!lookup_or_getattr(name, &nid, &st, &took_ref)) {
      return false;
    }
    if (!out_payload ||
        out_cap < sizeof(struct fuse_entry_out) + sizeof(struct fuse_open_out)) {
      if (took_ref) fs_->forget(nid, 1);
      if (out_len) *out_len = 0;
      *rc_out = -ERANGE;
      return true;
    }
    const int replay_flags =
        static_cast<int>(ci.flags) & ~(O_CREAT | O_EXCL | O_TRUNC);
    void *fh = nullptr;
    bool keep_cache = false;
    int or_rc = fs_->open(nid, replay_flags, &fh, &keep_cache);
    if (or_rc < 0) {
      if (took_ref) fs_->forget(nid, 1);
      return false;
    }
    struct fuse_entry_out eo {};
    fill_fuse_entry_out(nid, st, &eo, entry_ttl, attr_ttl);
    if (prior_gen != 0) eo.generation = prior_gen;
    struct fuse_open_out oo {};
    oo.fh = track_file_open(nid, replay_flags, fh);
    // P76 (G71-P1-18): Honor mount --direct_io / O_DIRECT (mutually exclusive
    // with FOPEN_KEEP_CACHE) and clear FOPEN_KEEP_CACHE on O_TRUNC.
    const bool want_direct_io =
        direct_io_.load(std::memory_order_acquire) ||
        ((ci.flags & O_DIRECT) != 0);
    if (want_direct_io) {
      oo.open_flags |= FOPEN_DIRECT_IO;
    } else if (keep_cache && (ci.flags & O_TRUNC) == 0) {
      oo.open_flags |= FOPEN_KEEP_CACHE;
    }
    std::memcpy(out_payload, &eo, sizeof(eo));
    std::memcpy(static_cast<uint8_t *>(out_payload) + sizeof(eo), &oo,
                sizeof(oo));
    if (out_len) *out_len = sizeof(eo) + sizeof(oo);
    *rc_out = 0;
    return true;
  }

  return false;
}

void OssFsVirtioBridge::try_reconcile_recovered_ready(
    const virtiofs::FuseInHeader &in_hdr, const void *in_payload, size_t in_len,
    void *out_payload, size_t out_cap, size_t *out_len,
    const DoneOplogMap::ResultEntry &prior, int *rc_io) {
  if (!fs_ || !rc_io) return;
  if ((in_hdr.opcode == FUSE_UNLINK || in_hdr.opcode == FUSE_RMDIR) &&
      *rc_io == -ENOENT) {
    // Recovered kReady unlink/rmdir whose target is already gone on remote.
    if (out_len) *out_len = 0;
    *rc_io = 0;
    return;
  }
  if ((in_hdr.opcode == FUSE_RENAME || in_hdr.opcode == FUSE_RENAME2) &&
      *rc_io == -ENOENT && in_payload) {
    const size_t hdr_sz = (in_hdr.opcode == FUSE_RENAME2)
                              ? sizeof(struct fuse_rename2_in)
                              : sizeof(struct fuse_rename_in);
    if (in_len > hdr_sz) {
      uint64_t newdir = 0;
      if (in_hdr.opcode == FUSE_RENAME2) {
        struct fuse_rename2_in ri {};
        std::memcpy(&ri, in_payload, sizeof(ri));
        newdir = ri.newdir;
      } else {
        struct fuse_rename_in ri {};
        std::memcpy(&ri, in_payload, sizeof(ri));
        newdir = ri.newdir;
      }
      const uint8_t *p = static_cast<const uint8_t *>(in_payload) + hdr_sz;
      const size_t rem = in_len - hdr_sz;
      std::string_view oldname = extract_cstr(p, rem);
      if (oldname.size() + 1 < rem) {
        std::string_view newname =
            extract_cstr(p + oldname.size() + 1, rem - oldname.size() - 1);
        uint64_t dst_nid = 0;
        struct stat dst_st {};
        if (!newname.empty() &&
            fs_->lookup(newdir, newname, &dst_nid, &dst_st) == 0) {
          fs_->forget(dst_nid, 1);
          uint64_t src_nid = 0;
          struct stat src_st {};
          int sr = fs_->lookup(in_hdr.nodeid, oldname, &src_nid, &src_st);
          if (sr == 0) {
            fs_->forget(src_nid, 1);
          } else if (sr == -ENOENT) {
            if (out_len) *out_len = 0;
            *rc_io = 0;
          }
        }
      }
    }
    return;
  }
  if ((in_hdr.opcode == FUSE_MKDIR || in_hdr.opcode == FUSE_SYMLINK ||
       in_hdr.opcode == FUSE_MKNOD || in_hdr.opcode == FUSE_LINK ||
       in_hdr.opcode == FUSE_CREATE) &&
      *rc_io == -EEXIST) {
    int recon_rc = *rc_io;
    if (try_reconstruct_oplog_entry_reply(in_hdr, in_payload, in_len,
                                          out_payload, out_cap, out_len,
                                          prior.nodeid, prior.generation,
                                          &recon_rc)) {
      *rc_io = recon_rc;
    }
  }
}

virtiofs::FuseOpcodeHandler OssFsVirtioBridge::make_direct_handler() {
  return [this](const virtiofs::FuseInHeader &in_hdr, const void *in_payload,
                size_t in_len, void *out_payload, size_t out_cap,
                size_t *out_len) -> int {
    // P45-11: Capture stack-owned transport exec context BEFORE any Photon
    // yield so slot_id and post-used-ring-publish callback stay coroutine-safe.
    virtiofs::VirtioRequestExecContext *req_exec_ctx =
        virtiofs::take_current_request_exec_ctx();
    const uint32_t transport_slot_id =
        req_exec_ctx ? req_exec_ctx->slot_id : 0u;

    VirtioAccessLogGuard access_log(in_hdr.opcode, in_hdr.nodeid, in_len);
    const uint64_t t0_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    int rc = -EIO;
    // P43-2 + P45-11: Wire OpLogStore crash-recovery idempotency dedup across
    // ALL non-idempotent VirtioFS mutating ops (UNLINK / RMDIR / RENAME /
    // RENAME2 / CREATE / MKDIR / SYMLINK / MKNOD / LINK) with real transport
    // slot_id, kReady recovery reconciliation, and post-used-ring-publish
    // mark_fuse_oplog_reclaimable deferral.
    const bool use_oplog =
        (in_hdr.unique != 0 && is_oplog_mutating_opcode(in_hdr.opcode));
    OssFs *oss_fs_oplog = use_oplog ? dynamic_cast<OssFs *>(fs_) : nullptr;
    const bool oplog_active =
        (oss_fs_oplog != nullptr &&
         ((oss_fs_oplog->oplog_store() &&
           oss_fs_oplog->oplog_store()->is_open()) ||
          oss_fs_oplog->mmap_node_table() != nullptr));
    uint32_t oplog_slot = UINT32_MAX;
    bool oplog_dedup_hit = false;
    bool oplog_recovered_ready = false;
    DoneOplogMap::ResultEntry prior{};
    if (oplog_active) {
      if (oss_fs_oplog->dedup_fuse_oplog_lookup(
              in_hdr.unique, in_hdr.opcode, &prior, transport_slot_id)) {
        if (prior.state == OplogState::kDone) {
          if (prior.err < 0 || in_hdr.opcode == FUSE_UNLINK ||
              in_hdr.opcode == FUSE_RMDIR || in_hdr.opcode == FUSE_RENAME ||
              in_hdr.opcode == FUSE_RENAME2) {
            if (out_len) *out_len = 0;
            rc = prior.err;
            oplog_dedup_hit = true;
          } else {
            int replay_rc = 0;
            if (try_reconstruct_oplog_entry_reply(
                    in_hdr, in_payload, in_len, out_payload, out_cap, out_len,
                    prior.nodeid, prior.generation, &replay_rc)) {
              rc = replay_rc;
              oplog_dedup_hit = true;
            }
          }
        } else if (prior.state == OplogState::kReady) {
          // Recovered pre-crash kReady slot: do NOT call write_ready (-EEXIST);
          // run/reconcile idempotently and overwrite via record_fuse_oplog_done.
          oplog_recovered_ready = true;
        }
      } else {
        (void)oss_fs_oplog->record_fuse_oplog_ready(
            in_hdr.unique, in_hdr.opcode, in_hdr.nodeid, 0, &oplog_slot,
            transport_slot_id);
      }
    }
    if (!oplog_dedup_hit) {
      try {
        rc = execute_on_photon(in_hdr, in_payload, in_len, out_payload, out_cap,
                               out_len);
      } catch (const std::bad_alloc &) {
        if (out_len) *out_len = 0;
        LOG_ERROR("VirtioBridge caught std::bad_alloc on opcode `", in_hdr.opcode);
        rc = -ENOMEM;
      }
      if (oplog_recovered_ready) {
        try_reconcile_recovered_ready(in_hdr, in_payload, in_len, out_payload,
                                      out_cap, out_len, prior, &rc);
      }
      if (oplog_active) {
        uint64_t done_nodeid = in_hdr.nodeid;
        uint64_t done_gen = 0;
        if (rc == 0 && out_payload && out_len &&
            *out_len >= sizeof(struct fuse_entry_out) &&
            (in_hdr.opcode == FUSE_MKDIR || in_hdr.opcode == FUSE_SYMLINK ||
             in_hdr.opcode == FUSE_MKNOD || in_hdr.opcode == FUSE_LINK ||
             in_hdr.opcode == FUSE_CREATE)) {
          struct fuse_entry_out eo {};
          std::memcpy(&eo, out_payload, sizeof(eo));
          if (eo.nodeid != 0) {
            done_nodeid = eo.nodeid;
            done_gen = eo.generation;
          }
        }
        oss_fs_oplog->record_fuse_oplog_done(in_hdr.unique, in_hdr.opcode, rc,
                                             done_nodeid, done_gen, oplog_slot,
                                             transport_slot_id);
      }
    }
    if (oplog_active) {
      const uint64_t uq = in_hdr.unique;
      const uint32_t op = in_hdr.opcode;
      auto reclaim_fn = [oss_fs_oplog, uq, op, oplog_slot,
                         transport_slot_id]() {
        oss_fs_oplog->mark_fuse_oplog_reclaimable(uq, op, oplog_slot,
                                                  transport_slot_id);
      };
      if (req_exec_ctx) {
        req_exec_ctx->post_publish_cb = std::move(reclaim_fn);
      } else {
        reclaim_fn();
      }
    }
    const uint64_t t1_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    const uint64_t lat_us = (t1_us >= t0_us) ? (t1_us - t0_us) : 0;
    Metric::record_fuse_op_latency_us(
        fuse_op_name(virtio_opcode_to_tracked_op(in_hdr.opcode)), "virtiofs",
        lat_us, rc);
    if (in_hdr.opcode == FUSE_READ) {
      Metric::record_io_size_latency_us(out_len ? *out_len : 0, lat_us);
    } else if (in_hdr.opcode == FUSE_WRITE) {
      const uint64_t wbytes =
          in_len > sizeof(struct fuse_write_in)
              ? (in_len - sizeof(struct fuse_write_in))
              : 0;
      Metric::record_io_size_latency_us(wbytes, lat_us);
    }
    access_log.finish(rc, out_len ? *out_len : 0);
    return rc;
  };
}

virtiofs::FuseIovHandler OssFsVirtioBridge::make_direct_iov_handler() {
  return [this](const virtiofs::FuseInHeader &in_hdr,
                const struct iovec *in_payload_iov, int in_payload_cnt,
                size_t in_payload_len, const struct iovec *out_payload_iov,
                int out_payload_cnt, size_t out_payload_cap,
                size_t *out_len) -> int {
    // P45-11: Capture stack-owned transport exec context BEFORE any Photon
    // yield for slot_id + deferred post-used-ring-publish OpLog reclaim.
    virtiofs::VirtioRequestExecContext *req_exec_ctx =
        virtiofs::take_current_request_exec_ctx();
    const uint32_t transport_slot_id =
        req_exec_ctx ? req_exec_ctx->slot_id : 0u;

    VirtioAccessLogGuard access_log(in_hdr.opcode, in_hdr.nodeid,
                                    in_payload_len);
    const uint64_t t0_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    int rc = -EIO;
    const bool use_oplog =
        (in_hdr.unique != 0 && is_oplog_mutating_opcode(in_hdr.opcode));
    OssFs *oss_fs_oplog = use_oplog ? dynamic_cast<OssFs *>(fs_) : nullptr;
    const bool oplog_active =
        (oss_fs_oplog != nullptr &&
         ((oss_fs_oplog->oplog_store() &&
           oss_fs_oplog->oplog_store()->is_open()) ||
          oss_fs_oplog->mmap_node_table() != nullptr));
    uint32_t oplog_slot = UINT32_MAX;
    bool oplog_dedup_hit = false;
    if (oplog_active) {
      DoneOplogMap::ResultEntry prior{};
      if (oss_fs_oplog->dedup_fuse_oplog_lookup(
              in_hdr.unique, in_hdr.opcode, &prior, transport_slot_id) &&
          prior.state == OplogState::kDone &&
          (prior.err < 0 || in_hdr.opcode == FUSE_UNLINK ||
           in_hdr.opcode == FUSE_RMDIR || in_hdr.opcode == FUSE_RENAME ||
           in_hdr.opcode == FUSE_RENAME2)) {
        if (out_len) *out_len = 0;
        rc = prior.err;
        oplog_dedup_hit = true;
      }
    }
    if (!oplog_dedup_hit) {
      try {
        rc = execute_iov_on_photon(in_hdr, in_payload_iov, in_payload_cnt,
                                   in_payload_len, out_payload_iov,
                                   out_payload_cnt, out_payload_cap, out_len);
      } catch (const std::bad_alloc &) {
        if (out_len) *out_len = 0;
        LOG_ERROR("VirtioBridge IOV caught std::bad_alloc on opcode `",
                  in_hdr.opcode);
        rc = -ENOMEM;
      }
      if (oplog_active && rc != -EAGAIN) {
        oss_fs_oplog->record_fuse_oplog_done(in_hdr.unique, in_hdr.opcode, rc,
                                             in_hdr.nodeid, 0, oplog_slot,
                                             transport_slot_id);
      }
    }
    if (oplog_active && rc != -EAGAIN) {
      const uint64_t uq = in_hdr.unique;
      const uint32_t op = in_hdr.opcode;
      auto reclaim_fn = [oss_fs_oplog, uq, op, oplog_slot,
                         transport_slot_id]() {
        oss_fs_oplog->mark_fuse_oplog_reclaimable(uq, op, oplog_slot,
                                                  transport_slot_id);
      };
      if (req_exec_ctx) {
        req_exec_ctx->post_publish_cb = std::move(reclaim_fn);
      } else {
        reclaim_fn();
      }
    }
    if (rc != -EAGAIN) {
      const uint64_t t1_us = static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::microseconds>(
              std::chrono::steady_clock::now().time_since_epoch())
              .count());
      const uint64_t lat_us = (t1_us >= t0_us) ? (t1_us - t0_us) : 0;
      Metric::record_fuse_op_latency_us(
          fuse_op_name(virtio_opcode_to_tracked_op(in_hdr.opcode)), "virtiofs",
          lat_us, rc);
      if (in_hdr.opcode == FUSE_READ) {
        Metric::record_io_size_latency_us(out_len ? *out_len : 0, lat_us);
      } else if (in_hdr.opcode == FUSE_WRITE) {
        const uint64_t wbytes =
            in_payload_len > sizeof(struct fuse_write_in)
                ? (in_payload_len - sizeof(struct fuse_write_in))
                : 0;
        Metric::record_io_size_latency_us(wbytes, lat_us);
      }
    }
    access_log.finish(rc, out_len ? *out_len : 0, rc == -EAGAIN);
    return rc;
  };
}

int OssFsVirtioBridge::execute_iov_on_photon(
    const virtiofs::FuseInHeader &in_hdr, const struct iovec *in_payload_iov,
    int in_payload_cnt, size_t in_payload_len,
    const struct iovec *out_payload_iov, int out_payload_cnt,
    size_t out_payload_cap, size_t *out_len) {
  *out_len = 0;
  if (!fs_) return -ENODEV;

  virtiofs::FuseInHeader eff_hdr = in_hdr;
  if (auto *pmg = active_premount_guard()) {
    const auto phase = pmg->phase();
    if (phase == PreMountGuardFs::Phase::kFreezing) return -EAGAIN;
    if (phase == PreMountGuardFs::Phase::kGuardActive) return -EROFS;
    int tr = pmg->translate_in_nodeid(in_hdr.nodeid, &eff_hdr.nodeid);
    if (tr != 0) return tr;
  }

  if (eff_hdr.opcode == FUSE_READ) {
    if (in_payload_len < sizeof(struct fuse_read_in)) return -EINVAL;
    struct fuse_read_in ri {};
    read_bytes_from_iovs(in_payload_iov, in_payload_cnt, 0, &ri, sizeof(ri));
    int qr = enforce_virtio_qos(mount_id_, FUSE_READ,
                                std::min<size_t>(ri.size, out_payload_cap));
    if (qr < 0) return qr;
    void *live_fh = nullptr;
    bool is_dead = false;
    if (!resolve_file_fh(ri.fh, &live_fh, &is_dead) || is_dead) return -ESTALE;
    size_t want = std::min<size_t>(ri.size, out_payload_cap);
    if (want == 0 || out_payload_cnt <= 0) {
      *out_len = 0;
      return 0;
    }
    if (out_payload_cnt == 1) {
      ssize_t n = fs_->read_into(
          eff_hdr.nodeid, live_fh,
          static_cast<char *>(out_payload_iov[0].iov_base), want,
          static_cast<off_t>(ri.offset));
      if (n != -ENOSYS) {
        if (n < 0) return static_cast<int>(n);
        *out_len = static_cast<size_t>(n);
        return 0;
      }
    }
    // Scatter-gather zero-staging-copy read directly into guest DMA iovecs.
    int dst_idx = 0;
    size_t dst_off = 0;
    size_t total_copied = 0;
    ssize_t n = fs_->read(
        eff_hdr.nodeid, live_fh, want, static_cast<off_t>(ri.offset),
        [&](void *src_buf, size_t chunk_len) {
          if (!src_buf || chunk_len == 0 || total_copied >= want) return;
          size_t take = std::min(chunk_len, want - total_copied);
          total_copied += write_bytes_to_iovs(out_payload_iov, out_payload_cnt,
                                              src_buf, take, &dst_idx,
                                              &dst_off);
        });
    if (n == -ENOSYS) return -EAGAIN;
    if (n < 0) return static_cast<int>(n);
    *out_len = total_copied;
    return 0;
  }

  if (eff_hdr.opcode == FUSE_WRITE) {
    if (in_payload_len < sizeof(struct fuse_write_in)) return -EINVAL;
    if (out_payload_cap < sizeof(struct fuse_write_out)) return -ERANGE;
    struct fuse_write_in wi {};
    read_bytes_from_iovs(in_payload_iov, in_payload_cnt, 0, &wi, sizeof(wi));
    int qr = enforce_virtio_qos(
        mount_id_, FUSE_WRITE,
        std::min<size_t>(wi.size, in_payload_len - sizeof(wi)));
    if (qr < 0) return qr;
    void *live_fh = nullptr;
    bool is_dead = false;
    if (!resolve_file_fh(wi.fh, &live_fh, &is_dead) || is_dead) return -ESTALE;
    size_t avail = in_payload_len - sizeof(wi);
    size_t to_write = std::min<size_t>(wi.size, avail);

    std::vector<struct iovec> data_segs;
    data_segs.reserve(static_cast<size_t>(std::max(1, in_payload_cnt)));
    size_t rem_skip = sizeof(wi);
    size_t rem_data = to_write;
    for (int i = 0; i < in_payload_cnt && rem_data > 0; ++i) {
      if (rem_skip >= in_payload_iov[i].iov_len) {
        rem_skip -= in_payload_iov[i].iov_len;
        continue;
      }
      size_t seg_avail = in_payload_iov[i].iov_len - rem_skip;
      size_t take = std::min(seg_avail, rem_data);
      data_segs.push_back(iovec{
          static_cast<uint8_t *>(in_payload_iov[i].iov_base) + rem_skip, take});
      rem_skip = 0;
      rem_data -= take;
    }

    ssize_t n = 0;
    bool kill_priv_already_handled = false;
    const bool kp = (wi.write_flags & kFuseWriteKillPriv) != 0;
    if (data_segs.empty()) {
      n = 0;
    } else if (data_segs.size() == 1) {
      // P65 (G63-P0-23): Pass explicit FUSE_WRITE_KILL_PRIV to
      // write_with_kill_priv() and avoid double killpriv when handled by fs_.
      n = fs_->write_with_kill_priv(
          eff_hdr.nodeid, live_fh,
          static_cast<const char *>(data_segs[0].iov_base),
          data_segs[0].iov_len, static_cast<off_t>(wi.offset), kp);
      kill_priv_already_handled = fs_->handles_write_kill_priv();
    } else {
      // Multi-page guest write -> fuse_bufvec with zero staging copy.
      const size_t cnt = data_segs.size();
      std::vector<uint8_t> storage(
          sizeof(struct fuse_bufvec) + (cnt - 1) * sizeof(struct fuse_buf), 0);
      auto *bufv = reinterpret_cast<struct fuse_bufvec *>(storage.data());
      bufv->count = cnt;
      bufv->idx = 0;
      bufv->off = 0;
      for (size_t i = 0; i < cnt; ++i) {
        bufv->buf[i].size = data_segs[i].iov_len;
        bufv->buf[i].flags = static_cast<enum fuse_buf_flags>(0);
        bufv->buf[i].mem = data_segs[i].iov_base;
        bufv->buf[i].fd = -1;
        bufv->buf[i].pos = 0;
      }
      n = fs_->write_buf_with_kill_priv(eff_hdr.nodeid, live_fh, bufv,
                                        static_cast<off_t>(wi.offset), kp);
      if (n == -ENOSYS) {
        // Fallback to flat contiguous write handler for minimal test mocks.
        return -EAGAIN;
      }
      // P54 (P1-28): write_buf_with_kill_priv already cleared SUID/SGID/cap.
      kill_priv_already_handled = fs_->handles_write_kill_priv();
    }
    if (n < 0) return static_cast<int>(n);
    if (n > 0 && !kill_priv_already_handled) {
      maybe_kill_priv_on_write(fs_, eff_hdr, wi.write_flags);
    }
    struct fuse_write_out wo {};
    wo.size = static_cast<uint32_t>(n);
    write_bytes_to_iovs(out_payload_iov, out_payload_cnt, &wo, sizeof(wo),
                        nullptr, nullptr);
    *out_len = sizeof(wo);
    return 0;
  }

  return -EAGAIN;
}

virtiofs::FuseOpcodeHandler OssFsVirtioBridge::make_handler() {
  return [this](const virtiofs::FuseInHeader &in_hdr, const void *in_payload,
                size_t in_len, void *out_payload, size_t out_cap,
                size_t *out_len) -> int {
    if (!running_.load(std::memory_order_acquire)) return -ENODEV;
    // P45-6: Heap-allocate SyncCallState + owned input/output buffers in a
    // shared_ptr captured by value so returning -ESHUTDOWN on shutdown timeout
    // NEVER causes stack or caller-buffer UAF while the worker coroutine exits.
    struct SyncCallState {
      std::mutex mu;
      std::condition_variable cv;
      bool done = false;
      bool abandoned = false;
      int rc = -EIO;
      size_t local_out_len = 0;
      virtiofs::FuseInHeader hdr{};
      std::vector<uint8_t> in_buf;
      std::vector<uint8_t> out_buf;
    };
    std::shared_ptr<SyncCallState> state;
    try {
      state = std::make_shared<SyncCallState>();
      state->hdr = in_hdr;
      if (in_payload && in_len > 0) {
        const auto *p = static_cast<const uint8_t *>(in_payload);
        state->in_buf.assign(p, p + in_len);
      }
      if (out_payload && out_cap > 0) {
        state->out_buf.resize(out_cap);
      }
    } catch (const std::bad_alloc &) {
      if (out_len) *out_len = 0;
      return -ENOMEM;
    }
    if (!submit_async([this, state]() {
          const void *in_ptr =
              state->in_buf.empty() ? nullptr : state->in_buf.data();
          const size_t in_sz = state->in_buf.size();
          void *out_ptr =
              state->out_buf.empty() ? nullptr : state->out_buf.data();
          const size_t out_sz = state->out_buf.size();
          VirtioAccessLogGuard access_log(state->hdr.opcode, state->hdr.nodeid,
                                          in_sz);
          int rc = -EIO;
          size_t local_out_len = 0;
          try {
            rc = execute_on_photon(state->hdr, in_ptr, in_sz, out_ptr, out_sz,
                                   &local_out_len);
          } catch (const std::bad_alloc &) {
            local_out_len = 0;
            rc = -ENOMEM;
          }
          access_log.finish(rc, local_out_len);
          bool notify = false;
          {
            std::lock_guard<std::mutex> lk(state->mu);
            state->rc = rc;
            state->local_out_len = local_out_len;
            state->done = true;
            notify = !state->abandoned;
          }
          if (notify) {
            state->cv.notify_one();
          }
        })) {
      return -ESHUTDOWN;
    }
    std::unique_lock<std::mutex> lk(state->mu);
    while (!state->done) {
      if (!state->cv.wait_for(lk, std::chrono::milliseconds(50),
                              [&]() { return state->done; }) &&
          !running_.load(std::memory_order_acquire)) {
        state->abandoned = true;
        return -ESHUTDOWN;
      }
    }
    if (out_payload && !state->out_buf.empty() && state->local_out_len > 0) {
      const size_t copy_n = std::min(state->local_out_len, out_cap);
      std::memcpy(out_payload, state->out_buf.data(), copy_n);
    }
    if (out_len) *out_len = state->local_out_len;
    return state->rc;
  };
}

PreMountGuardFs *OssFsVirtioBridge::active_premount_guard() const {
  if (__builtin_expect(oss_fs_ != nullptr, 1)) {
    auto &pmg = oss_fs_->premount_guard();
    if (__builtin_expect(pmg.is_intercepting(), 0)) {
      return &pmg;
    }
  }
  return nullptr;
}

int OssFsVirtioBridge::execute_premount_guard_op(
    PreMountGuardFs *pmg, const virtiofs::FuseInHeader &in_hdr,
    const void *in_payload, size_t in_len, void *out_payload, size_t out_cap,
    size_t *out_len) {
  const uint64_t entry_ttl = entry_timeout_sec_.load(std::memory_order_acquire);
  const uint64_t attr_ttl = attr_timeout_sec_.load(std::memory_order_acquire);
  switch (in_hdr.opcode) {
    case FUSE_LOOKUP: {
      std::string_view name = extract_cstr(in_payload, in_len);
      PreMountGuardFs::PlaceholderDir dir;
      int r = pmg->lookup_placeholder(in_hdr.nodeid, name, &dir);
      if (r < 0) return r;
      struct stat st {};
      r = pmg->getattr_placeholder(dir.wire_nodeid, &st);
      if (r < 0) return r;
      if (out_cap < sizeof(struct fuse_entry_out)) return -ERANGE;
      struct fuse_entry_out eo {};
      fill_fuse_entry_out(dir.wire_nodeid, st, &eo, entry_ttl, attr_ttl);
      std::memcpy(out_payload, &eo, sizeof(eo));
      *out_len = sizeof(eo);
      return 0;
    }
    case FUSE_GETATTR: {
      struct stat st {};
      int r = pmg->getattr_placeholder(in_hdr.nodeid, &st);
      if (r < 0) return r;
      if (out_cap < sizeof(struct fuse_attr_out)) return -ERANGE;
      struct fuse_attr_out ao {};
      ao.attr_valid = attr_ttl;
      fill_fuse_attr(st, &ao.attr);
      std::memcpy(out_payload, &ao, sizeof(ao));
      *out_len = sizeof(ao);
      return 0;
    }
    case kFuseOpStatx: {
      if (in_len < sizeof(VirtioFuseStatxIn)) return -EINVAL;
      if (out_cap < sizeof(VirtioFuseStatxOut)) return -ERANGE;
      struct stat st {};
      int r = pmg->getattr_placeholder(in_hdr.nodeid, &st);
      if (r < 0) return r;
      VirtioFuseStatxOut so {};
      so.attr_valid = attr_ttl;
      so.stat.mask = kStatxBasicStats;
      so.stat.blksize = 4096;
      so.stat.nlink = static_cast<uint32_t>(st.st_nlink);
      so.stat.uid = st.st_uid;
      so.stat.gid = st.st_gid;
      so.stat.mode = static_cast<uint16_t>(st.st_mode);
      so.stat.ino = st.st_ino;
      so.stat.size = static_cast<uint64_t>(st.st_size);
      so.stat.blocks = static_cast<uint64_t>(st.st_blocks);
      std::memcpy(out_payload, &so, sizeof(so));
      *out_len = sizeof(so);
      return 0;
    }
    case FUSE_MKDIR: {
      if (in_len <= sizeof(struct fuse_mkdir_in)) return -EINVAL;
      struct fuse_mkdir_in mi {};
      std::memcpy(&mi, in_payload, sizeof(mi));
      std::string_view name = extract_cstr(
          static_cast<const uint8_t *>(in_payload) + sizeof(mi),
          in_len - sizeof(mi));
      uint64_t wire_ino = 0;
      const mode_t eff_mode = (mi.mode & ~mi.umask) & 07777;
      int r = pmg->mkdir_placeholder(in_hdr.nodeid, name, eff_mode, &wire_ino);
      if (r < 0) return r;
      struct stat st {};
      r = pmg->getattr_placeholder(wire_ino, &st);
      if (r < 0) return r;
      if (out_cap < sizeof(struct fuse_entry_out)) return -ERANGE;
      struct fuse_entry_out eo {};
      fill_fuse_entry_out(wire_ino, st, &eo, entry_ttl, attr_ttl);
      std::memcpy(out_payload, &eo, sizeof(eo));
      *out_len = sizeof(eo);
      return 0;
    }
    case FUSE_RMDIR: {
      std::string_view name = extract_cstr(in_payload, in_len);
      return pmg->rmdir_placeholder(in_hdr.nodeid, name);
    }
    case FUSE_OPENDIR: {
      if (out_cap < sizeof(struct fuse_open_out)) return -ERANGE;
      int r = pmg->opendir_placeholder(in_hdr.nodeid);
      if (r < 0) return r;
      struct fuse_open_out oo {};
      oo.fh = PreMountGuardFs::kPlaceholderDirFhTag | in_hdr.nodeid;
      std::memcpy(out_payload, &oo, sizeof(oo));
      *out_len = sizeof(oo);
      return 0;
    }
    case FUSE_READDIR:
    case FUSE_READDIRPLUS: {
      if (in_len < sizeof(struct fuse_read_in)) return -EINVAL;
      struct fuse_read_in ri {};
      std::memcpy(&ri, in_payload, sizeof(ri));
      struct stat self_st {};
      int r = pmg->getattr_placeholder(in_hdr.nodeid, &self_st);
      if (r < 0) return r;
      struct stat parent_st {};
      const uint64_t parent_ino = pmg->parent_placeholder_ino(in_hdr.nodeid);
      if (pmg->getattr_placeholder(parent_ino, &parent_st) != 0) {
        parent_st = self_st;
        parent_st.st_ino = parent_ino;
      }
      auto children = pmg->list_children(in_hdr.nodeid);
      ReaddirPackCtx pctx;
      pctx.buf = static_cast<uint8_t *>(out_payload);
      pctx.cap = std::min<size_t>(ri.size, out_cap);
      pctx.plus = (in_hdr.opcode == FUSE_READDIRPLUS);
      pctx.entry_valid = entry_ttl;
      pctx.attr_valid = attr_ttl;
      const uint64_t start_idx = ri.offset;
      if (start_idx == 0) {
        if (virtio_readdir_filler(&pctx, in_hdr.nodeid, ".", &self_st, 1) < 0) {
          *out_len = pctx.pos;
          return 0;
        }
      }
      if (start_idx <= 1) {
        if (virtio_readdir_filler(&pctx, parent_ino, "..", &parent_st, 2) < 0) {
          *out_len = pctx.pos;
          return 0;
        }
      }
      for (size_t i = 0; i < children.size(); ++i) {
        const uint64_t entry_idx = 2ULL + i;
        if (entry_idx < start_idx) continue;
        struct stat cst {};
        if (pmg->getattr_placeholder(children[i].wire_nodeid, &cst) != 0) {
          continue;
        }
        if (virtio_readdir_filler(&pctx, children[i].wire_nodeid,
                                  children[i].name.c_str(), &cst,
                                  static_cast<off_t>(entry_idx + 1)) < 0) {
          break;
        }
      }
      *out_len = pctx.pos;
      return 0;
    }
    case FUSE_STATFS: {
      if (out_cap < sizeof(struct fuse_statfs_out)) return -ERANGE;
      struct statvfs st {};
      int r = pmg->statfs_placeholder(&st);
      if (r < 0) return r;
      struct fuse_statfs_out so {};
      so.st.blocks = st.f_blocks;
      so.st.bfree = st.f_bfree;
      so.st.bavail = st.f_bavail;
      so.st.files = st.f_files;
      so.st.ffree = st.f_ffree;
      so.st.bsize = static_cast<uint32_t>(st.f_bsize);
      so.st.namelen = static_cast<uint32_t>(st.f_namemax);
      so.st.frsize = static_cast<uint32_t>(st.f_frsize);
      std::memcpy(out_payload, &so, sizeof(so));
      *out_len = sizeof(so);
      return 0;
    }
    case FUSE_IOCTL: {
      if (in_len < sizeof(struct fuse_ioctl_in)) return -EINVAL;
      struct fuse_ioctl_in ioi {};
      std::memcpy(&ioi, in_payload, sizeof(ioi));
      if ((ioi.flags & FUSE_IOCTL_DIR) != 0 && !is_ioctl_dir_negotiated()) {
        return -ENOTTY;
      }
      struct stat st {};
      if (pmg->getattr_placeholder(in_hdr.nodeid, &st) != 0) return -ENOENT;
      if (ioi.cmd == static_cast<uint32_t>(FSX_IOC_GET_DIR_STATE)) {
        if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
        if (ioi.out_size < sizeof(struct fsx_dir_state_info)) return -EINVAL;
        if (out_cap < sizeof(struct fuse_ioctl_out) +
                          sizeof(struct fsx_dir_state_info)) {
          return -ERANGE;
        }
        struct fsx_dir_state_info info {};
        info.version = FSX_DIR_STATE_ABI_VERSION;
        info.nodeid = in_hdr.nodeid;
        info.flags = FSX_DIR_STATE_FLAG_IS_DIR;
        info.generation = (in_hdr.nodeid != 0) ? 1ULL : 0ULL;
        struct fuse_ioctl_out ioo {};
        ioo.result = 0;
        std::memcpy(out_payload, &ioo, sizeof(ioo));
        std::memcpy(static_cast<uint8_t *>(out_payload) + sizeof(ioo), &info,
                    sizeof(info));
        *out_len = sizeof(ioo) + sizeof(info);
        return 0;
      }
      return handle_fuse_ioctl_cmd(ioi.cmd, ioi.flags, ioi.out_size,
                                   out_payload, out_cap, out_len);
    }
    case FUSE_RELEASEDIR:
    case FUSE_FSYNCDIR:
    case FUSE_FORGET:
    case FUSE_BATCH_FORGET:
    case FUSE_ACCESS:
    case FUSE_INTERRUPT:
      return 0;
    default:
      return -EROFS;
  }
}

int OssFsVirtioBridge::execute_on_photon(
    const virtiofs::FuseInHeader &in_hdr, const void *in_payload, size_t in_len,
    void *out_payload, size_t out_cap, size_t *out_len) {
  RequestStageTraceGuard vio_st(RequestStage38::kVirtioIngress);
  *out_len = 0;
  if (!fs_) return -ENODEV;

  PreMountGuardFs *pmg = active_premount_guard();
  virtiofs::FuseInHeader eff_hdr = in_hdr;
  if (__builtin_expect(pmg != nullptr, 0)) {
    const auto phase = pmg->phase();
    if (phase == PreMountGuardFs::Phase::kFreezing) {
      if (in_hdr.opcode == FUSE_FORGET || in_hdr.opcode == FUSE_BATCH_FORGET ||
          in_hdr.opcode == FUSE_RELEASE || in_hdr.opcode == FUSE_RELEASEDIR ||
          in_hdr.opcode == FUSE_INTERRUPT) {
        return 0;
      }
      // P65 (G63-P0-26): Allow read-only placeholder queries during kFreezing
      // matching native FUSE (`fuse_adapter_ll.cpp`), while mutating ops
      // return -EAGAIN.
      if (in_hdr.opcode == FUSE_LOOKUP || in_hdr.opcode == FUSE_GETATTR ||
          in_hdr.opcode == kFuseOpStatx || in_hdr.opcode == FUSE_OPENDIR ||
          in_hdr.opcode == FUSE_READDIR || in_hdr.opcode == FUSE_READDIRPLUS ||
          in_hdr.opcode == FUSE_STATFS || in_hdr.opcode == FUSE_ACCESS ||
          in_hdr.opcode == FUSE_IOCTL) {
        return execute_premount_guard_op(pmg, in_hdr, in_payload, in_len,
                                         out_payload, out_cap, out_len);
      }
      return -EAGAIN;
    }
    if (phase == PreMountGuardFs::Phase::kGuardActive) {
      return execute_premount_guard_op(pmg, in_hdr, in_payload, in_len,
                                       out_payload, out_cap, out_len);
    }
    // kBackendActive (or persisted proxy loaded): translate wire -> backend
    // and enforce retired wire ID `-ESTALE` fence.
    if (in_hdr.opcode == FUSE_FORGET) {
      if (pmg->is_pinned_placeholder(in_hdr.nodeid)) return 0;
      uint64_t bid = 0;
      int tr = pmg->translate_in_nodeid(in_hdr.nodeid, &bid);
      if (tr == -ESTALE) return 0;
      if (tr != 0) return tr;
      eff_hdr.nodeid = bid;
    } else if (in_hdr.opcode != FUSE_BATCH_FORGET &&
               in_hdr.opcode != FUSE_STATFS &&
               in_hdr.opcode != FUSE_INTERRUPT &&
               in_hdr.opcode != kFuseOpSyncfs) {
      uint64_t bid = 0;
      int tr = pmg->translate_in_nodeid(in_hdr.nodeid, &bid);
      if (tr != 0) {
        if (in_hdr.opcode == FUSE_RELEASEDIR && tr == -ESTALE) return 0;
        return tr;
      }
      eff_hdr.nodeid = bid;
    }
  }
  auto out_nodeid = [&](uint64_t backend_id) -> uint64_t {
    return (pmg && backend_id > PreMountGuardFs::kRootNodeId)
               ? pmg->translate_out_nodeid(backend_id)
               : backend_id;
  };
  auto translate_out_stat = [&](struct stat *st_io) {
    if (pmg && st_io && st_io->st_ino > PreMountGuardFs::kRootNodeId) {
      st_io->st_ino = pmg->translate_out_nodeid(st_io->st_ino);
    }
  };

  const uint64_t entry_ttl = entry_timeout_sec_.load(std::memory_order_acquire);
  const uint64_t attr_ttl = attr_timeout_sec_.load(std::memory_order_acquire);
  const uint64_t neg_ttl = negative_timeout_sec_.load(std::memory_order_acquire);

  {
    int open_flags_hint = 0;
    size_t io_bytes_hint = in_len;
    if (eff_hdr.opcode == FUSE_OPEN && in_len >= sizeof(struct fuse_open_in)) {
      struct fuse_open_in oi {};
      std::memcpy(&oi, in_payload, sizeof(oi));
      open_flags_hint = static_cast<int>(oi.flags);
    } else if (eff_hdr.opcode == FUSE_READ &&
               in_len >= sizeof(struct fuse_read_in)) {
      struct fuse_read_in ri {};
      std::memcpy(&ri, in_payload, sizeof(ri));
      io_bytes_hint = std::min<size_t>(ri.size, out_cap);
    } else if (eff_hdr.opcode == FUSE_WRITE &&
               in_len >= sizeof(struct fuse_write_in)) {
      struct fuse_write_in wi {};
      std::memcpy(&wi, in_payload, sizeof(wi));
      io_bytes_hint = std::min<size_t>(wi.size, in_len - sizeof(wi));
    }
    int qr = enforce_virtio_qos(mount_id_, eff_hdr.opcode, io_bytes_hint,
                                open_flags_hint);
    if (qr < 0) return qr;
  }

  switch (eff_hdr.opcode) {
    case FUSE_LOOKUP: {
      std::string_view name = extract_cstr(in_payload, in_len);
      uint64_t nodeid = 0;
      struct stat st {};
      int r = fs_->lookup(eff_hdr.nodeid, name, &nodeid, &st);
      // P65 (G63-P1-15): ALWAYS consume TLS negative-TTL clamp even on non-ENOENT
      // outcomes so stale TLS clamps never leak into subsequent lookups, and
      // never turn a configured neg_ttl==0 into a positive negative TTL!
      const double clamp = fs_->consume_lookup_negative_ttl_clamp_sec();
      if (r < 0) {
        if (r == -ENOENT) {
          double eff_neg = static_cast<double>(neg_ttl);
          if (eff_neg > 0.0 && clamp >= 0.0 && clamp < eff_neg) {
            eff_neg = clamp;
          }
          if (eff_neg > 0.0 && out_cap >= sizeof(struct fuse_entry_out)) {
            struct fuse_entry_out eo {};
            eo.nodeid = 0;
            eo.entry_valid = static_cast<uint64_t>(eff_neg);
            eo.entry_valid_nsec = static_cast<uint32_t>(
                (eff_neg - static_cast<double>(eo.entry_valid)) * 1e9);
            std::memcpy(out_payload, &eo, sizeof(eo));
            *out_len = sizeof(eo);
            return 0;
          }
        }
        return r;
      }
      VirtioReplyLookupGuard lguard(fs_, nodeid);
      if (out_cap < sizeof(struct fuse_entry_out)) return -ERANGE;
      translate_out_stat(&st);
      struct fuse_entry_out eo {};
      fill_fuse_entry_out(out_nodeid(nodeid), st, &eo, entry_ttl, attr_ttl);
      std::memcpy(out_payload, &eo, sizeof(eo));
      *out_len = sizeof(eo);
      lguard.commit();
      return 0;
    }
    case FUSE_FORGET: {
      if (in_len >= sizeof(struct fuse_forget_in)) {
        struct fuse_forget_in fi {};
        std::memcpy(&fi, in_payload, sizeof(fi));
        if (fi.nlookup != 0 &&
            fi.nlookup != std::numeric_limits<uint64_t>::max()) {
          // P76 (G71-P1-20): Preserve incoming forgets into forget_queue_ when
          // closed during snapshot/handoff quiescing instead of dropping them.
          if (!forget_queue_.try_preserve_if_closed(eff_hdr.nodeid,
                                                    fi.nlookup)) {
            (void)fs_->forget(eff_hdr.nodeid, fi.nlookup);
          }
        }
      }
      return 0;
    }
    case FUSE_BATCH_FORGET: {
      if (in_len >= sizeof(struct fuse_batch_forget_in)) {
        struct fuse_batch_forget_in bi {};
        std::memcpy(&bi, in_payload, sizeof(bi));
        const auto *arr = reinterpret_cast<const struct fuse_forget_one *>(
            static_cast<const uint8_t *>(in_payload) + sizeof(bi));
        size_t max_n =
            (in_len - sizeof(bi)) / sizeof(struct fuse_forget_one);
        for (size_t i = 0; i < std::min<size_t>(bi.count, max_n); ++i) {
          if (arr[i].nlookup == 0 ||
              arr[i].nlookup == std::numeric_limits<uint64_t>::max()) {
            continue;
          }
          uint64_t bid = arr[i].nodeid;
          if (pmg) {
            if (pmg->is_pinned_placeholder(arr[i].nodeid)) continue;
            int tr = pmg->translate_in_nodeid(arr[i].nodeid, &bid);
            if (tr != 0) continue;
          }
          if (!forget_queue_.try_preserve_if_closed(bid, arr[i].nlookup)) {
            (void)fs_->forget(bid, arr[i].nlookup);
          }
          // P24 (P1-4): Slice-bounded cooperative yield every 64 forgets so
          // a 50k-inode drop_caches storm never starves sibling Photon I/O.
          if (((i + 1) & 63u) == 0 && photon::CURRENT != nullptr) {
            photon::thread_yield();
          }
        }
      }
      return 0;
    }
    case FUSE_GETATTR: {
      // P20 (P0-10): Honor FUSE_GETATTR_FH when the guest supplies an open
      // file handle (fstat on open/unlinked files); verify tombstoned handles
      // return -ESTALE while live handles resolve cleanly even after unlink.
      uint64_t target_nodeid = eff_hdr.nodeid;
      if (in_len >= sizeof(struct fuse_getattr_in)) {
        struct fuse_getattr_in gi {};
        std::memcpy(&gi, in_payload, sizeof(gi));
        if ((gi.getattr_flags & FUSE_GETATTR_FH) != 0 && gi.fh != 0) {
          // P23 (P0-10): Linux sends FUSE_GETATTR_FH for BOTH open files AND
          // open directories (fstat(dirfd)). Check both live_files_ & live_dirs_!
          bool resolved_fh = false;
          {
            std::shared_lock<std::shared_mutex> hlk(handles_mu_);
            auto hit = live_files_.find(gi.fh);
            if (hit != live_files_.end()) {
              if (hit->second.dead) return -ESTALE;
              if (hit->second.nodeid != 0) {
                target_nodeid = hit->second.nodeid;
              }
              resolved_fh = true;
            } else {
              auto dit = live_dirs_.find(gi.fh);
              if (dit != live_dirs_.end()) {
                if (dit->second.dead) return -ESTALE;
                if (dit->second.nodeid != 0) {
                  target_nodeid = dit->second.nodeid;
                }
                resolved_fh = true;
              }
            }
          }
          if (!resolved_fh &&
              remapping_active_.load(std::memory_order_acquire)) {
            return -ESTALE;
          }
        }
      }
      struct stat st {};
      int r = fs_->getattr(target_nodeid, &st);
      if (r < 0) return r;
      if (out_cap < sizeof(struct fuse_attr_out)) return -ERANGE;
      translate_out_stat(&st);
      struct fuse_attr_out ao {};
      ao.attr_valid = attr_ttl;
      fill_fuse_attr(st, &ao.attr);
      std::memcpy(out_payload, &ao, sizeof(ao));
      *out_len = sizeof(ao);
      return 0;
    }
    case FUSE_SETATTR: {
      if (in_len < sizeof(struct fuse_setattr_in)) return -EINVAL;
      struct fuse_setattr_in si {};
      std::memcpy(&si, in_payload, sizeof(si));
      struct stat st {};
      int to_set = 0;
      if (si.valid & FATTR_MODE) {
        st.st_mode = si.mode;
        to_set |= FUSE_SET_ATTR_MODE;
      }
      if (si.valid & FATTR_UID) {
        st.st_uid = si.uid;
        to_set |= FUSE_SET_ATTR_UID;
      }
      if (si.valid & FATTR_GID) {
        st.st_gid = si.gid;
        to_set |= FUSE_SET_ATTR_GID;
      }
      if (si.valid & FATTR_SIZE) {
        st.st_size = static_cast<off_t>(si.size);
        to_set |= FUSE_SET_ATTR_SIZE;
      }
      if (si.valid & FATTR_ATIME) {
        st.st_atim.tv_sec = static_cast<time_t>(si.atime);
        st.st_atim.tv_nsec = static_cast<long>(si.atimensec);
        to_set |= FUSE_SET_ATTR_ATIME;
      }
      if (si.valid & FATTR_MTIME) {
        st.st_mtim.tv_sec = static_cast<time_t>(si.mtime);
        st.st_mtim.tv_nsec = static_cast<long>(si.mtimensec);
        to_set |= FUSE_SET_ATTR_MTIME;
      }
      if (si.valid & FATTR_ATIME_NOW) to_set |= FUSE_SET_ATTR_ATIME_NOW;
      if (si.valid & FATTR_MTIME_NOW) to_set |= FUSE_SET_ATTR_MTIME_NOW;
      if (si.valid & kFattrCtime) {
        st.st_ctim.tv_sec = static_cast<time_t>(si.ctime);
        st.st_ctim.tv_nsec = static_cast<long>(si.ctimensec);
        to_set |= FUSE_SET_ATTR_CTIME;
      }
      if ((si.valid & kFattrKillSuidgid) != 0 && is_killpriv_negotiated()) {
        to_set |= FUSE_SET_ATTR_KILL_SUIDGID;
      }
      struct fuse_file_info ffi {};
      struct fuse_file_info *fip = nullptr;
      if (si.valid & FATTR_FH) {
        void *live_fh = nullptr;
        bool is_dead = false;
        if (!resolve_file_fh(si.fh, &live_fh, &is_dead) || is_dead) {
          return -ESTALE;
        }
        ffi.fh = reinterpret_cast<uint64_t>(live_fh);
        fip = &ffi;
      }
      int r = fs_->setattr(eff_hdr.nodeid, &st, to_set, fip, eff_hdr.uid,
                           eff_hdr.gid);
      if (r < 0) return r;
      if (out_cap < sizeof(struct fuse_attr_out)) return -ERANGE;
      translate_out_stat(&st);
      struct fuse_attr_out ao {};
      ao.attr_valid = attr_ttl;
      fill_fuse_attr(st, &ao.attr);
      std::memcpy(out_payload, &ao, sizeof(ao));
      *out_len = sizeof(ao);
      return 0;
    }
    case FUSE_MKDIR: {
      if (in_len <= sizeof(struct fuse_mkdir_in)) return -EINVAL;
      struct fuse_mkdir_in mi {};
      std::memcpy(&mi, in_payload, sizeof(mi));
      std::string_view name = extract_cstr(
          static_cast<const uint8_t *>(in_payload) + sizeof(mi),
          in_len - sizeof(mi));
      uint64_t nodeid = 0;
      struct stat st {};
      int r = fs_->mkdir(eff_hdr.nodeid, name, mi.mode, eff_hdr.uid,
                         eff_hdr.gid, mi.umask, &nodeid, &st);
      if (r < 0) return r;
      VirtioReplyLookupGuard lguard(fs_, nodeid);
      if (out_cap < sizeof(struct fuse_entry_out)) return -ERANGE;
      translate_out_stat(&st);
      struct fuse_entry_out eo {};
      fill_fuse_entry_out(out_nodeid(nodeid), st, &eo, entry_ttl, attr_ttl);
      std::memcpy(out_payload, &eo, sizeof(eo));
      *out_len = sizeof(eo);
      lguard.commit();
      return 0;
    }
    case FUSE_UNLINK: {
      std::string_view name = extract_cstr(in_payload, in_len);
      auto cancel_tok = AsyncPathLockTable::global_interrupt_registry()
                            .register_req(eff_hdr.unique);
      DEFER({
        AsyncPathLockTable::global_interrupt_registry().unregister_req(
            eff_hdr.unique);
      });
      FuseInterruptRegistry::ScopedCurrentToken tok_guard(cancel_tok);
      return fs_->unlink(eff_hdr.nodeid, name, eff_hdr.uid, eff_hdr.gid);
    }
    case FUSE_RMDIR: {
      std::string_view name = extract_cstr(in_payload, in_len);
      return fs_->rmdir(eff_hdr.nodeid, name);
    }
    case FUSE_RENAME:
    case FUSE_RENAME2: {
      size_t hdr_sz = (eff_hdr.opcode == FUSE_RENAME2)
                          ? sizeof(struct fuse_rename2_in)
                          : sizeof(struct fuse_rename_in);
      if (in_len <= hdr_sz) return -EINVAL;
      uint64_t newdir = 0;
      unsigned int flags = 0;
      if (eff_hdr.opcode == FUSE_RENAME2) {
        struct fuse_rename2_in ri {};
        std::memcpy(&ri, in_payload, sizeof(ri));
        newdir = ri.newdir;
        flags = ri.flags;
      } else {
        struct fuse_rename_in ri {};
        std::memcpy(&ri, in_payload, sizeof(ri));
        newdir = ri.newdir;
      }
      if (pmg) {
        uint64_t b_newdir = 0;
        int tr = pmg->translate_in_nodeid(newdir, &b_newdir);
        if (tr != 0) return tr;
        newdir = b_newdir;
      }
      const uint8_t *p = static_cast<const uint8_t *>(in_payload) + hdr_sz;
      size_t rem = in_len - hdr_sz;
      std::string_view oldname = extract_cstr(p, rem);
      if (oldname.size() + 1 >= rem) return -EINVAL;
      std::string_view newname =
          extract_cstr(p + oldname.size() + 1, rem - oldname.size() - 1);
      auto cancel_tok = AsyncPathLockTable::global_interrupt_registry()
                            .register_req(eff_hdr.unique);
      DEFER({
        AsyncPathLockTable::global_interrupt_registry().unregister_req(
            eff_hdr.unique);
      });
      FuseInterruptRegistry::ScopedCurrentToken tok_guard(cancel_tok);
      return fs_->rename(eff_hdr.nodeid, oldname, newdir, newname, flags);
    }
    case FUSE_LINK: {
      if (in_len <= sizeof(struct fuse_link_in)) return -EINVAL;
      struct fuse_link_in li {};
      std::memcpy(&li, in_payload, sizeof(li));
      uint64_t oldnodeid = li.oldnodeid;
      if (pmg) {
        uint64_t b_old = 0;
        int tr = pmg->translate_in_nodeid(oldnodeid, &b_old);
        if (tr != 0) return tr;
        oldnodeid = b_old;
      }
      std::string_view name = extract_cstr(
          static_cast<const uint8_t *>(in_payload) + sizeof(li),
          in_len - sizeof(li));
      uint64_t nodeid = 0;
      struct stat st {};
      int r = fs_->link(oldnodeid, eff_hdr.nodeid, name, &nodeid, &st);
      if (r < 0) return r;
      VirtioReplyLookupGuard lguard(fs_, nodeid);
      if (out_cap < sizeof(struct fuse_entry_out)) return -ERANGE;
      translate_out_stat(&st);
      struct fuse_entry_out eo {};
      fill_fuse_entry_out(out_nodeid(nodeid), st, &eo, entry_ttl, attr_ttl);
      std::memcpy(out_payload, &eo, sizeof(eo));
      *out_len = sizeof(eo);
      lguard.commit();
      return 0;
    }
    case FUSE_OPEN: {
      if (in_len < sizeof(struct fuse_open_in)) return -EINVAL;
      if (out_cap < sizeof(struct fuse_open_out)) return -ERANGE;
      struct fuse_open_in oi {};
      std::memcpy(&oi, in_payload, sizeof(oi));
      void *fh = nullptr;
      bool keep_cache = false;
      int r = fs_->open(eff_hdr.nodeid, static_cast<int>(oi.flags), &fh,
                        &keep_cache);
      if (r < 0) return r;
      struct fuse_open_out oo {};
      oo.fh = track_file_open(eff_hdr.nodeid, static_cast<int>(oi.flags), fh);
      // P76 (G71-P1-18): Honor mount --direct_io / O_DIRECT (mutually
      // exclusive with FOPEN_KEEP_CACHE) and clear FOPEN_KEEP_CACHE on O_TRUNC.
      const bool want_direct_io =
          direct_io_.load(std::memory_order_acquire) ||
          ((oi.flags & O_DIRECT) != 0);
      if (want_direct_io) {
        oo.open_flags |= FOPEN_DIRECT_IO;
      } else if (keep_cache && (oi.flags & O_TRUNC) == 0) {
        oo.open_flags |= FOPEN_KEEP_CACHE;
      }
      std::memcpy(out_payload, &oo, sizeof(oo));
      *out_len = sizeof(oo);
      return 0;
    }
    case FUSE_CREATE: {
      if (in_len <= sizeof(struct fuse_create_in)) return -EINVAL;
      if (out_cap <
          sizeof(struct fuse_entry_out) + sizeof(struct fuse_open_out)) {
        return -ERANGE;
      }
      struct fuse_create_in ci {};
      std::memcpy(&ci, in_payload, sizeof(ci));
      std::string_view name = extract_cstr(
          static_cast<const uint8_t *>(in_payload) + sizeof(ci),
          in_len - sizeof(ci));
      uint64_t nodeid = 0;
      struct stat st {};
      void *fh = nullptr;
      int r = fs_->creat(eff_hdr.nodeid, name, static_cast<int>(ci.flags),
                         ci.mode, eff_hdr.uid, eff_hdr.gid, ci.umask, &nodeid,
                         &st, &fh);
      if (r < 0) return r;
      translate_out_stat(&st);
      struct fuse_entry_out eo {};
      fill_fuse_entry_out(out_nodeid(nodeid), st, &eo, entry_ttl, attr_ttl);
      struct fuse_open_out oo {};
      oo.fh = track_file_open(nodeid, static_cast<int>(ci.flags), fh);
      // P69 (G63-P1-15) + P78 (G71-P2-18): Honor mount --direct_io & O_DIRECT
      // (mutually exclusive with FOPEN_KEEP_CACHE) and clear keep_cache on O_TRUNC.
      const bool want_direct_io =
          direct_io_.load(std::memory_order_acquire) ||
          ((ci.flags & O_DIRECT) != 0);
      if (want_direct_io) {
        oo.open_flags |= FOPEN_DIRECT_IO;
      } else if ((ci.flags & O_TRUNC) == 0) {
        oo.open_flags |= FOPEN_KEEP_CACHE;
      }
      std::memcpy(out_payload, &eo, sizeof(eo));
      std::memcpy(static_cast<uint8_t *>(out_payload) + sizeof(eo), &oo,
                  sizeof(oo));
      *out_len = sizeof(eo) + sizeof(oo);
      return 0;
    }
    case FUSE_READ: {
      if (in_len < sizeof(struct fuse_read_in)) return -EINVAL;
      struct fuse_read_in ri {};
      std::memcpy(&ri, in_payload, sizeof(ri));
      void *live_fh = nullptr;
      bool is_dead = false;
      if (!resolve_file_fh(ri.fh, &live_fh, &is_dead) || is_dead) {
        return -ESTALE;
      }
      size_t want = std::min<size_t>(ri.size, out_cap);
      ssize_t n = fs_->read_into(eff_hdr.nodeid, live_fh,
                                 static_cast<char *>(out_payload), want,
                                 static_cast<off_t>(ri.offset));
      if (n < 0) return static_cast<int>(n);
      *out_len = static_cast<size_t>(n);
      return 0;
    }
    case FUSE_WRITE: {
      if (in_len < sizeof(struct fuse_write_in)) return -EINVAL;
      struct fuse_write_in wi {};
      std::memcpy(&wi, in_payload, sizeof(wi));
      void *live_fh = nullptr;
      bool is_dead = false;
      if (!resolve_file_fh(wi.fh, &live_fh, &is_dead) || is_dead) {
        return -ESTALE;
      }
      const char *data =
          reinterpret_cast<const char *>(in_payload) + sizeof(wi);
      size_t avail = in_len - sizeof(wi);
      size_t to_write = std::min<size_t>(wi.size, avail);
      const bool kp = (wi.write_flags & kFuseWriteKillPriv) != 0;
      ssize_t n = fs_->write_with_kill_priv(eff_hdr.nodeid, live_fh, data,
                                            to_write,
                                            static_cast<off_t>(wi.offset), kp);
      if (n < 0) return static_cast<int>(n);
      // P61 (N-P1-21): Never double-invoke kill_priv when write_with_kill_priv
      // already cleared SUID/SGID/security.capability on real OssFs, while
      // still handling minimal IFileSystemFuseLL test mocks cleanly!
      if (n > 0 && !fs_->handles_write_kill_priv()) {
        maybe_kill_priv_on_write(fs_, eff_hdr, wi.write_flags);
      }
      if (out_cap < sizeof(struct fuse_write_out)) return -ERANGE;
      struct fuse_write_out wo {};
      wo.size = static_cast<uint32_t>(n);
      std::memcpy(out_payload, &wo, sizeof(wo));
      *out_len = sizeof(wo);
      return 0;
    }
    case FUSE_FLUSH: {
      if (in_len < sizeof(struct fuse_flush_in)) return -EINVAL;
      struct fuse_flush_in fi {};
      std::memcpy(&fi, in_payload, sizeof(fi));
      size_t released_locks = 0;
      if (fi.lock_owner != 0) {
        released_locks =
            PosixLockManager::global().release_owner(eff_hdr.nodeid, fi.lock_owner);
      }
      void *live_fh = nullptr;
      bool is_dead = false;
      if (!resolve_file_fh(fi.fh, &live_fh, &is_dead) || is_dead) {
        return 0;
      }
      if (released_locks > 0 && fi.lock_owner != 0) {
        struct flock ul {};
        ul.l_type = F_UNLCK;
        ul.l_whence = SEEK_SET;
        ul.l_start = 0;
        ul.l_len = 0;
        PosixLockManager::ScopedCallerPid pid_guard(static_cast<pid_t>(eff_hdr.pid));
        (void)fs_->setlk(eff_hdr.nodeid, live_fh, &ul, /*sleep=*/false,
                         fi.lock_owner);
      }
      int fr = fs_->flush(eff_hdr.nodeid, live_fh);
      // P65 (G63-P1-15): Never return -ENOSYS to kernel on FLUSH (permanently
      // sets fc->no_flush=1).
      return (fr == -ENOSYS) ? -EIO : fr;
    }
    case FUSE_GETLK: {
      if (in_len < sizeof(struct fuse_lk_in)) return -EINVAL;
      if (out_cap < sizeof(struct fuse_lk_out)) return -ERANGE;
      struct fuse_lk_in li {};
      std::memcpy(&li, in_payload, sizeof(li));
#ifdef FUSE_LK_FLOCK
      if ((li.lk_flags & FUSE_LK_FLOCK) != 0) {
        return -EINVAL;
      }
#endif
      void *live_fh = nullptr;
      if (li.fh != 0) {
        bool is_dead = false;
        if (!resolve_file_fh(li.fh, &live_fh, &is_dead) || is_dead) {
          return -ESTALE;
        }
      }
      struct flock fl {};
      fuse_lock_to_flock(li.lk, &fl);
      // P60 (N-P0-21) + P65 (G63-P0-23): Resolve `li.fh` and pass caller PID.
      PosixLockManager::ScopedCallerPid pid_guard(static_cast<pid_t>(eff_hdr.pid));
      int r = fs_ ? fs_->getlk(eff_hdr.nodeid, live_fh, &fl, li.owner) : -ENOSYS;
      if (r == -ENOSYS) {
        r = PosixLockManager::global().getlk(eff_hdr.nodeid, li.owner, &fl);
      }
      if (r < 0) return r;
      struct fuse_lk_out lo {};
      flock_to_fuse_lock(fl, &lo.lk);
      std::memcpy(out_payload, &lo, sizeof(lo));
      *out_len = sizeof(lo);
      return 0;
    }
    case FUSE_SETLK:
    case FUSE_SETLKW: {
      if (in_len < sizeof(struct fuse_lk_in)) return -EINVAL;
      struct fuse_lk_in li {};
      std::memcpy(&li, in_payload, sizeof(li));
      void *live_fh = nullptr;
      if (li.fh != 0) {
        bool is_dead = false;
        if (!resolve_file_fh(li.fh, &live_fh, &is_dead) || is_dead) {
          return -ESTALE;
        }
      }
      const bool sleep = (eff_hdr.opcode == FUSE_SETLKW);
      FuseInterruptTokenPtr cancel_tok;
      if (sleep) {
        cancel_tok = AsyncPathLockTable::global_interrupt_registry()
                         .register_req(eff_hdr.unique);
      }
      DEFER({
        if (sleep) {
          AsyncPathLockTable::global_interrupt_registry().unregister_req(
              eff_hdr.unique);
        }
      });
      PosixLockManager::ScopedCallerPid pid_guard(static_cast<pid_t>(eff_hdr.pid));
#ifdef FUSE_LK_FLOCK
      if ((li.lk_flags & FUSE_LK_FLOCK) != 0) {
        int op = 0;
        if (li.lk.type == F_RDLCK) {
          op = LOCK_SH;
        } else if (li.lk.type == F_WRLCK) {
          op = LOCK_EX;
        } else if (li.lk.type == F_UNLCK) {
          op = LOCK_UN;
        } else {
          return -EINVAL;
        }
        if (!sleep && op != LOCK_UN) op |= LOCK_NB;
        // P65 (G63-P0-23): Route VDUSE/vhost flock through fs_->flock() FIRST
        // (preserving HDFS distributed flock semantics), falling back only on -ENOSYS.
        int r = -ENOSYS;
        {
          FuseInterruptRegistry::ScopedCurrentToken scope_tok(cancel_tok);
          if (fs_) {
            r = fs_->flock(eff_hdr.nodeid, live_fh, op, li.owner);
          }
        }
        if (r == -ENOSYS) {
          r = PosixLockManager::global().flock_op(eff_hdr.nodeid, li.owner, op,
                                                  cancel_tok, 0ULL);
        }
        return r;
      }
#endif
      struct flock fl {};
      fuse_lock_to_flock(li.lk, &fl);
      int r = -ENOSYS;
      {
        FuseInterruptRegistry::ScopedCurrentToken scope_tok(cancel_tok);
        if (fs_) {
          r = fs_->setlk(eff_hdr.nodeid, live_fh, &fl, sleep, li.owner);
        }
      }
      if (r == -ENOSYS) {
        r = PosixLockManager::global().setlk(eff_hdr.nodeid, li.owner, fl,
                                             sleep, 0ULL, cancel_tok);
      }
      return r;
    }
    case FUSE_FSYNC: {
      if (in_len < sizeof(struct fuse_fsync_in)) return -EINVAL;
      struct fuse_fsync_in fi {};
      std::memcpy(&fi, in_payload, sizeof(fi));
      void *live_fh = nullptr;
      bool is_dead = false;
      if (!resolve_file_fh(fi.fh, &live_fh, &is_dead) || is_dead) {
        return -ESTALE;
      }
      int fr = fs_->fsync(eff_hdr.nodeid, live_fh, (fi.fsync_flags & 1) != 0);
      // P65 (G63-P1-15): Never return -ENOSYS to kernel on FSYNC (permanently
      // sets fc->no_fsync=1).
      return (fr == -ENOSYS) ? -EIO : fr;
    }
    case FUSE_RELEASE: {
      if (in_len < sizeof(struct fuse_release_in)) return -EINVAL;
      struct fuse_release_in ri {};
      std::memcpy(&ri, in_payload, sizeof(ri));
#ifdef FUSE_RELEASE_FLOCK_UNLOCK
      if ((ri.release_flags & FUSE_RELEASE_FLOCK_UNLOCK) != 0 &&
          ri.lock_owner != 0) {
        PosixLockManager::global().release_flock_owner(eff_hdr.nodeid,
                                                       ri.lock_owner);
      }
#endif
      void *live_fh = nullptr;
      bool is_dead = false;
      if (!take_file_release(ri.fh, &live_fh, &is_dead) || is_dead) {
        return 0;
      }
#ifdef FUSE_RELEASE_FLUSH
      // P69 (G63-P1-15): Honor FUSE_RELEASE_FLUSH before tearing down handle.
      if ((ri.release_flags & FUSE_RELEASE_FLUSH) != 0) {
        (void)fs_->flush(eff_hdr.nodeid, live_fh);
      }
#endif
      return fs_->release(eff_hdr.nodeid, live_fh);
    }
    case FUSE_OPENDIR: {
      if (out_cap < sizeof(struct fuse_open_out)) return -ERANGE;
      struct fuse_file_info ffi {};
      int r = fs_->opendir(eff_hdr.nodeid, &ffi);
      if (r < 0) return r;
      struct fuse_open_out oo {};
      oo.fh = track_dir_open(eff_hdr.nodeid, reinterpret_cast<void *>(ffi.fh));
      // P76 (G71-P1-18): Propagate kernel directory cache flags from opendir().
      if (ffi.cache_readdir) oo.open_flags |= FOPEN_CACHE_DIR;
      if (ffi.keep_cache) oo.open_flags |= FOPEN_KEEP_CACHE;
      std::memcpy(out_payload, &oo, sizeof(oo));
      *out_len = sizeof(oo);
      return 0;
    }
    case FUSE_READDIR:
    case FUSE_READDIRPLUS: {
      if (in_len < sizeof(struct fuse_read_in)) return -EINVAL;
      struct fuse_read_in ri {};
      std::memcpy(&ri, in_payload, sizeof(ri));
      if ((ri.fh & PreMountGuardFs::kPlaceholderDirFhTag) != 0) {
        return -ESTALE;
      }
      void *live_dh = nullptr;
      bool is_dead = false;
      if (!resolve_dir_fh(ri.fh, &live_dh, &is_dead) || is_dead) {
        return -ESTALE;
      }
      ReaddirPackCtx pctx;
      pctx.buf = static_cast<uint8_t *>(out_payload);
      pctx.cap = std::min<size_t>(ri.size, out_cap);
      pctx.plus = (eff_hdr.opcode == FUSE_READDIRPLUS);
      pctx.entry_valid = entry_ttl;
      pctx.attr_valid = attr_ttl;
      pctx.pmg = pmg;
      if (pctx.plus) {
        pctx.plus_nodeids.reserve(
            std::min<size_t>(pctx.cap / 128 + 16, 1024));
      }
      bool committed = false;
      DEFER({
        if (!committed && pctx.plus && !pctx.plus_nodeids.empty()) {
          for (uint64_t child_id : pctx.plus_nodeids) {
            fs_->forget(child_id, 1);
          }
        }
      });
      int r = fs_->readdir(eff_hdr.nodeid, static_cast<off_t>(ri.offset),
                           live_dh, &virtio_readdir_filler, &pctx,
                           &never_interrupted, pctx.plus, nullptr);
      if (r < 0 && r != -ENOSPC) {
        return r;
      }
      committed = true;
      // P69 (G63-P1-15): Store the OUTPUT cursor (last emitted dirent offset),
      // not the stale input request offset!
      update_dir_cursor(ri.fh, pctx.has_entries ? pctx.last_off
                                                : static_cast<off_t>(ri.offset));
      *out_len = pctx.pos;
      return 0;
    }
    case FUSE_FSYNCDIR: {
      if (in_len < sizeof(struct fuse_fsync_in)) return -EINVAL;
      struct fuse_fsync_in fi {};
      std::memcpy(&fi, in_payload, sizeof(fi));
      if ((fi.fh & PreMountGuardFs::kPlaceholderDirFhTag) != 0) {
        return -ESTALE;
      }
      void *live_dh = nullptr;
      bool is_dead = false;
      if (!resolve_dir_fh(fi.fh, &live_dh, &is_dead) || is_dead) {
        return -ESTALE;
      }
      return 0;
    }
    case FUSE_RELEASEDIR: {
      if (in_len < sizeof(struct fuse_release_in)) return -EINVAL;
      struct fuse_release_in ri {};
      std::memcpy(&ri, in_payload, sizeof(ri));
      if ((ri.fh & PreMountGuardFs::kPlaceholderDirFhTag) != 0) {
        return 0;
      }
      void *live_dh = nullptr;
      bool is_dead = false;
      if (!take_dir_release(ri.fh, &live_dh, &is_dead) || is_dead) {
        return 0;
      }
      return fs_->releasedir(eff_hdr.nodeid, live_dh);
    }
    case FUSE_STATFS: {
      struct statvfs st {};
      int r = fs_->statfs(&st);
      if (r < 0) return r;
      if (out_cap < sizeof(struct fuse_statfs_out)) return -ERANGE;
      struct fuse_statfs_out so {};
      so.st.blocks = st.f_blocks;
      so.st.bfree = st.f_bfree;
      so.st.bavail = st.f_bavail;
      so.st.files = st.f_files;
      so.st.ffree = st.f_ffree;
      so.st.bsize = static_cast<uint32_t>(st.f_bsize);
      so.st.namelen = static_cast<uint32_t>(st.f_namemax);
      so.st.frsize = static_cast<uint32_t>(st.f_frsize);
      std::memcpy(out_payload, &so, sizeof(so));
      *out_len = sizeof(so);
      return 0;
    }
    case FUSE_GETXATTR: {
      if (in_len <= sizeof(struct fuse_getxattr_in)) return -EINVAL;
      struct fuse_getxattr_in gi {};
      std::memcpy(&gi, in_payload, sizeof(gi));
      std::string name(extract_cstr(
          static_cast<const uint8_t *>(in_payload) + sizeof(gi),
          in_len - sizeof(gi)));
      if (gi.size == 0) {
        int r = fs_->getxattr(eff_hdr.nodeid, name.c_str(), nullptr, 0);
        if (r < 0) return r;
        if (out_cap < sizeof(struct fuse_getxattr_out)) return -ERANGE;
        struct fuse_getxattr_out go {};
        go.size = static_cast<uint32_t>(r);
        std::memcpy(out_payload, &go, sizeof(go));
        *out_len = sizeof(go);
        return 0;
      }
      int r = fs_->getxattr(eff_hdr.nodeid, name.c_str(),
                            static_cast<char *>(out_payload),
                            std::min<size_t>(gi.size, out_cap));
      if (r < 0) return r;
      *out_len = static_cast<size_t>(r);
      return 0;
    }
    case FUSE_LISTXATTR: {
      if (in_len < sizeof(struct fuse_getxattr_in)) return -EINVAL;
      struct fuse_getxattr_in gi {};
      std::memcpy(&gi, in_payload, sizeof(gi));
      if (gi.size == 0) {
        int r = fs_->listxattr(eff_hdr.nodeid, nullptr, 0);
        if (r < 0) return r;
        if (out_cap < sizeof(struct fuse_getxattr_out)) return -ERANGE;
        struct fuse_getxattr_out go {};
        go.size = static_cast<uint32_t>(r);
        std::memcpy(out_payload, &go, sizeof(go));
        *out_len = sizeof(go);
        return 0;
      }
      int r = fs_->listxattr(eff_hdr.nodeid, static_cast<char *>(out_payload),
                             std::min<size_t>(gi.size, out_cap));
      if (r < 0) return r;
      *out_len = static_cast<size_t>(r);
      return 0;
    }
    case FUSE_SETXATTR: {
      // Linux FUSE ABI: without FUSE_SETXATTR_EXT negotiated in FUSE_INIT, the
      // kernel sends the 8-byte compat fuse_setxattr_in (size + flags), whereas
      // Linux 5.13+ headers define sizeof(struct fuse_setxattr_in) == 16.
      constexpr size_t kCompatSetxattrInSize = 8;
      if (in_len <= kCompatSetxattrInSize) return -EINVAL;
      uint32_t x_size = 0;
      uint32_t x_flags = 0;
      std::memcpy(&x_size, in_payload, sizeof(uint32_t));
      std::memcpy(&x_flags,
                  static_cast<const uint8_t *>(in_payload) + sizeof(uint32_t),
                  sizeof(uint32_t));
      size_t hdr_sz = kCompatSetxattrInSize;
      auto matches_layout = [&](size_t off, std::string_view *name_out,
                                const char **val_out) -> bool {
        if (in_len <= off) return false;
        const uint8_t *p = static_cast<const uint8_t *>(in_payload) + off;
        size_t rem = in_len - off;
        std::string_view n = extract_cstr(p, rem);
        if (n.empty() || n.size() + 1 > rem) return false;
        size_t val_avail = rem - (n.size() + 1);
        if (x_size > val_avail) return false;
        if (val_avail != x_size) return false;
        *name_out = n;
        *val_out = reinterpret_cast<const char *>(p + n.size() + 1);
        return true;
      };
      std::string_view name;
      const char *val = nullptr;
      uint32_t ext_setxattr_flags = 0;
      if (!matches_layout(kCompatSetxattrInSize, &name, &val)) {
        if (sizeof(struct fuse_setxattr_in) > kCompatSetxattrInSize &&
            matches_layout(sizeof(struct fuse_setxattr_in), &name, &val)) {
          hdr_sz = sizeof(struct fuse_setxattr_in);
        } else {
          // Prefer 16B extended layout when input length accommodates it and
          // compat layout failed, falling back to 8B compat layout.
          if (sizeof(struct fuse_setxattr_in) > kCompatSetxattrInSize &&
              in_len > sizeof(struct fuse_setxattr_in)) {
            const uint8_t *p16 = static_cast<const uint8_t *>(in_payload) +
                                 sizeof(struct fuse_setxattr_in);
            size_t r16 = in_len - sizeof(struct fuse_setxattr_in);
            std::string_view n16 = extract_cstr(p16, r16);
            if (!n16.empty() && n16.size() + 1 <= r16 &&
                x_size <= r16 - (n16.size() + 1)) {
              hdr_sz = sizeof(struct fuse_setxattr_in);
              name = n16;
              val = reinterpret_cast<const char *>(p16 + n16.size() + 1);
            }
          }
          if (name.empty()) {
            const uint8_t *p =
                static_cast<const uint8_t *>(in_payload) + hdr_sz;
            size_t rem = in_len - hdr_sz;
            name = extract_cstr(p, rem);
            if (name.empty() || name.size() + 1 > rem) return -EINVAL;
            val = reinterpret_cast<const char *>(p + name.size() + 1);
            if (x_size > rem - (name.size() + 1)) return -EINVAL;
          }
        }
      }
      if (hdr_sz >= 12 && in_len >= 12) {
        std::memcpy(&ext_setxattr_flags,
                    static_cast<const uint8_t *>(in_payload) + 8,
                    sizeof(uint32_t));
      }
      std::string name_s(name);
      int sxr = fs_->setxattr(eff_hdr.nodeid, name_s.c_str(), val, x_size,
                              static_cast<int>(x_flags));
      // P23 (P0-12): Honor FUSE_SETXATTR_ACL_KILL_SGID (bit 0) when
      // FUSE_SETXATTR_EXT + FUSE_POSIX_ACL are negotiated.
      if (sxr == 0 && (ext_setxattr_flags & 0x1u) != 0) {
        struct stat kst {};
        if (fs_->getattr(eff_hdr.nodeid, &kst) == 0 && !S_ISDIR(kst.st_mode) &&
            (kst.st_mode & S_ISGID) != 0) {
          kst.st_mode &= ~static_cast<mode_t>(S_ISGID);
          (void)fs_->setattr(eff_hdr.nodeid, &kst, FUSE_SET_ATTR_MODE, nullptr,
                             eff_hdr.uid, eff_hdr.gid);
        }
      }
      return sxr;
    }
    case FUSE_REMOVEXATTR: {
      std::string name(extract_cstr(in_payload, in_len));
      if (name.empty()) return -EINVAL;
      return fs_->removexattr(eff_hdr.nodeid, name.c_str());
    }
    case FUSE_SYMLINK: {
      const uint8_t *p = static_cast<const uint8_t *>(in_payload);
      std::string_view name = extract_cstr(p, in_len);
      if (name.empty() || name.size() + 1 >= in_len) return -EINVAL;
      std::string_view link =
          extract_cstr(p + name.size() + 1, in_len - name.size() - 1);
      if (link.empty()) return -EINVAL;
      uint64_t nodeid = 0;
      struct stat st {};
      int r = fs_->symlink(eff_hdr.nodeid, name, link, eff_hdr.uid,
                           eff_hdr.gid, &nodeid, &st);
      if (r < 0) return r;
      VirtioReplyLookupGuard lguard(fs_, nodeid);
      if (out_cap < sizeof(struct fuse_entry_out)) return -ERANGE;
      translate_out_stat(&st);
      struct fuse_entry_out eo {};
      fill_fuse_entry_out(out_nodeid(nodeid), st, &eo, entry_ttl, attr_ttl);
      std::memcpy(out_payload, &eo, sizeof(eo));
      *out_len = sizeof(eo);
      lguard.commit();
      return 0;
    }
    case FUSE_READLINK: {
      if (out_cap == 0) return -ERANGE;
      ssize_t r = fs_->readlink(eff_hdr.nodeid,
                                static_cast<char *>(out_payload), out_cap);
      if (r < 0) return static_cast<int>(r);
      *out_len = static_cast<size_t>(r);
      return 0;
    }
    case FUSE_MKNOD: {
      if (in_len <= sizeof(struct fuse_mknod_in)) return -EINVAL;
      struct fuse_mknod_in mi {};
      std::memcpy(&mi, in_payload, sizeof(mi));
      std::string_view name = extract_cstr(
          static_cast<const uint8_t *>(in_payload) + sizeof(mi),
          in_len - sizeof(mi));
      if (name.empty()) return -EINVAL;
      uint64_t nodeid = 0;
      struct stat st {};
      // P23 (P0-12): Because FUSE_DONT_MASK is negotiated in FUSE_INIT, apply
      // guest `mi.umask` to permission bits so mknod() never creates
      // over-permissive nodes (e.g. 0666 under umask 0022).
      const mode_t masked_mode =
          (mi.mode & S_IFMT) | ((mi.mode & ~mi.umask) & 07777);
      int r = fs_->mknod(eff_hdr.nodeid, name, masked_mode, eff_hdr.uid,
                         eff_hdr.gid, &nodeid, &st, static_cast<dev_t>(mi.rdev));
      if (r < 0) return r;
      VirtioReplyLookupGuard lguard(fs_, nodeid);
      if (out_cap < sizeof(struct fuse_entry_out)) return -ERANGE;
      translate_out_stat(&st);
      struct fuse_entry_out eo {};
      fill_fuse_entry_out(out_nodeid(nodeid), st, &eo, entry_ttl, attr_ttl);
      std::memcpy(out_payload, &eo, sizeof(eo));
      *out_len = sizeof(eo);
      lguard.commit();
      return 0;
    }
    case FUSE_FALLOCATE: {
      if (in_len < sizeof(struct fuse_fallocate_in)) return -EINVAL;
      struct fuse_fallocate_in fi {};
      std::memcpy(&fi, in_payload, sizeof(fi));
      void *live_fh = nullptr;
      bool is_dead = false;
      if (!resolve_file_fh(fi.fh, &live_fh, &is_dead) || is_dead) {
        return -ESTALE;
      }
      return fs_->fallocate_mode(eff_hdr.nodeid, static_cast<int>(fi.mode),
                                 static_cast<off_t>(fi.offset),
                                 static_cast<off_t>(fi.length), live_fh);
    }
    case FUSE_IOCTL: {
      if (in_len < sizeof(struct fuse_ioctl_in)) return -EINVAL;
      struct fuse_ioctl_in ioi {};
      std::memcpy(&ioi, in_payload, sizeof(ioi));
      // P73 (G71-P0-25): Reject directory ioctls when FUSE_CAP_IOCTL_DIR was
      // not negotiated.
      if ((ioi.flags & FUSE_IOCTL_DIR) != 0 && !is_ioctl_dir_negotiated()) {
        return -ENOTTY;
      }
      if (ioi.fh != 0) {
        if ((ioi.flags & FUSE_IOCTL_DIR) != 0) {
          if ((ioi.fh & PreMountGuardFs::kPlaceholderDirFhTag) != 0) {
            return -ESTALE;
          }
          void *live_dh = nullptr;
          bool is_dead = false;
          if (!resolve_dir_fh(ioi.fh, &live_dh, &is_dead) || is_dead) {
            return -ESTALE;
          }
        } else {
          void *live_fh = nullptr;
          bool is_dead = false;
          if (!resolve_file_fh(ioi.fh, &live_fh, &is_dead) || is_dead) {
            return -ESTALE;
          }
        }
      }
      if (ioi.cmd == static_cast<uint32_t>(FSX_IOC_GET_DIR_STATE)) {
        if (ioi.out_size < sizeof(struct fsx_dir_state_info)) return -EINVAL;
        if (out_cap < sizeof(struct fuse_ioctl_out) +
                          sizeof(struct fsx_dir_state_info)) {
          return -ERANGE;
        }
        struct fsx_dir_state_info info {};
        if (oss_fs_) {
          int gr = oss_fs_->get_dir_state(eff_hdr.nodeid, &info);
          if (gr < 0) return gr;
          info.nodeid = out_nodeid(info.nodeid ? info.nodeid : eff_hdr.nodeid);
        } else {
          struct stat st {};
          int gr = fs_->getattr(eff_hdr.nodeid, &st);
          if (gr < 0) return gr;
          if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
          info.version = FSX_DIR_STATE_ABI_VERSION;
          info.nodeid = out_nodeid(eff_hdr.nodeid);
          info.flags = FSX_DIR_STATE_FLAG_IS_DIR;
          info.generation = (eff_hdr.nodeid != 0) ? 1ULL : 0ULL;
        }
        struct fuse_ioctl_out ioo {};
        ioo.result = 0;
        std::memcpy(out_payload, &ioo, sizeof(ioo));
        std::memcpy(static_cast<uint8_t *>(out_payload) + sizeof(ioo), &info,
                    sizeof(info));
        *out_len = sizeof(ioo) + sizeof(info);
        return 0;
      }
      return handle_fuse_ioctl_cmd(ioi.cmd, ioi.flags, ioi.out_size,
                                   out_payload, out_cap, out_len);
    }
#ifdef FUSE_COPY_FILE_RANGE
    case FUSE_COPY_FILE_RANGE:
    case 53: /* FUSE_COPY_FILE_RANGE_64 */ {
      if (in_len < sizeof(struct fuse_copy_file_range_in)) return -EINVAL;
      struct fuse_copy_file_range_in ci {};
      std::memcpy(&ci, in_payload, sizeof(ci));
      uint64_t nodeid_out = ci.nodeid_out;
      if (pmg) {
        uint64_t b_out = 0;
        int tr = pmg->translate_in_nodeid(nodeid_out, &b_out);
        if (tr != 0) return tr;
        nodeid_out = b_out;
      }
      void *live_in = nullptr;
      void *live_out = nullptr;
      bool dead_in = false;
      bool dead_out = false;
      if (!resolve_file_fh(ci.fh_in, &live_in, &dead_in) || dead_in ||
          !resolve_file_fh(ci.fh_out, &live_out, &dead_out) || dead_out) {
        return -ESTALE;
      }
      const bool is_cfr64 = (eff_hdr.opcode == 53);
      const size_t req_len =
          is_cfr64
              ? static_cast<size_t>(ci.len)
              : static_cast<size_t>(
                    std::min<uint64_t>(ci.len, static_cast<uint64_t>(UINT32_MAX)));
      ssize_t r = fs_->copy_file_range(
          eff_hdr.nodeid, static_cast<off_t>(ci.off_in), live_in, nodeid_out,
          static_cast<off_t>(ci.off_out), live_out, req_len,
          static_cast<int>(ci.flags));
      if (r < 0) return static_cast<int>(r);
      if (is_cfr64) {
        struct {
          uint64_t bytes_copied;
        } cfr64_out{static_cast<uint64_t>(r)};
        if (out_cap < sizeof(cfr64_out)) return -ERANGE;
        std::memcpy(out_payload, &cfr64_out, sizeof(cfr64_out));
        *out_len = sizeof(cfr64_out);
        return 0;
      }
      if (out_cap < sizeof(struct fuse_write_out)) return -ERANGE;
      struct fuse_write_out wo {};
      wo.size = static_cast<uint32_t>(r);
      std::memcpy(out_payload, &wo, sizeof(wo));
      *out_len = sizeof(wo);
      return 0;
    }
#endif
#ifdef FUSE_LSEEK
    case FUSE_LSEEK: {
      if (in_len < sizeof(struct fuse_lseek_in)) return -EINVAL;
      struct fuse_lseek_in li {};
      std::memcpy(&li, in_payload, sizeof(li));
      void *live_fh = nullptr;
      bool is_dead = false;
      if (!resolve_file_fh(li.fh, &live_fh, &is_dead) || is_dead) {
        return -ESTALE;
      }
      off_t r = fs_->lseek(eff_hdr.nodeid, live_fh,
                           static_cast<off_t>(li.offset),
                           static_cast<int>(li.whence));
      if (r < 0) return static_cast<int>(r);
      if (out_cap < sizeof(struct fuse_lseek_out)) return -ERANGE;
      struct fuse_lseek_out lo {};
      lo.offset = static_cast<uint64_t>(r);
      std::memcpy(out_payload, &lo, sizeof(lo));
      *out_len = sizeof(lo);
      return 0;
    }
#endif
    case FUSE_ACCESS: {
      if (in_len < sizeof(struct fuse_access_in)) return -EINVAL;
      struct fuse_access_in ai {};
      std::memcpy(&ai, in_payload, sizeof(ai));
      PosixLockManager::ScopedCallerPid pid_guard(static_cast<pid_t>(eff_hdr.pid));
      return fs_->access(eff_hdr.nodeid, static_cast<int>(ai.mask), eff_hdr.uid,
                         eff_hdr.gid);
    }
    case FUSE_INTERRUPT: {
      if (in_len >= sizeof(struct fuse_interrupt_in)) {
        struct fuse_interrupt_in ii {};
        std::memcpy(&ii, in_payload, sizeof(ii));
        (void)AsyncPathLockTable::global_interrupt_registry().interrupt(
            ii.unique);
        PosixLockManager::global().notify_interrupt();
      }
      return 0;
    }
    case kFuseOpSyncfs: {
      if (oss_fs_) {
        return oss_fs_->flush_all_dirty_inodes();
      }
      return 0;
    }
    case kFuseOpTmpfile: {
      if (in_len < sizeof(struct fuse_create_in)) return -EINVAL;
      if (out_cap <
          sizeof(struct fuse_entry_out) + sizeof(struct fuse_open_out)) {
        return -ERANGE;
      }
      struct fuse_create_in ci {};
      std::memcpy(&ci, in_payload, sizeof(ci));
      uint64_t nodeid = 0;
      struct stat st {};
      void *fh = nullptr;
      int r = fs_->tmpfile(eff_hdr.nodeid, static_cast<int>(ci.flags), ci.mode,
                           eff_hdr.uid, eff_hdr.gid, ci.umask, &nodeid, &st,
                           &fh);
      if (r < 0) return r;
      translate_out_stat(&st);
      struct fuse_entry_out eo {};
      fill_fuse_entry_out(out_nodeid(nodeid), st, &eo, entry_ttl, attr_ttl);
      struct fuse_open_out oo {};
      oo.fh = track_file_open(nodeid, static_cast<int>(ci.flags), fh);
      // P69 (G63-P1-15) + P78 (G71-P2-18): Honor mount --direct_io & O_DIRECT
      // (mutually exclusive with FOPEN_KEEP_CACHE) and clear keep_cache on O_TRUNC.
      const bool want_direct_io =
          direct_io_.load(std::memory_order_acquire) ||
          ((ci.flags & O_DIRECT) != 0);
      if (want_direct_io) {
        oo.open_flags |= FOPEN_DIRECT_IO;
      } else if ((ci.flags & O_TRUNC) == 0) {
        oo.open_flags |= FOPEN_KEEP_CACHE;
      }
      std::memcpy(out_payload, &eo, sizeof(eo));
      std::memcpy(static_cast<uint8_t *>(out_payload) + sizeof(eo), &oo,
                  sizeof(oo));
      *out_len = sizeof(eo) + sizeof(oo);
      return 0;
    }
    case kFuseOpStatx: {
      if (in_len < sizeof(VirtioFuseStatxIn)) return -EINVAL;
      if (out_cap < sizeof(VirtioFuseStatxOut)) return -ERANGE;
      VirtioFuseStatxIn si {};
      std::memcpy(&si, in_payload, sizeof(si));
      // P37-19: Honor FUSE_GETATTR_FH on FUSE_STATX (matching FUSE_GETATTR) so
      // tombstoned handles return -ESTALE and open unlinked handles resolve!
      uint64_t target_nodeid = eff_hdr.nodeid;
      if ((si.getattr_flags & FUSE_GETATTR_FH) != 0 && si.fh != 0) {
        bool resolved_fh = false;
        {
          std::shared_lock<std::shared_mutex> hlk(handles_mu_);
          auto hit = live_files_.find(si.fh);
          if (hit != live_files_.end()) {
            if (hit->second.dead) return -ESTALE;
            if (hit->second.nodeid != 0) target_nodeid = hit->second.nodeid;
            resolved_fh = true;
          } else {
            auto dit = live_dirs_.find(si.fh);
            if (dit != live_dirs_.end()) {
              if (dit->second.dead) return -ESTALE;
              if (dit->second.nodeid != 0) target_nodeid = dit->second.nodeid;
              resolved_fh = true;
            }
          }
        }
        // P65 (G63-P0-24): Mirror FUSE_GETATTR remapping -ESTALE guard on STATX.
        if (!resolved_fh &&
            remapping_active_.load(std::memory_order_acquire)) {
          return -ESTALE;
        }
      }
      const bool dont_sync = (si.sx_flags & kStatxDontSync) != 0;
      struct stat st {};
      struct timespec btime {};
      bool has_btime = false;
      int r = fs_->getattr_statx(target_nodeid, &st, dont_sync, &btime,
                                 &has_btime);
      if (r < 0) return r;
      translate_out_stat(&st);
      VirtioFuseStatxOut so {};
      so.attr_valid = attr_ttl;
      so.stat.mask = kStatxBasicStats | (has_btime ? kStatxBtime : 0u);
      so.stat.blksize =
          static_cast<uint32_t>(st.st_blksize > 0 ? st.st_blksize : 4096);
      so.stat.nlink = static_cast<uint32_t>(st.st_nlink);
      so.stat.uid = st.st_uid;
      so.stat.gid = st.st_gid;
      so.stat.mode = static_cast<uint16_t>(st.st_mode);
      so.stat.ino = st.st_ino;
      so.stat.size = static_cast<uint64_t>(st.st_size);
      so.stat.blocks = static_cast<uint64_t>(st.st_blocks);
      so.stat.atime.tv_sec = st.st_atim.tv_sec;
      so.stat.atime.tv_nsec = static_cast<uint32_t>(st.st_atim.tv_nsec);
      so.stat.mtime.tv_sec = st.st_mtim.tv_sec;
      so.stat.mtime.tv_nsec = static_cast<uint32_t>(st.st_mtim.tv_nsec);
      so.stat.ctime.tv_sec = st.st_ctim.tv_sec;
      so.stat.ctime.tv_nsec = static_cast<uint32_t>(st.st_ctim.tv_nsec);
      if (has_btime) {
        so.stat.btime.tv_sec = btime.tv_sec;
        so.stat.btime.tv_nsec = static_cast<uint32_t>(btime.tv_nsec);
      }
      so.stat.rdev_major = major(st.st_rdev);
      so.stat.rdev_minor = minor(st.st_rdev);
      so.stat.dev_major = major(st.st_dev);
      so.stat.dev_minor = minor(st.st_dev);
      std::memcpy(out_payload, &so, sizeof(so));
      *out_len = sizeof(so);
      return 0;
    }
    default:
      return -ENOSYS;
  }
}

}  // namespace OssFileSystem

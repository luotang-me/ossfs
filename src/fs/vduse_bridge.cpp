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

#include "fs/vduse_bridge.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/fuse.h>
#include <photon/io/fd-events.h>
#include <photon/photon.h>
#include <photon/thread/thread11.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <algorithm>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>

#include "common/async_path_lock.h"
#include "common/fuse.h"
#include "common/logger.h"
#include "common/posix_lock_manager.h"

namespace OssFileSystem {

namespace {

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
                         struct fuse_entry_out *eo) {
  std::memset(eo, 0, sizeof(*eo));
  eo->nodeid = nodeid;
  eo->generation = 0;
  eo->entry_valid = 1;
  eo->attr_valid = 1;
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
};

int virtio_readdir_filler(void *ctx_ptr, uint64_t nodeid, const char *name,
                          const struct stat *stbuf, off_t off) {
  auto *ctx = static_cast<ReaddirPackCtx *>(ctx_ptr);
  size_t namelen = std::strlen(name);
  if (!ctx->plus) {
    size_t ent_size = FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET + namelen);
    if (ctx->pos + ent_size > ctx->cap) return 1;
    auto *de = reinterpret_cast<struct fuse_dirent *>(ctx->buf + ctx->pos);
    std::memset(de, 0, ent_size);
    de->ino = stbuf ? stbuf->st_ino : nodeid;
    de->off = static_cast<uint64_t>(off);
    de->namelen = static_cast<uint32_t>(namelen);
    de->type = stbuf ? ((stbuf->st_mode & S_IFMT) >> 12) : 0;
    std::memcpy(de->name, name, namelen);
    ctx->pos += ent_size;
    return 0;
  }
  size_t ent_size = FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET_DIRENTPLUS + namelen);
  if (ctx->pos + ent_size > ctx->cap) return 1;
  auto *dp = reinterpret_cast<struct fuse_direntplus *>(ctx->buf + ctx->pos);
  std::memset(dp, 0, ent_size);
  if (stbuf) {
    fill_fuse_entry_out(nodeid, *stbuf, &dp->entry_out);
  }
  dp->dirent.ino = stbuf ? stbuf->st_ino : nodeid;
  dp->dirent.off = static_cast<uint64_t>(off);
  dp->dirent.namelen = static_cast<uint32_t>(namelen);
  dp->dirent.type = stbuf ? ((stbuf->st_mode & S_IFMT) >> 12) : 0;
  std::memcpy(dp->dirent.name, name, namelen);
  ctx->pos += ent_size;
  return 0;
}

int never_interrupted(void *) { return 0; }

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
  // P17 (P0-4): Also clear `security.capability` best-effort under KILLPRIV_V2.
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

OssFsVirtioBridge::OssFsVirtioBridge(IFileSystemFuseLL *fs) : fs_(fs) {}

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
  const std::string tmp = path + ".tmp." + std::to_string(::getpid());
  int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) return false;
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
  ::close(fd);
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

  std::ifstream ifs(path);
  if (!ifs.is_open()) return 0;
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
        LOG_WARN(
            "VirtioBridge reconnect failed to reopen file handle old_fh=` nodeid=` err=`; installed dead tombstone",
            rec.ext_fh, rec.nodeid, orr);
      }
    }
    for (const auto &rec : dir_recs) {
      if (rec.dead) {
        restored_dirs[rec.ext_fh] = TrackedDirHandle{rec.nodeid, nullptr, true};
        ++tombstoned;
        continue;
      }
      struct fuse_file_info dfi {};
      int drr = fs_->opendir(rec.nodeid, &dfi);
      if (drr == 0 && dfi.fh != 0) {
        restored_dirs[rec.ext_fh] = TrackedDirHandle{
            rec.nodeid, reinterpret_cast<void *>(dfi.fh), false};
        ++reopened;
      } else {
        restored_dirs[rec.ext_fh] = TrackedDirHandle{rec.nodeid, nullptr, true};
        ++tombstoned;
        LOG_WARN(
            "VirtioBridge reconnect failed to reopen dir handle old_fh=` nodeid=` err=`; installed dead tombstone",
            rec.ext_fh, rec.nodeid, drr);
      }
    }
  };

  if (photon::CURRENT != nullptr) {
    do_reopen();
  } else if (running_.load(std::memory_order_acquire) && !workers_.empty()) {
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    submit_async([&]() {
      do_reopen();
      {
        std::lock_guard<std::mutex> lk(mu);
        done = true;
      }
      cv.notify_one();
    });
    std::unique_lock<std::mutex> lk(mu);
    cv.wait(lk, [&]() { return done; });
  } else {
    std::thread reopen_th([&]() {
      photon::block_all_signal();
      photon::init(photon::INIT_EVENT_EPOLL, photon::INIT_IO_NONE);
      DEFER(photon::fini());
      do_reopen();
    });
    reopen_th.join();
  }

  {
    std::unique_lock<std::shared_mutex> lk(handles_mu_);
    for (auto &kv : restored_files) {
      live_files_[kv.first] = kv.second;
    }
    for (auto &kv : restored_dirs) {
      live_dirs_[kv.first] = kv.second;
    }
    remapping_active_.store(true, std::memory_order_release);
  }
  if (tombstoned_out) *tombstoned_out = tombstoned;
  return reopened;
}

std::string OssFsVirtioBridge::serialize_full_state_archive() const {
  std::ostringstream oss;
  oss << "OFDS_BRIDGE_V1\n";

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
    }
  }
  // P18 (P1-7): Persist active POSIX fcntl + BSD flock advisory locks across
  // daemon upgrade / vhost-user OFDS v2 migration.
  for (const auto &lk : PosixLockManager::global().export_all_locks()) {
    oss << "L " << lk.ino << ' ' << (lk.is_flock ? 1 : 0) << ' '
        << lk.owner << ' ' << lk.pid << ' ' << lk.type << ' ' << lk.start
        << ' ' << lk.end << '\n';
  }
  return oss.str();
}

bool OssFsVirtioBridge::restore_full_state_archive(
    std::string_view archive, size_t *restored_handles_out,
    size_t *tombstoned_out, size_t *restored_inodes_out) {
  if (restored_handles_out) *restored_handles_out = 0;
  if (tombstoned_out) *tombstoned_out = 0;
  if (restored_inodes_out) *restored_inodes_out = 0;
  if (archive.empty()) return false;

  std::istringstream iss{std::string(archive)};
  std::string hdr;
  if (!std::getline(iss, hdr) || hdr != "OFDS_BRIDGE_V1") {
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
  std::vector<OssFs::UpgradeInodeSnapshot> inodes;
  std::vector<RawFileRec> file_recs;
  std::vector<RawDirRec> dir_recs;
  std::vector<std::string> unlink_keys;
  std::vector<PosixLockManager::PersistedLockRecord> lock_recs;

  std::string line;
  while (std::getline(iss, line)) {
    if (line.empty()) continue;
    std::istringstream lss(line);
    std::string tag;
    if (!(lss >> tag)) continue;
    if (tag == "NEXT_NODEID") {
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
      inodes.push_back(std::move(s));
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

  size_t restored_inodes = 0;
  if (auto *oss_fs = dynamic_cast<OssFs *>(fs_)) {
    if (!inodes.empty()) {
      restored_inodes = oss_fs->import_upgrade_inodes(inodes, next_nodeid);
    }
    for (const auto &k : unlink_keys) {
      if (oss_fs->unlink_intent_journal().is_open()) {
        (void)oss_fs->unlink_intent_journal().record_prepare(k);
      }
      oss_fs->hidden_delete_queue().enqueue(k);
    }
  }
  if (restored_inodes_out) *restored_inodes_out = restored_inodes;
  if (!lock_recs.empty()) {
    PosixLockManager::global().import_all_locks(lock_recs);
  }

  remapping_active_.store(true, std::memory_order_release);
  if (!fs_ || (file_recs.empty() && dir_recs.empty())) {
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
        restored_dirs[rec.ext_fh] = TrackedDirHandle{
            rec.nodeid, reinterpret_cast<void *>(dfi.fh), false,
            rec.last_readdir_offset};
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
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    submit_async([&]() {
      do_reopen();
      {
        std::lock_guard<std::mutex> lk(mu);
        done = true;
      }
      cv.notify_one();
    });
    std::unique_lock<std::mutex> lk(mu);
    cv.wait(lk, [&]() { return done; });
  } else {
    std::thread reopen_th([&]() {
      photon::block_all_signal();
      photon::init(photon::INIT_EVENT_EPOLL, photon::INIT_IO_NONE);
      DEFER(photon::fini());
      do_reopen();
    });
    reopen_th.join();
  }

  {
    std::unique_lock<std::shared_mutex> lk(handles_mu_);
    for (auto &kv : restored_files) {
      live_files_[kv.first] = kv.second;
    }
    for (auto &kv : restored_dirs) {
      live_dirs_[kv.first] = kv.second;
    }
    remapping_active_.store(true, std::memory_order_release);
  }
  if (restored_handles_out) *restored_handles_out = reopened;
  if (tombstoned_out) *tombstoned_out = tombstoned;
  return true;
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

void OssFsVirtioBridge::submit_async(std::function<void()> task) {
  if (!running_.load(std::memory_order_acquire) || workers_.empty()) {
    return;
  }
  size_t idx = rr_idx_.fetch_add(1, std::memory_order_relaxed) % workers_.size();
  Worker *w = workers_[idx].get();
  {
    std::lock_guard<std::mutex> lk(w->mu);
    w->queue.push_back(std::move(task));
  }
  if (w->wake_fd >= 0) {
    uint64_t one = 1;
    ssize_t wn = ::write(w->wake_fd, &one, sizeof(one));
    (void)wn;
  }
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

virtiofs::FuseOpcodeHandler OssFsVirtioBridge::make_direct_handler() {
  return [this](const virtiofs::FuseInHeader &in_hdr, const void *in_payload,
                size_t in_len, void *out_payload, size_t out_cap,
                size_t *out_len) -> int {
    return execute_on_photon(in_hdr, in_payload, in_len, out_payload, out_cap,
                             out_len);
  };
}

virtiofs::FuseIovHandler OssFsVirtioBridge::make_direct_iov_handler() {
  return [this](const virtiofs::FuseInHeader &in_hdr,
                const struct iovec *in_payload_iov, int in_payload_cnt,
                size_t in_payload_len, const struct iovec *out_payload_iov,
                int out_payload_cnt, size_t out_payload_cap,
                size_t *out_len) -> int {
    return execute_iov_on_photon(in_hdr, in_payload_iov, in_payload_cnt,
                                 in_payload_len, out_payload_iov,
                                 out_payload_cnt, out_payload_cap, out_len);
  };
}

int OssFsVirtioBridge::execute_iov_on_photon(
    const virtiofs::FuseInHeader &in_hdr, const struct iovec *in_payload_iov,
    int in_payload_cnt, size_t in_payload_len,
    const struct iovec *out_payload_iov, int out_payload_cnt,
    size_t out_payload_cap, size_t *out_len) {
  *out_len = 0;
  if (!fs_) return -ENODEV;

  if (in_hdr.opcode == FUSE_READ) {
    if (in_payload_len < sizeof(struct fuse_read_in)) return -EINVAL;
    struct fuse_read_in ri {};
    read_bytes_from_iovs(in_payload_iov, in_payload_cnt, 0, &ri, sizeof(ri));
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
          in_hdr.nodeid, live_fh,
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
        in_hdr.nodeid, live_fh, want, static_cast<off_t>(ri.offset),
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

  if (in_hdr.opcode == FUSE_WRITE) {
    if (in_payload_len < sizeof(struct fuse_write_in)) return -EINVAL;
    if (out_payload_cap < sizeof(struct fuse_write_out)) return -ERANGE;
    struct fuse_write_in wi {};
    read_bytes_from_iovs(in_payload_iov, in_payload_cnt, 0, &wi, sizeof(wi));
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
    if (data_segs.empty()) {
      n = 0;
    } else if (data_segs.size() == 1) {
      n = fs_->write(in_hdr.nodeid, live_fh,
                     static_cast<const char *>(data_segs[0].iov_base),
                     data_segs[0].iov_len, static_cast<off_t>(wi.offset));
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
      n = fs_->write_buf(in_hdr.nodeid, live_fh, bufv,
                         static_cast<off_t>(wi.offset));
      if (n == -ENOSYS) {
        // Fallback to flat contiguous write handler for minimal test mocks.
        return -EAGAIN;
      }
    }
    if (n < 0) return static_cast<int>(n);
    if (n > 0) maybe_kill_priv_on_write(fs_, in_hdr, wi.write_flags);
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
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    int rc = -EIO;
    size_t local_out_len = 0;
    submit_async([&]() {
      rc = execute_on_photon(in_hdr, in_payload, in_len, out_payload, out_cap,
                             &local_out_len);
      {
        std::lock_guard<std::mutex> lk(mu);
        done = true;
      }
      cv.notify_one();
    });
    std::unique_lock<std::mutex> lk(mu);
    cv.wait(lk, [&]() { return done; });
    if (out_len) *out_len = local_out_len;
    return rc;
  };
}

int OssFsVirtioBridge::execute_on_photon(
    const virtiofs::FuseInHeader &in_hdr, const void *in_payload, size_t in_len,
    void *out_payload, size_t out_cap, size_t *out_len) {
  *out_len = 0;
  if (!fs_) return -ENODEV;

  switch (in_hdr.opcode) {
    case FUSE_LOOKUP: {
      std::string_view name = extract_cstr(in_payload, in_len);
      uint64_t nodeid = 0;
      struct stat st {};
      int r = fs_->lookup(in_hdr.nodeid, name, &nodeid, &st);
      if (r < 0) return r;
      if (out_cap < sizeof(struct fuse_entry_out)) return -ERANGE;
      struct fuse_entry_out eo {};
      fill_fuse_entry_out(nodeid, st, &eo);
      std::memcpy(out_payload, &eo, sizeof(eo));
      *out_len = sizeof(eo);
      return 0;
    }
    case FUSE_FORGET: {
      if (in_len >= sizeof(struct fuse_forget_in)) {
        struct fuse_forget_in fi {};
        std::memcpy(&fi, in_payload, sizeof(fi));
        (void)fs_->forget(in_hdr.nodeid, fi.nlookup);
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
          (void)fs_->forget(arr[i].nodeid, arr[i].nlookup);
        }
      }
      return 0;
    }
    case FUSE_GETATTR: {
      struct stat st {};
      int r = fs_->getattr(in_hdr.nodeid, &st);
      if (r < 0) return r;
      if (out_cap < sizeof(struct fuse_attr_out)) return -ERANGE;
      struct fuse_attr_out ao {};
      ao.attr_valid = 1;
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
      if (si.valid & kFattrKillSuidgid) {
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
      int r = fs_->setattr(in_hdr.nodeid, &st, to_set, fip, in_hdr.uid,
                           in_hdr.gid);
      if (r < 0) return r;
      if (out_cap < sizeof(struct fuse_attr_out)) return -ERANGE;
      struct fuse_attr_out ao {};
      ao.attr_valid = 1;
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
      int r = fs_->mkdir(in_hdr.nodeid, name, mi.mode, in_hdr.uid, in_hdr.gid,
                         mi.umask, &nodeid, &st);
      if (r < 0) return r;
      if (out_cap < sizeof(struct fuse_entry_out)) return -ERANGE;
      struct fuse_entry_out eo {};
      fill_fuse_entry_out(nodeid, st, &eo);
      std::memcpy(out_payload, &eo, sizeof(eo));
      *out_len = sizeof(eo);
      return 0;
    }
    case FUSE_UNLINK: {
      std::string_view name = extract_cstr(in_payload, in_len);
      return fs_->unlink(in_hdr.nodeid, name, in_hdr.uid, in_hdr.gid);
    }
    case FUSE_RMDIR: {
      std::string_view name = extract_cstr(in_payload, in_len);
      return fs_->rmdir(in_hdr.nodeid, name);
    }
    case FUSE_RENAME:
    case FUSE_RENAME2: {
      size_t hdr_sz = (in_hdr.opcode == FUSE_RENAME2)
                          ? sizeof(struct fuse_rename2_in)
                          : sizeof(struct fuse_rename_in);
      if (in_len <= hdr_sz) return -EINVAL;
      uint64_t newdir = 0;
      unsigned int flags = 0;
      if (in_hdr.opcode == FUSE_RENAME2) {
        struct fuse_rename2_in ri {};
        std::memcpy(&ri, in_payload, sizeof(ri));
        newdir = ri.newdir;
        flags = ri.flags;
      } else {
        struct fuse_rename_in ri {};
        std::memcpy(&ri, in_payload, sizeof(ri));
        newdir = ri.newdir;
      }
      const uint8_t *p = static_cast<const uint8_t *>(in_payload) + hdr_sz;
      size_t rem = in_len - hdr_sz;
      std::string_view oldname = extract_cstr(p, rem);
      if (oldname.size() + 1 >= rem) return -EINVAL;
      std::string_view newname =
          extract_cstr(p + oldname.size() + 1, rem - oldname.size() - 1);
      return fs_->rename(in_hdr.nodeid, oldname, newdir, newname, flags);
    }
    case FUSE_LINK: {
      if (in_len <= sizeof(struct fuse_link_in)) return -EINVAL;
      struct fuse_link_in li {};
      std::memcpy(&li, in_payload, sizeof(li));
      std::string_view name = extract_cstr(
          static_cast<const uint8_t *>(in_payload) + sizeof(li),
          in_len - sizeof(li));
      uint64_t nodeid = 0;
      struct stat st {};
      int r = fs_->link(li.oldnodeid, in_hdr.nodeid, name, &nodeid, &st);
      if (r < 0) return r;
      if (out_cap < sizeof(struct fuse_entry_out)) return -ERANGE;
      struct fuse_entry_out eo {};
      fill_fuse_entry_out(nodeid, st, &eo);
      std::memcpy(out_payload, &eo, sizeof(eo));
      *out_len = sizeof(eo);
      return 0;
    }
    case FUSE_OPEN: {
      if (in_len < sizeof(struct fuse_open_in)) return -EINVAL;
      if (out_cap < sizeof(struct fuse_open_out)) return -ERANGE;
      struct fuse_open_in oi {};
      std::memcpy(&oi, in_payload, sizeof(oi));
      void *fh = nullptr;
      bool keep_cache = false;
      int r = fs_->open(in_hdr.nodeid, static_cast<int>(oi.flags), &fh,
                        &keep_cache);
      if (r < 0) return r;
      struct fuse_open_out oo {};
      oo.fh = track_file_open(in_hdr.nodeid, static_cast<int>(oi.flags), fh);
      oo.open_flags = keep_cache ? FOPEN_KEEP_CACHE : 0;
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
      int r = fs_->creat(in_hdr.nodeid, name, static_cast<int>(ci.flags),
                         ci.mode, in_hdr.uid, in_hdr.gid, ci.umask, &nodeid,
                         &st, &fh);
      if (r < 0) return r;
      struct fuse_entry_out eo {};
      fill_fuse_entry_out(nodeid, st, &eo);
      struct fuse_open_out oo {};
      oo.fh = track_file_open(nodeid, static_cast<int>(ci.flags), fh);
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
      ssize_t n = fs_->read_into(in_hdr.nodeid, live_fh,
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
      ssize_t n = fs_->write(in_hdr.nodeid, live_fh, data, to_write,
                             static_cast<off_t>(wi.offset));
      if (n < 0) return static_cast<int>(n);
      if (n > 0) maybe_kill_priv_on_write(fs_, in_hdr, wi.write_flags);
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
      if (fi.lock_owner != 0) {
        PosixLockManager::global().release_owner(in_hdr.nodeid, fi.lock_owner);
      }
      void *live_fh = nullptr;
      bool is_dead = false;
      if (!resolve_file_fh(fi.fh, &live_fh, &is_dead) || is_dead) {
        return 0;
      }
      return fs_->flush(in_hdr.nodeid, live_fh);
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
      struct flock fl {};
      fuse_lock_to_flock(li.lk, &fl);
      int r = PosixLockManager::global().getlk(in_hdr.nodeid, li.owner, &fl);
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
      const bool sleep = (in_hdr.opcode == FUSE_SETLKW);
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
        return PosixLockManager::global().flock_op(in_hdr.nodeid, li.owner, op);
      }
#endif
      struct flock fl {};
      fuse_lock_to_flock(li.lk, &fl);
      return PosixLockManager::global().setlk(in_hdr.nodeid, li.owner, fl,
                                              sleep, sleep ? 30000ULL : 0ULL);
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
      return fs_->fsync(in_hdr.nodeid, live_fh, (fi.fsync_flags & 1) != 0);
    }
    case FUSE_RELEASE: {
      if (in_len < sizeof(struct fuse_release_in)) return -EINVAL;
      struct fuse_release_in ri {};
      std::memcpy(&ri, in_payload, sizeof(ri));
#ifdef FUSE_RELEASE_FLOCK_UNLOCK
      if ((ri.release_flags & FUSE_RELEASE_FLOCK_UNLOCK) != 0 &&
          ri.lock_owner != 0) {
        PosixLockManager::global().release_flock_owner(in_hdr.nodeid,
                                                       ri.lock_owner);
      }
#endif
      void *live_fh = nullptr;
      bool is_dead = false;
      if (!take_file_release(ri.fh, &live_fh, &is_dead) || is_dead) {
        return 0;
      }
      return fs_->release(in_hdr.nodeid, live_fh);
    }
    case FUSE_OPENDIR: {
      if (out_cap < sizeof(struct fuse_open_out)) return -ERANGE;
      struct fuse_file_info ffi {};
      int r = fs_->opendir(in_hdr.nodeid, &ffi);
      if (r < 0) return r;
      struct fuse_open_out oo {};
      oo.fh = track_dir_open(in_hdr.nodeid, reinterpret_cast<void *>(ffi.fh));
      std::memcpy(out_payload, &oo, sizeof(oo));
      *out_len = sizeof(oo);
      return 0;
    }
    case FUSE_READDIR:
    case FUSE_READDIRPLUS: {
      if (in_len < sizeof(struct fuse_read_in)) return -EINVAL;
      struct fuse_read_in ri {};
      std::memcpy(&ri, in_payload, sizeof(ri));
      void *live_dh = nullptr;
      bool is_dead = false;
      if (!resolve_dir_fh(ri.fh, &live_dh, &is_dead) || is_dead) {
        return -ESTALE;
      }
      ReaddirPackCtx pctx;
      pctx.buf = static_cast<uint8_t *>(out_payload);
      pctx.cap = std::min<size_t>(ri.size, out_cap);
      pctx.plus = (in_hdr.opcode == FUSE_READDIRPLUS);
      int r = fs_->readdir(in_hdr.nodeid, static_cast<off_t>(ri.offset),
                           live_dh, &virtio_readdir_filler, &pctx,
                           &never_interrupted, pctx.plus, nullptr);
      if (r < 0) return r;
      update_dir_cursor(ri.fh, static_cast<off_t>(ri.offset));
      *out_len = pctx.pos;
      return 0;
    }
    case FUSE_RELEASEDIR: {
      if (in_len < sizeof(struct fuse_release_in)) return -EINVAL;
      struct fuse_release_in ri {};
      std::memcpy(&ri, in_payload, sizeof(ri));
      void *live_dh = nullptr;
      bool is_dead = false;
      if (!take_dir_release(ri.fh, &live_dh, &is_dead) || is_dead) {
        return 0;
      }
      return fs_->releasedir(in_hdr.nodeid, live_dh);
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
        int r = fs_->getxattr(in_hdr.nodeid, name.c_str(), nullptr, 0);
        if (r < 0) return r;
        if (out_cap < sizeof(struct fuse_getxattr_out)) return -ERANGE;
        struct fuse_getxattr_out go {};
        go.size = static_cast<uint32_t>(r);
        std::memcpy(out_payload, &go, sizeof(go));
        *out_len = sizeof(go);
        return 0;
      }
      int r = fs_->getxattr(in_hdr.nodeid, name.c_str(),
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
        int r = fs_->listxattr(in_hdr.nodeid, nullptr, 0);
        if (r < 0) return r;
        if (out_cap < sizeof(struct fuse_getxattr_out)) return -ERANGE;
        struct fuse_getxattr_out go {};
        go.size = static_cast<uint32_t>(r);
        std::memcpy(out_payload, &go, sizeof(go));
        *out_len = sizeof(go);
        return 0;
      }
      int r = fs_->listxattr(in_hdr.nodeid, static_cast<char *>(out_payload),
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
      if (!matches_layout(kCompatSetxattrInSize, &name, &val)) {
        if (sizeof(struct fuse_setxattr_in) > kCompatSetxattrInSize &&
            matches_layout(sizeof(struct fuse_setxattr_in), &name, &val)) {
          hdr_sz = sizeof(struct fuse_setxattr_in);
        } else {
          // Fallback for padded inputs where val_avail >= x_size.
          const uint8_t *p =
              static_cast<const uint8_t *>(in_payload) + hdr_sz;
          size_t rem = in_len - hdr_sz;
          name = extract_cstr(p, rem);
          if (name.empty() || name.size() + 1 > rem) return -EINVAL;
          val = reinterpret_cast<const char *>(p + name.size() + 1);
          if (x_size > rem - (name.size() + 1)) return -EINVAL;
        }
      }
      (void)hdr_sz;
      std::string name_s(name);
      return fs_->setxattr(in_hdr.nodeid, name_s.c_str(), val, x_size,
                           static_cast<int>(x_flags));
    }
    case FUSE_REMOVEXATTR: {
      std::string name(extract_cstr(in_payload, in_len));
      if (name.empty()) return -EINVAL;
      return fs_->removexattr(in_hdr.nodeid, name.c_str());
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
      int r = fs_->symlink(in_hdr.nodeid, name, link, in_hdr.uid, in_hdr.gid,
                           &nodeid, &st);
      if (r < 0) return r;
      if (out_cap < sizeof(struct fuse_entry_out)) return -ERANGE;
      struct fuse_entry_out eo {};
      fill_fuse_entry_out(nodeid, st, &eo);
      std::memcpy(out_payload, &eo, sizeof(eo));
      *out_len = sizeof(eo);
      return 0;
    }
    case FUSE_READLINK: {
      if (out_cap == 0) return -ERANGE;
      ssize_t r = fs_->readlink(in_hdr.nodeid,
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
      int r = fs_->mknod(in_hdr.nodeid, name, mi.mode, in_hdr.uid, in_hdr.gid,
                         &nodeid, &st, static_cast<dev_t>(mi.rdev));
      if (r < 0) return r;
      if (out_cap < sizeof(struct fuse_entry_out)) return -ERANGE;
      struct fuse_entry_out eo {};
      fill_fuse_entry_out(nodeid, st, &eo);
      std::memcpy(out_payload, &eo, sizeof(eo));
      *out_len = sizeof(eo);
      return 0;
    }
    case FUSE_FALLOCATE: {
      if (in_len < sizeof(struct fuse_fallocate_in)) return -EINVAL;
      struct fuse_fallocate_in fi {};
      std::memcpy(&fi, in_payload, sizeof(fi));
      if (fi.mode != 0) return -EOPNOTSUPP;
      void *live_fh = nullptr;
      bool is_dead = false;
      if (!resolve_file_fh(fi.fh, &live_fh, &is_dead) || is_dead) {
        return -ESTALE;
      }
      return fs_->fallocate(in_hdr.nodeid, static_cast<off_t>(fi.offset),
                            static_cast<off_t>(fi.length), live_fh);
    }
#ifdef FUSE_COPY_FILE_RANGE
    case FUSE_COPY_FILE_RANGE: {
      if (in_len < sizeof(struct fuse_copy_file_range_in)) return -EINVAL;
      struct fuse_copy_file_range_in ci {};
      std::memcpy(&ci, in_payload, sizeof(ci));
      void *live_in = nullptr;
      void *live_out = nullptr;
      bool dead_in = false;
      bool dead_out = false;
      if (!resolve_file_fh(ci.fh_in, &live_in, &dead_in) || dead_in ||
          !resolve_file_fh(ci.fh_out, &live_out, &dead_out) || dead_out) {
        return -ESTALE;
      }
      ssize_t r = fs_->copy_file_range(
          in_hdr.nodeid, static_cast<off_t>(ci.off_in), live_in, ci.nodeid_out,
          static_cast<off_t>(ci.off_out), live_out, static_cast<size_t>(ci.len),
          static_cast<int>(ci.flags));
      if (r < 0) return static_cast<int>(r);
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
      off_t r = fs_->lseek(in_hdr.nodeid, live_fh, static_cast<off_t>(li.offset),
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
    case FUSE_ACCESS:
      return 0;
    case FUSE_INTERRUPT: {
      if (in_len >= sizeof(struct fuse_interrupt_in)) {
        struct fuse_interrupt_in ii {};
        std::memcpy(&ii, in_payload, sizeof(ii));
        (void)AsyncPathLockTable::global_interrupt_registry().interrupt(
            ii.unique);
      }
      return 0;
    }
    case kFuseOpSyncfs:
      return 0;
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
      int r = fs_->tmpfile(in_hdr.nodeid, static_cast<int>(ci.flags), ci.mode,
                           in_hdr.uid, in_hdr.gid, ci.umask, &nodeid, &st, &fh);
      if (r < 0) return r;
      struct fuse_entry_out eo {};
      fill_fuse_entry_out(nodeid, st, &eo);
      struct fuse_open_out oo {};
      oo.fh = track_file_open(nodeid, static_cast<int>(ci.flags), fh);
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
      const bool dont_sync = (si.sx_flags & kStatxDontSync) != 0;
      struct stat st {};
      struct timespec btime {};
      bool has_btime = false;
      int r = fs_->getattr_statx(in_hdr.nodeid, &st, dont_sync, &btime,
                                 &has_btime);
      if (r < 0) return r;
      VirtioFuseStatxOut so {};
      so.attr_valid = 1;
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

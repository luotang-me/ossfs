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
#include <linux/fuse.h>
#include <photon/io/fd-events.h>
#include <photon/photon.h>
#include <photon/thread/thread11.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <algorithm>
#include <condition_variable>
#include <cstring>
#include <string>
#include <string_view>

#include "common/fuse.h"
#include "common/logger.h"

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

}  // namespace

OssFsVirtioBridge::OssFsVirtioBridge(IFileSystemFuseLL *fs) : fs_(fs) {}

OssFsVirtioBridge::~OssFsVirtioBridge() { stop(); }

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
      struct fuse_file_info ffi {};
      struct fuse_file_info *fip = nullptr;
      if (si.valid & FATTR_FH) {
        ffi.fh = si.fh;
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
      struct fuse_open_in oi {};
      std::memcpy(&oi, in_payload, sizeof(oi));
      void *fh = nullptr;
      bool keep_cache = false;
      int r = fs_->open(in_hdr.nodeid, static_cast<int>(oi.flags), &fh,
                        &keep_cache);
      if (r < 0) return r;
      if (out_cap < sizeof(struct fuse_open_out)) return -ERANGE;
      struct fuse_open_out oo {};
      oo.fh = reinterpret_cast<uint64_t>(fh);
      oo.open_flags = keep_cache ? FOPEN_KEEP_CACHE : 0;
      std::memcpy(out_payload, &oo, sizeof(oo));
      *out_len = sizeof(oo);
      return 0;
    }
    case FUSE_CREATE: {
      if (in_len <= sizeof(struct fuse_create_in)) return -EINVAL;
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
      if (out_cap <
          sizeof(struct fuse_entry_out) + sizeof(struct fuse_open_out)) {
        return -ERANGE;
      }
      struct fuse_entry_out eo {};
      fill_fuse_entry_out(nodeid, st, &eo);
      struct fuse_open_out oo {};
      oo.fh = reinterpret_cast<uint64_t>(fh);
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
      size_t want = std::min<size_t>(ri.size, out_cap);
      ssize_t n = fs_->read_into(in_hdr.nodeid,
                                 reinterpret_cast<void *>(ri.fh),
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
      const char *data =
          reinterpret_cast<const char *>(in_payload) + sizeof(wi);
      size_t avail = in_len - sizeof(wi);
      size_t to_write = std::min<size_t>(wi.size, avail);
      ssize_t n = fs_->write(in_hdr.nodeid, reinterpret_cast<void *>(wi.fh),
                             data, to_write, static_cast<off_t>(wi.offset));
      if (n < 0) return static_cast<int>(n);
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
      return fs_->flush(in_hdr.nodeid, reinterpret_cast<void *>(fi.fh));
    }
    case FUSE_FSYNC: {
      if (in_len < sizeof(struct fuse_fsync_in)) return -EINVAL;
      struct fuse_fsync_in fi {};
      std::memcpy(&fi, in_payload, sizeof(fi));
      return fs_->fsync(in_hdr.nodeid, reinterpret_cast<void *>(fi.fh),
                        (fi.fsync_flags & 1) != 0);
    }
    case FUSE_RELEASE: {
      if (in_len < sizeof(struct fuse_release_in)) return -EINVAL;
      struct fuse_release_in ri {};
      std::memcpy(&ri, in_payload, sizeof(ri));
      return fs_->release(in_hdr.nodeid, reinterpret_cast<void *>(ri.fh));
    }
    case FUSE_OPENDIR: {
      struct fuse_file_info ffi {};
      int r = fs_->opendir(in_hdr.nodeid, &ffi);
      if (r < 0) return r;
      if (out_cap < sizeof(struct fuse_open_out)) return -ERANGE;
      struct fuse_open_out oo {};
      oo.fh = ffi.fh;
      std::memcpy(out_payload, &oo, sizeof(oo));
      *out_len = sizeof(oo);
      return 0;
    }
    case FUSE_READDIR:
    case FUSE_READDIRPLUS: {
      if (in_len < sizeof(struct fuse_read_in)) return -EINVAL;
      struct fuse_read_in ri {};
      std::memcpy(&ri, in_payload, sizeof(ri));
      ReaddirPackCtx pctx;
      pctx.buf = static_cast<uint8_t *>(out_payload);
      pctx.cap = std::min<size_t>(ri.size, out_cap);
      pctx.plus = (in_hdr.opcode == FUSE_READDIRPLUS);
      int r = fs_->readdir(in_hdr.nodeid, static_cast<off_t>(ri.offset),
                           reinterpret_cast<void *>(ri.fh),
                           &virtio_readdir_filler, &pctx, &never_interrupted,
                           pctx.plus, nullptr);
      if (r < 0) return r;
      *out_len = pctx.pos;
      return 0;
    }
    case FUSE_RELEASEDIR: {
      if (in_len < sizeof(struct fuse_release_in)) return -EINVAL;
      struct fuse_release_in ri {};
      std::memcpy(&ri, in_payload, sizeof(ri));
      return fs_->releasedir(in_hdr.nodeid, reinterpret_cast<void *>(ri.fh));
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
      if (in_len <= sizeof(struct fuse_setxattr_in)) return -EINVAL;
      struct fuse_setxattr_in si {};
      std::memcpy(&si, in_payload, sizeof(si));
      const uint8_t *p =
          static_cast<const uint8_t *>(in_payload) + sizeof(si);
      size_t rem = in_len - sizeof(si);
      std::string_view name = extract_cstr(p, rem);
      if (name.empty() || name.size() + 1 > rem) return -EINVAL;
      const char *val =
          reinterpret_cast<const char *>(p + name.size() + 1);
      size_t val_avail = rem - (name.size() + 1);
      if (si.size > val_avail) return -EINVAL;
      std::string name_s(name);
      return fs_->setxattr(in_hdr.nodeid, name_s.c_str(), val, si.size,
                           static_cast<int>(si.flags));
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
                         &nodeid, &st);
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
      return fs_->fallocate(in_hdr.nodeid, static_cast<off_t>(fi.offset),
                            static_cast<off_t>(fi.length),
                            reinterpret_cast<void *>(fi.fh));
    }
#ifdef FUSE_COPY_FILE_RANGE
    case FUSE_COPY_FILE_RANGE: {
      if (in_len < sizeof(struct fuse_copy_file_range_in)) return -EINVAL;
      struct fuse_copy_file_range_in ci {};
      std::memcpy(&ci, in_payload, sizeof(ci));
      ssize_t r = fs_->copy_file_range(
          in_hdr.nodeid, static_cast<off_t>(ci.off_in),
          reinterpret_cast<void *>(ci.fh_in), ci.nodeid_out,
          static_cast<off_t>(ci.off_out), reinterpret_cast<void *>(ci.fh_out),
          static_cast<size_t>(ci.len), static_cast<int>(ci.flags));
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
      off_t r = fs_->lseek(in_hdr.nodeid, reinterpret_cast<void *>(li.fh),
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
    case FUSE_ACCESS:
      return 0;
    default:
      return -ENOSYS;
  }
}

}  // namespace OssFileSystem

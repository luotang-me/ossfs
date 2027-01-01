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

#include "posix_io_engine.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <sstream>

#include "common/logger.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace storage {

namespace {

uint64_t steady_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

int mkdir_p_dir(const std::string &dir) {
  if (dir.empty()) return 0;
  std::string cur;
  size_t pos = 0;
  if (dir[0] == '/') {
    cur = "/";
    pos = 1;
  }
  while (pos <= dir.size()) {
    size_t slash = dir.find('/', pos);
    std::string part = (slash == std::string::npos)
                           ? dir.substr(pos)
                           : dir.substr(pos, slash - pos);
    if (!part.empty()) {
      if (!cur.empty() && cur.back() != '/') cur.push_back('/');
      cur.append(part);
      if (::mkdir(cur.c_str(), 0700) != 0 && errno != EEXIST) {
        return -errno;
      }
    }
    if (slash == std::string::npos) break;
    pos = slash + 1;
  }
  return 0;
}

std::string parent_dir_of(const std::string &path) {
  size_t slash = path.rfind('/');
  if (slash == std::string::npos || slash == 0) return {};
  return path.substr(0, slash);
}

ssize_t pread_all_fd(int fd, void *buf, size_t len, uint64_t off) {
  size_t done = 0;
  auto *p = static_cast<char *>(buf);
  while (done < len) {
    ssize_t n = ::pread(fd, p + done, len - done, static_cast<off_t>(off + done));
    if (n > 0) {
      done += static_cast<size_t>(n);
      continue;
    }
    if (n == 0) break;
    if (errno == EINTR) continue;
    return -errno;
  }
  return static_cast<ssize_t>(done);
}

ssize_t pwrite_all_fd(int fd, const void *buf, size_t len, uint64_t off) {
  size_t done = 0;
  const auto *p = static_cast<const char *>(buf);
  while (done < len) {
    ssize_t n =
        ::pwrite(fd, p + done, len - done, static_cast<off_t>(off + done));
    if (n > 0) {
      done += static_cast<size_t>(n);
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    return (n < 0) ? -errno : -EIO;
  }
  return static_cast<ssize_t>(done);
}

ssize_t preadv_fd(int fd, const struct iovec *iov, int iovcnt, uint64_t off) {
  while (true) {
    ssize_t n = ::preadv(fd, iov, iovcnt, static_cast<off_t>(off));
    if (n >= 0) return n;
    if (errno == EINTR) continue;
    return -errno;
  }
}

ssize_t pwritev_fd(int fd, const struct iovec *iov, int iovcnt, uint64_t off) {
  while (true) {
    ssize_t n = ::pwritev(fd, iov, iovcnt, static_cast<off_t>(off));
    if (n >= 0) return n;
    if (errno == EINTR) continue;
    return -errno;
  }
}

}  // namespace

PosixFileIoEngine::PosixFileIoEngine(StorageIoEngineOptions opts)
    : opts_(std::move(opts)),
      direct_mode_(opts_.kind == StorageIoEngineKind::kPosixDirect ||
                   (opts_.kind != StorageIoEngineKind::kPosixBuffered &&
                    opts_.direct_io)),
      pool_(opts_.logical_block_size > 0 ? opts_.logical_block_size : 4096u) {}

PosixFileIoEngine::~PosixFileIoEngine() { close(); }

IoEngineCapabilities PosixFileIoEngine::capabilities() const {
  IoEngineCapabilities caps;
  caps.logical_block_size =
      opts_.logical_block_size > 0 ? opts_.logical_block_size : 4096u;
  caps.dma_alignment = caps.logical_block_size;
  caps.max_io_depth = opts_.io_depth > 0 ? opts_.io_depth : 64u;
  caps.max_sgl_entries = 64;
  caps.requires_aligned_io = o_direct_active_ || is_block_device_;
  caps.supports_native_async = false;
  caps.supports_fd_handoff = !is_block_device_;
  caps.supports_discard = true;
  caps.supports_registered_bufs = false;
  caps.is_block_device = is_block_device_;
  return caps;
}

int PosixFileIoEngine::open_path_fd(const std::string &full_path, bool create,
                                    uint64_t prealloc_bytes, bool *is_blk_out,
                                    bool *direct_used_out, uint64_t *size_out) {
  if (is_blk_out) *is_blk_out = false;
  if (direct_used_out) *direct_used_out = false;
  if (size_out) *size_out = 0;

  if (create) {
    int mrc = mkdir_p_dir(parent_dir_of(full_path));
    if (mrc != 0) return mrc;
  }

  int flags = O_RDWR | O_CLOEXEC;
  if (create) flags |= O_CREAT;
  bool tried_direct = false;
  if (direct_mode_) {
    flags |= O_DIRECT;
    tried_direct = true;
  }

  int fd = ::open(full_path.c_str(), flags, 0600);
  if (fd < 0 && tried_direct && (errno == EINVAL || errno == EOPNOTSUPP) &&
      opts_.allow_direct_io_fallback) {
    LOG_WARN(
        "PosixFileIoEngine: O_DIRECT rejected on ` (errno=`), falling back "
        "to buffered POSIX",
        full_path, errno);
    flags &= ~O_DIRECT;
    tried_direct = false;
    fd = ::open(full_path.c_str(), flags, 0600);
  }
  if (fd < 0) return -errno;

  struct stat st {};
  if (::fstat(fd, &st) != 0) {
    int err = -errno;
    ::close(fd);
    return err;
  }

  bool is_blk = S_ISBLK(st.st_mode);
  uint64_t sz = 0;
  if (is_blk) {
    if (::ioctl(fd, BLKGETSIZE64, &sz) != 0) {
      int err = -errno;
      ::close(fd);
      return err;
    }
  } else {
    sz = static_cast<uint64_t>(st.st_size);
    if (prealloc_bytes > sz) {
      if (opts_.preallocate) {
        if (::fallocate(fd, 0, 0, static_cast<off_t>(prealloc_bytes)) != 0) {
          // Some filesystems (e.g. tmpfs or older mounts) reject fallocate.
          if (::ftruncate(fd, static_cast<off_t>(prealloc_bytes)) != 0) {
            int err = -errno;
            ::close(fd);
            return err;
          }
        }
      } else {
        if (::ftruncate(fd, static_cast<off_t>(prealloc_bytes)) != 0) {
          int err = -errno;
          ::close(fd);
          return err;
        }
      }
      sz = prealloc_bytes;
    }
  }

  if (is_blk_out) *is_blk_out = is_blk;
  if (direct_used_out) *direct_used_out = tried_direct;
  if (size_out) *size_out = sz;
  return fd;
}

int PosixFileIoEngine::init() {
  if (open_.load(std::memory_order_acquire)) return 0;
  if (!opts_.device_path.empty()) {
    bool is_blk = false;
    bool used_direct = false;
    uint64_t sz = 0;
    int fd = open_path_fd(opts_.device_path, opts_.create_if_missing,
                          opts_.capacity_bytes, &is_blk, &used_direct, &sz);
    if (fd < 0) return fd;
    single_fd_ = fd;
    is_block_device_ = is_blk;
    o_direct_active_ = used_direct;
    capacity_bytes_.store(
        opts_.capacity_bytes > 0 && opts_.capacity_bytes < sz
            ? opts_.capacity_bytes
            : sz,
        std::memory_order_relaxed);
    open_.store(true, std::memory_order_release);
    return 0;
  }

  if (!opts_.base_dir.empty()) {
    int mrc = mkdir_p_dir(opts_.base_dir);
    if (mrc != 0) return mrc;
    o_direct_active_ = direct_mode_;
    capacity_bytes_.store(opts_.capacity_bytes, std::memory_order_relaxed);
    open_.store(true, std::memory_order_release);
    return 0;
  }
  return -EINVAL;
}

void PosixFileIoEngine::close() {
  if (!open_.exchange(false, std::memory_order_acq_rel)) return;
  if (single_fd_ >= 0) {
    ::close(single_fd_);
    single_fd_ = -1;
  }
  std::lock_guard<std::mutex> lk(handles_mu_);
  for (auto &kv : handles_) {
    if (kv.second >= 0) ::close(kv.second);
  }
  handles_.clear();
}

int PosixFileIoEngine::open_handle(const std::string &rel_path, bool create,
                                   uint64_t prealloc_bytes,
                                   int64_t *handle_out) {
  if (!handle_out) return -EINVAL;
  if (!open_.load(std::memory_order_acquire)) return -EBADF;
  if (single_fd_ >= 0 && rel_path.empty()) {
    *handle_out = 0;
    return 0;
  }
  if (opts_.base_dir.empty()) return -EOPNOTSUPP;

  std::string full = opts_.base_dir;
  if (!full.empty() && full.back() != '/') full.push_back('/');
  full.append(rel_path);

  bool is_blk = false;
  bool used_direct = false;
  uint64_t sz = 0;
  int fd =
      open_path_fd(full, create, prealloc_bytes, &is_blk, &used_direct, &sz);
  if (fd < 0) return fd;

  std::lock_guard<std::mutex> lk(handles_mu_);
  const int64_t id = next_handle_id_++;
  handles_[id] = fd;
  *handle_out = id;
  return 0;
}

void PosixFileIoEngine::close_handle(int64_t handle_id) {
  if (handle_id <= 0) return;
  std::lock_guard<std::mutex> lk(handles_mu_);
  auto it = handles_.find(handle_id);
  if (it != handles_.end()) {
    if (it->second >= 0) ::close(it->second);
    handles_.erase(it);
  }
}

int PosixFileIoEngine::remove_handle(const std::string &rel_path) {
  if (opts_.base_dir.empty() || rel_path.empty()) return -EOPNOTSUPP;
  std::string full = opts_.base_dir;
  if (!full.empty() && full.back() != '/') full.push_back('/');
  full.append(rel_path);
  if (::unlink(full.c_str()) != 0 && errno != ENOENT) return -errno;
  return 0;
}

int PosixFileIoEngine::dup_posix_fd(int64_t handle_id, int *fd_out) {
  if (!fd_out) return -EINVAL;
  if (is_block_device_) return -EOPNOTSUPP;
  int fd = resolve_fd(handle_id);
  if (fd < 0) return -EBADF;
  int dup_fd = ::fcntl(fd, F_DUPFD_CLOEXEC, 0);
  if (dup_fd < 0) return -errno;
  *fd_out = dup_fd;
  return 0;
}

int PosixFileIoEngine::resolve_fd(int64_t handle_id) const {
  if (handle_id == 0) return single_fd_;
  std::lock_guard<std::mutex> lk(handles_mu_);
  auto it = handles_.find(handle_id);
  return (it != handles_.end()) ? it->second : -1;
}

int PosixFileIoEngine::execute_one(StorageIoRequest *req) {
  const uint64_t t0 = steady_now_us();
  int fd = resolve_fd(req->handle_id);
  if (fd < 0) {
    req->result = -EBADF;
    req->latency_us = steady_now_us() - t0;
    errors_.fetch_add(1, std::memory_order_relaxed);
    if (req->on_done) req->on_done(req->result);
    return 0;
  }

  ssize_t res = 0;
  switch (req->op) {
    case StorageIoRequest::Op::kRead:
      if (req->iov && req->iovcnt > 0) {
        res = preadv_fd(fd, req->iov, req->iovcnt, req->offset);
      } else {
        res = pread_all_fd(fd, req->buf, req->length, req->offset);
      }
      read_ops_.fetch_add(1, std::memory_order_relaxed);
      if (res > 0) {
        read_bytes_.fetch_add(static_cast<uint64_t>(res),
                              std::memory_order_relaxed);
      }
      break;
    case StorageIoRequest::Op::kWrite:
      if (req->iov && req->iovcnt > 0) {
        res = pwritev_fd(fd, req->iov, req->iovcnt, req->offset);
      } else {
        res = pwrite_all_fd(fd, req->buf, req->length, req->offset);
      }
      write_ops_.fetch_add(1, std::memory_order_relaxed);
      if (res > 0) {
        write_bytes_.fetch_add(static_cast<uint64_t>(res),
                               std::memory_order_relaxed);
      }
      break;
    case StorageIoRequest::Op::kFdatasync:
      res = (::fdatasync(fd) == 0) ? 0 : -errno;
      sync_ops_.fetch_add(1, std::memory_order_relaxed);
      break;
    case StorageIoRequest::Op::kDiscard:
      if (is_block_device_ && req->handle_id == 0) {
        uint64_t range[2] = {req->offset, static_cast<uint64_t>(req->length)};
        res = (::ioctl(fd, BLKDISCARD, range) == 0) ? 0 : -errno;
      } else {
        res = (::fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                           static_cast<off_t>(req->offset),
                           static_cast<off_t>(req->length)) == 0)
                  ? 0
                  : -errno;
        if (res == -EOPNOTSUPP || res == -ENOSYS) res = 0;
      }
      discard_ops_.fetch_add(1, std::memory_order_relaxed);
      break;
  }

  req->result = res;
  req->latency_us = steady_now_us() - t0;
  if (res < 0) errors_.fetch_add(1, std::memory_order_relaxed);
  if (req->on_done) req->on_done(req->result);
  return 0;
}

int PosixFileIoEngine::submit_batch(StorageIoRequest *reqs, size_t count) {
  if (!open_.load(std::memory_order_acquire)) return -EBADF;
  if (count == 0) return 0;
  if (!reqs) return -EINVAL;
  for (size_t i = 0; i < count; ++i) {
    execute_one(&reqs[i]);
  }
  return static_cast<int>(count);
}

std::string PosixFileIoEngine::stats_json() const {
  std::ostringstream os;
  os << "{\"engine\":\"" << name() << "\""
     << ",\"o_direct\":" << (o_direct_active_ ? "true" : "false")
     << ",\"is_block_device\":" << (is_block_device_ ? "true" : "false")
     << ",\"capacity_bytes\":" << capacity_bytes()
     << ",\"read_ops\":" << read_ops_.load(std::memory_order_relaxed)
     << ",\"write_ops\":" << write_ops_.load(std::memory_order_relaxed)
     << ",\"sync_ops\":" << sync_ops_.load(std::memory_order_relaxed)
     << ",\"discard_ops\":" << discard_ops_.load(std::memory_order_relaxed)
     << ",\"read_bytes\":" << read_bytes_.load(std::memory_order_relaxed)
     << ",\"write_bytes\":" << write_bytes_.load(std::memory_order_relaxed)
     << ",\"errors\":" << errors_.load(std::memory_order_relaxed) << "}";
  return os.str();
}

void PosixFileIoEngine::append_prometheus_metrics(
    std::string &out, const std::string &prefix) const {
  std::ostringstream os;
  os << prefix << "_io_engine_read_ops_total{engine=\"" << name() << "\"} "
     << read_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_write_ops_total{engine=\"" << name() << "\"} "
     << write_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_read_bytes_total{engine=\"" << name() << "\"} "
     << read_bytes_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_write_bytes_total{engine=\"" << name() << "\"} "
     << write_bytes_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_errors_total{engine=\"" << name() << "\"} "
     << errors_.load(std::memory_order_relaxed) << "\n";
  out.append(os.str());
}

}  // namespace storage
}  // namespace tiered_cache
}  // namespace OssFileSystem

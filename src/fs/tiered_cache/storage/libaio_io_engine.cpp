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

#include "libaio_io_engine.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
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

int mkdir_p_parent(const std::string &path) {
  size_t slash = path.rfind('/');
  if (slash == std::string::npos || slash == 0) return 0;
  std::string dir = path.substr(0, slash);
  std::string cur;
  size_t pos = 0;
  if (dir[0] == '/') {
    cur = "/";
    pos = 1;
  }
  while (pos <= dir.size()) {
    size_t next = dir.find('/', pos);
    std::string part = (next == std::string::npos)
                           ? dir.substr(pos)
                           : dir.substr(pos, next - pos);
    if (!part.empty()) {
      if (!cur.empty() && cur.back() != '/') cur.push_back('/');
      cur.append(part);
      if (::mkdir(cur.c_str(), 0700) != 0 && errno != EEXIST) return -errno;
    }
    if (next == std::string::npos) break;
    pos = next + 1;
  }
  return 0;
}

}  // namespace

LibAioIoEngine::LibAioIoEngine(StorageIoEngineOptions opts)
    : opts_(std::move(opts)),
      pool_(opts_.logical_block_size > 0 ? opts_.logical_block_size : 4096u) {}

LibAioIoEngine::~LibAioIoEngine() { close(); }

IoEngineCapabilities LibAioIoEngine::capabilities() const {
  IoEngineCapabilities caps;
  caps.logical_block_size =
      opts_.logical_block_size > 0 ? opts_.logical_block_size : 4096u;
  caps.dma_alignment = caps.logical_block_size;
  caps.max_io_depth = std::clamp<uint32_t>(opts_.io_depth, 1u, 1024u);
  caps.max_sgl_entries = 64;
  caps.requires_aligned_io = o_direct_active_ || is_block_device_;
  caps.supports_native_async = true;
  caps.supports_fd_handoff = !is_block_device_;
  caps.supports_discard = true;
  caps.supports_registered_bufs = false;
  caps.is_block_device = is_block_device_;
  return caps;
}

int LibAioIoEngine::init() {
  if (open_.load(std::memory_order_acquire)) return 0;
  if (opts_.device_path.empty() && opts_.base_dir.empty()) return -EINVAL;

  if (!opts_.device_path.empty()) {
    if (opts_.create_if_missing) {
      int mrc = mkdir_p_parent(opts_.device_path);
      if (mrc != 0) return mrc;
    }
    int flags = O_RDWR | O_CLOEXEC;
    if (opts_.create_if_missing) flags |= O_CREAT;
    bool tried_direct = opts_.direct_io;
    if (tried_direct) flags |= O_DIRECT;

    int fd = ::open(opts_.device_path.c_str(), flags, 0600);
    if (fd < 0 && tried_direct && (errno == EINVAL || errno == EOPNOTSUPP) &&
        opts_.allow_direct_io_fallback) {
      LOG_WARN(
          "LibAioIoEngine: O_DIRECT rejected on ` (errno=`), falling back "
          "without O_DIRECT",
          opts_.device_path, errno);
      flags &= ~O_DIRECT;
      tried_direct = false;
      fd = ::open(opts_.device_path.c_str(), flags, 0600);
    }
    if (fd < 0) return -errno;

    struct stat st {};
    if (::fstat(fd, &st) != 0) {
      int err = -errno;
      ::close(fd);
      return err;
    }
    is_block_device_ = S_ISBLK(st.st_mode);
    o_direct_active_ = tried_direct;

    uint64_t sz = 0;
    if (is_block_device_) {
      if (::ioctl(fd, BLKGETSIZE64, &sz) != 0) {
        int err = -errno;
        ::close(fd);
        return err;
      }
    } else {
      sz = static_cast<uint64_t>(st.st_size);
      if (opts_.capacity_bytes > sz) {
        if (opts_.preallocate) {
          if (::fallocate(fd, 0, 0, static_cast<off_t>(opts_.capacity_bytes)) !=
              0) {
            if (::ftruncate(fd, static_cast<off_t>(opts_.capacity_bytes)) !=
                0) {
              int err = -errno;
              ::close(fd);
              return err;
            }
          }
        } else {
          if (::ftruncate(fd, static_cast<off_t>(opts_.capacity_bytes)) != 0) {
            int err = -errno;
            ::close(fd);
            return err;
          }
        }
        sz = opts_.capacity_bytes;
      }
    }
    single_fd_ = fd;
    capacity_bytes_.store(
        opts_.capacity_bytes > 0 && opts_.capacity_bytes < sz
            ? opts_.capacity_bytes
            : sz,
        std::memory_order_relaxed);
  } else {
    int mrc = mkdir_p_parent(opts_.base_dir + "/x");
    if (mrc != 0) return mrc;
    o_direct_active_ = opts_.direct_io;
    capacity_bytes_.store(opts_.capacity_bytes, std::memory_order_relaxed);
  }

  const uint32_t nq = std::clamp<uint32_t>(opts_.num_queues, 1u, 32u);
  const uint32_t depth = std::clamp<uint32_t>(opts_.io_depth, 1u, 1024u);
  queues_.reserve(nq);
  for (uint32_t i = 0; i < nq; ++i) {
    auto q = std::make_unique<AioQueue>();
    q->max_depth = depth;
    int rc = ::io_setup(static_cast<int>(depth), &q->ctx);
    if (rc < 0) {
      close();
      return rc;
    }
    if (opts_.libaio_use_eventfd) {
      q->event_fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    }
    queues_.push_back(std::move(q));
  }

  open_.store(true, std::memory_order_release);
  return 0;
}

void LibAioIoEngine::close() {
  open_.store(false, std::memory_order_release);
  for (auto &q : queues_) {
    if (!q) continue;
    std::lock_guard<std::mutex> lk(q->mu);
    if (q->ctx) {
      ::io_destroy(q->ctx);
      q->ctx = nullptr;
    }
    if (q->event_fd >= 0) {
      ::close(q->event_fd);
      q->event_fd = -1;
    }
  }
  queues_.clear();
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

int LibAioIoEngine::open_handle(const std::string &rel_path, bool create,
                                uint64_t prealloc_bytes, int64_t *handle_out) {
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
  if (create) {
    int mrc = mkdir_p_parent(full);
    if (mrc != 0) return mrc;
  }
  int flags = O_RDWR | O_CLOEXEC | (create ? O_CREAT : 0);
  if (o_direct_active_) flags |= O_DIRECT;
  int fd = ::open(full.c_str(), flags, 0600);
  if (fd < 0 && o_direct_active_ && (errno == EINVAL || errno == EOPNOTSUPP) &&
      opts_.allow_direct_io_fallback) {
    flags &= ~O_DIRECT;
    fd = ::open(full.c_str(), flags, 0600);
  }
  if (fd < 0) return -errno;
  if (prealloc_bytes > 0) {
    struct stat st {};
    if (::fstat(fd, &st) == 0 &&
        static_cast<uint64_t>(st.st_size) < prealloc_bytes) {
      if (::ftruncate(fd, static_cast<off_t>(prealloc_bytes)) != 0) {
        int err = -errno;
        ::close(fd);
        return err;
      }
    }
  }
  std::lock_guard<std::mutex> lk(handles_mu_);
  const int64_t id = next_handle_id_++;
  handles_[id] = fd;
  *handle_out = id;
  return 0;
}

void LibAioIoEngine::close_handle(int64_t handle_id) {
  if (handle_id <= 0) return;
  std::lock_guard<std::mutex> lk(handles_mu_);
  auto it = handles_.find(handle_id);
  if (it != handles_.end()) {
    if (it->second >= 0) ::close(it->second);
    handles_.erase(it);
  }
}

int LibAioIoEngine::remove_handle(const std::string &rel_path) {
  if (opts_.base_dir.empty() || rel_path.empty()) return -EOPNOTSUPP;
  std::string full = opts_.base_dir;
  if (!full.empty() && full.back() != '/') full.push_back('/');
  full.append(rel_path);
  if (::unlink(full.c_str()) != 0 && errno != ENOENT) return -errno;
  return 0;
}

int LibAioIoEngine::dup_posix_fd(int64_t handle_id, int *fd_out) {
  if (!fd_out) return -EINVAL;
  if (is_block_device_) return -EOPNOTSUPP;
  int fd = resolve_fd(handle_id);
  if (fd < 0) return -EBADF;
  int dfd = ::fcntl(fd, F_DUPFD_CLOEXEC, 0);
  if (dfd < 0) return -errno;
  *fd_out = dfd;
  return 0;
}

int LibAioIoEngine::resolve_fd(int64_t handle_id) const {
  if (handle_id == 0) return single_fd_;
  std::lock_guard<std::mutex> lk(handles_mu_);
  auto it = handles_.find(handle_id);
  return (it != handles_.end()) ? it->second : -1;
}

int LibAioIoEngine::submit_aio_chunk(AioQueue *q, StorageIoRequest **reqs,
                                     size_t n) {
  std::lock_guard<std::mutex> lk(q->mu);
  if (!q->ctx) return -EBADF;

  std::vector<struct iocb> cbs(n);
  std::vector<struct iocb *> ptrs;
  ptrs.reserve(n);
  const uint64_t t0 = steady_now_us();

  for (size_t i = 0; i < n; ++i) {
    StorageIoRequest *r = reqs[i];
    int fd = resolve_fd(r->handle_id);
    if (fd < 0) {
      r->result = -EBADF;
      r->latency_us = 0;
      errors_.fetch_add(1, std::memory_order_relaxed);
      if (r->on_done) r->on_done(r->result);
      continue;
    }
    struct iocb *cb = &cbs[i];
    std::memset(cb, 0, sizeof(*cb));
    if (r->op == StorageIoRequest::Op::kRead) {
      if (r->iov && r->iovcnt > 0) {
        io_prep_preadv(cb, fd, r->iov, r->iovcnt,
                       static_cast<long long>(r->offset));
      } else {
        io_prep_pread(cb, fd, r->buf, r->length,
                      static_cast<long long>(r->offset));
      }
      read_ops_.fetch_add(1, std::memory_order_relaxed);
    } else {
      if (r->iov && r->iovcnt > 0) {
        io_prep_pwritev(cb, fd, r->iov, r->iovcnt,
                        static_cast<long long>(r->offset));
      } else {
        io_prep_pwrite(cb, fd, r->buf, r->length,
                       static_cast<long long>(r->offset));
      }
      write_ops_.fetch_add(1, std::memory_order_relaxed);
    }
    cb->data = r;
    if (q->event_fd >= 0) {
      io_set_eventfd(cb, q->event_fd);
    }
    ptrs.push_back(cb);
  }

  if (ptrs.empty()) return 0;

  size_t submitted = 0;
  while (submitted < ptrs.size()) {
    int rc = ::io_submit(q->ctx, static_cast<long>(ptrs.size() - submitted),
                         ptrs.data() + submitted);
    if (rc > 0) {
      submitted += static_cast<size_t>(rc);
      batch_submits_.fetch_add(1, std::memory_order_relaxed);
      continue;
    }
    if (rc == -EINTR || rc == -EAGAIN) continue;
    // Fail remaining unsubmitted requests cleanly.
    for (size_t j = submitted; j < ptrs.size(); ++j) {
      auto *r = static_cast<StorageIoRequest *>(ptrs[j]->data);
      r->result = rc;
      r->latency_us = steady_now_us() - t0;
      errors_.fetch_add(1, std::memory_order_relaxed);
      if (r->on_done) r->on_done(r->result);
    }
    break;
  }

  // Reap all submitted completions via io_getevents (+ eventfd wake when enabled).
  std::vector<struct io_event> events(submitted);
  size_t reaped = 0;
  while (reaped < submitted) {
    int got = ::io_getevents(q->ctx, static_cast<long>(submitted - reaped),
                             static_cast<long>(submitted - reaped),
                             events.data() + reaped, nullptr);
    if (got > 0) {
      reaped += static_cast<size_t>(got);
      continue;
    }
    if (got == -EINTR) continue;
    if (got == 0 && q->event_fd >= 0) {
      struct pollfd pfd {};
      pfd.fd = q->event_fd;
      pfd.events = POLLIN;
      (void)::poll(&pfd, 1, 50);
      uint64_t val = 0;
      if (::read(q->event_fd, &val, sizeof(val)) < 0) {}
      continue;
    }
    if (got < 0) break;
  }

  // Drain eventfd counter so future polls remain clean.
  if (q->event_fd >= 0) {
    uint64_t val = 0;
    if (::read(q->event_fd, &val, sizeof(val)) < 0) {}
  }

  const uint64_t elapsed = steady_now_us() - t0;
  for (size_t i = 0; i < reaped; ++i) {
    auto *r = static_cast<StorageIoRequest *>(events[i].data);
    const long res_signed = static_cast<long>(events[i].res);
    r->result = static_cast<ssize_t>(res_signed);
    r->latency_us = elapsed;
    if (r->result < 0) {
      errors_.fetch_add(1, std::memory_order_relaxed);
    } else if (r->op == StorageIoRequest::Op::kRead) {
      read_bytes_.fetch_add(static_cast<uint64_t>(r->result),
                            std::memory_order_relaxed);
    } else if (r->op == StorageIoRequest::Op::kWrite) {
      write_bytes_.fetch_add(static_cast<uint64_t>(r->result),
                             std::memory_order_relaxed);
    }
    if (r->on_done) r->on_done(r->result);
  }
  return 0;
}

int LibAioIoEngine::submit_batch(StorageIoRequest *reqs, size_t count) {
  if (!open_.load(std::memory_order_acquire) || queues_.empty()) return -EBADF;
  if (count == 0) return 0;
  if (!reqs) return -EINVAL;

  std::vector<StorageIoRequest *> data_reqs;
  data_reqs.reserve(count);

  for (size_t i = 0; i < count; ++i) {
    auto *r = &reqs[i];
    if (r->op == StorageIoRequest::Op::kRead ||
        r->op == StorageIoRequest::Op::kWrite) {
      data_reqs.push_back(r);
      continue;
    }
    // Sync / Discard handled cleanly on fd (after flushing preceding data ops).
    if (!data_reqs.empty()) {
      AioQueue *q =
          queues_[queue_rr_.fetch_add(1, std::memory_order_relaxed) %
                  queues_.size()]
              .get();
      size_t off = 0;
      while (off < data_reqs.size()) {
        size_t chunk =
            std::min<size_t>(data_reqs.size() - off, q->max_depth);
        (void)submit_aio_chunk(q, data_reqs.data() + off, chunk);
        off += chunk;
      }
      data_reqs.clear();
    }

    const uint64_t t0 = steady_now_us();
    int fd = resolve_fd(r->handle_id);
    if (fd < 0) {
      r->result = -EBADF;
    } else if (r->op == StorageIoRequest::Op::kFdatasync) {
      r->result = (::fdatasync(fd) == 0) ? 0 : -errno;
      sync_ops_.fetch_add(1, std::memory_order_relaxed);
    } else if (r->op == StorageIoRequest::Op::kDiscard) {
      if (is_block_device_ && r->handle_id == 0) {
        uint64_t range[2] = {r->offset, static_cast<uint64_t>(r->length)};
        r->result = (::ioctl(fd, BLKDISCARD, range) == 0) ? 0 : -errno;
      } else {
        r->result = (::fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                                 static_cast<off_t>(r->offset),
                                 static_cast<off_t>(r->length)) == 0)
                        ? 0
                        : -errno;
        if (r->result == -EOPNOTSUPP || r->result == -ENOSYS) r->result = 0;
      }
      discard_ops_.fetch_add(1, std::memory_order_relaxed);
    }
    r->latency_us = steady_now_us() - t0;
    if (r->result < 0) errors_.fetch_add(1, std::memory_order_relaxed);
    if (r->on_done) r->on_done(r->result);
  }

  if (!data_reqs.empty()) {
    AioQueue *q =
        queues_[queue_rr_.fetch_add(1, std::memory_order_relaxed) %
                queues_.size()]
            .get();
    size_t off = 0;
    while (off < data_reqs.size()) {
      size_t chunk = std::min<size_t>(data_reqs.size() - off, q->max_depth);
      (void)submit_aio_chunk(q, data_reqs.data() + off, chunk);
      off += chunk;
    }
  }
  return static_cast<int>(count);
}

std::string LibAioIoEngine::stats_json() const {
  std::ostringstream os;
  os << "{\"engine\":\"libaio\""
     << ",\"o_direct\":" << (o_direct_active_ ? "true" : "false")
     << ",\"queues\":" << queues_.size()
     << ",\"capacity_bytes\":" << capacity_bytes()
     << ",\"read_ops\":" << read_ops_.load(std::memory_order_relaxed)
     << ",\"write_ops\":" << write_ops_.load(std::memory_order_relaxed)
     << ",\"batch_submits\":" << batch_submits_.load(std::memory_order_relaxed)
     << ",\"sync_ops\":" << sync_ops_.load(std::memory_order_relaxed)
     << ",\"discard_ops\":" << discard_ops_.load(std::memory_order_relaxed)
     << ",\"read_bytes\":" << read_bytes_.load(std::memory_order_relaxed)
     << ",\"write_bytes\":" << write_bytes_.load(std::memory_order_relaxed)
     << ",\"errors\":" << errors_.load(std::memory_order_relaxed) << "}";
  return os.str();
}

void LibAioIoEngine::append_prometheus_metrics(
    std::string &out, const std::string &prefix) const {
  std::ostringstream os;
  os << prefix << "_io_engine_read_ops_total{engine=\"libaio\"} "
     << read_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_write_ops_total{engine=\"libaio\"} "
     << write_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_batch_submits_total{engine=\"libaio\"} "
     << batch_submits_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_read_bytes_total{engine=\"libaio\"} "
     << read_bytes_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_write_bytes_total{engine=\"libaio\"} "
     << write_bytes_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_errors_total{engine=\"libaio\"} "
     << errors_.load(std::memory_order_relaxed) << "\n";
  out.append(os.str());
}

}  // namespace storage
}  // namespace tiered_cache
}  // namespace OssFileSystem

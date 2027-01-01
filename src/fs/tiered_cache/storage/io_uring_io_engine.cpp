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

#include "io_uring_io_engine.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/io_uring.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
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

int sys_io_uring_setup(uint32_t entries, struct io_uring_params *p) {
#ifdef __NR_io_uring_setup
  return static_cast<int>(::syscall(__NR_io_uring_setup, entries, p));
#else
  (void)entries;
  (void)p;
  errno = ENOSYS;
  return -1;
#endif
}

int sys_io_uring_enter(int fd, uint32_t to_submit, uint32_t min_complete,
                       uint32_t flags) {
#ifdef __NR_io_uring_enter
  return static_cast<int>(::syscall(__NR_io_uring_enter, fd, to_submit,
                                    min_complete, flags, nullptr, 0));
#else
  (void)fd;
  (void)to_submit;
  (void)min_complete;
  (void)flags;
  errno = ENOSYS;
  return -1;
#endif
}

int sys_io_uring_register(int fd, uint32_t opcode, const void *arg,
                          uint32_t nr_args) {
#ifdef __NR_io_uring_register
  return static_cast<int>(
      ::syscall(__NR_io_uring_register, fd, opcode, arg, nr_args));
#else
  (void)fd;
  (void)opcode;
  (void)arg;
  (void)nr_args;
  errno = ENOSYS;
  return -1;
#endif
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

// Fixed pre-registered buffer pool for IORING_REGISTER_BUFFERS.
class IoUringIoEngine::RegisteredBufferPool : public IAlignedBufferPool {
 public:
  RegisteredBufferPool(uint32_t count, size_t slot_bytes, size_t align,
                       PosixAlignedBufferPool *fallback)
      : slot_bytes_(slot_bytes), align_(align), fallback_(fallback) {
    slots_.reserve(count);
    iovs_.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
      void *p = nullptr;
      if (::posix_memalign(&p, align_, slot_bytes_) != 0 || !p) break;
      std::memset(p, 0, slot_bytes_);
      slots_.push_back(p);
      struct iovec iv {};
      iv.iov_base = p;
      iv.iov_len = slot_bytes_;
      iovs_.push_back(iv);
      free_indices_.push_back(static_cast<int16_t>(i));
    }
  }

  ~RegisteredBufferPool() override {
    std::lock_guard<std::mutex> lk(mu_);
    for (void *p : slots_) std::free(p);
    slots_.clear();
    iovs_.clear();
    free_indices_.clear();
  }

  const std::vector<struct iovec> &iovs() const { return iovs_; }

  void *allocate(size_t bytes, int16_t *fixed_buf_idx_out) override {
    if (fixed_buf_idx_out) *fixed_buf_idx_out = -1;
    if (bytes == 0) return nullptr;
    if (bytes <= slot_bytes_) {
      std::lock_guard<std::mutex> lk(mu_);
      if (!free_indices_.empty()) {
        int16_t idx = free_indices_.back();
        free_indices_.pop_back();
        if (fixed_buf_idx_out) *fixed_buf_idx_out = idx;
        return slots_[static_cast<size_t>(idx)];
      }
    }
    return fallback_->allocate(bytes, fixed_buf_idx_out);
  }

  void deallocate(void *ptr, size_t bytes, int16_t fixed_buf_idx) override {
    if (!ptr) return;
    if (fixed_buf_idx >= 0 &&
        static_cast<size_t>(fixed_buf_idx) < slots_.size() &&
        slots_[static_cast<size_t>(fixed_buf_idx)] == ptr) {
      std::lock_guard<std::mutex> lk(mu_);
      free_indices_.push_back(fixed_buf_idx);
      return;
    }
    fallback_->deallocate(ptr, bytes, -1);
  }

  size_t alignment() const override { return align_; }
  size_t cached_bytes() const override {
    return slots_.size() * slot_bytes_ + fallback_->cached_bytes();
  }

 private:
  size_t slot_bytes_;
  size_t align_;
  PosixAlignedBufferPool *fallback_;
  mutable std::mutex mu_;
  std::vector<void *> slots_;
  std::vector<struct iovec> iovs_;
  std::vector<int16_t> free_indices_;
};

struct IoUringIoEngine::UringInstance {
  std::mutex mu;
  int ring_fd = -1;
  bool single_mmap = false;
  bool sqpoll = false;
  bool iopoll = false;
  bool fixed_files = false;
  bool registered_bufs = false;

  void *sq_ring_ptr = MAP_FAILED;
  size_t sq_ring_size = 0;
  void *cq_ring_ptr = MAP_FAILED;
  size_t cq_ring_size = 0;
  struct io_uring_sqe *sqes = nullptr;
  size_t sqes_size = 0;

  uint32_t *sq_head = nullptr;
  uint32_t *sq_tail = nullptr;
  uint32_t *sq_mask = nullptr;
  uint32_t *sq_flags = nullptr;
  uint32_t *sq_array = nullptr;
  uint32_t sq_entries = 0;

  uint32_t *cq_head = nullptr;
  uint32_t *cq_tail = nullptr;
  uint32_t *cq_mask = nullptr;
  struct io_uring_cqe *cqes = nullptr;

  ~UringInstance() { destroy(); }

  int setup(uint32_t entries, bool want_sqpoll, bool want_iopoll,
            int fixed_backing_fd, const std::vector<struct iovec> *reg_iovs) {
    struct io_uring_params p {};
    uint32_t flags = 0;
    if (want_sqpoll) {
      flags |= IORING_SETUP_SQPOLL;
      p.sq_thread_idle = 2000;
    }
    if (want_iopoll) {
      flags |= IORING_SETUP_IOPOLL;
    }
    p.flags = flags;
    ring_fd = sys_io_uring_setup(entries, &p);
    if (ring_fd < 0 && flags != 0 &&
        (errno == EPERM || errno == EINVAL || errno == EOPNOTSUPP)) {
      // Gracefully retry without SQPOLL/IOPOLL if unprivileged or unsupported.
      std::memset(&p, 0, sizeof(p));
      ring_fd = sys_io_uring_setup(entries, &p);
    }
    if (ring_fd < 0) return -errno;

    sqpoll = (p.flags & IORING_SETUP_SQPOLL) != 0;
    iopoll = (p.flags & IORING_SETUP_IOPOLL) != 0;
    single_mmap = (p.features & IORING_FEAT_SINGLE_MMAP) != 0;
    sq_entries = p.sq_entries;

    sq_ring_size = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
    cq_ring_size = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    if (single_mmap) {
      size_t sz = std::max(sq_ring_size, cq_ring_size);
      sq_ring_size = cq_ring_size = sz;
    }

    sq_ring_ptr = ::mmap(nullptr, sq_ring_size, PROT_READ | PROT_WRITE,
                         MAP_SHARED | MAP_POPULATE, ring_fd,
                         IORING_OFF_SQ_RING);
    if (sq_ring_ptr == MAP_FAILED) {
      int err = -errno;
      destroy();
      return err;
    }
    if (single_mmap) {
      cq_ring_ptr = sq_ring_ptr;
    } else {
      cq_ring_ptr = ::mmap(nullptr, cq_ring_size, PROT_READ | PROT_WRITE,
                           MAP_SHARED | MAP_POPULATE, ring_fd,
                           IORING_OFF_CQ_RING);
      if (cq_ring_ptr == MAP_FAILED) {
        int err = -errno;
        destroy();
        return err;
      }
    }

    sqes_size = p.sq_entries * sizeof(struct io_uring_sqe);
    void *sqe_map = ::mmap(nullptr, sqes_size, PROT_READ | PROT_WRITE,
                           MAP_SHARED | MAP_POPULATE, ring_fd, IORING_OFF_SQES);
    if (sqe_map == MAP_FAILED) {
      int err = -errno;
      destroy();
      return err;
    }
    sqes = static_cast<struct io_uring_sqe *>(sqe_map);

    auto *sq_base = static_cast<uint8_t *>(sq_ring_ptr);
    sq_head = reinterpret_cast<uint32_t *>(sq_base + p.sq_off.head);
    sq_tail = reinterpret_cast<uint32_t *>(sq_base + p.sq_off.tail);
    sq_mask = reinterpret_cast<uint32_t *>(sq_base + p.sq_off.ring_mask);
    sq_flags = reinterpret_cast<uint32_t *>(sq_base + p.sq_off.flags);
    sq_array = reinterpret_cast<uint32_t *>(sq_base + p.sq_off.array);

    auto *cq_base = static_cast<uint8_t *>(cq_ring_ptr);
    cq_head = reinterpret_cast<uint32_t *>(cq_base + p.cq_off.head);
    cq_tail = reinterpret_cast<uint32_t *>(cq_base + p.cq_off.tail);
    cq_mask = reinterpret_cast<uint32_t *>(cq_base + p.cq_off.ring_mask);
    cqes = reinterpret_cast<struct io_uring_cqe *>(cq_base + p.cq_off.cqes);

    if (fixed_backing_fd >= 0) {
      int fds[1] = {fixed_backing_fd};
      if (sys_io_uring_register(ring_fd, IORING_REGISTER_FILES, fds, 1) == 0) {
        fixed_files = true;
      }
    }
    if (reg_iovs && !reg_iovs->empty()) {
      if (sys_io_uring_register(ring_fd, IORING_REGISTER_BUFFERS,
                                reg_iovs->data(),
                                static_cast<uint32_t>(reg_iovs->size())) == 0) {
        registered_bufs = true;
      }
    }
    return 0;
  }

  void destroy() {
    if (ring_fd >= 0) {
      if (registered_bufs) {
        (void)sys_io_uring_register(ring_fd, IORING_UNREGISTER_BUFFERS, nullptr,
                                    0);
        registered_bufs = false;
      }
      if (fixed_files) {
        (void)sys_io_uring_register(ring_fd, IORING_UNREGISTER_FILES, nullptr,
                                    0);
        fixed_files = false;
      }
    }
    if (sqes && sqes != MAP_FAILED) {
      ::munmap(sqes, sqes_size);
      sqes = nullptr;
    }
    if (!single_mmap && cq_ring_ptr != MAP_FAILED) {
      ::munmap(cq_ring_ptr, cq_ring_size);
    }
    cq_ring_ptr = MAP_FAILED;
    if (sq_ring_ptr != MAP_FAILED) {
      ::munmap(sq_ring_ptr, sq_ring_size);
      sq_ring_ptr = MAP_FAILED;
    }
    if (ring_fd >= 0) {
      ::close(ring_fd);
      ring_fd = -1;
    }
  }
};

bool IoUringIoEngine::probe_supported() {
  struct io_uring_params p {};
  int fd = sys_io_uring_setup(4, &p);
  if (fd < 0) return false;
  ::close(fd);
  return true;
}

IoUringIoEngine::IoUringIoEngine(StorageIoEngineOptions opts)
    : opts_(std::move(opts)),
      fallback_pool_(opts_.logical_block_size > 0 ? opts_.logical_block_size
                                                  : 4096u) {}

IoUringIoEngine::~IoUringIoEngine() { close(); }

IoEngineCapabilities IoUringIoEngine::capabilities() const {
  IoEngineCapabilities caps;
  caps.logical_block_size =
      opts_.logical_block_size > 0 ? opts_.logical_block_size : 4096u;
  caps.dma_alignment = caps.logical_block_size;
  caps.max_io_depth = std::clamp<uint32_t>(opts_.io_depth, 4u, 1024u);
  caps.max_sgl_entries = 64;
  caps.requires_aligned_io = o_direct_active_ || is_block_device_;
  caps.supports_native_async = true;
  caps.supports_fd_handoff = !is_block_device_;
  caps.supports_discard = true;
  caps.supports_registered_bufs = registered_bufs_active_;
  caps.is_block_device = is_block_device_;
  return caps;
}

int IoUringIoEngine::init() {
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
          "IoUringIoEngine: O_DIRECT rejected on ` (errno=`), falling back "
          "to buffered io_uring",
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

  const size_t align =
      opts_.logical_block_size > 0 ? opts_.logical_block_size : 4096u;
  if (!reg_pool_ && opts_.io_uring_register_buffers &&
      opts_.io_uring_reg_buf_count > 0 &&
      opts_.io_uring_reg_buf_size >= align) {
    const uint32_t cnt = std::min<uint32_t>(opts_.io_uring_reg_buf_count, 64u);
    const size_t bsz = std::min<size_t>(opts_.io_uring_reg_buf_size,
                                        4ULL * 1024 * 1024);
    reg_pool_ = std::make_unique<RegisteredBufferPool>(cnt, bsz, align,
                                                       &fallback_pool_);
  }

  const uint32_t nrings = std::clamp<uint32_t>(opts_.num_queues, 1u, 32u);
  const uint32_t depth = std::clamp<uint32_t>(opts_.io_depth, 4u, 512u);
  const int reg_fd =
      (opts_.io_uring_register_files && single_fd_ >= 0) ? single_fd_ : -1;
  bool want_iopoll = opts_.io_uring_iopoll && o_direct_active_;

  auto build_rings = [&](bool use_iopoll) -> int {
    rings_.clear();
    rings_.reserve(nrings);
    for (uint32_t i = 0; i < nrings; ++i) {
      auto r = std::make_unique<UringInstance>();
      int rc = r->setup(depth, opts_.io_uring_sqpoll, use_iopoll, reg_fd,
                        reg_pool_ ? &reg_pool_->iovs() : nullptr);
      if (rc != 0) return rc;
      if (i == 0) {
        sqpoll_active_ = r->sqpoll;
        iopoll_active_ = r->iopoll;
        fixed_files_active_ = r->fixed_files;
        registered_bufs_active_ = r->registered_bufs;
      }
      rings_.push_back(std::move(r));
    }
    return 0;
  };

  int brc = build_rings(want_iopoll);
  if (brc != 0) {
    close();
    return brc;
  }

  // Probe IOPOLL support on the actual backing file/block queue: Linux allows
  // io_uring_setup(IORING_SETUP_IOPOLL) but rejects reads with -EOPNOTSUPP on
  // filesystems or block devices without hardware poll queues (e.g. loop/virtio).
  if (iopoll_active_ && single_fd_ >= 0 && capacity_bytes() >= align) {
    AlignedBufferGuard probe_buf(buffer_pool(), align);
    if (probe_buf.valid()) {
      StorageIoRequest preq;
      preq.op = StorageIoRequest::Op::kRead;
      preq.handle_id = 0;
      preq.offset = 0;
      preq.buf = probe_buf.data();
      preq.length = align;
      preq.fixed_buf_index = probe_buf.fixed_buf_index();
      StorageIoRequest *ptr = &preq;
      int prc = submit_ring_chunk(rings_[0].get(), &ptr, 1);
      if (prc < 0 || preq.result == -EOPNOTSUPP || preq.result == -EINVAL) {
        LOG_WARN(
            "IoUringIoEngine: IOPOLL unsupported by backing queue on ` "
            "(rc=`, res=`), falling back to interrupt-driven io_uring",
            opts_.device_path, prc, preq.result);
        read_ops_.store(0, std::memory_order_relaxed);
        fixed_buf_ops_.store(0, std::memory_order_relaxed);
        batch_submits_.store(0, std::memory_order_relaxed);
        errors_.store(0, std::memory_order_relaxed);
        brc = build_rings(/*use_iopoll=*/false);
        if (brc != 0) {
          close();
          return brc;
        }
      } else {
        // Reset probe counters so stats start cleanly at 0.
        read_ops_.store(0, std::memory_order_relaxed);
        fixed_buf_ops_.store(0, std::memory_order_relaxed);
        batch_submits_.store(0, std::memory_order_relaxed);
        read_bytes_.store(0, std::memory_order_relaxed);
      }
    }
  }

  open_.store(true, std::memory_order_release);
  return 0;
}

void IoUringIoEngine::close() {
  open_.store(false, std::memory_order_release);
  rings_.clear();
  // Keep reg_pool_ alive until ~IoUringIoEngine() so any caller-owned
  // AlignedBufferGuard destroyed after close() never hits a dangling pool.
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

IAlignedBufferPool *IoUringIoEngine::buffer_pool() {
  if (reg_pool_ && registered_bufs_active_) return reg_pool_.get();
  return &fallback_pool_;
}

int IoUringIoEngine::open_handle(const std::string &rel_path, bool create,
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

void IoUringIoEngine::close_handle(int64_t handle_id) {
  if (handle_id <= 0) return;
  std::lock_guard<std::mutex> lk(handles_mu_);
  auto it = handles_.find(handle_id);
  if (it != handles_.end()) {
    if (it->second >= 0) ::close(it->second);
    handles_.erase(it);
  }
}

int IoUringIoEngine::remove_handle(const std::string &rel_path) {
  if (opts_.base_dir.empty() || rel_path.empty()) return -EOPNOTSUPP;
  std::string full = opts_.base_dir;
  if (!full.empty() && full.back() != '/') full.push_back('/');
  full.append(rel_path);
  if (::unlink(full.c_str()) != 0 && errno != ENOENT) return -errno;
  return 0;
}

int IoUringIoEngine::dup_posix_fd(int64_t handle_id, int *fd_out) {
  if (!fd_out) return -EINVAL;
  if (is_block_device_) return -EOPNOTSUPP;
  int fd = resolve_fd(handle_id);
  if (fd < 0) return -EBADF;
  int dfd = ::fcntl(fd, F_DUPFD_CLOEXEC, 0);
  if (dfd < 0) return -errno;
  *fd_out = dfd;
  return 0;
}

int IoUringIoEngine::resolve_fd(int64_t handle_id) const {
  if (handle_id == 0) return single_fd_;
  std::lock_guard<std::mutex> lk(handles_mu_);
  auto it = handles_.find(handle_id);
  return (it != handles_.end()) ? it->second : -1;
}

int IoUringIoEngine::submit_ring_chunk(UringInstance *ring,
                                       StorageIoRequest **reqs, size_t n) {
  std::lock_guard<std::mutex> lk(ring->mu);
  if (ring->ring_fd < 0) return -EBADF;

  const uint64_t t0 = steady_now_us();
  std::vector<struct iovec> local_iovs(n);
  uint32_t tail = *ring->sq_tail;
  const uint32_t mask = *ring->sq_mask;
  uint32_t enqueued = 0;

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

    const uint32_t sqe_idx = tail & mask;
    struct io_uring_sqe *sqe = &ring->sqes[sqe_idx];
    std::memset(sqe, 0, sizeof(*sqe));

    const bool use_fixed_fd = (ring->fixed_files && r->handle_id == 0);
    sqe->fd = use_fixed_fd ? 0 : fd;
    if (use_fixed_fd) sqe->flags |= IOSQE_FIXED_FILE;
    sqe->user_data = reinterpret_cast<uint64_t>(r);

    if (r->op == StorageIoRequest::Op::kFdatasync) {
      sqe->opcode = IORING_OP_FSYNC;
      sqe->fsync_flags = IORING_FSYNC_DATASYNC;
      sync_ops_.fetch_add(1, std::memory_order_relaxed);
    } else if (r->op == StorageIoRequest::Op::kRead) {
      const bool use_fixed_buf =
          ring->registered_bufs && !r->iov && r->fixed_buf_index >= 0;
      if (use_fixed_buf) {
        sqe->opcode = IORING_OP_READ_FIXED;
        sqe->addr = reinterpret_cast<uint64_t>(r->buf);
        sqe->len = static_cast<uint32_t>(r->length);
        sqe->buf_index = static_cast<uint16_t>(r->fixed_buf_index);
        fixed_buf_ops_.fetch_add(1, std::memory_order_relaxed);
      } else if (r->iov && r->iovcnt > 0) {
        sqe->opcode = IORING_OP_READV;
        sqe->addr = reinterpret_cast<uint64_t>(r->iov);
        sqe->len = static_cast<uint32_t>(r->iovcnt);
      } else {
        local_iovs[i].iov_base = r->buf;
        local_iovs[i].iov_len = r->length;
        sqe->opcode = IORING_OP_READV;
        sqe->addr = reinterpret_cast<uint64_t>(&local_iovs[i]);
        sqe->len = 1;
      }
      sqe->off = r->offset;
      read_ops_.fetch_add(1, std::memory_order_relaxed);
    } else {
      const bool use_fixed_buf =
          ring->registered_bufs && !r->iov && r->fixed_buf_index >= 0;
      if (use_fixed_buf) {
        sqe->opcode = IORING_OP_WRITE_FIXED;
        sqe->addr = reinterpret_cast<uint64_t>(r->buf);
        sqe->len = static_cast<uint32_t>(r->length);
        sqe->buf_index = static_cast<uint16_t>(r->fixed_buf_index);
        fixed_buf_ops_.fetch_add(1, std::memory_order_relaxed);
      } else if (r->iov && r->iovcnt > 0) {
        sqe->opcode = IORING_OP_WRITEV;
        sqe->addr = reinterpret_cast<uint64_t>(r->iov);
        sqe->len = static_cast<uint32_t>(r->iovcnt);
      } else {
        local_iovs[i].iov_base = r->buf;
        local_iovs[i].iov_len = r->length;
        sqe->opcode = IORING_OP_WRITEV;
        sqe->addr = reinterpret_cast<uint64_t>(&local_iovs[i]);
        sqe->len = 1;
      }
      sqe->off = r->offset;
      write_ops_.fetch_add(1, std::memory_order_relaxed);
    }

    ring->sq_array[sqe_idx] = sqe_idx;
    ++tail;
    ++enqueued;
  }

  if (enqueued == 0) return 0;

  // Publish SQ tail with release fence so kernel sees all SQE writes.
  std::atomic_thread_fence(std::memory_order_release);
  *ring->sq_tail = tail;
  std::atomic_thread_fence(std::memory_order_seq_cst);

  uint32_t reaped = 0;
  uint32_t to_submit = ring->sqpoll ? 0u : enqueued;
  bool first_enter = true;

  while (reaped < enqueued) {
    uint32_t enter_flags = IORING_ENTER_GETEVENTS;
    if (ring->sqpoll &&
        ((*ring->sq_flags) & IORING_SQ_NEED_WAKEUP) != 0) {
      enter_flags |= IORING_ENTER_SQ_WAKEUP;
    }
    const uint32_t need = enqueued - reaped;
    int rc = sys_io_uring_enter(ring->ring_fd, first_enter ? to_submit : 0u,
                                need, enter_flags);
    if (rc < 0 && errno == EINTR) continue;
    if (first_enter) {
      first_enter = false;
      batch_submits_.fetch_add(1, std::memory_order_relaxed);
    }
    if (rc < 0) {
      // Fatal enter failure: complete any remaining entries with error.
      const int err = -errno;
      for (size_t i = 0; i < n; ++i) {
        if (reqs[i]->latency_us == 0 && reqs[i]->result == 0) {
          reqs[i]->result = err;
          reqs[i]->latency_us = steady_now_us() - t0;
          errors_.fetch_add(1, std::memory_order_relaxed);
          if (reqs[i]->on_done) reqs[i]->on_done(err);
        }
      }
      return err;
    }

    // Harvest available CQEs with acquire fence.
    uint32_t cq_head = *ring->cq_head;
    uint32_t cq_tail = *ring->cq_tail;
    std::atomic_thread_fence(std::memory_order_acquire);
    const uint32_t cq_mask = *ring->cq_mask;
    const uint64_t elapsed = steady_now_us() - t0;

    while (cq_head != cq_tail) {
      const struct io_uring_cqe &cqe = ring->cqes[cq_head & cq_mask];
      auto *r = reinterpret_cast<StorageIoRequest *>(cqe.user_data);
      if (r) {
        r->result = static_cast<ssize_t>(cqe.res);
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
      ++cq_head;
      ++reaped;
    }
    std::atomic_thread_fence(std::memory_order_release);
    *ring->cq_head = cq_head;
  }
  return 0;
}

int IoUringIoEngine::submit_batch(StorageIoRequest *reqs, size_t count) {
  if (!open_.load(std::memory_order_acquire) || rings_.empty()) return -EBADF;
  if (count == 0) return 0;
  if (!reqs) return -EINVAL;

  std::vector<StorageIoRequest *> ring_reqs;
  ring_reqs.reserve(count);

  auto flush_ring_reqs = [&]() {
    if (ring_reqs.empty()) return;
    UringInstance *ring =
        rings_[ring_rr_.fetch_add(1, std::memory_order_relaxed) % rings_.size()]
            .get();
    size_t off = 0;
    while (off < ring_reqs.size()) {
      size_t chunk = std::min<size_t>(ring_reqs.size() - off, ring->sq_entries);
      (void)submit_ring_chunk(ring, ring_reqs.data() + off, chunk);
      off += chunk;
    }
    ring_reqs.clear();
  };

  for (size_t i = 0; i < count; ++i) {
    auto *r = &reqs[i];
    if (r->op == StorageIoRequest::Op::kFdatasync && iopoll_active_) {
      // Linux forbids IORING_OP_FSYNC on IORING_SETUP_IOPOLL rings; execute
      // fdatasync directly after flushing preceding polled writes.
      flush_ring_reqs();
      const uint64_t t0 = steady_now_us();
      int fd = resolve_fd(r->handle_id);
      if (fd < 0) {
        r->result = -EBADF;
      } else {
        r->result = (::fdatasync(fd) == 0) ? 0 : -errno;
      }
      sync_ops_.fetch_add(1, std::memory_order_relaxed);
      r->latency_us = steady_now_us() - t0;
      if (r->result < 0) errors_.fetch_add(1, std::memory_order_relaxed);
      if (r->on_done) r->on_done(r->result);
      continue;
    }
    if (r->op == StorageIoRequest::Op::kDiscard) {
      flush_ring_reqs();
      const uint64_t t0 = steady_now_us();
      int fd = resolve_fd(r->handle_id);
      if (fd < 0) {
        r->result = -EBADF;
      } else if (is_block_device_ && r->handle_id == 0) {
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
      r->latency_us = steady_now_us() - t0;
      if (r->result < 0) errors_.fetch_add(1, std::memory_order_relaxed);
      if (r->on_done) r->on_done(r->result);
      continue;
    }
    ring_reqs.push_back(r);
  }
  flush_ring_reqs();
  return static_cast<int>(count);
}

std::string IoUringIoEngine::stats_json() const {
  std::ostringstream os;
  os << "{\"engine\":\"io_uring\""
     << ",\"o_direct\":" << (o_direct_active_ ? "true" : "false")
     << ",\"sqpoll\":" << (sqpoll_active_ ? "true" : "false")
     << ",\"iopoll\":" << (iopoll_active_ ? "true" : "false")
     << ",\"fixed_files\":" << (fixed_files_active_ ? "true" : "false")
     << ",\"registered_bufs\":" << (registered_bufs_active_ ? "true" : "false")
     << ",\"rings\":" << rings_.size()
     << ",\"capacity_bytes\":" << capacity_bytes()
     << ",\"read_ops\":" << read_ops_.load(std::memory_order_relaxed)
     << ",\"write_ops\":" << write_ops_.load(std::memory_order_relaxed)
     << ",\"fixed_buf_ops\":" << fixed_buf_ops_.load(std::memory_order_relaxed)
     << ",\"batch_submits\":" << batch_submits_.load(std::memory_order_relaxed)
     << ",\"sync_ops\":" << sync_ops_.load(std::memory_order_relaxed)
     << ",\"discard_ops\":" << discard_ops_.load(std::memory_order_relaxed)
     << ",\"read_bytes\":" << read_bytes_.load(std::memory_order_relaxed)
     << ",\"write_bytes\":" << write_bytes_.load(std::memory_order_relaxed)
     << ",\"errors\":" << errors_.load(std::memory_order_relaxed) << "}";
  return os.str();
}

void IoUringIoEngine::append_prometheus_metrics(
    std::string &out, const std::string &prefix) const {
  std::ostringstream os;
  os << prefix << "_io_engine_read_ops_total{engine=\"io_uring\"} "
     << read_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_write_ops_total{engine=\"io_uring\"} "
     << write_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_fixed_buf_ops_total{engine=\"io_uring\"} "
     << fixed_buf_ops_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_batch_submits_total{engine=\"io_uring\"} "
     << batch_submits_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_read_bytes_total{engine=\"io_uring\"} "
     << read_bytes_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_write_bytes_total{engine=\"io_uring\"} "
     << write_bytes_.load(std::memory_order_relaxed) << "\n"
     << prefix << "_io_engine_errors_total{engine=\"io_uring\"} "
     << errors_.load(std::memory_order_relaxed) << "\n";
  out.append(os.str());
}

}  // namespace storage
}  // namespace tiered_cache
}  // namespace OssFileSystem

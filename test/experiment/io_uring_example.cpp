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

// Zero-Dependency Native Linux io_uring Storage I/O Demo (No liburing needed!).
// Demonstrates the exact kernel primitives used by OSSFS2's IoUringIoEngine:
//   - basic  : async write + read + IORING_OP_FSYNC (fdatasync) + byte verification
//   - batch  : batched multi-QD READV/WRITEV submitted in a single io_uring_enter()
//   - fixed  : IORING_REGISTER_FILES + IORING_REGISTER_BUFFERS (READ_FIXED / WRITE_FIXED)
//   - sqpoll : IORING_SETUP_SQPOLL probe & graceful fallback
//   - iopoll : IORING_SETUP_IOPOLL probe & graceful fallback (e.g. non-pollable FS/loop)
//   - bench  : seq/rand throughput (MiB/s), IOPS, and P50/P95/P99 latency (us)
//
// Usage examples:
//   ./io_uring_example                                   # Run all modes on auto temp file
//   ./io_uring_example --mode=fixed --qd=32 --bs=65536
//   ./io_uring_example --mode=bench --file=/data00/u.dat --size-mb=64 --bs=65536 --qd=32 --ops=2048
//   ./io_uring_example --mode=iopoll --file=/dev/nvme0n1 --direct=on

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/io_uring.h>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <random>
#include <string>
#include <vector>

namespace {

#ifdef __linux__

int sys_io_uring_setup(uint32_t entries, struct io_uring_params *p) {
  return static_cast<int>(::syscall(__NR_io_uring_setup, entries, p));
}

int sys_io_uring_enter(int fd, uint32_t to_submit, uint32_t min_complete,
                       uint32_t flags) {
  return static_cast<int>(
      ::syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, nullptr, 0));
}

int sys_io_uring_register(int fd, uint32_t opcode, const void *arg,
                          uint32_t nr_args) {
  return static_cast<int>(
      ::syscall(__NR_io_uring_register, fd, opcode, arg, nr_args));
}

struct MiniRing {
  int ring_fd = -1;
  uint32_t flags = 0;

  void *sq_ptr = MAP_FAILED;
  size_t sq_sz = 0;
  void *cq_ptr = MAP_FAILED;
  size_t cq_sz = 0;
  struct io_uring_sqe *sqes = nullptr;
  size_t sqes_sz = 0;

  uint32_t *sq_head = nullptr;
  uint32_t *sq_tail = nullptr;
  uint32_t *sq_ring_mask = nullptr;
  uint32_t *sq_array = nullptr;
  uint32_t *sq_flags = nullptr;
  uint32_t sq_staged = 0;

  uint32_t *cq_head = nullptr;
  uint32_t *cq_tail = nullptr;
  uint32_t *cq_ring_mask = nullptr;
  struct io_uring_cqe *cqes = nullptr;

  int init(uint32_t entries, uint32_t setup_flags) {
    struct io_uring_params p {};
    p.flags = setup_flags;
    if (setup_flags & IORING_SETUP_SQPOLL) {
      p.sq_thread_idle = 1000;
    }
    ring_fd = sys_io_uring_setup(entries, &p);
    if (ring_fd < 0) return -errno;
    flags = p.flags;

    sq_sz = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
    cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    if (p.features & IORING_FEAT_SINGLE_MMAP) {
      size_t sz = std::max(sq_sz, cq_sz);
      sq_sz = cq_sz = sz;
    }

    sq_ptr = ::mmap(nullptr, sq_sz, PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_POPULATE, ring_fd, IORING_OFF_SQ_RING);
    if (sq_ptr == MAP_FAILED) {
      int e = errno;
      close();
      return -e;
    }
    if (p.features & IORING_FEAT_SINGLE_MMAP) {
      cq_ptr = sq_ptr;
    } else {
      cq_ptr = ::mmap(nullptr, cq_sz, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_POPULATE, ring_fd, IORING_OFF_CQ_RING);
      if (cq_ptr == MAP_FAILED) {
        int e = errno;
        close();
        return -e;
      }
    }

    sqes_sz = p.sq_entries * sizeof(struct io_uring_sqe);
    sqes = static_cast<struct io_uring_sqe *>(
        ::mmap(nullptr, sqes_sz, PROT_READ | PROT_WRITE,
               MAP_SHARED | MAP_POPULATE, ring_fd, IORING_OFF_SQES));
    if (sqes == MAP_FAILED) {
      int e = errno;
      sqes = nullptr;
      close();
      return -e;
    }

    auto *sqb = static_cast<uint8_t *>(sq_ptr);
    sq_head = reinterpret_cast<uint32_t *>(sqb + p.sq_off.head);
    sq_tail = reinterpret_cast<uint32_t *>(sqb + p.sq_off.tail);
    sq_ring_mask = reinterpret_cast<uint32_t *>(sqb + p.sq_off.ring_mask);
    sq_flags = reinterpret_cast<uint32_t *>(sqb + p.sq_off.flags);
    sq_array = reinterpret_cast<uint32_t *>(sqb + p.sq_off.array);
    sq_staged = *sq_tail;

    auto *cqb = static_cast<uint8_t *>(cq_ptr);
    cq_head = reinterpret_cast<uint32_t *>(cqb + p.cq_off.head);
    cq_tail = reinterpret_cast<uint32_t *>(cqb + p.cq_off.tail);
    cq_ring_mask = reinterpret_cast<uint32_t *>(cqb + p.cq_off.ring_mask);
    cqes = reinterpret_cast<struct io_uring_cqe *>(cqb + p.cq_off.cqes);
    return 0;
  }

  void close() {
    if (sqes) {
      ::munmap(sqes, sqes_sz);
      sqes = nullptr;
    }
    if (cq_ptr != MAP_FAILED && cq_ptr != sq_ptr) {
      ::munmap(cq_ptr, cq_sz);
    }
    cq_ptr = MAP_FAILED;
    if (sq_ptr != MAP_FAILED) {
      ::munmap(sq_ptr, sq_sz);
      sq_ptr = MAP_FAILED;
    }
    if (ring_fd >= 0) {
      ::close(ring_fd);
      ring_fd = -1;
    }
  }

  ~MiniRing() { close(); }

  struct io_uring_sqe *get_sqe(uint32_t *idx_out) {
    uint32_t head = __atomic_load_n(sq_head, __ATOMIC_ACQUIRE);
    uint32_t mask = *sq_ring_mask;
    if (sq_staged - head >= mask + 1) return nullptr;
    uint32_t idx = sq_staged & mask;
    ++sq_staged;
    if (idx_out) *idx_out = idx;
    struct io_uring_sqe *sqe = &sqes[idx];
    std::memset(sqe, 0, sizeof(*sqe));
    return sqe;
  }

  void commit_sqes(uint32_t count) {
    uint32_t tail = *sq_tail;
    uint32_t mask = *sq_ring_mask;
    for (uint32_t i = 0; i < count; ++i) {
      uint32_t idx = (tail + i) & mask;
      sq_array[idx] = idx;
    }
    __atomic_store_n(sq_tail, tail + count, __ATOMIC_RELEASE);
    sq_staged = tail + count;
  }

  int submit_and_wait(uint32_t to_submit, uint32_t min_complete) {
    uint32_t enter_flags = IORING_ENTER_GETEVENTS;
    uint32_t sub = to_submit;
    if (flags & IORING_SETUP_SQPOLL) {
      if (__atomic_load_n(sq_flags, __ATOMIC_ACQUIRE) & IORING_SQ_NEED_WAKEUP) {
        enter_flags |= IORING_ENTER_SQ_WAKEUP;
      } else {
        sub = 0;
      }
    }
    while (true) {
      int r = sys_io_uring_enter(ring_fd, sub, min_complete, enter_flags);
      if (r < 0 && errno == EINTR) continue;
      return r < 0 ? -errno : r;
    }
  }

  bool pop_cqe(int32_t *res_out, uint64_t *ud_out) {
    uint32_t head = *cq_head;
    uint32_t tail = __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE);
    if (head == tail) return false;
    const auto &cqe = cqes[head & *cq_ring_mask];
    if (res_out) *res_out = cqe.res;
    if (ud_out) *ud_out = cqe.user_data;
    __atomic_store_n(cq_head, head + 1, __ATOMIC_RELEASE);
    return true;
  }
};

struct AlignedBuf {
  void *ptr = nullptr;
  size_t len = 0;
  AlignedBuf(size_t align, size_t bytes) : len(bytes) {
    if (::posix_memalign(&ptr, align, bytes) != 0) ptr = nullptr;
  }
  ~AlignedBuf() { std::free(ptr); }
  AlignedBuf(const AlignedBuf &) = delete;
  AlignedBuf &operator=(const AlignedBuf &) = delete;
  AlignedBuf(AlignedBuf &&o) noexcept : ptr(o.ptr), len(o.len) {
    o.ptr = nullptr;
    o.len = 0;
  }
};

int open_target_file(const std::string &path, uint64_t size_bytes, bool want_direct,
                     bool *actual_direct) {
  int flags = O_RDWR | O_CREAT;
  if (want_direct) flags |= O_DIRECT;
  int fd = ::open(path.c_str(), flags, 0644);
  if (fd < 0 && want_direct && (errno == EINVAL || errno == EOPNOTSUPP)) {
    fd = ::open(path.c_str(), O_RDWR | O_CREAT, 0644);
    if (actual_direct) *actual_direct = false;
  } else if (actual_direct) {
    *actual_direct = want_direct;
  }
  if (fd < 0) return -errno;
  struct stat st {};
  if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
      static_cast<uint64_t>(st.st_size) < size_bytes) {
    if (::ftruncate(fd, static_cast<off_t>(size_bytes)) != 0) {
      int e = errno;
      ::close(fd);
      return -e;
    }
  }
  return fd;
}

double percentile(std::vector<double> &v, double p) {
  if (v.empty()) return 0.0;
  std::sort(v.begin(), v.end());
  size_t idx = static_cast<size_t>((p / 100.0) * static_cast<double>(v.size() - 1));
  return v[std::min(idx, v.size() - 1)];
}

int run_basic_mode(int fd, size_t bs) {
  MiniRing ring;
  int rc = ring.init(16, 0);
  if (rc != 0) {
    std::cerr << "[basic] io_uring_setup failed: " << std::strerror(-rc) << "\n";
    return rc;
  }
  AlignedBuf wbuf(4096, bs), rbuf(4096, bs);
  std::memset(wbuf.ptr, 0x5A, bs);
  std::memset(rbuf.ptr, 0, bs);

  auto *sqe = ring.get_sqe(nullptr);
  sqe->opcode = IORING_OP_WRITE;
  sqe->fd = fd;
  sqe->off = 0;
  sqe->addr = reinterpret_cast<uint64_t>(wbuf.ptr);
  sqe->len = static_cast<uint32_t>(bs);
  sqe->user_data = 1;
  ring.commit_sqes(1);
  rc = ring.submit_and_wait(1, 1);
  if (rc < 0) return rc;
  int32_t res = 0;
  uint64_t ud = 0;
  ring.pop_cqe(&res, &ud);
  if (res != static_cast<int32_t>(bs)) {
    std::cerr << "[basic] write res=" << res << "\n";
    return -EIO;
  }

  // Fdatasync via IORING_OP_FSYNC
  sqe = ring.get_sqe(nullptr);
  sqe->opcode = IORING_OP_FSYNC;
  sqe->fd = fd;
  sqe->fsync_flags = IORING_FSYNC_DATASYNC;
  sqe->user_data = 2;
  ring.commit_sqes(1);
  ring.submit_and_wait(1, 1);
  ring.pop_cqe(&res, &ud);
  if (res < 0) return res;

  // Read back and verify
  sqe = ring.get_sqe(nullptr);
  sqe->opcode = IORING_OP_READ;
  sqe->fd = fd;
  sqe->off = 0;
  sqe->addr = reinterpret_cast<uint64_t>(rbuf.ptr);
  sqe->len = static_cast<uint32_t>(bs);
  sqe->user_data = 3;
  ring.commit_sqes(1);
  ring.submit_and_wait(1, 1);
  ring.pop_cqe(&res, &ud);
  if (res != static_cast<int32_t>(bs) || std::memcmp(wbuf.ptr, rbuf.ptr, bs) != 0) {
    std::cerr << "[basic] verify mismatch! res=" << res << "\n";
    return -EIO;
  }
  std::printf("[basic]  PASS | write(%zu B) -> fdatasync -> read & byte-verify OK\n", bs);
  return 0;
}

int run_batch_mode(int fd, uint32_t qd, size_t bs) {
  MiniRing ring;
  uint32_t entries = std::max<uint32_t>(qd * 2, 16);
  int rc = ring.init(entries, 0);
  if (rc != 0) return rc;

  std::vector<AlignedBuf> bufs;
  std::vector<struct iovec> iovs(qd);
  bufs.reserve(qd);
  for (uint32_t i = 0; i < qd; ++i) {
    bufs.emplace_back(4096, bs);
    std::memset(bufs.back().ptr, static_cast<int>(0x20 + (i & 0x3F)), bs);
    iovs[i].iov_base = bufs.back().ptr;
    iovs[i].iov_len = bs;
  }

  // Batched WRITEV in ONE io_uring_enter()
  for (uint32_t i = 0; i < qd; ++i) {
    auto *sqe = ring.get_sqe(nullptr);
    sqe->opcode = IORING_OP_WRITEV;
    sqe->fd = fd;
    sqe->off = static_cast<uint64_t>(i) * bs;
    sqe->addr = reinterpret_cast<uint64_t>(&iovs[i]);
    sqe->len = 1;
    sqe->user_data = i;
  }
  ring.commit_sqes(qd);
  rc = ring.submit_and_wait(qd, qd);
  if (rc < 0) return rc;
  for (uint32_t i = 0; i < qd; ++i) {
    int32_t res = 0;
    ring.pop_cqe(&res, nullptr);
    if (res != static_cast<int32_t>(bs)) return -EIO;
  }

  // Clear buffers and batched READV in ONE io_uring_enter()
  for (auto &b : bufs) std::memset(b.ptr, 0, bs);
  for (uint32_t i = 0; i < qd; ++i) {
    auto *sqe = ring.get_sqe(nullptr);
    sqe->opcode = IORING_OP_READV;
    sqe->fd = fd;
    sqe->off = static_cast<uint64_t>(i) * bs;
    sqe->addr = reinterpret_cast<uint64_t>(&iovs[i]);
    sqe->len = 1;
    sqe->user_data = i;
  }
  ring.commit_sqes(qd);
  rc = ring.submit_and_wait(qd, qd);
  if (rc < 0) return rc;
  for (uint32_t i = 0; i < qd; ++i) {
    int32_t res = 0;
    ring.pop_cqe(&res, nullptr);
    if (res != static_cast<int32_t>(bs)) return -EIO;
  }
  for (uint32_t i = 0; i < qd; ++i) {
    auto *p = static_cast<uint8_t *>(bufs[i].ptr);
    if (p[0] != static_cast<uint8_t>(0x20 + (i & 0x3F)) ||
        p[bs - 1] != static_cast<uint8_t>(0x20 + (i & 0x3F))) {
      return -EIO;
    }
  }
  std::printf("[batch]  PASS | QD=%u x %zu B single-syscall WRITEV + READV verified OK\n",
              qd, bs);
  return 0;
}

int run_fixed_mode(int fd, uint32_t qd, size_t bs) {
  MiniRing ring;
  uint32_t entries = std::max<uint32_t>(qd * 2, 16);
  int rc = ring.init(entries, 0);
  if (rc != 0) return rc;

  int fds[1] = {fd};
  bool fixed_files = (sys_io_uring_register(ring.ring_fd, IORING_REGISTER_FILES, fds, 1) == 0);

  std::vector<AlignedBuf> bufs;
  std::vector<struct iovec> iovs(qd);
  bufs.reserve(qd);
  for (uint32_t i = 0; i < qd; ++i) {
    bufs.emplace_back(4096, bs);
    std::memset(bufs.back().ptr, static_cast<int>(0x80 + (i & 0x3F)), bs);
    iovs[i].iov_base = bufs.back().ptr;
    iovs[i].iov_len = bs;
  }
  bool fixed_bufs =
      (sys_io_uring_register(ring.ring_fd, IORING_REGISTER_BUFFERS, iovs.data(), qd) == 0);

  for (uint32_t i = 0; i < qd; ++i) {
    auto *sqe = ring.get_sqe(nullptr);
    sqe->opcode = fixed_bufs ? IORING_OP_WRITE_FIXED : IORING_OP_WRITE;
    sqe->fd = fixed_files ? 0 : fd;
    if (fixed_files) sqe->flags |= IOSQE_FIXED_FILE;
    sqe->off = static_cast<uint64_t>(i) * bs;
    sqe->addr = reinterpret_cast<uint64_t>(bufs[i].ptr);
    sqe->len = static_cast<uint32_t>(bs);
    if (fixed_bufs) sqe->buf_index = static_cast<uint16_t>(i);
    sqe->user_data = i;
  }
  ring.commit_sqes(qd);
  rc = ring.submit_and_wait(qd, qd);
  if (rc < 0) return rc;
  for (uint32_t i = 0; i < qd; ++i) {
    int32_t res = 0;
    ring.pop_cqe(&res, nullptr);
    if (res != static_cast<int32_t>(bs)) return -EIO;
  }

  for (auto &b : bufs) std::memset(b.ptr, 0, bs);
  for (uint32_t i = 0; i < qd; ++i) {
    auto *sqe = ring.get_sqe(nullptr);
    sqe->opcode = fixed_bufs ? IORING_OP_READ_FIXED : IORING_OP_READ;
    sqe->fd = fixed_files ? 0 : fd;
    if (fixed_files) sqe->flags |= IOSQE_FIXED_FILE;
    sqe->off = static_cast<uint64_t>(i) * bs;
    sqe->addr = reinterpret_cast<uint64_t>(bufs[i].ptr);
    sqe->len = static_cast<uint32_t>(bs);
    if (fixed_bufs) sqe->buf_index = static_cast<uint16_t>(i);
    sqe->user_data = i;
  }
  ring.commit_sqes(qd);
  rc = ring.submit_and_wait(qd, qd);
  if (rc < 0) return rc;
  for (uint32_t i = 0; i < qd; ++i) {
    int32_t res = 0;
    ring.pop_cqe(&res, nullptr);
    if (res != static_cast<int32_t>(bs)) return -EIO;
    auto *p = static_cast<uint8_t *>(bufs[i].ptr);
    if (p[0] != static_cast<uint8_t>(0x80 + (i & 0x3F))) return -EIO;
  }
  std::printf("[fixed]  PASS | fixed_files=%s registered_bufs=%s QD=%u x %zu B OK\n",
              fixed_files ? "on" : "fallback", fixed_bufs ? "on" : "fallback", qd, bs);
  return 0;
}

int run_probe_mode(const char *label, int fd, uint32_t setup_flag, size_t bs) {
  MiniRing ring;
  int rc = ring.init(16, setup_flag);
  if (rc != 0) {
    std::printf("[%s] SKIP | kernel returned %s (%d) -> production engine falls back cleanly\n",
                label, std::strerror(-rc), rc);
    return 0;
  }
  AlignedBuf rbuf(4096, bs);
  auto *sqe = ring.get_sqe(nullptr);
  sqe->opcode = IORING_OP_READ;
  sqe->fd = fd;
  sqe->off = 0;
  sqe->addr = reinterpret_cast<uint64_t>(rbuf.ptr);
  sqe->len = static_cast<uint32_t>(bs);
  sqe->user_data = 1;
  ring.commit_sqes(1);
  rc = ring.submit_and_wait(1, 1);
  int32_t res = 0;
  if (rc >= 0) ring.pop_cqe(&res, nullptr);
  if (rc < 0 || res < 0) {
    int e = (rc < 0) ? -rc : -res;
    std::printf("[%s] FALLBACK | target driver/FS rejected probe (%s) -> auto-fallback to interrupt ring\n",
                label, std::strerror(e));
    return 0;
  }
  std::printf("[%s] ACTIVE | probe read %d B succeeded with zero errors\n", label, res);
  return 0;
}

int run_bench_mode(int fd, uint64_t file_bytes, uint32_t qd, size_t bs,
                   uint32_t total_ops, bool random_pat, bool as_json) {
  MiniRing ring;
  uint32_t entries = std::max<uint32_t>(qd * 2, 32);
  int rc = ring.init(entries, 0);
  if (rc != 0) return rc;

  int fds[1] = {fd};
  bool fixed_files = (sys_io_uring_register(ring.ring_fd, IORING_REGISTER_FILES, fds, 1) == 0);
  std::vector<AlignedBuf> bufs;
  std::vector<struct iovec> iovs(qd);
  bufs.reserve(qd);
  for (uint32_t i = 0; i < qd; ++i) {
    bufs.emplace_back(4096, bs);
    std::memset(bufs.back().ptr, 0x33, bs);
    iovs[i].iov_base = bufs.back().ptr;
    iovs[i].iov_len = bs;
  }
  bool fixed_bufs =
      (sys_io_uring_register(ring.ring_fd, IORING_REGISTER_BUFFERS, iovs.data(), qd) == 0);

  // Pre-populate file sequentially so reads hit real extents
  const uint64_t max_blocks = std::max<uint64_t>(1, file_bytes / bs);
  {
    AlignedBuf init_buf(4096, bs);
    std::memset(init_buf.ptr, 0x77, bs);
    for (uint64_t b = 0; b < std::min<uint64_t>(max_blocks, 512); ++b) {
      (void)::pwrite(fd, init_buf.ptr, bs, static_cast<off_t>(b * bs));
    }
  }

  std::mt19937_64 rng(2027);
  std::vector<double> batch_lats_us;
  const uint32_t batches = std::max<uint32_t>(1, total_ops / qd);
  batch_lats_us.reserve(batches);

  auto t_all0 = std::chrono::steady_clock::now();
  uint64_t done_ops = 0;
  for (uint32_t b = 0; b < batches; ++b) {
    auto tb0 = std::chrono::steady_clock::now();
    for (uint32_t i = 0; i < qd; ++i) {
      uint64_t blk = random_pat ? (rng() % max_blocks) : ((static_cast<uint64_t>(b) * qd + i) % max_blocks);
      auto *sqe = ring.get_sqe(nullptr);
      sqe->opcode = fixed_bufs ? IORING_OP_READ_FIXED : IORING_OP_READ;
      sqe->fd = fixed_files ? 0 : fd;
      if (fixed_files) sqe->flags |= IOSQE_FIXED_FILE;
      sqe->off = blk * bs;
      sqe->addr = reinterpret_cast<uint64_t>(bufs[i].ptr);
      sqe->len = static_cast<uint32_t>(bs);
      if (fixed_bufs) sqe->buf_index = static_cast<uint16_t>(i);
      sqe->user_data = i;
    }
    ring.commit_sqes(qd);
    rc = ring.submit_and_wait(qd, qd);
    if (rc < 0) return rc;
    for (uint32_t i = 0; i < qd; ++i) {
      int32_t res = 0;
      ring.pop_cqe(&res, nullptr);
      if (res < 0) return res;
      ++done_ops;
    }
    auto tb1 = std::chrono::steady_clock::now();
    batch_lats_us.push_back(
        std::chrono::duration<double, std::micro>(tb1 - tb0).count());
  }
  double el_s =
      std::chrono::duration<double>(std::chrono::steady_clock::now() - t_all0).count();
  double iops = el_s > 0.0 ? static_cast<double>(done_ops) / el_s : 0.0;
  double mbps = el_s > 0.0 ? (static_cast<double>(done_ops) * bs / (1024.0 * 1024.0)) / el_s : 0.0;
  double p50 = percentile(batch_lats_us, 50.0);
  double p95 = percentile(batch_lats_us, 95.0);
  double p99 = percentile(batch_lats_us, 99.0);

  if (as_json) {
    std::cout << std::fixed << std::setprecision(2)
              << "{\"mode\":\"bench\",\"pattern\":\"" << (random_pat ? "rand" : "seq")
              << "\",\"qd\":" << qd << ",\"bs\":" << bs << ",\"ops\":" << done_ops
              << ",\"fixed_files\":" << (fixed_files ? "true" : "false")
              << ",\"fixed_bufs\":" << (fixed_bufs ? "true" : "false")
              << ",\"iops\":" << iops << ",\"mbps\":" << mbps
              << ",\"batch_p50_us\":" << p50 << ",\"batch_p95_us\":" << p95
              << ",\"batch_p99_us\":" << p99 << "}\n";
  } else {
    std::printf("[bench]  PASS | %s QD=%u BS=%zu ops=%" PRIu64
                " | %.1f MiB/s | %.0f IOPS | batch P50=%.1f us P95=%.1f us P99=%.1f us\n",
                random_pat ? "rand" : "seq", qd, bs, done_ops, mbps, iops, p50, p95, p99);
  }
  return 0;
}

#endif  // __linux__

void print_usage(const char *prog) {
  std::cerr
      << "Usage: " << prog << " [OPTIONS]\n"
      << "\nOptions:\n"
      << "  --mode=MODE     basic | batch | fixed | sqpoll | iopoll | bench | all (default: all)\n"
      << "  --file=PATH     Target file or block device (default: auto temp file in /tmp)\n"
      << "  --keep          Keep auto-created temp file on exit\n"
      << "  --size-mb=N     Target file size in MiB (default: 16)\n"
      << "  --bs=BYTES      Block size in bytes, 4K-aligned (default: 4096)\n"
      << "  --qd=N          Queue depth / batch width (default: 16)\n"
      << "  --ops=N         Total benchmark ops for --mode=bench (default: 1024)\n"
      << "  --pattern=PAT   seq | rand for --mode=bench (default: rand)\n"
      << "  --direct=on|off Enable O_DIRECT with auto buffered fallback (default: on)\n"
      << "  --json          JSON output for --mode=bench\n"
      << "  -h, --help      Show this help\n";
}

}  // namespace

int main(int argc, char **argv) {
#ifndef __linux__
  std::cerr << "io_uring_example requires Linux.\n";
  return 1;
#else
  std::string mode = "all";
  std::string file;
  bool keep = false;
  bool want_direct = true;
  bool random_pat = true;
  bool as_json = false;
  uint64_t size_mb = 16;
  size_t bs = 4096;
  uint32_t qd = 16;
  uint32_t ops = 1024;

  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    if (arg == "-h" || arg == "--help") {
      print_usage(argv[0]);
      return 0;
    } else if (arg.rfind("--mode=", 0) == 0) {
      mode = arg.substr(7);
    } else if (arg.rfind("--file=", 0) == 0) {
      file = arg.substr(7);
    } else if (arg == "--keep") {
      keep = true;
    } else if (arg.rfind("--size-mb=", 0) == 0) {
      size_mb = std::max<uint64_t>(1, std::strtoull(arg.substr(10).c_str(), nullptr, 10));
    } else if (arg.rfind("--bs=", 0) == 0) {
      bs = std::max<size_t>(4096, std::strtoull(arg.substr(5).c_str(), nullptr, 10));
      bs = ((bs + 4095) / 4096) * 4096;
    } else if (arg.rfind("--qd=", 0) == 0) {
      qd = static_cast<uint32_t>(std::clamp<uint64_t>(std::strtoull(arg.substr(5).c_str(), nullptr, 10), 1, 256));
    } else if (arg.rfind("--ops=", 0) == 0) {
      ops = static_cast<uint32_t>(std::max<uint64_t>(qd, std::strtoull(arg.substr(6).c_str(), nullptr, 10)));
    } else if (arg.rfind("--pattern=", 0) == 0) {
      random_pat = (arg.substr(10) != "seq");
    } else if (arg.rfind("--direct=", 0) == 0) {
      want_direct = (arg.substr(9) != "off");
    } else if (arg == "--json") {
      as_json = true;
    } else if (!arg.empty() && arg[0] != '-' && file.empty()) {
      // Backwards-compatible positional file argument
      file = arg;
    } else {
      std::cerr << "Unknown option: " << arg << "\n";
      print_usage(argv[0]);
      return 1;
    }
  }

  bool created_tmp = false;
  if (file.empty()) {
    file = "/tmp/ossfs2_uring_demo_" + std::to_string(::getpid()) + ".dat";
    created_tmp = true;
  }

  const uint64_t min_bytes = std::max<uint64_t>(size_mb * 1024ULL * 1024ULL,
                                                static_cast<uint64_t>(qd) * bs * 2);
  bool actual_direct = false;
  int fd = open_target_file(file, min_bytes, want_direct, &actual_direct);
  if (fd < 0) {
    std::cerr << "open(" << file << ") failed: " << std::strerror(-fd) << "\n";
    return 1;
  }

  if (!as_json) {
    std::printf("io_uring native demo | file=%s | size=%" PRIu64 " MiB | direct=%s | bs=%zu | qd=%u\n",
                file.c_str(), min_bytes / (1024 * 1024),
                actual_direct ? "O_DIRECT" : "buffered(fallback)", bs, qd);
  }

  int rc = 0;
  if (mode == "all" || mode == "basic") rc |= run_basic_mode(fd, bs);
  if (rc == 0 && (mode == "all" || mode == "batch")) rc |= run_batch_mode(fd, qd, bs);
  if (rc == 0 && (mode == "all" || mode == "fixed")) rc |= run_fixed_mode(fd, qd, bs);
  if (rc == 0 && (mode == "all" || mode == "sqpoll")) {
    rc |= run_probe_mode("sqpoll", fd, IORING_SETUP_SQPOLL, bs);
  }
  if (rc == 0 && (mode == "all" || mode == "iopoll")) {
    rc |= run_probe_mode("iopoll", fd, IORING_SETUP_IOPOLL, bs);
  }
  if (rc == 0 && (mode == "all" || mode == "bench")) {
    rc |= run_bench_mode(fd, min_bytes, qd, bs, ops, random_pat, as_json);
  }

  ::close(fd);
  if (created_tmp && !keep) (void)::unlink(file.c_str());
  return rc == 0 ? 0 : 1;
#endif
}

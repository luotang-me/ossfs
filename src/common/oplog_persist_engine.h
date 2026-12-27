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
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <deque>
#include <limits>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "common/crc32_lut.h"

namespace OssFileSystem {

// P43-2 (ByteFuse 856d07d69): Three-file A/B double-buffered persistence and
// crash-recovery engine with explicit little-endian wire encoding and CRC32C:
//   1. GlobalMetaStore (`meta`, 2 x 4096 B A/B slots):
//      - Holds `flock(LOCK_EX | LOCK_NB)` from open until close (single-writer
//        fence against concurrent daemons).
//      - Persists `(mount_id, epoch, max_nodeid)` with monotonic `seq`.
//      - Rejects equal-`seq` mismatch across A/B copies with `-EILSEQ`.
//   2. PersistentNodeIdManager:
//      - Lock-free fast-path 64-bit monotonic allocator committing high-water
//        batches (default 1024) to GlobalMetaStore so restarted daemons never
//        recycle previously allocated NodeIDs.
//   3. OpLogStore (`oplog.table`, 4096 B header + capacity x 512 B slots):
//      - Each 512 B slot stores A/B 256 B copies (56 B LE header + up to 200 B
//        opaque reply payload).
//      - Exact `(slot_id, unique)` key (no XOR hash collisions).
//      - 4-state machine: Free(0) -> Ready(1) -> Done(2) | Aborted(3).
//      - Persist-before-publish on MarkDone(); returns `-EAGAIN` when all slots
//        are in-flight or unreclaimed (never evicts live/unacknowledged ops).
//      - FIFO reclamation via MarkReclaimable() with zero extra mmap writes.
//   4. OnlineGrowPersistFile:
//      - Supports online capacity growth via posix_fallocate/ftruncate with
//        automatic `ftruncate` rollback on mmap failure.

namespace oplog_le {

inline void put_u16(uint8_t *p, uint16_t v) {
  p[0] = static_cast<uint8_t>(v & 0xFFu);
  p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}
inline void put_u32(uint8_t *p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v & 0xFFu);
  p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
  p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
  p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}
inline void put_u64(uint8_t *p, uint64_t v) {
  for (int i = 0; i < 8; ++i) {
    p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
  }
}
inline uint16_t get_u16(const uint8_t *p) {
  return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}
inline uint32_t get_u32(const uint8_t *p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}
inline uint64_t get_u64(const uint8_t *p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v |= (static_cast<uint64_t>(p[i]) << (i * 8));
  }
  return v;
}

inline uint32_t crc32c_sw(const void *data, size_t len) {
  return crc32_lut::crc32c(data, len);
}

inline size_t page_align_up(size_t n) {
  long ps = ::sysconf(_SC_PAGESIZE);
  size_t a = (ps > 0) ? static_cast<size_t>(ps) : 4096ULL;
  return ((n + a - 1) / a) * a;
}

inline bool is_all_zero(const uint8_t *p, size_t len) noexcept {
  for (size_t i = 0; i < len; ++i) {
    if (p[i] != 0) return false;
  }
  return true;
}

}  // namespace oplog_le

// ---------------------------------------------------------------------------
// OnlineGrowPersistFile: mmap-backed file with flock + atomic grow rollback.
// ---------------------------------------------------------------------------
class OnlineGrowPersistFile {
 public:
  OnlineGrowPersistFile() = default;
  ~OnlineGrowPersistFile() { close(); }

  OnlineGrowPersistFile(const OnlineGrowPersistFile &) = delete;
  OnlineGrowPersistFile &operator=(const OnlineGrowPersistFile &) = delete;

  int open_file(const std::string &path, bool create, size_t initial_bytes,
                bool acquire_flock,
                size_t max_reserve_bytes = 256ULL * 1024 * 1024,
                bool allow_grow_existing = false) {
    close();
    int flags = O_RDWR | O_CLOEXEC | O_NOFOLLOW;
    if (create) flags |= O_CREAT;
    fd_ = ::open(path.c_str(), flags, 0600);
    if (fd_ < 0) return -errno;
    path_ = path;

    struct stat st {};
    if (::fstat(fd_, &st) != 0 || !S_ISREG(st.st_mode)) {
      int err = (errno != 0) ? -errno : -EINVAL;
      close();
      return err;
    }

    if (acquire_flock) {
      if (::flock(fd_, LOCK_EX | LOCK_NB) != 0) {
        int err = (errno == EWOULDBLOCK) ? -EAGAIN : -errno;
        close();
        return err;
      }
      locked_ = true;
    }

    const size_t min_sz = oplog_le::page_align_up(std::max<size_t>(initial_bytes, 4096));
    const size_t cur_sz = static_cast<size_t>(std::max<off_t>(0, st.st_size));
    initial_file_size_ = cur_sz;

    if (cur_sz == 0 && !create) {
      close();
      return -EILSEQ;
    }

    const bool should_grow = (cur_sz == 0) || allow_grow_existing;
    const size_t target_sz =
        should_grow
            ? (cur_sz >= min_sz ? oplog_le::page_align_up(cur_sz) : min_sz)
            : oplog_le::page_align_up(cur_sz);
    reserve_bytes_ = oplog_le::page_align_up(
        std::max<size_t>(max_reserve_bytes,
                         std::max<size_t>(min_sz, target_sz) * 2));

    if (target_sz > 0) {
      // P57 (N-P0-11) + P71 (G71-P0-12): Always materialize physical backing
      // blocks for the entire mapped extent (including existing extents) and
      // NEVER fall back to sparse ftruncate() on ENOSPC/EDQUOT/EIO. Only use
      // dense pwrite() when fallocate/posix_fallocate returns EOPNOTSUPP/EINVAL.
      int mat_rc = materialize_range_locked(0, target_sz, cur_sz);
      if (mat_rc != 0) {
        close();
        return mat_rc;
      }
    }

    void *va = ::mmap(nullptr, reserve_bytes_, PROT_NONE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (va == MAP_FAILED) {
      int err = -errno;
      close();
      return err;
    }
    base_ = static_cast<uint8_t *>(va);

    void *m = ::mmap(base_, target_sz, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_FIXED, fd_, 0);
    if (m == MAP_FAILED) {
      int err = -errno;
      close();
      return err;
    }
    mapped_bytes_ = target_sz;
    return 0;
  }

  // Online capacity expansion with deterministic `ftruncate` rollback on error.
  int grow(size_t new_min_bytes) {
    if (!base_ || fd_ < 0) return -EBADF;
    const size_t target_sz = oplog_le::page_align_up(new_min_bytes);
    if (target_sz <= mapped_bytes_) return 0;
    if (target_sz > reserve_bytes_) return -ENOMEM;

    const size_t old_sz = mapped_bytes_;
    const size_t delta = target_sz - old_sz;
    auto rollback_truncate = [&]() {
      int tr = 0;
      do {
        tr = ::ftruncate(fd_, static_cast<off_t>(old_sz));
      } while (tr < 0 && errno == EINTR);
      if (tr != 0) {
        last_rollback_errno_ = errno;
      }
    };
    int ar = materialize_range_locked(old_sz, delta, /*preserve_upto=*/0);
    if (ar != 0) {
      rollback_truncate();
      return ar;
    }
    void *m = ::mmap(base_ + old_sz, delta, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_FIXED, fd_, static_cast<off_t>(old_sz));
    if (m == MAP_FAILED) {
      int err = -errno;
      rollback_truncate();
      return err;
    }
    mapped_bytes_ = target_sz;
    return 0;
  }

  int sync_range(size_t offset, size_t len) const {
    if (!base_ || offset + len > mapped_bytes_) return -EINVAL;
    long ps = ::sysconf(_SC_PAGESIZE);
    size_t page = (ps > 0) ? static_cast<size_t>(ps) : 4096ULL;
    size_t aligned_off = (offset / page) * page;
    size_t aligned_len = (offset + len) - aligned_off;
    if (::msync(base_ + aligned_off, aligned_len, MS_SYNC) != 0) {
      return -errno;
    }
    return 0;
  }

  void close() {
    if (base_ != nullptr) {
      (void)::munmap(base_, reserve_bytes_);
      base_ = nullptr;
    }
    if (fd_ >= 0) {
      if (locked_) {
        (void)::flock(fd_, LOCK_UN);
        locked_ = false;
      }
      ::close(fd_);
      fd_ = -1;
    }
    mapped_bytes_ = 0;
    reserve_bytes_ = 0;
    initial_file_size_ = 0;
    last_rollback_errno_ = 0;
  }

  uint8_t *data() { return base_; }
  const uint8_t *data() const { return base_; }
  size_t mapped_bytes() const { return mapped_bytes_; }
  size_t initial_file_size() const { return initial_file_size_; }
  int last_rollback_errno() const { return last_rollback_errno_; }
  bool is_open() const { return fd_ >= 0 && base_ != nullptr; }
  const std::string &path() const { return path_; }

 private:
  int materialize_range_locked(size_t offset, size_t len,
                               size_t preserve_upto) {
    if (fd_ < 0 || len == 0) return 0;
#ifdef __linux__
    int r = 0;
    do {
      r = ::fallocate(fd_, 0, static_cast<off_t>(offset),
                      static_cast<off_t>(len));
    } while (r < 0 && errno == EINTR);
    if (r == 0) return 0;
    int ferr = errno;
    if (ferr == ENOSPC || ferr == EDQUOT) return -ferr;
    if (ferr != EOPNOTSUPP && ferr != ENOSYS && ferr != EINVAL) return -ferr;
#endif
    int pr = ::posix_fallocate(fd_, static_cast<off_t>(offset),
                               static_cast<off_t>(len));
    if (pr == 0) return 0;
    if (pr == ENOSPC || pr == EDQUOT) return -pr;
    if (pr != EOPNOTSUPP && pr != EINVAL && pr != ENOSYS) return -pr;
    static constexpr size_t kChunk = 65536;
    uint8_t buf[kChunk];
    size_t pos = offset;
    const size_t end = offset + len;
    while (pos < end) {
      const size_t step = std::min(kChunk, end - pos);
      if (pos < preserve_upto) {
        const size_t exist_n = std::min(step, preserve_upto - pos);
        std::memset(buf, 0, step);
        size_t got = 0;
        while (got < exist_n) {
          ssize_t rn = ::pread(fd_, buf + got, exist_n - got,
                               static_cast<off_t>(pos + got));
          if (rn < 0) {
            if (errno == EINTR) continue;
            return -errno;
          }
          if (rn == 0) break;
          got += static_cast<size_t>(rn);
        }
      } else {
        std::memset(buf, 0, step);
      }
      size_t written = 0;
      while (written < step) {
        ssize_t wn = ::pwrite(fd_, buf + written, step - written,
                              static_cast<off_t>(pos + written));
        if (wn < 0) {
          if (errno == EINTR) continue;
          return -errno;
        }
        if (wn == 0) return -ENOSPC;
        written += static_cast<size_t>(wn);
      }
      pos += step;
    }
    return 0;
  }

  int fd_ = -1;
  bool locked_ = false;
  uint8_t *base_ = nullptr;
  size_t mapped_bytes_ = 0;
  size_t reserve_bytes_ = 0;
  size_t initial_file_size_ = 0;
  int last_rollback_errno_ = 0;
  std::string path_;
};

// ---------------------------------------------------------------------------
// GlobalMetaStore ("meta", 2 x 4096 B A/B double-buffered slots)
// ---------------------------------------------------------------------------
class GlobalMetaStore {
 public:
  static constexpr uint64_t kMagic = 0x4F53474D45544131ULL;  // "OSGMETA1"
  static constexpr uint32_t kFormatVersion = 1;
  static constexpr size_t kSlotBytes = 4096;
  static constexpr size_t kFileBytes = kSlotBytes * 2;
  static constexpr size_t kPayloadBytes = 48;  // 0..43 fields + 44..47 crc32c

  struct MetaState {
    uint64_t mount_id = 0;
    uint64_t epoch = 0;
    uint64_t max_nodeid = 2;
  };

  GlobalMetaStore() = default;
  ~GlobalMetaStore() { close(); }

  GlobalMetaStore(const GlobalMetaStore &) = delete;
  GlobalMetaStore &operator=(const GlobalMetaStore &) = delete;

  int create(const std::string &dir_path, uint64_t mount_id,
             uint64_t initial_max_nodeid = 2, uint64_t initial_epoch = 1) {
    if (dir_path.empty() || mount_id == 0) return -EINVAL;
    std::lock_guard<std::mutex> op_lk(op_mu_);
    close_locked();
    const std::string meta_path = dir_path + "/meta";
    // P50 (P0-A17): Atomic O_CREAT|O_EXCL temp file + fdatasync + linkat()
    // publish so a crash mid-create NEVER leaves a half-written `meta` file
    // and concurrent creators never clobber an existing `meta` file!
    static std::atomic<uint64_t> tmp_seq{0};
    const std::string tmp_path =
        dir_path + "/.meta.tmp." + std::to_string(::getpid()) + "." +
        std::to_string(tmp_seq.fetch_add(1, std::memory_order_relaxed));
    int tfd = ::open(tmp_path.c_str(),
                     O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (tfd < 0) return -errno;
    MetaState init_st{mount_id, initial_epoch,
                      std::max<uint64_t>(2, initial_max_nodeid)};
    std::vector<uint8_t> init_buf(kFileBytes, 0);
    encode_meta(init_st, /*seq=*/1ULL, init_buf.data());
    size_t off = 0;
    while (off < init_buf.size()) {
      ssize_t wn = ::pwrite(tfd, init_buf.data() + off, init_buf.size() - off,
                            static_cast<off_t>(off));
      if (wn < 0) {
        if (errno == EINTR) continue;
        int err = -errno;
        ::close(tfd);
        ::unlink(tmp_path.c_str());
        return err;
      }
      off += static_cast<size_t>(wn);
    }
    if (::fdatasync(tfd) != 0) {
      int err = -errno;
      ::close(tfd);
      ::unlink(tmp_path.c_str());
      return err;
    }
    if (::close(tfd) != 0) {
      int err = -errno;
      ::unlink(tmp_path.c_str());
      return err;
    }
    if (::linkat(AT_FDCWD, tmp_path.c_str(), AT_FDCWD, meta_path.c_str(), 0) !=
        0) {
      int err = -errno;
      ::unlink(tmp_path.c_str());
      return err;
    }
    (void)::unlink(tmp_path.c_str());
    int dfd = ::open(dir_path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
      (void)::fsync(dfd);
      ::close(dfd);
    }
    int rc = file_.open_file(meta_path, /*create=*/false, kFileBytes,
                             /*acquire_flock=*/true, kFileBytes * 2);
    if (rc != 0) return rc;
    seq_ = 1;
    current_ = 0;
    commit_count_.store(1, std::memory_order_relaxed);
    {
      std::lock_guard<std::mutex> slk(state_mu_);
      state_ = init_st;
      opened_ = true;
    }
    return 0;
  }

  int open_existing(const std::string &dir_path, uint64_t expected_mount_id) {
    if (dir_path.empty() || expected_mount_id == 0) return -EINVAL;
    std::lock_guard<std::mutex> op_lk(op_mu_);
    close_locked();
    const std::string meta_path = dir_path + "/meta";
    int rc = file_.open_file(meta_path, /*create=*/false, kFileBytes,
                             /*acquire_flock=*/true, kFileBytes * 2);
    if (rc != 0) return rc;
    if (file_.initial_file_size() < kFileBytes ||
        file_.mapped_bytes() < kFileBytes) {
      close_locked();
      return -EILSEQ;
    }
    MetaState recovered{};
    rc = read_meta_locked(expected_mount_id, &recovered);
    if (rc != 0) {
      close_locked();
      return rc;
    }
    {
      std::lock_guard<std::mutex> slk(state_mu_);
      state_ = recovered;
      opened_ = true;
    }
    return 0;
  }

  int open_or_create(const std::string &dir_path, uint64_t mount_id,
                     uint64_t initial_max_nodeid = 2,
                     uint64_t initial_epoch = 1) {
    const std::string meta_path = dir_path + "/meta";
    struct stat st {};
    if (::lstat(meta_path.c_str(), &st) == 0 && st.st_size > 0) {
      return open_existing(dir_path, mount_id);
    }
    return create(dir_path, mount_id, initial_max_nodeid, initial_epoch);
  }

  int commit_nodeid_upper_bound(uint64_t upper_bound) {
    std::lock_guard<std::mutex> op_lk(op_mu_);
    if (!file_.is_open()) return -EBADF;
    MetaState next;
    {
      std::lock_guard<std::mutex> slk(state_mu_);
      if (!opened_) return -EBADF;
      if (upper_bound <= state_.max_nodeid) return 0;
      next = state_;
      next.max_nodeid = upper_bound;
    }
    int rc = write_next_record_locked(next);
    if (rc != 0) return rc;
    std::lock_guard<std::mutex> slk(state_mu_);
    state_ = next;
    return 0;
  }

  int advance_epoch(uint64_t *new_epoch_out = nullptr) {
    std::lock_guard<std::mutex> op_lk(op_mu_);
    if (!file_.is_open()) return -EBADF;
    MetaState next;
    {
      std::lock_guard<std::mutex> slk(state_mu_);
      if (!opened_) return -EBADF;
      if (state_.epoch == UINT64_MAX) return -EOVERFLOW;
      next = state_;
      next.epoch += 1;
    }
    int rc = write_next_record_locked(next);
    if (rc != 0) return rc;
    {
      std::lock_guard<std::mutex> slk(state_mu_);
      state_ = next;
    }
    if (new_epoch_out) *new_epoch_out = next.epoch;
    return 0;
  }

  std::optional<MetaState> get_state() const {
    std::lock_guard<std::mutex> slk(state_mu_);
    if (!opened_) return std::nullopt;
    return state_;
  }

  bool opened() const {
    std::lock_guard<std::mutex> slk(state_mu_);
    return opened_;
  }

  uint64_t commit_count() const {
    return commit_count_.load(std::memory_order_acquire);
  }

  void close() {
    std::lock_guard<std::mutex> op_lk(op_mu_);
    close_locked();
  }

  static void encode_meta(const MetaState &st, uint64_t seq,
                          uint8_t out[kPayloadBytes]) {
    std::memset(out, 0, kPayloadBytes);
    oplog_le::put_u64(out + 0, kMagic);
    oplog_le::put_u32(out + 8, kFormatVersion);
    oplog_le::put_u32(out + 12, 0u);
    oplog_le::put_u64(out + 16, seq);
    oplog_le::put_u64(out + 24, st.mount_id);
    oplog_le::put_u64(out + 32, st.epoch);
    oplog_le::put_u64(out + 40, st.max_nodeid);
    uint32_t crc = oplog_le::crc32c_sw(out, 48);
    // Store CRC32C in reserved header word [12..16) so 48 bytes stay exact!
    oplog_le::put_u32(out + 12, crc);
  }

  static bool decode_meta(const uint8_t in[kPayloadBytes], MetaState *st_out,
                          uint64_t *seq_out) {
    if (oplog_le::get_u64(in + 0) != kMagic) return false;
    if (oplog_le::get_u32(in + 8) != kFormatVersion) return false;
    const uint32_t stored_crc = oplog_le::get_u32(in + 12);
    uint8_t tmp[kPayloadBytes];
    std::memcpy(tmp, in, kPayloadBytes);
    oplog_le::put_u32(tmp + 12, 0u);
    if (oplog_le::crc32c_sw(tmp, 48) != stored_crc) return false;
    if (seq_out) *seq_out = oplog_le::get_u64(in + 16);
    if (st_out) {
      st_out->mount_id = oplog_le::get_u64(in + 24);
      st_out->epoch = oplog_le::get_u64(in + 32);
      st_out->max_nodeid = oplog_le::get_u64(in + 40);
    }
    return true;
  }

 private:
  void close_locked() {
    {
      std::lock_guard<std::mutex> slk(state_mu_);
      opened_ = false;
    }
    commit_count_.store(0, std::memory_order_relaxed);
    file_.close();
  }

  int write_next_record_locked(const MetaState &next_st) {
    if (seq_ > UINT64_MAX - 2) return -EOVERFLOW;
    const uint64_t next_seq = seq_ + 1;
    const unsigned next_slot = current_ ^ 1u;
    uint8_t encoded[kPayloadBytes];
    encode_meta(next_st, next_seq, encoded);
    const size_t off = static_cast<size_t>(next_slot) * kSlotBytes;
    uint8_t *slot_ptr = file_.data() + off;
    // P50 (P0-A17): Tear-safe A/B publish — pre-zero seq[16..24) with seq_cst,
    // copy body with seq=0, release fence, then publish seq last with release!
    auto *seq_ptr = reinterpret_cast<uint64_t *>(slot_ptr + 16);
    __atomic_store_n(seq_ptr, 0ULL, __ATOMIC_SEQ_CST);
    uint8_t staged[kPayloadBytes];
    std::memcpy(staged, encoded, sizeof(staged));
    oplog_le::put_u64(staged + 16, 0ULL);
    std::memcpy(slot_ptr, staged, sizeof(staged));
    std::atomic_thread_fence(std::memory_order_release);
    uint64_t seq_wire = 0;
    std::memcpy(&seq_wire, encoded + 16, sizeof(seq_wire));
    __atomic_store_n(seq_ptr, seq_wire, __ATOMIC_RELEASE);
    int sr = file_.sync_range(off, kSlotBytes);
    if (sr != 0) return sr;
    seq_ = next_seq;
    current_ = next_slot;
    commit_count_.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }

  int read_meta_locked(uint64_t expected_mount_id, MetaState *out) {
    MetaState sa{}, sb{};
    uint64_t seq_a = 0, seq_b = 0;
    const bool va = decode_meta(file_.data(), &sa, &seq_a) && seq_a > 0;
    const bool vb =
        decode_meta(file_.data() + kSlotBytes, &sb, &seq_b) && seq_b > 0;
    if (!va && !vb) return -EIO;
    if (va && vb && seq_a == seq_b) {
      // Equal-seq A/B copies violate strict monotonic double-buffering!
      return -EILSEQ;
    }
    unsigned winner = 0;
    MetaState chosen{};
    MetaState older{};
    uint64_t chosen_seq = 0;
    if (va && (!vb || seq_a > seq_b)) {
      winner = 0;
      chosen = sa;
      older = sb;
      chosen_seq = seq_a;
    } else {
      winner = 1;
      chosen = sb;
      older = sa;
      chosen_seq = seq_b;
    }
    // P50 (P0-A17): Cross-slot monotonicity invariant check when both A & B
    // slots are valid: newer seq MUST NOT regress epoch or max_nodeid or
    // disagree on mount_id!
    if (va && vb) {
      if (chosen.mount_id != older.mount_id || chosen.epoch < older.epoch ||
          chosen.max_nodeid < older.max_nodeid) {
        return -EILSEQ;
      }
    }
    if (chosen.mount_id != expected_mount_id) return -ESTALE;
    current_ = winner;
    seq_ = chosen_seq;
    if (out) *out = chosen;
    return 0;
  }

  std::mutex op_mu_;
  mutable std::mutex state_mu_;
  OnlineGrowPersistFile file_;
  MetaState state_{};
  uint64_t seq_ = 0;
  unsigned current_ = 0;
  bool opened_ = false;
  std::atomic<uint64_t> commit_count_{0};
};

// ---------------------------------------------------------------------------
// PersistentNodeIdManager: lock-free batched 64-bit monotonic allocator
// ---------------------------------------------------------------------------
class PersistentNodeIdManager {
 public:
  static constexpr uint64_t kUnknownNodeId = UINT64_MAX;
  static constexpr uint64_t kDefaultBatchSize = 1024;

  explicit PersistentNodeIdManager(GlobalMetaStore *meta_store,
                                   uint64_t batch_size = kDefaultBatchSize)
      : meta_store_(meta_store),
        batch_size_(std::max<uint64_t>(1, batch_size)) {
    uint64_t start = 2;
    if (meta_store_) {
      if (auto st = meta_store_->get_state()) {
        start = std::max<uint64_t>(2, st->max_nodeid);
      }
    }
    start_id_ = start;
    next_id_.store(start, std::memory_order_release);
    committed_upper_.store(start, std::memory_order_release);
  }

  uint64_t get_start_id() const { return start_id_; }
  uint64_t peek_next_id() const {
    return next_id_.load(std::memory_order_acquire);
  }
  uint64_t committed_upper_bound() const {
    return committed_upper_.load(std::memory_order_acquire);
  }
  uint64_t batch_refills() const {
    return batch_refills_.load(std::memory_order_acquire);
  }

  // P47-1: Monotonically advances the allocator to at least `min_next_id`,
  // committing the new high-water mark to GlobalMetaStore only when
  // `min_next_id` exceeds the currently committed batch bound.
  int advance_to(uint64_t min_next_id) {
    std::lock_guard<std::mutex> lk(refill_mu_);
    uint64_t cur = next_id_.load(std::memory_order_acquire);
    if (min_next_id <= cur) return 0;
    uint64_t lim = committed_upper_.load(std::memory_order_acquire);
    if (min_next_id > lim) {
      if (meta_store_) {
        int rc = meta_store_->commit_nodeid_upper_bound(min_next_id);
        if (rc != 0) return rc;
      }
      committed_upper_.store(min_next_id, std::memory_order_release);
    }
    while (cur < min_next_id &&
           !next_id_.compare_exchange_weak(cur, min_next_id,
                                           std::memory_order_acq_rel,
                                           std::memory_order_acquire)) {
    }
    return 0;
  }

  uint64_t next_id(int *err_out = nullptr) {
    if (err_out) *err_out = 0;
    while (true) {
      uint64_t cur = next_id_.load(std::memory_order_acquire);
      uint64_t lim = committed_upper_.load(std::memory_order_acquire);
      if (cur < lim) {
        if (next_id_.compare_exchange_weak(cur, cur + 1,
                                           std::memory_order_acq_rel,
                                           std::memory_order_acquire)) {
          return cur;
        }
        continue;
      }
      std::lock_guard<std::mutex> lk(refill_mu_);
      cur = next_id_.load(std::memory_order_acquire);
      lim = committed_upper_.load(std::memory_order_acquire);
      if (cur < lim) continue;
      if (cur >= kUnknownNodeId - 1) {
        if (err_out) *err_out = -EOVERFLOW;
        return kUnknownNodeId;
      }
      uint64_t add = std::min<uint64_t>(batch_size_, (kUnknownNodeId - 1) - cur);
      uint64_t new_upper = cur + add;
      if (meta_store_) {
        int rc = meta_store_->commit_nodeid_upper_bound(new_upper);
        if (rc != 0) {
          if (err_out) *err_out = rc;
          return kUnknownNodeId;
        }
      }
      committed_upper_.store(new_upper, std::memory_order_release);
      batch_refills_.fetch_add(1, std::memory_order_relaxed);
    }
  }

 private:
  GlobalMetaStore *meta_store_ = nullptr;
  uint64_t batch_size_ = kDefaultBatchSize;
  uint64_t start_id_ = 2;
  std::atomic<uint64_t> next_id_{2};
  std::atomic<uint64_t> committed_upper_{2};
  std::atomic<uint64_t> batch_refills_{0};
  std::mutex refill_mu_;
};

// ---------------------------------------------------------------------------
// OpLogStore ("oplog.table"): 512 B A/B slots (2 x 256 B), exact (slot, unique)
// ---------------------------------------------------------------------------
class OpLogStore {
 public:
  static constexpr uint64_t kTableMagic = 0x4F534F504C4F4731ULL;  // "OSOPLOG1"
  static constexpr uint16_t kFormatVersion = 1;
  static constexpr uint64_t kDefaultCapacity = 4096;
  static constexpr size_t kTableHeaderBytes = 4096;
  static constexpr size_t kRecordSize = 256;
  static constexpr size_t kSlotSize = 512;
  static constexpr size_t kHeaderSize = 56;
  static constexpr size_t kMaxPayloadSize = kRecordSize - kHeaderSize;  // 200 B

  enum class OpStatus : uint16_t {
    kFree = 0,
    kReady = 1,
    kDone = 2,
    kAborted = 3,
  };

  struct Key {
    int32_t slot_id = 0;
    uint64_t unique = 0;

    bool operator==(const Key &o) const noexcept {
      return slot_id == o.slot_id && unique == o.unique;
    }
  };

  struct KeyHash {
    size_t operator()(const Key &k) const noexcept {
      uint64_t h = k.unique ^ (static_cast<uint64_t>(static_cast<uint32_t>(k.slot_id)) *
                               0x9E3779B97F4A7C15ULL);
      h ^= h >> 30;
      h *= 0xBF58476D1CE4E5B9ULL;
      h ^= h >> 27;
      return static_cast<size_t>(h);
    }
  };

  using Payload = std::vector<uint8_t>;

  struct Record {
    OpStatus status = OpStatus::kFree;
    uint32_t opcode = 0;
    uint64_t epoch = 0;
    Key key{};
    int32_t result_err = 0;
    Payload payload;
  };

  struct Stats {
    uint64_t capacity = 0;
    uint64_t active_entries = 0;
    uint64_t free_slots = 0;
    uint64_t reclaimable_slots = 0;
    uint64_t dual_corruptions = 0;
  };

  OpLogStore() = default;
  ~OpLogStore() { close(); }

  OpLogStore(const OpLogStore &) = delete;
  OpLogStore &operator=(const OpLogStore &) = delete;

  int init(const std::string &dir_path, bool create_file, uint64_t mount_id,
           uint64_t current_epoch, uint64_t capacity = kDefaultCapacity) {
    if (dir_path.empty() || mount_id == 0 || capacity == 0 ||
        capacity > (std::numeric_limits<size_t>::max() - kTableHeaderBytes) /
                       kSlotSize) {
      return -EINVAL;
    }
    std::lock_guard<std::mutex> lk(mu_);
    close_locked();
    dual_corruptions_.store(0, std::memory_order_relaxed);

    const std::string tbl_path = dir_path + "/oplog.table";
    const size_t min_bytes = kTableHeaderBytes + static_cast<size_t>(capacity) * kSlotSize;
    int rc = file_.open_file(tbl_path, create_file, min_bytes,
                             /*acquire_flock=*/false,
                             std::max<size_t>(min_bytes * 4, 64ULL * 1024 * 1024));
    if (rc != 0) return rc;

    mount_id_ = mount_id;
    current_epoch_ = current_epoch;

    // P45-11a: Only format a brand-new empty file (`cur_sz == 0 && create_file`).
    // Never silently zero/format an existing non-empty file whose super-header
    // failed validation — fail closed with `-EILSEQ` instead!
    if (create_file && file_.initial_file_size() == 0) {
      std::memset(file_.data(), 0, min_bytes);
      capacity_ = capacity;
      write_table_header_locked(mount_id, capacity_);
      int sr = file_.sync_range(0, kTableHeaderBytes);
      if (sr != 0) {
        close_locked();
        return sr;
      }
      slots_.assign(static_cast<size_t>(capacity_), SlotMeta{});
      free_slots_.clear();
      for (uint32_t i = 0; i < static_cast<uint32_t>(capacity_); ++i) {
        free_slots_.push_back(i);
      }
      return 0;
    }

    if (file_.initial_file_size() < kTableHeaderBytes) {
      close_locked();
      return -EILSEQ;
    }

    // Recover existing table header + all A/B slots.
    uint64_t hdr_mount = 0, hdr_cap = 0;
    if (!read_table_header_locked(&hdr_mount, &hdr_cap) || hdr_cap == 0) {
      close_locked();
      return -EILSEQ;
    }
    if (hdr_mount != mount_id) {
      close_locked();
      return -ESTALE;
    }
    if (hdr_cap > (std::numeric_limits<size_t>::max() - kTableHeaderBytes) /
                      kSlotSize) {
      close_locked();
      return -EILSEQ;
    }
    const size_t required_bytes =
        kTableHeaderBytes + static_cast<size_t>(hdr_cap) * kSlotSize;
    if (required_bytes > file_.initial_file_size() ||
        required_bytes > file_.mapped_bytes()) {
      close_locked();
      return -EILSEQ;
    }
    capacity_ = hdr_cap;
    int scan_rc = scan_slots_locked();
    if (scan_rc != 0) {
      close_locked();
      return scan_rc;
    }
    return 0;
  }

  bool lookup(const Key &key, Record *out_record,
              uint32_t *out_slot_index = nullptr) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (!file_.is_open()) return false;
    auto it = key_to_slot_.find(key);
    if (it == key_to_slot_.end()) return false;
    const uint32_t idx = it->second;
    if (out_record) *out_record = slots_[idx].record;
    if (out_slot_index) *out_slot_index = idx;
    return true;
  }

  int write_ready(const Record &record, uint32_t *out_slot_index) {
    if (record.key.unique == 0 || record.opcode == 0 ||
        record.payload.size() > kMaxPayloadSize) {
      return -EINVAL;
    }
    std::lock_guard<std::mutex> lk(mu_);
    if (!file_.is_open()) return -EBADF;
    auto existing_it = key_to_slot_.find(record.key);
    if (existing_it != key_to_slot_.end()) {
      const uint32_t existing_idx = existing_it->second;
      auto &sm = slots_[existing_idx];
      // P45-11a: Idempotent/reconcile update path when an existing active slot
      // for `key` is already in `kReady` with the same opcode (e.g., replay
      // after crash recovery before remote reconciliation commits `kDone`).
      if (sm.occupied && sm.record.status == OpStatus::kReady &&
          sm.record.opcode == record.opcode) {
        Record updated = record;
        updated.status = OpStatus::kReady;
        if (updated.epoch == 0) updated.epoch = current_epoch_;
        updated.result_err = 0;
        if (updated.epoch != sm.record.epoch ||
            updated.payload != sm.record.payload) {
          int wr = write_slot_ab_locked(existing_idx, updated);
          if (wr != 0) return wr;
          sm.record = std::move(updated);
        }
        if (out_slot_index) *out_slot_index = existing_idx;
        return 0;
      }
      return -EEXIST;
    }

    uint32_t idx = 0;
    bool from_reclaim = false;
    bool have_slot = false;
    if (!free_slots_.empty()) {
      idx = free_slots_.front();
      free_slots_.pop_front();
      have_slot = true;
    } else {
      while (!reclaim_fifo_.empty()) {
        const uint32_t cand = reclaim_fifo_.front();
        reclaim_fifo_.pop_front();
        if (cand < slots_.size() && slots_[cand].reclaimable &&
            slots_[cand].occupied &&
            slots_[cand].record.status == OpStatus::kDone) {
          idx = cand;
          from_reclaim = true;
          have_slot = true;
          break;
        }
      }
    }
    if (!have_slot) {
      // All slots are Ready or unreclaimed Done — never evict!
      return -EAGAIN;
    }

    Record ready = record;
    ready.status = OpStatus::kReady;
    if (ready.epoch == 0) ready.epoch = current_epoch_;
    ready.result_err = 0;

    int wr = write_slot_ab_locked(idx, ready);
    if (wr != 0) {
      if (from_reclaim) {
        reclaim_fifo_.push_front(idx);
      } else {
        free_slots_.push_front(idx);
      }
      return wr;
    }

    if (from_reclaim && slots_[idx].occupied) {
      auto old_it = key_to_slot_.find(slots_[idx].record.key);
      if (old_it != key_to_slot_.end() && old_it->second == idx) {
        key_to_slot_.erase(old_it);
      }
    }
    slots_[idx].record = std::move(ready);
    slots_[idx].occupied = true;
    slots_[idx].reclaimable = false;
    key_to_slot_[record.key] = idx;
    if (out_slot_index) *out_slot_index = idx;
    return 0;
  }

  // Persist-before-publish transition: Ready -> Done.
  int mark_done(uint32_t slot_index, const Key &expected_key,
                int32_t result_err,
                const std::optional<Payload> &updated_payload = std::nullopt) {
    if (updated_payload && updated_payload->size() > kMaxPayloadSize) {
      return -EINVAL;
    }
    std::lock_guard<std::mutex> lk(mu_);
    if (!file_.is_open()) return -EBADF;
    if (slot_index >= slots_.size()) return -ESTALE;
    auto &sm = slots_[slot_index];
    if (!sm.occupied || !(sm.record.key == expected_key) ||
        sm.record.status != OpStatus::kReady) {
      return -ESTALE;
    }
    Record next = sm.record;
    next.status = OpStatus::kDone;
    next.result_err = result_err;
    if (updated_payload) {
      next.payload = *updated_payload;
    }
    // Persist to inactive A/B copy BEFORE publishing in memory!
    int wr = write_slot_ab_locked(slot_index, next);
    if (wr != 0) return wr;
    sm.record = std::move(next);
    return 0;
  }

  int mark_aborted(uint32_t slot_index, const Key &expected_key) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!file_.is_open()) return -EBADF;
    if (slot_index >= slots_.size()) return -ESTALE;
    auto &sm = slots_[slot_index];
    // P50 (P0-A17): Permit both Ready -> Aborted and Done -> Aborted (e.g.
    // reconciliation rollback) cleanly.
    if (!sm.occupied || !(sm.record.key == expected_key) ||
        (sm.record.status != OpStatus::kReady &&
         sm.record.status != OpStatus::kDone)) {
      return -ESTALE;
    }
    Record ab = sm.record;
    ab.status = OpStatus::kAborted;
    ab.payload.clear();
    int wr = write_slot_ab_locked(slot_index, ab);
    if (wr != 0) return wr;
    key_to_slot_.erase(sm.record.key);
    sm.record = Record{};
    sm.occupied = false;
    sm.reclaimable = false;
    free_slots_.push_back(slot_index);
    return 0;
  }

  // Moves Done slot into FIFO reclaim queue without any extra disk I/O.
  int mark_reclaimable(uint32_t slot_index, const Key &expected_key) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!file_.is_open()) return -EBADF;
    if (slot_index >= slots_.size()) return -ESTALE;
    auto &sm = slots_[slot_index];
    if (!sm.occupied || !(sm.record.key == expected_key) ||
        sm.record.status != OpStatus::kDone) {
      return -ESTALE;
    }
    if (!sm.reclaimable) {
      sm.reclaimable = true;
      reclaim_fifo_.push_back(slot_index);
    }
    return 0;
  }

  // Online capacity growth backed by OnlineGrowPersistFile with rollback.
  int grow_capacity(uint64_t new_capacity) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!file_.is_open()) return -EBADF;
    if (new_capacity <= capacity_) return 0;
    // P50 (P0-A17): Pre-reserve slots_ BEFORE growing the mmap file so OOM
    // cannot desynchronize on-disk capacity and in-memory slot vectors.
    try {
      slots_.reserve(static_cast<size_t>(new_capacity));
    } catch (const std::bad_alloc &) {
      return -ENOMEM;
    }
    const size_t new_bytes =
        kTableHeaderBytes + static_cast<size_t>(new_capacity) * kSlotSize;
    int gr = file_.grow(new_bytes);
    if (gr != 0) return gr;
    const size_t old_bytes =
        kTableHeaderBytes + static_cast<size_t>(capacity_) * kSlotSize;
    std::memset(file_.data() + old_bytes, 0, new_bytes - old_bytes);
    const uint64_t old_cap = capacity_;
    capacity_ = new_capacity;
    write_table_header_locked(mount_id_, capacity_);
    (void)file_.sync_range(0, kTableHeaderBytes);
    slots_.resize(static_cast<size_t>(capacity_));
    for (uint32_t i = static_cast<uint32_t>(old_cap);
         i < static_cast<uint32_t>(capacity_); ++i) {
      free_slots_.push_back(i);
    }
    return 0;
  }

  Stats get_stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    Stats s;
    s.capacity = capacity_;
    s.active_entries = key_to_slot_.size();
    s.free_slots = free_slots_.size();
    s.reclaimable_slots = reclaim_fifo_.size();
    s.dual_corruptions = dual_corruptions_.load(std::memory_order_acquire);
    return s;
  }

  uint64_t dual_corruptions() const {
    return dual_corruptions_.load(std::memory_order_acquire);
  }

  void close() {
    std::lock_guard<std::mutex> lk(mu_);
    close_locked();
  }

  bool is_open() const {
    std::lock_guard<std::mutex> lk(mu_);
    return file_.is_open();
  }

 private:
  struct SlotMeta {
    Record record{};
    uint64_t seq = 0;
    unsigned active_copy = 1;  // first write lands in copy 0 with seq=1
    bool occupied = false;
    bool reclaimable = false;
  };

  void close_locked() {
    file_.close();
    slots_.clear();
    key_to_slot_.clear();
    free_slots_.clear();
    reclaim_fifo_.clear();
    capacity_ = 0;
  }

  void write_table_header_locked(uint64_t mount_id, uint64_t capacity) {
    uint8_t *h = file_.data();
    std::memset(h, 0, 64);
    oplog_le::put_u64(h + 0, kTableMagic);
    oplog_le::put_u16(h + 8, kFormatVersion);
    oplog_le::put_u16(h + 10, static_cast<uint16_t>(kSlotSize));
    oplog_le::put_u32(h + 12, 0u);
    oplog_le::put_u64(h + 16, mount_id);
    oplog_le::put_u64(h + 24, capacity);
    uint32_t crc = oplog_le::crc32c_sw(h, 32);
    oplog_le::put_u32(h + 12, crc);
  }

  bool read_table_header_locked(uint64_t *mount_id_out,
                                uint64_t *cap_out) const {
    const uint8_t *h = file_.data();
    if (oplog_le::get_u64(h + 0) != kTableMagic) return false;
    if (oplog_le::get_u16(h + 8) != kFormatVersion) return false;
    if (oplog_le::get_u16(h + 10) != static_cast<uint16_t>(kSlotSize)) return false;
    uint32_t stored = oplog_le::get_u32(h + 12);
    uint8_t tmp[32];
    std::memcpy(tmp, h, 32);
    oplog_le::put_u32(tmp + 12, 0u);
    if (oplog_le::crc32c_sw(tmp, 32) != stored) return false;
    if (mount_id_out) *mount_id_out = oplog_le::get_u64(h + 16);
    if (cap_out) *cap_out = oplog_le::get_u64(h + 24);
    return true;
  }

  // 56-byte explicit LE record header + up to 200-byte payload = 256 B.
  // Layout:
  //   [0..2)   version (u16)
  //   [2..4)   status  (u16)
  //   [4..8)   opcode  (u32)
  //   [8..12)  slot_id (i32)
  //   [12..16) result_err (i32)
  //   [16..24) unique  (u64)
  //   [24..32) epoch   (u64)
  //   [32..40) seq     (u64)
  //   [40..44) payload_len (u32)
  //   [44..48) crc32c  (u32, computed with [44..48)=0 across all 256 bytes)
  //   [48..56) reserved (u64 = 0)
  //   [56..256) payload[200]
  static void encode_record(const Record &r, uint64_t seq,
                            uint8_t out[kRecordSize]) {
    std::memset(out, 0, kRecordSize);
    oplog_le::put_u16(out + 0, kFormatVersion);
    oplog_le::put_u16(out + 2, static_cast<uint16_t>(r.status));
    oplog_le::put_u32(out + 4, r.opcode);
    oplog_le::put_u32(out + 8, static_cast<uint32_t>(r.key.slot_id));
    oplog_le::put_u32(out + 12, static_cast<uint32_t>(r.result_err));
    oplog_le::put_u64(out + 16, r.key.unique);
    oplog_le::put_u64(out + 24, r.epoch);
    oplog_le::put_u64(out + 32, seq);
    const uint32_t plen =
        static_cast<uint32_t>(std::min<size_t>(r.payload.size(), kMaxPayloadSize));
    oplog_le::put_u32(out + 40, plen);
    oplog_le::put_u32(out + 44, 0u);
    oplog_le::put_u64(out + 48, 0ULL);
    if (plen > 0) {
      std::memcpy(out + kHeaderSize, r.payload.data(), plen);
    }
    uint32_t crc = oplog_le::crc32c_sw(out, kRecordSize);
    oplog_le::put_u32(out + 44, crc);
  }

  static bool decode_record(const uint8_t in[kRecordSize], Record *rec_out,
                            uint64_t *seq_out) {
    if (oplog_le::get_u16(in + 0) != kFormatVersion) return false;
    const uint16_t raw_status = oplog_le::get_u16(in + 2);
    if (raw_status > static_cast<uint16_t>(OpStatus::kAborted)) return false;
    const uint32_t plen = oplog_le::get_u32(in + 40);
    if (plen > kMaxPayloadSize) return false;
    const uint32_t stored = oplog_le::get_u32(in + 44);
    uint8_t tmp[kRecordSize];
    std::memcpy(tmp, in, kRecordSize);
    oplog_le::put_u32(tmp + 44, 0u);
    if (oplog_le::crc32c_sw(tmp, kRecordSize) != stored) return false;
    uint64_t seq = oplog_le::get_u64(in + 32);
    if (seq == 0) return false;
    if (seq_out) *seq_out = seq;
    if (rec_out) {
      rec_out->status = static_cast<OpStatus>(raw_status);
      rec_out->opcode = oplog_le::get_u32(in + 4);
      rec_out->key.slot_id = static_cast<int32_t>(oplog_le::get_u32(in + 8));
      rec_out->result_err = static_cast<int32_t>(oplog_le::get_u32(in + 12));
      rec_out->key.unique = oplog_le::get_u64(in + 16);
      rec_out->epoch = oplog_le::get_u64(in + 24);
      rec_out->payload.assign(in + kHeaderSize, in + kHeaderSize + plen);
    }
    return true;
  }

  int scan_slots_locked() {
    slots_.assign(static_cast<size_t>(capacity_), SlotMeta{});
    key_to_slot_.clear();
    free_slots_.clear();
    reclaim_fifo_.clear();

    bool saw_corruption = false;
    for (uint32_t idx = 0; idx < static_cast<uint32_t>(capacity_); ++idx) {
      Record rec;
      uint64_t seq = 0;
      unsigned active_copy = 1;
      int rr = read_slot_ab_locked(idx, &rec, &seq, &active_copy);
      if (rr == -EILSEQ) {
        saw_corruption = true;
        continue;
      }
      slots_[idx].seq = seq;
      slots_[idx].active_copy = active_copy;
      if (rr == 0 && (rec.status == OpStatus::kReady ||
                      rec.status == OpStatus::kDone)) {
        if (!key_to_slot_.emplace(rec.key, idx).second) {
          saw_corruption = true;
          continue;
        }
        slots_[idx].record = std::move(rec);
        slots_[idx].occupied = true;
        if (slots_[idx].record.status == OpStatus::kDone &&
            slots_[idx].record.epoch < current_epoch_) {
          slots_[idx].reclaimable = true;
          reclaim_fifo_.push_back(idx);
        }
      } else {
        free_slots_.push_back(idx);
      }
    }
    return saw_corruption ? -EILSEQ : 0;
  }

  int read_slot_ab_locked(uint32_t idx, Record *rec_out, uint64_t *seq_out,
                          unsigned *active_out) const {
    const size_t base_off =
        kTableHeaderBytes + static_cast<size_t>(idx) * kSlotSize;
    const uint8_t *copy_a = file_.data() + base_off;
    const uint8_t *copy_b = copy_a + kRecordSize;
    Record ra{}, rb{};
    uint64_t sa = 0, sb = 0;
    const bool va = decode_record(copy_a, &ra, &sa);
    const bool vb = decode_record(copy_b, &rb, &sb);
    if (!va && !vb) {
      // P45-11a: Only treat as untouched empty slot when BOTH copies are
      // completely all-zero; any non-zero byte indicates dual-copy corruption!
      if (!oplog_le::is_all_zero(copy_a, kRecordSize) ||
          !oplog_le::is_all_zero(copy_b, kRecordSize)) {
        dual_corruptions_.fetch_add(1, std::memory_order_relaxed);
        return -EILSEQ;
      }
      if (seq_out) *seq_out = 0;
      if (active_out) *active_out = 1;
      return -ENOENT;
    }
    if (va && vb && sa == sb) {
      dual_corruptions_.fetch_add(1, std::memory_order_relaxed);
      return -EILSEQ;
    }
    if (va && (!vb || sa > sb)) {
      if (rec_out) *rec_out = std::move(ra);
      if (seq_out) *seq_out = sa;
      if (active_out) *active_out = 0;
    } else {
      if (rec_out) *rec_out = std::move(rb);
      if (seq_out) *seq_out = sb;
      if (active_out) *active_out = 1;
    }
    return 0;
  }

  int write_slot_ab_locked(uint32_t idx, const Record &rec) {
    auto &sm = slots_[idx];
    // P50 (P0-A17): Require +2 seq headroom so a follow-up mark_done/aborted
    // transition never hits UINT64_MAX wrap after write_ready.
    if (sm.seq > UINT64_MAX - 2) return -EOVERFLOW;
    const uint64_t next_seq = sm.seq + 1;
    const unsigned target_copy = sm.active_copy ^ 1u;
    uint8_t buf[kRecordSize];
    encode_record(rec, next_seq, buf);
    const size_t off = kTableHeaderBytes + static_cast<size_t>(idx) * kSlotSize +
                       static_cast<size_t>(target_copy) * kRecordSize;
    uint8_t *slot_ptr = file_.data() + off;
    // P50 (P0-A17): Tear-safe A/B publish — pre-zero seq[32..40) with seq_cst,
    // copy body with seq=0, release fence, then publish seq last with release!
    auto *seq_ptr = reinterpret_cast<uint64_t *>(slot_ptr + 32);
    __atomic_store_n(seq_ptr, 0ULL, __ATOMIC_SEQ_CST);
    uint8_t staged[kRecordSize];
    std::memcpy(staged, buf, kRecordSize);
    oplog_le::put_u64(staged + 32, 0ULL);
    std::memcpy(slot_ptr, staged, kRecordSize);
    std::atomic_thread_fence(std::memory_order_release);
    uint64_t seq_wire = 0;
    std::memcpy(&seq_wire, buf + 32, sizeof(seq_wire));
    __atomic_store_n(seq_ptr, seq_wire, __ATOMIC_RELEASE);
    int sr = file_.sync_range(off, kRecordSize);
    if (sr != 0) return sr;
    sm.seq = next_seq;
    sm.active_copy = target_copy;
    return 0;
  }

  mutable std::mutex mu_;
  OnlineGrowPersistFile file_;
  uint64_t mount_id_ = 0;
  uint64_t current_epoch_ = 0;
  uint64_t capacity_ = 0;
  std::vector<SlotMeta> slots_;
  std::unordered_map<Key, uint32_t, KeyHash> key_to_slot_;
  std::deque<uint32_t> free_slots_;
  std::deque<uint32_t> reclaim_fifo_;
  mutable std::atomic<uint64_t> dual_corruptions_{0};
};

}  // namespace OssFileSystem

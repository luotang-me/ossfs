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

#include "common/persist_slot_table.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <limits>

#include "common/crc32_lut.h"
#include "common/logger.h"

namespace OssFileSystem {

namespace {
constexpr char kMagic[8] = {'O', 'S', 'S', 'F', 'S', 'P', 'S', '1'};
constexpr uint32_t kFlagActive = 1u << 0;
constexpr uint32_t kFlagDir = 1u << 1;
constexpr uint32_t kFlagHidden = 1u << 2;

// P17 (P0-6): Preallocate physical backing blocks before mmap+memset so a full
// tmpfs/local filesystem returns a clean -ENOSPC error instead of killing the
// daemon with SIGBUS on mmap page faults.
int preallocate_file_blocks(int fd, size_t size, bool keep_size) {
  if (fd < 0 || size == 0) return 0;
  int r = 0;
#ifdef __linux__
  do {
    r = ::fallocate(fd, keep_size ? FALLOC_FL_KEEP_SIZE : 0, 0,
                    static_cast<off_t>(size));
  } while (r < 0 && errno == EINTR);
  if (r == 0) return 0;
  int err = errno;
  if (err == ENOSPC || err == EDQUOT) return -ENOSPC;
  if (err != EOPNOTSUPP && err != ENOSYS && err != EINVAL) {
    return -err;
  }
#endif
  if (!keep_size) {
    int pr = ::posix_fallocate(fd, 0, static_cast<off_t>(size));
    if (pr == 0) return 0;
    if (pr == ENOSPC || pr == EDQUOT) return -ENOSPC;
    if (pr != EOPNOTSUPP && pr != EINVAL && pr != ENOSYS) return -pr;
    // Fallback for filesystems without fallocate: explicitly zero-write blocks.
    static const uint8_t kZeroBuf[65536] = {};
    size_t off = 0;
    while (off < size) {
      size_t step = std::min(sizeof(kZeroBuf), size - off);
      ssize_t wn = ::pwrite(fd, kZeroBuf, step, static_cast<off_t>(off));
      if (wn < 0) {
        if (errno == EINTR) continue;
        return (errno == ENOSPC || errno == EDQUOT) ? -ENOSPC : -errno;
      }
      if (wn == 0) return -ENOSPC;
      off += static_cast<size_t>(wn);
    }
    if (::ftruncate(fd, static_cast<off_t>(size)) != 0) {
      return -errno;
    }
  }
  return 0;
}
}  // namespace

struct MmapPersistSlotTable::Header {
  char magic[8];
  uint32_t format_version;
  uint32_t slot_stride;
  uint64_t slot_count;
  uint64_t next_nodeid_watermark;
  uint64_t generation;
  // P71 (G71-P0-12): Optional backwards-compatible structural CRC32 stored in
  // the first 4 bytes of former `reserved` (0 accepts frozen v1 fixtures;
  // non-zero must match CRC32 over immutable structural fields).
  uint32_t header_crc32;
  uint8_t reserved[kHeaderBytes - 44];
};

namespace {
uint32_t compute_persist_header_crc32(const char magic[8], uint32_t slot_stride,
                                      uint64_t slot_count) {
  uint8_t buf[20];
  std::memcpy(buf, magic, 8);
  std::memcpy(buf + 8, &slot_stride, 4);
  std::memcpy(buf + 12, &slot_count, 8);
  uint32_t c = crc32_lut::crc32_ieee(buf, sizeof(buf));
  return c == 0 ? 1u : c;
}
}  // namespace

struct MmapPersistSlotTable::SlotCopy {
  uint64_t seq;
  uint64_t nodeid;
  uint64_t parent_nodeid;
  uint64_t size;
  int64_t mtime_sec;
  int64_t mtime_nsec;
  uint32_t mode;
  uint32_t flags;
  uint16_t path_len;
  uint16_t etag_len;
  uint32_t crc32;
  char path[384];
  char etag[64];
};

struct MmapPersistSlotTable::SlotPair {
  SlotCopy copies[2];
};

MmapPersistSlotTable::~MmapPersistSlotTable() {
  close();
}

uint32_t MmapPersistSlotTable::compute_crc32(const uint8_t *data, size_t len) {
  return crc32_lut::crc32_ieee(data, len);
}

bool MmapPersistSlotTable::validate_copy(const SlotCopy &c) {
  uint64_t seq = __atomic_load_n(&c.seq, __ATOMIC_ACQUIRE);
  if (seq == 0) return false;
  if (c.path_len >= sizeof(c.path) || c.etag_len >= sizeof(c.etag)) {
    return false;
  }
  uint8_t buf[kSlotCopyBytes];
  std::memcpy(buf, &c, kSlotCopyBytes);
  std::memcpy(buf, &seq, sizeof(uint64_t));
  // Zero out crc32 field before computing checksum.
  const size_t crc_off = offsetof(SlotCopy, crc32);
  std::memset(buf + crc_off, 0, sizeof(uint32_t));
  uint32_t calc = compute_crc32(buf, kSlotCopyBytes);
  return calc == c.crc32;
}

void MmapPersistSlotTable::write_copy(SlotCopy *dst, uint64_t next_seq,
                                      uint32_t flags,
                                      const PersistedNodeRecord &rec) {
  // P33-15 (ByteFuse mmap_persist_store.cc:272-273): Use seq_cst store + fence
  // when invalidating target copy before writing payload bytes so weak-memory
  // architectures (ARM64) can never reorder payload writes ahead of seq = 0!
  __atomic_store_n(&dst->seq, 0ULL, __ATOMIC_SEQ_CST);
  std::atomic_thread_fence(std::memory_order_seq_cst);
  dst->nodeid = rec.nodeid;
  dst->parent_nodeid = rec.parent_nodeid;
  dst->size = rec.size;
  dst->mtime_sec = rec.mtime_sec;
  dst->mtime_nsec = rec.mtime_nsec;
  dst->mode = rec.mode;
  dst->flags = flags;

  const size_t plen = std::min<size_t>(rec.path.size(), sizeof(dst->path) - 1);
  const size_t elen = std::min<size_t>(rec.etag.size(), sizeof(dst->etag) - 1);
  dst->path_len = static_cast<uint16_t>(plen);
  dst->etag_len = static_cast<uint16_t>(elen);
  std::memset(dst->path, 0, sizeof(dst->path));
  std::memset(dst->etag, 0, sizeof(dst->etag));
  if (plen > 0) std::memcpy(dst->path, rec.path.data(), plen);
  if (elen > 0) std::memcpy(dst->etag, rec.etag.data(), elen);

  // Compute CRC32 with seq=next_seq and crc32=0.
  uint8_t buf[kSlotCopyBytes];
  std::memcpy(buf, dst, kSlotCopyBytes);
  std::memcpy(buf, &next_seq, sizeof(uint64_t));
  std::memset(buf + offsetof(SlotCopy, crc32), 0, sizeof(uint32_t));
  dst->crc32 = compute_crc32(buf, kSlotCopyBytes);

  __atomic_thread_fence(__ATOMIC_RELEASE);
  __atomic_store_n(&dst->seq, next_seq, __ATOMIC_RELEASE);
}

MmapPersistSlotTable::Header *MmapPersistSlotTable::header() const {
  return reinterpret_cast<Header *>(base_);
}

MmapPersistSlotTable::SlotPair *MmapPersistSlotTable::slot_at(
    size_t idx) const {
  return reinterpret_cast<SlotPair *>(base_ + kHeaderBytes +
                                      idx * kSlotPairBytes);
}

int MmapPersistSlotTable::open_or_create(const std::string &file_path,
                                         size_t slot_count) {
  static_assert(sizeof(Header) == kHeaderBytes, "Header must be 4096 bytes");
  static_assert(sizeof(SlotCopy) == kSlotCopyBytes, "SlotCopy must be 512 bytes");
  static_assert(sizeof(SlotPair) == kSlotPairBytes, "SlotPair must be 1024 bytes");
  std::lock_guard<std::mutex> lk(mu_);
  if (base_ != nullptr) return -EBUSY;
  if (file_path.empty() || slot_count == 0) return -EINVAL;
  // P29 (P0-14): Guard against size_t multiplication overflow on slot_count.
  if (slot_count >
      (std::numeric_limits<size_t>::max() - kHeaderBytes) / kSlotPairBytes) {
    return -EOVERFLOW;
  }

  size_t slash = file_path.rfind('/');
  if (slash != std::string::npos && slash > 0) {
    std::string pdir = file_path.substr(0, slash);
    ::mkdir(pdir.c_str(), 0700);
  }

  // P29 (P0-14): Use O_NOFOLLOW and verify regular file to block symlink attacks.
  int fd = ::open(file_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW,
                  0600);
  if (fd < 0) return -errno;

  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    int e = (errno != 0) ? -errno : -EINVAL;
    ::close(fd);
    return e;
  }

  // P71 (G71-P0-12): Single-writer flock fence preventing concurrent daemons
  // from racing on the same slot-table file.
  if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
    int e = (errno == EWOULDBLOCK) ? -EAGAIN : -errno;
    ::close(fd);
    return e;
  }

  bool existing_valid = false;
  bool needs_layout_upgrade = false;
  uint32_t prior_version = 0;
  size_t eff_slots = slot_count;
  if (st.st_size > 0) {
    // P71 (G71-P0-12): Fail closed on ANY existing non-empty file with invalid
    // size, magic, header CRC, or newer format_version (never silently wipe!).
    if (static_cast<size_t>(st.st_size) < kHeaderBytes + kSlotPairBytes) {
      (void)::flock(fd, LOCK_UN);
      ::close(fd);
      return -EILSEQ;
    }
    Header tmp{};
    if (::pread(fd, &tmp, sizeof(tmp), 0) != static_cast<ssize_t>(sizeof(tmp))) {
      int e = (errno != 0) ? -errno : -EIO;
      (void)::flock(fd, LOCK_UN);
      ::close(fd);
      return e;
    }
    if (std::memcmp(tmp.magic, kMagic, 8) != 0) {
      (void)::flock(fd, LOCK_UN);
      ::close(fd);
      return -EILSEQ;
    }
    if (tmp.format_version > kFormatVersion) {
      (void)::flock(fd, LOCK_UN);
      ::close(fd);
      return -EPROTONOSUPPORT;
    }
    const uint64_t max_slots_in_file =
        (static_cast<uint64_t>(st.st_size) - kHeaderBytes) / kSlotPairBytes;
    if (tmp.slot_stride != kSlotPairBytes || tmp.slot_count == 0 ||
        tmp.slot_count > max_slots_in_file) {
      (void)::flock(fd, LOCK_UN);
      ::close(fd);
      return -EILSEQ;
    }
    if (tmp.header_crc32 != 0 &&
        tmp.header_crc32 != compute_persist_header_crc32(
                                tmp.magic, tmp.slot_stride, tmp.slot_count)) {
      (void)::flock(fd, LOCK_UN);
      ::close(fd);
      return -EILSEQ;
    }
    if (tmp.format_version == kFormatVersion) {
      existing_valid = true;
      eff_slots = static_cast<size_t>(tmp.slot_count);
    } else {
      // P24 (P1-5): Compatible prior layout or crash-interrupted in-place
      // rewrite (format_version == 0). Preserve valid CRC32 A/B slots and
      // complete crash-safe 4-phase migration instead of wiping with memset(0).
      existing_valid = true;
      needs_layout_upgrade = true;
      prior_version = tmp.format_version;
      eff_slots = static_cast<size_t>(tmp.slot_count);
    }
  }

  const size_t total_bytes = kHeaderBytes + eff_slots * kSlotPairBytes;
  if (!existing_valid) {
    int pa = preallocate_file_blocks(fd, total_bytes, /*keep_size=*/false);
    if (pa < 0) {
      ::close(fd);
      return pa;
    }
    if (::ftruncate(fd, static_cast<off_t>(total_bytes)) != 0) {
      int e = -errno;
      ::close(fd);
      return e;
    }
  } else {
    // Ensure no sparse holes exist on an already-initialized backing file.
    int pa = preallocate_file_blocks(fd, total_bytes, /*keep_size=*/true);
    if (pa < 0 && needs_layout_upgrade) {
      ::close(fd);
      return pa;
    }
  }

  void *mem = ::mmap(nullptr, total_bytes, PROT_READ | PROT_WRITE, MAP_SHARED,
                     fd, 0);
  if (mem == MAP_FAILED) {
    int e = -errno;
    ::close(fd);
    return e;
  }

  fd_ = fd;
  base_ = static_cast<uint8_t *>(mem);
  mapped_bytes_ = total_bytes;
  slot_count_ = eff_slots;
  file_path_ = file_path;
  path_to_slot_.clear();
  free_slots_.clear();
  recovered_.clear();
  torn_copies_skipped_ = 0;

  Header *hdr = header();
  if (!existing_valid) {
    std::memset(base_, 0, total_bytes);
    std::memcpy(hdr->magic, kMagic, 8);
    hdr->format_version = kFormatVersion;
    hdr->slot_stride = kSlotPairBytes;
    hdr->slot_count = eff_slots;
    hdr->header_crc32 = compute_persist_header_crc32(hdr->magic, hdr->slot_stride,
                                                     hdr->slot_count);
    __atomic_store_n(&hdr->next_nodeid_watermark, 2 + kNodeIdReserveBlock,
                     __ATOMIC_RELEASE);
    __atomic_store_n(&hdr->generation, 1ULL, __ATOMIC_RELEASE);
    local_next_nodeid_ = 2;
    local_reserved_limit_ = 2 + kNodeIdReserveBlock;
    free_slots_.reserve(eff_slots);
    for (size_t i = eff_slots; i > 0; --i) {
      free_slots_.push_back(i - 1);
    }
    const auto sync_t0 = std::chrono::steady_clock::now();
    (void)::msync(base_, mapped_bytes_, MS_SYNC);
    (void)::fsync(fd_);
    const uint64_t sync_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - sync_t0)
            .count());
    if (sync_ms >= 100) {
      LOG_WARN("persist_slot_table slow init msync/fsync: `ms (` bytes)",
               sync_ms, mapped_bytes_);
    }
    LOG_INFO("persist_slot_table initialized fresh at ` (slots=`)", file_path_,
             eff_slots);
    return 0;
  }

  if (needs_layout_upgrade) {
    // 4-phase crash-safe in-place upgrade:
    //   1) preallocate already done above
    //   2) publish version=0 + fdatasync
    //   3) mirror winning CRC32-valid A/B copy per slot + fdatasync
    //   4) publish target kFormatVersion + generation++ + fsync
    __atomic_store_n(&hdr->format_version, 0u, __ATOMIC_RELEASE);
    (void)::msync(base_, kHeaderBytes, MS_SYNC);
    (void)::fdatasync(fd_);
    for (size_t i = 0; i < eff_slots; ++i) {
      SlotPair *sp = slot_at(i);
      bool v0 = validate_copy(sp->copies[0]);
      bool v1 = validate_copy(sp->copies[1]);
      // P33-15 (ByteFuse persist_slot_table.cc:134-173): Never copy identical
      // seq into the sibling slot (breaks A/B parity & equal-seq detection).
      // Instead invalidate the losing/corrupt copy by zeroing its seq!
      if (v0 && !v1) {
        __atomic_store_n(&sp->copies[1].seq, 0ULL, __ATOMIC_SEQ_CST);
      } else if (v1 && !v0) {
        __atomic_store_n(&sp->copies[0].seq, 0ULL, __ATOMIC_SEQ_CST);
      } else if (v0 && v1) {
        uint64_t q0 = __atomic_load_n(&sp->copies[0].seq, __ATOMIC_ACQUIRE);
        uint64_t q1 = __atomic_load_n(&sp->copies[1].seq, __ATOMIC_ACQUIRE);
        int loser = (q0 >= q1) ? 1 : 0;
        __atomic_store_n(&sp->copies[loser].seq, 0ULL, __ATOMIC_SEQ_CST);
      }
    }
    (void)::msync(base_, mapped_bytes_, MS_SYNC);
    (void)::fdatasync(fd_);
    hdr->header_crc32 = compute_persist_header_crc32(hdr->magic, hdr->slot_stride,
                                                     hdr->slot_count);
    __atomic_fetch_add(&hdr->generation, 1ULL, __ATOMIC_ACQ_REL);
    __atomic_store_n(&hdr->format_version, kFormatVersion, __ATOMIC_RELEASE);
    (void)::msync(base_, kHeaderBytes, MS_SYNC);
    (void)::fsync(fd_);
    LOG_INFO(
        "persist_slot_table completed crash-safe in-place upgrade at ` "
        "(prior_ver=` -> cur_ver=`, slots=`)",
        file_path_, prior_version, kFormatVersion, eff_slots);
  }

  // Recover all valid A/B dual-copy slots.
  uint64_t max_seen_nodeid = 1;
  uint64_t persisted_wm =
      __atomic_load_n(&hdr->next_nodeid_watermark, __ATOMIC_ACQUIRE);
  for (size_t i = 0; i < eff_slots; ++i) {
    const SlotPair *sp = slot_at(i);
    bool v0 = validate_copy(sp->copies[0]);
    bool v1 = validate_copy(sp->copies[1]);
    if (!v0 && __atomic_load_n(&sp->copies[0].seq, __ATOMIC_ACQUIRE) != 0) {
      torn_copies_skipped_++;
    }
    if (!v1 && __atomic_load_n(&sp->copies[1].seq, __ATOMIC_ACQUIRE) != 0) {
      torn_copies_skipped_++;
    }
    const SlotCopy *best = nullptr;
    if (v0 && v1) {
      best = (__atomic_load_n(&sp->copies[0].seq, __ATOMIC_ACQUIRE) >=
              __atomic_load_n(&sp->copies[1].seq, __ATOMIC_ACQUIRE))
                 ? &sp->copies[0]
                 : &sp->copies[1];
    } else if (v0) {
      best = &sp->copies[0];
    } else if (v1) {
      best = &sp->copies[1];
    }
    if (best && (best->flags & kFlagActive) != 0) {
      PersistedNodeRecord rec;
      rec.nodeid = best->nodeid;
      rec.parent_nodeid = best->parent_nodeid;
      rec.size = best->size;
      rec.mtime_sec = best->mtime_sec;
      rec.mtime_nsec = best->mtime_nsec;
      rec.mode = best->mode;
      rec.is_dir = (best->flags & kFlagDir) != 0;
      rec.is_hidden = (best->flags & kFlagHidden) != 0;
      rec.path.assign(best->path, best->path_len);
      rec.etag.assign(best->etag, best->etag_len);
      if (rec.nodeid > max_seen_nodeid) max_seen_nodeid = rec.nodeid;
      path_to_slot_[rec.path] = i;
      recovered_.push_back(std::move(rec));
    } else {
      free_slots_.push_back(i);
    }
  }

  // Advance monotonic nodeid cursor strictly past BOTH persisted watermark and
  // any recovered nodeid so a SIGKILL can never cause an inode ID collision!
  uint64_t safe_start = std::max<uint64_t>(persisted_wm, max_seen_nodeid + 1);
  if (safe_start < 2) safe_start = 2;
  local_next_nodeid_ = safe_start;
  local_reserved_limit_ = safe_start + kNodeIdReserveBlock;
  __atomic_store_n(&hdr->next_nodeid_watermark, local_reserved_limit_,
                   __ATOMIC_RELEASE);
  __atomic_fetch_add(&hdr->generation, 1ULL, __ATOMIC_ACQ_REL);

  LOG_INFO(
      "persist_slot_table recovered from ` (slots=`, active=`, torn_skipped=`, "
      "next_nodeid=`, watermark=`)",
      file_path_, eff_slots, recovered_.size(), torn_copies_skipped_,
      local_next_nodeid_, local_reserved_limit_);
  return 0;
}

void MmapPersistSlotTable::close() {
  std::lock_guard<std::mutex> lk(mu_);
  if (base_ != nullptr) {
    ::munmap(base_, mapped_bytes_);
    base_ = nullptr;
    mapped_bytes_ = 0;
  }
  if (fd_ >= 0) {
    (void)::flock(fd_, LOCK_UN);
    ::close(fd_);
    fd_ = -1;
  }
  slot_count_ = 0;
  path_to_slot_.clear();
  free_slots_.clear();
}

bool MmapPersistSlotTable::upsert(const PersistedNodeRecord &rec) {
  std::lock_guard<std::mutex> lk(mu_);
  if (base_ == nullptr || rec.path.empty()) return false;

  size_t slot_idx = 0;
  auto it = path_to_slot_.find(rec.path);
  if (it != path_to_slot_.end()) {
    slot_idx = it->second;
  } else {
    if (free_slots_.empty()) return false;
    slot_idx = free_slots_.back();
    free_slots_.pop_back();
    path_to_slot_[rec.path] = slot_idx;
  }

  SlotPair *sp = slot_at(slot_idx);
  const bool v0 = validate_copy(sp->copies[0]);
  const bool v1 = validate_copy(sp->copies[1]);
  uint64_t s0 = v0 ? __atomic_load_n(&sp->copies[0].seq, __ATOMIC_ACQUIRE) : 0;
  uint64_t s1 = v1 ? __atomic_load_n(&sp->copies[1].seq, __ATOMIC_ACQUIRE) : 0;
  constexpr uint64_t kMaxReusableSeq = UINT64_MAX - 1ULL;
  uint64_t cur_max = std::max(s0, s1);
  if (cur_max >= kMaxReusableSeq) return false;
  // P33-15 (ByteFuse persist_slot_table.cc:134-173): Always write to the
  // inactive sibling (`1 - current`), NEVER overwrite the active winner even
  // if parity drifted after a crash/upgrade.
  uint64_t next_seq = cur_max + 1;
  int current_idx = (v0 && (!v1 || s0 >= s1)) ? 0 : (v1 ? 1 : 0);
  int target_idx =
      (v0 || v1) ? (1 - current_idx) : static_cast<int>(next_seq & 1ULL);
  SlotCopy *target = &sp->copies[target_idx];

  uint32_t flags = kFlagActive | (rec.is_dir ? kFlagDir : 0u) |
                   (rec.is_hidden ? kFlagHidden : 0u);
  write_copy(target, next_seq, flags, rec);

  if (rec.nodeid >= local_reserved_limit_) {
    local_next_nodeid_ = rec.nodeid + 1;
    local_reserved_limit_ = local_next_nodeid_ + kNodeIdReserveBlock;
    __atomic_store_n(&header()->next_nodeid_watermark, local_reserved_limit_,
                     __ATOMIC_RELEASE);
  }
  return true;
}

bool MmapPersistSlotTable::remove_by_path(const std::string &path) {
  std::lock_guard<std::mutex> lk(mu_);
  if (base_ == nullptr) return false;
  auto it = path_to_slot_.find(path);
  if (it == path_to_slot_.end()) return false;
  size_t slot_idx = it->second;
  path_to_slot_.erase(it);

  SlotPair *sp = slot_at(slot_idx);
  const bool v0 = validate_copy(sp->copies[0]);
  const bool v1 = validate_copy(sp->copies[1]);
  uint64_t s0 = v0 ? __atomic_load_n(&sp->copies[0].seq, __ATOMIC_ACQUIRE) : 0;
  uint64_t s1 = v1 ? __atomic_load_n(&sp->copies[1].seq, __ATOMIC_ACQUIRE) : 0;
  constexpr uint64_t kMaxReusableSeq = UINT64_MAX - 1ULL;
  uint64_t cur_max = std::max(s0, s1);
  if (cur_max >= kMaxReusableSeq) return false;
  uint64_t next_seq = cur_max + 1;
  int current_idx = (v0 && (!v1 || s0 >= s1)) ? 0 : (v1 ? 1 : 0);
  int target_idx =
      (v0 || v1) ? (1 - current_idx) : static_cast<int>(next_seq & 1ULL);
  PersistedNodeRecord empty_rec;
  write_copy(&sp->copies[target_idx], next_seq, /*flags=*/0, empty_rec);
  free_slots_.push_back(slot_idx);
  return true;
}

uint64_t MmapPersistSlotTable::allocate_nodeid() {
  std::lock_guard<std::mutex> lk(mu_);
  uint64_t id = local_next_nodeid_++;
  if (base_ != nullptr && local_next_nodeid_ >= local_reserved_limit_) {
    local_reserved_limit_ = local_next_nodeid_ + kNodeIdReserveBlock;
    __atomic_store_n(&header()->next_nodeid_watermark, local_reserved_limit_,
                     __ATOMIC_RELEASE);
  }
  return id;
}

uint64_t MmapPersistSlotTable::nodeid_watermark() const {
  std::lock_guard<std::mutex> lk(mu_);
  if (base_ == nullptr) return local_reserved_limit_;
  return __atomic_load_n(&header()->next_nodeid_watermark, __ATOMIC_ACQUIRE);
}

std::vector<PersistedNodeRecord> MmapPersistSlotTable::scan_live_records()
    const {
  std::lock_guard<std::mutex> lk(mu_);
  std::vector<PersistedNodeRecord> out;
  if (base_ == nullptr) return out;
  for (size_t i = 0; i < slot_count_; ++i) {
    const SlotPair *sp = slot_at(i);
    bool v0 = validate_copy(sp->copies[0]);
    bool v1 = validate_copy(sp->copies[1]);
    const SlotCopy *best = nullptr;
    if (v0 && v1) {
      best = (__atomic_load_n(&sp->copies[0].seq, __ATOMIC_ACQUIRE) >=
              __atomic_load_n(&sp->copies[1].seq, __ATOMIC_ACQUIRE))
                 ? &sp->copies[0]
                 : &sp->copies[1];
    } else if (v0) {
      best = &sp->copies[0];
    } else if (v1) {
      best = &sp->copies[1];
    }
    if (best && (best->flags & kFlagActive) != 0) {
      PersistedNodeRecord rec;
      rec.nodeid = best->nodeid;
      rec.parent_nodeid = best->parent_nodeid;
      rec.size = best->size;
      rec.mtime_sec = best->mtime_sec;
      rec.mtime_nsec = best->mtime_nsec;
      rec.mode = best->mode;
      rec.is_dir = (best->flags & kFlagDir) != 0;
      rec.is_hidden = (best->flags & kFlagHidden) != 0;
      rec.path.assign(best->path, best->path_len);
      rec.etag.assign(best->etag, best->etag_len);
      out.push_back(std::move(rec));
    }
  }
  return out;
}

size_t MmapPersistSlotTable::active_slot_count() const {
  std::lock_guard<std::mutex> lk(mu_);
  return path_to_slot_.size();
}

bool MmapPersistSlotTable::corrupt_copy_for_test(const std::string &path,
                                                 int copy_idx) {
  std::lock_guard<std::mutex> lk(mu_);
  if (base_ == nullptr || (copy_idx != 0 && copy_idx != 1)) return false;
  auto it = path_to_slot_.find(path);
  if (it == path_to_slot_.end()) return false;
  SlotPair *sp = slot_at(it->second);
  // Flip payload bits while leaving a non-zero seq -> simulates torn write!
  sp->copies[copy_idx].size ^= 0xDEADBEEFULL;
  if (__atomic_load_n(&sp->copies[copy_idx].seq, __ATOMIC_ACQUIRE) == 0) {
    __atomic_store_n(&sp->copies[copy_idx].seq, 999999ULL, __ATOMIC_RELEASE);
  }
  return true;
}

std::string MmapPersistSlotTable::format_status_json() const {
  std::lock_guard<std::mutex> lk(mu_);
  uint64_t wm = base_ ? __atomic_load_n(&header()->next_nodeid_watermark,
                                        __ATOMIC_ACQUIRE)
                      : 0;
  uint64_t gen =
      base_ ? __atomic_load_n(&header()->generation, __ATOMIC_ACQUIRE) : 0;
  uint32_t fv = base_ ? header()->format_version : kFormatVersion;
  std::string out = "{";
  out += "\"open\":" + std::string(base_ ? "true" : "false");
  out += ",\"format_version\":" + std::to_string(fv);
  out += ",\"capacity\":" + std::to_string(slot_count_);
  out += ",\"active_slots\":" + std::to_string(path_to_slot_.size());
  out += ",\"recovered_slots\":" + std::to_string(recovered_.size());
  out += ",\"torn_copies_skipped\":" + std::to_string(torn_copies_skipped_);
  out += ",\"nodeid_watermark\":" + std::to_string(wm);
  out += ",\"generation\":" + std::to_string(gen);
  out += "}";
  return out;
}

uint32_t MmapPersistSlotTable::format_version() const {
  std::lock_guard<std::mutex> lk(mu_);
  return base_ ? header()->format_version : kFormatVersion;
}

bool MmapPersistSlotTable::rewrite_layout_in_place(
    uint32_t target_format_version, std::string *err_out) {
  std::lock_guard<std::mutex> lk(mu_);
  if (!base_ || fd_ < 0) {
    if (err_out) *err_out = "persist slot table is not open";
    return false;
  }
  if (target_format_version == 0 || target_format_version > kFormatVersion) {
    if (err_out) {
      *err_out = "unsupported target format_version: " +
                 std::to_string(target_format_version);
    }
    return false;
  }
  // P17 (P0-6) + P57 (N-P0-11): Stage the rewritten body in an anonymous mmap
  // buffer BEFORE touching on-disk state, preallocate physical blocks with
  // FALLOC_FL_KEEP_SIZE (anti-SIGBUS), then commit via 2-phase pwrite + sync:
  //   Phase 1: pwrite header format_version=0 + fdatasync (transition barrier)
  //   Body:    pwrite staged cleaned slot array + fdatasync
  //   Phase 2: pwrite header target_format_version + generation++ + fsync
  int pa = preallocate_file_blocks(fd_, mapped_bytes_, /*keep_size=*/true);
  if (pa < 0) {
    if (err_out) *err_out = "preallocate failed before rewrite (-ENOSPC)";
    return false;
  }

  void *staging = ::mmap(nullptr, mapped_bytes_, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (staging == MAP_FAILED) {
    if (err_out) *err_out = "anonymous mmap staging failed before rewrite";
    return false;
  }
  auto unmap_staging = [&]() {
    if (staging != MAP_FAILED && staging != nullptr) {
      (void)::munmap(staging, mapped_bytes_);
      staging = nullptr;
    }
  };
  std::memcpy(staging, base_, mapped_bytes_);

  auto *staged_slots = reinterpret_cast<SlotPair *>(
      static_cast<char *>(staging) + kHeaderBytes);
  for (const auto &[path, idx] : path_to_slot_) {
    (void)path;
    if (idx >= slot_count_) continue;
    SlotPair *sp = &staged_slots[idx];
    bool v0 = validate_copy(sp->copies[0]);
    bool v1 = validate_copy(sp->copies[1]);
    if (!v0 && !v1) continue;
    int winner = (v0 && (!v1 || sp->copies[0].seq >= sp->copies[1].seq)) ? 0 : 1;
    // P41-14: Never duplicate equal `seq` across both A/B halves (violates the
    // equal-seq conflict detector on crash). Zero the loser half cleanly so
    // the winner remains the sole authoritative copy.
    SlotCopy &loser = sp->copies[winner ^ 1];
    std::memset(&loser, 0, sizeof(SlotCopy));
  }

  auto pwrite_all = [&](const void *buf, size_t len, off_t off) -> bool {
    const char *p = static_cast<const char *>(buf);
    size_t done = 0;
    while (done < len) {
      ssize_t wn = ::pwrite(fd_, p + done, len - done, off + static_cast<off_t>(done));
      if (wn < 0) {
        if (errno == EINTR) continue;
        return false;
      }
      if (wn == 0) return false;
      done += static_cast<size_t>(wn);
    }
    return true;
  };

  Header phase1_hdr = *header();
  phase1_hdr.format_version = 0u;
  if (!pwrite_all(&phase1_hdr, sizeof(phase1_hdr), 0) || ::fdatasync(fd_) != 0) {
    unmap_staging();
    if (err_out) *err_out = "phase-1 header pwrite/fdatasync failed";
    return false;
  }

  if (mapped_bytes_ > kHeaderBytes) {
    if (!pwrite_all(static_cast<const char *>(staging) + kHeaderBytes,
                    mapped_bytes_ - kHeaderBytes,
                    static_cast<off_t>(kHeaderBytes)) ||
        ::fdatasync(fd_) != 0) {
      unmap_staging();
      if (err_out) *err_out = "staged slot-table body pwrite/fdatasync failed";
      return false;
    }
  }
  unmap_staging();

  Header phase2_hdr = phase1_hdr;
  phase2_hdr.generation += 1ULL;
  phase2_hdr.format_version = target_format_version;
  phase2_hdr.header_crc32 = compute_persist_header_crc32(
      phase2_hdr.magic, phase2_hdr.slot_stride, phase2_hdr.slot_count);
  if (!pwrite_all(&phase2_hdr, sizeof(phase2_hdr), 0) || ::fsync(fd_) != 0) {
    if (err_out) *err_out = "phase-2 header pwrite/fsync failed";
    return false;
  }
  (void)::msync(base_, mapped_bytes_, MS_SYNC);
  return true;
}

}  // namespace OssFileSystem

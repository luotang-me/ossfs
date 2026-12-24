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
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <deque>
#include <limits>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace OssFileSystem {

// P7-3 (ByteFuse Growable Fixed-VA Dual-Header MmapFlatTable + CrashSafeOpLog):
//   1. Fixed-VA Online Grow: Reserves a large contiguous PROT_NONE virtual
//      address range (default 64 MiB) and maps active pages into it via
//      MAP_SHARED | MAP_FIXED. Growing the backing file via ftruncate +
//      MAP_FIXED extends capacity online while keeping all existing slot
//      pointers 100% stable (zero relocation or copy!).
//   2. Dual 4 KiB CRC32 Headers (Page 0 HeaderA, Page 1 HeaderB): Writes
//      alternate between A and B with CRC32 + release fence + monotonic seq,
//      guaranteeing atomic torn-write-free recovery after SIGKILL.
//   3. Free-Page Reclamation: `reclaim_free_pages()` detects completely free
//      OS-page-aligned spans and invokes madvise(..., MADV_DONTNEED) +
//      best-effort fallocate(FALLOC_FL_PUNCH_HOLE) to return physical RAM.
//   4. CrashSafeOpLog: Append-only CRC32 WAL recording multi-step mutations
//      (kRename / kUnlink / kHardlinkSync) with kPrepare / kCommit records so
//      interrupted compound mutations can be replayed deterministically.

namespace flat_detail {
inline uint32_t crc32_ieee(const void *data, size_t len) {
  const auto *p = static_cast<const uint8_t *>(data);
  uint32_t crc = 0xFFFFFFFFu;
  for (size_t i = 0; i < len; ++i) {
    crc ^= p[i];
    for (int b = 0; b < 8; ++b) {
      crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
  }
  return ~crc;
}
}  // namespace flat_detail

struct alignas(64) FlatTableSlot {
  uint64_t nodeid = 0;
  uint64_t parent_nodeid = 0;
  uint64_t size = 0;
  int64_t mtime_sec = 0;
  uint32_t flags = 0;   // bit 0: occupied, bit 1: is_dir
  uint32_t crc32 = 0;
  char name[208] = {};  // null-terminated short path/name
  static constexpr uint32_t kFlagOccupied = 1u << 0;
  static constexpr uint32_t kFlagIsDir = 1u << 1;

  uint32_t compute_crc() const {
    // Hash everything except crc32 field itself.
    uint32_t c = flat_detail::crc32_ieee(&nodeid, 32 + 4);
    uint32_t c2 = flat_detail::crc32_ieee(name, sizeof(name));
    return c ^ (c2 * 2654435761u);
  }
};
static_assert(sizeof(FlatTableSlot) == 256, "FlatTableSlot must be 256 bytes");

class MmapFlatTable {
 public:
  static constexpr uint64_t kMagic = 0x4F534654424C3733ULL;  // "OSFTBL73"
  static constexpr uint32_t kVersion = 1;
  static constexpr size_t kHeaderSlotBytes = 4096;
  static constexpr size_t kDualHeaderBytes = 2 * kHeaderSlotBytes;  // 8 KiB
  static constexpr size_t kDefaultReserveBytes = 64ULL * 1024 * 1024;

  struct alignas(64) DualHeader {
    uint64_t magic = 0;
    uint32_t version = 0;
    uint32_t reserved = 0;
    uint64_t seq = 0;
    uint64_t slot_capacity = 0;
    uint64_t active_slots = 0;
    uint64_t next_nodeid = 2;
    uint32_t crc32 = 0;
    uint32_t pad = 0;

    uint32_t compute_crc() const {
      return flat_detail::crc32_ieee(this, offsetof(DualHeader, crc32));
    }
  };

  MmapFlatTable() = default;
  ~MmapFlatTable() { close(); }

  MmapFlatTable(const MmapFlatTable &) = delete;
  MmapFlatTable &operator=(const MmapFlatTable &) = delete;

  int open_or_create(const std::string &path, size_t initial_slots = 256,
                     size_t max_reserve_bytes = kDefaultReserveBytes) {
    std::lock_guard<std::mutex> lk(mu_);
    close_locked();

    page_size_ = static_cast<size_t>(::sysconf(_SC_PAGESIZE));
    if (page_size_ < 4096) page_size_ = 4096;
    // Align header area up to OS page size (64 KiB on ARM64 64K kernels!).
    header_region_bytes_ = align_up(kDualHeaderBytes, page_size_);
    if (initial_slots >
        (std::numeric_limits<size_t>::max() - header_region_bytes_ -
         page_size_) /
            sizeof(FlatTableSlot)) {
      return -EOVERFLOW;
    }
    reserve_bytes_ = align_up(
        std::max<size_t>(max_reserve_bytes,
                         header_region_bytes_ + initial_slots * sizeof(FlatTableSlot)),
        page_size_);

    // P29 (P0-14): Open with O_NOFOLLOW and verify regular file.
    fd_ = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd_ < 0) return -errno;
    file_path_ = path;

    struct stat st {};
    if (::fstat(fd_, &st) != 0 || !S_ISREG(st.st_mode)) {
      int err = (errno != 0) ? -errno : -EINVAL;
      close_locked();
      return err;
    }

    size_t min_bytes =
        align_up(header_region_bytes_ +
                     std::max<size_t>(initial_slots, 16) * sizeof(FlatTableSlot),
                 page_size_);
    bool existing = (static_cast<size_t>(st.st_size) >= header_region_bytes_);
    size_t target_bytes =
        existing ? align_up(static_cast<size_t>(st.st_size), page_size_)
                 : min_bytes;
    if (target_bytes > reserve_bytes_) {
      reserve_bytes_ = align_up(target_bytes * 2, page_size_);
    }
    if (static_cast<size_t>(st.st_size) < target_bytes) {
      // P29 (P0-14): Preallocate backing blocks via fallocate() before mmap so
      // full tmpfs/disk fails cleanly with -ENOSPC instead of SIGBUS!
      int pa = preallocate_range_locked(static_cast<size_t>(st.st_size),
                                        target_bytes -
                                            static_cast<size_t>(st.st_size));
      if (pa < 0) {
        close_locked();
        return pa;
      }
      if (::ftruncate(fd_, static_cast<off_t>(target_bytes)) != 0) {
        int err = -errno;
        close_locked();
        return err;
      }
    }

    // Reserve fixed virtual address space with PROT_NONE so future grow() calls
    // map contiguous pages directly at base_ + old_bytes without moving base_.
    void *va = ::mmap(nullptr, reserve_bytes_, PROT_NONE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (va == MAP_FAILED) {
      int err = -errno;
      close_locked();
      return err;
    }
    base_ = static_cast<uint8_t *>(va);

    void *mapped = ::mmap(base_, target_bytes, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_FIXED, fd_, 0);
    if (mapped == MAP_FAILED) {
      int err = -errno;
      close_locked();
      return err;
    }
    committed_bytes_ = target_bytes;
    slot_capacity_ =
        (committed_bytes_ - header_region_bytes_) / sizeof(FlatTableSlot);

    DualHeader hdr_a{}, hdr_b{};
    std::memcpy(&hdr_a, base_, sizeof(DualHeader));
    std::memcpy(&hdr_b, base_ + kHeaderSlotBytes, sizeof(DualHeader));
    bool ok_a = existing && hdr_a.magic == kMagic && hdr_a.version == kVersion &&
                hdr_a.crc32 == hdr_a.compute_crc();
    bool ok_b = existing && hdr_b.magic == kMagic && hdr_b.version == kVersion &&
                hdr_b.crc32 == hdr_b.compute_crc();

    if (ok_a || ok_b) {
      const DualHeader &best =
          (ok_a && (!ok_b || hdr_a.seq >= hdr_b.seq)) ? hdr_a : hdr_b;
      header_seq_ = best.seq;
      next_nodeid_ = std::max<uint64_t>(2, best.next_nodeid);
      if (ok_a != ok_b) torn_header_recoveries_++;
      rebuild_index_locked();
    } else {
      header_seq_ = 0;
      next_nodeid_ = 2;
      active_slots_ = 0;
      rebuild_freelist_fresh_locked();
      persist_dual_header_locked();
    }
    return 0;
  }

  void close() {
    std::lock_guard<std::mutex> lk(mu_);
    close_locked();
  }

  bool is_open() const {
    std::lock_guard<std::mutex> lk(mu_);
    return base_ != nullptr;
  }

  // Returns raw base address (used to assert pointer stability across grow()).
  const void *base_address() const {
    std::lock_guard<std::mutex> lk(mu_);
    return base_;
  }

  // Returns direct stable pointer to slot `idx` (remains valid across grow()!).
  const FlatTableSlot *slot_ptr(size_t idx) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (!base_ || idx >= slot_capacity_) return nullptr;
    return slots_base_locked() + idx;
  }

  // Online pointer-stable growth via ftruncate + MAP_FIXED into reserved VA.
  int grow(size_t min_new_capacity) {
    std::lock_guard<std::mutex> lk(mu_);
    return grow_locked(min_new_capacity);
  }

  // Inserts or updates a node record; automatically calls grow() if full.
  // Returns slot index or negative errno.
  ssize_t upsert(uint64_t nodeid, uint64_t parent_nodeid, uint64_t size,
                 int64_t mtime_sec, bool is_dir, const std::string &name) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!base_) return -EINVAL;

    size_t idx = 0;
    auto it = nodeid_to_slot_.find(nodeid);
    if (it != nodeid_to_slot_.end()) {
      idx = it->second;
    } else {
      if (free_slots_.empty()) {
        int gr = grow_locked(std::max<size_t>(slot_capacity_ * 2, 256));
        if (gr < 0) return gr;
      }
      idx = free_slots_.back();
      free_slots_.pop_back();
      nodeid_to_slot_[nodeid] = idx;
      active_slots_++;
    }

    FlatTableSlot s{};
    s.nodeid = nodeid;
    s.parent_nodeid = parent_nodeid;
    s.size = size;
    s.mtime_sec = mtime_sec;
    s.flags = FlatTableSlot::kFlagOccupied |
              (is_dir ? FlatTableSlot::kFlagIsDir : 0u);
    size_t copy_n = std::min(name.size(), sizeof(s.name) - 1);
    std::memcpy(s.name, name.data(), copy_n);
    s.name[copy_n] = '\0';
    s.crc32 = s.compute_crc();

    FlatTableSlot *dst = slots_base_locked() + idx;
    std::memcpy(dst, &s, sizeof(FlatTableSlot));
    std::atomic_thread_fence(std::memory_order_release);

    if (nodeid >= next_nodeid_) next_nodeid_ = nodeid + 1;
    persist_dual_header_locked();
    return static_cast<ssize_t>(idx);
  }

  bool remove(uint64_t nodeid) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!base_) return false;
    auto it = nodeid_to_slot_.find(nodeid);
    if (it == nodeid_to_slot_.end()) return false;
    size_t idx = it->second;
    FlatTableSlot *dst = slots_base_locked() + idx;
    *dst = FlatTableSlot{};
    std::atomic_thread_fence(std::memory_order_release);
    nodeid_to_slot_.erase(it);
    free_slots_.push_back(idx);
    if (pending_reclaim_set_.insert(idx).second) {
      pending_reclaim_slots_.push_back(idx);
    }
    if (active_slots_ > 0) active_slots_--;
    persist_dual_header_locked();
    return true;
  }

  bool lookup(uint64_t nodeid, FlatTableSlot *out) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (!base_) return false;
    auto it = nodeid_to_slot_.find(nodeid);
    if (it == nodeid_to_slot_.end()) return false;
    const FlatTableSlot *src = slots_base_locked() + it->second;
    if ((src->flags & FlatTableSlot::kFlagOccupied) == 0 ||
        src->crc32 != src->compute_crc()) {
      return false;
    }
    if (out) *out = *src;
    return true;
  }

  static constexpr size_t kUnlimitedReclaimBytes =
      std::numeric_limits<size_t>::max();

  // P29 (P0-14 / P30) + P47-2: Incremental, byte-budgeted free-page
  // reclamation driven by recently freed slot indices (avoiding O(N) full-table
  // scans on hot paths). Syncs the dual header region BEFORE advising empty
  // data page spans via msync(MS_SYNC) + MADV_PAGEOUT + MADV_DONTNEED +
  // posix_fadvise(POSIX_FADV_DONTNEED) without FALLOC_FL_PUNCH_HOLE.
  size_t reclaim_free_pages(size_t max_reclaim_bytes = kUnlimitedReclaimBytes) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!base_ || fd_ < 0 || slot_capacity_ == 0 || max_reclaim_bytes == 0 ||
        pending_reclaim_slots_.empty()) {
      return 0;
    }
    const size_t max_pages =
        (max_reclaim_bytes == kUnlimitedReclaimBytes)
            ? std::numeric_limits<size_t>::max()
            : (max_reclaim_bytes / page_size_);
    if (max_pages == 0) return 0;

    const size_t slot_size = sizeof(FlatTableSlot);
    const size_t data_offset = header_region_bytes_;
    const size_t file_end = data_offset + slot_capacity_ * slot_size;
    const size_t first_full_page = (data_offset + page_size_ - 1) / page_size_;
    const size_t last_full_page = file_end / page_size_;
    if (last_full_page <= first_full_page) {
      pending_reclaim_slots_.clear();
      pending_reclaim_set_.clear();
      return 0;
    }

    FlatTableSlot *slots = slots_base_locked();
    std::unordered_set<size_t> checked_pages;
    std::vector<size_t> free_pages;

    while (!pending_reclaim_slots_.empty() && free_pages.size() < max_pages) {
      const size_t slot = pending_reclaim_slots_.front();
      pending_reclaim_slots_.pop_front();
      pending_reclaim_set_.erase(slot);
      if (slot >= slot_capacity_) continue;

      const size_t slot_begin = data_offset + slot * slot_size;
      const size_t slot_end = slot_begin + slot_size;
      size_t first_page = std::max(slot_begin / page_size_, first_full_page);
      if (first_page >= last_full_page) continue;
      size_t last_page = std::min((slot_end - 1) / page_size_, last_full_page - 1);

      for (size_t p = first_page; p <= last_page; ++p) {
        if (!checked_pages.insert(p).second) continue;
        const size_t page_begin = p * page_size_;
        const size_t page_end = page_begin + page_size_;
        const size_t first_slot = (page_begin - data_offset) / slot_size;
        const size_t last_slot = std::min<size_t>(
            slot_capacity_ - 1, (page_end - 1 - data_offset) / slot_size);
        bool all_free = true;
        for (size_t s = first_slot; s <= last_slot; ++s) {
          if ((slots[s].flags & FlatTableSlot::kFlagOccupied) != 0) {
            all_free = false;
            break;
          }
        }
        if (all_free) {
          free_pages.push_back(p);
          if (free_pages.size() >= max_pages) break;
        }
      }
    }

    if (free_pages.empty()) return 0;

    // P47-2: Persist dual metadata header BEFORE evicting empty data pages so
    // crash recovery stays consistent with dropped resident page spans.
    if (::msync(base_, header_region_bytes_, MS_SYNC) != 0) {
      return 0;
    }

    std::sort(free_pages.begin(), free_pages.end());
    size_t reclaimed_bytes = 0;
    size_t range_begin = 0;
    while (range_begin < free_pages.size()) {
      size_t range_end = range_begin + 1;
      while (range_end < free_pages.size() &&
             free_pages[range_end] == free_pages[range_end - 1] + 1) {
        ++range_end;
      }
      const size_t file_off = free_pages[range_begin] * page_size_;
      const size_t span_bytes = (range_end - range_begin) * page_size_;
      uint8_t *span_addr = base_ + file_off;
      (void)::msync(span_addr, span_bytes, MS_SYNC);
#ifdef MADV_PAGEOUT
      (void)::madvise(span_addr, span_bytes, MADV_PAGEOUT);
#endif
      int mr = ::madvise(span_addr, span_bytes, MADV_DONTNEED);
#ifdef POSIX_FADV_DONTNEED
      int fr = ::posix_fadvise(fd_, static_cast<off_t>(file_off),
                               static_cast<off_t>(span_bytes),
                               POSIX_FADV_DONTNEED);
#else
      int fr = -1;
#endif
      if (mr == 0 || fr == 0) {
        reclaimed_bytes += span_bytes;
      }
      range_begin = range_end;
    }
    total_reclaimed_bytes_ += reclaimed_bytes;
    return reclaimed_bytes;
  }

  size_t pending_reclaim_slots_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return pending_reclaim_slots_.size();
  }
  size_t total_reclaimed_bytes() const {
    std::lock_guard<std::mutex> lk(mu_);
    return total_reclaimed_bytes_;
  }

  // Corrupts header A (page 0) or header B (page 1) for unit-testing dual-header
  // torn-write recovery.
  void corrupt_header_for_test(int which_ab) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!base_) return;
    size_t off = (which_ab == 0) ? 0 : kHeaderSlotBytes;
    base_[off] ^= 0xFF;
    base_[off + 16] ^= 0xAA;
  }

  size_t slot_capacity() const {
    std::lock_guard<std::mutex> lk(mu_);
    return slot_capacity_;
  }
  size_t active_slots() const {
    std::lock_guard<std::mutex> lk(mu_);
    return active_slots_;
  }
  uint64_t grow_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return grow_count_;
  }
  uint64_t torn_header_recoveries() const {
    std::lock_guard<std::mutex> lk(mu_);
    return torn_header_recoveries_;
  }
  size_t page_size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return page_size_;
  }

 private:
  static size_t align_up(size_t v, size_t a) {
    return (v + a - 1) & ~(a - 1);
  }

  FlatTableSlot *slots_base_locked() const {
    return reinterpret_cast<FlatTableSlot *>(base_ + header_region_bytes_);
  }

  void persist_dual_header_locked() {
    header_seq_++;
    DualHeader h{};
    h.magic = kMagic;
    h.version = kVersion;
    h.seq = header_seq_;
    h.slot_capacity = slot_capacity_;
    h.active_slots = active_slots_;
    h.next_nodeid = next_nodeid_;
    h.crc32 = h.compute_crc();
    size_t off = (header_seq_ & 1u) ? kHeaderSlotBytes : 0u;
    std::memcpy(base_ + off, &h, sizeof(DualHeader));
    std::atomic_thread_fence(std::memory_order_release);
  }

  void rebuild_freelist_fresh_locked() {
    nodeid_to_slot_.clear();
    free_slots_.clear();
    pending_reclaim_slots_.clear();
    pending_reclaim_set_.clear();
    free_slots_.reserve(slot_capacity_);
    for (size_t i = slot_capacity_; i > 0; --i) {
      free_slots_.push_back(i - 1);
    }
  }

  void rebuild_index_locked() {
    nodeid_to_slot_.clear();
    free_slots_.clear();
    pending_reclaim_slots_.clear();
    pending_reclaim_set_.clear();
    active_slots_ = 0;
    const FlatTableSlot *slots = slots_base_locked();
    for (size_t i = 0; i < slot_capacity_; ++i) {
      const FlatTableSlot &s = slots[i];
      if ((s.flags & FlatTableSlot::kFlagOccupied) != 0 &&
          s.crc32 == s.compute_crc() && s.nodeid > 0) {
        nodeid_to_slot_[s.nodeid] = i;
        active_slots_++;
        if (s.nodeid >= next_nodeid_) next_nodeid_ = s.nodeid + 1;
      } else {
        free_slots_.push_back(i);
      }
    }
  }

  int preallocate_range_locked(size_t offset, size_t len) {
    if (fd_ < 0 || len == 0) return 0;
#ifdef __linux__
    int r = 0;
    do {
      r = ::fallocate(fd_, 0, static_cast<off_t>(offset),
                      static_cast<off_t>(len));
    } while (r < 0 && errno == EINTR);
    if (r == 0) return 0;
    int err = errno;
    if (err == ENOSPC || err == EDQUOT) return -ENOSPC;
    if (err != EOPNOTSUPP && err != ENOSYS && err != EINVAL) return -err;
#endif
    int pr = ::posix_fallocate(fd_, static_cast<off_t>(offset),
                               static_cast<off_t>(len));
    if (pr == 0) return 0;
    if (pr == ENOSPC || pr == EDQUOT) return -ENOSPC;
    if (pr != EOPNOTSUPP && pr != EINVAL && pr != ENOSYS) return -pr;
    static const uint8_t kZeroBuf[65536] = {};
    size_t pos = offset;
    const size_t end = offset + len;
    while (pos < end) {
      size_t step = std::min(sizeof(kZeroBuf), end - pos);
      ssize_t wn = ::pwrite(fd_, kZeroBuf, step, static_cast<off_t>(pos));
      if (wn < 0) {
        if (errno == EINTR) continue;
        return (errno == ENOSPC || errno == EDQUOT) ? -ENOSPC : -errno;
      }
      if (wn == 0) return -ENOSPC;
      pos += static_cast<size_t>(wn);
    }
    return 0;
  }

  int grow_locked(size_t min_new_capacity) {
    if (!base_ || fd_ < 0) return -EINVAL;
    if (min_new_capacity <= slot_capacity_) return 0;
    if (min_new_capacity >
        (std::numeric_limits<size_t>::max() - header_region_bytes_ -
         page_size_) /
            sizeof(FlatTableSlot)) {
      return -EOVERFLOW;
    }
    size_t new_bytes = align_up(
        header_region_bytes_ + min_new_capacity * sizeof(FlatTableSlot),
        page_size_);
    if (new_bytes > reserve_bytes_) return -ENOSPC;
    int pa = preallocate_range_locked(committed_bytes_,
                                      new_bytes - committed_bytes_);
    if (pa < 0) return pa;
    if (::ftruncate(fd_, static_cast<off_t>(new_bytes)) != 0) {
      return -errno;
    }
    size_t delta = new_bytes - committed_bytes_;
    void *mapped = ::mmap(base_ + committed_bytes_, delta,
                          PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd_,
                          static_cast<off_t>(committed_bytes_));
    if (mapped == MAP_FAILED) return -errno;
    size_t old_cap = slot_capacity_;
    committed_bytes_ = new_bytes;
    slot_capacity_ =
        (committed_bytes_ - header_region_bytes_) / sizeof(FlatTableSlot);
    for (size_t i = slot_capacity_; i > old_cap; --i) {
      free_slots_.push_back(i - 1);
    }
    grow_count_++;
    persist_dual_header_locked();
    return 0;
  }

  void close_locked() {
    if (base_) {
      ::munmap(base_, reserve_bytes_);
      base_ = nullptr;
    }
    if (fd_ >= 0) {
      ::close(fd_);
      fd_ = -1;
    }
    committed_bytes_ = 0;
    slot_capacity_ = 0;
    active_slots_ = 0;
    nodeid_to_slot_.clear();
    free_slots_.clear();
    pending_reclaim_slots_.clear();
    pending_reclaim_set_.clear();
  }

  mutable std::mutex mu_;
  std::string file_path_;
  int fd_ = -1;
  uint8_t *base_ = nullptr;
  size_t page_size_ = 4096;
  size_t header_region_bytes_ = 8192;
  size_t reserve_bytes_ = 0;
  size_t committed_bytes_ = 0;
  size_t slot_capacity_ = 0;
  size_t active_slots_ = 0;
  uint64_t header_seq_ = 0;
  uint64_t next_nodeid_ = 2;
  uint64_t grow_count_ = 0;
  uint64_t torn_header_recoveries_ = 0;
  size_t total_reclaimed_bytes_ = 0;
  std::unordered_map<uint64_t, size_t> nodeid_to_slot_;
  std::vector<size_t> free_slots_;
  std::deque<size_t> pending_reclaim_slots_;
  std::unordered_set<size_t> pending_reclaim_set_;
};

// Transactional Multi-Op Crash-Safe WAL (`CrashSafeOpLog`):
// Ensures multi-step mutations (Rename, Unlink, HardlinkSync) survive SIGKILL
// by writing CRC32-protected kPrepare + kCommit records and returning all
// prepared-but-uncommitted transactions on startup recovery.
class CrashSafeOpLog {
 public:
  enum class OpKind : uint8_t {
    kRename = 1,
    kUnlink = 2,
    kHardlinkSync = 3,
  };
  enum class RecordStage : uint8_t {
    kPrepare = 1,
    kCommit = 2,
  };

  struct PendingOp {
    uint64_t tx_id = 0;
    OpKind kind = OpKind::kRename;
    std::string src_path;
    std::string dst_path;
  };

  ~CrashSafeOpLog() { close(); }

  int open(const std::string &path) {
    std::lock_guard<std::mutex> lk(mu_);
    close_locked();
    fd_ = ::open(path.c_str(), O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd_ < 0) return -errno;
    path_ = path;
    // Scan existing records to advance next_tx_id_.
    auto pending = scan_locked(&next_tx_id_);
    (void)pending;
    return 0;
  }

  void close() {
    std::lock_guard<std::mutex> lk(mu_);
    close_locked();
  }

  uint64_t begin_op(OpKind kind, const std::string &src_path,
                    const std::string &dst_path = "") {
    std::lock_guard<std::mutex> lk(mu_);
    if (fd_ < 0) return 0;
    uint64_t tx = ++next_tx_id_;
    if (!append_record_locked(tx, kind, RecordStage::kPrepare, src_path,
                              dst_path)) {
      return 0;
    }
    return tx;
  }

  bool commit_op(uint64_t tx_id) {
    std::lock_guard<std::mutex> lk(mu_);
    if (fd_ < 0 || tx_id == 0) return false;
    return append_record_locked(tx_id, OpKind::kRename, RecordStage::kCommit,
                                "", "");
  }

  // Returns all kPrepare transactions that have no matching kCommit record.
  // Torn trailing records (CRC mismatch) are safely ignored.
  std::vector<PendingOp> recover_uncommitted() {
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t max_tx = next_tx_id_;
    auto out = scan_locked(&max_tx);
    if (max_tx > next_tx_id_) next_tx_id_ = max_tx;
    return out;
  }

  // Truncates log after all pending operations have been replayed & committed.
  int compact() {
    std::lock_guard<std::mutex> lk(mu_);
    if (fd_ < 0) return -EINVAL;
    if (::ftruncate(fd_, 0) != 0) return -errno;
    return 0;
  }

 private:
  struct RecordHdr {
    uint32_t magic = 0x4F504C47u;  // "OPLG"
    uint32_t crc32 = 0;
    uint64_t tx_id = 0;
    uint8_t kind = 0;
    uint8_t stage = 0;
    uint16_t src_len = 0;
    uint16_t dst_len = 0;
    uint16_t pad = 0;
  };

  bool append_record_locked(uint64_t tx_id, OpKind kind, RecordStage stage,
                            const std::string &src, const std::string &dst) {
    if (src.size() > 65535 || dst.size() > 65535) return false;
    RecordHdr hdr{};
    hdr.tx_id = tx_id;
    hdr.kind = static_cast<uint8_t>(kind);
    hdr.stage = static_cast<uint8_t>(stage);
    hdr.src_len = static_cast<uint16_t>(src.size());
    hdr.dst_len = static_cast<uint16_t>(dst.size());
    std::vector<uint8_t> buf(sizeof(RecordHdr) + src.size() + dst.size());
    std::memcpy(buf.data(), &hdr, sizeof(RecordHdr));
    if (!src.empty()) {
      std::memcpy(buf.data() + sizeof(RecordHdr), src.data(), src.size());
    }
    if (!dst.empty()) {
      std::memcpy(buf.data() + sizeof(RecordHdr) + src.size(), dst.data(),
                  dst.size());
    }
    uint32_t crc = flat_detail::crc32_ieee(
        buf.data() + offsetof(RecordHdr, tx_id),
        buf.size() - offsetof(RecordHdr, tx_id));
    std::memcpy(buf.data() + offsetof(RecordHdr, crc32), &crc, sizeof(crc));
    ssize_t wn = ::write(fd_, buf.data(), buf.size());
    return wn == static_cast<ssize_t>(buf.size());
  }

  std::vector<PendingOp> scan_locked(uint64_t *max_tx_out) {
    std::vector<PendingOp> result;
    if (fd_ < 0) return result;
    struct stat st {};
    if (::fstat(fd_, &st) != 0 || st.st_size <= 0) return result;
    std::vector<uint8_t> raw(static_cast<size_t>(st.st_size));
    ssize_t rn = ::pread(fd_, raw.data(), raw.size(), 0);
    if (rn <= 0) return result;
    raw.resize(static_cast<size_t>(rn));

    std::unordered_map<uint64_t, PendingOp> prepared;
    std::vector<uint64_t> order;
    size_t pos = 0;
    while (pos + sizeof(RecordHdr) <= raw.size()) {
      RecordHdr hdr{};
      std::memcpy(&hdr, raw.data() + pos, sizeof(RecordHdr));
      if (hdr.magic != 0x4F504C47u) break;
      size_t rec_len = sizeof(RecordHdr) + hdr.src_len + hdr.dst_len;
      if (pos + rec_len > raw.size()) break;  // torn trailing record
      uint32_t expected_crc = flat_detail::crc32_ieee(
          raw.data() + pos + offsetof(RecordHdr, tx_id),
          rec_len - offsetof(RecordHdr, tx_id));
      if (expected_crc != hdr.crc32) break;  // torn write
      if (max_tx_out && hdr.tx_id > *max_tx_out) *max_tx_out = hdr.tx_id;
      if (hdr.stage == static_cast<uint8_t>(RecordStage::kPrepare)) {
        PendingOp op;
        op.tx_id = hdr.tx_id;
        op.kind = static_cast<OpKind>(hdr.kind);
        op.src_path.assign(
            reinterpret_cast<const char *>(raw.data() + pos + sizeof(RecordHdr)),
            hdr.src_len);
        op.dst_path.assign(
            reinterpret_cast<const char *>(raw.data() + pos + sizeof(RecordHdr) +
                                           hdr.src_len),
            hdr.dst_len);
        prepared[hdr.tx_id] = std::move(op);
        order.push_back(hdr.tx_id);
      } else if (hdr.stage == static_cast<uint8_t>(RecordStage::kCommit)) {
        prepared.erase(hdr.tx_id);
      }
      pos += rec_len;
    }
    for (uint64_t tx : order) {
      auto it = prepared.find(tx);
      if (it != prepared.end()) {
        result.push_back(std::move(it->second));
        prepared.erase(it);
      }
    }
    return result;
  }

  void close_locked() {
    if (fd_ >= 0) {
      ::close(fd_);
      fd_ = -1;
    }
  }

  mutable std::mutex mu_;
  std::string path_;
  int fd_ = -1;
  uint64_t next_tx_id_ = 0;
};

}  // namespace OssFileSystem

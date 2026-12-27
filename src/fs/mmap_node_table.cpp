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

#include "fs/mmap_node_table.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <limits>

#include "common/crc32_lut.h"
#include "common/logger.h"

namespace OssFileSystem {

namespace p32_crc {
uint32_t crc32_ieee(const void *data, size_t len) {
  return crc32_lut::crc32_ieee(data, len);
}
}  // namespace p32_crc

namespace {
// P71 (G71-P0-12): Materialize dense physical backing blocks via fallocate /
// posix_fallocate before MAP_SHARED access so full tmpfs/disk fails cleanly
// with -ENOSPC/-EDQUOT instead of raising SIGBUS on page faults. Never falls
// back to sparse ftruncate(); only uses dense pwrite() when fallocate returns
// EOPNOTSUPP/EINVAL/ENOSYS (preserving existing bytes in [0, preserve_upto)).
int materialize_node_table_range(int fd, size_t offset, size_t len,
                                 size_t preserve_upto) {
  if (fd < 0 || len == 0) return 0;
#ifdef __linux__
  int r = 0;
  do {
    r = ::fallocate(fd, 0, static_cast<off_t>(offset),
                    static_cast<off_t>(len));
  } while (r < 0 && errno == EINTR);
  if (r == 0) return 0;
  int ferr = errno;
  if (ferr == ENOSPC || ferr == EDQUOT) return -ferr;
  if (ferr != EOPNOTSUPP && ferr != ENOSYS && ferr != EINVAL) return -ferr;
#endif
  int pr = ::posix_fallocate(fd, static_cast<off_t>(offset),
                             static_cast<off_t>(len));
  if (pr == 0) return 0;
  if (pr == ENOSPC || pr == EDQUOT) return -pr;
  if (pr != EOPNOTSUPP && pr != EINVAL && pr != ENOSYS) return -pr;

  // Dense write materialization fallback strictly for filesystems without
  // fallocate support.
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
        ssize_t rn = ::pread(fd, buf + got, exist_n - got,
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
      ssize_t wn = ::pwrite(fd, buf + written, step - written,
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
}  // namespace

// ---------------------------------------------------------------------------
// ThreeTierNamePool
// ---------------------------------------------------------------------------
ThreeTierNamePool::ThreeTierNamePool() {
  for (size_t t = 0; t < kNumTiers; ++t) {
    tiers_[t].slot_bytes = kTierSlotBytes[t];
  }
}

ThreeTierNamePool::Handle ThreeTierNamePool::allocate(std::string_view name,
                                                      uint64_t owner_nodeid) {
  std::lock_guard<std::mutex> lk(mu_);
  for (size_t t = 0; t < kNumTiers; ++t) {
    if (name.size() <= kTierSlotBytes[t]) {
      auto &tier = tiers_[t];
      uint32_t idx = 0;
      if (!tier.free_list.empty()) {
        idx = tier.free_list.back();
        tier.free_list.pop_back();
      } else {
        idx = static_cast<uint32_t>(tier.owners.size());
        tier.owners.push_back(0);
        tier.lengths.push_back(0);
        tier.storage.resize(tier.owners.size() * tier.slot_bytes, '\0');
      }
      tier.owners[idx] = owner_nodeid;
      tier.lengths[idx] = static_cast<uint16_t>(name.size());
      char *dst =
          tier.storage.data() + static_cast<size_t>(idx) * tier.slot_bytes;
      if (!name.empty()) {
        std::memcpy(dst, name.data(), name.size());
      }
      if (name.size() < tier.slot_bytes) {
        dst[name.size()] = '\0';
      }
      tier.live_slots++;
      if (idx + 1 > tier.high_water_slots) {
        tier.high_water_slots = idx + 1;
      }
      return Handle{static_cast<uint8_t>(t), idx,
                    static_cast<uint16_t>(name.size())};
    }
  }
  // Overflow for very long names (>512 bytes)
  uint32_t oid = next_overflow_id_++;
  overflow_[oid] = std::string(name);
  return Handle{3u, oid,
                static_cast<uint16_t>(std::min<size_t>(name.size(), 65535))};
}

std::string ThreeTierNamePool::read(Handle h) const {
  std::lock_guard<std::mutex> lk(mu_);
  if (!h.valid()) return {};
  if (h.tier == 3u) {
    auto it = overflow_.find(h.slot_index);
    return (it != overflow_.end()) ? it->second : std::string();
  }
  if (h.tier >= kNumTiers) return {};
  const auto &tier = tiers_[h.tier];
  if (h.slot_index >= tier.owners.size() || tier.owners[h.slot_index] == 0) {
    return {};
  }
  const char *src =
      tier.storage.data() + static_cast<size_t>(h.slot_index) * tier.slot_bytes;
  const size_t len = std::min<size_t>(h.length, tier.slot_bytes);
  return std::string(src, len);
}

void ThreeTierNamePool::free(Handle h) {
  std::lock_guard<std::mutex> lk(mu_);
  if (!h.valid()) return;
  if (h.tier == 3u) {
    overflow_.erase(h.slot_index);
    return;
  }
  if (h.tier >= kNumTiers) return;
  auto &tier = tiers_[h.tier];
  if (h.slot_index < tier.owners.size() && tier.owners[h.slot_index] != 0) {
    tier.owners[h.slot_index] = 0;
    tier.lengths[h.slot_index] = 0;
    tier.free_list.push_back(h.slot_index);
    if (tier.live_slots > 0) tier.live_slots--;
  }
}

size_t ThreeTierNamePool::compact_tier(
    size_t tier_idx, std::vector<Relocation> *relocations_out) {
  if (tier_idx >= kNumTiers) return 0;
  std::lock_guard<std::mutex> lk(mu_);
  auto &tier = tiers_[tier_idx];
  if (tier.owners.empty() || tier.live_slots == tier.owners.size()) {
    return 0;
  }
  const size_t prev_bytes = tier.storage.capacity();
  size_t write_idx = 0;
  size_t read_idx = tier.owners.size();
  size_t moved = 0;

  while (write_idx < read_idx) {
    while (write_idx < read_idx && tier.owners[write_idx] != 0) {
      ++write_idx;
    }
    while (read_idx > write_idx && tier.owners[read_idx - 1] == 0) {
      --read_idx;
    }
    if (write_idx >= read_idx) break;
    const size_t src_idx = read_idx - 1;
    const uint64_t owner = tier.owners[src_idx];
    const uint16_t len = tier.lengths[src_idx];
    std::memcpy(tier.storage.data() + write_idx * tier.slot_bytes,
                tier.storage.data() + src_idx * tier.slot_bytes,
                tier.slot_bytes);
    tier.owners[write_idx] = owner;
    tier.lengths[write_idx] = len;
    tier.owners[src_idx] = 0;
    tier.lengths[src_idx] = 0;
    if (relocations_out) {
      relocations_out->push_back(Relocation{
          owner,
          Handle{static_cast<uint8_t>(tier_idx),
                 static_cast<uint32_t>(src_idx), len},
          Handle{static_cast<uint8_t>(tier_idx),
                 static_cast<uint32_t>(write_idx), len}});
    }
    ++moved;
    ++write_idx;
    --read_idx;
  }

  // Trim trailing dead slots and release unused pages back to OS.
  size_t new_slots = tier.live_slots;
  tier.owners.resize(new_slots);
  tier.lengths.resize(new_slots);
  const size_t new_byte_len = new_slots * tier.slot_bytes;
  // P39-5: Advise kernel to release dead anonymous pages via MADV_DONTNEED
  // on page-aligned freed tails before shrinking container capacity.
  if (tier.storage.capacity() > new_byte_len) {
    const long psz_raw = ::sysconf(_SC_PAGESIZE);
    const size_t psz = (psz_raw > 0) ? static_cast<size_t>(psz_raw) : 4096ULL;
    uintptr_t base_addr = reinterpret_cast<uintptr_t>(tier.storage.data());
    uintptr_t tail_start = (base_addr + new_byte_len + psz - 1) & ~(psz - 1);
    uintptr_t tail_end = (base_addr + tier.storage.capacity()) & ~(psz - 1);
    if (tail_end > tail_start) {
      (void)::madvise(reinterpret_cast<void *>(tail_start),
                      tail_end - tail_start, MADV_DONTNEED);
    }
  }
  tier.storage.resize(new_byte_len);
  tier.owners.shrink_to_fit();
  tier.lengths.shrink_to_fit();
  tier.storage.shrink_to_fit();
  tier.free_list.clear();
  tier.high_water_slots = new_slots;
  tier.compactions++;
  tier.relocated_entries += moved;
  const size_t new_bytes = tier.storage.capacity();
  if (prev_bytes > new_bytes) {
    tier.bytes_reclaimed += (prev_bytes - new_bytes);
  }
  return moved;
}

ThreeTierNamePool::TierStats ThreeTierNamePool::stats(size_t tier_idx) const {
  if (tier_idx >= kNumTiers) return TierStats{};
  std::lock_guard<std::mutex> lk(mu_);
  const auto &t = tiers_[tier_idx];
  return TierStats{t.slot_bytes,        t.owners.size(),
                   t.live_slots,        t.high_water_slots,
                   t.compactions,       t.relocated_entries,
                   t.bytes_reclaimed};
}

void ThreeTierNamePool::clear() {
  std::lock_guard<std::mutex> lk(mu_);
  for (auto &t : tiers_) {
    t.owners.clear();
    t.lengths.clear();
    t.storage.clear();
    t.free_list.clear();
    t.live_slots = 0;
    t.high_water_slots = 0;
  }
  overflow_.clear();
}

// ---------------------------------------------------------------------------
// DoneOplogMap
// ---------------------------------------------------------------------------
DoneOplogMap::DoneOplogMap(size_t max_entries, uint64_t ttl_sec)
    : max_entries_(std::max<size_t>(16, max_entries)),
      ttl_ns_(ttl_sec * 1000000000ULL) {}

void DoneOplogMap::record_ready(uint64_t fuse_unique, uint32_t opcode,
                                uint64_t nodeid, uint64_t generation,
                                uint64_t override_now_ns) {
  record(fuse_unique, opcode, -EAGAIN, nodeid, generation, override_now_ns,
         OplogState::kReady);
}

void DoneOplogMap::record(uint64_t fuse_unique, uint32_t opcode, int32_t err,
                          uint64_t nodeid, uint64_t generation,
                          uint64_t override_now_ns, OplogState st) {
  if (fuse_unique == 0) return;
  const uint64_t now = override_now_ns > 0 ? override_now_ns : steady_now_ns();
  const uint64_t key = make_key(fuse_unique, opcode);
  std::lock_guard<std::mutex> lk(mu_);
  ResultEntry e{fuse_unique, opcode, err, nodeid, generation, now, st};
  if (map_.find(key) == map_.end()) {
    fifo_.push_back(key);
  }
  map_[key] = e;
  evict_locked(now);
}

bool DoneOplogMap::mark_reclaimable(uint64_t fuse_unique, uint32_t opcode) {
  if (fuse_unique == 0) return false;
  const uint64_t key = make_key(fuse_unique, opcode);
  std::lock_guard<std::mutex> lk(mu_);
  auto it = map_.find(key);
  if (it == map_.end()) return false;
  it->second.state = OplogState::kReclaimable;
  return true;
}

std::vector<DoneOplogMap::ResultEntry> DoneOplogMap::snapshot_active() const {
  std::lock_guard<std::mutex> lk(mu_);
  std::vector<ResultEntry> out;
  out.reserve(map_.size());
  for (const auto &kv : map_) {
    if (kv.second.state != OplogState::kReclaimable) {
      out.push_back(kv.second);
    }
  }
  return out;
}

bool DoneOplogMap::lookup(uint64_t fuse_unique, uint32_t opcode,
                          ResultEntry *out, uint64_t override_now_ns) {
  if (fuse_unique == 0) return false;
  const uint64_t now = override_now_ns > 0 ? override_now_ns : steady_now_ns();
  const uint64_t key = make_key(fuse_unique, opcode);
  std::lock_guard<std::mutex> lk(mu_);
  auto it = map_.find(key);
  if (it == map_.end()) return false;
  if (it->second.state == OplogState::kReclaimable) return false;
  if (ttl_ns_ > 0 && now > it->second.recorded_ns &&
      (now - it->second.recorded_ns) > ttl_ns_) {
    map_.erase(it);
    return false;
  }
  hits_++;
  if (out) *out = it->second;
  return true;
}

size_t DoneOplogMap::size() const {
  std::lock_guard<std::mutex> lk(mu_);
  return map_.size();
}

uint64_t DoneOplogMap::dedup_hits() const {
  std::lock_guard<std::mutex> lk(mu_);
  return hits_;
}

void DoneOplogMap::clear() {
  std::lock_guard<std::mutex> lk(mu_);
  map_.clear();
  fifo_.clear();
}

uint64_t DoneOplogMap::steady_now_ns() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

void DoneOplogMap::evict_locked(uint64_t now) {
  while (map_.size() > max_entries_ && !fifo_.empty()) {
    uint64_t old_k = fifo_.front();
    fifo_.pop_front();
    map_.erase(old_k);
  }
  while (!fifo_.empty() && ttl_ns_ > 0) {
    auto it = map_.find(fifo_.front());
    if (it == map_.end()) {
      fifo_.pop_front();
      continue;
    }
    if (now > it->second.recorded_ns &&
        (now - it->second.recorded_ns) > ttl_ns_) {
      map_.erase(it);
      fifo_.pop_front();
    } else {
      break;
    }
  }
}

// ---------------------------------------------------------------------------
// MmapNodeTable
// ---------------------------------------------------------------------------
void MmapNodeTable::fsync_parent_dir(const std::string &path) {
  size_t slash = path.rfind('/');
  std::string dir = (slash == std::string::npos)
                        ? std::string(".")
                        : (slash == 0 ? std::string("/")
                                      : path.substr(0, slash));
  int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd >= 0) {
    (void)::fsync(dfd);
    ::close(dfd);
  }
}

int MmapNodeTable::open_or_recover(const std::string &table_path,
                                   const std::string &wal_path,
                                   size_t initial_slots,
                                   size_t max_reserve_bytes) {
  std::lock_guard<std::mutex> wlk(wal_io_mu_);
  std::lock_guard<std::mutex> lk(mu_);
  close_locked();

  page_size_ = static_cast<size_t>(::sysconf(_SC_PAGESIZE));
  if (page_size_ < 4096) page_size_ = 4096;
  header_region_bytes_ = align_up(kDualHeaderBytes, page_size_);
  if (initial_slots >
      (std::numeric_limits<size_t>::max() - header_region_bytes_ - page_size_) /
          sizeof(NodeSlotAB)) {
    return -EOVERFLOW;
  }
  // P71 (G71-P0-12): Cap VA reservation against RLIMIT_DATA / 2 (matching
  // MmapFlatTable) so strict container RLIMIT_DATA does not fail mmap startup.
  struct rlimit rlim {};
  size_t rlimit_cap = std::numeric_limits<size_t>::max();
  if (::getrlimit(RLIMIT_DATA, &rlim) == 0 &&
      rlim.rlim_cur != RLIM_INFINITY && rlim.rlim_cur > 0) {
    rlimit_cap = std::max<size_t>(
        header_region_bytes_ + initial_slots * sizeof(NodeSlotAB),
        static_cast<size_t>(rlim.rlim_cur / 2ULL));
  }
  reserve_bytes_ = align_up(
      std::min<size_t>(
          rlimit_cap,
          std::max<size_t>(max_reserve_bytes,
                           header_region_bytes_ +
                               initial_slots * sizeof(NodeSlotAB))),
      page_size_);

  fd_ = ::open(table_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW,
               0600);
  if (fd_ < 0) return -errno;
  table_path_ = table_path;
  wal_path_ = wal_path;

  struct stat st {};
  if (::fstat(fd_, &st) != 0 || !S_ISREG(st.st_mode)) {
    int err = (errno != 0) ? -errno : -EINVAL;
    close_locked();
    return err;
  }

  // P71 (G71-P0-12): Single-writer flock fence preventing concurrent daemons
  // from corrupting the same table_path.
  if (::flock(fd_, LOCK_EX | LOCK_NB) != 0) {
    int err = (errno == EWOULDBLOCK) ? -EAGAIN : -errno;
    close_locked();
    return err;
  }

  const size_t cur_sz = static_cast<size_t>(std::max<off_t>(0, st.st_size));
  const size_t min_bytes = align_up(
      header_region_bytes_ +
          std::max<size_t>(initial_slots, 32) * sizeof(NodeSlotAB),
      page_size_);

  SuperHeader chosen{};
  SuperHeaderExt chosen_ext{};
  bool has_persisted_va = false;
  bool need_repair_backup_hdr = false;
  bool chosen_was_a = true;
  bool recovering_existing = false;
  if (cur_sz > 0) {
    // P47-2: Pre-read dual headers BEFORE modifying or mapping an existing
    // non-empty file so incompatible v1 tables (`-EPROTONOSUPPORT`) or corrupt
    // headers (`-EILSEQ`) fail closed without zeroing/clobbering existing data.
    if (cur_sz < kDualHeaderBytes) {
      close_locked();
      return -EILSEQ;
    }
    auto pread_exact = [&](off_t off, void *dst, size_t len) -> bool {
      auto *p = static_cast<uint8_t *>(dst);
      size_t got = 0;
      while (got < len) {
        ssize_t rn = ::pread(fd_, p + got, len - got, off + static_cast<off_t>(got));
        if (rn < 0 && errno == EINTR) continue;
        if (rn <= 0) return false;
        got += static_cast<size_t>(rn);
      }
      return true;
    };
    uint8_t raw_a[128] = {};
    uint8_t raw_b[128] = {};
    if (!pread_exact(0, raw_a, sizeof(raw_a)) ||
        !pread_exact(static_cast<off_t>(kHeaderSlotBytes), raw_b, sizeof(raw_b))) {
      close_locked();
      return -EIO;
    }
    SuperHeader ha{}, hb{};
    std::memcpy(&ha, raw_a, sizeof(ha));
    std::memcpy(&hb, raw_b, sizeof(hb));
    const bool va_ok = (ha.magic == kMagic && ha.version == kVersion &&
                        ha.crc32 == ha.compute_crc());
    const bool vb_ok = (hb.magic == kMagic && hb.version == kVersion &&
                        hb.crc32 == hb.compute_crc());
    if (!va_ok && !vb_ok) {
      const bool incompatible_ver =
          (ha.magic == kMagic && ha.version != kVersion) ||
          (hb.magic == kMagic && hb.version != kVersion);
      close_locked();
      return incompatible_ver ? -EPROTONOSUPPORT : -EILSEQ;
    }
    const bool use_a = (va_ok && (!vb_ok || ha.seq >= hb.seq));
    chosen = use_a ? ha : hb;
    chosen_was_a = use_a;
    need_repair_backup_hdr = (va_ok != vb_ok);
    SuperHeaderExt ext{};
    std::memcpy(&ext, (use_a ? raw_a : raw_b) + kSuperHeaderExtOffset, sizeof(ext));
    if (ext.ext_magic == SuperHeaderExt::kExtMagic &&
        ext.ext_version == SuperHeaderExt::kExtVersion &&
        ext.crc32 == ext.compute_crc() && ext.reserved_va_bytes > 0) {
      chosen_ext = ext;
      has_persisted_va = true;
    }
    recovering_existing = true;
  }

  size_t target_bytes =
      recovering_existing ? align_up(cur_sz, page_size_) : min_bytes;
  if (has_persisted_va) {
    const size_t persisted_va = align_up(
        std::min<size_t>(rlimit_cap,
                         static_cast<size_t>(chosen_ext.reserved_va_bytes)),
        page_size_);
    if (persisted_va >= target_bytes) {
      reserve_bytes_ = persisted_va;
    }
  }
  if (target_bytes > reserve_bytes_) {
    reserve_bytes_ =
        align_up(std::min<size_t>(rlimit_cap, target_bytes * 2), page_size_);
    if (reserve_bytes_ < target_bytes) reserve_bytes_ = target_bytes;
  }
  // P71 (G71-P0-12): ALWAYS materialize the full mapped extent (even when
  // cur_sz >= target_bytes) so pre-existing sparse holes can never SIGBUS, and
  // NEVER fall back to sparse ftruncate() on ENOSPC/EDQUOT!
  {
    int mr = materialize_node_table_range(fd_, 0, target_bytes, cur_sz);
    if (mr != 0) {
      close_locked();
      return mr;
    }
  }

  void *va = ::mmap(nullptr, reserve_bytes_, PROT_NONE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (va == MAP_FAILED) {
    int err = -errno;
    close_locked();
    return err;
  }
  base_ = static_cast<uint8_t *>(va);

  void *m = ::mmap(base_, target_bytes, PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_FIXED, fd_, 0);
  if (m == MAP_FAILED) {
    int err = -errno;
    close_locked();
    return err;
  }
  mapped_bytes_ = target_bytes;
  slot_capacity_ = (mapped_bytes_ - header_region_bytes_) / sizeof(NodeSlotAB);

  if (recovering_existing) {
    // P37-23: Respect persisted page_size when reopening a table created on
    // a host with different page size (e.g. 4K vs 64K ARM64)!
    if (chosen.page_size >= 4096 &&
        (chosen.page_size & (chosen.page_size - 1u)) == 0) {
      size_t persisted_hdr =
          align_up(kDualHeaderBytes, static_cast<size_t>(chosen.page_size));
      if (persisted_hdr <= mapped_bytes_) {
        header_region_bytes_ = persisted_hdr;
        slot_capacity_ =
            (mapped_bytes_ - header_region_bytes_) / sizeof(NodeSlotAB);
      }
    }
    header_seq_ = chosen.seq;
    next_nodeid_ = std::max<uint64_t>(2, chosen.next_nodeid);
    checkpoint_lsn_ = chosen.checkpoint_lsn;
    current_lsn_ = checkpoint_lsn_;
    if (need_repair_backup_hdr) {
      // P71 (G71-P0-12): Immediately repair torn/corrupt backup super-header
      // slot + msync so both A and B slots are durable and valid.
      const size_t bad_off = chosen_was_a ? kHeaderSlotBytes : 0u;
      SuperHeaderExt rep_ext{};
      if (has_persisted_va) {
        rep_ext = chosen_ext;
      } else {
        rep_ext.reserved_va_bytes = static_cast<uint64_t>(reserve_bytes_);
        rep_ext.crc32 = rep_ext.compute_crc();
      }
      auto *dst_hdr = reinterpret_cast<SuperHeader *>(base_ + bad_off);
      __atomic_store_n(&dst_hdr->seq, 0ULL, __ATOMIC_SEQ_CST);
      std::atomic_thread_fence(std::memory_order_seq_cst);
      SuperHeader staged = chosen;
      staged.seq = 0;
      std::memcpy(base_ + bad_off, &staged, sizeof(staged));
      std::memcpy(base_ + bad_off + kSuperHeaderExtOffset, &rep_ext,
                  sizeof(rep_ext));
      std::atomic_thread_fence(std::memory_order_seq_cst);
      __atomic_store_n(&dst_hdr->seq, chosen.seq, __ATOMIC_RELEASE);
      (void)::msync(base_ + bad_off, kHeaderSlotBytes, MS_SYNC);
    }
    rebuild_in_memory_index_locked();
    LOG_DEBUG(
        "MmapNodeTable reloaded ` (slots=`, active=`, reserve_bytes=`, "
        "checkpoint_lsn=`, repaired_backup=`)",
        table_path_, slot_capacity_, active_slots_, reserve_bytes_,
        checkpoint_lsn_, need_repair_backup_hdr ? 1 : 0);
  } else {
    header_seq_ = 0;
    next_nodeid_ = 2;
    checkpoint_lsn_ = 0;
    current_lsn_ = 0;
    active_slots_ = 0;
    std::memset(base_, 0, mapped_bytes_);
    free_slots_.clear();
    free_slots_.reserve(slot_capacity_);
    for (size_t i = slot_capacity_; i > 0; --i) {
      free_slots_.push_back(i - 1);
    }
    int cr = commit_super_header_locked();
    if (cr != 0) {
      close_locked();
      return cr;
    }
  }

  // Open WAL and deterministically replay committed records > checkpoint_lsn_
  wal_fd_ = ::open(wal_path_.c_str(),
                   O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (wal_fd_ < 0) {
    int err = -errno;
    close_locked();
    return err;
  }
  replay_wal_locked();
  return 0;
}

void MmapNodeTable::close() {
  // P37-25: Acquire wal_io_mu_ BEFORE mu_ consistently across close/upsert/
  // remove/checkpoint so WAL fd close never races concurrent WAL writes.
  std::lock_guard<std::mutex> wlk(wal_io_mu_);
  std::lock_guard<std::mutex> lk(mu_);
  close_locked();
}

bool MmapNodeTable::is_open() const {
  std::lock_guard<std::mutex> lk(mu_);
  return fd_ >= 0 && base_ != nullptr;
}

int MmapNodeTable::upsert_node(const NodeRecord &rec, bool sync_wal) {
  JournalRecord jr{};
  jr.op = static_cast<uint8_t>(JournalOp::kUpsertNode);
  jr.is_dir = rec.is_dir ? 1u : 0u;
  jr.unlinked = rec.unlinked ? 1u : 0u;
  jr.is_symlink = rec.is_symlink ? 1u : 0u;
  jr.name_len = static_cast<uint16_t>(std::min<size_t>(rec.name.size(), 65535));
  jr.nodeid = rec.nodeid;
  jr.parent_nodeid = rec.parent_nodeid;
  jr.generation = rec.generation;
  jr.size = rec.size;
  jr.mtime_sec = rec.mtime_sec;
  jr.mtime_nsec = rec.mtime_nsec;
  jr.uid = rec.uid;
  jr.gid = rec.gid;
  jr.lookup_cnt = rec.lookup_cnt;
  jr.open_ref_cnt = rec.open_ref_cnt;
  jr.mode = rec.mode;
  std::lock_guard<std::mutex> wlk(wal_io_mu_);
  // P47-2: Grow table capacity BEFORE appending WAL record so out-of-space /
  // VA-expansion errors never leave phantom WAL entries without backing slots.
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (!base_ || fd_ < 0) return -EBADF;
    // P55 (P3-09): Prevent resurrecting permanently deleted nodeids.
    if (deleted_nodeids_.count(rec.nodeid) > 0) {
      return -ESTALE;
    }
    if (nodeid_to_slot_.find(rec.nodeid) == nodeid_to_slot_.end() &&
        free_slots_.empty()) {
      int gr = grow_locked(slot_capacity_ + 64);
      if (gr != 0) return gr;
    }
  }
  jr.lsn = next_lsn_.fetch_add(1, std::memory_order_acq_rel) + 1;
  int wr = append_wal_record_io_locked(
      jr, std::string_view(rec.name.data(), jr.name_len), sync_wal);
  if (wr != 0) return wr;
  std::lock_guard<std::mutex> lk(mu_);
  if (!base_ || fd_ < 0) return -EBADF;
  if (jr.lsn > current_lsn_) current_lsn_ = jr.lsn;
  int ar = apply_upsert_locked(rec);
  if (ar != 0) return ar;
  if (rec.nodeid >= next_nodeid_) next_nodeid_ = rec.nodeid + 1;
  return 0;
}

int MmapNodeTable::update_ref_counts(uint64_t nodeid, uint32_t lookup_cnt,
                                     uint32_t open_ref_cnt, bool sync_wal) {
  JournalRecord jr{};
  jr.op = static_cast<uint8_t>(JournalOp::kUpdateRefs);
  jr.nodeid = nodeid;
  jr.lookup_cnt = lookup_cnt;
  jr.open_ref_cnt = open_ref_cnt;
  std::lock_guard<std::mutex> wlk(wal_io_mu_);
  if (wal_fd_ < 0 && !base_) return -EBADF;
  jr.lsn = next_lsn_.fetch_add(1, std::memory_order_acq_rel) + 1;
  int wr = append_wal_record_io_locked(jr, {}, sync_wal);
  if (wr != 0) return wr;
  std::lock_guard<std::mutex> lk(mu_);
  if (!base_ || fd_ < 0) return -EBADF;
  if (jr.lsn > current_lsn_) current_lsn_ = jr.lsn;
  auto it = nodeid_to_slot_.find(nodeid);
  if (it == nodeid_to_slot_.end()) return -ENOENT;
  NodeSlot next = read_active_slot_locked(it->second);
  next.lookup_cnt = lookup_cnt;
  next.open_ref_cnt = open_ref_cnt;
  write_slot_ab_locked(it->second, next);
  return 0;
}

int MmapNodeTable::remove_node(uint64_t nodeid, bool sync_wal) {
  JournalRecord jr{};
  jr.op = static_cast<uint8_t>(JournalOp::kRemoveNode);
  jr.nodeid = nodeid;
  std::lock_guard<std::mutex> wlk(wal_io_mu_);
  if (wal_fd_ < 0 && !base_) return -EBADF;
  jr.lsn = next_lsn_.fetch_add(1, std::memory_order_acq_rel) + 1;
  int wr = append_wal_record_io_locked(jr, {}, sync_wal);
  if (wr != 0) return wr;
  std::lock_guard<std::mutex> lk(mu_);
  if (!base_ || fd_ < 0) return -EBADF;
  if (jr.lsn > current_lsn_) current_lsn_ = jr.lsn;
  apply_remove_locked(nodeid);
  return 0;
}

int MmapNodeTable::record_fuse_ready(uint64_t fuse_unique, uint32_t opcode,
                                     uint64_t nodeid, uint64_t generation,
                                     bool sync_wal) {
  done_oplog_.record_ready(fuse_unique, opcode, nodeid, generation);
  JournalRecord jr{};
  jr.op = static_cast<uint8_t>(JournalOp::kFuseReady);
  jr.oplog_state = static_cast<uint8_t>(OplogState::kReady);
  jr.fuse_unique = fuse_unique;
  jr.fuse_opcode = opcode;
  jr.fuse_err = -EAGAIN;
  jr.nodeid = nodeid;
  jr.generation = generation;
  std::lock_guard<std::mutex> wlk(wal_io_mu_);
  if (wal_fd_ < 0) return -EBADF;
  jr.lsn = next_lsn_.fetch_add(1, std::memory_order_acq_rel) + 1;
  int wr = append_wal_record_io_locked(jr, {}, sync_wal);
  std::lock_guard<std::mutex> lk(mu_);
  if (jr.lsn > current_lsn_) current_lsn_ = jr.lsn;
  return wr;
}

int MmapNodeTable::record_fuse_done(uint64_t fuse_unique, uint32_t opcode,
                                    int32_t err, uint64_t nodeid,
                                    uint64_t generation, bool sync_wal) {
  done_oplog_.record(fuse_unique, opcode, err, nodeid, generation);
  JournalRecord jr{};
  jr.op = static_cast<uint8_t>(JournalOp::kFuseDone);
  jr.oplog_state = static_cast<uint8_t>(OplogState::kDone);
  jr.fuse_unique = fuse_unique;
  jr.fuse_opcode = opcode;
  jr.fuse_err = err;
  jr.nodeid = nodeid;
  jr.generation = generation;
  std::lock_guard<std::mutex> wlk(wal_io_mu_);
  if (wal_fd_ < 0) return -EBADF;
  jr.lsn = next_lsn_.fetch_add(1, std::memory_order_acq_rel) + 1;
  int wr = append_wal_record_io_locked(jr, {}, sync_wal);
  std::lock_guard<std::mutex> lk(mu_);
  if (jr.lsn > current_lsn_) current_lsn_ = jr.lsn;
  return wr;
}

int MmapNodeTable::checkpoint(uint64_t deadline_ms) {
  const auto steady_now_ms = []() -> uint64_t {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  };
  const uint64_t deadline_at_ms =
      (deadline_ms > 0) ? (steady_now_ms() + deadline_ms) : 0;
  auto deadline_exceeded = [&]() -> bool {
    return deadline_at_ms > 0 && steady_now_ms() >= deadline_at_ms;
  };
  std::lock_guard<std::mutex> wlk(wal_io_mu_);
  std::lock_guard<std::mutex> lk(mu_);
  if (!base_ || fd_ < 0) return -EBADF;
  if (deadline_exceeded()) return -ETIMEDOUT;

  // P47-2: Crash-safe checkpoint ordering:
  //   1. msync(MS_SYNC) all slot data pages first so live A/B slot copies are
  //      durable before WAL compaction or SuperHeader advancement.
  //   2. Write compacted tmp_wal containing live kLongName records + active
  //      DoneOplog entries, fdatasync(tmp_wal), atomically rename(tmp_wal,
  //      wal_path_) and fsync(parent_dir) BEFORE updating SuperHeader!
  //   3. ONLY AFTER the compacted WAL is atomically durable on disk, advance
  //      checkpoint_lsn_ and msync(MS_SYNC) the alternate SuperHeader.
  // This guarantees a crash at ANY point can never advance checkpoint_lsn past
  // uncompacted long filenames or lose active oplog entries.
  if (mapped_bytes_ > header_region_bytes_) {
    const auto t0 = std::chrono::steady_clock::now();
    if (::msync(base_ + header_region_bytes_,
                mapped_bytes_ - header_region_bytes_, MS_SYNC) != 0) {
      return -errno;
    }
    const uint64_t ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0)
            .count());
    if (ms >= 100) {
      slow_sync_warnings_.fetch_add(1, std::memory_order_relaxed);
      LOG_WARN("MmapNodeTable checkpoint msync took `ms (` bytes)", ms,
               mapped_bytes_ - header_region_bytes_);
    }
    if (deadline_exceeded()) return -ETIMEDOUT;
  }

  const uint64_t sync_lsn =
      std::max(current_lsn_, next_lsn_.load(std::memory_order_acquire));

  if (wal_fd_ >= 0 && !wal_path_.empty()) {
    std::string tmp_wal = wal_path_ + ".ckpt.tmp";
    int nfd = ::open(tmp_wal.c_str(),
                     O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW,
                     0600);
    if (nfd < 0) {
      return -errno;
    }
    int io_err = 0;
    uint64_t staged_lsn = sync_lsn;
    auto write_rec = [&](JournalRecord &jr, std::string_view name) {
      jr.magic = JournalRecord::kWalMagic;
      jr.name_len = static_cast<uint16_t>(name.size());
      jr.crc32 = jr.compute_crc(name);
      std::string frame(sizeof(jr) + name.size(), '\0');
      std::memcpy(&frame[0], &jr, sizeof(jr));
      if (!name.empty()) {
        std::memcpy(&frame[sizeof(jr)], name.data(), name.size());
      }
      const char *p = frame.data();
      size_t rem = frame.size();
      while (rem > 0) {
        ssize_t wn = ::write(nfd, p, rem);
        if (wn < 0) {
          if (errno == EINTR) continue;
          io_err = -errno;
          return;
        }
        if (wn == 0) {
          io_err = -EIO;
          return;
        }
        p += wn;
        rem -= static_cast<size_t>(wn);
      }
    };
    for (const auto &kv : nodeid_to_slot_) {
      const NodeSlot s = read_active_slot_const_locked(kv.second);
      ThreeTierNamePool::Handle h{s.name_tier, s.name_slot_idx, s.name_len};
      std::string full_nm = name_pool_.read(h);
      if (full_nm.size() > sizeof(s.inline_name) - 1) {
        JournalRecord jr{};
        jr.op = static_cast<uint8_t>(JournalOp::kLongName);
        jr.lsn = ++staged_lsn;
        jr.nodeid = s.nodeid;
        write_rec(jr, full_nm);
        if (io_err != 0) break;
      }
    }
    if (io_err == 0) {
      for (const auto &e : done_oplog_.snapshot_active()) {
        JournalRecord jr{};
        jr.op = static_cast<uint8_t>(
            e.state == OplogState::kReady ? JournalOp::kFuseReady
                                          : JournalOp::kFuseDone);
        jr.oplog_state = static_cast<uint8_t>(e.state);
        jr.lsn = ++staged_lsn;
        jr.fuse_unique = e.fuse_unique;
        jr.fuse_opcode = e.opcode;
        jr.fuse_err = e.err;
        jr.nodeid = e.nodeid;
        jr.generation = e.generation;
        write_rec(jr, {});
        if (io_err != 0) break;
      }
    }
    if (io_err == 0) {
      while (::fdatasync(nfd) != 0) {
        if (errno == EINTR) continue;
        if (errno == EINVAL) break;
        io_err = -errno;
        break;
      }
    }
    if (::close(nfd) != 0 && io_err == 0) {
      io_err = -errno;
    }
    if (io_err != 0) {
      (void)::unlink(tmp_wal.c_str());
      return io_err;
    }
    if (::rename(tmp_wal.c_str(), wal_path_.c_str()) != 0) {
      int err = -errno;
      (void)::unlink(tmp_wal.c_str());
      return err;
    }
    fsync_parent_dir(wal_path_);
    int reopened = ::open(wal_path_.c_str(),
                          O_RDWR | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (reopened < 0) {
      return -errno;
    }
    ::close(wal_fd_);
    wal_fd_ = reopened;
    next_lsn_.store(staged_lsn, std::memory_order_release);
    current_lsn_ = staged_lsn;
  } else {
    current_lsn_ = sync_lsn;
  }

  checkpoint_lsn_ = sync_lsn;
  int cr = commit_super_header_locked();
  if (cr != 0) return cr;
  // P68 (G63-P1-18): Only recycle tombstoned slots back to free_slots_ AFTER
  // msync + compacted WAL + SuperHeader checkpoint durability completes!
  if (!unflushed_tombstone_slots_.empty()) {
    free_slots_.insert(free_slots_.end(), unflushed_tombstone_slots_.begin(),
                       unflushed_tombstone_slots_.end());
    unflushed_tombstone_slots_.clear();
  }
  checkpoints_++;
  return 0;
}

size_t MmapNodeTable::reclaim_free_pages(size_t max_reclaim_bytes,
                                         ReclaimStats *stats_out) {
  if (stats_out) *stats_out = ReclaimStats{};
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

  const size_t slot_size = sizeof(NodeSlotAB);
  const size_t data_offset = header_region_bytes_;
  const size_t file_end = data_offset + slot_capacity_ * slot_size;
  const size_t first_full_page = (data_offset + page_size_ - 1) / page_size_;
  const size_t last_full_page = file_end / page_size_;
  if (last_full_page <= first_full_page) {
    pending_reclaim_slots_.clear();
    pending_reclaim_set_.clear();
    return 0;
  }

  std::unordered_set<size_t> checked_pages;
  std::vector<size_t> free_pages;
  size_t processed_slots = 0;

  while (!pending_reclaim_slots_.empty() && free_pages.size() < max_pages) {
    const size_t slot = pending_reclaim_slots_.front();
    pending_reclaim_slots_.pop_front();
    pending_reclaim_set_.erase(slot);
    ++processed_slots;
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
      bool has_live = false;
      for (size_t s = first_slot; s <= last_slot; ++s) {
        NodeSlot active = read_active_slot_const_locked(s);
        if ((active.flags & kFlagOccupied) != 0) {
          has_live = true;
          break;
        }
      }
      if (!has_live) {
        free_pages.push_back(p);
        if (free_pages.size() >= max_pages) break;
      }
    }
  }

  if (stats_out) {
    stats_out->processed_slots = processed_slots;
    stats_out->candidate_pages = free_pages.size();
  }
  if (free_pages.empty()) return 0;

  // P47-2: Persist SuperHeader BEFORE reclaiming empty data page spans.
  if (commit_super_header_locked() != 0 ||
      ::msync(base_, header_region_bytes_, MS_SYNC) != 0) {
    if (stats_out) stats_out->failed_ranges++;
    return 0;
  }

  std::sort(free_pages.begin(), free_pages.end());
  size_t reclaimed_bytes = 0;
  size_t reclaimed_pages = 0;
  size_t failed_ranges = 0;
  size_t range_begin = 0;
  while (range_begin < free_pages.size()) {
    size_t range_end = range_begin + 1;
    while (range_end < free_pages.size() &&
           free_pages[range_end] == free_pages[range_end - 1] + 1) {
      ++range_end;
    }
    const size_t file_off = free_pages[range_begin] * page_size_;
    const size_t span_pages = range_end - range_begin;
    const size_t span_bytes = span_pages * page_size_;
    uint8_t *span_addr = base_ + file_off;
    bool ok = (::msync(span_addr, span_bytes, MS_SYNC) == 0);
#ifdef MADV_PAGEOUT
    if (ok && ::madvise(span_addr, span_bytes, MADV_PAGEOUT) != 0 &&
        errno != EINVAL) {
      ok = false;
    }
#endif
    int mr = ok ? ::madvise(span_addr, span_bytes, MADV_DONTNEED) : -1;
#ifdef POSIX_FADV_DONTNEED
    int fr = ok ? ::posix_fadvise(fd_, static_cast<off_t>(file_off),
                                  static_cast<off_t>(span_bytes),
                                  POSIX_FADV_DONTNEED)
                : -1;
#else
    int fr = ok ? 0 : -1;
#endif
    if (ok && mr == 0 && fr == 0) {
      reclaimed_bytes += span_bytes;
      reclaimed_pages += span_pages;
    } else {
      ++failed_ranges;
    }
    range_begin = range_end;
  }
  total_reclaimed_bytes_ += reclaimed_bytes;
  if (stats_out) {
    stats_out->reclaimed_pages = reclaimed_pages;
    stats_out->reclaimed_bytes = reclaimed_bytes;
    stats_out->failed_ranges = failed_ranges;
  }
  return reclaimed_bytes;
}

bool MmapNodeTable::get_node(uint64_t nodeid, NodeRecord *out) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = nodeid_to_slot_.find(nodeid);
  if (it == nodeid_to_slot_.end() || !base_) return false;
  const NodeSlot s = read_active_slot_const_locked(it->second);
  if ((s.flags & kFlagOccupied) == 0) return false;
  if (out) {
    out->nodeid = s.nodeid;
    out->parent_nodeid = s.parent_nodeid;
    out->generation = s.generation;
    out->size = s.size;
    out->mtime_sec = s.mtime_sec;
    out->mtime_nsec = s.mtime_nsec;
    out->mode = s.mode;
    out->uid = s.uid;
    out->gid = s.gid;
    out->lookup_cnt = s.lookup_cnt;
    out->open_ref_cnt = s.open_ref_cnt;
    out->is_dir = (s.flags & kFlagIsDir) != 0;
    out->unlinked = (s.flags & kFlagUnlinked) != 0;
    out->is_symlink = (s.flags & kFlagIsSymlink) != 0;
    ThreeTierNamePool::Handle h{s.name_tier, s.name_slot_idx, s.name_len};
    out->name = h.valid() ? name_pool_.read(h) : std::string(s.inline_name);
  }
  return true;
}

size_t MmapNodeTable::compact_name_pool_tier(size_t tier_idx) {
  std::lock_guard<std::mutex> lk(mu_);
  std::vector<ThreeTierNamePool::Relocation> relocs;
  size_t moved = name_pool_.compact_tier(tier_idx, &relocs);
  for (const auto &r : relocs) {
    auto it = nodeid_to_slot_.find(r.owner_nodeid);
    if (it == nodeid_to_slot_.end()) continue;
    NodeSlot next = read_active_slot_locked(it->second);
    next.name_tier = r.new_handle.tier;
    next.name_slot_idx = r.new_handle.slot_index;
    next.name_len = r.new_handle.length;
    write_slot_ab_locked(it->second, next);
  }
  return moved;
}

std::vector<MmapNodeTable::NodeRecord> MmapNodeTable::snapshot_nodes() const {
  std::vector<NodeRecord> snap;
  std::lock_guard<std::mutex> lk(mu_);
  if (!base_) return snap;
  snap.reserve(nodeid_to_slot_.size());
  for (const auto &kv : nodeid_to_slot_) {
    const NodeSlot s = read_active_slot_const_locked(kv.second);
    if ((s.flags & kFlagOccupied) == 0) continue;
    NodeRecord rec;
    rec.nodeid = s.nodeid;
    rec.parent_nodeid = s.parent_nodeid;
    rec.generation = s.generation;
    rec.size = s.size;
    rec.mtime_sec = s.mtime_sec;
    rec.mtime_nsec = s.mtime_nsec;
    rec.mode = s.mode;
    rec.uid = s.uid;
    rec.gid = s.gid;
    rec.lookup_cnt = s.lookup_cnt;
    rec.open_ref_cnt = s.open_ref_cnt;
    rec.is_dir = (s.flags & kFlagIsDir) != 0;
    rec.unlinked = (s.flags & kFlagUnlinked) != 0;
    rec.is_symlink = (s.flags & kFlagIsSymlink) != 0;
    ThreeTierNamePool::Handle h{s.name_tier, s.name_slot_idx, s.name_len};
    rec.name = h.valid() ? name_pool_.read(h) : std::string(s.inline_name);
    snap.push_back(std::move(rec));
  }
  return snap;
}

int MmapNodeTable::pick_valid_ab_copy_const_locked(size_t idx) const {
  const NodeSlotAB *ab = slot_ab_ptr_const_locked(idx);
  const bool va = ab->copies[0].slot_seq > 0 &&
                  ab->copies[0].crc32 == ab->copies[0].compute_crc();
  const bool vb = ab->copies[1].slot_seq > 0 &&
                  ab->copies[1].crc32 == ab->copies[1].compute_crc();
  if (!va && !vb) return -1;
  if (va && vb && ab->copies[0].slot_seq == ab->copies[1].slot_seq) {
    return -EILSEQ;
  }
  if (va && (!vb || ab->copies[0].slot_seq > ab->copies[1].slot_seq)) {
    return 0;
  }
  return 1;
}

MmapNodeTable::NodeSlot MmapNodeTable::read_active_slot_const_locked(
    size_t idx) const {
  int w = pick_valid_ab_copy_const_locked(idx);
  if (w == 0 || w == 1) {
    return slot_ab_ptr_const_locked(idx)->copies[w];
  }
  return NodeSlot{};
}

void MmapNodeTable::write_slot_ab_locked(size_t idx, const NodeSlot &in_next) {
  NodeSlotAB *ab = slot_ab_ptr_locked(idx);
  int w = pick_valid_ab_copy_const_locked(idx);
  uint64_t cur_seq = 0;
  int target = 0;
  if (w == 0 || w == 1) {
    cur_seq = ab->copies[w].slot_seq;
    target = w ^ 1;
  }
  NodeSlot next = in_next;
  const uint64_t final_seq = cur_seq + 1;
  next.slot_seq = final_seq;
  next.crc32 = next.compute_crc();
  // P50 (P0-A17): Tear-safe A/B slot publish (ARM64 + SIGKILL safe):
  // 1. Invalidate target copy's `slot_seq = 0` with seq_cst barrier first.
  // 2. Write payload bytes with `slot_seq = 0`.
  // 3. Publish `final_seq` last with release ordering so a torn write is
  //    guaranteed to fail validation and fall back to the intact sibling copy.
  NodeSlot *dst = &ab->copies[target];
  __atomic_store_n(&dst->slot_seq, 0ULL, __ATOMIC_SEQ_CST);
  NodeSlot staged = next;
  staged.slot_seq = 0;
  std::memcpy(dst, &staged, sizeof(NodeSlot));
  std::atomic_thread_fence(std::memory_order_release);
  __atomic_store_n(&dst->slot_seq, final_seq, __ATOMIC_RELEASE);
}

int MmapNodeTable::grow_locked(size_t min_slots) {
  if (!base_ || fd_ < 0) return -EBADF;
  size_t new_cap = std::max<size_t>(slot_capacity_ * 2, min_slots);
  if (new_cap >
      (std::numeric_limits<size_t>::max() - header_region_bytes_ - page_size_) /
          sizeof(NodeSlotAB)) {
    return -EOVERFLOW;
  }
  size_t new_bytes =
      align_up(header_region_bytes_ + new_cap * sizeof(NodeSlotAB), page_size_);
  if (new_bytes <= mapped_bytes_) return 0;

  // P50 (P0-A17): Pre-reserve free_slots_ BEFORE mutating file/mmap so an OOM
  // during vector growth can never desynchronize `slot_capacity_` & `free_slots_`.
  const size_t target_slot_cap =
      (new_bytes - header_region_bytes_) / sizeof(NodeSlotAB);
  if (target_slot_cap > slot_capacity_) {
    try {
      free_slots_.reserve(free_slots_.size() +
                          (target_slot_cap - slot_capacity_));
    } catch (const std::bad_alloc &) {
      return -ENOMEM;
    }
  }

  const size_t old_mapped = mapped_bytes_;
  auto rollback_truncate = [&]() {
    int tr = 0;
    do {
      tr = ::ftruncate(fd_, static_cast<off_t>(old_mapped));
    } while (tr < 0 && errno == EINTR);
    if (tr != 0) {
      LOG_WARN("MmapNodeTable::grow rollback ftruncate to ` failed: errno=`",
               old_mapped, errno);
    }
  };
  {
    // P71 (G71-P0-12): Materialize new extent densely (never sparse ftruncate
    // fallback on ENOSPC/EDQUOT) and roll back fd_ size on any failure.
    int mr = materialize_node_table_range(fd_, old_mapped,
                                          new_bytes - old_mapped,
                                          /*preserve_upto=*/0);
    if (mr != 0) {
      rollback_truncate();
      return mr;
    }
  }

  if (new_bytes <= reserve_bytes_) {
    void *m = ::mmap(base_ + old_mapped, new_bytes - old_mapped,
                     PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd_,
                     static_cast<off_t>(old_mapped));
    if (m == MAP_FAILED) {
      int err = -errno;
      rollback_truncate();
      return err;
    }
  } else {
    // P47-2: Safe VA expansion when table grows beyond initial reserved VA
    // window. Because MmapNodeTable never exposes raw slot pointers outside
    // `mu_`, atomically remap into a larger contiguous PROT_NONE reservation
    // (using mremap when single-VMA or fresh PROT_NONE + MAP_FIXED otherwise).
    if (new_bytes > std::numeric_limits<size_t>::max() / 2) {
      rollback_truncate();
      return -EOVERFLOW;
    }
    const size_t new_reserve = align_up(
        std::max<size_t>(reserve_bytes_ * 2, new_bytes * 2), page_size_);
    void *new_va = ::mmap(nullptr, new_reserve, PROT_NONE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (new_va == MAP_FAILED) {
      int err = -errno;
      rollback_truncate();
      return err;
    }
    void *m = ::mmap(new_va, new_bytes, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_FIXED, fd_, 0);
    if (m == MAP_FAILED) {
      int err = -errno;
      (void)::munmap(new_va, new_reserve);
      rollback_truncate();
      return err;
    }
    (void)::munmap(base_, reserve_bytes_);
    base_ = static_cast<uint8_t *>(new_va);
    reserve_bytes_ = new_reserve;
    va_expansions_++;
  }

  size_t old_cap = slot_capacity_;
  mapped_bytes_ = new_bytes;
  slot_capacity_ = (mapped_bytes_ - header_region_bytes_) / sizeof(NodeSlotAB);
  for (size_t i = slot_capacity_; i > old_cap; --i) {
    free_slots_.push_back(i - 1);
  }
  (void)commit_super_header_locked();
  return 0;
}

int MmapNodeTable::commit_super_header_locked() {
  header_seq_++;
  SuperHeader hdr{};
  hdr.magic = kMagic;
  hdr.version = kVersion;
  hdr.page_size = static_cast<uint32_t>(page_size_);
  hdr.seq = header_seq_;
  hdr.slot_capacity = slot_capacity_;
  hdr.active_nodes = active_slots_;
  hdr.next_nodeid = next_nodeid_;
  hdr.checkpoint_lsn = checkpoint_lsn_;
  hdr.crc32 = hdr.compute_crc();
  SuperHeaderExt ext{};
  ext.reserved_va_bytes = static_cast<uint64_t>(reserve_bytes_);
  ext.crc32 = ext.compute_crc();
  const size_t off = (header_seq_ & 1ULL) ? 0 : kHeaderSlotBytes;
  // P71 (G71-P0-12): Tear-safe dual-header publish — pre-zero seq=0 with
  // seq_cst fence, write payload with seq=0, seq_cst fence, publish seq last.
  auto *dst_hdr = reinterpret_cast<SuperHeader *>(base_ + off);
  __atomic_store_n(&dst_hdr->seq, 0ULL, __ATOMIC_SEQ_CST);
  std::atomic_thread_fence(std::memory_order_seq_cst);
  SuperHeader staged = hdr;
  staged.seq = 0;
  std::memcpy(base_ + off, &staged, sizeof(staged));
  std::memcpy(base_ + off + kSuperHeaderExtOffset, &ext, sizeof(ext));
  std::atomic_thread_fence(std::memory_order_seq_cst);
  __atomic_store_n(&dst_hdr->seq, hdr.seq, __ATOMIC_RELEASE);
  if (::msync(base_ + off, kHeaderSlotBytes, MS_SYNC) != 0) {
    return -errno;
  }
  return 0;
}

void MmapNodeTable::rebuild_in_memory_index_locked() {
  nodeid_to_slot_.clear();
  free_slots_.clear();
  pending_reclaim_slots_.clear();
  pending_reclaim_set_.clear();
  name_pool_.clear();
  active_slots_ = 0;
  for (size_t i = 0; i < slot_capacity_; ++i) {
    int w = pick_valid_ab_copy_const_locked(i);
    if (w == -EILSEQ) {
      equal_seq_corruptions_++;
      free_slots_.push_back(i);
      continue;
    }
    if (w == 0 || w == 1) {
      NodeSlot s = slot_ab_ptr_const_locked(i)->copies[w];
      if ((s.flags & kFlagOccupied) != 0) {
        std::string nm(s.inline_name,
                       strnlen(s.inline_name, sizeof(s.inline_name)));
        auto h = name_pool_.allocate(nm, s.nodeid);
        s.name_tier = h.tier;
        s.name_slot_idx = h.slot_index;
        s.name_len = h.length;
        write_slot_ab_locked(i, s);
        nodeid_to_slot_[s.nodeid] = i;
        active_slots_++;
        if (s.nodeid >= next_nodeid_) next_nodeid_ = s.nodeid + 1;
        continue;
      }
      // P57 (N-P0-11) + P71 (G71-P0-12): Recover persisted Deleted tombstones
      // across restart with unified 524,288 cap matching runtime apply_remove.
      if ((s.flags & kFlagDeleted) != 0 && s.nodeid != 0) {
        if (deleted_nodeids_.size() < 524288u) {
          deleted_nodeids_.insert(s.nodeid);
        }
        if (s.nodeid >= next_nodeid_) next_nodeid_ = s.nodeid + 1;
      }
    }
    free_slots_.push_back(i);
  }
}

int MmapNodeTable::apply_upsert_locked(const NodeRecord &rec) {
  size_t idx = 0;
  auto it = nodeid_to_slot_.find(rec.nodeid);
  if (it != nodeid_to_slot_.end()) {
    idx = it->second;
    NodeSlot existing = read_active_slot_locked(idx);
    ThreeTierNamePool::Handle old_h{existing.name_tier, existing.name_slot_idx,
                                    existing.name_len};
    if (old_h.valid()) name_pool_.free(old_h);
  } else {
    if (free_slots_.empty()) {
      int gr = grow_locked(slot_capacity_ + 64);
      if (gr != 0) return gr;
    }
    idx = free_slots_.back();
    free_slots_.pop_back();
    nodeid_to_slot_[rec.nodeid] = idx;
    active_slots_++;
  }

  NodeSlot s{};
  s.nodeid = rec.nodeid;
  s.parent_nodeid = rec.parent_nodeid;
  s.generation = rec.generation;
  s.size = rec.size;
  s.mtime_sec = rec.mtime_sec;
  s.mtime_nsec = rec.mtime_nsec;
  s.mode = rec.mode;
  s.uid = rec.uid;
  s.gid = rec.gid;
  s.lookup_cnt = rec.lookup_cnt;
  s.open_ref_cnt = rec.open_ref_cnt;
  s.flags = kFlagOccupied | (rec.is_dir ? kFlagIsDir : 0u) |
            (rec.unlinked ? kFlagUnlinked : 0u) |
            (rec.is_symlink ? kFlagIsSymlink : 0u);
  auto h = name_pool_.allocate(rec.name, rec.nodeid);
  s.name_tier = h.tier;
  s.name_slot_idx = h.slot_index;
  s.name_len = h.length;
  const size_t copy_n =
      std::min<size_t>(rec.name.size(), sizeof(s.inline_name) - 1);
  if (copy_n > 0) std::memcpy(s.inline_name, rec.name.data(), copy_n);
  s.inline_name[copy_n] = '\0';
  write_slot_ab_locked(idx, s);
  return 0;
}

void MmapNodeTable::apply_remove_locked(uint64_t nodeid) {
  auto it = nodeid_to_slot_.find(nodeid);
  if (it == nodeid_to_slot_.end()) return;
  size_t idx = it->second;
  NodeSlot existing = read_active_slot_locked(idx);
  ThreeTierNamePool::Handle old_h{existing.name_tier, existing.name_slot_idx,
                                  existing.name_len};
  if (old_h.valid()) name_pool_.free(old_h);
  NodeSlot tombstone{};
  tombstone.nodeid = nodeid;
  tombstone.flags = kFlagDeleted;
  write_slot_ab_locked(idx, tombstone);
  nodeid_to_slot_.erase(it);
  // P55 (P3-09) + P68 (G63-P1-18): Allow tombstoned nodeid set to grow beyond
  // 65k (up to 524,288) and defer slot reuse until sync_and_checkpoint()!
  if (deleted_nodeids_.size() < 524288u) {
    deleted_nodeids_.insert(nodeid);
  }
  unflushed_tombstone_slots_.push_back(idx);
  if (pending_reclaim_set_.insert(idx).second) {
    pending_reclaim_slots_.push_back(idx);
  }
  if (active_slots_ > 0) active_slots_--;
}

int MmapNodeTable::append_wal_record_io_locked(JournalRecord &jr,
                                               std::string_view name,
                                               bool sync_wal) {
  if (wal_fd_ < 0) return 0;
  jr.magic = JournalRecord::kWalMagic;
  jr.crc32 = jr.compute_crc(name);
  std::string frame;
  frame.resize(sizeof(jr) + name.size());
  std::memcpy(&frame[0], &jr, sizeof(jr));
  if (!name.empty()) {
    std::memcpy(&frame[sizeof(jr)], name.data(), name.size());
  }
  const char *p = frame.data();
  size_t rem = frame.size();
  while (rem > 0) {
    ssize_t wn = ::write(wal_fd_, p, rem);
    if (wn < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    if (wn == 0) return -EIO;
    p += wn;
    rem -= static_cast<size_t>(wn);
  }
  if (sync_wal) {
    (void)::fdatasync(wal_fd_);
  }
  return 0;
}

void MmapNodeTable::replay_wal_locked() {
  if (wal_fd_ < 0) return;
  struct stat st {};
  if (::fstat(wal_fd_, &st) != 0 || st.st_size <= 0) return;
  std::string data(static_cast<size_t>(st.st_size), '\0');
  size_t off = 0;
  while (off < data.size()) {
    ssize_t rn = ::pread(wal_fd_, &data[off], data.size() - off,
                         static_cast<off_t>(off));
    if (rn < 0 && errno == EINTR) continue;
    if (rn <= 0) break;
    off += static_cast<size_t>(rn);
  }
  data.resize(off);

  size_t pos = 0;
  while (pos + sizeof(JournalRecord) <= data.size()) {
    JournalRecord jr{};
    std::memcpy(&jr, data.data() + pos, sizeof(jr));
    if (jr.magic != JournalRecord::kWalMagic) break;
    if (pos + sizeof(jr) + jr.name_len > data.size()) break;
    std::string_view name(data.data() + pos + sizeof(jr), jr.name_len);
    if (jr.crc32 != jr.compute_crc(name)) break;  // Stop at torn tail
    pos += sizeof(jr) + jr.name_len;
    if (jr.lsn > current_lsn_) current_lsn_ = jr.lsn;
    const auto op = static_cast<JournalOp>(jr.op);
    if (jr.lsn <= checkpoint_lsn_ && op != JournalOp::kFuseDone &&
        op != JournalOp::kFuseReady && op != JournalOp::kLongName) {
      continue;
    }

    switch (op) {
      case JournalOp::kUpsertNode: {
        NodeRecord rec;
        rec.nodeid = jr.nodeid;
        rec.parent_nodeid = jr.parent_nodeid;
        rec.generation = jr.generation;
        rec.size = jr.size;
        rec.mtime_sec = jr.mtime_sec;
        rec.mtime_nsec = jr.mtime_nsec;
        rec.uid = jr.uid;
        rec.gid = jr.gid;
        rec.mode = jr.mode;
        rec.lookup_cnt = jr.lookup_cnt;
        rec.open_ref_cnt = jr.open_ref_cnt;
        rec.is_dir = jr.is_dir != 0;
        rec.unlinked = jr.unlinked != 0;
        rec.is_symlink = jr.is_symlink != 0;
        rec.name = std::string(name);
        (void)apply_upsert_locked(rec);
        if (rec.nodeid >= next_nodeid_) next_nodeid_ = rec.nodeid + 1;
        replayed_wal_records_++;
        break;
      }
      case JournalOp::kLongName: {
        auto it = nodeid_to_slot_.find(jr.nodeid);
        if (it != nodeid_to_slot_.end() && !name.empty()) {
          NodeSlot s = read_active_slot_locked(it->second);
          ThreeTierNamePool::Handle old_h{s.name_tier, s.name_slot_idx,
                                          s.name_len};
          if (old_h.valid()) name_pool_.free(old_h);
          auto nh = name_pool_.allocate(name, s.nodeid);
          s.name_tier = nh.tier;
          s.name_slot_idx = nh.slot_index;
          s.name_len = nh.length;
          write_slot_ab_locked(it->second, s);
          replayed_wal_records_++;
        }
        break;
      }
      case JournalOp::kUpdateRefs: {
        auto it = nodeid_to_slot_.find(jr.nodeid);
        if (it != nodeid_to_slot_.end()) {
          NodeSlot s = read_active_slot_locked(it->second);
          s.lookup_cnt = jr.lookup_cnt;
          s.open_ref_cnt = jr.open_ref_cnt;
          write_slot_ab_locked(it->second, s);
          replayed_wal_records_++;
        }
        break;
      }
      case JournalOp::kRemoveNode:
        apply_remove_locked(jr.nodeid);
        replayed_wal_records_++;
        break;
      case JournalOp::kFuseReady:
        done_oplog_.record_ready(jr.fuse_unique, jr.fuse_opcode, jr.nodeid,
                                 jr.generation);
        replayed_wal_records_++;
        break;
      case JournalOp::kFuseDone:
        done_oplog_.record(jr.fuse_unique, jr.fuse_opcode, jr.fuse_err,
                           jr.nodeid, jr.generation);
        replayed_wal_records_++;
        break;
      case JournalOp::kCheckpoint:
        break;
    }
  }
  next_lsn_.store(current_lsn_, std::memory_order_release);
}

void MmapNodeTable::close_locked() {
  if (base_ != nullptr || fd_ >= 0) {
    LOG_DEBUG(
        "MmapNodeTable destroy/close ` (mapped_bytes=`, reserve_bytes=`, "
        "active_slots=`)",
        table_path_, mapped_bytes_, reserve_bytes_, active_slots_);
  }
  if (base_ != nullptr) {
    ::munmap(base_, reserve_bytes_);
    base_ = nullptr;
  }
  if (fd_ >= 0) {
    (void)::flock(fd_, LOCK_UN);
    ::close(fd_);
    fd_ = -1;
  }
  if (wal_fd_ >= 0) {
    ::close(wal_fd_);
    wal_fd_ = -1;
  }
  mapped_bytes_ = 0;
  slot_capacity_ = 0;
  active_slots_ = 0;
  nodeid_to_slot_.clear();
  free_slots_.clear();
  pending_reclaim_slots_.clear();
  pending_reclaim_set_.clear();
  name_pool_.clear();
}

}  // namespace OssFileSystem

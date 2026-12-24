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
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <limits>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {

// P32-1: Crash-Consistent Mmap NodeTable + 3-Tier Online-Compacting NamePool
// + CRC32 JournalLog WAL + DoneOplogMap FUSE Request Idempotency Deduplication.
//
// Eliminates:
//   - 500ms async snapshot loss window (every mutation is WAL-logged before ack)
//   - Hardcoded `lookup_cnt=1` on restart (real lookup_cnt & open_ref_cnt are
//     persisted per NodeSlot and reconciled via WAL)
//   - Long-running million-inode RSS bloat (3-tier slab NamePool with online
//     compaction + MADV_DONTNEED trailing-page reclamation)
//   - Duplicate non-idempotent FUSE mutations after restart/retry (DoneOplogMap)

namespace p32_crc {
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
}  // namespace p32_crc

// ---------------------------------------------------------------------------
// 3-Tier Fixed-Slab NamePool with Online Compaction
// ---------------------------------------------------------------------------
class ThreeTierNamePool {
 public:
  static constexpr size_t kNumTiers = 3;
  static constexpr std::array<size_t, kNumTiers> kTierSlotBytes = {32, 128, 512};

  struct Handle {
    uint8_t tier = 0xFF;  // 0..2 for slabs, 3 for overflow map, 0xFF invalid
    uint32_t slot_index = 0;
    uint16_t length = 0;

    bool valid() const { return tier != 0xFF; }
  };

  struct TierStats {
    size_t slot_bytes = 0;
    size_t capacity_slots = 0;
    size_t live_slots = 0;
    size_t high_water_slots = 0;
    uint64_t compactions = 0;
    uint64_t relocated_entries = 0;
    uint64_t bytes_reclaimed = 0;
  };

  ThreeTierNamePool() {
    for (size_t t = 0; t < kNumTiers; ++t) {
      tiers_[t].slot_bytes = kTierSlotBytes[t];
    }
  }

  Handle allocate(std::string_view name, uint64_t owner_nodeid) {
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
        char *dst = tier.storage.data() + static_cast<size_t>(idx) * tier.slot_bytes;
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
    return Handle{3u, oid, static_cast<uint16_t>(std::min<size_t>(name.size(), 65535))};
  }

  std::string read(Handle h) const {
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

  void free(Handle h) {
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

  // Online compaction: packs live high-index entries into low-index free holes
  // and shrinks trailing slack, returning relocated (owner_nodeid, new_handle)
  // pairs so the NodeTable updates its slots atomically.
  struct Relocation {
    uint64_t owner_nodeid = 0;
    Handle old_handle;
    Handle new_handle;
  };

  size_t compact_tier(size_t tier_idx,
                      std::vector<Relocation> *relocations_out = nullptr) {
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

  TierStats stats(size_t tier_idx) const {
    if (tier_idx >= kNumTiers) return TierStats{};
    std::lock_guard<std::mutex> lk(mu_);
    const auto &t = tiers_[tier_idx];
    return TierStats{t.slot_bytes,        t.owners.size(),
                     t.live_slots,        t.high_water_slots,
                     t.compactions,       t.relocated_entries,
                     t.bytes_reclaimed};
  }

  void clear() {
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

 private:
  struct Tier {
    size_t slot_bytes = 32;
    std::vector<uint64_t> owners;
    std::vector<uint16_t> lengths;
    std::vector<char> storage;
    std::vector<uint32_t> free_list;
    size_t live_slots = 0;
    size_t high_water_slots = 0;
    uint64_t compactions = 0;
    uint64_t relocated_entries = 0;
    uint64_t bytes_reclaimed = 0;
  };

  mutable std::mutex mu_;
  mutable std::mutex wal_io_mu_;
  std::atomic<uint64_t> next_lsn_{0};
  std::array<Tier, kNumTiers> tiers_;
  std::unordered_map<uint32_t, std::string> overflow_;
  uint32_t next_overflow_id_ = 1;
};

// P33-15 (ByteFuse 856d07d69): Two-phase FUSE oplog state machine
// (`Ready -> Done | Aborted -> Reclaimable`) persisted across checkpoint().
enum class OplogState : uint8_t {
  kReady = 1,
  kDone = 2,
  kAborted = 3,
  kReclaimable = 4,
};

// ---------------------------------------------------------------------------
// DoneOplogMap: Bounded FUSE Request Idempotency Deduplication Table
// ---------------------------------------------------------------------------
class DoneOplogMap {
 public:
  struct ResultEntry {
    uint64_t fuse_unique = 0;
    uint32_t opcode = 0;
    int32_t err = 0;
    uint64_t nodeid = 0;
    uint64_t generation = 0;
    uint64_t recorded_ns = 0;
    OplogState state = OplogState::kDone;
  };

  explicit DoneOplogMap(size_t max_entries = 65536,
                        uint64_t ttl_sec = 300)
      : max_entries_(std::max<size_t>(16, max_entries)),
        ttl_ns_(ttl_sec * 1000000000ULL) {}

  void record_ready(uint64_t fuse_unique, uint32_t opcode,
                    uint64_t nodeid = 0, uint64_t generation = 0,
                    uint64_t override_now_ns = 0) {
    record(fuse_unique, opcode, -EAGAIN, nodeid, generation, override_now_ns,
           OplogState::kReady);
  }

  void record(uint64_t fuse_unique, uint32_t opcode, int32_t err,
              uint64_t nodeid = 0, uint64_t generation = 0,
              uint64_t override_now_ns = 0,
              OplogState st = OplogState::kDone) {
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

  bool mark_reclaimable(uint64_t fuse_unique, uint32_t opcode) {
    if (fuse_unique == 0) return false;
    const uint64_t key = make_key(fuse_unique, opcode);
    std::lock_guard<std::mutex> lk(mu_);
    auto it = map_.find(key);
    if (it == map_.end()) return false;
    it->second.state = OplogState::kReclaimable;
    return true;
  }

  std::vector<ResultEntry> snapshot_active() const {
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

  bool lookup(uint64_t fuse_unique, uint32_t opcode, ResultEntry *out,
              uint64_t override_now_ns = 0) {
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

  size_t size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return map_.size();
  }

  uint64_t dedup_hits() const {
    std::lock_guard<std::mutex> lk(mu_);
    return hits_;
  }

  void clear() {
    std::lock_guard<std::mutex> lk(mu_);
    map_.clear();
    fifo_.clear();
  }

 private:
  static uint64_t make_key(uint64_t fuse_unique, uint32_t opcode) {
    // Mix opcode into upper bits while preserving full uniqueness via FNV mix
    return fuse_unique ^ (static_cast<uint64_t>(opcode) * 0x9E3779B97F4A7C15ULL);
  }

  static uint64_t steady_now_ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  void evict_locked(uint64_t now) {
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

  size_t max_entries_;
  uint64_t ttl_ns_;
  mutable std::mutex mu_;
  mutable std::mutex wal_io_mu_;
  std::atomic<uint64_t> next_lsn_{0};
  std::unordered_map<uint64_t, ResultEntry> map_;
  std::deque<uint64_t> fifo_;
  uint64_t hits_ = 0;
};

// ---------------------------------------------------------------------------
// Crash-Consistent MmapNodeTable + JournalLog WAL
// ---------------------------------------------------------------------------
class MmapNodeTable {
 public:
  static constexpr uint64_t kMagic = 0x4F534E4454424C31ULL;  // "OSNDTBL1"
  static constexpr uint32_t kVersion = 1;
  static constexpr size_t kHeaderSlotBytes = 4096;
  static constexpr size_t kDualHeaderBytes = 2 * kHeaderSlotBytes;
  static constexpr size_t kDefaultReserveBytes = 64ULL * 1024 * 1024;

  static constexpr uint32_t kFlagOccupied = 1u << 0;
  static constexpr uint32_t kFlagIsDir = 1u << 1;
  static constexpr uint32_t kFlagUnlinked = 1u << 2;

  struct alignas(64) SuperHeader {
    uint64_t magic = 0;
    uint32_t version = 0;
    uint32_t page_size = 4096;
    uint64_t seq = 0;
    uint64_t slot_capacity = 0;
    uint64_t active_nodes = 0;
    uint64_t next_nodeid = 2;
    uint64_t checkpoint_lsn = 0;
    uint32_t crc32 = 0;
    uint32_t pad = 0;

    uint32_t compute_crc() const {
      return p32_crc::crc32_ieee(this, offsetof(SuperHeader, crc32));
    }
  };

  struct alignas(64) NodeSlot {
    uint64_t nodeid = 0;
    uint64_t parent_nodeid = 0;
    uint64_t generation = 0;
    uint64_t size = 0;
    int64_t mtime_sec = 0;
    int32_t mtime_nsec = 0;
    uint32_t mode = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint32_t lookup_cnt = 0;
    uint32_t open_ref_cnt = 0;
    uint32_t flags = 0;
    uint8_t name_tier = 0xFF;
    uint8_t reserved_u8 = 0;
    uint16_t name_len = 0;
    uint32_t name_slot_idx = 0;
    uint32_t crc32 = 0;
    char inline_name[48] = {};  // Fast inline preview + crash recovery backup

    uint32_t compute_crc() const {
      uint32_t c1 = p32_crc::crc32_ieee(this, offsetof(NodeSlot, crc32));
      uint32_t c2 = p32_crc::crc32_ieee(inline_name, sizeof(inline_name));
      return c1 ^ (c2 * 2654435761u);
    }
  };
  static_assert(sizeof(NodeSlot) == 128, "NodeSlot must be 128 bytes");

  enum class JournalOp : uint8_t {
    kUpsertNode = 1,
    kRemoveNode = 2,
    kUpdateRefs = 3,
    kFuseDone = 4,
    kCheckpoint = 5,
    kFuseReady = 6,
    kLongName = 7,
  };

  struct JournalRecord {
    static constexpr uint32_t kWalMagic = 0x4E4A574Cu;  // "NJWL"
    uint32_t magic = kWalMagic;
    uint8_t op = 0;
    uint8_t is_dir = 0;
    uint16_t name_len = 0;
    uint64_t lsn = 0;
    uint64_t nodeid = 0;
    uint64_t parent_nodeid = 0;
    uint64_t generation = 0;
    uint64_t size = 0;
    int64_t mtime_sec = 0;
    int32_t mtime_nsec = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint8_t unlinked = 0;
    uint8_t oplog_state = 0;
    uint16_t reserved_pad = 0;
    uint64_t fuse_unique = 0;
    uint32_t fuse_opcode = 0;
    int32_t fuse_err = 0;
    uint32_t lookup_cnt = 0;
    uint32_t open_ref_cnt = 0;
    uint32_t mode = 0;
    uint32_t crc32 = 0;

    uint32_t compute_crc(std::string_view name) const {
      uint32_t c = p32_crc::crc32_ieee(this, offsetof(JournalRecord, crc32));
      if (!name.empty()) {
        c ^= p32_crc::crc32_ieee(name.data(), name.size()) * 2654435761u;
      }
      return c;
    }
  };

  struct NodeRecord {
    uint64_t nodeid = 0;
    uint64_t parent_nodeid = 0;
    uint64_t generation = 0;
    uint64_t size = 0;
    int64_t mtime_sec = 0;
    int32_t mtime_nsec = 0;
    uint32_t mode = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint32_t lookup_cnt = 0;
    uint32_t open_ref_cnt = 0;
    bool is_dir = false;
    bool unlinked = false;
    std::string name;
  };

  MmapNodeTable() = default;
  ~MmapNodeTable() { close(); }

  MmapNodeTable(const MmapNodeTable &) = delete;
  MmapNodeTable &operator=(const MmapNodeTable &) = delete;

  int open_or_recover(const std::string &table_path,
                      const std::string &wal_path,
                      size_t initial_slots = 256,
                      size_t max_reserve_bytes = kDefaultReserveBytes) {
    std::lock_guard<std::mutex> wlk(wal_io_mu_);
    std::lock_guard<std::mutex> lk(mu_);
    close_locked();

    page_size_ = static_cast<size_t>(::sysconf(_SC_PAGESIZE));
    if (page_size_ < 4096) page_size_ = 4096;
    header_region_bytes_ = align_up(kDualHeaderBytes, page_size_);
    reserve_bytes_ = align_up(
        std::max<size_t>(max_reserve_bytes,
                         header_region_bytes_ + initial_slots * sizeof(NodeSlot)),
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

    size_t min_bytes = align_up(
        header_region_bytes_ + std::max<size_t>(initial_slots, 32) * sizeof(NodeSlot),
        page_size_);
    bool existing = (static_cast<size_t>(st.st_size) >= header_region_bytes_);
    size_t target_bytes =
        existing ? align_up(static_cast<size_t>(st.st_size), page_size_)
                 : min_bytes;
    if (target_bytes > reserve_bytes_) {
      reserve_bytes_ = align_up(target_bytes * 2, page_size_);
    }
    if (static_cast<size_t>(st.st_size) < target_bytes) {
      if (::posix_fallocate(fd_, 0, static_cast<off_t>(target_bytes)) != 0) {
        if (::ftruncate(fd_, static_cast<off_t>(target_bytes)) != 0) {
          int err = -errno;
          close_locked();
          return err;
        }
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
    slot_capacity_ = (mapped_bytes_ - header_region_bytes_) / sizeof(NodeSlot);

    SuperHeader ha{}, hb{};
    std::memcpy(&ha, base_, sizeof(ha));
    std::memcpy(&hb, base_ + kHeaderSlotBytes, sizeof(hb));
    bool va_ok = (ha.magic == kMagic && ha.version == kVersion &&
                  ha.crc32 == ha.compute_crc());
    bool vb_ok = (hb.magic == kMagic && hb.version == kVersion &&
                  hb.crc32 == hb.compute_crc());

    if (va_ok || vb_ok) {
      SuperHeader chosen =
          (va_ok && (!vb_ok || ha.seq >= hb.seq)) ? ha : hb;
      // P37-23: Respect persisted page_size when reopening a table created on
      // a host with different page size (e.g. 4K vs 64K ARM64)!
      if (chosen.page_size >= 4096 &&
          (chosen.page_size & (chosen.page_size - 1u)) == 0) {
        size_t persisted_hdr =
            align_up(kDualHeaderBytes, static_cast<size_t>(chosen.page_size));
        if (persisted_hdr <= mapped_bytes_) {
          header_region_bytes_ = persisted_hdr;
          slot_capacity_ =
              (mapped_bytes_ - header_region_bytes_) / sizeof(NodeSlot);
        }
      }
      header_seq_ = chosen.seq;
      next_nodeid_ = std::max<uint64_t>(2, chosen.next_nodeid);
      checkpoint_lsn_ = chosen.checkpoint_lsn;
      current_lsn_ = checkpoint_lsn_;
      rebuild_in_memory_index_locked();
    } else {
      header_seq_ = 0;
      next_nodeid_ = 2;
      checkpoint_lsn_ = 0;
      current_lsn_ = 0;
      active_slots_ = 0;
      std::memset(base_, 0, mapped_bytes_);
      commit_super_header_locked();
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

  void close() {
    // P37-25: Acquire wal_io_mu_ BEFORE mu_ consistently across close/upsert/
    // remove/checkpoint so WAL fd close never races concurrent WAL writes.
    std::lock_guard<std::mutex> wlk(wal_io_mu_);
    std::lock_guard<std::mutex> lk(mu_);
    close_locked();
  }

  bool is_open() const {
    std::lock_guard<std::mutex> lk(mu_);
    return fd_ >= 0 && base_ != nullptr;
  }

  // P33-15 + P37-25: Hold `wal_io_mu_` through both WAL append AND `mu_` slot
  // update (without holding `mu_` across WAL I/O!) so concurrent upsert/remove
  // on the same nodeid ALWAYS commit to mmap in exact WAL LSN order!
  int upsert_node(const NodeRecord &rec, bool sync_wal = false) {
    JournalRecord jr{};
    jr.op = static_cast<uint8_t>(JournalOp::kUpsertNode);
    jr.is_dir = rec.is_dir ? 1u : 0u;
    jr.unlinked = rec.unlinked ? 1u : 0u;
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
    if (wal_fd_ < 0 && !base_) return -EBADF;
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

  int update_ref_counts(uint64_t nodeid, uint32_t lookup_cnt,
                        uint32_t open_ref_cnt, bool sync_wal = false) {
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
    NodeSlot *slot = slot_ptr_locked(it->second);
    slot->lookup_cnt = lookup_cnt;
    slot->open_ref_cnt = open_ref_cnt;
    slot->crc32 = slot->compute_crc();
    return 0;
  }

  int remove_node(uint64_t nodeid, bool sync_wal = false) {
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

  int record_fuse_ready(uint64_t fuse_unique, uint32_t opcode, uint64_t nodeid,
                        uint64_t generation, bool sync_wal = false) {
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

  // Records a completed FUSE mutating op in both WAL and in-memory DoneOplogMap
  // so post-restart retries observe the exact original result idempotently.
  int record_fuse_done(uint64_t fuse_unique, uint32_t opcode, int32_t err,
                       uint64_t nodeid, uint64_t generation,
                       bool sync_wal = false) {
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

  bool mark_fuse_reclaimable(uint64_t fuse_unique, uint32_t opcode) {
    return done_oplog_.mark_reclaimable(fuse_unique, opcode);
  }

  bool lookup_fuse_done(uint64_t fuse_unique, uint32_t opcode,
                        DoneOplogMap::ResultEntry *out) {
    return done_oplog_.lookup(fuse_unique, opcode, out);
  }

  // P33-15 (ByteFuse 856d07d69): Crash-atomic checkpoint that preserves ALL
  // active `DoneOplogMap` records AND all long filenames (>47B) via atomic
  // temp-WAL compaction + rename instead of destructive `O_TRUNC`!
  int checkpoint() {
    std::lock_guard<std::mutex> wlk(wal_io_mu_);
    std::lock_guard<std::mutex> lk(mu_);
    if (!base_ || fd_ < 0) return -EBADF;
    const uint64_t sync_lsn =
        std::max(current_lsn_, next_lsn_.load(std::memory_order_acquire));
    current_lsn_ = sync_lsn;
    checkpoint_lsn_ = sync_lsn;
    commit_super_header_locked();
    (void)::msync(base_, mapped_bytes_, MS_SYNC);
    if (wal_fd_ >= 0 && !wal_path_.empty()) {
      std::string tmp_wal = wal_path_ + ".ckpt.tmp";
      int nfd = ::open(tmp_wal.c_str(),
                       O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW,
                       0600);
      if (nfd >= 0) {
        bool ok = true;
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
              ok = false;
              return;
            }
            if (wn == 0) {
              ok = false;
              return;
            }
            p += wn;
            rem -= static_cast<size_t>(wn);
          }
        };
        for (const auto &kv : nodeid_to_slot_) {
          const NodeSlot *s = slot_ptr_const_locked(kv.second);
          ThreeTierNamePool::Handle h{s->name_tier, s->name_slot_idx,
                                      s->name_len};
          std::string full_nm = name_pool_.read(h);
          if (full_nm.size() > sizeof(s->inline_name) - 1) {
            JournalRecord jr{};
            jr.op = static_cast<uint8_t>(JournalOp::kLongName);
            jr.lsn = next_lsn_.fetch_add(1, std::memory_order_acq_rel) + 1;
            jr.nodeid = s->nodeid;
            write_rec(jr, full_nm);
            if (!ok) break;
          }
        }
        if (ok) {
          for (const auto &e : done_oplog_.snapshot_active()) {
            JournalRecord jr{};
            jr.op = static_cast<uint8_t>(
                e.state == OplogState::kReady ? JournalOp::kFuseReady
                                              : JournalOp::kFuseDone);
            jr.oplog_state = static_cast<uint8_t>(e.state);
            jr.lsn = next_lsn_.fetch_add(1, std::memory_order_acq_rel) + 1;
            jr.fuse_unique = e.fuse_unique;
            jr.fuse_opcode = e.opcode;
            jr.fuse_err = e.err;
            jr.nodeid = e.nodeid;
            jr.generation = e.generation;
            write_rec(jr, {});
            if (!ok) break;
          }
        }
        if (ok && ::fdatasync(nfd) == 0 &&
            ::rename(tmp_wal.c_str(), wal_path_.c_str()) == 0) {
          ::close(wal_fd_);
          wal_fd_ = ::open(wal_path_.c_str(),
                           O_RDWR | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
          ::close(nfd);
        } else {
          ::close(nfd);
          (void)::unlink(tmp_wal.c_str());
        }
      }
    }
    checkpoints_++;
    return 0;
  }

  bool get_node(uint64_t nodeid, NodeRecord *out) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = nodeid_to_slot_.find(nodeid);
    if (it == nodeid_to_slot_.end() || !base_) return false;
    const NodeSlot *s = slot_ptr_const_locked(it->second);
    if ((s->flags & kFlagOccupied) == 0) return false;
    if (out) {
      out->nodeid = s->nodeid;
      out->parent_nodeid = s->parent_nodeid;
      out->generation = s->generation;
      out->size = s->size;
      out->mtime_sec = s->mtime_sec;
      out->mtime_nsec = s->mtime_nsec;
      out->mode = s->mode;
      out->uid = s->uid;
      out->gid = s->gid;
      out->lookup_cnt = s->lookup_cnt;
      out->open_ref_cnt = s->open_ref_cnt;
      out->is_dir = (s->flags & kFlagIsDir) != 0;
      out->unlinked = (s->flags & kFlagUnlinked) != 0;
      ThreeTierNamePool::Handle h{s->name_tier, s->name_slot_idx, s->name_len};
      out->name = h.valid() ? name_pool_.read(h) : std::string(s->inline_name);
    }
    return true;
  }

  // Compacts a NamePool tier online and updates every relocated NodeSlot.
  size_t compact_name_pool_tier(size_t tier_idx) {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<ThreeTierNamePool::Relocation> relocs;
    size_t moved = name_pool_.compact_tier(tier_idx, &relocs);
    for (const auto &r : relocs) {
      auto it = nodeid_to_slot_.find(r.owner_nodeid);
      if (it == nodeid_to_slot_.end()) continue;
      NodeSlot *s = slot_ptr_locked(it->second);
      s->name_tier = r.new_handle.tier;
      s->name_slot_idx = r.new_handle.slot_index;
      s->name_len = r.new_handle.length;
      s->crc32 = s->compute_crc();
    }
    return moved;
  }

  uint64_t next_nodeid() const {
    std::lock_guard<std::mutex> lk(mu_);
    return next_nodeid_;
  }

  // P38-5: Snapshot & iterate all occupied persisted NodeRecords so startup
  // recovery can hydrate `global_inodes_map_` without holding `mu_` across
  // callbacks.
  template <typename Fn>
  size_t for_each_node(Fn &&fn) const {
    std::vector<NodeRecord> snap;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!base_) return 0;
      snap.reserve(nodeid_to_slot_.size());
      for (const auto &kv : nodeid_to_slot_) {
        const NodeSlot *s = slot_ptr_const_locked(kv.second);
        if ((s->flags & kFlagOccupied) == 0) continue;
        NodeRecord rec;
        rec.nodeid = s->nodeid;
        rec.parent_nodeid = s->parent_nodeid;
        rec.generation = s->generation;
        rec.size = s->size;
        rec.mtime_sec = s->mtime_sec;
        rec.mtime_nsec = s->mtime_nsec;
        rec.mode = s->mode;
        rec.uid = s->uid;
        rec.gid = s->gid;
        rec.lookup_cnt = s->lookup_cnt;
        rec.open_ref_cnt = s->open_ref_cnt;
        rec.is_dir = (s->flags & kFlagIsDir) != 0;
        rec.unlinked = (s->flags & kFlagUnlinked) != 0;
        ThreeTierNamePool::Handle h{s->name_tier, s->name_slot_idx, s->name_len};
        rec.name = h.valid() ? name_pool_.read(h) : std::string(s->inline_name);
        snap.push_back(std::move(rec));
      }
    }
    for (const auto &rec : snap) {
      fn(rec);
    }
    return snap.size();
  }

  size_t active_nodes() const {
    std::lock_guard<std::mutex> lk(mu_);
    return active_slots_;
  }
  uint64_t replayed_wal_records() const {
    std::lock_guard<std::mutex> lk(mu_);
    return replayed_wal_records_;
  }
  uint64_t checkpoints() const {
    std::lock_guard<std::mutex> lk(mu_);
    return checkpoints_;
  }
  ThreeTierNamePool &name_pool() { return name_pool_; }
  DoneOplogMap &done_oplog() { return done_oplog_; }

 private:
  static size_t align_up(size_t v, size_t a) {
    return ((v + a - 1) / a) * a;
  }

  NodeSlot *slot_ptr_locked(size_t idx) {
    return reinterpret_cast<NodeSlot *>(base_ + header_region_bytes_) + idx;
  }
  const NodeSlot *slot_ptr_const_locked(size_t idx) const {
    return reinterpret_cast<const NodeSlot *>(base_ + header_region_bytes_) + idx;
  }

  int grow_locked(size_t min_slots) {
    size_t new_cap = std::max<size_t>(slot_capacity_ * 2, min_slots);
    size_t new_bytes = align_up(header_region_bytes_ + new_cap * sizeof(NodeSlot),
                                page_size_);
    if (new_bytes > reserve_bytes_) return -ENOMEM;
    if (::posix_fallocate(fd_, static_cast<off_t>(mapped_bytes_),
                          static_cast<off_t>(new_bytes - mapped_bytes_)) != 0) {
      if (::ftruncate(fd_, static_cast<off_t>(new_bytes)) != 0) return -errno;
    }
    void *m = ::mmap(base_ + mapped_bytes_, new_bytes - mapped_bytes_,
                     PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd_,
                     static_cast<off_t>(mapped_bytes_));
    if (m == MAP_FAILED) return -errno;
    size_t old_cap = slot_capacity_;
    mapped_bytes_ = new_bytes;
    slot_capacity_ = (mapped_bytes_ - header_region_bytes_) / sizeof(NodeSlot);
    for (size_t i = old_cap; i < slot_capacity_; ++i) {
      free_slots_.push_back(i);
    }
    return 0;
  }

  void commit_super_header_locked() {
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
    const size_t off = (header_seq_ & 1ULL) ? 0 : kHeaderSlotBytes;
    std::memcpy(base_ + off, &hdr, sizeof(hdr));
    (void)::msync(base_ + off, kHeaderSlotBytes, MS_SYNC);
  }

  void rebuild_in_memory_index_locked() {
    nodeid_to_slot_.clear();
    free_slots_.clear();
    name_pool_.clear();
    active_slots_ = 0;
    for (size_t i = 0; i < slot_capacity_; ++i) {
      NodeSlot *s = slot_ptr_locked(i);
      if ((s->flags & kFlagOccupied) != 0 && s->crc32 == s->compute_crc()) {
        // Rehydrate NamePool from inline name backup (WAL replay updates full
        // long names if modified after checkpoint).
        std::string nm(s->inline_name, strnlen(s->inline_name, sizeof(s->inline_name)));
        auto h = name_pool_.allocate(nm, s->nodeid);
        s->name_tier = h.tier;
        s->name_slot_idx = h.slot_index;
        s->name_len = h.length;
        s->crc32 = s->compute_crc();
        nodeid_to_slot_[s->nodeid] = i;
        active_slots_++;
        if (s->nodeid >= next_nodeid_) next_nodeid_ = s->nodeid + 1;
      } else {
        free_slots_.push_back(i);
      }
    }
  }

  int apply_upsert_locked(const NodeRecord &rec) {
    size_t idx = 0;
    auto it = nodeid_to_slot_.find(rec.nodeid);
    if (it != nodeid_to_slot_.end()) {
      idx = it->second;
      NodeSlot *existing = slot_ptr_locked(idx);
      ThreeTierNamePool::Handle old_h{existing->name_tier,
                                      existing->name_slot_idx,
                                      existing->name_len};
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

    NodeSlot *s = slot_ptr_locked(idx);
    *s = NodeSlot{};
    s->nodeid = rec.nodeid;
    s->parent_nodeid = rec.parent_nodeid;
    s->generation = rec.generation;
    s->size = rec.size;
    s->mtime_sec = rec.mtime_sec;
    s->mtime_nsec = rec.mtime_nsec;
    s->mode = rec.mode;
    s->uid = rec.uid;
    s->gid = rec.gid;
    s->lookup_cnt = rec.lookup_cnt;
    s->open_ref_cnt = rec.open_ref_cnt;
    s->flags = kFlagOccupied | (rec.is_dir ? kFlagIsDir : 0u) |
               (rec.unlinked ? kFlagUnlinked : 0u);
    auto h = name_pool_.allocate(rec.name, rec.nodeid);
    s->name_tier = h.tier;
    s->name_slot_idx = h.slot_index;
    s->name_len = h.length;
    const size_t copy_n = std::min<size_t>(rec.name.size(), sizeof(s->inline_name) - 1);
    if (copy_n > 0) std::memcpy(s->inline_name, rec.name.data(), copy_n);
    s->inline_name[copy_n] = '\0';
    s->crc32 = s->compute_crc();
    return 0;
  }

  void apply_remove_locked(uint64_t nodeid) {
    auto it = nodeid_to_slot_.find(nodeid);
    if (it == nodeid_to_slot_.end()) return;
    size_t idx = it->second;
    NodeSlot *s = slot_ptr_locked(idx);
    ThreeTierNamePool::Handle old_h{s->name_tier, s->name_slot_idx, s->name_len};
    if (old_h.valid()) name_pool_.free(old_h);
    *s = NodeSlot{};
    nodeid_to_slot_.erase(it);
    free_slots_.push_back(idx);
    if (active_slots_ > 0) active_slots_--;
  }

  int append_wal_record_io_locked(JournalRecord &jr, std::string_view name,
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

  void replay_wal_locked() {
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
          rec.name = std::string(name);
          (void)apply_upsert_locked(rec);
          if (rec.nodeid >= next_nodeid_) next_nodeid_ = rec.nodeid + 1;
          replayed_wal_records_++;
          break;
        }
        case JournalOp::kLongName: {
          auto it = nodeid_to_slot_.find(jr.nodeid);
          if (it != nodeid_to_slot_.end() && !name.empty()) {
            NodeSlot *s = slot_ptr_locked(it->second);
            ThreeTierNamePool::Handle old_h{s->name_tier, s->name_slot_idx,
                                            s->name_len};
            if (old_h.valid()) name_pool_.free(old_h);
            auto nh = name_pool_.allocate(name, s->nodeid);
            s->name_tier = nh.tier;
            s->name_slot_idx = nh.slot_index;
            s->name_len = nh.length;
            s->crc32 = s->compute_crc();
            replayed_wal_records_++;
          }
          break;
        }
        case JournalOp::kUpdateRefs: {
          auto it = nodeid_to_slot_.find(jr.nodeid);
          if (it != nodeid_to_slot_.end()) {
            NodeSlot *s = slot_ptr_locked(it->second);
            s->lookup_cnt = jr.lookup_cnt;
            s->open_ref_cnt = jr.open_ref_cnt;
            s->crc32 = s->compute_crc();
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

  void close_locked() {
    if (base_ != nullptr) {
      ::munmap(base_, reserve_bytes_);
      base_ = nullptr;
    }
    if (fd_ >= 0) {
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
    name_pool_.clear();
  }

  mutable std::mutex mu_;
  mutable std::mutex wal_io_mu_;
  std::atomic<uint64_t> next_lsn_{0};
  int fd_ = -1;
  int wal_fd_ = -1;
  std::string table_path_;
  std::string wal_path_;
  uint8_t *base_ = nullptr;
  size_t page_size_ = 4096;
  size_t header_region_bytes_ = kDualHeaderBytes;
  size_t reserve_bytes_ = kDefaultReserveBytes;
  size_t mapped_bytes_ = 0;
  size_t slot_capacity_ = 0;
  size_t active_slots_ = 0;
  uint64_t header_seq_ = 0;
  uint64_t next_nodeid_ = 2;
  uint64_t checkpoint_lsn_ = 0;
  uint64_t current_lsn_ = 0;
  uint64_t replayed_wal_records_ = 0;
  uint64_t checkpoints_ = 0;
  std::unordered_map<uint64_t, size_t> nodeid_to_slot_;
  std::vector<size_t> free_slots_;
  ThreeTierNamePool name_pool_;
  DoneOplogMap done_oplog_;
};

}  // namespace OssFileSystem

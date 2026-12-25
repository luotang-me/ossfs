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
#include <stddef.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <deque>
#include <limits>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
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
uint32_t crc32_ieee(const void *data, size_t len);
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

  struct Relocation {
    uint64_t owner_nodeid = 0;
    Handle old_handle;
    Handle new_handle;
  };

  ThreeTierNamePool();

  Handle allocate(std::string_view name, uint64_t owner_nodeid);
  std::string read(Handle h) const;
  void free(Handle h);
  size_t compact_tier(size_t tier_idx,
                      std::vector<Relocation> *relocations_out = nullptr);
  TierStats stats(size_t tier_idx) const;
  void clear();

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
struct DoneOplogResultEntry {
  uint64_t fuse_unique = 0;
  uint32_t opcode = 0;
  int32_t err = 0;
  uint64_t nodeid = 0;
  uint64_t generation = 0;
  uint64_t recorded_ns = 0;
  OplogState state = OplogState::kDone;
};

class DoneOplogMap {
 public:
  using ResultEntry = DoneOplogResultEntry;

  explicit DoneOplogMap(size_t max_entries = 65536, uint64_t ttl_sec = 300);

  void record_ready(uint64_t fuse_unique, uint32_t opcode,
                    uint64_t nodeid = 0, uint64_t generation = 0,
                    uint64_t override_now_ns = 0);

  void record(uint64_t fuse_unique, uint32_t opcode, int32_t err,
              uint64_t nodeid = 0, uint64_t generation = 0,
              uint64_t override_now_ns = 0,
              OplogState st = OplogState::kDone);

  bool mark_reclaimable(uint64_t fuse_unique, uint32_t opcode);
  std::vector<ResultEntry> snapshot_active() const;
  bool lookup(uint64_t fuse_unique, uint32_t opcode, ResultEntry *out,
              uint64_t override_now_ns = 0);
  size_t size() const;
  uint64_t dedup_hits() const;
  void clear();

 private:
  static uint64_t make_key(uint64_t fuse_unique, uint32_t opcode) {
    // Mix opcode into upper bits while preserving full uniqueness via FNV mix
    return fuse_unique ^ (static_cast<uint64_t>(opcode) * 0x9E3779B97F4A7C15ULL);
  }

  static uint64_t steady_now_ns();
  void evict_locked(uint64_t now);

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
  static constexpr uint32_t kVersion = 2;  // P43-1: A/B double-buffered NodeSlotAB
  static constexpr size_t kHeaderSlotBytes = 4096;
  static constexpr size_t kDualHeaderBytes = 2 * kHeaderSlotBytes;
  static constexpr size_t kDefaultReserveBytes = 64ULL * 1024 * 1024;

  static constexpr uint32_t kFlagOccupied = 1u << 0;
  static constexpr uint32_t kFlagIsDir = 1u << 1;
  static constexpr uint32_t kFlagUnlinked = 1u << 2;
  static constexpr uint32_t kFlagIsSymlink = 1u << 3;
  static constexpr uint32_t kFlagDeleted = 1u << 4;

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
  static_assert(sizeof(SuperHeader) == 64, "SuperHeader must remain 64 bytes");

  // P47-2: Backwards-compatible header extension placed at offset 64 inside
  // each 4 KiB SuperHeader page (leaves SuperHeader[0..63] byte-identical for
  // flatmap_tool.py & OfflineCacheInspector).
  struct SuperHeaderExt {
    static constexpr uint32_t kExtMagic = 0x4E544558u;  // "NTEX"
    static constexpr uint32_t kExtVersion = 1;
    uint32_t ext_magic = kExtMagic;
    uint32_t ext_version = kExtVersion;
    uint64_t reserved_va_bytes = 0;
    uint32_t crc32 = 0;
    uint32_t pad = 0;

    uint32_t compute_crc() const {
      return p32_crc::crc32_ieee(this, offsetof(SuperHeaderExt, crc32));
    }
  };
  static constexpr size_t kSuperHeaderExtOffset = 64;

  struct ReclaimStats {
    size_t processed_slots = 0;
    size_t candidate_pages = 0;
    size_t reclaimed_pages = 0;
    size_t reclaimed_bytes = 0;
    size_t failed_ranges = 0;
  };
  static constexpr size_t kUnlimitedReclaimBytes =
      std::numeric_limits<size_t>::max();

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
    uint64_t slot_seq = 0;      // P43-1: Monotonic per-slot A/B version
    char inline_name[40] = {};  // Fast inline preview + crash recovery backup

    uint32_t compute_crc() const {
      uint32_t c1 = p32_crc::crc32_ieee(this, offsetof(NodeSlot, crc32));
      uint32_t c2 = p32_crc::crc32_ieee(&slot_seq,
                                        sizeof(slot_seq) + sizeof(inline_name));
      return c1 ^ (c2 * 2654435761u);
    }
  };
  static_assert(sizeof(NodeSlot) == 128, "NodeSlot must be 128 bytes");

  // P43-1: A/B double-buffered slot prevents mid-update tearing on crash.
  struct alignas(64) NodeSlotAB {
    NodeSlot copies[2];
  };
  static_assert(sizeof(NodeSlotAB) == 256, "NodeSlotAB must be 256 bytes");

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
    uint8_t is_symlink = 0;
    uint8_t reserved_pad = 0;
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
    bool is_symlink = false;
    std::string name;
  };

  MmapNodeTable() = default;
  ~MmapNodeTable() { close(); }

  MmapNodeTable(const MmapNodeTable &) = delete;
  MmapNodeTable &operator=(const MmapNodeTable &) = delete;

  int open_or_recover(const std::string &table_path,
                      const std::string &wal_path,
                      size_t initial_slots = 256,
                      size_t max_reserve_bytes = kDefaultReserveBytes);

  void close();
  bool is_open() const;

  int upsert_node(const NodeRecord &rec, bool sync_wal = false);
  int update_ref_counts(uint64_t nodeid, uint32_t lookup_cnt,
                        uint32_t open_ref_cnt, bool sync_wal = false);
  int remove_node(uint64_t nodeid, bool sync_wal = false);

  int record_fuse_ready(uint64_t fuse_unique, uint32_t opcode, uint64_t nodeid,
                        uint64_t generation, bool sync_wal = false);
  int record_fuse_done(uint64_t fuse_unique, uint32_t opcode, int32_t err,
                       uint64_t nodeid, uint64_t generation,
                       bool sync_wal = false);

  bool mark_fuse_reclaimable(uint64_t fuse_unique, uint32_t opcode) {
    return done_oplog_.mark_reclaimable(fuse_unique, opcode);
  }

  bool lookup_fuse_done(uint64_t fuse_unique, uint32_t opcode,
                        DoneOplogMap::ResultEntry *out) {
    return done_oplog_.lookup(fuse_unique, opcode, out);
  }

  int checkpoint(uint64_t deadline_ms = 0);
  size_t reclaim_free_pages(size_t max_reclaim_bytes = kUnlimitedReclaimBytes,
                            ReclaimStats *stats_out = nullptr);
  bool get_node(uint64_t nodeid, NodeRecord *out) const;
  size_t compact_name_pool_tier(size_t tier_idx);

  size_t reserved_va_bytes() const {
    std::lock_guard<std::mutex> lk(mu_);
    return reserve_bytes_;
  }
  size_t slot_capacity() const {
    std::lock_guard<std::mutex> lk(mu_);
    return slot_capacity_;
  }
  uint64_t va_expansions() const {
    std::lock_guard<std::mutex> lk(mu_);
    return va_expansions_;
  }
  size_t pending_reclaim_slots_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return pending_reclaim_slots_.size();
  }
  size_t total_reclaimed_bytes() const {
    std::lock_guard<std::mutex> lk(mu_);
    return total_reclaimed_bytes_;
  }

  uint64_t next_nodeid() const {
    std::lock_guard<std::mutex> lk(mu_);
    return next_nodeid_;
  }

  uint64_t equal_seq_corruptions() const {
    std::lock_guard<std::mutex> lk(mu_);
    return equal_seq_corruptions_;
  }

  std::vector<NodeRecord> snapshot_nodes() const;

  template <typename Fn>
  size_t for_each_node(Fn &&fn) const {
    auto snap = snapshot_nodes();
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
  // P55 (P3-09): Check whether `nodeid` has been permanently tombstoned via
  // remove_node() so stale re-upserts cannot resurrect deleted nodeids.
  bool is_deleted_nodeid(uint64_t nodeid) const {
    std::lock_guard<std::mutex> lk(mu_);
    return deleted_nodeids_.count(nodeid) > 0;
  }
  uint64_t slow_sync_warnings() const {
    return slow_sync_warnings_.load(std::memory_order_relaxed);
  }
  ThreeTierNamePool &name_pool() { return name_pool_; }
  DoneOplogMap &done_oplog() { return done_oplog_; }

 private:
  static size_t align_up(size_t v, size_t a) {
    return ((v + a - 1) / a) * a;
  }

  NodeSlotAB *slot_ab_ptr_locked(size_t idx) {
    return reinterpret_cast<NodeSlotAB *>(base_ + header_region_bytes_) + idx;
  }
  const NodeSlotAB *slot_ab_ptr_const_locked(size_t idx) const {
    return reinterpret_cast<const NodeSlotAB *>(base_ + header_region_bytes_) +
           idx;
  }

  int pick_valid_ab_copy_const_locked(size_t idx) const;
  NodeSlot read_active_slot_const_locked(size_t idx) const;
  NodeSlot read_active_slot_locked(size_t idx) {
    return read_active_slot_const_locked(idx);
  }
  static void fsync_parent_dir(const std::string &path);
  void write_slot_ab_locked(size_t idx, const NodeSlot &in_next);
  int grow_locked(size_t min_slots);
  int commit_super_header_locked();
  void rebuild_in_memory_index_locked();
  int apply_upsert_locked(const NodeRecord &rec);
  void apply_remove_locked(uint64_t nodeid);
  int append_wal_record_io_locked(JournalRecord &jr, std::string_view name,
                                  bool sync_wal);
  void replay_wal_locked();
  void close_locked();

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
  uint64_t equal_seq_corruptions_ = 0;
  uint64_t va_expansions_ = 0;
  size_t total_reclaimed_bytes_ = 0;
  std::unordered_map<uint64_t, size_t> nodeid_to_slot_;
  std::unordered_set<uint64_t> deleted_nodeids_;
  std::atomic<uint64_t> slow_sync_warnings_{0};
  std::vector<size_t> free_slots_;
  // P68 (G63-P1-18): Hold tombstoned slots until synced/checkpointed so an
  // immediate reuse cannot overwrite an unflushed kFlagDeleted tombstone!
  std::vector<size_t> unflushed_tombstone_slots_;
  std::deque<size_t> pending_reclaim_slots_;
  std::unordered_set<size_t> pending_reclaim_set_;
  ThreeTierNamePool name_pool_;
  DoneOplogMap done_oplog_;
};

}  // namespace OssFileSystem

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

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {

struct PersistedNodeRecord {
  uint64_t nodeid = 0;
  uint64_t parent_nodeid = 0;
  uint64_t size = 0;
  int64_t mtime_sec = 0;
  int64_t mtime_nsec = 0;
  uint32_t mode = 0;
  bool is_dir = false;
  bool is_hidden = false;
  std::string path;
  std::string etag;
};

// Crash-safe A/B dual-copy mmap persistence slot table on tmpfs/local storage
// (inspired by ByteFuse NodePersistTable).
//
// Layout:
//   - Page 0 (4096 bytes): Header with magic, format_version, slot_count, and
//     monotonic block-reserved next_nodeid_watermark (never collides after SIGKILL).
//   - Slot i (1024 bytes = 2 x 512B A/B SlotCopy):
//     Writers always write into inactive copy (next_seq & 1), compute CRC32,
//     issue a release fence, and atomically publish `seq = next_seq`.
//     If SIGKILL interrupts a write mid-copy, the alternate copy still holds a
//     valid CRC32 + prior seq, guaranteeing torn-write-free recovery.
class MmapPersistSlotTable {
 public:
  static constexpr uint32_t kFormatVersion = 1;
  static constexpr size_t kHeaderBytes = 4096;
  static constexpr size_t kSlotCopyBytes = 512;
  static constexpr size_t kSlotPairBytes = 1024;
  static constexpr uint64_t kNodeIdReserveBlock = 256;
  static constexpr size_t kDefaultSlots = 4096;

  MmapPersistSlotTable() = default;
  ~MmapPersistSlotTable();

  MmapPersistSlotTable(const MmapPersistSlotTable &) = delete;
  MmapPersistSlotTable &operator=(const MmapPersistSlotTable &) = delete;

  // Opens (or creates) the backing file and mmaps it MAP_SHARED. If an existing
  // valid header is found, recovers all valid CRC32 A/B slots and restores the
  // monotonic nodeid watermark (advancing it past any active nodeid).
  int open_or_create(const std::string &file_path,
                     size_t slot_count = kDefaultSlots);
  void close();

  bool is_open() const {
    return base_ != nullptr;
  }

  // Persists or updates a node record into its A/B slot (crash-safe dual copy).
  bool upsert(const PersistedNodeRecord &rec);

  // Marks a node slot deleted (publishes an inactive A/B copy with higher seq).
  bool remove_by_path(const std::string &path);

  // Reserves the next monotonically increasing nodeid (persisting block
  // watermarks in the mmap header so restarts after SIGKILL never reuse IDs).
  uint64_t allocate_nodeid();

  // Returns the current persisted nodeid watermark.
  uint64_t nodeid_watermark() const;

  // Returns all valid records recovered on open_or_create().
  const std::vector<PersistedNodeRecord> &recovered_records() const {
    return recovered_;
  }

  // Re-scans the mmap table directly (useful for verification & diagnostics).
  std::vector<PersistedNodeRecord> scan_live_records() const;

  size_t active_slot_count() const;
  size_t recovered_slot_count() const {
    return recovered_.size();
  }
  uint64_t torn_copies_skipped() const {
    return torn_copies_skipped_;
  }
  size_t capacity() const {
    return slot_count_;
  }
  const std::string &file_path() const {
    return file_path_;
  }

  // Test hook: intentionally corrupts one copy of the slot for `path` (e.g.
  // simulating a mid-write SIGKILL torn copy) to verify A/B recovery picks the
  // intact sibling copy.
  bool corrupt_copy_for_test(const std::string &path, int copy_idx);

  // P16-C2 (Bidirectional Hot-Downgrade): Rewrites header format_version and
  // re-checksums active A/B slots in place with msync/fsync so an older binary
  // can cleanly resume from this mmap slot table.
  bool rewrite_layout_in_place(uint32_t target_format_version,
                               std::string *err_out = nullptr);
  uint32_t format_version() const;

  std::string format_status_json() const;

 private:
  struct Header;
  struct SlotCopy;
  struct SlotPair;

  static uint32_t compute_crc32(const uint8_t *data, size_t len);
  static bool validate_copy(const SlotCopy &c);
  static void write_copy(SlotCopy *dst, uint64_t next_seq, uint32_t flags,
                         const PersistedNodeRecord &rec);

  Header *header() const;
  SlotPair *slot_at(size_t idx) const;

  std::string file_path_;
  int fd_ = -1;
  uint8_t *base_ = nullptr;
  size_t mapped_bytes_ = 0;
  size_t slot_count_ = 0;

  mutable std::mutex mu_;
  std::unordered_map<std::string, size_t> path_to_slot_;
  std::vector<size_t> free_slots_;
  uint64_t local_next_nodeid_ = 2;
  uint64_t local_reserved_limit_ = 2;
  std::vector<PersistedNodeRecord> recovered_;
  uint64_t torn_copies_skipped_ = 0;
};

}  // namespace OssFileSystem

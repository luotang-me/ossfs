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
#include <condition_variable>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "admission_policy.h"
#include "cache_engine.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace engine {

// Fixed-slot 4 KiB-aligned persistent block cache engine running atop ANY
// IStorageIoEngine (single ext4/xfs file, raw NVMe block device, libaio,
// native io_uring, SPDK NVMe/bdev, or MemoryBlockIoEngine).
//
// On-disk layout:
//   [0, 4096)        : SuperBlock A (magic="OSS2CBK1", gen, geometry, CRC32C)
//   [4096, 8192)     : SuperBlock B (ping-pong mirror for crash-safe recovery)
//   [8192, data_off) : Meta Region (128B SlotMeta[], 32 slots per 4 KiB page)
//   [data_off, end)  : Data Region (slot_count × align_up(block_size, 4096))
//
// Key features:
//   - True batched data & metadata writes via IStorageIoEngine::submit_batch().
//   - Crash-safe dual-SuperBlock recovery + full Meta Region reload on startup.
//   - End-to-end Castagnoli CRC32C verification + silent bit-flip auto-evict.
//   - 3-tier watermark governance (L0 normal / L1 background reclaim+discard /
//     L2 synchronous emergency eviction) + optional WindowedTinyLfu admission.
//   - Online & on-demand physical integrity scrubbing via run_scrub().
class ChunkBlockCacheEngine : public ICacheEngine {
 public:
  static constexpr uint64_t kSuperMagic = 0x314B42433253534FULL;  // "OSS2CBK1"
  static constexpr uint32_t kFormatVersion = 1;
  static constexpr uint32_t kSlotMagic = 0x544F4C53u;  // "SLOT"
  static constexpr uint64_t kSuperBlockBytes = 4096ULL;
  static constexpr uint64_t kMetaRegionOffset = 8192ULL;

  enum class CrcVerifyMode : uint8_t {
    kAlways = 0,       // Verify CRC32C on every read
    kOncePerBoot = 1,  // Lazy verify once per boot/restart, then skip in-boot
    kOff = 2,          // Disable read-path CRC32C checks
  };

  static CrcVerifyMode parse_crc_verify_mode(std::string_view s) {
    if (s == "once_per_boot" || s == "once-per-boot" || s == "lazy" ||
        s == "boot") {
      return CrcVerifyMode::kOncePerBoot;
    }
    if (s == "off" || s == "none" || s == "false" || s == "0") {
      return CrcVerifyMode::kOff;
    }
    return CrcVerifyMode::kAlways;
  }

  static const char *crc_verify_mode_name(CrcVerifyMode m) {
    switch (m) {
      case CrcVerifyMode::kOncePerBoot:
        return "once_per_boot";
      case CrcVerifyMode::kOff:
        return "off";
      case CrcVerifyMode::kAlways:
      default:
        return "always";
    }
  }

  struct Options {
    uint64_t block_size = 1024ULL * 1024;
    uint64_t max_bytes = 2ULL * 1024 * 1024 * 1024;
    bool verify_crc32c = true;
    CrcVerifyMode crc_verify_mode = CrcVerifyMode::kAlways;
    bool fsync_meta = false;
    bool async_meta_flush = true;  // Coalesce dirty 4K SlotMeta pages when !fsync_meta
    uint32_t meta_flush_interval_ms = 50;
    bool enable_discard = false;
    AdmissionPolicyKind admission_policy = AdmissionPolicyKind::kAlways;
    double admission_warmup_ratio = 0.50;
    uint64_t seq_cutoff_bytes = 4ULL * 1024 * 1024;
    uint32_t watermark_l1_pct = 75;
    uint32_t watermark_l2_pct = 90;
    uint32_t watermark_hysteresis_pct = 5;
    bool enable_bg_reclaim = true;
    uint32_t bg_reclaim_interval_ms = 500;
    // Bounded high-priority slot reservation (0..50%) & per-scope byte quota.
    uint32_t high_priority_reserve_pct = 0;
    uint64_t default_scope_quota_bytes = 0;
    // Streaming sequential read-ahead & partial-block coalescing buffer
    // (eliminates O_DIRECT QD=1 serialization & 64K sub-block read amplification).
    uint32_t read_cache_blocks = 16;
    uint32_t seq_readahead_blocks = 4;
  };

  ChunkBlockCacheEngine(std::shared_ptr<storage::IStorageIoEngine> io,
                        Options opts);
  ~ChunkBlockCacheEngine() override;

  DiskCacheEngineKind engine_kind() const override {
    return DiskCacheEngineKind::kChunkBlock;
  }
  std::string engine_name() const override { return "chunk_block"; }
  int init() override;
  void shutdown() override;
  bool is_healthy() const override {
    return initialized_.load(std::memory_order_acquire) && io_ &&
           io_->is_open();
  }
  uint64_t block_size() const override { return block_size_; }

  ssize_t read_block(const TierCacheKey &key, uint64_t off_in_blk, void *dst,
                     size_t len, TierReadContext *ctx) override;
  size_t read_blocks_batch(std::vector<BlockReadItem> &items) override;
  int put_block(const TierCacheKey &key, const void *data, size_t len,
                const TierReadContext *ctx = nullptr) override;
  int put_blocks_batch(const std::vector<BlockWriteItem> &items) override;
  bool contains_block(const TierCacheKey &key) const override;
  void invalidate_file(std::string_view scope, std::string_view path,
                       std::string_view version = {}) override;
  void clear() override;

  bool lookup_cached_block_crc(const TierCacheKey &key, uint32_t *crc_out,
                               uint32_t *len_out) override;

  DiskWatermarkLevel watermark_level() const override;
  size_t reclaim_bytes(uint64_t target_bytes) override;
  size_t run_scrub(size_t max_slots) override;
  int flush_meta() override;

  // Offline read-only diagnostics inspector for ossfs2-cache-parser --chunk-block.
  static int inspect_offline_json(const std::string &path, bool verify_data,
                                  std::string *json_out,
                                  std::string *err_out = nullptr);

  std::shared_ptr<storage::IStorageIoEngine> io_engine() const override {
    return io_;
  }
  CacheEngineStats engine_stats() const override;
  std::string stats_json() const override;
  void append_prometheus_metrics(std::string &out,
                                 const std::string &prefix) const override;

  // Geometry accessors (useful for diagnostics & recovery tests):
  uint64_t slot_count() const { return slot_count_; }
  uint64_t slot_data_bytes() const { return slot_data_bytes_; }
  uint64_t meta_offset() const { return meta_offset_; }
  uint64_t data_offset() const { return data_offset_; }
  uint64_t superblock_generation() const {
    return sb_generation_.load(std::memory_order_relaxed);
  }
  uint64_t slot_data_offset(uint32_t slot_id) const {
    return data_offset_ + static_cast<uint64_t>(slot_id) * slot_data_bytes_;
  }
  bool lookup_slot_id(const TierCacheKey &key, uint32_t *slot_out) const;
  uint64_t read_cache_hits() const {
    return read_cache_hits_.load(std::memory_order_relaxed);
  }
  uint64_t readahead_blocks() const {
    return readahead_blocks_.load(std::memory_order_relaxed);
  }
  uint64_t boot_epoch_sec() const {
    return boot_epoch_sec_.load(std::memory_order_relaxed);
  }
  uint64_t crc_lazy_skips() const {
    return crc_lazy_skips_.load(std::memory_order_relaxed);
  }
  uint64_t scope_quota_evictions() const {
    return scope_quota_evictions_.load(std::memory_order_relaxed);
  }
  void set_scope_quota(std::string_view scope, uint64_t max_bytes);
  uint64_t scope_used_bytes(std::string_view scope) const;

 private:
  struct __attribute__((packed)) OnDiskSuperBlock {
    uint64_t magic = kSuperMagic;
    uint32_t version = kFormatVersion;
    uint32_t reserved0 = 0;
    uint64_t generation = 0;
    uint64_t uuid_hi = 0;
    uint64_t uuid_lo = 0;
    uint64_t slot_count = 0;
    uint64_t block_size = 0;
    uint64_t slot_data_bytes = 0;
    uint64_t meta_offset = 0;
    uint64_t meta_bytes = 0;
    uint64_t data_offset = 0;
    uint32_t crc32c = 0;
    uint32_t reserved1 = 0;
  };
  static_assert(sizeof(OnDiskSuperBlock) <= kSuperBlockBytes,
                "OnDiskSuperBlock must fit in 4 KiB");

  struct __attribute__((packed)) SlotMeta {
    uint32_t magic = kSlotMagic;
    uint8_t state = 0;  // 0 = free, 1 = occupied
    uint8_t reserved0[3] = {};
    uint64_t path_hash_hi = 0;
    uint64_t path_hash_lo = 0;
    uint64_t ver_hash_hi = 0;
    uint64_t ver_hash_lo = 0;
    uint64_t block_index = 0;
    uint64_t file_size = 0;
    uint64_t write_seq = 0;
    uint32_t valid_len = 0;
    uint32_t data_crc32c = 0;
    uint32_t meta_crc32c = 0;
    uint32_t reserved1 = 0;
    uint8_t pad[48] = {};
  };
  static_assert(sizeof(SlotMeta) == 128, "SlotMeta must be exactly 128 bytes");
  static constexpr uint32_t kSlotsPerMetaPage = 4096u / sizeof(SlotMeta);  // 32

  struct BlockKey {
    uint64_t path_hi = 0;
    uint64_t path_lo = 0;
    uint64_t block_index = 0;
    bool operator==(const BlockKey &o) const {
      return path_hi == o.path_hi && path_lo == o.path_lo &&
             block_index == o.block_index;
    }
  };
  struct BlockKeyHash {
    size_t operator()(const BlockKey &k) const noexcept {
      uint64_t h = k.path_hi ^ (k.path_lo * 0x9E3779B97F4A7C15ULL) ^
                   (k.block_index * 0xBF58476D1CE4E5B9ULL);
      return static_cast<size_t>(h ^ (h >> 33));
    }
  };
  struct PathKey {
    uint64_t path_hi = 0;
    uint64_t path_lo = 0;
    bool operator==(const PathKey &o) const {
      return path_hi == o.path_hi && path_lo == o.path_lo;
    }
  };
  struct PathKeyHash {
    size_t operator()(const PathKey &k) const noexcept {
      uint64_t h = k.path_hi ^ (k.path_lo * 0x9E3779B97F4A7C15ULL);
      return static_cast<size_t>(h ^ (h >> 33));
    }
  };

  struct SlotRuntime {
    SlotMeta meta{};
    std::atomic<uint32_t> pins{0};
    std::atomic<uint64_t> last_access_tick{0};
    std::atomic<uint8_t> verified_in_boot{0};
    uint64_t promoted_tick = 0;
    uint64_t scope_hash = 0;
    uint8_t priority = 0;
    bool writing = false;
    bool in_lru = false;
    std::list<uint32_t>::iterator lru_it;
  };

  struct ReadCacheEntry {
    uint32_t sid = 0;
    uint64_t write_seq = 0;
    uint32_t valid_len = 0;
    std::shared_ptr<const std::string> data;
    std::list<uint32_t>::iterator lru_it;
  };

  std::shared_ptr<const std::string> lookup_read_cache(uint32_t sid,
                                                       uint64_t write_seq,
                                                       bool consume_on_hit);
  bool has_read_cache(uint32_t sid, uint64_t write_seq) const;
  void insert_read_cache(uint32_t sid, uint64_t write_seq, uint32_t valid_len,
                         std::shared_ptr<const std::string> data);
  void erase_read_cache_slots(const std::vector<uint32_t> &sids);
  void clear_read_cache();

  static uint32_t compute_super_crc(const OnDiskSuperBlock &sb);
  static uint32_t compute_slot_crc(const SlotMeta &sm);
  static uint64_t mix_admission_hash(const BlockKey &bk);
  static uint64_t hash_scope_name(std::string_view scope);
  static uint64_t slot_meta_scope_hash(const SlotMeta &sm);
  static void set_slot_meta_scope_hash(SlotMeta *sm, uint64_t sh);
  CrcVerifyMode effective_crc_mode() const {
    if (!opts_.verify_crc32c) return CrcVerifyMode::kOff;
    return opts_.crc_verify_mode;
  }

  int load_or_format();
  int write_superblock(uint64_t generation, bool both_copies);
  int flush_meta_pages(const std::vector<uint32_t> &page_indices);
  int enqueue_or_flush_meta_pages(const std::vector<uint32_t> &page_indices,
                                  bool force_sync = false);
  int allocate_slot_locked(uint32_t *slot_out,
                           std::vector<uint32_t> *dirty_meta_pages,
                           std::vector<uint64_t> *discard_offsets,
                           uint8_t incoming_priority = 0,
                           uint64_t incoming_scope_hash = 0,
                           uint64_t incoming_bytes = 0);
  void enforce_scope_quota_locked(uint64_t scope_hash, uint64_t incoming_bytes,
                                  std::vector<uint32_t> *dirty_meta_pages,
                                  std::vector<uint64_t> *discard_offsets);
  void detach_slot_locked(uint32_t sid,
                          std::vector<uint32_t> *dirty_meta_pages);
  DiskWatermarkLevel compute_watermark_locked() const;
  void bg_reclaim_loop();

  std::shared_ptr<storage::IStorageIoEngine> io_;
  Options opts_;
  std::unique_ptr<ICacheAdmissionPolicy> admission_;

  uint64_t block_size_ = 1024ULL * 1024;
  uint64_t slot_data_bytes_ = 1024ULL * 1024;
  uint64_t slot_count_ = 0;
  uint64_t meta_offset_ = kMetaRegionOffset;
  uint64_t meta_bytes_ = 0;
  uint64_t data_offset_ = 0;
  uint64_t uuid_hi_ = 0;
  uint64_t uuid_lo_ = 0;

  std::atomic<bool> initialized_{false};
  std::atomic<uint64_t> sb_generation_{0};
  std::atomic<uint64_t> boot_epoch_sec_{0};
  std::atomic<uint64_t> write_seq_{0};
  std::atomic<uint64_t> clear_epoch_{0};
  std::atomic<uint64_t> access_clock_{1};
  std::atomic<DiskWatermarkLevel> watermark_{DiskWatermarkLevel::kL0Normal};

  mutable std::shared_mutex mu_;
  std::unique_ptr<SlotRuntime[]> slots_;
  std::vector<uint32_t> free_slots_;
  std::list<uint32_t> lru_;
  std::unordered_map<BlockKey, uint32_t, BlockKeyHash> key_index_;
  std::unordered_map<PathKey, std::unordered_set<uint32_t>, PathKeyHash>
      file_slots_;
  std::unordered_map<PathKey, uint64_t, PathKeyHash> path_epochs_;
  std::unordered_map<uint64_t, uint64_t> scope_quotas_;
  std::unordered_map<uint64_t, uint64_t> scope_used_bytes_;
  uint64_t occupied_slots_ = 0;
  uint64_t high_priority_slots_ = 0;
  uint64_t used_bytes_ = 0;
  uint32_t scrub_cursor_ = 0;

  // Debounced async metadata flush queue:
  std::mutex meta_dirty_mu_;
  std::unordered_set<uint32_t> pending_meta_pages_;
  std::atomic<bool> bg_running_{false};

  // Background L1 watermark reclaim, discard & async meta flush thread:
  std::mutex bg_mu_;
  std::condition_variable bg_cv_;
  bool bg_stopping_ = false;
  bool bg_reclaim_requested_ = false;
  std::thread bg_thread_;

  // Bounded streaming read-ahead & sub-block hot-read buffer:
  mutable std::mutex read_cache_mu_;
  std::list<uint32_t> read_cache_lru_;
  std::unordered_map<uint32_t, ReadCacheEntry> read_cache_;
  PathKey last_read_path_{};
  uint64_t last_read_blk_ = UINT64_MAX;
  uint32_t seq_streak_ = 0;

  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> misses_{0};
  std::atomic<uint64_t> read_cache_hits_{0};
  std::atomic<uint64_t> readahead_blocks_{0};
  std::atomic<uint64_t> puts_{0};
  std::atomic<uint64_t> batch_reads_{0};
  std::atomic<uint64_t> batch_puts_{0};
  std::atomic<uint64_t> meta_flushes_{0};
  std::atomic<uint64_t> evictions_{0};
  std::atomic<uint64_t> discards_{0};
  std::atomic<uint64_t> errors_{0};
  std::atomic<uint64_t> crc_errors_{0};
  std::atomic<uint64_t> crc_lazy_skips_{0};
  std::atomic<uint64_t> scope_quota_evictions_{0};
  std::atomic<uint64_t> scrub_checked_{0};
  std::atomic<uint64_t> scrub_corrupt_{0};
  std::atomic<uint64_t> bytes_read_{0};
  std::atomic<uint64_t> bytes_written_{0};
};

}  // namespace engine
}  // namespace tiered_cache
}  // namespace OssFileSystem

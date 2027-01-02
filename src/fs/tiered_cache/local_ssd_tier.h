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

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "cache_tier.h"
#include "engine/cache_engine.h"
#include "engine/chunk_block_cache_engine.h"
#include "oss/clouddrive/cd_read_cache.h"
#include "storage/storage_io_engine.h"

namespace OssFileSystem {
namespace tiered_cache {

// Tier 2: Local SSD/File Cache Tier.
//
// Decouples tiered cache policy from concrete persistent storage engines by
// delegating to a pluggable `engine::ICacheEngine`:
//   - `DiskCacheEngineKind::kSparseFile` (default): `SparseFileCacheEngine`
//     wrapping `SparseReadCache` on ext4/xfs POSIX files (retaining FUSE
//     splice / Linux 6.9+ FUSE_PASSTHROUGH / libossfs2_bypass.so / P2P
//     ::sendfile() zero-copy FD handoff, LZ4 auto-compress, O_TMPFILE spill).
//   - `DiskCacheEngineKind::kChunkBlock`: `ChunkBlockCacheEngine` (dual-
//     SuperBlock + 4 KiB SlotMeta + aligned Data Region + 3-tier watermarks +
//     online CRC scrub) running over ANY `IStorageIoEngine`:
//       ext4/xfs POSIX buffered | O_DIRECT | Linux libaio | native io_uring |
//       runtime-loaded SPDK NVMe/bdev | MemoryBlockIoEngine.
//
// Respects TierReadContext::sse_c_no_disk_persist (P49 security invariant)
// across every engine and I/O backend.
class LocalSsdTier : public ICacheTier {
 public:
  struct Options {
    std::string dir;
    uint64_t max_bytes = 2ULL * 1024 * 1024 * 1024;
    uint64_t block_size = 1024ULL * 1024;
    uint64_t min_free_bytes = 64ULL * 1024 * 1024;
    bool fsync_writes = false;
    clouddrive::SparseReadCache::CompressMode compress_mode =
        clouddrive::SparseReadCache::CompressMode::kOff;
    std::string account_scope;
    bool verify_crc32c = true;
    size_t max_crc_entries = 131072;
    uint64_t bypass_slow_ms = 250;

    // Pluggable Cache Engine & Storage I/O Engine options:
    engine::DiskCacheEngineKind cache_engine =
        engine::DiskCacheEngineKind::kSparseFile;
    storage::StorageIoEngineKind io_engine =
        storage::StorageIoEngineKind::kPosixBuffered;
    std::string device_path;  // Optional single backing file, /dev/nvme*, or spdk:*
    uint32_t io_depth = 64;
    uint32_t io_queues = 4;
    bool io_uring_sqpoll = false;
    bool io_uring_iopoll = false;
    storage::SpdkPollMode spdk_poll_mode = storage::SpdkPollMode::kHybrid;
    uint32_t spdk_reactor_threads = 1;
    uint32_t spdk_mem_mb = 512;
    uint64_t spdk_io_timeout_ms = 5000;
    bool spdk_enable_wrr = false;
    engine::AdmissionPolicyKind admission_policy =
        engine::AdmissionPolicyKind::kAlways;
    uint64_t seq_cutoff_bytes = 4ULL * 1024 * 1024;
    engine::ChunkBlockCacheEngine::CrcVerifyMode crc_verify_mode =
        engine::ChunkBlockCacheEngine::CrcVerifyMode::kAlways;
    uint32_t high_priority_reserve_pct = 0;
    std::string scope_quotas;  // Optional "scopeA=1GiB;scopeB=512MiB"
    uint32_t watermark_l1_pct = 75;
    uint32_t watermark_l2_pct = 90;
    uint64_t qos_fg_read_mbps = 0;
    uint64_t qos_bg_write_mbps = 0;
    bool enable_discard = false;
  };

  // Construct wrapping an existing shared SparseReadCache (zero duplication
  // when CloudDriveStore already owns one).
  LocalSsdTier(std::shared_ptr<clouddrive::SparseReadCache> existing,
               bool verify_crc32c = true, size_t max_crc_entries = 131072,
               uint64_t bypass_slow_ms = 250,
               engine::AdmissionPolicyKind admission =
                   engine::AdmissionPolicyKind::kAlways);

  // Construct wrapping a pre-built custom ICacheEngine (e.g. ChunkBlock over
  // MemoryBlockIoEngine or custom SPDK backend).
  explicit LocalSsdTier(std::shared_ptr<engine::ICacheEngine> custom_engine);

  // Construct owning a fresh cache engine configured by `opts`.
  explicit LocalSsdTier(Options opts);

  ~LocalSsdTier() override;

  int init();

  // Returns underlying SparseReadCache when backed by SparseFileCacheEngine,
  // or nullptr when backed by ChunkBlockCacheEngine.
  std::shared_ptr<clouddrive::SparseReadCache> underlying() const;
  std::shared_ptr<engine::ICacheEngine> cache_engine() const { return engine_; }
  std::shared_ptr<storage::IStorageIoEngine> io_engine() const {
    return engine_ ? engine_->io_engine() : nullptr;
  }
  uint64_t block_size() const {
    return engine_ ? engine_->block_size() : opts_.block_size;
  }

  // Zero-copy FUSE splice / passthrough / LD_PRELOAD bypass / P2P sendfile helpers.
  ssize_t open_cached_range_fd(const TierCacheKey &key, uint64_t offset,
                               size_t count, int *fd_out, off_t *fd_off_out);
  int open_fully_cached_fd(const TierCacheKey &key, int *fd_out);
  bool get_fully_cached_file_path(const TierCacheKey &key,
                                  std::string *path_out);
  bool lookup_cached_block_crc(const TierCacheKey &key, uint32_t *crc_out,
                               uint32_t *len_out);

  // Batched block read/write leveraging ICacheEngine batch interfaces for
  // libaio / io_uring / SPDK / multi-NVMe striped amortized submission.
  size_t read_blocks_batch(std::vector<engine::BlockReadItem> &items);
  int put_blocks_batch(const std::vector<engine::BlockWriteItem> &items);
  int flush_meta();

  // Dynamic per-scope SSD byte quota management (ChunkBlock / StripedChunkBlock).
  int set_scope_quota(std::string_view scope, uint64_t max_bytes);
  uint64_t scope_used_bytes(std::string_view scope) const;

  std::string engine_stats_json() const;
  void append_prometheus_metrics(
      std::string &out, const std::string &prefix = "ossfs2_tiered_cache") const;

  // ICacheTier overrides:
  CacheTierKind kind() const override { return CacheTierKind::kLocalSsdFile; }
  std::string name() const override;
  bool is_writable_cache() const override { return true; }
  bool is_healthy() const override {
    return engine_ != nullptr && engine_->is_healthy();
  }

  ssize_t read_block(const TierCacheKey &key, uint64_t offset_in_block,
                     void *dst, size_t len, TierReadContext *ctx) override;
  int put_block(const TierCacheKey &key, const void *data, size_t len,
                const TierReadContext *ctx = nullptr) override;
  bool contains_block(const TierCacheKey &key) const override;
  void invalidate_file(std::string_view scope, std::string_view path,
                       std::string_view version = {}) override;
  void clear() override;
  TierStatsSnapshot stats() const override;

 private:
  Options opts_;
  bool owns_engine_ = false;
  std::shared_ptr<engine::ICacheEngine> engine_;
  std::shared_ptr<clouddrive::SparseReadCache> sparse_cache_;
};

}  // namespace tiered_cache
}  // namespace OssFileSystem

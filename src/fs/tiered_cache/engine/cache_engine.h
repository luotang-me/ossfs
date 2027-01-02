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
#include <sys/types.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "../cache_tier.h"
#include "../storage/storage_io_engine.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace engine {

enum class DiskCacheEngineKind : uint8_t {
  kSparseFile = 0,    // POSIX sparse files with .meta bitmap (FD handoff + CRC32C)
  kChunkBlock = 1,    // Dual-SuperBlock + 4K-aligned SlotMeta/Data engine over IStorageIoEngine
  kFiemapSparse = 2,  // Zero-.meta DADI-style sparse file cache driven by FS_IOC_FIEMAP
};

inline const char *disk_cache_engine_kind_name(DiskCacheEngineKind k) {
  switch (k) {
    case DiskCacheEngineKind::kSparseFile:
      return "sparse_file";
    case DiskCacheEngineKind::kChunkBlock:
      return "chunk_block";
    case DiskCacheEngineKind::kFiemapSparse:
      return "fiemap";
    default:
      return "unknown";
  }
}

inline DiskCacheEngineKind parse_disk_cache_engine_kind(std::string_view s) {
  if (s == "chunk_block" || s == "chunk" || s == "block" || s == "raw") {
    return DiskCacheEngineKind::kChunkBlock;
  }
  if (s == "fiemap" || s == "fiemap_sparse" || s == "full_file_cache" ||
      s == "zero_meta") {
    return DiskCacheEngineKind::kFiemapSparse;
  }
  return DiskCacheEngineKind::kSparseFile;
}

enum class AdmissionPolicyKind : uint8_t {
  kAlways = 0,     // Admit all blocks unconditionally
  kTinyLfu = 1,    // Windowed 4-bit Count-Min Sketch frequency admission (scan resistance)
  kSeqCutoff = 2,  // Reject bulk sequential scans exceeding seq_cutoff_bytes (bcache/eic-p2p)
};

inline const char *admission_policy_kind_name(AdmissionPolicyKind k) {
  switch (k) {
    case AdmissionPolicyKind::kAlways:
      return "always";
    case AdmissionPolicyKind::kTinyLfu:
      return "tinylfu";
    case AdmissionPolicyKind::kSeqCutoff:
      return "seq_cutoff";
    default:
      return "unknown";
  }
}

inline AdmissionPolicyKind parse_admission_policy_kind(std::string_view s) {
  if (s == "tinylfu" || s == "cms" || s == "lfu") {
    return AdmissionPolicyKind::kTinyLfu;
  }
  if (s == "seq_cutoff" || s == "seqcutoff" || s == "sequential_cutoff") {
    return AdmissionPolicyKind::kSeqCutoff;
  }
  return AdmissionPolicyKind::kAlways;
}

// Three-tier disk space watermark state machine (inspired by eic-doccache SpaceManager).
enum class DiskWatermarkLevel : uint8_t {
  kL0Normal = 0,     // Below L1 watermark: normal admission
  kL1Reclaim = 1,    // Between L1 and L2: background gentle eviction + discard
  kL2Emergency = 2,  // At/above L2: synchronous eviction before admitting new blocks
};

inline const char *disk_watermark_level_name(DiskWatermarkLevel lv) {
  switch (lv) {
    case DiskWatermarkLevel::kL0Normal:
      return "L0_normal";
    case DiskWatermarkLevel::kL1Reclaim:
      return "L1_reclaim";
    case DiskWatermarkLevel::kL2Emergency:
      return "L2_emergency";
    default:
      return "unknown";
  }
}

struct BlockWriteItem {
  TierCacheKey key;
  const void *data = nullptr;
  size_t len = 0;
  const TierReadContext *ctx = nullptr;
};

struct BlockReadItem {
  TierCacheKey key;
  uint64_t off_in_blk = 0;
  void *dst = nullptr;
  size_t len = 0;
  TierReadContext *ctx = nullptr;
  ssize_t result = -ENOENT;
};

struct CacheEngineStats {
  uint64_t capacity_bytes = 0;
  uint64_t used_bytes = 0;
  uint64_t item_count = 0;
  uint64_t hits = 0;
  uint64_t misses = 0;
  uint64_t puts = 0;
  uint64_t batch_reads = 0;
  uint64_t batch_puts = 0;
  uint64_t evictions = 0;
  uint64_t discards = 0;
  uint64_t errors = 0;
  uint64_t crc_errors = 0;
  uint64_t admission_rejected = 0;
  uint64_t scrub_checked = 0;
  uint64_t scrub_corrupt = 0;
  uint64_t bytes_read = 0;
  uint64_t bytes_written = 0;
  DiskWatermarkLevel watermark = DiskWatermarkLevel::kL0Normal;
};

// Unified Cache Engine interface decoupling cache semantics (indexing,
// admission, eviction, watermarks, CRC32C, crash recovery, scrub) from both
// TieredCachePipeline above and IStorageIoEngine below.
class ICacheEngine {
 public:
  virtual ~ICacheEngine() = default;

  virtual DiskCacheEngineKind engine_kind() const = 0;
  virtual std::string engine_name() const = 0;
  virtual int init() = 0;
  virtual void shutdown() = 0;
  virtual bool is_healthy() const = 0;
  virtual uint64_t block_size() const = 0;

  virtual ssize_t read_block(const TierCacheKey &key, uint64_t off_in_blk,
                             void *dst, size_t len, TierReadContext *ctx) = 0;

  // Batched block read leveraging IStorageIoEngine::submit_batch() for
  // multi-block io_uring / libaio / SPDK parallel submission. Populates
  // items[i].result (>= 0 bytes read on hit, -ENOENT on miss, < 0 on error)
  // and returns number of cache hits.
  virtual size_t read_blocks_batch(std::vector<BlockReadItem> &items) {
    size_t hits = 0;
    for (auto &it : items) {
      it.result = read_block(it.key, it.off_in_blk, it.dst, it.len, it.ctx);
      if (it.result >= 0) ++hits;
    }
    return hits;
  }

  virtual int put_block(const TierCacheKey &key, const void *data, size_t len,
                        const TierReadContext *ctx = nullptr) = 0;

  // Batched block write leveraging IStorageIoEngine::submit_batch() for
  // libaio / io_uring / SPDK amortized submission.
  virtual int put_blocks_batch(const std::vector<BlockWriteItem> &items) {
    int last_rc = 0;
    for (const auto &it : items) {
      int rc = put_block(it.key, it.data, it.len, it.ctx);
      if (rc != 0) last_rc = rc;
    }
    return last_rc;
  }

  virtual bool contains_block(const TierCacheKey &key) const = 0;
  virtual void invalidate_file(std::string_view scope, std::string_view path,
                               std::string_view version = {}) = 0;
  virtual void clear() = 0;

  // Optional zero-copy POSIX FD handoff (supported by SparseFileCacheEngine on
  // ext4/xfs; returns -EOPNOTSUPP on raw/chunk/SPDK engines).
  virtual bool supports_fd_handoff() const { return false; }
  virtual ssize_t open_cached_range_fd(const TierCacheKey &, uint64_t, size_t,
                                       int *, off_t *) {
    return -EOPNOTSUPP;
  }
  virtual int open_fully_cached_fd(const TierCacheKey &, int *) {
    return -EOPNOTSUPP;
  }
  virtual bool get_fully_cached_file_path(const TierCacheKey &, std::string *) {
    return false;
  }
  virtual bool lookup_cached_block_crc(const TierCacheKey &, uint32_t *,
                                       uint32_t *) {
    return false;
  }

  // Online space governance & physical integrity verification.
  virtual DiskWatermarkLevel watermark_level() const {
    return DiskWatermarkLevel::kL0Normal;
  }
  virtual size_t reclaim_bytes(uint64_t target_bytes) {
    (void)target_bytes;
    return 0;
  }
  virtual size_t run_scrub(size_t max_slots) {
    (void)max_slots;
    return 0;
  }
  virtual int flush_meta() { return 0; }

  virtual std::shared_ptr<storage::IStorageIoEngine> io_engine() const {
    return nullptr;
  }
  virtual CacheEngineStats engine_stats() const = 0;
  virtual std::string stats_json() const = 0;
  virtual void append_prometheus_metrics(std::string &out,
                                         const std::string &prefix) const = 0;
};

}  // namespace engine
}  // namespace tiered_cache
}  // namespace OssFileSystem

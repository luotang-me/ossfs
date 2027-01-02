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
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "cache_engine.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace engine {

// Multi-NVMe / multi-device RAID-0 striped Cache Engine (inspired by bytestore
// DeviceManager & eic-doccache multi-disk LocalStorage).
//
// Stripes blocks deterministically across N independent underlying ICacheEngine
// shards (typically N ChunkBlockCacheEngines on separate NVMe drives or raw
// block devices) by hashing (scope, path, block_index):
//   - Linearly aggregates bandwidth & IOPS across multiple NVMe disks via
//     parallel multi-shard read_blocks_batch() / put_blocks_batch() fan-out.
//   - Isolates individual degraded/failed NVMe shards automatically after
//     `error_isolate_threshold` consecutive errors for `isolate_cooldown_sec`
//     seconds so healthy drives continue serving without stalling FUSE.
class StripedChunkBlockEngine : public ICacheEngine {
 public:
  struct Options {
    uint32_t error_isolate_threshold = 5;
    uint64_t isolate_cooldown_sec = 15;
    bool parallel_multi_shard_batch = true;
  };

  struct ShardConfig {
    std::string label;
    std::shared_ptr<ICacheEngine> engine;
    uint32_t weight = 1;  // Relative capacity/throughput weight for heterogeneous NVMe
  };

  StripedChunkBlockEngine(std::vector<ShardConfig> shards, Options opts);
  explicit StripedChunkBlockEngine(std::vector<ShardConfig> shards)
      : StripedChunkBlockEngine(std::move(shards), Options{}) {}
  ~StripedChunkBlockEngine() override;

  size_t shard_count() const { return shards_.size(); }
  size_t healthy_shard_count() const;
  bool is_shard_isolated(size_t shard_idx) const;
  size_t shard_index_for(const TierCacheKey &key) const;
  std::shared_ptr<ICacheEngine> shard_engine(size_t shard_idx) const;

  void set_scope_quota(std::string_view scope, uint64_t max_bytes);
  uint64_t scope_used_bytes(std::string_view scope) const;

  // ICacheEngine overrides:
  DiskCacheEngineKind engine_kind() const override {
    return DiskCacheEngineKind::kChunkBlock;
  }
  std::string engine_name() const override { return "striped_chunk_block"; }
  int init() override;
  void shutdown() override;
  bool is_healthy() const override;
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

  std::shared_ptr<storage::IStorageIoEngine> io_engine() const override {
    return shards_.empty() || !shards_[0]->engine
               ? nullptr
               : shards_[0]->engine->io_engine();
  }
  CacheEngineStats engine_stats() const override;
  std::string stats_json() const override;
  void append_prometheus_metrics(std::string &out,
                                 const std::string &prefix) const override;

 private:
  struct ShardState {
    std::string label;
    std::shared_ptr<ICacheEngine> engine;
    uint32_t weight = 1;
    std::atomic<uint32_t> consec_errors{0};
    std::atomic<uint64_t> isolate_until_us{0};
    std::atomic<uint64_t> isolated_skips{0};
    std::atomic<uint64_t> shard_errors{0};
  };

  static uint64_t steady_now_us();
  bool shard_available(ShardState &s) const;
  void record_shard_outcome(ShardState &s, bool ok);

  Options opts_;
  std::vector<std::unique_ptr<ShardState>> shards_;
  std::vector<uint64_t> weight_cdf_;
  uint64_t total_weight_ = 0;
  uint64_t block_size_ = 1024ULL * 1024;
  std::atomic<bool> initialized_{false};
};

}  // namespace engine
}  // namespace tiered_cache
}  // namespace OssFileSystem

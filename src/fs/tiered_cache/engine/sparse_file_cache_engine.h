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
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

#include "admission_policy.h"
#include "cache_engine.h"
#include "oss/clouddrive/cd_cache_bypass.h"
#include "oss/clouddrive/cd_read_cache.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace engine {

// POSIX ext4/xfs sparse-file Cache Engine implementing ICacheEngine atop
// ossfs2's SparseReadCache, retaining zero-copy FUSE splice, Linux 6.9+
// FUSE_PASSTHROUGH, libossfs2_bypass.so, and P2P ::sendfile() FD handoff,
// enhanced with per-block Castagnoli CRC32C, SlidingCacheBypass circuit
// breaking, and optional WindowedTinyLfu admission filtering.
class SparseFileCacheEngine : public ICacheEngine {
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
    AdmissionPolicyKind admission_policy = AdmissionPolicyKind::kAlways;
    double admission_warmup_ratio = 0.50;
  };

  SparseFileCacheEngine(std::shared_ptr<clouddrive::SparseReadCache> existing,
                        bool verify_crc32c = true,
                        size_t max_crc_entries = 131072,
                        uint64_t bypass_slow_ms = 250,
                        AdmissionPolicyKind admission =
                            AdmissionPolicyKind::kAlways);
  explicit SparseFileCacheEngine(Options opts);
  ~SparseFileCacheEngine() override = default;

  std::shared_ptr<clouddrive::SparseReadCache> underlying() const {
    return cache_;
  }
  bool bypassed() const {
    return bypass_.state() != clouddrive::SlidingCacheBypass::State::kNone;
  }
  uint64_t bypass_skips() const { return bypass_.skips(); }

  DiskCacheEngineKind engine_kind() const override {
    return DiskCacheEngineKind::kSparseFile;
  }
  std::string engine_name() const override { return "sparse_file"; }
  int init() override;
  void shutdown() override {}
  bool is_healthy() const override { return cache_ != nullptr; }
  uint64_t block_size() const override {
    return cache_ ? cache_->block_size() : opts_.block_size;
  }

  ssize_t read_block(const TierCacheKey &key, uint64_t off_in_blk, void *dst,
                     size_t len, TierReadContext *ctx) override;
  int put_block(const TierCacheKey &key, const void *data, size_t len,
                const TierReadContext *ctx = nullptr) override;
  bool contains_block(const TierCacheKey &key) const override;
  void invalidate_file(std::string_view scope, std::string_view path,
                       std::string_view version = {}) override;
  void clear() override;

  bool supports_fd_handoff() const override { return cache_ != nullptr; }
  ssize_t open_cached_range_fd(const TierCacheKey &key, uint64_t offset,
                               size_t count, int *fd_out,
                               off_t *fd_off_out) override;
  int open_fully_cached_fd(const TierCacheKey &key, int *fd_out) override;
  bool get_fully_cached_file_path(const TierCacheKey &key,
                                  std::string *path_out) override;
  bool lookup_cached_block_crc(const TierCacheKey &key, uint32_t *crc_out,
                               uint32_t *len_out) override;

  CacheEngineStats engine_stats() const override;
  std::string stats_json() const override;
  void append_prometheus_metrics(std::string &out,
                                 const std::string &prefix) const override;

 private:
  static std::string make_item_id(std::string_view scope,
                                  std::string_view path);
  static std::string make_crc_key(const std::string &file_key,
                                  uint64_t block_index);

  void record_block_crc(const std::string &item_id,
                        const std::string &file_key, uint64_t block_index,
                        uint32_t crc, uint32_t block_len);
  bool lookup_block_crc(const std::string &file_key, uint64_t block_index,
                        uint32_t *crc_out, uint32_t *len_out);
  void erase_file_crcs(const std::string &file_key);
  void erase_item_crcs(const std::string &item_id);

  Options opts_;
  bool owns_cache_ = false;
  std::shared_ptr<clouddrive::SparseReadCache> cache_;
  bool verify_crc32c_ = true;
  size_t max_crc_entries_ = 131072;
  clouddrive::SlidingCacheBypass bypass_;
  std::unique_ptr<ICacheAdmissionPolicy> admission_;

  struct CrcEntry {
    uint32_t crc32c = 0;
    uint32_t block_len = 0;
    std::list<std::string>::iterator lru_it;
  };
  mutable std::mutex crc_mu_;
  std::list<std::string> crc_lru_;
  std::unordered_map<std::string, CrcEntry> crc_map_;
  std::unordered_map<std::string, std::unordered_set<std::string>> item_fkeys_;

  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> misses_{0};
  std::atomic<uint64_t> puts_{0};
  std::atomic<uint64_t> errors_{0};
  std::atomic<uint64_t> bytes_read_{0};
  std::atomic<uint64_t> bytes_written_{0};
  std::atomic<uint64_t> crc_errors_{0};
};

}  // namespace engine
}  // namespace tiered_cache
}  // namespace OssFileSystem

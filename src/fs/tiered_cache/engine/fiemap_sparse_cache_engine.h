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
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "admission_policy.h"
#include "cache_engine.h"
#include "oss/clouddrive/cd_cache_bypass.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace engine {

// DADI / OverlayBD `full_file_cache`-style zero-`.meta` read-only sparse file
// cache engine driven by Linux `FS_IOC_FIEMAP`.
//
// Core properties:
//   - Zero sidecar `.meta` or bitmap index files: block presence is delegated
//     directly to the kernel filesystem's extent tree (`FS_IOC_FIEMAP`), giving
//     instant zero-replay crash recovery across restarts.
//   - Automatic graceful fallback to an in-memory filled-range map (rebuilt via
//     `SEEK_DATA` / `SEEK_HOLE` on reattach) when running on filesystems lacking
//     `FS_IOC_FIEMAP` (e.g. tmpfs).
//   - Supports full POSIX FD handoff (`open_cached_range_fd`, `open_fully_cached_fd`,
//     `get_fully_cached_file_path`) for FUSE splice / FUSE_PASSTHROUGH / P2P
//     `::sendfile()`, plus `FALLOC_FL_PUNCH_HOLE` / LRU eviction under `max_bytes`.
//   - Designed primarily for immutable read-only objects (e.g. OverlayBD ZFile /
//     LSMT / EROFS / TurboOCI blobs and immutable datasets), with ETag/version
//     isolated into the file key so new versions never collide with stale blobs.
class FiemapSparseCacheEngine : public ICacheEngine {
 public:
  struct Options {
    std::string dir;
    uint64_t max_bytes = 2ULL * 1024 * 1024 * 1024;
    uint64_t block_size = 1024ULL * 1024;
    uint64_t min_free_bytes = 64ULL * 1024 * 1024;
    bool fsync_writes = false;
    bool verify_crc32c = false;  // Off by default for strict zero-meta DADI parity
    size_t max_open_fds = 128;
    uint64_t bypass_slow_ms = 250;
    AdmissionPolicyKind admission_policy = AdmissionPolicyKind::kAlways;
    double admission_warmup_ratio = 0.50;
  };

  explicit FiemapSparseCacheEngine(Options opts);
  ~FiemapSparseCacheEngine() override;

  FiemapSparseCacheEngine(const FiemapSparseCacheEngine &) = delete;
  FiemapSparseCacheEngine &operator=(const FiemapSparseCacheEngine &) = delete;

  DiskCacheEngineKind engine_kind() const override {
    return DiskCacheEngineKind::kFiemapSparse;
  }
  std::string engine_name() const override { return "fiemap"; }
  int init() override;
  void shutdown() override;
  bool is_healthy() const override {
    return initialized_.load(std::memory_order_acquire);
  }
  uint64_t block_size() const override { return block_size_; }

  ssize_t read_block(const TierCacheKey &key, uint64_t off_in_blk, void *dst,
                     size_t len, TierReadContext *ctx) override;
  int put_block(const TierCacheKey &key, const void *data, size_t len,
                const TierReadContext *ctx = nullptr) override;
  bool contains_block(const TierCacheKey &key) const override;
  void invalidate_file(std::string_view scope, std::string_view path,
                       std::string_view version = {}) override;
  void clear() override;

  bool supports_fd_handoff() const override { return true; }
  ssize_t open_cached_range_fd(const TierCacheKey &key, uint64_t offset,
                               size_t count, int *fd_out,
                               off_t *fd_off_out) override;
  int open_fully_cached_fd(const TierCacheKey &key, int *fd_out) override;
  bool get_fully_cached_file_path(const TierCacheKey &key,
                                  std::string *path_out) override;
  bool lookup_cached_block_crc(const TierCacheKey &key, uint32_t *crc_out,
                               uint32_t *len_out) override;

  size_t reclaim_bytes(uint64_t target_bytes) override;

  bool fiemap_native_supported() const {
    return fiemap_supported_.load(std::memory_order_relaxed);
  }
  uint64_t fiemap_ioctls() const {
    return fiemap_ioctls_.load(std::memory_order_relaxed);
  }
  uint64_t hole_punches() const {
    return hole_punches_.load(std::memory_order_relaxed);
  }

  // Explicitly punches a hole in a cached block (for testing / targeted evict).
  int punch_block_hole(const TierCacheKey &key);

  CacheEngineStats engine_stats() const override;
  std::string stats_json() const override;
  void append_prometheus_metrics(std::string &out,
                                 const std::string &prefix) const override;

 private:
  // Merged half-open byte intervals [start, end) for fallback mode when FS
  // lacks FS_IOC_FIEMAP (e.g. tmpfs).
  struct RangeSet {
    std::map<uint64_t, uint64_t> intervals;  // start -> end (disjoint, merged)
    void add(uint64_t start, uint64_t end);
    void remove(uint64_t start, uint64_t end);
    bool covers(uint64_t start, uint64_t end) const;
    void clear() { intervals.clear(); }
  };

  struct FileEntry {
    std::string file_id;
    std::string scope_path_prefix;
    std::string abs_path;
    int fd = -1;
    uint64_t logical_size = 0;
    uint64_t alloc_bytes = 0;
    bool ranges_rebuilt = false;
    RangeSet filled_ranges;
    std::list<std::string>::iterator lru_it;
  };

  static std::string make_scope_path_prefix(std::string_view scope,
                                            std::string_view path);
  static std::string make_file_id(const TierCacheKey &key);
  std::string file_path_for_id(const std::string &file_id) const;
  bool probe_fiemap_support();
  void scan_existing_blobs();

  // Checks if [off, off + len) is fully backed by written extents on `fd`.
  bool is_range_allocated(FileEntry &ent, uint64_t off, size_t len) const;
  bool is_range_allocated_fiemap(int fd, uint64_t off, size_t len) const;
  void rebuild_ranges_seek_data(FileEntry &ent) const;

  FileEntry *get_or_open_entry_locked(const TierCacheKey &key, bool create);
  void close_lru_fds_locked();
  void evict_to_budget_locked(uint64_t reserve_bytes,
                              const std::string &keep_id);
  void refresh_entry_alloc_locked(FileEntry &ent);

  Options opts_;
  uint64_t block_size_ = 1024ULL * 1024;
  std::atomic<bool> initialized_{false};
  std::atomic<bool> fiemap_supported_{false};
  clouddrive::SlidingCacheBypass bypass_;
  std::unique_ptr<ICacheAdmissionPolicy> admission_;

  mutable std::mutex mu_;
  std::list<std::string> lru_;
  std::unordered_map<std::string, std::unique_ptr<FileEntry>> entries_;
  size_t open_fd_count_ = 0;
  uint64_t total_alloc_bytes_ = 0;

  // Optional in-memory CRC32C map (only populated when opts_.verify_crc32c).
  std::unordered_map<std::string, std::pair<uint32_t, uint32_t>> crc_map_;

  mutable std::atomic<uint64_t> hits_{0};
  mutable std::atomic<uint64_t> misses_{0};
  std::atomic<uint64_t> puts_{0};
  std::atomic<uint64_t> evictions_{0};
  std::atomic<uint64_t> discards_{0};
  std::atomic<uint64_t> errors_{0};
  std::atomic<uint64_t> crc_errors_{0};
  std::atomic<uint64_t> bytes_read_{0};
  std::atomic<uint64_t> bytes_written_{0};
  mutable std::atomic<uint64_t> fiemap_ioctls_{0};
  std::atomic<uint64_t> hole_punches_{0};
};

}  // namespace engine
}  // namespace tiered_cache
}  // namespace OssFileSystem

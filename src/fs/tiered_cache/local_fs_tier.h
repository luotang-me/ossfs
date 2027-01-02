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

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "cache_tier.h"
#include "local_ssd_tier.h"
#include "shm_file_cache.h"

namespace OssFileSystem {
namespace tiered_cache {

// First-class composable `Local FS` cache tier bundling two independently
// toggleable local media:
//   - Local Mem (SHM/DRAM via native `ShmFileCache`)
//   - Local SSD/File (`LocalSsdTier` wrapping `SparseReadCache` + CRC32C)
//
// Supports all 4 configurations cleanly:
//   1. mem + ssd/file (reads mem -> ssd with automatic SSD->Mem promotion and
//      optional `CopyOnEvict` Mem->SSD demotion)
//   2. mem only       (pure SHM/DRAM local cache)
//   3. ssd/file only  (pure persistent sparse SSD/file cache)
//   4. neither        (inactive pass-through)
//
// Reused uniformly by both client/Agent mounts (`Local FS -> P2P FS -> Root FS
// -> Remote FS` or `Local FS -> Remote FS`) and Root nodes (`Root FS =
// LocalFsTier(root_mem, root_ssd) -> Remote FS`).
class LocalFsTier : public ICacheTier {
 public:
  struct Options {
    bool enable_mem = true;
    ShmFileCache::Options mem_opts;
    bool enable_ssd = false;
    LocalSsdTier::Options ssd_opts;
    bool promote_ssd_to_mem = true;
    bool demote_mem_to_ssd_on_evict = false;
    bool async_ssd_writeback = true;
    size_t async_ssd_max_queued_bytes = 64ULL * 1024 * 1024;
    // P1-2: L2 SSD admission control & queue high-watermark backpressure.
    // ssd_admit_min_hits=1 preserves default admit-on-first-put; set to 2 to
    // require a 2Q revisit before persisting into L2 SSD (suppressing single-
    // pass scan write amplification). Above ssd_backpressure_high_watermark_pct
    // of async_ssd_max_queued_bytes, cold 1-hit scan blocks skip L2 SSD while
    // revisited hot blocks (>=2 hits) still use the reserved upper headroom.
    uint32_t ssd_admit_min_hits = 1;
    uint32_t ssd_backpressure_high_watermark_pct = 75;
    uint64_t block_size = 1024ULL * 1024;
  };

  // Construct owning newly initialized media according to `opts`.
  explicit LocalFsTier(Options opts);

  // Construct wrapping pre-built media (either or both may be nullptr).
  LocalFsTier(std::shared_ptr<ShmFileCache> mem,
              std::shared_ptr<LocalSsdTier> ssd,
              bool promote_ssd_to_mem = true,
              bool demote_mem_to_ssd_on_evict = false,
              uint64_t block_size = 1024ULL * 1024,
              bool async_ssd_writeback = true,
              uint32_t ssd_admit_min_hits = 1,
              uint32_t ssd_backpressure_high_watermark_pct = 75);

  ~LocalFsTier() override;

  int init();

  bool mem_enabled() const { return mem_ != nullptr && mem_->is_healthy(); }
  bool ssd_enabled() const { return ssd_ != nullptr && ssd_->is_healthy(); }
  std::shared_ptr<ShmFileCache> shm_cache() const { return mem_; }
  std::shared_ptr<LocalSsdTier> ssd_cache() const { return ssd_; }

  void wire_mem_to_ssd_demotion();

  // Zero-copy FUSE splice / Linux 6.9+ FUSE_PASSTHROUGH FD helpers.
  ssize_t open_cached_range_fd(const TierCacheKey &key, uint64_t offset,
                               size_t count, int *fd_out, off_t *fd_off_out);
  int open_fully_cached_fd(const TierCacheKey &key, int *fd_out);

  // Drains all pending asynchronous L2 SSD write-behind blocks cleanly.
  void flush_async_ssd();

  uint64_t ssd_async_writes_queued() const {
    return ssd_async_writes_queued_.load(std::memory_order_relaxed);
  }
  uint64_t ssd_async_writes_completed() const {
    return ssd_async_writes_completed_.load(std::memory_order_relaxed);
  }
  uint64_t ssd_async_writes_dropped() const {
    return ssd_async_writes_dropped_.load(std::memory_order_relaxed);
  }
  uint64_t ssd_admission_skips() const {
    return ssd_admission_skips_.load(std::memory_order_relaxed);
  }
  uint64_t ssd_backpressure_skips() const {
    return ssd_backpressure_skips_.load(std::memory_order_relaxed);
  }
  void set_ssd_admission_policy(uint32_t min_hits,
                                uint32_t backpressure_high_watermark_pct) {
    opts_.ssd_admit_min_hits = min_hits > 0 ? min_hits : 1u;
    opts_.ssd_backpressure_high_watermark_pct =
        backpressure_high_watermark_pct > 100
            ? 100u
            : backpressure_high_watermark_pct;
  }
  void set_async_ssd_max_queued_bytes(size_t max_bytes) {
    std::lock_guard<std::mutex> lk(ssd_wb_mu_);
    opts_.async_ssd_max_queued_bytes = max_bytes;
  }

  // Returns granular per-medium stats ([l1_shm, l2_ssd] for enabled media).
  std::vector<TierStatsSnapshot> sub_tier_stats() const;
  std::string mode_description() const;

  // ICacheTier overrides:
  CacheTierKind kind() const override { return CacheTierKind::kLocalFs; }
  std::string name() const override { return "local_fs"; }
  bool is_writable_cache() const override {
    return (mem_enabled() && mem_->is_writable_cache()) ||
           (ssd_enabled() && ssd_->is_writable_cache());
  }
  bool is_healthy() const override { return mem_enabled() || ssd_enabled(); }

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
  struct SsdWriteTask {
    TierCacheKey key;
    std::string payload;
    uint64_t clear_epoch = 0;
    uint64_t path_epoch = 0;
    std::string path_key;
  };

  static std::string make_path_key(std::string_view scope,
                                   std::string_view path);
  uint8_t record_access_sketch(const TierCacheKey &key);
  void reset_access_sketch();
  void enqueue_async_ssd_write(const TierCacheKey &key, const void *data,
                               size_t len, uint8_t sketch_hits);
  void ssd_wb_worker_loop();
  void stop_async_ssd_writer(bool drain);

  Options opts_;
  bool owns_media_ = false;
  std::shared_ptr<ShmFileCache> mem_;
  std::shared_ptr<LocalSsdTier> ssd_;

  // Bounded asynchronous L2 SSD write-behind queue (active when both L1 SHM
  // and L2 SSD are enabled so foreground read-miss promotion writes L1 SHM
  // and returns immediately without stalling on SSD pwrite/index locks!).
  mutable std::mutex ssd_wb_mu_;
  std::condition_variable ssd_wb_cv_;
  std::condition_variable ssd_wb_done_cv_;
  std::deque<SsdWriteTask> ssd_wb_queue_;
  size_t ssd_wb_queued_bytes_ = 0;
  bool ssd_wb_started_ = false;
  bool ssd_wb_stopping_ = false;
  bool ssd_wb_busy_ = false;
  std::unordered_set<std::string> ssd_wb_inflight_path_keys_;
  uint64_t ssd_wb_clear_epoch_ = 0;
  std::unordered_map<std::string, uint64_t> ssd_wb_path_epochs_;
  std::thread ssd_wb_thread_;

  std::atomic<uint64_t> ssd_async_writes_queued_{0};
  std::atomic<uint64_t> ssd_async_writes_completed_{0};
  std::atomic<uint64_t> ssd_async_writes_dropped_{0};
  std::atomic<uint64_t> ssd_admission_skips_{0};
  std::atomic<uint64_t> ssd_backpressure_skips_{0};

  // Lock-free 2-hash Count-Min 2-bit saturating sketch (8 KiB) for lightweight
  // 2Q revisit admission & sequential cold-scan suppression under backpressure.
  static constexpr size_t kAdmitSketchBuckets = 8192;
  std::array<std::atomic<uint8_t>, kAdmitSketchBuckets> ssd_admit_sketch_{};
  std::atomic<uint64_t> ssd_admit_ops_{0};
};

}  // namespace tiered_cache
}  // namespace OssFileSystem

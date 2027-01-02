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

#include <sys/uio.h>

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

#include "cache_intelligence.h"
#include "cache_tier.h"
#include "p2p_protocol.h"

namespace OssFileSystem {
namespace tiered_cache {

// Composable multi-tier file caching pipeline orchestrating an ordered chain
// of ICacheTier instances:
//
//   Agent / Mount default chain (5 tiers):
//     L1 Local Mem (SHM) -> L2 Local SSD/File -> L3 P2P FS (Agent)
//                        -> L4 Root FS (Root Mem+SSD) -> L5 Remote Backend
//
//   Root node chain (3 tiers):
//     L1 Root Local Mem (SHM) -> L2 Root Local SSD/File -> L5 Remote Backend
//
// Features:
//   - Fast top-down lookup across local tiers before entering singleflight.
//   - Per-(file_key, block_index) singleflight coalescing so concurrent readers
//     on a cold block issue exactly 1 downstream P2P/Root/Remote fetch.
//   - Automatic upward write-allocate promotion on lower-tier hits (gracefully
//     ignoring ENOSPC/ENOMEM and respecting sse_c_no_disk_persist).
//   - Optional L1 SHM -> L2 SSD eviction demotion wiring (`CopyOnEvict`).
//   - Unified invalidation cascade and per-tier Prometheus/JSON telemetry.
class TieredCachePipeline {
 public:
  struct Options {
    uint64_t block_size = 1024ULL * 1024;
    bool enable_singleflight = true;
    bool promote_on_hit = true;
    bool demote_shm_to_ssd_on_evict = false;
    uint32_t parallel_fetch_concurrency = 4;  // Multi-block parallel miss fetch
    uint32_t prefetch_blocks_ahead = 0;       // Explicit async read-ahead (0=off)
    bool adaptive_batch_prefetch = true;      // Auto-batch sequential P2P/Root reads
    uint32_t adaptive_batch_prefetch_blocks = 4;  // Initial batch window (grows up to 8)
    // UniStore BlockProxy cross-request adjacent physical read coalescing:
    bool enable_cross_req_coalesce = false;
    uint64_t coalesce_window_us = 250;
    size_t coalesce_max_blocks = 8;
  };

  explicit TieredCachePipeline(Options opts);
  ~TieredCachePipeline();

  TieredCachePipeline(const TieredCachePipeline &) = delete;
  TieredCachePipeline &operator=(const TieredCachePipeline &) = delete;

  // Appends a tier to the ordered chain (must be called during setup before
  // serving traffic).
  void add_tier(std::shared_ptr<ICacheTier> tier);

  // Wires L1 ShmFileCache's CopyOnEvict callback into L2 LocalSsdTier when
  // both tiers are present and opts_.demote_shm_to_ssd_on_evict is true.
  void wire_l1_to_l2_demotion();

  uint64_t block_size() const { return opts_.block_size; }
  const std::vector<std::shared_ptr<ICacheTier>> &tiers() const {
    return tiers_;
  }
  std::shared_ptr<ICacheTier> find_tier(CacheTierKind kind) const;
  std::shared_ptr<class ShmFileCache> find_shm_cache() const;

  // Reads an arbitrary byte range [offset, offset + len) of (scope, path,
  // version, file_size) through the configured tier chain.
  // An optional per-call `origin_override` (e.g. CloudDriveStore's live
  // api_->download callback) is appended as a fallback Tier 5 if no static
  // kRemoteOrigin tier was registered (or overrides static origin when provided).
  ssize_t read_range(std::string_view scope, std::string_view path,
                     std::string_view version, uint64_t file_size,
                     uint64_t offset, void *dst, size_t len,
                     TierReadContext *ctx = nullptr,
                     ICacheTier *origin_override = nullptr);

  // Scatter-gather variant filling struct iovec[].
  ssize_t read_range_to_iov(std::string_view scope, std::string_view path,
                            std::string_view version, uint64_t file_size,
                            uint64_t offset, const struct iovec *iov,
                            int iovcnt, TierReadContext *ctx = nullptr,
                            ICacheTier *origin_override = nullptr);

  // Block-level read through the entire pipeline (used by P2P Agent/Root
  // servers serving downstream block fetches with TTL propagation!).
  ssize_t read_block(const TierCacheKey &key, uint64_t offset_in_block,
                     void *dst, size_t len, TierReadContext *ctx = nullptr,
                     ICacheTier *origin_override = nullptr);

  // Explicitly pre-warms/inserts a block into all local writable tiers (L1/L2).
  int warm_local_block(const TierCacheKey &key, const void *data, size_t len,
                       const TierReadContext *ctx = nullptr);

  // Queries metadata (size, version/ETag) from the first tier supporting stat.
  int stat_file(std::string_view scope, std::string_view path,
                uint64_t *size_out, std::string *version_out,
                TierReadContext *ctx = nullptr,
                ICacheTier *origin_override = nullptr);

  // Invalidates (scope, path, version) across every tier in the chain.
  void invalidate_file(std::string_view scope, std::string_view path,
                       std::string_view version = {});

  // Clears all writable tiers in the chain.
  void clear();

  // Live control-plane hot-reload (no unmount needed):
  //   - `apply_runtime_chain_spec("local(mem,ssd)->remote")` toggles tier
  //     bypass flags atomically across Local Mem / Local SSD / P2P / Root.
  //   - `update_p2p_roots(roots)` updates Rendezvous Root lists live on both
  //     P2pAgentTier and RootFsClientTier.
  int apply_runtime_chain_spec(std::string_view spec,
                               std::string *error = nullptr);
  int update_p2p_roots(const std::vector<std::string> &roots);

  // Unified control-plane command dispatcher shared by Native OSS / CloudDrive
  // daemon UDS (`tiered-cache`, `tiered-cache-chain`, `tiered-cache-roots`,
  // `shm-status`, `shm-allocator`, `shm-subsets`, `shm-resize`, `shm-rebalance`,
  // with or without `cd-` prefix). Returns empty string if action is unknown.
  std::string handle_admin_command(std::string_view action,
                                   std::string_view param);
  bool is_local_ssd_bypassed() const {
    return rt_bypass_local_ssd_.load(std::memory_order_acquire);
  }
  bool is_local_mem_bypassed() const {
    return rt_bypass_local_mem_.load(std::memory_order_acquire);
  }

  // Telemetry & diagnostics:
  std::vector<TierStatsSnapshot> tier_stats() const;
  uint64_t singleflight_coalesced() const {
    return singleflight_coalesced_.load(std::memory_order_relaxed);
  }
  uint64_t parallel_fetches() const {
    return parallel_fetches_.load(std::memory_order_relaxed);
  }
  uint64_t batch_fetches() const {
    return batch_fetches_.load(std::memory_order_relaxed);
  }
  uint64_t prefetch_blocks() const {
    return prefetch_blocks_.load(std::memory_order_relaxed);
  }
  uint64_t total_reads() const {
    return total_reads_.load(std::memory_order_relaxed);
  }
  uint64_t total_read_bytes() const {
    return total_read_bytes_.load(std::memory_order_relaxed);
  }
  uint64_t deadline_expired_reads() const {
    return deadline_expired_reads_.load(std::memory_order_relaxed);
  }
  AdjacentReadCoalescer::Stats cross_req_coalesce_stats() const {
    return read_coalescer_ ? read_coalescer_->stats()
                           : AdjacentReadCoalescer::Stats{};
  }
  OnDemandReadaheadTracker &readahead_tracker() { return readahead_tracker_; }
  HierarchicalHotspotAnalyzer &hotspot_analyzer() { return hotspot_analyzer_; }
  const HierarchicalHotspotAnalyzer &hotspot_analyzer() const {
    return hotspot_analyzer_;
  }
  std::string stats_json() const;
  void append_prometheus_metrics(std::string &out,
                                 std::string_view prefix = "ossfs2_tiered_cache") const;

 private:
  struct FlightState {
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    ssize_t result = -EIO;
    CacheTierKind hit_tier = CacheTierKind::kUnknown;
    std::string resolved_version;
    uint32_t redirect_hops = 0;
    std::string block_data;
  };

  bool should_skip_tier(const ICacheTier &tier,
                        const TierReadContext *ctx) const;
  void apply_runtime_bypass(TierReadContext *ctx) const;
  ssize_t read_block_local_only(const TierCacheKey &key,
                                uint64_t offset_in_block, void *dst, size_t len,
                                TierReadContext *ctx,
                                size_t *first_remote_idx_out);
  void maybe_schedule_prefetch(const TierCacheKey &last_key,
                               const TierReadContext *ctx,
                               bool has_origin_override);
  uint32_t observe_sequential_read(const TierCacheKey &last_key);
  void stop_prefetch_worker();
  void prefetch_worker_loop();
  void promote_to_upper_tiers(size_t hit_idx, const TierCacheKey &key,
                              const void *data, size_t len,
                              const TierReadContext *ctx);
  ssize_t fetch_block_lower_tiers(size_t start_idx, const TierCacheKey &key,
                                  uint64_t full_blk_len,
                                  std::string *block_out,
                                  TierReadContext *ctx,
                                  ICacheTier *origin_override);

  Options opts_;
  std::vector<std::shared_ptr<ICacheTier>> tiers_;

  // Live hot-reloaded runtime bypass flags (lock-free on read hot path):
  std::atomic<bool> rt_bypass_local_mem_{false};
  std::atomic<bool> rt_bypass_local_ssd_{false};
  std::atomic<bool> rt_bypass_p2p_{false};
  std::atomic<bool> rt_bypass_root_{false};

  std::mutex sf_mu_;
  std::unordered_map<std::string, std::shared_ptr<FlightState>> inflight_;
  std::unique_ptr<AdjacentReadCoalescer> read_coalescer_;

  // Bounded async sequential read-ahead worker (handles both explicit
  // `prefetch_blocks_ahead` and adaptive multi-block `/p2p/v1/blocks` batch
  // prefetch on sequential P2P/Root reads; joined cleanly in destructor):
  struct PrefetchTask {
    TierCacheKey key;
    uint32_t batch_count = 1;
    size_t batch_tier_idx = 0;
    bool is_batch = false;
    bool sse_c_no_disk_persist = false;
  };
  struct SeqReadState {
    uint64_t last_blk = UINT64_MAX;
    uint32_t streak = 0;
  };
  std::mutex seq_mu_;
  std::unordered_map<std::string, SeqReadState> seq_states_;
  OnDemandReadaheadTracker readahead_tracker_;
  HierarchicalHotspotAnalyzer hotspot_analyzer_;

  std::mutex pf_mu_;
  std::condition_variable pf_cv_;
  std::deque<PrefetchTask> pf_queue_;
  std::unordered_set<std::string> pf_queued_keys_;
  bool pf_started_ = false;
  bool pf_stopping_ = false;
  std::thread pf_thread_;

  std::atomic<uint64_t> singleflight_coalesced_{0};
  std::atomic<uint64_t> parallel_fetches_{0};
  std::atomic<uint64_t> batch_fetches_{0};
  std::atomic<uint64_t> prefetch_blocks_{0};
  std::atomic<uint64_t> total_reads_{0};
  std::atomic<uint64_t> total_read_bytes_{0};
  std::atomic<uint64_t> deadline_expired_reads_{0};
};

}  // namespace tiered_cache
}  // namespace OssFileSystem

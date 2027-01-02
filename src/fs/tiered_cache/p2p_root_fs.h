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
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include "cache_tier.h"
#include "common/sharded_histogram.h"
#include "common/shm_metrics_aggregator.h"
#include "local_fs_tier.h"
#include "local_ssd_tier.h"
#include "oss/clouddrive/cd_cache_bypass.h"
#include "p2p_protocol.h"
#include "shm_file_cache.h"
#include "tiered_cache_pipeline.h"

namespace OssFileSystem {
namespace tiered_cache {

// Tier 4 Server: Root FS Node (Root: Local SHM Mem + Local SSD + TreeManager +
// TTL/ETag-validated StatCache -> Remote Backend S3/OneDrive/GDrive/Baidu/OSS).
//
// Responsibilities:
//   1. Serves aggregated block requests from its own 3-tier Root pipeline:
//        Root L1 Local SHM Mem -> Root L2 Local SSD/File -> Tier 5 Remote.
//      Per-block singleflight coalesces simultaneous misses from N Agents into
//      1 single Remote GET, shielding WAN bandwidth & cloud API rate limits.
//   2. Manages per-file P2P tree topology (`P2pTreeManager`): admits up to
//      `max_direct_children` Agents directly under Root, then returns
//      `503 BUSY` + `X-Ossfs2-P2P-Redirect: <best_agent>` to fan out traffic
//      across Agents while healing blacklisted subtrees automatically.
//   3. Caches remote stat metadata (`size`, `etag`) with strict TTL expiration
//      (fixing `eic-p2p` `StatFS`'s infinite-stale cache bug!).
class P2pRootServer {
 public:
  struct Options {
    std::string listen_addr = "127.0.0.1:0";
    std::string auth_secret;
    bool auth_require_hmac = false;
    P2pTlsOptions tls;
    P2pWireCompress wire_compress = P2pWireCompress::kAuto;
    uint64_t block_size = 1024ULL * 1024;
    size_t server_workers = 16;

    // Tree topology limits:
    P2pTreeManager::Options tree_opts;

    // TTL-bounded StatCache (positive + negative ENOENT TTL + SingleFlight):
    uint64_t stat_cache_ttl_sec = 10;
    uint64_t stat_negative_ttl_sec = 3;
    size_t stat_cache_max_entries = 65536;

    // Egress bandwidth cap & dynamic regex/prefix throughput breaker:
    uint64_t egress_limit_mbps = 0;           // 0 = unlimited
    bool egress_exempt_loopback = true;
    std::string scope_breaker_rules;          // e.g. "/models/=500;^/bad/=0"

    // Optional built-in Root Local Mem (SHM) and Root Local SSD tiers (used
    // when caller doesn't pass pre-constructed tiers).
    bool enable_shm = true;
    ShmFileCache::Options shm_opts;
    bool enable_ssd = true;
    LocalSsdTier::Options ssd_opts;
    bool demote_shm_to_ssd_on_evict = false;

    // Optional RoCEv2 one-sided RDMA_READ server acceleration:
    std::string rdma_dev;
    uint64_t rdma_mr_mb = 32;
    uint32_t rdma_tos = 0;
    uint32_t rdma_qps = 8;
    int rdma_gid_idx = -1;  // -1 = auto-match TCP socket IPv4/IPv6 RoCEv2 GID

    // Large-file Stripe-level HRW tree key alignment (0 = disabled):
    uint64_t root_stripe_bytes = 256ULL * 1024 * 1024;
    uint64_t root_stripe_threshold_bytes = 1024ULL * 1024 * 1024;

    // Proactive idle-agent tree eviction (0 = disabled):
    uint64_t idle_agent_prune_sec = 30;

    // Push invalidation fan-out from Root -> active Agents:
    bool enable_invalidation_fanout = true;
    uint64_t fanout_timeout_ms = 200;

    // Optional cross-process POSIX SHM host metrics aggregator file:
    std::string host_metrics_shm;
  };

  // Construct with an origin Tier 5 (Remote S3/OneDrive/GDrive/Baidu/OSS) and
  // let P2pRootServer construct & own its Root Local SHM + Root Local SSD.
  P2pRootServer(Options opts, std::shared_ptr<ICacheTier> remote_origin);

  // Construct with pre-built Root Local SHM, Root Local SSD, and Tier 5 Remote.
  P2pRootServer(Options opts, std::shared_ptr<ShmFileCache> root_shm,
                std::shared_ptr<LocalSsdTier> root_ssd,
                std::shared_ptr<ICacheTier> remote_origin);

  ~P2pRootServer();

  P2pRootServer(const P2pRootServer &) = delete;
  P2pRootServer &operator=(const P2pRootServer &) = delete;

  int start();
  void stop();
  void graceful_stop(uint64_t drain_timeout_ms = 5000);

  int update_scope_breaker(std::string_view spec);
  void set_egress_limit_mbps(uint64_t mbps, bool exempt_loopback = true);

  bool running() const { return server_ && server_->running(); }
  std::string bound_addr() const {
    return server_ ? server_->bound_addr() : std::string{};
  }
  uint16_t bound_port() const {
    return server_ ? server_->bound_port() : 0;
  }

  std::shared_ptr<TieredCachePipeline> pipeline() const { return pipeline_; }
  std::shared_ptr<LocalFsTier> local_fs() const { return root_local_fs_; }
  std::shared_ptr<ShmFileCache> shm_cache() const { return root_shm_; }
  std::shared_ptr<LocalSsdTier> ssd_cache() const { return root_ssd_; }
  P2pTreeManager &tree_manager() { return tree_mgr_; }

  uint64_t served_block_requests() const {
    return served_block_requests_.load(std::memory_order_relaxed);
  }
  uint64_t sendfile_hits() const {
    return sendfile_hits_.load(std::memory_order_relaxed);
  }
  uint64_t pruned_agents() const {
    return pruned_agents_.load(std::memory_order_relaxed);
  }
  bool rdma_enabled() const { return !resolved_rdma_dev_.empty(); }
  uint64_t redirected_requests() const {
    return redirected_requests_.load(std::memory_order_relaxed);
  }
  uint64_t stat_hits() const {
    return stat_hits_.load(std::memory_order_relaxed);
  }
  uint64_t stat_misses() const {
    return stat_misses_.load(std::memory_order_relaxed);
  }
  uint64_t batch_requests() const {
    return batch_requests_.load(std::memory_order_relaxed);
  }
  uint64_t compressed_blocks() const {
    return compressed_blocks_.load(std::memory_order_relaxed);
  }
  uint64_t compressed_bytes_saved() const {
    return compressed_bytes_saved_.load(std::memory_order_relaxed);
  }
  uint64_t invalidation_fanouts_sent() const {
    return invalidation_fanouts_sent_.load(std::memory_order_relaxed);
  }
  uint64_t rebalance_pushes_sent() const {
    return rebalance_pushes_sent_.load(std::memory_order_relaxed);
  }
  uint64_t rdma_zerocopy_hits() const {
    return rdma_zerocopy_hits_.load(std::memory_order_relaxed);
  }
  uint64_t auth_rejected() const { return auth_verifier_.rejected_count(); }
  uint64_t auth_replay_rejected() const {
    return auth_verifier_.replay_rejected_count();
  }
  uint64_t stat_negative_hits() const {
    return stat_negative_hits_.load(std::memory_order_relaxed);
  }
  uint64_t stat_singleflight_coalesced() const {
    return stat_singleflight_coalesced_.load(std::memory_order_relaxed);
  }
  uint64_t evict_requests_received() const {
    return evict_requests_received_.load(std::memory_order_relaxed);
  }
  uint64_t leaves_processed() const {
    return leaves_processed_.load(std::memory_order_relaxed);
  }
  uint64_t breaker_blocked() const { return scope_breaker_.blocked_requests(); }
  uint64_t egress_throttled_bytes() const {
    return server_ ? server_->egress_throttled_bytes() : 0;
  }
  uint64_t zerocopy_shm_responses() const {
    return server_ ? server_->zerocopy_shm_responses() : 0;
  }
  uint64_t prefetch_requests_served() const {
    return prefetch_requests_served_.load(std::memory_order_relaxed);
  }
  uint64_t hit_probes_served() const {
    return hit_probes_served_.load(std::memory_order_relaxed);
  }
  uint64_t put_blocks_served() const {
    return put_blocks_served_.load(std::memory_order_relaxed);
  }
  uint64_t gateway_requests_served() const {
    return gateway_requests_served_.load(std::memory_order_relaxed);
  }
  bool tls_enabled() const { return server_ && server_->tls_enabled(); }
  std::string status_json() const;

 private:
  struct StatEntry {
    uint64_t size = 0;
    std::string version;
    uint64_t expire_us = 0;
    bool negative = false;
  };
  struct StatFlight {
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    int rc = -ENOENT;
    uint64_t size = 0;
    std::string version;
  };
  struct FanoutInvalItem {
    bool is_rebalance = false;
    std::string scope;
    std::string path;
    std::string version;
    std::string origin_agent;
    std::string slow_peer;
    std::vector<std::string> target_agents;
  };

  void handle_request(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_block(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_blocks_batch(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_put_block(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_prefetch(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_hit(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_evict(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_leave(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_object_gateway(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_stat(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_invalidate(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_heartbeat(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_topology(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_health(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_metrics(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_admin_shm(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_admin_control(const P2pHttpRequest &req, P2pHttpResponse *resp);
  int lookup_stat_cached_or_sf(const std::string &scope,
                               const std::string &path, uint64_t *size_out,
                               std::string *ver_out);
  void record_scope_bytes(const std::string &scope, uint64_t bytes);
  int provide_rdma_block(const TierCacheKey &key, uint64_t off_in_blk,
                         size_t req_len, uint16_t ttl, bool direct_mode,
                         void *dst_mr, size_t *out_len, uint32_t *out_crc32c,
                         uint8_t *out_hit_tier, uint8_t *out_role,
                         P2pRdmaZeroCopyPin *zc_pin_out);
  void prune_loop();
  void fanout_loop();

  Options opts_;
  P2pAuthVerifier auth_verifier_;
  P2pScopeBreaker scope_breaker_;
  std::string resolved_rdma_dev_;
  std::shared_ptr<LocalFsTier> root_local_fs_;
  std::shared_ptr<ShmFileCache> root_shm_;
  std::shared_ptr<LocalSsdTier> root_ssd_;
  std::shared_ptr<ICacheTier> remote_origin_;
  std::shared_ptr<TieredCachePipeline> pipeline_;
  P2pTreeManager tree_mgr_;
  std::unique_ptr<P2pHttpServer> server_;
  std::unique_ptr<P2pHttpClient> fanout_client_;
  std::unique_ptr<ShmMetricsAggregator> host_metrics_;
  ShardedLatencyHistogram block_latency_hist_;
  mutable std::mutex scope_bytes_mu_;
  std::unordered_map<std::string, uint64_t> scope_served_bytes_;

  std::mutex prune_mu_;
  std::condition_variable prune_cv_;
  bool prune_stopping_ = false;
  std::thread prune_thread_;

  std::mutex fanout_mu_;
  std::condition_variable fanout_cv_;
  std::deque<FanoutInvalItem> fanout_queue_;
  bool fanout_stopping_ = false;
  std::thread fanout_thread_;

  mutable std::mutex stat_mu_;
  std::unordered_map<std::string, StatEntry> stat_cache_;
  std::unordered_map<std::string, std::shared_ptr<StatFlight>> stat_inflight_;

  std::atomic<uint64_t> served_block_requests_{0};
  std::atomic<uint64_t> sendfile_hits_{0};
  std::atomic<uint64_t> pruned_agents_{0};
  std::atomic<uint64_t> redirected_requests_{0};
  std::atomic<uint64_t> stat_hits_{0};
  std::atomic<uint64_t> stat_misses_{0};
  std::atomic<uint64_t> stat_negative_hits_{0};
  std::atomic<uint64_t> stat_singleflight_coalesced_{0};
  std::atomic<uint64_t> batch_requests_{0};
  std::atomic<uint64_t> compressed_blocks_{0};
  std::atomic<uint64_t> compressed_bytes_saved_{0};
  std::atomic<uint64_t> invalidation_fanouts_sent_{0};
  std::atomic<uint64_t> rebalance_pushes_sent_{0};
  std::atomic<uint64_t> rdma_zerocopy_hits_{0};
  std::atomic<uint64_t> evict_requests_received_{0};
  std::atomic<uint64_t> leaves_processed_{0};
  std::atomic<uint64_t> prefetch_requests_served_{0};
  std::atomic<uint64_t> hit_probes_served_{0};
  std::atomic<uint64_t> put_blocks_served_{0};
  std::atomic<uint64_t> gateway_requests_served_{0};
};

// Tier 4 Client Tier: Direct Root FS Client (`CacheTierKind::kRootFs`).
//
// Placed between Tier 3 (`P2pAgentTier`) and Tier 5 (`RemoteOriginTier`) in
// the 5-tier Agent/Mount pipeline:
//   - When Tier 3 P2P Agent is disabled, bypassed, or encounters a peer loop,
//     Tier 4 fetches directly from the Rendezvous-selected Root FS node's
//     Local SHM + Local SSD (passing `X-Ossfs2-P2P-Direct: 1` so Root serves
//     directly without triggering peer redirects).
//   - Protected by its own `SlidingCacheBypass` circuit breaker so if Root FS
//     is unreachable, the pipeline falls back transparently to Tier 5 Remote!
class RootFsClientTier : public ICacheTier {
 public:
  struct Options {
    std::vector<std::string> root_addrs;
    std::string auth_secret;
    P2pTlsOptions tls;
    P2pWireCompress wire_compress = P2pWireCompress::kAuto;
    std::string root_discovery_dns;
    uint32_t root_discovery_interval_sec = 15;
    std::string root_discovery_backup_file;
    std::string root_prefix_groups;
    uint64_t timeout_ms = 5000;
    uint64_t blacklist_ttl_sec = 15;
    uint64_t bypass_slow_ms = 300;
    uint32_t root_slow_consecutive_eject = 3;
    bool verify_crc32c = true;
    std::string rdma_dev;
    uint64_t rdma_mr_mb = 16;
    uint32_t rdma_tos = 0;
    uint32_t rdma_qps = 8;
    int rdma_gid_idx = -1;
    uint64_t root_stripe_bytes = 256ULL * 1024 * 1024;
    uint64_t root_stripe_threshold_bytes = 1024ULL * 1024 * 1024;
  };

  explicit RootFsClientTier(Options opts);
  ~RootFsClientTier() override;

  RootFsClientTier(const RootFsClientTier &) = delete;
  RootFsClientTier &operator=(const RootFsClientTier &) = delete;

  size_t refresh_roots_from_dns();
  using DnsResolverFn =
      std::function<std::vector<std::string>(std::string_view)>;
  void set_dns_resolver_for_test(DnsResolverFn fn) {
    std::lock_guard<std::mutex> lk(dns_mu_);
    test_dns_resolver_ = std::move(fn);
  }
  uint64_t dns_refreshes() const {
    return dns_refreshes_.load(std::memory_order_relaxed);
  }

  P2pRootSelector &root_selector() { return selector_; }

  CacheTierKind kind() const override { return CacheTierKind::kRootFs; }
  std::string name() const override { return "root_fs_client"; }
  bool is_writable_cache() const override { return false; }
  bool is_healthy() const override {
    const auto snap =
        bypass_.snapshot(clouddrive::LayeredCacheBypass::Lane::kRead);
    return !selector_.roots().empty() &&
           snap.mode != clouddrive::LayeredCacheBypass::Mode::kBypassed &&
           snap.mode != clouddrive::LayeredCacheBypass::Mode::kSampling;
  }
  bool run_health_canary_once();
  clouddrive::LayeredCacheBypass &layered_bypass() { return bypass_; }
  uint64_t dns_cache_hits() const { return http_client_.dns_cache_hits(); }

  ssize_t read_block(const TierCacheKey &key, uint64_t offset_in_block,
                     void *dst, size_t len, TierReadContext *ctx) override;
  ssize_t read_blocks_batch(const TierCacheKey &base_key, uint64_t start_block,
                            size_t count, std::vector<std::string> *blocks_out,
                            TierReadContext *ctx) override;
  uint64_t batch_blocks_read() const {
    return batch_blocks_read_.load(std::memory_order_relaxed);
  }
  uint64_t decompressed_blocks() const {
    return decompressed_blocks_.load(std::memory_order_relaxed);
  }
  uint64_t rdma_hits() const { return rdma_client_.rdma_hits(); }
  uint64_t rdma_zerocopy_hits() const {
    return rdma_client_.rdma_zerocopy_hits();
  }
  uint32_t rdma_qps() const { return rdma_client_.num_qps(); }
  uint64_t tls_handshakes() const { return http_client_.tls_handshakes(); }
  uint64_t slow_root_ejections() const {
    return slow_root_ejections_.load(std::memory_order_relaxed);
  }
  bool global_bypass_active() const {
    return bypass_.snapshot(clouddrive::LayeredCacheBypass::Lane::kRead).level >
           0;
  }
  P2pBlacklist &blacklist() { return blacklist_; }
  int stat_file(std::string_view scope, std::string_view path,
                uint64_t *size_out, std::string *version_out,
                TierReadContext *ctx = nullptr) override;
  void invalidate_file(std::string_view scope, std::string_view path,
                       std::string_view version = {}) override;
  TierStatsSnapshot stats() const override;

 private:
  Options opts_;
  P2pRootSelector selector_;
  P2pBlacklist blacklist_;
  P2pPeerHealthTracker root_health_;
  P2pHttpClient http_client_;
  P2pRdmaClient rdma_client_;
  clouddrive::LayeredCacheBypass bypass_;

  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> misses_{0};
  std::atomic<uint64_t> errors_{0};
  std::atomic<uint64_t> crc_errors_{0};
  std::atomic<uint64_t> bytes_read_{0};
  std::atomic<uint64_t> batch_blocks_read_{0};
  std::atomic<uint64_t> decompressed_blocks_{0};
  std::atomic<uint64_t> slow_root_ejections_{0};
  std::atomic<uint64_t> dns_refreshes_{0};

  std::mutex dns_mu_;
  DnsResolverFn test_dns_resolver_;
  std::mutex bg_mu_;
  std::condition_variable bg_cv_;
  bool bg_stopping_ = false;
  std::thread bg_thread_;
};

}  // namespace tiered_cache
}  // namespace OssFileSystem

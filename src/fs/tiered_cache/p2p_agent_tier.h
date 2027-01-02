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
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "cache_tier.h"
#include "common/sharded_histogram.h"
#include "common/shm_metrics_aggregator.h"
#include "oss/clouddrive/cd_cache_bypass.h"
#include "p2p_protocol.h"
#include "tiered_cache_pipeline.h"

namespace OssFileSystem {
namespace tiered_cache {

// Tier 3: P2P FS (Agent) Cache Tier.
//
// Deeply references `eic-p2p` (`fs/p2pfs/` + `eic-p2p/core/`):
//   - Decentralized Rendezvous Hash (HRW) Root selection (`P2pRootSelector`).
//   - Per-file `P2pConnectionTracer` updated on Root `BUSY + Redirect` responses
//     WITHOUT consuming retry budget, forming a dynamic per-file P2P tree.
//   - Hop-count `TTL` loop guard (`508 Loop Detected` / `-EDEADLK`) +
//     `P2pBlacklist` propagation to Root for broken-subtree self-healing.
//   - `FailoverFS`-style `SlidingCacheBypass` circuit breaker so degraded P2P
//     layer fails open cleanly to Tier 4 Root FS / Tier 5 Remote Storage.
//   - Embedded peer HTTP/1.1 keep-alive listener serving downstream child
//     Agents directly from this Agent's own `TieredCachePipeline`
//     (L1 SHM -> L2 SSD -> upstream P2P/Root -> L5 Remote, with `ttl - 1`).
class P2pAgentTier : public ICacheTier {
 public:
  struct Options {
    std::vector<std::string> root_addrs;      // Rendezvous Root node endpoints
    std::string listen_addr;                  // Empty => client-only Agent
    std::string advertise_addr;               // Public addr reported to Root (default: bound_addr)
    std::string auth_secret;                  // Optional shared HMAC-SHA256 / token secret
    bool auth_require_hmac = false;           // Reject legacy plaintext header when true
    P2pTlsOptions tls;                        // Optional OpenSSL 3.5 TLS / mTLS
    P2pWireCompress wire_compress = P2pWireCompress::kAuto;
    std::string root_discovery_dns;           // Optional "dns:host:port", "srv:...", or "file:<path>"
    uint32_t root_discovery_interval_sec = 15;
    std::string root_discovery_backup_file;   // Optional atomic .rootlist disk fallback
    std::string root_prefix_groups;           // Optional "/pfx/=r1:p,r2:p;/pfx2/=r3:p"
    std::string domain;                       // Optional VPC / AZ / tenant domain isolation
    uint64_t timeout_ms = 3000;               // Per-RPC timeout (Root / fallback)
    uint64_t peer_soft_timeout_ms = 400;      // Tighter RPC timeout for peer Agents
    uint64_t peer_hedge_delay_ms = 120;       // 0 = off; parallel hedge to Root if peer stalls
    uint32_t default_ttl = 8;                 // Hop budget for loop prevention
    uint32_t max_redirects = 8;               // Max BUSY redirects per read
    uint32_t max_retries = 2;                 // Max failure retries per read
    uint64_t blacklist_ttl_sec = 15;          // Failed/slow peer cooldown TTL
    uint64_t tracer_ttl_sec = 120;            // ConnectionTracer entry TTL
    uint64_t slow_tracer_ttl_sec = 15;        // Shortened tracer TTL on jittery peer
    uint64_t bypass_slow_ms = 150;            // Per-peer & tier slow cutoff
    uint32_t peer_slow_consecutive_eject = 3; // Consecutive slow RPCs to eject peer
    uint32_t max_downstream_children = 16;    // Concurrent inbound serve cap
    size_t server_workers = 8;                // Inbound HTTP worker threads
    bool verify_crc32c = true;                // Verify X-Ossfs2-P2P-CRC32C
    // Optional RoCEv2 one-sided RDMA_READ acceleration ("auto" or "mlx5_0"):
    std::string rdma_dev;
    uint64_t rdma_mr_mb = 16;
    uint32_t rdma_tos = 0;
    uint32_t rdma_qps = 8;
    int rdma_gid_idx = -1;  // -1 = auto-match TCP socket IPv4/IPv6 RoCEv2 GID
    // Large-file Stripe-level HRW Root routing (spreads giant files across all
    // Roots while preserving contiguous stripe locality; 0 disables striping):
    uint64_t root_stripe_bytes = 256ULL * 1024 * 1024;
    uint64_t root_stripe_threshold_bytes = 1024ULL * 1024 * 1024;
    // Dynamic control-plane heartbeat & async post-mutation Root invalidation:
    uint32_t heartbeat_interval_sec = 0;      // 0 = off; e.g. 5s in daemon
    bool async_root_invalidate = false;       // Async POST /p2p/v1/invalidate

    // Symmetric Hybrid Mode (PrimaryFS): if HRW selects self as primary Root,
    // short-circuit P2P hop cleanly to fall through to local/origin.
    bool enable_primary_self_root = false;

    // Egress bandwidth cap & dynamic regex/prefix throughput breaker:
    uint64_t egress_limit_mbps = 0;           // 0 = unlimited
    bool egress_exempt_loopback = true;
    std::string scope_breaker_rules;          // e.g. "/models/=500;^/bad/=0"

    // Retry backoff jitter & background blacklist / canary health probe:
    uint64_t retry_base_backoff_ms = 5;       // 0 = immediate retry
    uint32_t blacklist_probe_interval_sec = 3; // 0 = off

    // Optional cross-process POSIX SHM host metrics aggregator file:
    std::string host_metrics_shm;
  };

  explicit P2pAgentTier(Options opts);
  ~P2pAgentTier() override;

  P2pAgentTier(const P2pAgentTier &) = delete;
  P2pAgentTier &operator=(const P2pAgentTier &) = delete;

  // Binds the local TieredCachePipeline that this Agent's inbound peer server
  // will read from when serving downstream child Agents (stored as weak_ptr to
  // avoid reference cycles).
  void bind_serving_pipeline(std::weak_ptr<TieredCachePipeline> pipeline);

  // Starts the optional inbound P2P peer listener (when opts_.listen_addr is
  // non-empty). Returns 0 on success.
  int start_server();
  void stop_server();
  // Notifies Roots via POST /p2p/v1/leave, drains in-flight requests up to
  // `drain_timeout_ms`, then shuts down the listener cleanly.
  void graceful_stop(uint64_t drain_timeout_ms = 5000);

  // Sends POST /p2p/v1/leave to Roots so children are smoothly re-parented.
  size_t notify_root_leave();

  // Sends POST /p2p/v1/evict to a peer/root after CRC32C corruption detection.
  void notify_peer_evict(const std::string &peer_addr, const TierCacheKey &key);

  // Live hot-reload controls (invoked via SIGHUP or /p2p/v1/admin/*):
  int update_scope_breaker(std::string_view spec);
  void set_egress_limit_mbps(uint64_t mbps, bool exempt_loopback = true);

  // Runs one off-foreground health canary & blacklisted-peer recovery probe.
  bool run_health_canary_once();

  bool server_running() const { return server_ && server_->running(); }
  std::string bound_addr() const {
    return server_ ? server_->bound_addr() : std::string{};
  }
  std::string advertise_addr() const;

  P2pRootSelector &root_selector() { return selector_; }
  P2pBlacklist &blacklist() { return blacklist_; }
  P2pConnectionTracer &connection_tracer() { return tracer_; }

  // Broadcasts active invalidation to the Rendezvous Root for (scope, path).
  void notify_root_invalidate(std::string_view scope, std::string_view path,
                              std::string_view version = {});

  // Enqueues an asynchronous non-blocking POST /p2p/v1/invalidate to Root.
  void enqueue_async_root_invalidate(std::string_view scope,
                                     std::string_view path,
                                     std::string_view version = {});

  // Sends one immediate liveness heartbeat to all configured Roots.
  size_t send_heartbeat_once();

  // Refreshes Root ring from `opts_.root_discovery_dns` (dns:host:port or
  // srv:_svc._tcp.domain). Returns count of discovered roots.
  size_t refresh_roots_from_dns();

  // Test hook overriding DNS/SRV discovery resolver.
  using DnsResolverFn =
      std::function<std::vector<std::string>(std::string_view)>;
  void set_dns_resolver_for_test(DnsResolverFn fn) {
    std::lock_guard<std::mutex> lk(dns_mu_);
    test_dns_resolver_ = std::move(fn);
  }

  // Starts/stops background heartbeat & async invalidation worker.
  void start_bg_control();
  void stop_bg_control();

  // Telemetry counters specific to P2P Agent role:
  uint64_t peer_hits() const {
    return peer_hits_.load(std::memory_order_relaxed);
  }
  uint64_t root_served_hits() const {
    return root_served_hits_.load(std::memory_order_relaxed);
  }
  uint64_t served_requests() const {
    return served_requests_.load(std::memory_order_relaxed);
  }
  uint64_t served_bytes() const {
    return served_bytes_.load(std::memory_order_relaxed);
  }
  uint64_t sendfile_hits() const {
    return sendfile_hits_.load(std::memory_order_relaxed);
  }
  bool rdma_enabled() const { return rdma_client_.available(); }
  uint64_t rdma_hits() const { return rdma_client_.rdma_hits(); }
  uint64_t rdma_zerocopy_hits() const {
    return rdma_client_.rdma_zerocopy_hits();
  }
  uint64_t rdma_served_zerocopy_hits() const {
    return rdma_served_zerocopy_hits_.load(std::memory_order_relaxed);
  }
  uint32_t rdma_qps() const { return rdma_client_.num_qps(); }
  uint64_t heartbeats_sent() const {
    return heartbeats_sent_.load(std::memory_order_relaxed);
  }
  uint64_t async_invalidations_sent() const {
    return async_invalidations_sent_.load(std::memory_order_relaxed);
  }
  uint64_t loop_detections() const {
    return loop_detections_.load(std::memory_order_relaxed);
  }
  uint64_t batch_blocks_read() const {
    return batch_blocks_read_.load(std::memory_order_relaxed);
  }
  uint64_t compressed_blocks_served() const {
    return compressed_blocks_served_.load(std::memory_order_relaxed);
  }
  uint64_t compressed_bytes_saved() const {
    return compressed_bytes_saved_.load(std::memory_order_relaxed);
  }
  uint64_t decompressed_blocks() const {
    return decompressed_blocks_.load(std::memory_order_relaxed);
  }
  uint64_t pushed_invalidations_received() const {
    return pushed_invalidations_received_.load(std::memory_order_relaxed);
  }
  uint64_t dns_refreshes() const {
    return dns_refreshes_.load(std::memory_order_relaxed);
  }
  uint64_t auth_rejected() const { return auth_verifier_.rejected_count(); }
  uint64_t tls_handshakes() const { return http_client_.tls_handshakes(); }
  bool tls_enabled() const { return server_ && server_->tls_enabled(); }
  uint64_t slow_peer_ejections() const {
    return slow_peer_ejections_.load(std::memory_order_relaxed);
  }
  uint64_t hedged_reads() const {
    return hedged_reads_.load(std::memory_order_relaxed);
  }
  uint64_t hedged_wins() const {
    return hedged_wins_.load(std::memory_order_relaxed);
  }
  uint64_t inbound_ewma_us() const {
    return inbound_ewma_us_.load(std::memory_order_relaxed);
  }
  uint64_t rebalance_pushes_received() const {
    return rebalance_pushes_received_.load(std::memory_order_relaxed);
  }
  uint64_t evict_requests_received() const {
    return evict_requests_received_.load(std::memory_order_relaxed);
  }
  uint64_t self_root_short_circuits() const {
    return self_root_short_circuits_.load(std::memory_order_relaxed);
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
  uint64_t canary_probes() const {
    return bypass_.snapshot(clouddrive::LayeredCacheBypass::Lane::kRead)
        .canary_probes;
  }
  uint64_t blacklist_probes_recovered() const {
    return blacklist_probes_recovered_.load(std::memory_order_relaxed);
  }
  uint64_t dns_cache_hits() const { return http_client_.dns_cache_hits(); }
  uint64_t rdma_fence_resets() const { return rdma_client_.rdma_fence_resets(); }
  uint64_t budget_expired_reads() const {
    return budget_expired_reads_.load(std::memory_order_relaxed);
  }
  P2pSubhealthArbitrator &subhealth_arbitrator() { return subhealth_arb_; }
  P2pSubhealthArbitrator::Stats subhealth_stats() const {
    return subhealth_arb_.stats();
  }
  P2pPeerHealthTracker &peer_health() { return peer_health_; }
  clouddrive::LayeredCacheBypass &layered_bypass() { return bypass_; }
  bool global_bypass_active() const {
    return bypass_.snapshot(clouddrive::LayeredCacheBypass::Lane::kRead).level >
           0;
  }

  // ICacheTier overrides:
  CacheTierKind kind() const override { return CacheTierKind::kP2pAgent; }
  std::string name() const override { return "p2p_fs_agent"; }
  bool is_writable_cache() const override { return false; }
  bool is_healthy() const override {
    const auto snap =
        bypass_.snapshot(clouddrive::LayeredCacheBypass::Lane::kRead);
    return !selector_.roots().empty() &&
           snap.mode != clouddrive::LayeredCacheBypass::Mode::kBypassed &&
           snap.mode != clouddrive::LayeredCacheBypass::Mode::kSampling;
  }

  ssize_t read_block(const TierCacheKey &key, uint64_t offset_in_block,
                     void *dst, size_t len, TierReadContext *ctx) override;
  ssize_t read_blocks_batch(const TierCacheKey &base_key, uint64_t start_block,
                            size_t count, std::vector<std::string> *blocks_out,
                            TierReadContext *ctx) override;
  int stat_file(std::string_view scope, std::string_view path,
                uint64_t *size_out, std::string *version_out,
                TierReadContext *ctx = nullptr) override;
  void invalidate_file(std::string_view scope, std::string_view path,
                       std::string_view version = {}) override;
  void clear() override;
  TierStatsSnapshot stats() const override;

 private:
  struct AsyncInvalItem {
    std::string scope;
    std::string path;
    std::string version;
  };

  void handle_inbound_request(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_inbound_block(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_inbound_blocks_batch(const P2pHttpRequest &req,
                                   P2pHttpResponse *resp);
  void handle_inbound_put_block(const P2pHttpRequest &req,
                                P2pHttpResponse *resp);
  void handle_inbound_prefetch(const P2pHttpRequest &req,
                               P2pHttpResponse *resp);
  void handle_inbound_hit(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_inbound_evict(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_inbound_object_gateway(const P2pHttpRequest &req,
                                     P2pHttpResponse *resp);
  void handle_inbound_invalidate(const P2pHttpRequest &req,
                                 P2pHttpResponse *resp);
  void handle_inbound_rebalance(const P2pHttpRequest &req,
                                P2pHttpResponse *resp);
  void handle_inbound_admin_shm(const P2pHttpRequest &req,
                                P2pHttpResponse *resp);
  void handle_inbound_admin_control(const P2pHttpRequest &req,
                                    P2pHttpResponse *resp);
  void handle_inbound_health(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void handle_inbound_metrics(const P2pHttpRequest &req, P2pHttpResponse *resp);
  void record_scope_bytes(const std::string &scope, uint64_t bytes);
  int provide_rdma_block(const TierCacheKey &key, uint64_t off_in_blk,
                         size_t req_len, uint16_t ttl, bool direct_mode,
                         void *dst_mr, size_t *out_len, uint32_t *out_crc32c,
                         uint8_t *out_hit_tier, uint8_t *out_role,
                         P2pRdmaZeroCopyPin *zc_pin_out);
  void bg_control_loop();
  std::string format_blacklist_header(const std::vector<std::string> &extra) const;

  Options opts_;
  P2pAuthVerifier auth_verifier_;
  P2pScopeBreaker scope_breaker_;
  P2pRootSelector selector_;
  P2pBlacklist blacklist_;
  P2pPeerHealthTracker peer_health_;
  P2pSubhealthArbitrator subhealth_arb_;
  P2pConnectionTracer tracer_;
  P2pHttpClient http_client_;
  P2pRdmaClient rdma_client_;
  clouddrive::LayeredCacheBypass bypass_;
  ShardedLatencyHistogram block_latency_hist_;
  mutable std::mutex scope_bytes_mu_;
  std::unordered_map<std::string, uint64_t> scope_served_bytes_;

  mutable std::mutex dns_mu_;
  DnsResolverFn test_dns_resolver_;

  mutable std::mutex pipe_mu_;
  std::weak_ptr<TieredCachePipeline> serving_pipeline_;
  std::unique_ptr<P2pHttpServer> server_;
  std::unique_ptr<ShmMetricsAggregator> host_metrics_;
  std::atomic<uint32_t> active_inbound_{0};

  // Background heartbeat & async Root invalidation worker:
  std::mutex bg_mu_;
  std::condition_variable bg_cv_;
  std::deque<AsyncInvalItem> inval_queue_;
  bool bg_started_ = false;
  bool bg_stopping_ = false;
  std::thread bg_thread_;

  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> peer_hits_{0};
  std::atomic<uint64_t> root_served_hits_{0};
  std::atomic<uint64_t> misses_{0};
  std::atomic<uint64_t> errors_{0};
  std::atomic<uint64_t> crc_errors_{0};
  std::atomic<uint64_t> redirects_{0};
  std::atomic<uint64_t> loop_detections_{0};
  std::atomic<uint64_t> bytes_read_{0};
  std::atomic<uint64_t> served_requests_{0};
  std::atomic<uint64_t> served_bytes_{0};
  std::atomic<uint64_t> sendfile_hits_{0};
  std::atomic<uint64_t> heartbeats_sent_{0};
  std::atomic<uint64_t> async_invalidations_sent_{0};
  std::atomic<uint64_t> batch_blocks_read_{0};
  std::atomic<uint64_t> compressed_blocks_served_{0};
  std::atomic<uint64_t> compressed_bytes_saved_{0};
  std::atomic<uint64_t> decompressed_blocks_{0};
  std::atomic<uint64_t> pushed_invalidations_received_{0};
  std::atomic<uint64_t> dns_refreshes_{0};
  std::atomic<uint64_t> rdma_served_zerocopy_hits_{0};
  std::atomic<uint64_t> slow_peer_ejections_{0};
  std::atomic<uint64_t> hedged_reads_{0};
  std::atomic<uint64_t> hedged_wins_{0};
  std::atomic<uint64_t> inbound_ewma_us_{0};
  std::atomic<uint64_t> rebalance_pushes_received_{0};
  std::atomic<uint64_t> evict_requests_received_{0};
  std::atomic<uint64_t> self_root_short_circuits_{0};
  std::atomic<uint64_t> prefetch_requests_served_{0};
  std::atomic<uint64_t> hit_probes_served_{0};
  std::atomic<uint64_t> put_blocks_served_{0};
  std::atomic<uint64_t> gateway_requests_served_{0};
  std::atomic<uint64_t> blacklist_probes_recovered_{0};
  std::atomic<uint64_t> budget_expired_reads_{0};
};

}  // namespace tiered_cache
}  // namespace OssFileSystem

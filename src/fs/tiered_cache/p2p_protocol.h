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

#include <regex.h>
#include <sys/types.h>
#include <unistd.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "cache_tier.h"
#include "common/dma_safety.h"
#include "common/rdma_rc_transport.h"

struct ssl_ctx_st;
struct ssl_st;

namespace OssFileSystem {
namespace tiered_cache {

// ==================== TLS / mTLS, HMAC Auth & Wire Compression ==============

struct P2pTlsOptions {
  bool enabled = false;
  std::string cert_file;              // Server cert or mTLS client cert (PEM)
  std::string key_file;               // Private key (PEM)
  std::string ca_file;                // Trusted CA bundle (PEM)
  bool require_client_cert = false;   // mTLS: server requires verified client cert
  bool insecure_skip_verify = false;  // Client skips peer cert check (dev/self-signed)
};

enum class P2pWireCompress : uint8_t {
  kOff = 0,
  kAuto = 1,  // Sample entropy; compress with LZ4/Zstd only if >= 10% saved
  kLz4 = 2,
  kZstd = 3,
};

P2pWireCompress parse_p2p_wire_compress(std::string_view s);
const char *p2p_wire_compress_name(P2pWireCompress m);

// Compression inflight concurrency limiter + silent-mode latency health breaker
// (inspired by UniStore CompressInflightLimiter + QATHealthChecker):
//   - Bounds both per-thread and global concurrent compression ops; when
//     saturated, automatically bypasses compression to uncompressed raw wire
//     transfer to protect P99 tail latency instead of queuing CPU work.
//   - Tracks consecutive slow/failed compressions and enters a bounded silent
//     bypass cooldown window when CPU contention degrades compression speed.
class CompressInflightLimiter {
 public:
  struct Config {
    uint32_t max_global_inflight = 16;
    uint32_t max_thread_inflight = 2;
    uint64_t slow_compress_us = 25000;      // >= 25 ms single block -> slow
    uint32_t consecutive_slow_to_trip = 4;  // 4 consecutive slow ops -> trip
    uint64_t silent_cooldown_ms = 5000;     // 5 s silent bypass window
  };

  enum class BypassReason : uint8_t {
    kNone = 0,
    kThreadInflight = 1,
    kGlobalInflight = 2,
    kSilentBreaker = 3,
  };

  struct Stats {
    uint32_t active_global_inflight = 0;
    uint64_t admitted = 0;
    uint64_t bypassed_thread_inflight = 0;
    uint64_t bypassed_global_inflight = 0;
    uint64_t bypassed_silent_breaker = 0;
    uint64_t slow_events = 0;
    uint64_t breaker_trips = 0;
    bool silent_mode_active = false;
  };

  class AcquireGuard {
   public:
    AcquireGuard() = default;
    AcquireGuard(CompressInflightLimiter *owner, BypassReason reason)
        : owner_(owner), reason_(reason) {}
    ~AcquireGuard() { release(); }

    AcquireGuard(const AcquireGuard &) = delete;
    AcquireGuard &operator=(const AcquireGuard &) = delete;
    AcquireGuard(AcquireGuard &&o) noexcept
        : owner_(o.owner_),
          reason_(o.reason_),
          recorded_us_(o.recorded_us_),
          has_duration_(o.has_duration_) {
      o.owner_ = nullptr;
      o.reason_ = BypassReason::kGlobalInflight;
    }

    bool admitted() const { return owner_ != nullptr && reason_ == BypassReason::kNone; }
    bool bypassed() const { return !admitted(); }
    BypassReason bypass_reason() const { return reason_; }
    void record_duration_us(uint64_t us) {
      recorded_us_ = us;
      has_duration_ = true;
    }
    void release();

   private:
    CompressInflightLimiter *owner_ = nullptr;
    BypassReason reason_ = BypassReason::kNone;
    uint64_t recorded_us_ = 0;
    bool has_duration_ = false;
  };

  explicit CompressInflightLimiter(const Config &cfg);
  CompressInflightLimiter() : CompressInflightLimiter(Config{}) {}

  static CompressInflightLimiter &global();

  void configure(const Config &cfg);
  AcquireGuard try_acquire(uint64_t now_override_ms = 0);
  bool is_silent_mode_active(uint64_t now_override_ms = 0) const;
  void reset();
  Stats stats(uint64_t now_override_ms = 0) const;

 private:
  friend class AcquireGuard;
  void release_one(bool has_duration, uint64_t duration_us);
  static uint64_t steady_now_ms();
  static uint32_t &tl_inflight();

  Config cfg_;
  std::atomic<uint32_t> active_global_{0};
  std::atomic<uint32_t> consecutive_slow_{0};
  std::atomic<uint64_t> silent_until_ms_{0};
  std::atomic<uint64_t> admitted_{0};
  std::atomic<uint64_t> bypassed_thread_{0};
  std::atomic<uint64_t> bypassed_global_{0};
  std::atomic<uint64_t> bypassed_silent_{0};
  std::atomic<uint64_t> slow_events_{0};
  std::atomic<uint64_t> breaker_trips_{0};
};

// Compresses `src` using requested encoding (`kLz4`, `kZstd`, or `kAuto` ->
// Zstd if available else LZ4) only when `src_len >= 4096`, fast head+mid
// entropy probe passes, and output shrinks by >= `min_saving_pct`% (default:
// 25% for kAuto to avoid wasting CPU on high-speed 100GbE links, 10% for
// explicit kLz4/kZstd). Returns encoding actually used (`kOff` when left raw).
P2pWireCompress p2p_wire_compress_adaptive(const void *src, size_t src_len,
                                           P2pWireCompress mode,
                                           std::string_view accept_encoding,
                                           std::string *out_wire,
                                           uint32_t min_saving_pct = 0);

// Decompresses wire payload encoded as `encoding` ("lz4" or "zstd") into
// `out_raw` of exact expected size `raw_len`. Returns 0 on success.
int p2p_wire_decompress(std::string_view encoding, const void *wire,
                        size_t wire_len, size_t raw_len, std::string *out_raw);

// Appends HMAC-SHA256 timestamp + nonce anti-replay headers:
//   X-Ossfs2-P2P-Ts, X-Ossfs2-P2P-Nonce, X-Ossfs2-P2P-Sig
// signing `METHOD\nTARGET_URI\nTS\nNONCE` using `secret`.
void sign_p2p_request(const std::string &secret, std::string_view method,
                      std::string_view target_uri,
                      std::vector<std::pair<std::string, std::string>> *headers,
                      uint64_t override_epoch_sec = 0);

// Constant-time HMAC-SHA256 verifier with bounded timestamp skew & nonce
// anti-replay cache (backward-compatible with legacy `X-Ossfs2-P2P-Auth`
// unless `require_hmac` is true).
struct P2pHttpRequest;
class P2pAuthVerifier {
 public:
  P2pAuthVerifier(std::string secret = {}, bool require_hmac = false,
                  uint64_t max_skew_sec = 60, size_t max_nonces = 65536);

  bool enabled() const { return !secret_.empty(); }
  bool verify(const P2pHttpRequest &req, uint64_t override_epoch_sec = 0);
  uint64_t rejected_count() const {
    return rejected_.load(std::memory_order_relaxed);
  }
  uint64_t replay_rejected_count() const {
    return replay_rejected_.load(std::memory_order_relaxed);
  }

 private:
  std::string secret_;
  bool require_hmac_ = false;
  uint64_t max_skew_sec_ = 60;
  size_t max_nonces_ = 65536;
  std::mutex mu_;
  std::deque<std::pair<std::string, uint64_t>> nonce_order_;
  std::unordered_set<std::string> seen_nonces_;
  std::atomic<uint64_t> rejected_{0};
  std::atomic<uint64_t> replay_rejected_{0};
};

// Dynamic Root Service Discovery:
//   - "dns:<host>:<port>" (K8s Headless Service multi-A/AAAA via getaddrinfo)
//   - "srv:<_service._tcp.domain>" (RFC 2782 DNS SRV via dlopen libresolv)
//   - "file:<path>" (K8s ConfigMap / YAML / newline-or-CSV rootlist file)
//   - Plain comma-separated static addresses fallback.
std::vector<std::string> resolve_p2p_roots_from_dns(std::string_view spec);

// Atomic disk backup snapshot for discovered P2P roots (O_SYNC + tmp + rename,
// referencing eic-p2p FileRefresher) so restarts survive transient DNS outages.
int save_roots_backup_file(const std::string &path,
                           const std::vector<std::string> &roots);
std::vector<std::string> load_roots_backup_file(const std::string &path);

// Auto-detects a routable IP:port for `advertise_addr` when bound to wildcard
// (`0.0.0.0:<port>` or `[::]:<port>`), checking explicit_adv ->
// `OSSFS2_P2P_ADVERTISE_IP` env -> UDP route probe toward `peer_hints`.
bool is_wildcard_host(std::string_view host);
std::string resolve_routable_advertise_addr(
    const std::string &explicit_adv, const std::string &bound_addr,
    const std::vector<std::string> &peer_hints = {});

// Parses prefix-mux root groups spec:
//   "/models/=10.0.0.1:19700,10.0.0.2:19700;/datasets/=10.0.0.3:19700"
std::vector<std::pair<std::string, std::vector<std::string>>>
parse_p2p_prefix_groups(std::string_view spec);

// Gzip-compresses `in` into `out` (RFC 1952 gzip header via zlib).
bool p2p_gzip_compress(std::string_view in, std::string *out);

// Parses RFC 7233 single-range `Range: bytes=...` header against `total_size`.
// Returns:
//   0        : empty header -> serve full object [0, total_size - 1]
//   1        : valid partial range -> `*start_out`..`*end_out` inclusive (206)
//   -ERANGE  : invalid / unsatisfiable range (416)
int parse_http_byte_range(std::string_view range_hdr, uint64_t total_size,
                          uint64_t *start_out, uint64_t *end_out);

// ==================== Egress Rate Limiter & Dynamic Scope Breaker ============

// Token-bucket egress bandwidth limiter (MB/s) protecting NICs from P2P fan-out
// bursts. `rate_mbps == 0` disables throttling with a lock-free atomic check.
class P2pEgressLimiter {
 public:
  explicit P2pEgressLimiter(uint64_t rate_mbps = 0);

  void set_rate_mbps(uint64_t rate_mbps);
  uint64_t rate_mbps() const {
    return rate_mbps_.load(std::memory_order_acquire);
  }

  // Reserves tokens for `bytes`, sleeping cooperatively (watching `stop_fd` and
  // `deadline_us`) when bucket is depleted. Returns 0 on success, or negative
  // errno (`-ETIMEDOUT`, `-ECANCELED`).
  int acquire(size_t bytes, uint64_t deadline_us, int stop_fd = -1);

  uint64_t throttled_events() const {
    return throttled_events_.load(std::memory_order_relaxed);
  }
  uint64_t throttled_bytes() const {
    return throttled_bytes_.load(std::memory_order_relaxed);
  }

 private:
  std::atomic<uint64_t> rate_mbps_{0};
  std::mutex mu_;
  double tokens_bytes_ = 0.0;
  uint64_t last_refill_us_ = 0;
  std::atomic<uint64_t> throttled_events_{0};
  std::atomic<uint64_t> throttled_bytes_{0};
};

// Dynamic prefix/regex traffic breaker (referencing eic-p2p ThroughputBreaker).
// Spec format: semicolon-separated `pattern=limit_mbps` entries, e.g.:
//   "/models/=500;^/secret/.*=0;re:^/tmp/hot=100"
//   - `limit_mbps == 0` : hard shutoff (503 Service Unavailable)
//   - `limit_mbps > 0`  : per-rule egress rate cap (MB/s)
// Rules are hot-updatable at runtime via `update_rules()`.
class P2pScopeBreaker {
 public:
  struct Rule {
    std::string raw_pattern;
    bool is_regex = false;
    uint64_t limit_mbps = 0;
    std::shared_ptr<regex_t> compiled;
  };

  explicit P2pScopeBreaker(std::string_view spec = {});

  int update_rules(std::string_view spec);
  size_t rule_count() const;

  // Evaluates `scope` and `path` against configured rules.
  // Returns false when a hard-shutoff (`limit_mbps == 0`) rule matches.
  // Otherwise returns true and sets `*rate_limit_mbps_out` to the tightest
  // matching non-zero MB/s cap (or 0 if unlimited).
  bool evaluate(std::string_view scope, std::string_view path,
                uint64_t *rate_limit_mbps_out = nullptr);

  uint64_t blocked_requests() const {
    return blocked_requests_.load(std::memory_order_relaxed);
  }
  uint64_t throttled_requests() const {
    return throttled_requests_.load(std::memory_order_relaxed);
  }

 private:
  mutable std::mutex mu_;
  std::vector<Rule> rules_;
  std::atomic<uint64_t> blocked_requests_{0};
  std::atomic<uint64_t> throttled_requests_{0};
};

// Multi-block batch binary framing (`GET /p2p/v1/blocks`):
inline constexpr uint32_t kP2pBatchMagic = 0x4B4C424Fu;  // "OBLK"
struct __attribute__((packed)) P2pBatchRespHdr {
  uint32_t magic = kP2pBatchMagic;
  uint32_t count = 0;
};
struct __attribute__((packed)) P2pBatchEntryHdr {
  uint64_t block_index = 0;
  uint32_t raw_len = 0;
  uint32_t wire_len = 0;
  uint32_t crc32c = 0;
  uint8_t encoding = 0;  // 0=raw, 1=lz4, 2=zstd
  uint8_t hit_tier = 0;
  uint16_t status = 200;
};
static_assert(sizeof(P2pBatchRespHdr) == 8, "P2pBatchRespHdr must be 8 bytes");
static_assert(sizeof(P2pBatchEntryHdr) == 24,
              "P2pBatchEntryHdr must be 24 bytes");

// ==================== Endpoint & URL Utilities ====================

// Parses IPv4 ("host:port"), IPv6 ("[::1]:port"), or wildcard (":port").
bool parse_host_port(std::string_view addr, std::string *host_out,
                     uint16_t *port_out);

// Parses comma/whitespace-separated list of endpoints.
std::vector<std::string> parse_addr_list(std::string_view csv);

std::string url_encode(std::string_view s);
std::string url_decode(std::string_view s);
std::unordered_map<std::string, std::string> parse_query_string(
    std::string_view query);

// ==================== P2P Blacklist & ConnectionTracer ====================

// TTL-expiring peer blacklist (mirrors eic-p2p ExpireList<EndPoint>).
class P2pBlacklist {
 public:
  explicit P2pBlacklist(uint64_t default_ttl_sec = 15)
      : default_ttl_sec_(default_ttl_sec > 0 ? default_ttl_sec : 15) {}

  void add(const std::string &addr, uint64_t ttl_sec = 0);
  void remove(const std::string &addr);
  bool contains(const std::string &addr) const;
  std::vector<std::string> active_list() const;
  void clear();

 private:
  uint64_t default_ttl_sec_;
  mutable std::mutex mu_;
  mutable std::unordered_map<std::string, uint64_t> entries_;
};

// Per-peer EWMA RTT & sliding slow-ratio tracker enabling surgical slow-node
// ejection without poisoning the global tier circuit breaker.
class P2pPeerHealthTracker {
 public:
  struct Config {
    uint64_t slow_threshold_us = 150000;   // 150 ms default
    uint64_t window_ms = 5000;
    uint32_t min_samples = 4;
    double slow_ratio_to_eject = 0.50;
    uint32_t consecutive_slow_to_eject = 3;
    size_t max_peers = 4096;
  };

  explicit P2pPeerHealthTracker(const Config &cfg) : cfg_(cfg) {}
  P2pPeerHealthTracker() : P2pPeerHealthTracker(Config{}) {}

  // Records a completed RPC sample for `peer`. Returns true if this peer
  // should be surgically ejected (blacklisted + unpinned from ConnectionTracer).
  bool record(const std::string &peer, uint64_t latency_us, bool ok,
              uint64_t now_override_ms = 0);

  // Returns true if `peer` is currently showing elevated latency (suspect).
  bool is_elevated(const std::string &peer,
                   uint64_t threshold_us = 0) const;

  uint64_t ewma_us(const std::string &peer) const;
  void reset(const std::string &peer);
  void clear();

 private:
  struct PeerState {
    uint64_t ewma_us = 0;
    uint64_t window_start_ms = 0;
    uint64_t last_seen_ms = 0;
    uint32_t win_total = 0;
    uint32_t win_slow = 0;
    uint32_t consecutive_slow = 0;
  };

  Config cfg_;
  mutable std::mutex mu_;
  std::unordered_map<std::string, PeerState> peers_;
};

// Four-stage P2P subhealth arbitrator (inspired by ByteDrive
// SlowClientArbitrator -> SlowSegmentArbitrator -> SlowBsArbitrator ->
// BlackholeBsArbitrator):
//   Stage 1 (LocalClientSlow): if >= `local_slow_peer_ratio` of >= 2 distinct
//     active peers/roots are simultaneously slow/failing in the sliding window,
//     attribute degradation to local host NIC/CPU congestion and SUPPRESS
//     remote peer blacklisting to avoid cascading false ejections.
//   Stage 2 (FileOriginSlow): if the SAME `file_key` is slow across >= 2
//     distinct upstream nodes while sibling files on those peers stay fast,
//     attribute slowdown to the origin object/stripe rather than the peer.
//   Stage 3 (PeerSlow): peer-specific slowness (consecutive slow or slow ratio
//     breached while sibling peers remain healthy) -> surgical peer ejection.
//   Stage 4 (Blackhole): peer suffers >= `blackhole_min_timeouts` consecutive
//     timeouts / transport failures with zero received bytes while sibling
//     peers are healthy -> immediate blackhole quarantine.
class P2pSubhealthArbitrator {
 public:
  struct Config {
    uint64_t slow_threshold_us = 150000;
    uint64_t window_ms = 5000;
    uint32_t min_distinct_peers_for_local_slow = 2;
    double local_slow_peer_ratio = 0.60;
    uint32_t min_peer_samples = 3;
    double peer_slow_ratio_to_eject = 0.50;
    uint32_t consecutive_slow_to_eject = 3;
    uint32_t blackhole_min_timeouts = 3;
    size_t max_peers = 4096;
    size_t max_files = 4096;
  };

  enum class Verdict : uint8_t {
    kHealthy = 0,
    kLocalClientSlow = 1,
    kFileOriginSlow = 2,
    kEjectSlowPeer = 3,
    kQuarantineBlackhole = 4,
  };

  struct Stats {
    uint64_t local_slow_suppressed = 0;
    uint64_t file_slow_suppressed = 0;
    uint64_t peer_slow_ejections = 0;
    uint64_t blackhole_quarantines = 0;
  };

  explicit P2pSubhealthArbitrator(const Config &cfg);
  P2pSubhealthArbitrator() : P2pSubhealthArbitrator(Config{}) {}

  Verdict record_sample(const std::string &peer, const std::string &file_key,
                        uint64_t latency_us, uint64_t bytes_received, bool ok,
                        bool timed_out, uint64_t now_override_ms = 0);

  void reset_peer(const std::string &peer);
  void clear();
  Stats stats() const;

 private:
  struct PeerWindow {
    uint64_t win_start_ms = 0;
    uint64_t last_seen_ms = 0;
    uint32_t total = 0;
    uint32_t slow_or_err = 0;
    uint32_t consecutive_slow = 0;
    uint32_t consecutive_timeouts_zero_bytes = 0;
    uint64_t bytes_received_in_win = 0;
  };
  struct FileWindow {
    uint64_t win_start_ms = 0;
    uint64_t last_seen_ms = 0;
    std::unordered_set<std::string> slow_peers;
  };

  Config cfg_;
  mutable std::mutex mu_;
  std::unordered_map<std::string, PeerWindow> peers_;
  std::unordered_map<std::string, FileWindow> files_;
  std::atomic<uint64_t> local_slow_suppressed_{0};
  std::atomic<uint64_t> file_slow_suppressed_{0};
  std::atomic<uint64_t> peer_slow_ejections_{0};
  std::atomic<uint64_t> blackhole_quarantines_{0};
};

// Cross-request adjacent physical block coalescer (inspired by UniStore
// BlockProxy OneHopReadDataTask):
//   - When multiple concurrent requests miss on neighboring blocks
//     (e.g. blk N, N+1, N+2) of the same file within a short micro-batch
//     window (`coalesce_window_us`), coalesces them into a single contiguous
//     batch fetch (`[start_block, start_block + count)`) and slices each block
//     back to its waiter.
//   - Respects per-waiter monotonic `deadline_us` (early `-ETIMEDOUT` pruning).
class AdjacentReadCoalescer {
 public:
  struct Config {
    uint64_t coalesce_window_us = 250;  // Micro-batch wait window
    size_t max_coalesce_blocks = 8;     // Max contiguous blocks per batch
    size_t max_gap_blocks = 0;          // 0 = strictly contiguous blocks
  };

  struct Stats {
    uint64_t total_requests = 0;
    uint64_t coalesced_requests = 0;
    uint64_t coalesced_batches = 0;
    uint64_t saved_rpcs = 0;
    uint64_t expired_waiters = 0;
  };

  // Batch fetcher callback: fetches contiguous blocks [start_block,
  // start_block + count) into `blocks_out` (length == count). Returns number
  // of fetched blocks (>= 0) or negative errno.
  using BatchFetchFn = std::function<ssize_t(
      uint64_t start_block, size_t count, uint64_t min_deadline_us,
      std::vector<std::string> *blocks_out)>;

  explicit AdjacentReadCoalescer(const Config &cfg);
  AdjacentReadCoalescer() : AdjacentReadCoalescer(Config{}) {}

  // Submits a single block read into the coalescer for `file_key` and blocks
  // until its coalesced batch finishes (or `deadline_us` expires).
  // Populates `block_data_out` on success and returns 0, or negative errno.
  int fetch_block(const std::string &file_key, uint64_t block_index,
                  uint64_t deadline_us, const BatchFetchFn &batch_fn,
                  std::string *block_data_out);

  Stats stats() const;

 private:
  struct PendingBatch {
    std::mutex mu;
    std::condition_variable cv;
    uint64_t start_block = 0;
    uint64_t end_block = 0;  // inclusive
    uint64_t min_deadline_us = 0;
    size_t waiter_count = 0;
    bool dispatched = false;
    bool done = false;
    int rc = -EIO;
    std::vector<std::string> blocks;
  };

  Config cfg_;
  std::mutex mu_;
  std::unordered_map<std::string, std::vector<std::shared_ptr<PendingBatch>>>
      pending_;
  std::atomic<uint64_t> total_requests_{0};
  std::atomic<uint64_t> coalesced_requests_{0};
  std::atomic<uint64_t> coalesced_batches_{0};
  std::atomic<uint64_t> saved_rpcs_{0};
  std::atomic<uint64_t> expired_waiters_{0};
};

// Maps `file_key -> assigned upstream parent addr` (mirrors eic-p2p
// ConnectionTracer), updated on -EBUSY redirect without retry penalty.
class P2pConnectionTracer {
 public:
  explicit P2pConnectionTracer(uint64_t ttl_sec = 120,
                               size_t max_entries = 65536)
      : ttl_sec_(ttl_sec > 0 ? ttl_sec : 120),
        max_entries_(max_entries > 0 ? max_entries : 65536) {}

  bool get(const std::string &file_key, std::string *upstream_out) const;
  bool get(const std::string &file_key, std::string *upstream_out,
           bool *is_root_out) const;
  void set(const std::string &file_key, const std::string &upstream,
           uint64_t override_ttl_sec = 0, bool is_root = false);
  void erase(const std::string &file_key);
  void erase_file_prefix(std::string_view file_key_prefix);
  void erase_upstream(const std::string &dead_upstream);
  void clear();
  size_t size() const;

 private:
  struct Entry {
    std::string upstream;
    uint64_t expire_us = 0;
    bool is_root = false;
  };
  uint64_t ttl_sec_;
  size_t max_entries_;
  mutable std::mutex mu_;
  mutable std::unordered_map<std::string, Entry> map_;
};

// ==================== Rendezvous Hash Root Selector ====================

// Computes HRW routing / tree key for a block request.
// When `stripe_bytes > 0` and `key.file_size >= stripe_threshold_bytes`,
// appends `#s<stripe_idx>` so giant files (e.g. 64 GiB / 500 GiB checkpoints)
// spread evenly across all Root nodes instead of hot-spotting a single Root.
std::string make_stripe_routing_key(const TierCacheKey &key,
                                    uint64_t stripe_bytes,
                                    uint64_t stripe_threshold_bytes);

// Decentralized Rendezvous Hash (HRW + CityHash64, supporting IPv4 + IPv6,
// prefix/domain mux groups, and deterministic failover skipping blacklisted
// roots — referencing eic-p2p/fs/p2pfs/root_selector.cpp).
class P2pRootSelector {
 public:
  explicit P2pRootSelector(std::vector<std::string> roots = {});

  void set_roots(std::vector<std::string> roots);
  void add_prefix_group(std::string prefix, std::vector<std::string> roots);
  void clear_prefix_groups();
  std::vector<std::string> roots() const;
  std::vector<std::string> all_roots() const;

  // Selects highest-scoring healthy root for `routing_key` (optionally
  // matching `path` against prefix groups), skipping any address present in
  // `blacklist` or matching `exclude_self`. If `allow_blacklisted_fallback`
  // is true and every non-self root is blacklisted (e.g. transient outage),
  // falls back to the highest-HRW non-self root to prevent total blackhole.
  std::string select_root(std::string_view routing_key,
                          const std::unordered_set<std::string> &blacklist,
                          std::string_view path = {},
                          std::string_view exclude_self = {},
                          bool allow_blacklisted_fallback = false) const;

  // Returns full deterministic priority ordering of candidate roots.
  std::vector<std::string> rank_roots(std::string_view routing_key,
                                      std::string_view path = {}) const;

 private:
  mutable std::mutex mu_;
  std::vector<std::string> default_roots_;
  std::vector<std::pair<std::string, std::vector<std::string>>> prefix_groups_;
};

// ==================== Root-Side Per-File TreeManager ====================

// Manages dynamic bounded-degree P2P distribution trees per file on Root
// (referencing eic-p2p TreeManager / Tree, upgraded from blind random parent
// selection to BFS depth+load-balanced parent selection!).
class P2pTreeManager {
 public:
  struct Options {
    uint32_t max_direct_children = 6;      // direct Agents served by Root
    uint32_t max_agent_children = 4;       // downstream children per Agent
    uint64_t tree_ttl_sec = 300;           // idle per-file tree expiration
    size_t max_trees = 65536;              // LRU cap on active file trees
    uint64_t slow_parent_latency_us = 150000;  // >= 150ms => degraded parent
    uint32_t busy_load_percent = 85;       // >= 85% inbound cap => degraded
  };

  // Optional real-time health telemetry reported via Agent heartbeats / RPCs.
  struct AgentHealth {
    uint32_t active_inbound = 0;
    uint32_t max_inbound = 16;
    uint64_t latency_us = 0;
    uint64_t updated_us = 0;
  };

  struct RouteDecision {
    bool redirect = false;        // true => return BUSY + redirect_to
    std::string redirect_to;      // selected healthy parent Agent address
    uint32_t assigned_depth = 1;  // 1 = direct under Root, >=2 = under Agent
  };

  explicit P2pTreeManager(Options opts);

  RouteDecision route_request(const std::string &file_key,
                              const std::string &client_addr,
                              const std::vector<std::string> &blacklist,
                              const std::string &domain = {},
                              bool rearrange = false);

  // Explicitly removes a dead/unhealthy node across a file tree (or all trees
  // when file_key is empty) and re-parents surviving children onto healthy
  // parents so downstream subtrees do not stampede back to Root.
  void report_node_failed(const std::string &node_addr,
                          const std::string &file_key = {});

  // Updates active agent liveness heartbeat (and optional load/latency health).
  void record_heartbeat(const std::string &agent_addr);
  void record_heartbeat(const std::string &agent_addr,
                        const AgentHealth &health);

  // Returns true if `health` crosses severe slow/degraded cutoff (>= 2x
  // slow_parent_latency_us) and detaches `agent_addr` from any active trees
  // where it has downstream children, re-parenting surviving children and
  // returning affected child addresses for proactive rebalance push!
  bool is_severely_degraded(const AgentHealth &health) const;
  size_t detach_degraded_parent(
      const std::string &agent_addr,
      std::vector<std::string> *affected_children_out);

  // Evicts silent agents whose last heartbeat exceeds `max_idle_sec` across
  // all active file trees so stale branches self-heal proactively.
  size_t prune_idle_agents(uint64_t max_idle_sec);

  // Drops tree state for an invalidated file (exact key or stripe/version prefix).
  void invalidate_file_key(const std::string &file_key);
  void invalidate_file_prefix(std::string_view file_key_prefix);

  size_t active_tree_count() const;
  size_t active_agent_count() const;
  // Returns list of all currently active registered Agent addresses (for
  // Root -> active subtree push invalidation fan-out).
  std::vector<std::string> active_agent_addrs() const;
  uint64_t total_redirects() const {
    return total_redirects_.load(std::memory_order_relaxed);
  }
  uint64_t total_heals() const {
    return total_heals_.load(std::memory_order_relaxed);
  }
  uint64_t slow_parent_skips() const {
    return slow_parent_skips_.load(std::memory_order_relaxed);
  }
  std::string topology_json() const;

 private:
  struct TreeNode {
    std::string addr;
    std::string parent;  // empty => direct child of Root
    std::string domain;  // optional VPC / AZ / tenant isolation domain
    uint32_t depth = 1;
    std::vector<std::string> children;
    uint64_t last_seen_us = 0;
  };
  struct FileTree {
    std::vector<std::string> direct_children;
    std::unordered_map<std::string, TreeNode> nodes;
    uint64_t last_access_us = 0;
    std::list<std::string>::iterator lru_it;
  };

  void recompute_depths_locked(FileTree *tree, const std::string &root_addr,
                               uint32_t new_depth);
  std::string choose_parent_locked(
      const FileTree &tree, const std::string &client_addr,
      const std::unordered_set<std::string> &exclude,
      const std::string &domain, uint64_t now_us, uint32_t *parent_depth_out,
      size_t *skipped_slow_out) const;
  void detach_node_and_reparent_locked(
      FileTree *tree, const std::string &node_addr, uint64_t now_us,
      std::vector<std::string> *reparented_out = nullptr);
  void prune_expired_locked(uint64_t now_us);

  Options opts_;
  mutable std::mutex mu_;
  std::list<std::string> lru_;
  std::unordered_map<std::string, FileTree> trees_;
  std::unordered_map<std::string, uint64_t> agent_heartbeats_us_;
  std::unordered_map<std::string, AgentHealth> agent_health_;
  std::atomic<uint64_t> total_redirects_{0};
  std::atomic<uint64_t> total_heals_{0};
  std::atomic<uint64_t> slow_parent_skips_{0};
};

// ==================== Direct-Socket HTTP/1.1 Keep-Alive RPC ====================

struct P2pHttpRequest {
  std::string method;
  std::string path;
  std::string query;
  std::unordered_map<std::string, std::string> headers;  // lower-cased keys
  std::string body;
  bool keep_alive = true;

  std::string header(std::string_view lower_name) const {
    auto it = headers.find(std::string(lower_name));
    return it != headers.end() ? it->second : std::string{};
  }
};

struct P2pHttpResponse {
  int status = 200;
  std::string status_text = "OK";
  std::unordered_map<std::string, std::string> headers;  // lower-cased on parse
  std::string body;

  // Optional zero-copy ::sendfile() body (used when serving from L2 Local
  // SSD sparse cache). Owned by P2pHttpResponse and closed automatically.
  int sendfile_fd = -1;
  off_t sendfile_off = 0;
  size_t sendfile_len = 0;

  // Optional zero-copy pinned SHM buffer sent via ::writev() alongside HTTP
  // response headers (eliminates 2 x 1 MiB heap copies on SHM hits!).
  std::shared_ptr<void> zc_holder;
  const void *zc_data = nullptr;
  size_t zc_len = 0;

  // Optional per-response egress bandwidth cap in MB/s (0 = use server default).
  uint64_t egress_limit_mbps = 0;
  // Optional Content-Length override for HEAD responses (>= 0 emits that
  // Content-Length header while sending zero body bytes per RFC 7231).
  int64_t head_content_length = -1;

  P2pHttpResponse() = default;
  ~P2pHttpResponse() { reset_sendfile_fd(); }
  P2pHttpResponse(const P2pHttpResponse &) = delete;
  P2pHttpResponse &operator=(const P2pHttpResponse &) = delete;
  P2pHttpResponse(P2pHttpResponse &&o) noexcept
      : status(o.status),
        status_text(std::move(o.status_text)),
        headers(std::move(o.headers)),
        body(std::move(o.body)),
        sendfile_fd(o.sendfile_fd),
        sendfile_off(o.sendfile_off),
        sendfile_len(o.sendfile_len),
        zc_holder(std::move(o.zc_holder)),
        zc_data(o.zc_data),
        zc_len(o.zc_len),
        egress_limit_mbps(o.egress_limit_mbps) {
    o.sendfile_fd = -1;
    o.sendfile_off = 0;
    o.sendfile_len = 0;
    o.zc_data = nullptr;
    o.zc_len = 0;
    o.egress_limit_mbps = 0;
  }
  P2pHttpResponse &operator=(P2pHttpResponse &&o) noexcept {
    if (this != &o) {
      reset_sendfile_fd();
      status = o.status;
      status_text = std::move(o.status_text);
      headers = std::move(o.headers);
      body = std::move(o.body);
      sendfile_fd = o.sendfile_fd;
      sendfile_off = o.sendfile_off;
      sendfile_len = o.sendfile_len;
      zc_holder = std::move(o.zc_holder);
      zc_data = o.zc_data;
      zc_len = o.zc_len;
      egress_limit_mbps = o.egress_limit_mbps;
      o.sendfile_fd = -1;
      o.sendfile_off = 0;
      o.sendfile_len = 0;
      o.zc_data = nullptr;
      o.zc_len = 0;
      o.egress_limit_mbps = 0;
    }
    return *this;
  }
  void reset_sendfile_fd() {
    if (sendfile_fd >= 0) {
      ::close(sendfile_fd);
      sendfile_fd = -1;
    }
    sendfile_off = 0;
    sendfile_len = 0;
    zc_data = nullptr;
    zc_len = 0;
    zc_holder.reset();
  }

  std::string header(std::string_view lower_name) const {
    auto it = headers.find(std::string(lower_name));
    return it != headers.end() ? it->second : std::string{};
  }
};

// ==================== RoCEv2 One-Sided RDMA_READ Fast Path ==================

// Resolves requested RDMA HCA device name ("auto" -> first active ibv device;
// empty or missing libibverbs -> returns empty string -> clean HTTP fallback).
std::string resolve_p2p_rdma_device(const std::string &requested);

// Fixed wire banner multiplexing RoCEv2 RDMA sessions on the same TCP listen
// port as HTTP/1.1 Keep-Alive (16 bytes including NUL).
inline constexpr char kP2pRdmaBanner[16] = "OSSFS_P2P_RDMA1";
inline constexpr uint32_t kP2pRdmaMagic = 0x50325231u;  // "P2R1"

struct __attribute__((packed)) P2pRdmaBlockReqHdr {
  uint32_t magic = kP2pRdmaMagic;
  uint16_t scope_len = 0;
  uint16_t path_len = 0;
  uint16_t ver_len = 0;
  uint16_t ttl = 8;
  uint32_t flags = 0;  // bit 0 = direct_mode
  uint64_t file_size = 0;
  uint64_t block_size = 0;
  uint64_t block_index = 0;
  uint64_t off_in_blk = 0;
  uint64_t req_len = 0;
};
static_assert(sizeof(P2pRdmaBlockReqHdr) == 56,
              "P2pRdmaBlockReqHdr must be 56 bytes");

struct __attribute__((packed)) P2pRdmaBlockRespHdr {
  uint32_t magic = kP2pRdmaMagic;
  uint32_t status = 404;  // 200=hit, 404=miss, 412=stale, 503=busy, 508=loop
  uint64_t mr_offset = 0;
  uint64_t len = 0;
  uint32_t crc32c = 0;
  uint8_t hit_tier = 0;
  uint8_t role = 0;  // 0=agent, 1=root
  uint16_t zc_flags = 0;  // bit0: remote_addr/remote_rkey point directly to SHM MR
  uint64_t remote_addr = 0;
  uint32_t remote_rkey = 0;
  uint32_t reserved2 = 0;
};
static_assert(sizeof(P2pRdmaBlockRespHdr) == 48,
              "P2pRdmaBlockRespHdr must be 48 bytes");

// Optional zero-copy pin descriptor returned by `P2pRdmaBlockProvider` when
// serving directly from a pinned SHM Data Segment (bypasses server staging
// memcpy — server lazily registers `[mr_base, mr_base + mr_size)` via
// `ibv_reg_mr()` and keeps `pin_holder` alive until the next RPC on this QP).
struct P2pRdmaZeroCopyPin {
  std::shared_ptr<void> pin_holder;
  const void *data_ptr = nullptr;
  void *mr_base = nullptr;
  size_t mr_size = 0;
};

// Server-side callback populating `dst_mr` (or returning a zero-copy SHM
// `zc_pin_out`) for one-sided hardware `IBV_WR_RDMA_READ`.
using P2pRdmaBlockProvider = std::function<int(
    const TierCacheKey &key, uint64_t off_in_blk, size_t req_len, uint16_t ttl,
    bool direct_mode, void *dst_mr, size_t *out_len, uint32_t *out_crc32c,
    uint8_t *out_hit_tier, uint8_t *out_role, P2pRdmaZeroCopyPin *zc_pin_out)>;

// Persistent RoCEv2 Multi-QP RC pool for concurrent one-sided hardware
// `IBV_WR_RDMA_READ` (including direct zero-copy reads from peer SHM MRs),
// with automatic per-peer cooldown and transparent HTTP/1.1 fallback.
class P2pRdmaClient {
 public:
  P2pRdmaClient(std::string rdma_dev, uint64_t mr_mb = 16, uint32_t tos = 0,
                std::string auth_secret = {}, uint64_t timeout_ms = 500,
                uint32_t num_qps = 8, int gid_index = -1);
  ~P2pRdmaClient();

  P2pRdmaClient(const P2pRdmaClient &) = delete;
  P2pRdmaClient &operator=(const P2pRdmaClient &) = delete;

  bool available() const { return !resolved_dev_.empty(); }
  const std::string &device_name() const { return resolved_dev_; }
  uint32_t num_qps() const { return num_qps_; }

  // Attempts one-sided RDMA_READ fetch from `peer_addr`. Returns:
  //   >= 0 : bytes copied into `dst` (verified by CRC32C when verify_crc=true)
  //   -ENOENT / -EAGAIN : fall back to HTTP/1.1 cleanly
  //   -ESTALE / -EDEADLK : propagate semantic error
  ssize_t try_read_block(const std::string &peer_addr, const TierCacheKey &key,
                         uint64_t off_in_blk, void *dst, size_t len,
                         uint16_t ttl, bool direct_mode, bool verify_crc,
                         uint8_t *hit_tier_out, uint8_t *role_out);

  void drop_peer(const std::string &peer_addr);
  void close_all();

  uint64_t rdma_hits() const {
    return rdma_hits_.load(std::memory_order_relaxed);
  }
  uint64_t rdma_zerocopy_hits() const {
    return rdma_zerocopy_hits_.load(std::memory_order_relaxed);
  }
  uint64_t rdma_fallbacks() const {
    return rdma_fallbacks_.load(std::memory_order_relaxed);
  }
  uint64_t rdma_fence_resets() const {
    return rdma_fence_resets_.load(std::memory_order_relaxed);
  }

 private:
  struct Session {
    std::mutex mu;
    int ctrl_fd = -1;
    rdma::RdmaRcEndpoint ep;
    RdmaReceiveFence fence;
    std::atomic<bool> ready{false};
  };

  struct PeerPool {
    std::mutex pool_mu;
    std::vector<std::shared_ptr<Session>> qps;
    std::atomic<uint32_t> rr{0};
    std::atomic<uint32_t> connecting{0};
  };

  std::shared_ptr<Session> connect_one_session(const std::string &peer_addr);
  std::shared_ptr<Session> acquire_session(
      const std::string &peer_addr,
      std::unique_lock<std::mutex> *session_lock_out);
  bool is_cooled_down(const std::string &peer_addr) const;
  void mark_failed(const std::string &peer_addr);

  std::string resolved_dev_;
  size_t mr_bytes_ = 16ULL * 1024 * 1024;
  uint32_t tos_ = 0;
  std::string auth_secret_;
  uint64_t timeout_ms_ = 500;
  uint32_t num_qps_ = 8;
  int gid_index_ = -1;

  mutable std::mutex mu_;
  std::unordered_map<std::string, std::shared_ptr<PeerPool>> pools_;
  std::unordered_map<std::string, uint64_t> cooldown_until_us_;
  std::atomic<uint64_t> rdma_hits_{0};
  std::atomic<uint64_t> rdma_zerocopy_hits_{0};
  std::atomic<uint64_t> rdma_fallbacks_{0};
  std::atomic<uint64_t> rdma_fence_resets_{0};
};

// Runs one server-side persistent RoCEv2 RDMA_READ session over `client_fd`
// (after the 16-byte `kP2pRdmaBanner` has been consumed).
void serve_p2p_rdma_session(int client_fd, const std::string &rdma_dev,
                            size_t mr_bytes, uint32_t tos,
                            const std::string &auth_secret,
                            const P2pRdmaBlockProvider &provider,
                            const std::atomic<bool> *stopping,
                            std::atomic<uint64_t> *zerocopy_hits_out = nullptr,
                            int gid_index = -1);

// Persistent direct-TCP / OpenSSL TLS(mTLS) HTTP/1.1 keep-alive client
// (IPv4 + IPv6, proxy-immune, bounded poll timeouts, stale keep-alive retry).
class P2pHttpClient {
 public:
  explicit P2pHttpClient(uint64_t timeout_ms = 500,
                         size_t max_idle_per_peer = 16,
                         P2pTlsOptions tls = {});
  ~P2pHttpClient();

  P2pHttpClient(const P2pHttpClient &) = delete;
  P2pHttpClient &operator=(const P2pHttpClient &) = delete;

  bool tls_enabled() const { return tls_.enabled && ssl_ctx_ != nullptr; }
  uint64_t tls_handshakes() const {
    return tls_handshakes_.load(std::memory_order_relaxed);
  }

  // Executes an HTTP/1.1 request against `peer_addr` ("host:port" / "[::1]:port").
  // Returns 0 on valid HTTP response (inspect resp->status), or negative errno
  // on transport/timeout failure.
  int send_request(const std::string &peer_addr, const std::string &method,
                   const std::string &target_uri,
                   const std::vector<std::pair<std::string, std::string>> &headers,
                   std::string_view body, P2pHttpResponse *resp,
                   uint64_t override_timeout_ms = 0);

  // Zero-thread-spawn hedged HTTP/1.1 request: sends to `primary_addr` first;
  // if `primary_addr` does not become readable within `hedge_delay_ms`, fires
  // a concurrent backup request to `backup_addr` and multiplexes both fds in a
  // single `poll()` loop, returning whichever valid response arrives first.
  int send_request_hedged(
      const std::string &primary_addr, const std::string &method,
      const std::string &target_uri,
      const std::vector<std::pair<std::string, std::string>> &primary_headers,
      const std::string &backup_addr,
      const std::vector<std::pair<std::string, std::string>> &backup_headers,
      std::string_view body, uint64_t hedge_delay_ms,
      uint64_t primary_timeout_ms, uint64_t backup_timeout_ms,
      P2pHttpResponse *resp, bool *hedge_fired_out = nullptr,
      bool *used_backup_out = nullptr);

  void drop_peer_connections(const std::string &peer_addr);
  void close_all();
  uint64_t dns_cache_hits() const {
    return dns_cache_hits_.load(std::memory_order_relaxed);
  }
  uint64_t dns_cache_misses() const {
    return dns_cache_misses_.load(std::memory_order_relaxed);
  }

 private:
  struct PooledSocket {
    int fd = -1;
    ssl_st *ssl = nullptr;
    uint64_t last_used_us = 0;
  };
  struct CachedAddr {
    uint8_t storage[128] = {};
    uint32_t addrlen = 0;
    int family = 0;
    int socktype = 0;
    int protocol = 0;
  };
  struct DnsCacheEntry {
    std::vector<CachedAddr> addrs;
    uint64_t expire_us = 0;
  };

  PooledSocket borrow_socket(const std::string &peer_addr, bool *reused);
  void return_socket(const std::string &peer_addr, int fd, ssl_st *ssl);
  void close_conn(int fd, ssl_st *ssl);
  int connect_peer(const std::string &peer_addr, uint64_t timeout_ms,
                   ssl_st **ssl_out);
  int finish_read_response(int fd, ssl_st *ssl, uint64_t deadline_us,
                           P2pHttpResponse *resp, bool *peer_wants_close,
                           bool is_head = false);
  int do_exchange(int fd, ssl_st *ssl, const std::string &raw_req,
                  uint64_t deadline_us, P2pHttpResponse *resp,
                  bool *peer_wants_close, bool is_head = false);

  uint64_t timeout_ms_;
  size_t max_idle_per_peer_;
  P2pTlsOptions tls_;
  ssl_ctx_st *ssl_ctx_ = nullptr;
  std::atomic<uint64_t> tls_handshakes_{0};
  std::mutex dns_cache_mu_;
  std::unordered_map<std::string, DnsCacheEntry> dns_cache_;
  std::atomic<uint64_t> dns_cache_hits_{0};
  std::atomic<uint64_t> dns_cache_misses_{0};
  std::mutex pool_mu_;
  std::unordered_map<std::string, std::deque<PooledSocket>> pool_;
};

// Multi-threaded non-blocking accept + HTTP/1.1 (or TLS/mTLS) keep-alive
// worker pool server.
class P2pHttpServer {
 public:
  using Handler =
      std::function<void(const P2pHttpRequest &req, P2pHttpResponse *resp)>;
  using RdmaSessionHandler = std::function<void(int client_fd)>;

  P2pHttpServer(std::string listen_addr, Handler handler,
                size_t worker_threads = 4, P2pTlsOptions tls = {});
  ~P2pHttpServer();

  // Registers an optional RoCEv2 RDMA session handler multiplexed on the same
  // TCP listen port whenever an incoming connection starts with kP2pRdmaBanner.
  void set_rdma_handler(RdmaSessionHandler h) { rdma_handler_ = std::move(h); }

  P2pHttpServer(const P2pHttpServer &) = delete;
  P2pHttpServer &operator=(const P2pHttpServer &) = delete;

  int start();
  void stop();
  // Stops accepting new connections, waits up to `drain_timeout_ms` for
  // in-flight HTTP requests to complete cleanly, then stops workers.
  void graceful_stop(uint64_t drain_timeout_ms = 5000);

  void set_egress_limit_mbps(uint64_t rate_mbps, bool exempt_loopback = true) {
    egress_limiter_.set_rate_mbps(rate_mbps);
    exempt_loopback_egress_.store(exempt_loopback, std::memory_order_release);
  }
  uint64_t egress_limit_mbps() const { return egress_limiter_.rate_mbps(); }
  uint64_t egress_throttled_bytes() const {
    return egress_limiter_.throttled_bytes();
  }
  uint64_t egress_throttled_events() const {
    return egress_limiter_.throttled_events();
  }

  bool running() const { return running_.load(std::memory_order_acquire); }
  bool draining() const { return draining_.load(std::memory_order_acquire); }
  uint32_t active_requests() const {
    return active_requests_.load(std::memory_order_acquire);
  }
  bool tls_enabled() const { return tls_.enabled && ssl_ctx_ != nullptr; }
  uint64_t tls_handshakes() const {
    return tls_handshakes_.load(std::memory_order_relaxed);
  }
  const std::atomic<bool> *stopping_flag() const { return &stopping_; }
  uint64_t sendfile_responses() const {
    return sendfile_responses_.load(std::memory_order_relaxed);
  }
  uint64_t sendfile_bytes() const {
    return sendfile_bytes_.load(std::memory_order_relaxed);
  }
  uint64_t zerocopy_shm_responses() const {
    return zerocopy_shm_responses_.load(std::memory_order_relaxed);
  }
  uint64_t zerocopy_shm_bytes() const {
    return zerocopy_shm_bytes_.load(std::memory_order_relaxed);
  }
  std::string bound_addr() const {
    std::lock_guard<std::mutex> lk(mu_);
    return bound_addr_;
  }
  uint16_t bound_port() const {
    std::lock_guard<std::mutex> lk(mu_);
    return bound_port_;
  }

 private:
  struct ConnState;
  void accept_loop();
  void worker_loop();
  void park_idle_conn(std::unique_ptr<ConnState> conn);
  void serve_connection(std::unique_ptr<ConnState> conn);

  std::string listen_addr_;
  std::string unix_sock_path_;
  Handler handler_;
  RdmaSessionHandler rdma_handler_;
  size_t worker_threads_;
  P2pTlsOptions tls_;
  ssl_ctx_st *ssl_ctx_ = nullptr;
  std::atomic<uint64_t> tls_handshakes_{0};
  P2pEgressLimiter egress_limiter_;
  std::atomic<bool> exempt_loopback_egress_{true};

  mutable std::mutex mu_;
  std::string bound_addr_;
  uint16_t bound_port_ = 0;

  int listen_fd_ = -1;
  int epoll_fd_ = -1;
  int stop_pipe_[2] = {-1, -1};
  std::atomic<bool> draining_{false};
  std::atomic<bool> stopping_{false};
  std::atomic<bool> running_{false};
  std::atomic<uint32_t> active_requests_{0};
  std::atomic<uint64_t> sendfile_responses_{0};
  std::atomic<uint64_t> sendfile_bytes_{0};
  std::atomic<uint64_t> zerocopy_shm_responses_{0};
  std::atomic<uint64_t> zerocopy_shm_bytes_{0};
  std::thread accept_thread_;

  std::mutex drain_mu_;
  std::condition_variable drain_cv_;

  std::mutex idle_mu_;
  std::unordered_map<int, std::unique_ptr<ConnState>> idle_conns_;

  std::mutex q_mu_;
  std::condition_variable q_cv_;
  std::deque<std::unique_ptr<ConnState>> conn_queue_;
  std::vector<std::thread> workers_;
  std::mutex rdma_threads_mu_;
  std::vector<std::thread> rdma_threads_;
};

}  // namespace tiered_cache
}  // namespace OssFileSystem

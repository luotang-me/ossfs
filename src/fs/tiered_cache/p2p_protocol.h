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

// Compresses `src` using requested encoding (`kLz4`, `kZstd`, or `kAuto` ->
// Zstd if available else LZ4) only when `src_len >= 4096` and output shrinks
// by >= 10%. Returns encoding actually used (`kOff` when left raw).
P2pWireCompress p2p_wire_compress_adaptive(const void *src, size_t src_len,
                                           P2pWireCompress mode,
                                           std::string_view accept_encoding,
                                           std::string *out_wire);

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
//   - Plain comma-separated static addresses fallback.
std::vector<std::string> resolve_p2p_roots_from_dns(std::string_view spec);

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

// Maps `file_key -> assigned upstream parent addr` (mirrors eic-p2p
// ConnectionTracer), updated on -EBUSY redirect without retry penalty.
class P2pConnectionTracer {
 public:
  explicit P2pConnectionTracer(uint64_t ttl_sec = 120,
                               size_t max_entries = 65536)
      : ttl_sec_(ttl_sec > 0 ? ttl_sec : 120),
        max_entries_(max_entries > 0 ? max_entries : 65536) {}

  bool get(const std::string &file_key, std::string *upstream_out) const;
  void set(const std::string &file_key, const std::string &upstream);
  void erase(const std::string &file_key);
  void erase_upstream(const std::string &dead_upstream);
  void clear();
  size_t size() const;

 private:
  struct Entry {
    std::string upstream;
    uint64_t expire_us = 0;
  };
  uint64_t ttl_sec_;
  size_t max_entries_;
  mutable std::mutex mu_;
  mutable std::unordered_map<std::string, Entry> map_;
};

// ==================== Rendezvous Hash Root Selector ====================

// Decentralized Rendezvous Hash (HRW + CityHash64, supporting IPv4 + IPv6,
// prefix/domain mux groups, and deterministic failover skipping blacklisted
// roots — referencing eic-p2p/fs/p2pfs/root_selector.cpp).
class P2pRootSelector {
 public:
  explicit P2pRootSelector(std::vector<std::string> roots = {});

  void set_roots(std::vector<std::string> roots);
  void add_prefix_group(std::string prefix, std::vector<std::string> roots);
  std::vector<std::string> roots() const;

  // Selects highest-scoring healthy root for `routing_key` (optionally
  // matching `path` against prefix groups), skipping any address present in
  // `blacklist`. Returns empty string if no healthy root remains.
  std::string select_root(std::string_view routing_key,
                          const std::unordered_set<std::string> &blacklist,
                          std::string_view path = {}) const;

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
    uint32_t max_direct_children = 6;   // direct Agents served by Root
    uint32_t max_agent_children = 4;    // downstream children per Agent
    uint64_t tree_ttl_sec = 300;        // idle per-file tree expiration
    size_t max_trees = 65536;           // LRU cap on active file trees
  };

  struct RouteDecision {
    bool redirect = false;        // true => return BUSY + redirect_to
    std::string redirect_to;      // selected healthy parent Agent address
    uint32_t assigned_depth = 1;  // 1 = direct under Root, >=2 = under Agent
  };

  explicit P2pTreeManager(Options opts);

  RouteDecision route_request(const std::string &file_key,
                              const std::string &client_addr,
                              const std::vector<std::string> &blacklist);

  // Explicitly removes a dead/unhealthy node across a file tree (or all trees
  // when file_key is empty) and cleans orphaned descendants so they re-attach.
  void report_node_failed(const std::string &node_addr,
                          const std::string &file_key = {});

  // Updates active agent liveness heartbeat.
  void record_heartbeat(const std::string &agent_addr);

  // Evicts silent agents whose last heartbeat exceeds `max_idle_sec` across
  // all active file trees so stale branches self-heal proactively.
  size_t prune_idle_agents(uint64_t max_idle_sec);

  // Drops tree state for an invalidated file.
  void invalidate_file_key(const std::string &file_key);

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
  std::string topology_json() const;

 private:
  struct TreeNode {
    std::string addr;
    std::string parent;  // empty => direct child of Root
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

  void erase_subtree_locked(FileTree *tree, const std::string &node_addr);
  void prune_expired_locked(uint64_t now_us);

  Options opts_;
  mutable std::mutex mu_;
  std::list<std::string> lru_;
  std::unordered_map<std::string, FileTree> trees_;
  std::unordered_map<std::string, uint64_t> agent_heartbeats_us_;
  std::atomic<uint64_t> total_redirects_{0};
  std::atomic<uint64_t> total_heals_{0};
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
        sendfile_len(o.sendfile_len) {
    o.sendfile_fd = -1;
    o.sendfile_off = 0;
    o.sendfile_len = 0;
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
      o.sendfile_fd = -1;
      o.sendfile_off = 0;
      o.sendfile_len = 0;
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
                uint32_t num_qps = 8);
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

 private:
  struct Session {
    std::mutex mu;
    int ctrl_fd = -1;
    rdma::RdmaRcEndpoint ep;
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

  mutable std::mutex mu_;
  std::unordered_map<std::string, std::shared_ptr<PeerPool>> pools_;
  std::unordered_map<std::string, uint64_t> cooldown_until_us_;
  std::atomic<uint64_t> rdma_hits_{0};
  std::atomic<uint64_t> rdma_zerocopy_hits_{0};
  std::atomic<uint64_t> rdma_fallbacks_{0};
};

// Runs one server-side persistent RoCEv2 RDMA_READ session over `client_fd`
// (after the 16-byte `kP2pRdmaBanner` has been consumed).
void serve_p2p_rdma_session(int client_fd, const std::string &rdma_dev,
                            size_t mr_bytes, uint32_t tos,
                            const std::string &auth_secret,
                            const P2pRdmaBlockProvider &provider,
                            const std::atomic<bool> *stopping,
                            std::atomic<uint64_t> *zerocopy_hits_out = nullptr);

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

  void drop_peer_connections(const std::string &peer_addr);
  void close_all();

 private:
  struct PooledSocket {
    int fd = -1;
    ssl_st *ssl = nullptr;
    uint64_t last_used_us = 0;
  };

  PooledSocket borrow_socket(const std::string &peer_addr, bool *reused);
  void return_socket(const std::string &peer_addr, int fd, ssl_st *ssl);
  void close_conn(int fd, ssl_st *ssl);
  int connect_peer(const std::string &peer_addr, uint64_t timeout_ms,
                   ssl_st **ssl_out);
  int do_exchange(int fd, ssl_st *ssl, const std::string &raw_req,
                  uint64_t deadline_us, P2pHttpResponse *resp,
                  bool *peer_wants_close);

  uint64_t timeout_ms_;
  size_t max_idle_per_peer_;
  P2pTlsOptions tls_;
  ssl_ctx_st *ssl_ctx_ = nullptr;
  std::atomic<uint64_t> tls_handshakes_{0};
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

  bool running() const { return running_.load(std::memory_order_acquire); }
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
  Handler handler_;
  RdmaSessionHandler rdma_handler_;
  size_t worker_threads_;
  P2pTlsOptions tls_;
  ssl_ctx_st *ssl_ctx_ = nullptr;
  std::atomic<uint64_t> tls_handshakes_{0};

  mutable std::mutex mu_;
  std::string bound_addr_;
  uint16_t bound_port_ = 0;

  int listen_fd_ = -1;
  int epoll_fd_ = -1;
  int stop_pipe_[2] = {-1, -1};
  std::atomic<bool> stopping_{false};
  std::atomic<bool> running_{false};
  std::atomic<uint64_t> sendfile_responses_{0};
  std::atomic<uint64_t> sendfile_bytes_{0};
  std::thread accept_thread_;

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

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

#include "p2p_root_fs.h"

#include <errno.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <unordered_set>

namespace OssFileSystem {
namespace tiered_cache {

namespace {

uint64_t steady_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

bool parse_u64_strict(const std::string &s, uint64_t *out) {
  if (s.empty()) return false;
  char *ep = nullptr;
  errno = 0;
  unsigned long long v = std::strtoull(s.c_str(), &ep, 10);
  if (errno != 0 || ep != s.c_str() + s.size()) return false;
  *out = static_cast<uint64_t>(v);
  return true;
}

bool parse_hex_u32(const std::string &s, uint32_t *out) {
  if (s.empty()) return false;
  char *ep = nullptr;
  errno = 0;
  unsigned long v = std::strtoul(s.c_str(), &ep, 16);
  if (errno != 0 || ep != s.c_str() + s.size()) return false;
  *out = static_cast<uint32_t>(v);
  return true;
}

std::string hex_u32(uint32_t v) {
  char buf[16];
  std::snprintf(buf, sizeof(buf), "%08x", v);
  return std::string(buf);
}

std::string make_stat_key(std::string_view scope, std::string_view path) {
  std::string out;
  out.reserve(scope.size() + path.size() + 1);
  out.append(scope);
  out.push_back('\0');
  out.append(path);
  return out;
}

std::string build_block_uri(const TierCacheKey &key, uint64_t off_in_blk,
                            size_t len) {
  std::ostringstream os;
  os << "/p2p/v1/block?scope=" << url_encode(key.scope)
     << "&path=" << url_encode(key.path)
     << "&ver=" << url_encode(key.version)
     << "&size=" << key.file_size
     << "&bs=" << key.block_size
     << "&blk=" << key.block_index
     << "&off=" << off_in_blk
     << "&len=" << len;
  return os.str();
}

std::string build_blocks_batch_uri(const TierCacheKey &base_key,
                                   uint64_t start_blk, size_t count) {
  std::ostringstream os;
  os << "/p2p/v1/blocks?scope=" << url_encode(base_key.scope)
     << "&path=" << url_encode(base_key.path)
     << "&ver=" << url_encode(base_key.version)
     << "&size=" << base_key.file_size
     << "&bs=" << base_key.block_size
     << "&start_blk=" << start_blk
     << "&count=" << count;
  return os.str();
}

const char *accept_encoding_for_mode(P2pWireCompress m) {
  switch (m) {
    case P2pWireCompress::kAuto:
      return "zstd,lz4";
    case P2pWireCompress::kLz4:
      return "lz4";
    case P2pWireCompress::kZstd:
      return "zstd,lz4";
    case P2pWireCompress::kOff:
    default:
      return "";
  }
}

uint8_t wire_compress_code(P2pWireCompress m) {
  if (m == P2pWireCompress::kLz4) return 1;
  if (m == P2pWireCompress::kZstd) return 2;
  return 0;
}

const char *wire_compress_code_name(uint8_t code) {
  if (code == 1) return "lz4";
  if (code == 2) return "zstd";
  return "";
}

clouddrive::LayeredCacheBypass::Config make_root_bypass_cfg(
    uint64_t slow_ms) {
  clouddrive::LayeredCacheBypass::Config cfg;
  cfg.slow_threshold_us = (slow_ms > 0 ? slow_ms : 300) * 1000ULL;
  return cfg;
}

}  // namespace

// ==================== P2pRootServer ====================

P2pRootServer::P2pRootServer(Options opts,
                             std::shared_ptr<ICacheTier> remote_origin)
    : opts_(std::move(opts)),
      auth_verifier_(opts_.auth_secret, opts_.auth_require_hmac),
      scope_breaker_(opts_.scope_breaker_rules),
      remote_origin_(std::move(remote_origin)),
      tree_mgr_(opts_.tree_opts) {}

P2pRootServer::P2pRootServer(Options opts,
                             std::shared_ptr<ShmFileCache> root_shm,
                             std::shared_ptr<LocalSsdTier> root_ssd,
                             std::shared_ptr<ICacheTier> remote_origin)
    : opts_(std::move(opts)),
      auth_verifier_(opts_.auth_secret, opts_.auth_require_hmac),
      scope_breaker_(opts_.scope_breaker_rules),
      root_shm_(std::move(root_shm)),
      root_ssd_(std::move(root_ssd)),
      remote_origin_(std::move(remote_origin)),
      tree_mgr_(opts_.tree_opts) {}

P2pRootServer::~P2pRootServer() { stop(); }

int P2pRootServer::start() {
  if (server_ && server_->running()) return 0;

  // Build Root's composable pipeline:
  //   Root Local FS (independently toggleable Local Mem SHM & Local SSD/File)
  //   -> Remote FS (S3 / OneDrive / Google Drive / Baidu / OSS).
  if (!root_shm_ && opts_.enable_shm) {
    auto sopts = opts_.shm_opts;
    if (sopts.block_size == 0) sopts.block_size = opts_.block_size;
    auto shm = std::make_shared<ShmFileCache>(std::move(sopts));
    int rc = shm->init();
    if (rc != 0) return rc;
    root_shm_ = std::move(shm);
  }
  if (!root_ssd_ && opts_.enable_ssd &&
      (!opts_.ssd_opts.dir.empty() || !opts_.ssd_opts.device_path.empty() ||
       opts_.ssd_opts.io_engine == storage::StorageIoEngineKind::kMemory)) {
    auto dopts = opts_.ssd_opts;
    if (dopts.block_size == 0) dopts.block_size = opts_.block_size;
    auto ssd = std::make_shared<LocalSsdTier>(std::move(dopts));
    int rc = ssd->init();
    if (rc != 0) return rc;
    root_ssd_ = std::move(ssd);
  }

  TieredCachePipeline::Options popts;
  popts.block_size = opts_.block_size;
  popts.enable_singleflight = true;
  popts.promote_on_hit = true;
  popts.demote_shm_to_ssd_on_evict = opts_.demote_shm_to_ssd_on_evict;
  pipeline_ = std::make_shared<TieredCachePipeline>(popts);
  if (root_shm_ || root_ssd_) {
    root_local_fs_ = std::make_shared<LocalFsTier>(
        root_shm_, root_ssd_, /*promote_ssd_to_mem=*/true,
        opts_.demote_shm_to_ssd_on_evict, opts_.block_size);
    (void)root_local_fs_->init();
    pipeline_->add_tier(root_local_fs_);
  }
  if (remote_origin_) pipeline_->add_tier(remote_origin_);
  pipeline_->wire_l1_to_l2_demotion();

  server_ = std::make_unique<P2pHttpServer>(
      opts_.listen_addr,
      [this](const P2pHttpRequest &req, P2pHttpResponse *resp) {
        handle_request(req, resp);
      },
      opts_.server_workers, opts_.tls);
  if (opts_.egress_limit_mbps > 0) {
    server_->set_egress_limit_mbps(opts_.egress_limit_mbps,
                                   opts_.egress_exempt_loopback);
  }
  if (opts_.enable_invalidation_fanout) {
    P2pTlsOptions cli_tls = opts_.tls;
    cli_tls.require_client_cert = false;
    fanout_client_ = std::make_unique<P2pHttpClient>(
        opts_.fanout_timeout_ms > 0 ? opts_.fanout_timeout_ms : 200, 8,
        std::move(cli_tls));
  }
  resolved_rdma_dev_ = resolve_p2p_rdma_device(opts_.rdma_dev);
  if (!resolved_rdma_dev_.empty()) {
    const std::string dev = resolved_rdma_dev_;
    const size_t mr_bytes =
        std::clamp<uint64_t>(opts_.rdma_mr_mb > 0 ? opts_.rdma_mr_mb : 32, 4,
                             256) *
        1024ULL * 1024ULL;
    const uint32_t tos = opts_.rdma_tos;
    const int gid_idx = opts_.rdma_gid_idx;
    const std::string secret = opts_.auth_secret;
    const std::atomic<bool> *stop_flag = server_->stopping_flag();
    server_->set_rdma_handler([this, dev, mr_bytes, tos, gid_idx, secret,
                               stop_flag](int cfd) {
      serve_p2p_rdma_session(
          cfd, dev, mr_bytes, tos, secret,
          [this](const TierCacheKey &k, uint64_t off, size_t len, uint16_t ttl,
                 bool direct_mode, void *dst_mr, size_t *out_len,
                 uint32_t *out_crc, uint8_t *out_ht, uint8_t *out_role,
                 P2pRdmaZeroCopyPin *zc_pin) {
            return provide_rdma_block(k, off, len, ttl, direct_mode, dst_mr,
                                      out_len, out_crc, out_ht, out_role,
                                      zc_pin);
          },
          stop_flag, &rdma_zerocopy_hits_, gid_idx);
    });
  }
  int rc = server_->start();
  if (rc == 0 && !opts_.host_metrics_shm.empty()) {
    auto hm = std::make_unique<ShmMetricsAggregator>();
    if (hm->open(opts_.host_metrics_shm, /*unlink_on_destroy=*/false) == 0) {
      (void)hm->try_acquire_leader();
      (void)hm->register_process("p2p_root");
      host_metrics_ = std::move(hm);
    }
  }
  if (rc == 0 && opts_.idle_agent_prune_sec > 0) {
    std::lock_guard<std::mutex> lk(prune_mu_);
    prune_stopping_ = false;
    prune_thread_ = std::thread(&P2pRootServer::prune_loop, this);
  }
  if (rc == 0 && opts_.enable_invalidation_fanout) {
    std::lock_guard<std::mutex> lk(fanout_mu_);
    fanout_stopping_ = false;
    fanout_thread_ = std::thread(&P2pRootServer::fanout_loop, this);
  }
  return rc;
}

void P2pRootServer::stop() {
  {
    std::lock_guard<std::mutex> lk(prune_mu_);
    prune_stopping_ = true;
  }
  prune_cv_.notify_all();
  if (prune_thread_.joinable()) prune_thread_.join();
  {
    std::lock_guard<std::mutex> lk(fanout_mu_);
    fanout_stopping_ = true;
  }
  fanout_cv_.notify_all();
  if (fanout_thread_.joinable()) fanout_thread_.join();
  if (fanout_client_) {
    fanout_client_->close_all();
    fanout_client_.reset();
  }
  if (server_) {
    server_->stop();
    server_.reset();
  }
  if (host_metrics_) {
    host_metrics_->unregister_process();
    host_metrics_->close();
    host_metrics_.reset();
  }
}

void P2pRootServer::graceful_stop(uint64_t drain_timeout_ms) {
  if (server_) {
    server_->graceful_stop(drain_timeout_ms);
  }
  stop();
}

int P2pRootServer::update_scope_breaker(std::string_view spec) {
  return scope_breaker_.update_rules(spec);
}

void P2pRootServer::set_egress_limit_mbps(uint64_t mbps, bool exempt_loopback) {
  opts_.egress_limit_mbps = mbps;
  opts_.egress_exempt_loopback = exempt_loopback;
  if (server_) server_->set_egress_limit_mbps(mbps, exempt_loopback);
}

void P2pRootServer::record_scope_bytes(const std::string &scope,
                                       uint64_t bytes) {
  if (bytes == 0) return;
  const std::string key = scope.empty() ? "default" : scope;
  std::lock_guard<std::mutex> lk(scope_bytes_mu_);
  auto it = scope_served_bytes_.find(key);
  if (it != scope_served_bytes_.end()) {
    it->second += bytes;
  } else if (scope_served_bytes_.size() < 256) {
    scope_served_bytes_[key] = bytes;
  }
}

void P2pRootServer::fanout_loop() {
  while (true) {
    std::deque<FanoutInvalItem> batch;
    bool stopping = false;
    {
      std::unique_lock<std::mutex> lk(fanout_mu_);
      fanout_cv_.wait(lk, [this]() {
        return fanout_stopping_ || !fanout_queue_.empty();
      });
      stopping = fanout_stopping_;
      batch.swap(fanout_queue_);
    }
    for (const auto &it : batch) {
      if (!fanout_client_) break;
      if (it.is_rebalance) {
        if (it.slow_peer.empty() || it.target_agents.empty()) continue;
        std::string uri =
            "/p2p/v1/rebalance?peer=" + url_encode(it.slow_peer);
        for (const auto &agent : it.target_agents) {
          if (agent.empty() || agent == it.slow_peer || agent == bound_addr()) {
            continue;
          }
          std::vector<std::pair<std::string, std::string>> hdrs;
          hdrs.emplace_back("X-Ossfs2-P2P-Fanout", "1");
          sign_p2p_request(opts_.auth_secret, "POST", uri, &hdrs);
          P2pHttpResponse resp;
          if (fanout_client_->send_request(agent, "POST", uri, hdrs, {}, &resp,
                                           opts_.fanout_timeout_ms) == 0 &&
              resp.status == 200) {
            rebalance_pushes_sent_.fetch_add(1, std::memory_order_relaxed);
          }
        }
        continue;
      }
      auto agents = tree_mgr_.active_agent_addrs();
      if (agents.empty()) continue;
      std::string uri = "/p2p/v1/invalidate?scope=" + url_encode(it.scope) +
                        "&path=" + url_encode(it.path);
      if (!it.version.empty()) uri += "&ver=" + url_encode(it.version);
      for (const auto &agent : agents) {
        if (agent.empty() || agent == it.origin_agent || agent == bound_addr()) {
          continue;
        }
        std::vector<std::pair<std::string, std::string>> hdrs;
        hdrs.emplace_back("X-Ossfs2-P2P-Fanout", "1");
        sign_p2p_request(opts_.auth_secret, "POST", uri, &hdrs);
        P2pHttpResponse resp;
        if (fanout_client_->send_request(agent, "POST", uri, hdrs, {}, &resp,
                                         opts_.fanout_timeout_ms) == 0 &&
            resp.status == 200) {
          invalidation_fanouts_sent_.fetch_add(1, std::memory_order_relaxed);
        }
      }
    }
    if (stopping) break;
  }
}

void P2pRootServer::prune_loop() {
  while (true) {
    {
      std::unique_lock<std::mutex> lk(prune_mu_);
      const uint64_t wait_ms =
          std::clamp<uint64_t>(opts_.idle_agent_prune_sec * 500ULL, 250ULL,
                               2000ULL);
      prune_cv_.wait_for(lk, std::chrono::milliseconds(wait_ms),
                         [this]() { return prune_stopping_; });
      if (prune_stopping_) break;
    }
    size_t n = tree_mgr_.prune_idle_agents(opts_.idle_agent_prune_sec);
    if (n > 0) pruned_agents_.fetch_add(n, std::memory_order_relaxed);
  }
}

void P2pRootServer::handle_request(const P2pHttpRequest &req,
                                   P2pHttpResponse *resp) {
  if (!auth_verifier_.verify(req)) {
    resp->status = 403;
    resp->status_text = "Forbidden";
    return;
  }
  if (req.method == "GET" && req.path == "/p2p/v1/block") {
    handle_block(req, resp);
    return;
  }
  if (req.method == "PUT" && req.path == "/p2p/v1/block") {
    handle_put_block(req, resp);
    return;
  }
  if (req.method == "GET" && req.path == "/p2p/v1/blocks") {
    handle_blocks_batch(req, resp);
    return;
  }
  if (req.method == "POST" && req.path == "/p2p/v1/prefetch") {
    handle_prefetch(req, resp);
    return;
  }
  if (req.method == "GET" && req.path == "/p2p/v1/hit") {
    handle_hit(req, resp);
    return;
  }
  if (req.method == "POST" && req.path == "/p2p/v1/evict") {
    handle_evict(req, resp);
    return;
  }
  if (req.method == "POST" && req.path == "/p2p/v1/leave") {
    handle_leave(req, resp);
    return;
  }
  if ((req.method == "GET" || req.method == "HEAD") &&
      (req.path == "/p2p/v1/object" ||
       req.path.rfind("/p2p/v1/object/", 0) == 0)) {
    handle_object_gateway(req, resp);
    return;
  }
  if (req.method == "GET" && req.path == "/p2p/v1/stat") {
    handle_stat(req, resp);
    return;
  }
  if (req.method == "POST" && req.path == "/p2p/v1/invalidate") {
    handle_invalidate(req, resp);
    return;
  }
  if (req.method == "POST" && req.path == "/p2p/v1/heartbeat") {
    handle_heartbeat(req, resp);
    return;
  }
  if (req.method == "POST" &&
      (req.path == "/p2p/v1/admin/shm-resize" ||
       req.path == "/p2p/v1/admin/shm-rebalance" ||
       req.path == "/p2p/v1/admin/shm-touch" ||
       req.path == "/p2p/v1/admin/ssd-quota")) {
    handle_admin_shm(req, resp);
    return;
  }
  if (req.method == "POST" &&
      (req.path == "/p2p/v1/admin/breaker" ||
       req.path == "/p2p/v1/admin/egress")) {
    handle_admin_control(req, resp);
    return;
  }
  if (req.method == "GET" && req.path == "/p2p/v1/topology") {
    handle_topology(req, resp);
    return;
  }
  if (req.method == "GET" && req.path == "/p2p/v1/health") {
    handle_health(req, resp);
    return;
  }
  if (req.method == "GET" && req.path == "/p2p/v1/metrics") {
    handle_metrics(req, resp);
    return;
  }
  resp->status = 404;
  resp->status_text = "Not Found";
}

void P2pRootServer::handle_block(const P2pHttpRequest &req,
                                 P2pHttpResponse *resp) {
  const auto serve_t0 = std::chrono::steady_clock::now();
  struct HistGuard {
    ShardedLatencyHistogram *h;
    std::chrono::steady_clock::time_point t0;
    ~HistGuard() {
      h->record(static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::microseconds>(
              std::chrono::steady_clock::now() - t0)
              .count()));
    }
  } hguard{&block_latency_hist_, serve_t0};
  resp->headers["X-Ossfs2-P2P-Role"] = "root";

  uint64_t req_ttl = 8;
  std::string ttl_hdr = req.header("x-ossfs2-p2p-ttl");
  if (!ttl_hdr.empty() && parse_u64_strict(ttl_hdr, &req_ttl) &&
      req_ttl == 0) {
    resp->status = 508;
    resp->status_text = "Loop Detected";
    return;
  }

  // Propagated monotonic budget check (reject expired requests before locks).
  uint64_t inbound_budget_ms = 0;
  const std::string budget_hdr = req.header("x-ossfs2-p2p-budget-ms");
  if (!budget_hdr.empty() && parse_u64_strict(budget_hdr, &inbound_budget_ms) &&
      inbound_budget_ms == 0) {
    resp->status = 504;
    resp->status_text = "Gateway Timeout";
    return;
  }

  auto q = parse_query_string(req.query);
  uint64_t fsize = 0, bs = 0, blk = 0, off = 0, len = 0;
  if (!parse_u64_strict(q["size"], &fsize) ||
      !parse_u64_strict(q["bs"], &bs) ||
      !parse_u64_strict(q["blk"], &blk) ||
      !parse_u64_strict(q["off"], &off) ||
      !parse_u64_strict(q["len"], &len) || bs == 0 || len == 0 ||
      len > 16ULL * 1024 * 1024) {
    resp->status = 400;
    resp->status_text = "Bad Request";
    return;
  }

  TierCacheKey key;
  key.scope = q["scope"];
  key.path = q["path"];
  key.version = q["ver"];
  key.file_size = fsize;
  key.block_size = bs;
  key.block_index = blk;

  uint64_t breaker_cap_mbps = 0;
  if (!scope_breaker_.evaluate(key.scope, key.path, &breaker_cap_mbps)) {
    resp->status = 503;
    resp->status_text = "Service Unavailable";
    resp->headers["X-Ossfs2-P2P-Breaker"] = "blocked";
    return;
  }
  resp->egress_limit_mbps = breaker_cap_mbps;

  const bool direct_mode = (req.header("x-ossfs2-p2p-direct") == "1");
  const std::string client_addr = req.header("x-ossfs2-p2p-client");
  const auto bl = parse_addr_list(req.header("x-ossfs2-p2p-blacklist"));

  // Piggyback optional Agent health telemetry into TreeManager on block RPCs.
  if (!client_addr.empty()) {
    const std::string load_hdr = req.header("x-ossfs2-p2p-load");
    const std::string lat_hdr = req.header("x-ossfs2-p2p-latency-us");
    if (!load_hdr.empty() || !lat_hdr.empty()) {
      P2pTreeManager::AgentHealth ah;
      if (!load_hdr.empty()) {
        size_t sl = load_hdr.find('/');
        uint64_t a = 0, m = 16;
        if (sl != std::string::npos) {
          (void)parse_u64_strict(load_hdr.substr(0, sl), &a);
          (void)parse_u64_strict(load_hdr.substr(sl + 1), &m);
        } else {
          (void)parse_u64_strict(load_hdr, &a);
        }
        ah.active_inbound = static_cast<uint32_t>(a);
        ah.max_inbound = m > 0 ? static_cast<uint32_t>(m) : 16;
      }
      if (!lat_hdr.empty()) {
        uint64_t lu = 0;
        if (parse_u64_strict(lat_hdr, &lu)) ah.latency_us = lu;
      }
      tree_mgr_.record_heartbeat(client_addr, ah);
    }
  }

  // Dynamic P2P TreeManager routing: if direct children fan-out is full for
  // this file/stripe, return 503 BUSY + X-Ossfs2-P2P-Redirect pointing to the
  // best balanced Agent parent (healing any blacklisted subtrees first!).
  const std::string tree_key = make_stripe_routing_key(
      key, opts_.root_stripe_bytes, opts_.root_stripe_threshold_bytes);
  const std::string client_domain = req.header("x-ossfs2-p2p-domain");
  if (!direct_mode) {
    auto dec = tree_mgr_.route_request(tree_key, client_addr, bl,
                                       client_domain);
    if (dec.redirect && !dec.redirect_to.empty()) {
      redirected_requests_.fetch_add(1, std::memory_order_relaxed);
      resp->status = 503;
      resp->status_text = "Service Unavailable";
      resp->headers["X-Ossfs2-P2P-Status"] = "BUSY";
      resp->headers["X-Ossfs2-P2P-Redirect"] = dec.redirect_to;
      return;
    }
  } else {
    // Even in direct mode, heal any blacklisted peer nodes reported.
    for (const auto &dead : bl) {
      tree_mgr_.report_node_failed(dead, tree_key);
    }
  }

  const std::string accept_enc = req.header("x-ossfs2-p2p-accept-encoding");
  auto finalize_body_with_compress = [&](const void *raw_ptr, size_t raw_len,
                                         std::string *owned_raw,
                                         std::shared_ptr<void> zc_pin_holder) {
    if (opts_.wire_compress != P2pWireCompress::kOff && !accept_enc.empty() &&
        raw_len >= 4096) {
      std::string compressed;
      P2pWireCompress used = p2p_wire_compress_adaptive(
          raw_ptr, raw_len, opts_.wire_compress, accept_enc, &compressed);
      if (used != P2pWireCompress::kOff) {
        resp->headers["X-Ossfs2-P2P-Encoding"] = p2p_wire_compress_name(used);
        resp->headers["X-Ossfs2-P2P-Raw-Len"] = std::to_string(raw_len);
        compressed_blocks_.fetch_add(1, std::memory_order_relaxed);
        compressed_bytes_saved_.fetch_add(raw_len - compressed.size(),
                                          std::memory_order_relaxed);
        resp->body = std::move(compressed);
        return;
      }
    }
    if (zc_pin_holder && raw_ptr && raw_len > 0) {
      resp->zc_holder = std::move(zc_pin_holder);
      resp->zc_data = raw_ptr;
      resp->zc_len = raw_len;
      resp->headers["X-Ossfs2-P2P-ZeroCopy"] = "shm_writev";
      return;
    }
    if (owned_raw) {
      resp->body = std::move(*owned_raw);
    } else {
      resp->body.assign(static_cast<const char *>(raw_ptr), raw_len);
    }
  };

  // Zero-copy SHM fast path on Root: pin directly in Root's L1 SHM, reuse
  // stored CRC32C, and transmit via ::writev() with zero heap copy!
  if (root_shm_) {
    auto pin = std::make_shared<ShmFileCache::ShmPinGuard>();
    if (root_shm_->pin_block(key, pin.get()) == 0 && pin->valid() &&
        off < pin->size()) {
      const size_t avail = std::min<size_t>(
          static_cast<size_t>(len), pin->size() - static_cast<size_t>(off));
      const char *raw_ptr = static_cast<const char *>(pin->data()) + off;
      const uint32_t crc =
          (off == 0 && avail == pin->size() && pin->crc32c() != 0)
              ? pin->crc32c()
              : tiered_crc32c(raw_ptr, avail);
      resp->status = 200;
      resp->status_text = "OK";
      resp->headers["Content-Type"] = "application/octet-stream";
      resp->headers["X-Ossfs2-P2P-CRC32C"] = hex_u32(crc);
      resp->headers["X-Ossfs2-P2P-Hit-Tier"] =
          std::to_string(static_cast<int>(CacheTierKind::kLocalShmMem));
      if (!key.version.empty()) {
        resp->headers["X-Ossfs2-P2P-ETag"] = key.version;
      }
      finalize_body_with_compress(raw_ptr, avail, nullptr, std::move(pin));
      served_block_requests_.fetch_add(1, std::memory_order_relaxed);
      record_scope_bytes(key.scope, avail);
      return;
    }
  }

  // Zero-copy L2 Root Local SSD ::sendfile() fast path (preserved in kOff &
  // kAuto modes for zero-copy kernel splice; bypassed only when explicit wire
  // compression kLz4/kZstd is forced and client accepts it).
  if (root_ssd_ &&
      (accept_enc.empty() ||
       (opts_.wire_compress != P2pWireCompress::kLz4 &&
        opts_.wire_compress != P2pWireCompress::kZstd))) {
    int sf_fd = -1;
    off_t sf_off = 0;
    const uint64_t abs_off = key.block_index * key.block_size + off;
    ssize_t sf_n = root_ssd_->open_cached_range_fd(
        key, abs_off, static_cast<size_t>(len), &sf_fd, &sf_off);
    if (sf_n > 0 && sf_fd >= 0) {
      resp->status = 200;
      resp->status_text = "OK";
      resp->headers["Content-Type"] = "application/octet-stream";
      resp->headers["X-Ossfs2-P2P-ZeroCopy"] = "sendfile";
      resp->headers["X-Ossfs2-P2P-Hit-Tier"] =
          std::to_string(static_cast<int>(CacheTierKind::kLocalSsdFile));
      uint32_t blk_crc = 0, blk_len = 0;
      if (off == 0 &&
          root_ssd_->lookup_cached_block_crc(key, &blk_crc, &blk_len) &&
          static_cast<uint64_t>(sf_n) == blk_len) {
        resp->headers["X-Ossfs2-P2P-CRC32C"] = hex_u32(blk_crc);
      }
      if (!key.version.empty()) {
        resp->headers["X-Ossfs2-P2P-ETag"] = key.version;
      }
      resp->sendfile_fd = sf_fd;
      resp->sendfile_off = sf_off;
      resp->sendfile_len = static_cast<size_t>(sf_n);
      served_block_requests_.fetch_add(1, std::memory_order_relaxed);
      sendfile_hits_.fetch_add(1, std::memory_order_relaxed);
      record_scope_bytes(key.scope, static_cast<uint64_t>(sf_n));
      return;
    }
    if (sf_fd >= 0) ::close(sf_fd);
  }

  // Serve from Root's 3-tier pipeline: Root L1 SHM -> Root L2 SSD -> Remote.
  TierReadContext ctx;
  ctx.ttl = req_ttl > 0 ? static_cast<uint32_t>(req_ttl - 1) : 0;
  if (inbound_budget_ms > 0) ctx.set_timeout_ms(inbound_budget_ms);
  std::string body(static_cast<size_t>(len), '\0');
  ssize_t n = pipeline_->read_block(key, off, body.data(), body.size(), &ctx);
  if (n == -ETIMEDOUT) {
    resp->status = 504;
    resp->status_text = "Gateway Timeout";
    return;
  }
  if (n == -ESTALE) {
    resp->status = 412;
    resp->status_text = "Precondition Failed";
    return;
  }
  if (n < 0) {
    resp->status = 404;
    resp->status_text = "Not Found";
    return;
  }

  body.resize(static_cast<size_t>(n));
  uint32_t crc = tiered_crc32c(body.data(), body.size());
  resp->status = 200;
  resp->status_text = "OK";
  resp->headers["Content-Type"] = "application/octet-stream";
  resp->headers["X-Ossfs2-P2P-CRC32C"] = hex_u32(crc);
  resp->headers["X-Ossfs2-P2P-Hit-Tier"] =
      std::to_string(static_cast<int>(ctx.hit_tier));
  if (!ctx.resolved_version.empty()) {
    resp->headers["X-Ossfs2-P2P-ETag"] = ctx.resolved_version;
  } else if (!key.version.empty()) {
    resp->headers["X-Ossfs2-P2P-ETag"] = key.version;
  }
  finalize_body_with_compress(body.data(), body.size(), &body, nullptr);
  served_block_requests_.fetch_add(1, std::memory_order_relaxed);
  record_scope_bytes(key.scope, body.size());
}

void P2pRootServer::handle_blocks_batch(const P2pHttpRequest &req,
                                        P2pHttpResponse *resp) {
  resp->headers["X-Ossfs2-P2P-Role"] = "root";
  uint64_t req_ttl = 8;
  std::string ttl_hdr = req.header("x-ossfs2-p2p-ttl");
  if (!ttl_hdr.empty() && parse_u64_strict(ttl_hdr, &req_ttl) &&
      req_ttl == 0) {
    resp->status = 508;
    resp->status_text = "Loop Detected";
    return;
  }

  // Propagated monotonic budget check (reject expired requests before locks).
  uint64_t inbound_budget_ms = 0;
  const std::string budget_hdr = req.header("x-ossfs2-p2p-budget-ms");
  if (!budget_hdr.empty() && parse_u64_strict(budget_hdr, &inbound_budget_ms) &&
      inbound_budget_ms == 0) {
    resp->status = 504;
    resp->status_text = "Gateway Timeout";
    return;
  }

  auto q = parse_query_string(req.query);
  uint64_t fsize = 0, bs = 0, start_blk = 0, count = 0;
  if (!parse_u64_strict(q["size"], &fsize) ||
      !parse_u64_strict(q["bs"], &bs) ||
      !parse_u64_strict(q["start_blk"], &start_blk) ||
      !parse_u64_strict(q["count"], &count) || bs == 0 || count == 0 ||
      count > 16 || bs * count > 16ULL * 1024 * 1024) {
    resp->status = 400;
    resp->status_text = "Bad Request";
    return;
  }

  TierCacheKey base;
  base.scope = q["scope"];
  base.path = q["path"];
  base.version = q["ver"];
  base.file_size = fsize;
  base.block_size = bs;

  uint64_t breaker_cap_mbps = 0;
  if (!scope_breaker_.evaluate(base.scope, base.path, &breaker_cap_mbps)) {
    resp->status = 503;
    resp->status_text = "Service Unavailable";
    resp->headers["X-Ossfs2-P2P-Breaker"] = "blocked";
    return;
  }
  resp->egress_limit_mbps = breaker_cap_mbps;

  const bool direct_mode = (req.header("x-ossfs2-p2p-direct") == "1");
  const std::string client_addr = req.header("x-ossfs2-p2p-client");
  const auto bl = parse_addr_list(req.header("x-ossfs2-p2p-blacklist"));

  // Piggyback optional Agent health telemetry into TreeManager on block RPCs.
  if (!client_addr.empty()) {
    const std::string load_hdr = req.header("x-ossfs2-p2p-load");
    const std::string lat_hdr = req.header("x-ossfs2-p2p-latency-us");
    if (!load_hdr.empty() || !lat_hdr.empty()) {
      P2pTreeManager::AgentHealth ah;
      if (!load_hdr.empty()) {
        size_t sl = load_hdr.find('/');
        uint64_t a = 0, m = 16;
        if (sl != std::string::npos) {
          (void)parse_u64_strict(load_hdr.substr(0, sl), &a);
          (void)parse_u64_strict(load_hdr.substr(sl + 1), &m);
        } else {
          (void)parse_u64_strict(load_hdr, &a);
        }
        ah.active_inbound = static_cast<uint32_t>(a);
        ah.max_inbound = m > 0 ? static_cast<uint32_t>(m) : 16;
      }
      if (!lat_hdr.empty()) {
        uint64_t lu = 0;
        if (parse_u64_strict(lat_hdr, &lu)) ah.latency_us = lu;
      }
      tree_mgr_.record_heartbeat(client_addr, ah);
    }
  }
  TierCacheKey stripe_base = base;
  stripe_base.block_index = start_blk;
  const std::string batch_tree_key = make_stripe_routing_key(
      stripe_base, opts_.root_stripe_bytes, opts_.root_stripe_threshold_bytes);
  const std::string client_domain = req.header("x-ossfs2-p2p-domain");
  if (!direct_mode) {
    auto dec = tree_mgr_.route_request(batch_tree_key, client_addr, bl,
                                       client_domain);
    if (dec.redirect && !dec.redirect_to.empty()) {
      redirected_requests_.fetch_add(1, std::memory_order_relaxed);
      resp->status = 503;
      resp->status_text = "Service Unavailable";
      resp->headers["X-Ossfs2-P2P-Status"] = "BUSY";
      resp->headers["X-Ossfs2-P2P-Redirect"] = dec.redirect_to;
      return;
    }
  } else {
    for (const auto &dead : bl) {
      tree_mgr_.report_node_failed(dead, batch_tree_key);
    }
  }

  const std::string accept_enc = req.header("x-ossfs2-p2p-accept-encoding");
  P2pBatchRespHdr hdr;
  hdr.magic = kP2pBatchMagic;
  hdr.count = static_cast<uint32_t>(count);

  std::string out;
  out.reserve(sizeof(hdr) + count * (sizeof(P2pBatchEntryHdr) +
                                     std::min<uint64_t>(bs, 262144)));
  out.append(reinterpret_cast<const char *>(&hdr), sizeof(hdr));

  std::string raw_buf;
  for (uint64_t i = 0; i < count; ++i) {
    TierCacheKey k = base;
    k.block_index = start_blk + i;
    const uint64_t want = k.expected_block_len();
    P2pBatchEntryHdr eh{};
    eh.block_index = k.block_index;

    if (want == 0) {
      eh.status = 404;
      out.append(reinterpret_cast<const char *>(&eh), sizeof(eh));
      continue;
    }

    raw_buf.resize(static_cast<size_t>(want));
    TierReadContext ctx;
    ctx.ttl = req_ttl > 0 ? static_cast<uint32_t>(req_ttl - 1) : 0;
    ssize_t n = pipeline_->read_block(k, 0, raw_buf.data(), raw_buf.size(), &ctx);
    if (n == -ESTALE) {
      eh.status = 412;
      out.append(reinterpret_cast<const char *>(&eh), sizeof(eh));
      continue;
    }
    if (n < 0) {
      eh.status = 404;
      out.append(reinterpret_cast<const char *>(&eh), sizeof(eh));
      continue;
    }
    const size_t raw_len = static_cast<size_t>(n);
    eh.raw_len = static_cast<uint32_t>(raw_len);
    eh.crc32c = tiered_crc32c(raw_buf.data(), raw_len);
    eh.hit_tier = static_cast<uint8_t>(ctx.hit_tier);
    eh.status = 200;

    std::string compressed;
    P2pWireCompress used = P2pWireCompress::kOff;
    if (opts_.wire_compress != P2pWireCompress::kOff && !accept_enc.empty() &&
        raw_len >= 4096) {
      used = p2p_wire_compress_adaptive(raw_buf.data(), raw_len,
                                        opts_.wire_compress, accept_enc,
                                        &compressed);
    }
    if (used != P2pWireCompress::kOff) {
      eh.encoding = wire_compress_code(used);
      eh.wire_len = static_cast<uint32_t>(compressed.size());
      compressed_blocks_.fetch_add(1, std::memory_order_relaxed);
      compressed_bytes_saved_.fetch_add(raw_len - compressed.size(),
                                        std::memory_order_relaxed);
      out.append(reinterpret_cast<const char *>(&eh), sizeof(eh));
      out.append(compressed);
    } else {
      eh.encoding = 0;
      eh.wire_len = static_cast<uint32_t>(raw_len);
      out.append(reinterpret_cast<const char *>(&eh), sizeof(eh));
      out.append(raw_buf.data(), raw_len);
    }
    served_block_requests_.fetch_add(1, std::memory_order_relaxed);
    record_scope_bytes(base.scope, raw_len);
  }

  resp->status = 200;
  resp->status_text = "OK";
  resp->headers["Content-Type"] = "application/x-ossfs2-p2p-blocks";
  if (!base.version.empty()) {
    resp->headers["X-Ossfs2-P2P-ETag"] = base.version;
  }
  resp->body = std::move(out);
  batch_requests_.fetch_add(1, std::memory_order_relaxed);
}

void P2pRootServer::handle_put_block(const P2pHttpRequest &req,
                                     P2pHttpResponse *resp) {
  resp->headers["Content-Type"] = "application/json";
  auto q = parse_query_string(req.query);
  uint64_t fsize = 0, bs = 0, blk = 0;
  if (!parse_u64_strict(q["size"], &fsize) || !parse_u64_strict(q["bs"], &bs) ||
      !parse_u64_strict(q["blk"], &blk) || q["path"].empty() || bs == 0 ||
      req.body.size() > 16ULL * 1024 * 1024) {
    resp->status = 400;
    resp->status_text = "Bad Request";
    resp->body = "{\"ok\":false,\"error\":\"invalid params\"}";
    return;
  }
  std::string crc_hdr = req.header("x-ossfs2-p2p-crc32c");
  if (!crc_hdr.empty()) {
    uint32_t expected_crc = 0;
    if (!parse_hex_u32(crc_hdr, &expected_crc) ||
        tiered_crc32c(req.body.data(), req.body.size()) != expected_crc) {
      resp->status = 400;
      resp->status_text = "Bad Request";
      resp->body = "{\"ok\":false,\"error\":\"crc32c mismatch\"}";
      return;
    }
  }
  if (!pipeline_) {
    resp->status = 503;
    resp->status_text = "Service Unavailable";
    resp->body = "{\"ok\":false,\"error\":\"pipeline unavailable\"}";
    return;
  }
  TierCacheKey key;
  key.scope = q["scope"];
  key.path = q["path"];
  key.version = q["ver"];
  key.file_size = fsize;
  key.block_size = bs;
  key.block_index = blk;

  const bool skip_if_cached =
      (q["skip_if_cached"] == "1" || q["skip_if_cached"] == "true");
  if (skip_if_cached &&
      ((root_shm_ && root_shm_->contains_block(key)) ||
       (root_ssd_ && root_ssd_->contains_block(key)))) {
    put_blocks_served_.fetch_add(1, std::memory_order_relaxed);
    resp->status = 200;
    resp->status_text = "OK";
    resp->headers["X-Ossfs2-P2P-Stored"] = "skipped";
    resp->body = "{\"ok\":true,\"stored\":\"skipped\"}";
    return;
  }
  int rc = pipeline_->warm_local_block(key, req.body.data(), req.body.size());
  if (rc != 0) {
    resp->status = 500;
    resp->status_text = "Internal Server Error";
    resp->body = "{\"ok\":false,\"rc\":" + std::to_string(rc) + "}";
    return;
  }
  put_blocks_served_.fetch_add(1, std::memory_order_relaxed);
  resp->status = 200;
  resp->status_text = "OK";
  resp->headers["X-Ossfs2-P2P-Stored"] = "1";
  resp->body =
      "{\"ok\":true,\"stored\":true,\"bytes\":" + std::to_string(req.body.size()) +
      "}";
}

void P2pRootServer::handle_prefetch(const P2pHttpRequest &req,
                                    P2pHttpResponse *resp) {
  resp->headers["Content-Type"] = "application/json";
  auto q = parse_query_string(req.query);
  uint64_t fsize = 0, bs = 0, start_blk = 0, count = 1;
  if (!parse_u64_strict(q["size"], &fsize) || !parse_u64_strict(q["bs"], &bs) ||
      q["path"].empty() || bs == 0) {
    resp->status = 400;
    resp->status_text = "Bad Request";
    resp->body = "{\"ok\":false,\"error\":\"invalid params\"}";
    return;
  }
  if (!q["start_blk"].empty()) (void)parse_u64_strict(q["start_blk"], &start_blk);
  if (!q["count"].empty()) (void)parse_u64_strict(q["count"], &count);
  count = std::clamp<uint64_t>(count, 1, 64);
  if (!pipeline_) {
    resp->status = 503;
    resp->status_text = "Service Unavailable";
    resp->body = "{\"ok\":false,\"error\":\"pipeline unavailable\"}";
    return;
  }
  uint64_t prefetched = 0;
  uint64_t total_bytes = 0;
  std::string scratch(static_cast<size_t>(std::min<uint64_t>(bs, 4ULL * 1024 * 1024)),
                      '\0');
  for (uint64_t i = 0; i < count; ++i) {
    TierCacheKey k;
    k.scope = q["scope"];
    k.path = q["path"];
    k.version = q["ver"];
    k.file_size = fsize;
    k.block_size = bs;
    k.block_index = start_blk + i;
    uint64_t want = k.expected_block_len();
    if (want == 0) break;
    if (want > scratch.size()) scratch.resize(static_cast<size_t>(want));
    TierReadContext ctx;
    ssize_t n = pipeline_->read_block(k, 0, scratch.data(),
                                      static_cast<size_t>(want), &ctx);
    if (n > 0) {
      ++prefetched;
      total_bytes += static_cast<uint64_t>(n);
    }
  }
  prefetch_requests_served_.fetch_add(1, std::memory_order_relaxed);
  resp->status = 200;
  resp->status_text = "OK";
  resp->body = "{\"ok\":true,\"prefetched\":" + std::to_string(prefetched) +
               ",\"bytes\":" + std::to_string(total_bytes) + "}";
}

void P2pRootServer::handle_hit(const P2pHttpRequest &req,
                               P2pHttpResponse *resp) {
  resp->headers["Content-Type"] = "application/json";
  auto q = parse_query_string(req.query);
  uint64_t fsize = 0, bs = 0, blk = 0;
  if (!parse_u64_strict(q["size"], &fsize) || !parse_u64_strict(q["bs"], &bs) ||
      !parse_u64_strict(q["blk"], &blk) || q["path"].empty() || bs == 0) {
    resp->status = 400;
    resp->status_text = "Bad Request";
    resp->body = "{\"ok\":false,\"error\":\"invalid params\"}";
    return;
  }
  TierCacheKey key;
  key.scope = q["scope"];
  key.path = q["path"];
  key.version = q["ver"];
  key.file_size = fsize;
  key.block_size = bs;
  key.block_index = blk;

  bool hit = false;
  CacheTierKind hit_tier = CacheTierKind::kUnknown;
  if (root_shm_ && root_shm_->contains_block(key)) {
    hit = true;
    hit_tier = CacheTierKind::kLocalShmMem;
  } else if (root_ssd_ && root_ssd_->contains_block(key)) {
    hit = true;
    hit_tier = CacheTierKind::kLocalSsdFile;
  }
  hit_probes_served_.fetch_add(1, std::memory_order_relaxed);
  resp->status = 200;
  resp->status_text = "OK";
  resp->headers["X-Ossfs2-P2P-Hit"] = hit ? "1" : "0";
  resp->headers["X-Ossfs2-P2P-Hit-Tier"] =
      std::to_string(static_cast<int>(hit_tier));
  resp->body = std::string("{\"hit\":") + (hit ? "true" : "false") +
               ",\"tier\":\"" + cache_tier_kind_name(hit_tier) + "\"}";
}

void P2pRootServer::handle_evict(const P2pHttpRequest &req,
                                 P2pHttpResponse *resp) {
  auto q = parse_query_string(req.query);
  const std::string &scope = q["scope"];
  const std::string &path = q["path"];
  const std::string &ver = q["ver"];
  if (!path.empty()) {
    if (root_shm_) root_shm_->invalidate_file(scope, path, ver);
    if (root_ssd_) root_ssd_->invalidate_file(scope, path, ver);
    evict_requests_received_.fetch_add(1, std::memory_order_relaxed);
  }
  resp->status = 200;
  resp->status_text = "OK";
  resp->headers["Content-Type"] = "application/json";
  resp->body = "{\"ok\":true,\"evicted\":true}";
}

void P2pRootServer::handle_leave(const P2pHttpRequest &req,
                                 P2pHttpResponse *resp) {
  std::string agent = req.header("x-ossfs2-p2p-client");
  if (agent.empty()) {
    auto q = parse_query_string(req.query);
    agent = q["agent"];
  }
  size_t affected_cnt = 0;
  if (!agent.empty()) {
    std::vector<std::string> affected;
    (void)tree_mgr_.detach_degraded_parent(agent, &affected);
    affected_cnt = affected.size();
    leaves_processed_.fetch_add(1, std::memory_order_relaxed);
    if (opts_.enable_invalidation_fanout && !affected.empty()) {
      std::lock_guard<std::mutex> lk(fanout_mu_);
      if (!fanout_stopping_) {
        if (fanout_queue_.size() >= 4096) fanout_queue_.pop_front();
        FanoutInvalItem item;
        item.is_rebalance = true;
        item.slow_peer = agent;
        item.target_agents = std::move(affected);
        fanout_queue_.push_back(std::move(item));
        fanout_cv_.notify_one();
      }
    }
  }
  resp->status = 200;
  resp->status_text = "OK";
  resp->headers["Content-Type"] = "application/json";
  resp->body = "{\"ok\":true,\"rebalanced_children\":" +
               std::to_string(affected_cnt) + "}";
}

void P2pRootServer::handle_object_gateway(const P2pHttpRequest &req,
                                          P2pHttpResponse *resp) {
  auto q = parse_query_string(req.query);
  std::string scope = q["scope"];
  std::string path = q["path"];
  if (path.empty() && req.path.rfind("/p2p/v1/object/", 0) == 0) {
    std::string rest = req.path.substr(std::strlen("/p2p/v1/object/"));
    size_t slash = rest.find('/');
    if (slash != std::string::npos) {
      scope = url_decode(rest.substr(0, slash));
      path = "/" + url_decode(rest.substr(slash + 1));
    } else {
      path = "/" + url_decode(rest);
    }
  }
  if (path.empty()) {
    resp->status = 400;
    resp->status_text = "Bad Request";
    return;
  }

  uint64_t breaker_cap_mbps = 0;
  if (!scope_breaker_.evaluate(scope, path, &breaker_cap_mbps)) {
    resp->status = 503;
    resp->status_text = "Service Unavailable";
    resp->headers["X-Ossfs2-P2P-Breaker"] = "blocked";
    return;
  }
  resp->egress_limit_mbps = breaker_cap_mbps;

  uint64_t file_size = 0;
  std::string ver = q["ver"];
  if (!q["size"].empty() && parse_u64_strict(q["size"], &file_size)) {
    // Explicit size passed by caller.
  } else {
    std::string stat_ver;
    int src = lookup_stat_cached_or_sf(scope, path, &file_size, &stat_ver);
    if (src != 0) {
      resp->status = 404;
      resp->status_text = "Not Found";
      return;
    }
    if (ver.empty()) ver = std::move(stat_ver);
  }

  uint64_t r_start = 0, r_end = 0;
  int rrc = parse_http_byte_range(req.header("range"), file_size, &r_start,
                                  &r_end);
  if (rrc == -ERANGE) {
    resp->status = 416;
    resp->status_text = "Range Not Satisfiable";
    resp->headers["Content-Range"] = "bytes */" + std::to_string(file_size);
    return;
  }
  const uint64_t want_len =
      (file_size == 0) ? 0ULL : (r_end - r_start + 1ULL);
  if (want_len > 64ULL * 1024 * 1024) {
    resp->status = 416;
    resp->status_text = "Range Not Satisfiable";
    return;
  }

  resp->headers["Accept-Ranges"] = "bytes";
  resp->headers["Content-Type"] = "application/octet-stream";
  resp->headers["X-Ossfs2-P2P-Size"] = std::to_string(file_size);
  if (!ver.empty()) resp->headers["ETag"] = "\"" + ver + "\"";
  if (rrc == 1) {
    resp->status = 206;
    resp->status_text = "Partial Content";
    resp->headers["Content-Range"] = "bytes " + std::to_string(r_start) + "-" +
                                     std::to_string(r_end) + "/" +
                                     std::to_string(file_size);
  } else {
    resp->status = 200;
    resp->status_text = "OK";
  }

  gateway_requests_served_.fetch_add(1, std::memory_order_relaxed);
  if (req.method == "HEAD") {
    resp->head_content_length = static_cast<int64_t>(want_len);
    return;
  }
  if (want_len == 0 || !pipeline_) return;

  std::string buf(static_cast<size_t>(want_len), '\0');
  TierReadContext ctx;
  ssize_t n = pipeline_->read_range(scope, path, ver, file_size, r_start,
                                    buf.data(), buf.size(), &ctx);
  if (n < 0) {
    resp->status = (n == -ESTALE) ? 412 : 404;
    resp->status_text = (n == -ESTALE) ? "Precondition Failed" : "Not Found";
    resp->body.clear();
    return;
  }
  buf.resize(static_cast<size_t>(n));
  served_block_requests_.fetch_add(1, std::memory_order_relaxed);
  record_scope_bytes(scope, buf.size());
  resp->body = std::move(buf);
}

void P2pRootServer::handle_admin_control(const P2pHttpRequest &req,
                                         P2pHttpResponse *resp) {
  resp->headers["Content-Type"] = "application/json";
  auto q = parse_query_string(req.query);
  if (req.path == "/p2p/v1/admin/breaker") {
    std::string rules = q["rules"];
    if (rules.empty() && !req.body.empty()) rules = req.body;
    (void)update_scope_breaker(rules);
    resp->status = 200;
    resp->status_text = "OK";
    resp->body =
        "{\"ok\":true,\"rules\":" + std::to_string(scope_breaker_.rule_count()) +
        "}";
    return;
  }
  uint64_t mbps = 0;
  if (!q["mbps"].empty() && !parse_u64_strict(q["mbps"], &mbps)) {
    resp->status = 400;
    resp->status_text = "Bad Request";
    resp->body = "{\"ok\":false,\"error\":\"invalid mbps\"}";
    return;
  }
  bool exempt_lo =
      !(q["exempt_loopback"] == "0" || q["exempt_loopback"] == "false");
  set_egress_limit_mbps(mbps, exempt_lo);
  resp->status = 200;
  resp->status_text = "OK";
  resp->body = "{\"ok\":true,\"egress_mbps\":" + std::to_string(mbps) + "}";
}

void P2pRootServer::handle_admin_shm(const P2pHttpRequest &req,
                                     P2pHttpResponse *resp) {
  resp->headers["Content-Type"] = "application/json";
  if (!pipeline_) {
    resp->status = 503;
    resp->status_text = "Service Unavailable";
    resp->body = "{\"ok\":false,\"error\":\"pipeline unavailable\"}";
    return;
  }
  auto q = parse_query_string(req.query);
  if (req.path == "/p2p/v1/admin/shm-resize") {
    std::string bytes_arg = q["bytes"];
    if (bytes_arg.empty()) bytes_arg = q["size"];
    resp->status = 200;
    resp->status_text = "OK";
    resp->body = pipeline_->handle_admin_command("shm-resize", bytes_arg);
    return;
  }
  if (req.path == "/p2p/v1/admin/shm-touch") {
    resp->status = 200;
    resp->status_text = "OK";
    resp->body = pipeline_->handle_admin_command("shm-touch",
                                                 q["scope"] + " " + q["key"]);
    return;
  }
  if (req.path == "/p2p/v1/admin/ssd-quota") {
    std::string bytes_arg = q["bytes"];
    if (bytes_arg.empty()) bytes_arg = q["size"];
    resp->status = 200;
    resp->status_text = "OK";
    resp->body = pipeline_->handle_admin_command(
        "ssd-scope-quota", q["scope"] + "=" + bytes_arg);
    return;
  }
  resp->status = 200;
  resp->status_text = "OK";
  resp->body = pipeline_->handle_admin_command("shm-rebalance", {});
}

int P2pRootServer::lookup_stat_cached_or_sf(const std::string &scope,
                                            const std::string &path,
                                            uint64_t *size_out,
                                            std::string *ver_out) {
  const std::string skey = make_stat_key(scope, path);
  const uint64_t now_us = steady_now_us();

  std::shared_ptr<StatFlight> flight;
  bool is_leader = false;
  {
    std::lock_guard<std::mutex> lk(stat_mu_);
    auto it = stat_cache_.find(skey);
    if (it != stat_cache_.end()) {
      if (now_us < it->second.expire_us) {
        if (it->second.negative) {
          stat_negative_hits_.fetch_add(1, std::memory_order_relaxed);
          return -ENOENT;
        }
        stat_hits_.fetch_add(1, std::memory_order_relaxed);
        if (size_out) *size_out = it->second.size;
        if (ver_out) *ver_out = it->second.version;
        return 0;
      }
      stat_cache_.erase(it);
    }
    auto fit = stat_inflight_.find(skey);
    if (fit != stat_inflight_.end()) {
      flight = fit->second;
    } else {
      flight = std::make_shared<StatFlight>();
      stat_inflight_[skey] = flight;
      is_leader = true;
    }
  }

  if (!is_leader) {
    stat_singleflight_coalesced_.fetch_add(1, std::memory_order_relaxed);
    std::unique_lock<std::mutex> flk(flight->mu);
    flight->cv.wait(flk, [&]() { return flight->done; });
    if (flight->rc == 0) {
      if (size_out) *size_out = flight->size;
      if (ver_out) *ver_out = flight->version;
    }
    return flight->rc;
  }

  stat_misses_.fetch_add(1, std::memory_order_relaxed);
  uint64_t sz = 0;
  std::string ver;
  int rc = pipeline_ ? pipeline_->stat_file(scope, path, &sz, &ver) : -ENOENT;

  {
    std::lock_guard<std::mutex> lk(stat_mu_);
    const uint64_t done_us = steady_now_us();
    if (rc == 0 && opts_.stat_cache_ttl_sec > 0) {
      if (stat_cache_.size() >= opts_.stat_cache_max_entries &&
          !stat_cache_.empty()) {
        stat_cache_.erase(stat_cache_.begin());
      }
      stat_cache_[skey] =
          StatEntry{sz, ver, done_us + opts_.stat_cache_ttl_sec * 1000000ULL,
                    false};
    } else if (rc == -ENOENT && opts_.stat_negative_ttl_sec > 0) {
      if (stat_cache_.size() >= opts_.stat_cache_max_entries &&
          !stat_cache_.empty()) {
        stat_cache_.erase(stat_cache_.begin());
      }
      stat_cache_[skey] =
          StatEntry{0, {}, done_us + opts_.stat_negative_ttl_sec * 1000000ULL,
                    true};
    }
    stat_inflight_.erase(skey);
  }
  {
    std::lock_guard<std::mutex> flk(flight->mu);
    flight->rc = rc;
    flight->size = sz;
    flight->version = ver;
    flight->done = true;
  }
  flight->cv.notify_all();
  if (rc == 0) {
    if (size_out) *size_out = sz;
    if (ver_out) *ver_out = ver;
  }
  return rc;
}

void P2pRootServer::handle_stat(const P2pHttpRequest &req,
                                P2pHttpResponse *resp) {
  auto q = parse_query_string(req.query);
  const std::string &scope = q["scope"];
  const std::string &path = q["path"];
  if (path.empty()) {
    resp->status = 400;
    resp->status_text = "Bad Request";
    return;
  }

  uint64_t sz = 0;
  std::string ver;
  int rc = lookup_stat_cached_or_sf(scope, path, &sz, &ver);
  if (rc != 0) {
    resp->status = 404;
    resp->status_text = "Not Found";
    return;
  }

  resp->status = 200;
  resp->status_text = "OK";
  resp->headers["Content-Type"] = "application/json";
  resp->headers["X-Ossfs2-P2P-Size"] = std::to_string(sz);
  resp->headers["X-Ossfs2-P2P-ETag"] = ver;
  resp->body = "{\"size\":" + std::to_string(sz) + ",\"version\":\"" + ver +
               "\"}";
}

void P2pRootServer::handle_invalidate(const P2pHttpRequest &req,
                                      P2pHttpResponse *resp) {
  auto q = parse_query_string(req.query);
  const std::string &scope = q["scope"];
  const std::string &path = q["path"];
  const std::string &ver = q["ver"];
  if (!path.empty()) {
    {
      std::lock_guard<std::mutex> lk(stat_mu_);
      stat_cache_.erase(make_stat_key(scope, path));
    }
    const std::string key_prefix =
        ver.empty() ? (scope + ":" + path + "#")
                    : TierCacheKey::make_file_key(scope, path, ver);
    tree_mgr_.invalidate_file_prefix(key_prefix);
    if (pipeline_) pipeline_->invalidate_file(scope, path, ver);
    if (opts_.enable_invalidation_fanout) {
      std::lock_guard<std::mutex> lk(fanout_mu_);
      if (!fanout_stopping_) {
        if (fanout_queue_.size() >= 4096) fanout_queue_.pop_front();
        FanoutInvalItem item;
        item.is_rebalance = false;
        item.scope = scope;
        item.path = path;
        item.version = ver;
        item.origin_agent = req.header("x-ossfs2-p2p-client");
        fanout_queue_.push_back(std::move(item));
        fanout_cv_.notify_one();
      }
    }
  }
  resp->status = 200;
  resp->status_text = "OK";
  resp->body = "{\"ok\":true}";
}

void P2pRootServer::handle_heartbeat(const P2pHttpRequest &req,
                                     P2pHttpResponse *resp) {
  std::string agent = req.header("x-ossfs2-p2p-client");
  if (!agent.empty()) {
    const std::string load_hdr = req.header("x-ossfs2-p2p-load");
    const std::string lat_hdr = req.header("x-ossfs2-p2p-latency-us");
    if (!load_hdr.empty() || !lat_hdr.empty()) {
      P2pTreeManager::AgentHealth ah;
      if (!load_hdr.empty()) {
        size_t sl = load_hdr.find('/');
        uint64_t a = 0, m = 16;
        if (sl != std::string::npos) {
          (void)parse_u64_strict(load_hdr.substr(0, sl), &a);
          (void)parse_u64_strict(load_hdr.substr(sl + 1), &m);
        } else {
          (void)parse_u64_strict(load_hdr, &a);
        }
        ah.active_inbound = static_cast<uint32_t>(a);
        ah.max_inbound = m > 0 ? static_cast<uint32_t>(m) : 16;
      }
      if (!lat_hdr.empty()) {
        uint64_t lu = 0;
        if (parse_u64_strict(lat_hdr, &lu)) ah.latency_us = lu;
      }
      tree_mgr_.record_heartbeat(agent, ah);
      // Proactive slow-subtree rebalance push: if this Agent reports severe
      // latency degradation (>= 2x slow_parent_latency_us) while serving
      // downstream child Agents, detach it and push /p2p/v1/rebalance to
      // affected children so they re-attach to healthy parents before hitting
      // slow foreground reads!
      if (opts_.enable_invalidation_fanout &&
          tree_mgr_.is_severely_degraded(ah)) {
        std::vector<std::string> affected;
        if (tree_mgr_.detach_degraded_parent(agent, &affected) > 0 &&
            !affected.empty()) {
          std::lock_guard<std::mutex> lk(fanout_mu_);
          if (!fanout_stopping_) {
            if (fanout_queue_.size() >= 4096) fanout_queue_.pop_front();
            FanoutInvalItem item;
            item.is_rebalance = true;
            item.slow_peer = agent;
            item.target_agents = std::move(affected);
            fanout_queue_.push_back(std::move(item));
            fanout_cv_.notify_one();
          }
        }
      }
    } else {
      tree_mgr_.record_heartbeat(agent);
    }
  }
  resp->status = 200;
  resp->status_text = "OK";
  resp->body = "{\"ok\":true}";
}

void P2pRootServer::handle_topology(const P2pHttpRequest & /*req*/,
                                    P2pHttpResponse *resp) {
  resp->status = 200;
  resp->status_text = "OK";
  resp->headers["Content-Type"] = "application/json";
  resp->body = status_json();
}

void P2pRootServer::handle_health(const P2pHttpRequest & /*req*/,
                                  P2pHttpResponse *resp) {
  resp->status = 200;
  resp->status_text = "OK";
  resp->headers["Content-Type"] = "application/json";
  resp->body = "{\"role\":\"root\",\"addr\":\"" + bound_addr() +
               "\",\"ok\":true}";
}

int P2pRootServer::provide_rdma_block(const TierCacheKey &key,
                                      uint64_t off_in_blk, size_t req_len,
                                      uint16_t ttl, bool /*direct_mode*/,
                                      void *dst_mr, size_t *out_len,
                                      uint32_t *out_crc32c,
                                      uint8_t *out_hit_tier,
                                      uint8_t *out_role,
                                      P2pRdmaZeroCopyPin *zc_pin_out) {
  *out_role = 1;  // root
  if (ttl == 0) return 508;
  if (root_shm_) {
    auto pin = std::make_shared<ShmFileCache::ShmPinGuard>();
    if (root_shm_->pin_block(key, pin.get()) == 0 && pin->valid() &&
        off_in_blk < pin->size()) {
      const size_t avail = std::min<size_t>(
          req_len, pin->size() - static_cast<size_t>(off_in_blk));
      const char *src_ptr = static_cast<const char *>(pin->data()) + off_in_blk;
      *out_len = avail;
      *out_crc32c =
          (off_in_blk == 0 && avail == pin->size() && pin->crc32c() != 0)
              ? pin->crc32c()
              : tiered_crc32c(src_ptr, avail);
      *out_hit_tier = static_cast<uint8_t>(CacheTierKind::kLocalShmMem);
      void *seg_base = nullptr;
      size_t seg_size = 0;
      if (zc_pin_out != nullptr &&
          root_shm_->find_data_segment_region(src_ptr, &seg_base, &seg_size)) {
        // True zero-copy: expose pinned SHM physical pages directly via
        // segment MR so client NIC pulls straight out of SHM without memcpy!
        zc_pin_out->pin_holder = std::move(pin);
        zc_pin_out->data_ptr = src_ptr;
        zc_pin_out->mr_base = seg_base;
        zc_pin_out->mr_size = seg_size;
      } else {
        std::memcpy(dst_mr, src_ptr, avail);
      }
      served_block_requests_.fetch_add(1, std::memory_order_relaxed);
      return 200;
    }
  }
  if (!pipeline_) return 503;
  TierReadContext ctx;
  ctx.ttl = ttl > 0 ? static_cast<uint32_t>(ttl - 1) : 0;
  ssize_t n = pipeline_->read_block(key, off_in_blk, dst_mr, req_len, &ctx);
  if (n == -ESTALE) return 412;
  if (n < 0) return 404;
  *out_len = static_cast<size_t>(n);
  *out_crc32c = tiered_crc32c(dst_mr, static_cast<size_t>(n));
  *out_hit_tier = static_cast<uint8_t>(ctx.hit_tier);
  served_block_requests_.fetch_add(1, std::memory_order_relaxed);
  return 200;
}

void P2pRootServer::handle_metrics(const P2pHttpRequest &req,
                                   P2pHttpResponse *resp) {
  resp->status = 200;
  resp->status_text = "OK";
  resp->headers["Content-Type"] = "text/plain; version=0.0.4; charset=utf-8";
  std::string out;
  if (pipeline_) {
    pipeline_->append_prometheus_metrics(out, "ossfs2_p2p_root");
  }
  out += "# HELP ossfs2_p2p_root_served_blocks_total Blocks served by P2P Root\n"
         "# TYPE ossfs2_p2p_root_served_blocks_total counter\n"
         "ossfs2_p2p_root_served_blocks_total " +
         std::to_string(served_block_requests()) + "\n";
  out += "ossfs2_p2p_root_sendfile_hits_total " +
         std::to_string(sendfile_hits()) + "\n";
  out += "ossfs2_p2p_root_shm_writev_responses_total " +
         std::to_string(zerocopy_shm_responses()) + "\n";
  out += "ossfs2_p2p_root_pruned_agents_total " +
         std::to_string(pruned_agents()) + "\n";
  out += "ossfs2_p2p_root_redirected_requests_total " +
         std::to_string(redirected_requests()) + "\n";
  out += "ossfs2_p2p_root_stat_hits_total " + std::to_string(stat_hits()) +
         "\n";
  out += "ossfs2_p2p_root_stat_misses_total " + std::to_string(stat_misses()) +
         "\n";
  out += "ossfs2_p2p_root_stat_negative_hits_total " +
         std::to_string(stat_negative_hits()) + "\n";
  out += "ossfs2_p2p_root_stat_singleflight_coalesced_total " +
         std::to_string(stat_singleflight_coalesced()) + "\n";
  out += "ossfs2_p2p_root_active_trees " +
         std::to_string(tree_mgr_.active_tree_count()) + "\n";
  out += "ossfs2_p2p_root_active_agents " +
         std::to_string(tree_mgr_.active_agent_count()) + "\n";
  out += "ossfs2_p2p_root_tree_heals_total " +
         std::to_string(tree_mgr_.total_heals()) + "\n";
  out += "ossfs2_p2p_root_slow_parent_skips_total " +
         std::to_string(tree_mgr_.slow_parent_skips()) + "\n";
  out += "ossfs2_p2p_root_batch_requests_total " +
         std::to_string(batch_requests()) + "\n";
  out += "ossfs2_p2p_root_compressed_blocks_total " +
         std::to_string(compressed_blocks()) + "\n";
  out += "ossfs2_p2p_root_compressed_bytes_saved_total " +
         std::to_string(compressed_bytes_saved()) + "\n";
  out += "ossfs2_p2p_root_invalidation_fanouts_sent_total " +
         std::to_string(invalidation_fanouts_sent()) + "\n";
  out += "ossfs2_p2p_root_rebalance_pushes_sent_total " +
         std::to_string(rebalance_pushes_sent()) + "\n";
  out += "ossfs2_p2p_root_rdma_zerocopy_hits_total " +
         std::to_string(rdma_zerocopy_hits()) + "\n";
  out += "ossfs2_p2p_root_evict_requests_received_total " +
         std::to_string(evict_requests_received()) + "\n";
  out += "ossfs2_p2p_root_leaves_processed_total " +
         std::to_string(leaves_processed()) + "\n";
  out += "ossfs2_p2p_root_breaker_blocked_total " +
         std::to_string(breaker_blocked()) + "\n";
  out += "ossfs2_p2p_root_egress_throttled_bytes_total " +
         std::to_string(egress_throttled_bytes()) + "\n";
  out += "ossfs2_p2p_root_prefetch_requests_served_total " +
         std::to_string(prefetch_requests_served()) + "\n";
  out += "ossfs2_p2p_root_hit_probes_served_total " +
         std::to_string(hit_probes_served()) + "\n";
  out += "ossfs2_p2p_root_put_blocks_served_total " +
         std::to_string(put_blocks_served()) + "\n";
  out += "ossfs2_p2p_root_gateway_requests_served_total " +
         std::to_string(gateway_requests_served()) + "\n";
  out += "ossfs2_p2p_root_auth_rejected_total " +
         std::to_string(auth_rejected()) + "\n";
  out += "ossfs2_p2p_root_auth_replay_rejected_total " +
         std::to_string(auth_replay_rejected()) + "\n";
  out += "ossfs2_p2p_root_tls_enabled " +
         std::string(tls_enabled() ? "1\n" : "0\n");
  const auto lsnap = block_latency_hist_.snapshot();
  out += "# HELP ossfs2_p2p_root_block_latency_us Root block serve latency quantiles (us)\n"
         "# TYPE ossfs2_p2p_root_block_latency_us summary\n"
         "ossfs2_p2p_root_block_latency_us{quantile=\"0.5\"} " +
         std::to_string(lsnap.p50_us()) + "\n" +
         "ossfs2_p2p_root_block_latency_us{quantile=\"0.95\"} " +
         std::to_string(lsnap.percentile_us(0.95)) + "\n" +
         "ossfs2_p2p_root_block_latency_us{quantile=\"0.99\"} " +
         std::to_string(lsnap.p99_us()) + "\n" +
         "ossfs2_p2p_root_block_latency_us_count " +
         std::to_string(lsnap.total_count) + "\n";
  {
    std::lock_guard<std::mutex> lk(scope_bytes_mu_);
    if (!scope_served_bytes_.empty()) {
      out += "# HELP ossfs2_p2p_root_served_bytes_by_scope_total Served bytes attributed per scope\n"
             "# TYPE ossfs2_p2p_root_served_bytes_by_scope_total counter\n";
      for (const auto &[sc, by] : scope_served_bytes_) {
        out += "ossfs2_p2p_root_served_bytes_by_scope_total{scope=\"" + sc +
               "\"} " + std::to_string(by) + "\n";
      }
    }
  }
  if (host_metrics_ && host_metrics_->is_open()) {
    (void)host_metrics_->report_counter("p2p_root_served_blocks_total",
                                        served_block_requests());
    if (pipeline_) {
      (void)host_metrics_->report_counter("reads_total",
                                          pipeline_->total_reads());
      (void)host_metrics_->report_counter("bytes_read_total",
                                          pipeline_->total_read_bytes());
    }
    if (host_metrics_->is_leader() || host_metrics_->try_acquire_leader()) {
      (void)host_metrics_->reap_dead_processes();
      out += host_metrics_->render_prometheus("ossfs2_host");
    }
  }
  if (req.header("accept-encoding").find("gzip") != std::string::npos) {
    std::string gz;
    if (p2p_gzip_compress(out, &gz)) {
      resp->headers["Content-Encoding"] = "gzip";
      resp->body = std::move(gz);
      return;
    }
  }
  resp->body = std::move(out);
}

std::string P2pRootServer::status_json() const {
  std::ostringstream os;
  os << "{\"role\":\"root\",\"addr\":\"" << bound_addr()
     << "\",\"served_block_requests\":" << served_block_requests()
     << ",\"sendfile_hits\":" << sendfile_hits()
     << ",\"rdma_enabled\":" << (rdma_enabled() ? "true" : "false")
     << ",\"tls_enabled\":" << (tls_enabled() ? "true" : "false")
     << ",\"wire_compress\":\"" << p2p_wire_compress_name(opts_.wire_compress)
     << "\",\"batch_requests\":" << batch_requests()
     << ",\"compressed_blocks\":" << compressed_blocks()
     << ",\"compressed_bytes_saved\":" << compressed_bytes_saved()
     << ",\"invalidation_fanouts_sent\":" << invalidation_fanouts_sent()
     << ",\"rdma_zerocopy_hits\":" << rdma_zerocopy_hits()
     << ",\"auth_rejected\":" << auth_rejected()
     << ",\"pruned_agents\":" << pruned_agents()
     << ",\"redirected_requests\":" << redirected_requests()
     << ",\"stat_hits\":" << stat_hits()
     << ",\"stat_misses\":" << stat_misses()
     << ",\"tree\":" << tree_mgr_.topology_json()
     << ",\"pipeline\":" << (pipeline_ ? pipeline_->stats_json() : "{}") << "}";
  return os.str();
}

// ==================== RootFsClientTier ====================

RootFsClientTier::RootFsClientTier(Options opts)
    : opts_(std::move(opts)),
      selector_(opts_.root_addrs),
      blacklist_(opts_.blacklist_ttl_sec),
      root_health_([&]() {
        P2pPeerHealthTracker::Config cfg;
        cfg.slow_threshold_us =
            (opts_.bypass_slow_ms > 0 ? opts_.bypass_slow_ms : 300) * 1000ULL;
        cfg.consecutive_slow_to_eject =
            opts_.root_slow_consecutive_eject > 0
                ? opts_.root_slow_consecutive_eject
                : 3;
        return cfg;
      }()),
      http_client_(opts_.timeout_ms, 16, opts_.tls),
      rdma_client_(opts_.rdma_dev, opts_.rdma_mr_mb, opts_.rdma_tos,
                   opts_.auth_secret, opts_.timeout_ms, opts_.rdma_qps,
                   opts_.rdma_gid_idx),
      bypass_(make_root_bypass_cfg(opts_.bypass_slow_ms)) {
  if (!opts_.root_prefix_groups.empty()) {
    for (auto &g : parse_p2p_prefix_groups(opts_.root_prefix_groups)) {
      selector_.add_prefix_group(std::move(g.first), std::move(g.second));
    }
  }
  if (!opts_.root_discovery_dns.empty() && opts_.root_addrs.empty()) {
    if (refresh_roots_from_dns() == 0 &&
        !opts_.root_discovery_backup_file.empty()) {
      auto backup = load_roots_backup_file(opts_.root_discovery_backup_file);
      if (!backup.empty()) selector_.set_roots(std::move(backup));
    }
  } else if (opts_.root_addrs.empty() &&
             !opts_.root_discovery_backup_file.empty()) {
    auto backup = load_roots_backup_file(opts_.root_discovery_backup_file);
    if (!backup.empty()) selector_.set_roots(std::move(backup));
  }
  if (!opts_.root_discovery_dns.empty() &&
      opts_.root_discovery_interval_sec > 0) {
    bg_thread_ = std::thread([this]() {
      while (true) {
        std::unique_lock<std::mutex> lk(bg_mu_);
        bg_cv_.wait_for(
            lk, std::chrono::seconds(opts_.root_discovery_interval_sec),
            [this]() { return bg_stopping_; });
        if (bg_stopping_) break;
        lk.unlock();
        (void)refresh_roots_from_dns();
      }
    });
  }
}

RootFsClientTier::~RootFsClientTier() {
  {
    std::lock_guard<std::mutex> lk(bg_mu_);
    bg_stopping_ = true;
  }
  bg_cv_.notify_all();
  if (bg_thread_.joinable()) bg_thread_.join();
  rdma_client_.close_all();
  http_client_.close_all();
}

size_t RootFsClientTier::refresh_roots_from_dns() {
  if (opts_.root_discovery_dns.empty()) return 0;
  DnsResolverFn resolver;
  {
    std::lock_guard<std::mutex> lk(dns_mu_);
    resolver = test_dns_resolver_;
  }
  auto resolved = resolver ? resolver(opts_.root_discovery_dns)
                           : resolve_p2p_roots_from_dns(opts_.root_discovery_dns);
  if (resolved.empty()) return 0;
  if (resolved != selector_.roots()) {
    selector_.set_roots(resolved);
  }
  if (!opts_.root_discovery_backup_file.empty()) {
    (void)save_roots_backup_file(opts_.root_discovery_backup_file, resolved);
  }
  dns_refreshes_.fetch_add(1, std::memory_order_relaxed);
  return resolved.size();
}

bool RootFsClientTier::run_health_canary_once() {
  bool any_ok = false;
  if (bypass_.should_run_canary(clouddrive::LayeredCacheBypass::Lane::kRead)) {
    auto roots = selector_.roots();
    bool ok = false;
    uint64_t probe_us = 0;
    for (const auto &r : roots) {
      if (r.empty()) continue;
      auto t0 = std::chrono::steady_clock::now();
      std::vector<std::pair<std::string, std::string>> hdrs;
      sign_p2p_request(opts_.auth_secret, "GET", "/p2p/v1/health", &hdrs);
      P2pHttpResponse resp;
      int rc = http_client_.send_request(r, "GET", "/p2p/v1/health", hdrs, {},
                                         &resp, 300);
      probe_us = static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::microseconds>(
              std::chrono::steady_clock::now() - t0)
              .count());
      if (rc == 0 && resp.status == 200) {
        ok = true;
        break;
      }
    }
    bypass_.record_canary_result(clouddrive::LayeredCacheBypass::Lane::kRead,
                                 ok, probe_us);
    any_ok = any_ok || ok;
  }
  for (const auto &r : blacklist_.active_list()) {
    std::vector<std::pair<std::string, std::string>> hdrs;
    sign_p2p_request(opts_.auth_secret, "GET", "/p2p/v1/health", &hdrs);
    P2pHttpResponse resp;
    if (http_client_.send_request(r, "GET", "/p2p/v1/health", hdrs, {}, &resp,
                                  200) == 0 &&
        resp.status == 200) {
      blacklist_.remove(r);
      root_health_.reset(r);
      any_ok = true;
    }
  }
  return any_ok;
}

ssize_t RootFsClientTier::read_block(const TierCacheKey &key,
                                     uint64_t offset_in_block, void *dst,
                                     size_t len, TierReadContext *ctx) {
  if (!dst) return -EINVAL;
  if (len == 0) return 0;
  if (ctx && ctx->bypass_root) return -ENOENT;

  const std::string fkey = make_stripe_routing_key(
      key, opts_.root_stripe_bytes, opts_.root_stripe_threshold_bytes);
  if (bypass_.should_bypass(clouddrive::LayeredCacheBypass::Lane::kRead, fkey)) {
    return -ENOENT;
  }

  auto bl_vec = blacklist_.active_list();
  std::unordered_set<std::string> bl(bl_vec.begin(), bl_vec.end());
  auto ranked = selector_.rank_roots(fkey, key.path);
  if (ranked.empty()) {
    misses_.fetch_add(1, std::memory_order_relaxed);
    return -ENOENT;
  }

  const std::string uri = build_block_uri(key, offset_in_block, len);
  auto t0 = std::chrono::steady_clock::now();

  for (const auto &root : ranked) {
    if (ranked.size() > 1 && bl.count(root) > 0) continue;
    if (rdma_client_.available()) {
      uint8_t r_ht = 0, r_role = 0;
      ssize_t rn = rdma_client_.try_read_block(
          root, key, offset_in_block, dst, len, /*ttl=*/8,
          /*direct_mode=*/true, opts_.verify_crc32c, &r_ht, &r_role);
      if (rn >= 0) {
        const uint64_t elapsed_us = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - t0)
                .count());
        bypass_.record(clouddrive::LayeredCacheBypass::Lane::kRead, /*ok=*/true,
                       elapsed_us);
        hits_.fetch_add(1, std::memory_order_relaxed);
        bytes_read_.fetch_add(static_cast<uint64_t>(rn),
                              std::memory_order_relaxed);
        if (ctx) ctx->hit_tier = CacheTierKind::kRootFs;
        return rn;
      }
      if (rn == -ESTALE) return -ESTALE;
    }

    std::vector<std::pair<std::string, std::string>> hdrs;
    hdrs.emplace_back("X-Ossfs2-P2P-Direct", "1");
    const char *acc = accept_encoding_for_mode(opts_.wire_compress);
    if (acc && acc[0]) {
      hdrs.emplace_back("X-Ossfs2-P2P-Accept-Encoding", acc);
    }
    sign_p2p_request(opts_.auth_secret, "GET", uri, &hdrs);

    auto rpc_t0 = std::chrono::steady_clock::now();
    P2pHttpResponse resp;
    int rc = http_client_.send_request(root, "GET", uri, hdrs, {}, &resp);
    const uint64_t rpc_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - rpc_t0)
            .count());
    if (rc == 0 && resp.status == 200) {
      std::string payload_raw;
      const std::string enc = resp.header("x-ossfs2-p2p-encoding");
      const std::string *payload_ptr = &resp.body;
      if (!enc.empty()) {
        uint64_t raw_len = 0;
        if (!parse_u64_strict(resp.header("x-ossfs2-p2p-raw-len"), &raw_len) ||
            p2p_wire_decompress(enc, resp.body.data(), resp.body.size(),
                                static_cast<size_t>(raw_len),
                                &payload_raw) != 0) {
          crc_errors_.fetch_add(1, std::memory_order_relaxed);
          blacklist_.add(root);
          continue;
        }
        decompressed_blocks_.fetch_add(1, std::memory_order_relaxed);
        payload_ptr = &payload_raw;
      }
      if (opts_.verify_crc32c) {
        std::string crc_hdr = resp.header("x-ossfs2-p2p-crc32c");
        uint32_t expected_crc = 0;
        if (!crc_hdr.empty() && parse_hex_u32(crc_hdr, &expected_crc)) {
          if (tiered_crc32c(payload_ptr->data(), payload_ptr->size()) !=
              expected_crc) {
            crc_errors_.fetch_add(1, std::memory_order_relaxed);
            std::string ev_uri = "/p2p/v1/evict?scope=" + url_encode(key.scope) +
                                 "&path=" + url_encode(key.path) +
                                 "&ver=" + url_encode(key.version) +
                                 "&blk=" + std::to_string(key.block_index);
            std::vector<std::pair<std::string, std::string>> ev_hdrs;
            sign_p2p_request(opts_.auth_secret, "POST", ev_uri, &ev_hdrs);
            P2pHttpResponse ev_resp;
            (void)http_client_.send_request(root, "POST", ev_uri, ev_hdrs, {},
                                            &ev_resp, 150);
            if (ranked.size() > 1) blacklist_.add(root);
            continue;
          }
        }
      }
      std::string resp_etag = resp.header("x-ossfs2-p2p-etag");
      if (!key.version.empty() && !resp_etag.empty() &&
          resp_etag != key.version) {
        return -ESTALE;
      }

      const size_t copy_n = std::min(len, payload_ptr->size());
      if (copy_n > 0) std::memcpy(dst, payload_ptr->data(), copy_n);

      const uint64_t elapsed_us = static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::microseconds>(
              std::chrono::steady_clock::now() - t0)
              .count());
      const uint64_t slow_thr_us =
          (opts_.bypass_slow_ms > 0 ? opts_.bypass_slow_ms : 300) * 1000ULL;
      const bool multi_root = selector_.roots().size() > 1;
      if (multi_root && root_health_.record(root, rpc_us, /*ok=*/true)) {
        blacklist_.add(root);
        http_client_.drop_peer_connections(root);
        root_health_.reset(root);
        slow_root_ejections_.fetch_add(1, std::memory_order_relaxed);
        bypass_.record(clouddrive::LayeredCacheBypass::Lane::kRead, /*ok=*/true,
                       0);
      } else {
        bypass_.record(clouddrive::LayeredCacheBypass::Lane::kRead, /*ok=*/true,
                       (multi_root && rpc_us >= slow_thr_us) ? 0 : elapsed_us);
      }
      hits_.fetch_add(1, std::memory_order_relaxed);
      bytes_read_.fetch_add(copy_n, std::memory_order_relaxed);
      if (ctx) {
        ctx->hit_tier = CacheTierKind::kRootFs;
        if (!resp_etag.empty()) ctx->resolved_version = resp_etag;
      }
      return static_cast<ssize_t>(copy_n);
    }

    if (rc == 0 && resp.status == 412) return -ESTALE;
    if (rc == 0 && resp.status == 404) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      return -ENOENT;
    }

    errors_.fetch_add(1, std::memory_order_relaxed);
    http_client_.drop_peer_connections(root);
    if (ranked.size() > 1) {
      blacklist_.add(root);
    }
  }

  const uint64_t elapsed_us = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - t0)
          .count());
  bypass_.record(clouddrive::LayeredCacheBypass::Lane::kRead, /*ok=*/false,
                 elapsed_us);
  misses_.fetch_add(1, std::memory_order_relaxed);
  return -ENOENT;
}

ssize_t RootFsClientTier::read_blocks_batch(
    const TierCacheKey &base_key, uint64_t start_block, size_t count,
    std::vector<std::string> *blocks_out, TierReadContext *ctx) {
  if (!blocks_out || count == 0) return 0;
  if (ctx && ctx->bypass_root) return -ENOENT;
  const size_t clamped = std::min<size_t>(count, 16);
  TierCacheKey stripe_key = base_key;
  stripe_key.block_index = start_block;
  const std::string fkey = make_stripe_routing_key(
      stripe_key, opts_.root_stripe_bytes, opts_.root_stripe_threshold_bytes);
  if (bypass_.should_bypass(clouddrive::LayeredCacheBypass::Lane::kRead, fkey)) {
    return -ENOENT;
  }

  auto bl_vec = blacklist_.active_list();
  std::unordered_set<std::string> bl(bl_vec.begin(), bl_vec.end());
  auto ranked = selector_.rank_roots(fkey, base_key.path);
  if (ranked.empty()) return -ENOENT;

  const std::string uri =
      build_blocks_batch_uri(base_key, start_block, clamped);
  auto t0 = std::chrono::steady_clock::now();

  for (const auto &root : ranked) {
    if (ranked.size() > 1 && bl.count(root) > 0) continue;
    std::vector<std::pair<std::string, std::string>> hdrs;
    hdrs.emplace_back("X-Ossfs2-P2P-Direct", "1");
    const char *acc = accept_encoding_for_mode(opts_.wire_compress);
    if (acc && acc[0]) {
      hdrs.emplace_back("X-Ossfs2-P2P-Accept-Encoding", acc);
    }
    sign_p2p_request(opts_.auth_secret, "GET", uri, &hdrs);

    P2pHttpResponse resp;
    int rc = http_client_.send_request(root, "GET", uri, hdrs, {}, &resp);
    if (rc != 0 || resp.status != 200 ||
        resp.body.size() < sizeof(P2pBatchRespHdr)) {
      if (rc == 0 && resp.status == 412) return -ESTALE;
      if (rc != 0 || resp.status >= 500) {
        errors_.fetch_add(1, std::memory_order_relaxed);
        http_client_.drop_peer_connections(root);
        if (ranked.size() > 1) blacklist_.add(root);
      }
      continue;
    }

    P2pBatchRespHdr rh{};
    std::memcpy(&rh, resp.body.data(), sizeof(rh));
    if (rh.magic != kP2pBatchMagic || rh.count != clamped) continue;

    blocks_out->assign(count, std::string{});
    size_t pos = sizeof(rh);
    ssize_t ok_blocks = 0;
    bool corrupt = false;
    for (size_t i = 0; i < clamped; ++i) {
      if (pos + sizeof(P2pBatchEntryHdr) > resp.body.size()) {
        corrupt = true;
        break;
      }
      P2pBatchEntryHdr eh{};
      std::memcpy(&eh, resp.body.data() + pos, sizeof(eh));
      pos += sizeof(eh);
      if (eh.status == 412) return -ESTALE;
      if (eh.status != 200) continue;
      if (pos + eh.wire_len > resp.body.size()) {
        corrupt = true;
        break;
      }
      std::string raw;
      if (eh.encoding != 0) {
        if (p2p_wire_decompress(wire_compress_code_name(eh.encoding),
                                resp.body.data() + pos, eh.wire_len, eh.raw_len,
                                &raw) != 0) {
          corrupt = true;
          break;
        }
        decompressed_blocks_.fetch_add(1, std::memory_order_relaxed);
      } else {
        raw.assign(resp.body.data() + pos, eh.wire_len);
      }
      pos += eh.wire_len;
      if (opts_.verify_crc32c &&
          tiered_crc32c(raw.data(), raw.size()) != eh.crc32c) {
        crc_errors_.fetch_add(1, std::memory_order_relaxed);
        corrupt = true;
        break;
      }
      bytes_read_.fetch_add(raw.size(), std::memory_order_relaxed);
      (*blocks_out)[i] = std::move(raw);
      ++ok_blocks;
    }
    if (corrupt) {
      blacklist_.add(root);
      continue;
    }
    const uint64_t elapsed_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - t0)
            .count());
    bypass_.record(clouddrive::LayeredCacheBypass::Lane::kRead,
                   /*ok=*/ok_blocks > 0, elapsed_us);
    if (ok_blocks > 0) {
      hits_.fetch_add(static_cast<uint64_t>(ok_blocks),
                      std::memory_order_relaxed);
      batch_blocks_read_.fetch_add(static_cast<uint64_t>(ok_blocks),
                                   std::memory_order_relaxed);
      if (ctx) ctx->hit_tier = CacheTierKind::kRootFs;
    }
    return ok_blocks;
  }
  return -ENOENT;
}

int RootFsClientTier::stat_file(std::string_view scope, std::string_view path,
                                uint64_t *size_out, std::string *version_out,
                                TierReadContext *ctx) {
  if (ctx && ctx->bypass_root) return -ENOENT;
  std::string rk = std::string(scope) + ":" + std::string(path);
  auto bl_vec = blacklist_.active_list();
  std::unordered_set<std::string> bl(bl_vec.begin(), bl_vec.end());
  auto ranked = selector_.rank_roots(rk, path);
  if (ranked.empty()) return -ENOENT;

  std::string uri = "/p2p/v1/stat?scope=" + url_encode(scope) +
                    "&path=" + url_encode(path);
  for (const auto &root : ranked) {
    if (ranked.size() > 1 && bl.count(root) > 0) continue;
    std::vector<std::pair<std::string, std::string>> hdrs;
    sign_p2p_request(opts_.auth_secret, "GET", uri, &hdrs);
    P2pHttpResponse resp;
    int rc = http_client_.send_request(root, "GET", uri, hdrs, {}, &resp);
    if (rc == 0 && resp.status == 200) {
      uint64_t sz = 0;
      if (!parse_u64_strict(resp.header("x-ossfs2-p2p-size"), &sz)) {
        return -ENOENT;
      }
      if (size_out) *size_out = sz;
      if (version_out) *version_out = resp.header("x-ossfs2-p2p-etag");
      return 0;
    }
    if (rc == 0 && resp.status == 404) return -ENOENT;
    if (ranked.size() > 1) {
      http_client_.drop_peer_connections(root);
      blacklist_.add(root);
    }
  }
  return -ENOENT;
}

void RootFsClientTier::invalidate_file(std::string_view scope,
                                       std::string_view path,
                                       std::string_view version) {
  std::string rk =
      version.empty() ? (std::string(scope) + ":" + std::string(path))
                      : TierCacheKey::make_file_key(scope, path, version);
  auto ranked = selector_.rank_roots(rk, path);
  if (ranked.empty()) return;
  std::string uri = "/p2p/v1/invalidate?scope=" + url_encode(scope) +
                    "&path=" + url_encode(path);
  if (!version.empty()) uri += "&ver=" + url_encode(version);
  const size_t notify_cnt =
      (opts_.root_stripe_bytes > 0 && ranked.size() > 1) ? ranked.size() : 1;
  for (size_t i = 0; i < notify_cnt; ++i) {
    std::vector<std::pair<std::string, std::string>> hdrs;
    sign_p2p_request(opts_.auth_secret, "POST", uri, &hdrs);
    P2pHttpResponse resp;
    (void)http_client_.send_request(ranked[i], "POST", uri, hdrs, {}, &resp,
                                    150);
  }
}

TierStatsSnapshot RootFsClientTier::stats() const {
  TierStatsSnapshot snap;
  snap.kind = CacheTierKind::kRootFs;
  snap.name = name();
  snap.healthy = is_healthy();
  const auto bsnap =
      bypass_.snapshot(clouddrive::LayeredCacheBypass::Lane::kRead);
  snap.bypassed = (bsnap.level > 0);
  snap.hits = hits_.load(std::memory_order_relaxed);
  snap.misses = misses_.load(std::memory_order_relaxed);
  snap.errors = errors_.load(std::memory_order_relaxed);
  snap.bypass_skips = bsnap.skips;
  snap.bytes_read = bytes_read_.load(std::memory_order_relaxed);
  snap.crc_errors = crc_errors_.load(std::memory_order_relaxed);
  return snap;
}

}  // namespace tiered_cache
}  // namespace OssFileSystem

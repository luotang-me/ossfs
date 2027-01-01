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

clouddrive::SlidingCacheBypass::Config make_root_bypass_cfg(uint64_t slow_ms) {
  clouddrive::SlidingCacheBypass::Config cfg;
  cfg.slow_threshold_us = (slow_ms > 0 ? slow_ms : 300) * 1000ULL;
  return cfg;
}

}  // namespace

// ==================== P2pRootServer ====================

P2pRootServer::P2pRootServer(Options opts,
                             std::shared_ptr<ICacheTier> remote_origin)
    : opts_(std::move(opts)),
      auth_verifier_(opts_.auth_secret, opts_.auth_require_hmac),
      remote_origin_(std::move(remote_origin)),
      tree_mgr_(opts_.tree_opts) {}

P2pRootServer::P2pRootServer(Options opts,
                             std::shared_ptr<ShmFileCache> root_shm,
                             std::shared_ptr<LocalSsdTier> root_ssd,
                             std::shared_ptr<ICacheTier> remote_origin)
    : opts_(std::move(opts)),
      auth_verifier_(opts_.auth_secret, opts_.auth_require_hmac),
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
    const std::string secret = opts_.auth_secret;
    const std::atomic<bool> *stop_flag = server_->stopping_flag();
    server_->set_rdma_handler([this, dev, mr_bytes, tos, secret,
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
          stop_flag, &rdma_zerocopy_hits_);
    });
  }
  int rc = server_->start();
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
  if (req.method == "GET" && req.path == "/p2p/v1/blocks") {
    handle_blocks_batch(req, resp);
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
       req.path == "/p2p/v1/admin/shm-rebalance")) {
    handle_admin_shm(req, resp);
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
  resp->headers["X-Ossfs2-P2P-Role"] = "root";

  uint64_t req_ttl = 8;
  std::string ttl_hdr = req.header("x-ossfs2-p2p-ttl");
  if (!ttl_hdr.empty() && parse_u64_strict(ttl_hdr, &req_ttl) &&
      req_ttl == 0) {
    resp->status = 508;
    resp->status_text = "Loop Detected";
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

  const bool direct_mode = (req.header("x-ossfs2-p2p-direct") == "1");
  const std::string client_addr = req.header("x-ossfs2-p2p-client");
  const auto bl = parse_addr_list(req.header("x-ossfs2-p2p-blacklist"));

  // Dynamic P2P TreeManager routing: if direct children fan-out is full for
  // this file, return 503 BUSY + X-Ossfs2-P2P-Redirect pointing to the best
  // balanced Agent parent (healing any blacklisted subtrees first!).
  if (!direct_mode) {
    auto dec = tree_mgr_.route_request(key.file_key(), client_addr, bl);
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
      tree_mgr_.report_node_failed(dead, key.file_key());
    }
  }

  const std::string accept_enc = req.header("x-ossfs2-p2p-accept-encoding");
  auto finalize_body_with_compress = [&](const void *raw_ptr, size_t raw_len,
                                         std::string *owned_raw) {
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
    if (owned_raw) {
      resp->body = std::move(*owned_raw);
    } else {
      resp->body.assign(static_cast<const char *>(raw_ptr), raw_len);
    }
  };

  // Zero-copy SHM fast path on Root: pin directly in Root's L1 SHM and
  // reuse stored CRC32C on aligned block hits.
  if (root_shm_) {
    ShmFileCache::ShmPinGuard pin;
    if (root_shm_->pin_block(key, &pin) == 0 && pin.valid() &&
        off < pin.size()) {
      const size_t avail = std::min<size_t>(
          static_cast<size_t>(len), pin.size() - static_cast<size_t>(off));
      const char *raw_ptr = static_cast<const char *>(pin.data()) + off;
      const uint32_t crc =
          (off == 0 && avail == pin.size() && pin.crc32c() != 0)
              ? pin.crc32c()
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
      finalize_body_with_compress(raw_ptr, avail, nullptr);
      served_block_requests_.fetch_add(1, std::memory_order_relaxed);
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
      return;
    }
    if (sf_fd >= 0) ::close(sf_fd);
  }

  // Serve from Root's 3-tier pipeline: Root L1 SHM -> Root L2 SSD -> Remote.
  TierReadContext ctx;
  ctx.ttl = req_ttl > 0 ? static_cast<uint32_t>(req_ttl - 1) : 0;
  std::string body(static_cast<size_t>(len), '\0');
  ssize_t n = pipeline_->read_block(key, off, body.data(), body.size(), &ctx);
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
  finalize_body_with_compress(body.data(), body.size(), &body);
  served_block_requests_.fetch_add(1, std::memory_order_relaxed);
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

  const bool direct_mode = (req.header("x-ossfs2-p2p-direct") == "1");
  const std::string client_addr = req.header("x-ossfs2-p2p-client");
  const auto bl = parse_addr_list(req.header("x-ossfs2-p2p-blacklist"));
  if (!direct_mode) {
    auto dec = tree_mgr_.route_request(base.file_key(), client_addr, bl);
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
      tree_mgr_.report_node_failed(dead, base.file_key());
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
  resp->status = 200;
  resp->status_text = "OK";
  resp->body = pipeline_->handle_admin_command("shm-rebalance", {});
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

  const std::string skey = make_stat_key(scope, path);
  const uint64_t now_us = steady_now_us();

  if (opts_.stat_cache_ttl_sec > 0) {
    std::lock_guard<std::mutex> lk(stat_mu_);
    auto it = stat_cache_.find(skey);
    if (it != stat_cache_.end()) {
      if (now_us < it->second.expire_us) {
        stat_hits_.fetch_add(1, std::memory_order_relaxed);
        resp->status = 200;
        resp->status_text = "OK";
        resp->headers["Content-Type"] = "application/json";
        resp->headers["X-Ossfs2-P2P-Size"] = std::to_string(it->second.size);
        resp->headers["X-Ossfs2-P2P-ETag"] = it->second.version;
        resp->body = "{\"size\":" + std::to_string(it->second.size) +
                     ",\"version\":\"" + it->second.version + "\"}";
        return;
      }
      stat_cache_.erase(it);
    }
  }

  stat_misses_.fetch_add(1, std::memory_order_relaxed);
  uint64_t sz = 0;
  std::string ver;
  int rc = pipeline_ ? pipeline_->stat_file(scope, path, &sz, &ver) : -ENOENT;
  if (rc != 0) {
    resp->status = 404;
    resp->status_text = "Not Found";
    return;
  }

  if (opts_.stat_cache_ttl_sec > 0) {
    std::lock_guard<std::mutex> lk(stat_mu_);
    if (stat_cache_.size() >= opts_.stat_cache_max_entries &&
        !stat_cache_.empty()) {
      stat_cache_.erase(stat_cache_.begin());
    }
    stat_cache_[skey] =
        StatEntry{sz, ver, now_us + opts_.stat_cache_ttl_sec * 1000000ULL};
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
    if (!ver.empty()) {
      tree_mgr_.invalidate_file_key(
          TierCacheKey::make_file_key(scope, path, ver));
    }
    if (pipeline_) pipeline_->invalidate_file(scope, path, ver);
    if (opts_.enable_invalidation_fanout) {
      std::lock_guard<std::mutex> lk(fanout_mu_);
      if (!fanout_stopping_) {
        if (fanout_queue_.size() >= 4096) fanout_queue_.pop_front();
        fanout_queue_.push_back(FanoutInvalItem{
            scope, path, ver, req.header("x-ossfs2-p2p-client")});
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
  if (!agent.empty()) tree_mgr_.record_heartbeat(agent);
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

void P2pRootServer::handle_metrics(const P2pHttpRequest & /*req*/,
                                   P2pHttpResponse *resp) {
  resp->status = 200;
  resp->status_text = "OK";
  resp->headers["Content-Type"] = "text/plain; version=0.0.4; charset=utf-8";
  std::string out;
  if (pipeline_) {
    pipeline_->append_prometheus_metrics(out, "ossfs2_p2p_root");
  }
  out += "ossfs2_p2p_root_served_blocks_total " +
         std::to_string(served_block_requests()) + "\n";
  out += "ossfs2_p2p_root_sendfile_hits_total " +
         std::to_string(sendfile_hits()) + "\n";
  out += "ossfs2_p2p_root_pruned_agents_total " +
         std::to_string(pruned_agents()) + "\n";
  out += "ossfs2_p2p_root_redirected_requests_total " +
         std::to_string(redirected_requests()) + "\n";
  out += "ossfs2_p2p_root_stat_hits_total " + std::to_string(stat_hits()) +
         "\n";
  out += "ossfs2_p2p_root_stat_misses_total " + std::to_string(stat_misses()) +
         "\n";
  out += "ossfs2_p2p_root_active_trees " +
         std::to_string(tree_mgr_.active_tree_count()) + "\n";
  out += "ossfs2_p2p_root_active_agents " +
         std::to_string(tree_mgr_.active_agent_count()) + "\n";
  out += "ossfs2_p2p_root_tree_heals_total " +
         std::to_string(tree_mgr_.total_heals()) + "\n";
  out += "ossfs2_p2p_root_batch_requests_total " +
         std::to_string(batch_requests()) + "\n";
  out += "ossfs2_p2p_root_compressed_blocks_total " +
         std::to_string(compressed_blocks()) + "\n";
  out += "ossfs2_p2p_root_compressed_bytes_saved_total " +
         std::to_string(compressed_bytes_saved()) + "\n";
  out += "ossfs2_p2p_root_invalidation_fanouts_sent_total " +
         std::to_string(invalidation_fanouts_sent()) + "\n";
  out += "ossfs2_p2p_root_rdma_zerocopy_hits_total " +
         std::to_string(rdma_zerocopy_hits()) + "\n";
  out += "ossfs2_p2p_root_auth_rejected_total " +
         std::to_string(auth_rejected()) + "\n";
  out += "ossfs2_p2p_root_auth_replay_rejected_total " +
         std::to_string(auth_replay_rejected()) + "\n";
  out += "ossfs2_p2p_root_tls_enabled " +
         std::string(tls_enabled() ? "1\n" : "0\n");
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
      http_client_(opts_.timeout_ms, 16, opts_.tls),
      rdma_client_(opts_.rdma_dev, opts_.rdma_mr_mb, opts_.rdma_tos,
                   opts_.auth_secret, opts_.timeout_ms, opts_.rdma_qps),
      bypass_(make_root_bypass_cfg(opts_.bypass_slow_ms)) {
  if (opts_.root_addrs.empty() && !opts_.root_discovery_dns.empty()) {
    auto resolved = resolve_p2p_roots_from_dns(opts_.root_discovery_dns);
    if (!resolved.empty()) selector_.set_roots(std::move(resolved));
  }
}

ssize_t RootFsClientTier::read_block(const TierCacheKey &key,
                                     uint64_t offset_in_block, void *dst,
                                     size_t len, TierReadContext *ctx) {
  if (!dst) return -EINVAL;
  if (len == 0) return 0;
  if (ctx && ctx->bypass_root) return -ENOENT;

  const std::string fkey = key.file_key();
  if (bypass_.should_bypass(fkey)) {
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
    if (bl.count(root) > 0) continue;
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
        bypass_.record(/*ok=*/true, elapsed_us);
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

    P2pHttpResponse resp;
    int rc = http_client_.send_request(root, "GET", uri, hdrs, {}, &resp);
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
            blacklist_.add(root);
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
      bypass_.record(/*ok=*/true, elapsed_us);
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
    blacklist_.add(root);
  }

  const uint64_t elapsed_us = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - t0)
          .count());
  bypass_.record(/*ok=*/false, elapsed_us);
  misses_.fetch_add(1, std::memory_order_relaxed);
  return -ENOENT;
}

ssize_t RootFsClientTier::read_blocks_batch(
    const TierCacheKey &base_key, uint64_t start_block, size_t count,
    std::vector<std::string> *blocks_out, TierReadContext *ctx) {
  if (!blocks_out || count == 0) return 0;
  if (ctx && ctx->bypass_root) return -ENOENT;
  const size_t clamped = std::min<size_t>(count, 16);
  const std::string fkey = base_key.file_key();
  if (bypass_.should_bypass(fkey)) return -ENOENT;

  auto bl_vec = blacklist_.active_list();
  std::unordered_set<std::string> bl(bl_vec.begin(), bl_vec.end());
  auto ranked = selector_.rank_roots(fkey, base_key.path);
  if (ranked.empty()) return -ENOENT;

  const std::string uri =
      build_blocks_batch_uri(base_key, start_block, clamped);
  auto t0 = std::chrono::steady_clock::now();

  for (const auto &root : ranked) {
    if (bl.count(root) > 0) continue;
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
        blacklist_.add(root);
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
    bypass_.record(/*ok=*/ok_blocks > 0, elapsed_us);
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
  std::string root = selector_.select_root(rk, bl, path);
  if (root.empty()) return -ENOENT;

  std::string uri = "/p2p/v1/stat?scope=" + url_encode(scope) +
                    "&path=" + url_encode(path);
  std::vector<std::pair<std::string, std::string>> hdrs;
  sign_p2p_request(opts_.auth_secret, "GET", uri, &hdrs);
  P2pHttpResponse resp;
  int rc = http_client_.send_request(root, "GET", uri, hdrs, {}, &resp);
  if (rc != 0 || resp.status != 200) return -ENOENT;

  uint64_t sz = 0;
  if (!parse_u64_strict(resp.header("x-ossfs2-p2p-size"), &sz)) return -ENOENT;
  if (size_out) *size_out = sz;
  if (version_out) *version_out = resp.header("x-ossfs2-p2p-etag");
  return 0;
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
  std::vector<std::pair<std::string, std::string>> hdrs;
  sign_p2p_request(opts_.auth_secret, "POST", uri, &hdrs);
  P2pHttpResponse resp;
  (void)http_client_.send_request(ranked.front(), "POST", uri, hdrs, {}, &resp,
                                  150);
}

TierStatsSnapshot RootFsClientTier::stats() const {
  TierStatsSnapshot snap;
  snap.kind = CacheTierKind::kRootFs;
  snap.name = name();
  snap.healthy = is_healthy();
  snap.bypassed =
      (bypass_.state() != clouddrive::SlidingCacheBypass::State::kNone);
  snap.hits = hits_.load(std::memory_order_relaxed);
  snap.misses = misses_.load(std::memory_order_relaxed);
  snap.errors = errors_.load(std::memory_order_relaxed);
  snap.bypass_skips = bypass_.skips();
  snap.bytes_read = bytes_read_.load(std::memory_order_relaxed);
  snap.crc_errors = crc_errors_.load(std::memory_order_relaxed);
  return snap;
}

}  // namespace tiered_cache
}  // namespace OssFileSystem

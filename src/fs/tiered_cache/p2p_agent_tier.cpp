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

#include "p2p_agent_tier.h"

#include <errno.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <unordered_set>

#include "local_ssd_tier.h"
#include "shm_file_cache.h"

namespace OssFileSystem {
namespace tiered_cache {

namespace {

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

P2pTlsOptions make_client_tls_opts(const P2pTlsOptions &in) {
  P2pTlsOptions out = in;
  out.require_client_cert = false;
  return out;
}

clouddrive::SlidingCacheBypass::Config make_agent_bypass_cfg(uint64_t slow_ms) {
  clouddrive::SlidingCacheBypass::Config cfg;
  cfg.slow_threshold_us = (slow_ms > 0 ? slow_ms : 150) * 1000ULL;
  return cfg;
}

}  // namespace

P2pAgentTier::P2pAgentTier(Options opts)
    : opts_(std::move(opts)),
      auth_verifier_(opts_.auth_secret, opts_.auth_require_hmac),
      selector_(opts_.root_addrs),
      blacklist_(opts_.blacklist_ttl_sec),
      tracer_(opts_.tracer_ttl_sec),
      http_client_(opts_.timeout_ms, 16, make_client_tls_opts(opts_.tls)),
      rdma_client_(opts_.rdma_dev, opts_.rdma_mr_mb, opts_.rdma_tos,
                   opts_.auth_secret, opts_.timeout_ms, opts_.rdma_qps),
      bypass_(make_agent_bypass_cfg(opts_.bypass_slow_ms)) {
  if (!opts_.root_discovery_dns.empty() && opts_.root_addrs.empty()) {
    (void)refresh_roots_from_dns();
  }
  if (opts_.heartbeat_interval_sec > 0 || opts_.async_root_invalidate ||
      !opts_.root_discovery_dns.empty()) {
    start_bg_control();
  }
}

P2pAgentTier::~P2pAgentTier() {
  stop_bg_control();
  stop_server();
  rdma_client_.close_all();
  http_client_.close_all();
}

void P2pAgentTier::bind_serving_pipeline(
    std::weak_ptr<TieredCachePipeline> pipeline) {
  std::lock_guard<std::mutex> lk(pipe_mu_);
  serving_pipeline_ = std::move(pipeline);
}

int P2pAgentTier::start_server() {
  if (opts_.listen_addr.empty()) return 0;
  if (server_ && server_->running()) return 0;
  server_ = std::make_unique<P2pHttpServer>(
      opts_.listen_addr,
      [this](const P2pHttpRequest &req, P2pHttpResponse *resp) {
        handle_inbound_request(req, resp);
      },
      opts_.server_workers, opts_.tls);
  if (rdma_client_.available()) {
    const std::string dev = rdma_client_.device_name();
    const size_t mr_bytes =
        std::clamp<uint64_t>(opts_.rdma_mr_mb > 0 ? opts_.rdma_mr_mb : 16, 4,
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
          stop_flag, &rdma_served_zerocopy_hits_);
    });
  }
  int rc = server_->start();
  if (rc == 0 && opts_.heartbeat_interval_sec > 0) {
    start_bg_control();
    (void)send_heartbeat_once();
  }
  return rc;
}

void P2pAgentTier::stop_server() {
  if (server_) {
    server_->stop();
    server_.reset();
  }
}

void P2pAgentTier::start_bg_control() {
  std::lock_guard<std::mutex> lk(bg_mu_);
  if (bg_started_) return;
  bg_stopping_ = false;
  bg_started_ = true;
  bg_thread_ = std::thread(&P2pAgentTier::bg_control_loop, this);
}

void P2pAgentTier::stop_bg_control() {
  std::thread th;
  {
    std::lock_guard<std::mutex> lk(bg_mu_);
    if (!bg_started_) return;
    bg_stopping_ = true;
    th = std::move(bg_thread_);
    bg_started_ = false;
  }
  bg_cv_.notify_all();
  if (th.joinable()) th.join();
}

size_t P2pAgentTier::send_heartbeat_once() {
  const std::string self_addr = advertise_addr();
  if (self_addr.empty()) return 0;
  auto roots = selector_.roots();
  size_t sent = 0;
  for (const auto &r : roots) {
    std::vector<std::pair<std::string, std::string>> hdrs;
    hdrs.emplace_back("X-Ossfs2-P2P-Client", self_addr);
    sign_p2p_request(opts_.auth_secret, "POST", "/p2p/v1/heartbeat", &hdrs);
    P2pHttpResponse resp;
    if (http_client_.send_request(r, "POST", "/p2p/v1/heartbeat", hdrs, {},
                                  &resp, 200) == 0 &&
        resp.status == 200) {
      ++sent;
      heartbeats_sent_.fetch_add(1, std::memory_order_relaxed);
    }
  }
  return sent;
}

size_t P2pAgentTier::refresh_roots_from_dns() {
  if (opts_.root_discovery_dns.empty()) return 0;
  DnsResolverFn resolver;
  {
    std::lock_guard<std::mutex> lk(dns_mu_);
    resolver = test_dns_resolver_;
  }
  std::vector<std::string> resolved =
      resolver ? resolver(opts_.root_discovery_dns)
               : resolve_p2p_roots_from_dns(opts_.root_discovery_dns);
  if (resolved.empty()) return 0;
  auto cur = selector_.roots();
  if (resolved != cur) {
    selector_.set_roots(resolved);
    // Keep sibling RootFsClientTier synchronized if bound to pipeline.
    std::shared_ptr<TieredCachePipeline> pipe;
    {
      std::lock_guard<std::mutex> lk(pipe_mu_);
      pipe = serving_pipeline_.lock();
    }
    if (pipe) {
      (void)pipe->update_p2p_roots(resolved);
    }
  }
  dns_refreshes_.fetch_add(1, std::memory_order_relaxed);
  return resolved.size();
}

void P2pAgentTier::enqueue_async_root_invalidate(std::string_view scope,
                                                 std::string_view path,
                                                 std::string_view version) {
  if (selector_.roots().empty() || path.empty()) return;
  bool need_start = false;
  {
    std::lock_guard<std::mutex> lk(bg_mu_);
    if (bg_stopping_) return;
    if (inval_queue_.size() >= 4096) inval_queue_.pop_front();
    inval_queue_.push_back(
        AsyncInvalItem{std::string(scope), std::string(path),
                       std::string(version)});
    if (!bg_started_) {
      bg_started_ = true;
      bg_thread_ = std::thread(&P2pAgentTier::bg_control_loop, this);
      need_start = true;
    }
  }
  (void)need_start;
  bg_cv_.notify_one();
}

void P2pAgentTier::bg_control_loop() {
  auto last_hb = std::chrono::steady_clock::now();
  auto last_dns = last_hb;
  while (true) {
    std::deque<AsyncInvalItem> batch;
    bool stopping = false;
    {
      std::unique_lock<std::mutex> lk(bg_mu_);
      const uint32_t wait_ms =
          opts_.heartbeat_interval_sec > 0
              ? std::min<uint32_t>(opts_.heartbeat_interval_sec * 1000u, 500u)
              : 500u;
      bg_cv_.wait_for(lk, std::chrono::milliseconds(wait_ms), [this]() {
        return bg_stopping_ || !inval_queue_.empty();
      });
      stopping = bg_stopping_;
      batch.swap(inval_queue_);
    }

    for (const auto &it : batch) {
      notify_root_invalidate(it.scope, it.path, it.version);
      async_invalidations_sent_.fetch_add(1, std::memory_order_relaxed);
    }
    if (stopping) break;

    if (opts_.heartbeat_interval_sec > 0) {
      auto now = std::chrono::steady_clock::now();
      auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            now - last_hb)
                            .count();
      if (elapsed_ms >=
          static_cast<int64_t>(opts_.heartbeat_interval_sec) * 1000LL) {
        (void)send_heartbeat_once();
        last_hb = std::chrono::steady_clock::now();
      }
    }
    if (!opts_.root_discovery_dns.empty() &&
        opts_.root_discovery_interval_sec > 0) {
      auto now = std::chrono::steady_clock::now();
      auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            now - last_dns)
                            .count();
      if (elapsed_ms >=
          static_cast<int64_t>(opts_.root_discovery_interval_sec) * 1000LL) {
        (void)refresh_roots_from_dns();
        last_dns = std::chrono::steady_clock::now();
      }
    }
  }
}

std::string P2pAgentTier::advertise_addr() const {
  if (!opts_.advertise_addr.empty()) return opts_.advertise_addr;
  if (server_ && server_->running()) return server_->bound_addr();
  return {};
}

std::string P2pAgentTier::format_blacklist_header(
    const std::vector<std::string> &extra) const {
  std::unordered_set<std::string> merged;
  for (const auto &a : blacklist_.active_list()) merged.insert(a);
  for (const auto &a : extra) {
    if (!a.empty()) merged.insert(a);
  }
  std::string out;
  for (const auto &a : merged) {
    if (!out.empty()) out.push_back(',');
    out.append(a);
  }
  return out;
}

ssize_t P2pAgentTier::read_block(const TierCacheKey &key,
                                 uint64_t offset_in_block, void *dst,
                                 size_t len, TierReadContext *ctx) {
  if (!dst) return -EINVAL;
  if (len == 0) return 0;
  if (ctx && ctx->bypass_p2p) return -ENOENT;

  const uint32_t ttl = ctx ? ctx->ttl : opts_.default_ttl;
  if (ttl == 0) {
    loop_detections_.fetch_add(1, std::memory_order_relaxed);
    return -EDEADLK;
  }

  const std::string fkey = key.file_key();
  if (bypass_.should_bypass(fkey)) {
    return -ENOENT;
  }

  const std::string self_addr = advertise_addr();
  const std::string uri = build_block_uri(key, offset_in_block, len);

  std::unordered_set<std::string> visited_req;
  if (!self_addr.empty()) visited_req.insert(self_addr);

  // Merge caller-supplied blacklist into local lookup filter.
  std::unordered_set<std::string> req_bl;
  for (const auto &a : blacklist_.active_list()) req_bl.insert(a);
  if (ctx) {
    for (const auto &a : ctx->blacklist) {
      if (!a.empty()) req_bl.insert(a);
    }
  }

  // Pick initial upstream: ConnectionTracer cached parent first, else HRW Root.
  std::string target;
  bool target_from_tracer = false;
  if (tracer_.get(fkey, &target)) {
    if (target.empty() || target == self_addr || req_bl.count(target) > 0) {
      tracer_.erase(fkey);
      target.clear();
    } else {
      target_from_tracer = true;
    }
  }
  if (target.empty()) {
    target = selector_.select_root(fkey, req_bl, key.path);
  }
  if (target.empty()) {
    misses_.fetch_add(1, std::memory_order_relaxed);
    return -ENOENT;
  }

  auto t0 = std::chrono::steady_clock::now();
  uint32_t redirects_done = 0;
  uint32_t retries_done = 0;
  const uint32_t max_redirects =
      opts_.max_redirects > 0 ? opts_.max_redirects : 8;
  const uint32_t max_retries = opts_.max_retries > 0 ? opts_.max_retries : 2;

  while (true) {
    // Optional RoCEv2 one-sided hardware RDMA_READ fast path when fetching
    // from a known Agent parent in ConnectionTracer (Root redirects still run
    // over HTTP/1.1 first so the P2P tree topology forms dynamically).
    if (target_from_tracer && rdma_client_.available()) {
      uint8_t r_ht = 0, r_role = 0;
      ssize_t rn = rdma_client_.try_read_block(
          target, key, offset_in_block, dst, len, static_cast<uint16_t>(ttl),
          /*direct_mode=*/false, opts_.verify_crc32c, &r_ht, &r_role);
      if (rn >= 0) {
        const uint64_t elapsed_us = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - t0)
                .count());
        bypass_.record(/*ok=*/true, elapsed_us);
        tracer_.set(fkey, target);
        hits_.fetch_add(1, std::memory_order_relaxed);
        bytes_read_.fetch_add(static_cast<uint64_t>(rn),
                              std::memory_order_relaxed);
        if (r_role == 1) {
          root_served_hits_.fetch_add(1, std::memory_order_relaxed);
          if (ctx) ctx->hit_tier = CacheTierKind::kRootFs;
        } else {
          peer_hits_.fetch_add(1, std::memory_order_relaxed);
          if (ctx) ctx->hit_tier = CacheTierKind::kP2pAgent;
        }
        return rn;
      }
      if (rn == -ESTALE || rn == -EDEADLK) return rn;
    }

    std::vector<std::pair<std::string, std::string>> hdrs;
    hdrs.reserve(8);
    if (!self_addr.empty()) {
      hdrs.emplace_back("X-Ossfs2-P2P-Client", self_addr);
    }
    hdrs.emplace_back("X-Ossfs2-P2P-TTL", std::to_string(ttl));
    const char *acc = accept_encoding_for_mode(opts_.wire_compress);
    if (acc && acc[0]) {
      hdrs.emplace_back("X-Ossfs2-P2P-Accept-Encoding", acc);
    }
    std::vector<std::string> bl_vec(req_bl.begin(), req_bl.end());
    std::string bl_hdr = format_blacklist_header(bl_vec);
    if (!bl_hdr.empty()) {
      hdrs.emplace_back("X-Ossfs2-P2P-Blacklist", std::move(bl_hdr));
    }
    sign_p2p_request(opts_.auth_secret, "GET", uri, &hdrs);

    P2pHttpResponse resp;
    int rc = http_client_.send_request(target, "GET", uri, hdrs, {}, &resp);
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
          blacklist_.add(target);
          req_bl.insert(target);
          tracer_.erase(fkey);
          if (++retries_done > max_retries) {
            misses_.fetch_add(1, std::memory_order_relaxed);
            return -ENOENT;
          }
          target = selector_.select_root(fkey, req_bl, key.path);
          if (target.empty()) {
            misses_.fetch_add(1, std::memory_order_relaxed);
            return -ENOENT;
          }
          continue;
        }
        decompressed_blocks_.fetch_add(1, std::memory_order_relaxed);
        payload_ptr = &payload_raw;
      }

      // Optional E2E CRC32C verification on uncompressed raw payload.
      if (opts_.verify_crc32c) {
        std::string crc_hdr = resp.header("x-ossfs2-p2p-crc32c");
        uint32_t expected_crc = 0;
        if (!crc_hdr.empty() && parse_hex_u32(crc_hdr, &expected_crc)) {
          uint32_t actual =
              tiered_crc32c(payload_ptr->data(), payload_ptr->size());
          if (actual != expected_crc) {
            crc_errors_.fetch_add(1, std::memory_order_relaxed);
            blacklist_.add(target);
            req_bl.insert(target);
            tracer_.erase(fkey);
            if (++retries_done > max_retries) {
              misses_.fetch_add(1, std::memory_order_relaxed);
              return -ENOENT;
            }
            target = selector_.select_root(fkey, req_bl, key.path);
            if (target.empty()) {
              misses_.fetch_add(1, std::memory_order_relaxed);
              return -ENOENT;
            }
            continue;
          }
        }
      }

      // ETag verification.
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
      tracer_.set(fkey, target);

      hits_.fetch_add(1, std::memory_order_relaxed);
      bytes_read_.fetch_add(copy_n, std::memory_order_relaxed);

      const std::string role = resp.header("x-ossfs2-p2p-role");
      if (role == "root") {
        root_served_hits_.fetch_add(1, std::memory_order_relaxed);
        if (ctx) ctx->hit_tier = CacheTierKind::kRootFs;
      } else {
        peer_hits_.fetch_add(1, std::memory_order_relaxed);
        if (ctx) ctx->hit_tier = CacheTierKind::kP2pAgent;
      }
      if (ctx) {
        if (!resp_etag.empty()) ctx->resolved_version = resp_etag;
        ctx->redirect_hops += redirects_done;
      }
      return static_cast<ssize_t>(copy_n);
    }

    // eic-p2p -EBUSY + redirect2 semantics: switch upstream WITHOUT consuming
    // retry budget!
    if (rc == 0 && (resp.status == 503 || resp.status == 429) &&
        resp.header("x-ossfs2-p2p-status") == "BUSY") {
      std::string redir = resp.header("x-ossfs2-p2p-redirect");
      if (!redir.empty() && redirects_done < max_redirects) {
        if (redir == self_addr || visited_req.count(redir) > 0 ||
            req_bl.count(redir) > 0) {
          // Detected self-redirect or cycle: blacklist & ask Root to heal!
          blacklist_.add(redir);
          req_bl.insert(redir);
          tracer_.erase(fkey);
          if (++retries_done > max_retries) break;
          target = selector_.select_root(fkey, req_bl, key.path);
          if (target.empty()) break;
          continue;
        }
        visited_req.insert(target);
        tracer_.set(fkey, redir);
        target = std::move(redir);
        target_from_tracer = true;
        ++redirects_done;
        redirects_.fetch_add(1, std::memory_order_relaxed);
        continue;
      }
    }

    if (rc == 0 && resp.status == 508) {
      loop_detections_.fetch_add(1, std::memory_order_relaxed);
      tracer_.erase(fkey);
      blacklist_.add(target);
      return -EDEADLK;
    }

    if (rc == 0 && resp.status == 412) {
      return -ESTALE;
    }

    if (rc == 0 && resp.status == 404) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      return -ENOENT;
    }

    // Transport error / timeout / 5xx -> blacklist unhealthy peer/root, clear
    // tracer, and retry against healthy Root with updated blacklist for tree
    // self-healing!
    errors_.fetch_add(1, std::memory_order_relaxed);
    http_client_.drop_peer_connections(target);
    blacklist_.add(target);
    req_bl.insert(target);
    tracer_.erase_upstream(target);

    if (++retries_done > max_retries) break;

    // If the dead node was a peer Agent (from tracer/redirect), fall back to
    // the primary Root first (passing the newly blacklisted peer so Root heals
    // the tree). If the dead node WAS a Root, select the next healthy Root!
    std::string next_target = selector_.select_root(fkey, req_bl, key.path);
    if (next_target.empty() ||
        (!target_from_tracer && next_target == target)) {
      break;
    }
    target = std::move(next_target);
    target_from_tracer = false;
  }

  const uint64_t elapsed_us = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - t0)
          .count());
  bypass_.record(/*ok=*/false, elapsed_us);
  misses_.fetch_add(1, std::memory_order_relaxed);
  return -ENOENT;
}

ssize_t P2pAgentTier::read_blocks_batch(
    const TierCacheKey &base_key, uint64_t start_block, size_t count,
    std::vector<std::string> *blocks_out, TierReadContext *ctx) {
  if (!blocks_out || count == 0) return 0;
  if (ctx && ctx->bypass_p2p) return -ENOENT;
  const uint32_t ttl = ctx ? ctx->ttl : opts_.default_ttl;
  if (ttl == 0) {
    loop_detections_.fetch_add(1, std::memory_order_relaxed);
    return -EDEADLK;
  }
  const size_t clamped = std::min<size_t>(count, 16);
  const std::string fkey = base_key.file_key();
  if (bypass_.should_bypass(fkey)) return -ENOENT;

  const std::string self_addr = advertise_addr();
  const std::string uri =
      build_blocks_batch_uri(base_key, start_block, clamped);
  std::unordered_set<std::string> visited_req;
  if (!self_addr.empty()) visited_req.insert(self_addr);
  std::unordered_set<std::string> req_bl;
  for (const auto &a : blacklist_.active_list()) req_bl.insert(a);
  if (ctx) {
    for (const auto &a : ctx->blacklist) {
      if (!a.empty()) req_bl.insert(a);
    }
  }

  std::string target;
  if (tracer_.get(fkey, &target)) {
    if (target.empty() || target == self_addr || req_bl.count(target) > 0) {
      tracer_.erase(fkey);
      target.clear();
    }
  }
  if (target.empty()) target = selector_.select_root(fkey, req_bl, base_key.path);
  if (target.empty()) return -ENOENT;

  auto t0 = std::chrono::steady_clock::now();
  uint32_t redirects_done = 0;
  uint32_t retries_done = 0;
  const uint32_t max_redirects =
      opts_.max_redirects > 0 ? opts_.max_redirects : 8;
  const uint32_t max_retries = opts_.max_retries > 0 ? opts_.max_retries : 2;

  while (true) {
    std::vector<std::pair<std::string, std::string>> hdrs;
    if (!self_addr.empty()) hdrs.emplace_back("X-Ossfs2-P2P-Client", self_addr);
    hdrs.emplace_back("X-Ossfs2-P2P-TTL", std::to_string(ttl));
    const char *acc = accept_encoding_for_mode(opts_.wire_compress);
    if (acc && acc[0]) hdrs.emplace_back("X-Ossfs2-P2P-Accept-Encoding", acc);
    std::vector<std::string> bl_vec(req_bl.begin(), req_bl.end());
    std::string bl_hdr = format_blacklist_header(bl_vec);
    if (!bl_hdr.empty()) hdrs.emplace_back("X-Ossfs2-P2P-Blacklist", bl_hdr);
    sign_p2p_request(opts_.auth_secret, "GET", uri, &hdrs);

    P2pHttpResponse resp;
    int rc = http_client_.send_request(target, "GET", uri, hdrs, {}, &resp);
    if (rc == 0 && resp.status == 200 &&
        resp.body.size() >= sizeof(P2pBatchRespHdr)) {
      P2pBatchRespHdr rh{};
      std::memcpy(&rh, resp.body.data(), sizeof(rh));
      if (rh.magic == kP2pBatchMagic && rh.count == clamped) {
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
          if (eh.status == 508) return -EDEADLK;
          if (eh.status != 200) continue;
          if (pos + eh.wire_len > resp.body.size()) {
            corrupt = true;
            break;
          }
          std::string raw;
          if (eh.encoding != 0) {
            if (p2p_wire_decompress(wire_compress_code_name(eh.encoding),
                                    resp.body.data() + pos, eh.wire_len,
                                    eh.raw_len, &raw) != 0) {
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
        if (!corrupt) {
          const uint64_t elapsed_us = static_cast<uint64_t>(
              std::chrono::duration_cast<std::chrono::microseconds>(
                  std::chrono::steady_clock::now() - t0)
                  .count());
          bypass_.record(/*ok=*/ok_blocks > 0, elapsed_us);
          tracer_.set(fkey, target);
          if (ok_blocks > 0) {
            hits_.fetch_add(static_cast<uint64_t>(ok_blocks),
                            std::memory_order_relaxed);
            batch_blocks_read_.fetch_add(static_cast<uint64_t>(ok_blocks),
                                         std::memory_order_relaxed);
            const std::string role = resp.header("x-ossfs2-p2p-role");
            if (role == "root") {
              root_served_hits_.fetch_add(static_cast<uint64_t>(ok_blocks),
                                          std::memory_order_relaxed);
              if (ctx) ctx->hit_tier = CacheTierKind::kRootFs;
            } else {
              peer_hits_.fetch_add(static_cast<uint64_t>(ok_blocks),
                                   std::memory_order_relaxed);
              if (ctx) ctx->hit_tier = CacheTierKind::kP2pAgent;
            }
            if (ctx) ctx->redirect_hops += redirects_done;
          }
          return ok_blocks;
        }
      }
    }

    if (rc == 0 && (resp.status == 503 || resp.status == 429) &&
        resp.header("x-ossfs2-p2p-status") == "BUSY") {
      std::string redir = resp.header("x-ossfs2-p2p-redirect");
      if (!redir.empty() && redirects_done < max_redirects &&
          redir != self_addr && visited_req.count(redir) == 0 &&
          req_bl.count(redir) == 0) {
        visited_req.insert(target);
        tracer_.set(fkey, redir);
        target = std::move(redir);
        ++redirects_done;
        redirects_.fetch_add(1, std::memory_order_relaxed);
        continue;
      }
    }
    if (rc == 0 && resp.status == 508) return -EDEADLK;
    if (rc == 0 && resp.status == 412) return -ESTALE;
    if (rc == 0 && resp.status == 404) return -ENOENT;

    errors_.fetch_add(1, std::memory_order_relaxed);
    http_client_.drop_peer_connections(target);
    blacklist_.add(target);
    req_bl.insert(target);
    tracer_.erase_upstream(target);
    if (++retries_done > max_retries) break;
    target = selector_.select_root(fkey, req_bl, base_key.path);
    if (target.empty()) break;
  }
  return -ENOENT;
}

int P2pAgentTier::stat_file(std::string_view scope, std::string_view path,
                            uint64_t *size_out, std::string *version_out,
                            TierReadContext *ctx) {
  if (ctx && ctx->bypass_p2p) return -ENOENT;
  std::string routing_key = std::string(scope) + ":" + std::string(path);
  auto bl_vec = blacklist_.active_list();
  std::unordered_set<std::string> bl(bl_vec.begin(), bl_vec.end());
  std::string root = selector_.select_root(routing_key, bl, path);
  if (root.empty()) return -ENOENT;

  std::string uri = "/p2p/v1/stat?scope=" + url_encode(scope) +
                    "&path=" + url_encode(path);
  std::vector<std::pair<std::string, std::string>> hdrs;
  sign_p2p_request(opts_.auth_secret, "GET", uri, &hdrs);
  P2pHttpResponse resp;
  int rc = http_client_.send_request(root, "GET", uri, hdrs, {}, &resp);
  if (rc != 0 || resp.status != 200) return -ENOENT;

  std::string sz_hdr = resp.header("x-ossfs2-p2p-size");
  std::string ver_hdr = resp.header("x-ossfs2-p2p-etag");
  uint64_t sz = 0;
  if (!parse_u64_strict(sz_hdr, &sz)) return -ENOENT;
  if (size_out) *size_out = sz;
  if (version_out) *version_out = ver_hdr;
  return 0;
}

void P2pAgentTier::notify_root_invalidate(std::string_view scope,
                                          std::string_view path,
                                          std::string_view version) {
  std::string routing_key =
      version.empty() ? (std::string(scope) + ":" + std::string(path))
                      : TierCacheKey::make_file_key(scope, path, version);
  std::unordered_set<std::string> empty_bl;
  auto ranked = selector_.rank_roots(routing_key, path);
  if (ranked.empty()) return;
  std::string uri = "/p2p/v1/invalidate?scope=" + url_encode(scope) +
                    "&path=" + url_encode(path);
  if (!version.empty()) uri += "&ver=" + url_encode(version);
  std::vector<std::pair<std::string, std::string>> hdrs;
  const std::string self_addr = advertise_addr();
  if (!self_addr.empty()) hdrs.emplace_back("X-Ossfs2-P2P-Client", self_addr);
  sign_p2p_request(opts_.auth_secret, "POST", uri, &hdrs);
  P2pHttpResponse resp;
  (void)http_client_.send_request(ranked.front(), "POST", uri, hdrs, {}, &resp,
                                  150);
}

void P2pAgentTier::invalidate_file(std::string_view scope,
                                   std::string_view path,
                                   std::string_view version) {
  if (!version.empty()) {
    tracer_.erase(TierCacheKey::make_file_key(scope, path, version));
  } else {
    tracer_.clear();
  }
  if (opts_.async_root_invalidate) {
    enqueue_async_root_invalidate(scope, path, version);
  }
}

void P2pAgentTier::clear() {
  tracer_.clear();
  blacklist_.clear();
}

// ==================== Inbound Peer Server Handlers ====================

void P2pAgentTier::handle_inbound_request(const P2pHttpRequest &req,
                                          P2pHttpResponse *resp) {
  if (!auth_verifier_.verify(req)) {
    resp->status = 403;
    resp->status_text = "Forbidden";
    return;
  }
  if (req.method == "GET" && req.path == "/p2p/v1/block") {
    handle_inbound_block(req, resp);
    return;
  }
  if (req.method == "GET" && req.path == "/p2p/v1/blocks") {
    handle_inbound_blocks_batch(req, resp);
    return;
  }
  if (req.method == "POST" && req.path == "/p2p/v1/invalidate") {
    handle_inbound_invalidate(req, resp);
    return;
  }
  if (req.method == "POST" &&
      (req.path == "/p2p/v1/admin/shm-resize" ||
       req.path == "/p2p/v1/admin/shm-rebalance")) {
    handle_inbound_admin_shm(req, resp);
    return;
  }
  if (req.method == "GET" && req.path == "/p2p/v1/health") {
    handle_inbound_health(req, resp);
    return;
  }
  if (req.method == "GET" && req.path == "/p2p/v1/metrics") {
    handle_inbound_metrics(req, resp);
    return;
  }
  resp->status = 404;
  resp->status_text = "Not Found";
}

void P2pAgentTier::handle_inbound_block(const P2pHttpRequest &req,
                                        P2pHttpResponse *resp) {
  resp->headers["X-Ossfs2-P2P-Role"] = "agent";

  // Loop-prevention hop budget check (eic-p2p TTL -> -EDEADLK).
  uint64_t req_ttl = opts_.default_ttl;
  std::string ttl_hdr = req.header("x-ossfs2-p2p-ttl");
  if (!ttl_hdr.empty() && !parse_u64_strict(ttl_hdr, &req_ttl)) {
    resp->status = 400;
    resp->status_text = "Bad Request";
    return;
  }
  if (req_ttl == 0) {
    loop_detections_.fetch_add(1, std::memory_order_relaxed);
    resp->status = 508;
    resp->status_text = "Loop Detected";
    return;
  }

  // Enforce downstream concurrency cap so saturated Agents shed load cleanly.
  uint32_t cur = active_inbound_.fetch_add(1, std::memory_order_acq_rel) + 1;
  struct Guard {
    std::atomic<uint32_t> *c;
    ~Guard() { c->fetch_sub(1, std::memory_order_acq_rel); }
  } guard{&active_inbound_};
  if (cur > opts_.max_downstream_children) {
    resp->status = 503;
    resp->status_text = "Service Unavailable";
    resp->headers["X-Ossfs2-P2P-Status"] = "BUSY";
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

  std::shared_ptr<TieredCachePipeline> pipe;
  {
    std::lock_guard<std::mutex> lk(pipe_mu_);
    pipe = serving_pipeline_.lock();
  }
  if (!pipe) {
    resp->status = 503;
    resp->status_text = "Service Unavailable";
    return;
  }

  TierCacheKey key;
  key.scope = q["scope"];
  key.path = q["path"];
  key.version = q["ver"];
  key.file_size = fsize;
  key.block_size = bs;
  key.block_index = blk;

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
        compressed_blocks_served_.fetch_add(1, std::memory_order_relaxed);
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

  // Zero-copy SHM fast path: when the requested block is already hot in
  // this Agent's L1 ShmFileCache, pin directly in SHM and reuse the stored
  // full-block CRC32C on aligned block reads without re-hashing!
  if (auto shm = std::dynamic_pointer_cast<ShmFileCache>(
          pipe->find_tier(CacheTierKind::kLocalShmMem))) {
    ShmFileCache::ShmPinGuard pin;
    if (shm->pin_block(key, &pin) == 0 && pin.valid() && off < pin.size()) {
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
      served_requests_.fetch_add(1, std::memory_order_relaxed);
      served_bytes_.fetch_add(avail, std::memory_order_relaxed);
      return;
    }
  }

  // Zero-copy L2 Local SSD ::sendfile() fast path (preserved in kOff & kAuto
  // modes for zero-copy kernel splice; bypassed only when explicit wire
  // compression kLz4/kZstd is forced and client accepts it).
  if (accept_enc.empty() ||
      (opts_.wire_compress != P2pWireCompress::kLz4 &&
       opts_.wire_compress != P2pWireCompress::kZstd)) {
    if (auto ssd = std::dynamic_pointer_cast<LocalSsdTier>(
            pipe->find_tier(CacheTierKind::kLocalSsdFile))) {
      int sf_fd = -1;
      off_t sf_off = 0;
      const uint64_t abs_off = key.block_index * key.block_size + off;
      ssize_t sf_n = ssd->open_cached_range_fd(
          key, abs_off, static_cast<size_t>(len), &sf_fd, &sf_off);
      if (sf_n > 0 && sf_fd >= 0) {
        resp->status = 200;
        resp->status_text = "OK";
        resp->headers["Content-Type"] = "application/octet-stream";
        resp->headers["X-Ossfs2-P2P-ZeroCopy"] = "sendfile";
        resp->headers["X-Ossfs2-P2P-Hit-Tier"] =
            std::to_string(static_cast<int>(CacheTierKind::kLocalSsdFile));
        uint32_t blk_crc = 0, blk_len = 0;
        if (off == 0 && ssd->lookup_cached_block_crc(key, &blk_crc, &blk_len) &&
            static_cast<uint64_t>(sf_n) == blk_len) {
          resp->headers["X-Ossfs2-P2P-CRC32C"] = hex_u32(blk_crc);
        }
        if (!key.version.empty()) {
          resp->headers["X-Ossfs2-P2P-ETag"] = key.version;
        }
        resp->sendfile_fd = sf_fd;
        resp->sendfile_off = sf_off;
        resp->sendfile_len = static_cast<size_t>(sf_n);
        served_requests_.fetch_add(1, std::memory_order_relaxed);
        served_bytes_.fetch_add(static_cast<uint64_t>(sf_n),
                                std::memory_order_relaxed);
        sendfile_hits_.fetch_add(1, std::memory_order_relaxed);
        return;
      }
      if (sf_fd >= 0) ::close(sf_fd);
    }
  }

  // Serve directly through this Agent's full TieredCachePipeline
  // (L1 Local SHM Mem -> L2 Local SSD -> upstream P2P/Root -> L5 Remote)
  // with strictly decremented TTL (req_ttl - 1)!
  TierReadContext ctx;
  ctx.ttl = static_cast<uint32_t>(req_ttl - 1);
  ctx.blacklist = parse_addr_list(req.header("x-ossfs2-p2p-blacklist"));
  std::string client_addr = req.header("x-ossfs2-p2p-client");
  if (!client_addr.empty()) ctx.blacklist.push_back(client_addr);

  std::string body(static_cast<size_t>(len), '\0');
  ssize_t n = pipe->read_block(key, off, body.data(), body.size(), &ctx);
  if (n == -EDEADLK) {
    resp->status = 508;
    resp->status_text = "Loop Detected";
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
  const size_t raw_len = body.size();
  uint32_t crc = tiered_crc32c(body.data(), raw_len);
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
  finalize_body_with_compress(body.data(), raw_len, &body);

  served_requests_.fetch_add(1, std::memory_order_relaxed);
  served_bytes_.fetch_add(raw_len, std::memory_order_relaxed);
}

void P2pAgentTier::handle_inbound_blocks_batch(const P2pHttpRequest &req,
                                               P2pHttpResponse *resp) {
  resp->headers["X-Ossfs2-P2P-Role"] = "agent";
  uint64_t req_ttl = opts_.default_ttl;
  std::string ttl_hdr = req.header("x-ossfs2-p2p-ttl");
  if (!ttl_hdr.empty() && !parse_u64_strict(ttl_hdr, &req_ttl)) {
    resp->status = 400;
    resp->status_text = "Bad Request";
    return;
  }
  if (req_ttl == 0) {
    loop_detections_.fetch_add(1, std::memory_order_relaxed);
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

  std::shared_ptr<TieredCachePipeline> pipe;
  {
    std::lock_guard<std::mutex> lk(pipe_mu_);
    pipe = serving_pipeline_.lock();
  }
  if (!pipe) {
    resp->status = 503;
    resp->status_text = "Service Unavailable";
    return;
  }

  TierCacheKey base;
  base.scope = q["scope"];
  base.path = q["path"];
  base.version = q["ver"];
  base.file_size = fsize;
  base.block_size = bs;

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
    ctx.ttl = static_cast<uint32_t>(req_ttl - 1);
    ctx.blacklist = parse_addr_list(req.header("x-ossfs2-p2p-blacklist"));
    std::string client_addr = req.header("x-ossfs2-p2p-client");
    if (!client_addr.empty()) ctx.blacklist.push_back(client_addr);
    ssize_t n = pipe->read_block(k, 0, raw_buf.data(), raw_buf.size(), &ctx);
    if (n == -EDEADLK) {
      eh.status = 508;
      out.append(reinterpret_cast<const char *>(&eh), sizeof(eh));
      continue;
    }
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
      compressed_blocks_served_.fetch_add(1, std::memory_order_relaxed);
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
    served_requests_.fetch_add(1, std::memory_order_relaxed);
    served_bytes_.fetch_add(raw_len, std::memory_order_relaxed);
  }

  resp->status = 200;
  resp->status_text = "OK";
  resp->headers["Content-Type"] = "application/x-ossfs2-p2p-blocks";
  if (!base.version.empty()) {
    resp->headers["X-Ossfs2-P2P-ETag"] = base.version;
  }
  resp->body = std::move(out);
}

void P2pAgentTier::handle_inbound_invalidate(const P2pHttpRequest &req,
                                             P2pHttpResponse *resp) {
  auto q = parse_query_string(req.query);
  const std::string &scope = q["scope"];
  const std::string &path = q["path"];
  const std::string &ver = q["ver"];
  if (!path.empty()) {
    if (!ver.empty()) {
      tracer_.erase(TierCacheKey::make_file_key(scope, path, ver));
    } else {
      tracer_.clear();
    }
    // Evict ONLY local cache tiers (Mem + SSD) to avoid echoing back to Root!
    std::shared_ptr<TieredCachePipeline> pipe;
    {
      std::lock_guard<std::mutex> lk(pipe_mu_);
      pipe = serving_pipeline_.lock();
    }
    if (pipe) {
      for (const auto &t : pipe->tiers()) {
        if (!t) continue;
        if (t->kind() == CacheTierKind::kLocalFs ||
            t->kind() == CacheTierKind::kLocalShmMem ||
            t->kind() == CacheTierKind::kLocalSsdFile) {
          t->invalidate_file(scope, path, ver);
        }
      }
    }
    pushed_invalidations_received_.fetch_add(1, std::memory_order_relaxed);
  }
  resp->status = 200;
  resp->status_text = "OK";
  resp->headers["Content-Type"] = "application/json";
  resp->body = "{\"ok\":true}";
}

void P2pAgentTier::handle_inbound_admin_shm(const P2pHttpRequest &req,
                                            P2pHttpResponse *resp) {
  resp->headers["Content-Type"] = "application/json";
  std::shared_ptr<TieredCachePipeline> pipe;
  {
    std::lock_guard<std::mutex> lk(pipe_mu_);
    pipe = serving_pipeline_.lock();
  }
  if (!pipe) {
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
    resp->body = pipe->handle_admin_command("shm-resize", bytes_arg);
    return;
  }
  resp->status = 200;
  resp->status_text = "OK";
  resp->body = pipe->handle_admin_command("shm-rebalance", {});
}

int P2pAgentTier::provide_rdma_block(const TierCacheKey &key,
                                     uint64_t off_in_blk, size_t req_len,
                                     uint16_t ttl, bool /*direct_mode*/,
                                     void *dst_mr, size_t *out_len,
                                     uint32_t *out_crc32c,
                                     uint8_t *out_hit_tier, uint8_t *out_role,
                                     P2pRdmaZeroCopyPin *zc_pin_out) {
  *out_role = 0;  // agent
  if (ttl == 0) {
    loop_detections_.fetch_add(1, std::memory_order_relaxed);
    return 508;
  }
  std::shared_ptr<TieredCachePipeline> pipe;
  {
    std::lock_guard<std::mutex> lk(pipe_mu_);
    pipe = serving_pipeline_.lock();
  }
  if (!pipe) return 503;

  // True zero-copy fast path: pin directly in SHM (works both standalone
  // and wrapped inside LocalFsTier!) and expose Data Segment MR directly!
  if (auto shm = pipe->find_shm_cache()) {
    auto pin = std::make_shared<ShmFileCache::ShmPinGuard>();
    if (shm->pin_block(key, pin.get()) == 0 && pin->valid() &&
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
          shm->find_data_segment_region(src_ptr, &seg_base, &seg_size)) {
        zc_pin_out->pin_holder = std::move(pin);
        zc_pin_out->data_ptr = src_ptr;
        zc_pin_out->mr_base = seg_base;
        zc_pin_out->mr_size = seg_size;
      } else {
        std::memcpy(dst_mr, src_ptr, avail);
      }
      served_requests_.fetch_add(1, std::memory_order_relaxed);
      served_bytes_.fetch_add(avail, std::memory_order_relaxed);
      return 200;
    }
  }

  TierReadContext ctx;
  ctx.ttl = static_cast<uint32_t>(ttl - 1);
  ssize_t n = pipe->read_block(key, off_in_blk, dst_mr, req_len, &ctx);
  if (n == -EDEADLK) return 508;
  if (n == -ESTALE) return 412;
  if (n < 0) return 404;
  *out_len = static_cast<size_t>(n);
  *out_crc32c = tiered_crc32c(dst_mr, static_cast<size_t>(n));
  *out_hit_tier = static_cast<uint8_t>(ctx.hit_tier);
  served_requests_.fetch_add(1, std::memory_order_relaxed);
  served_bytes_.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
  return 200;
}

void P2pAgentTier::handle_inbound_health(const P2pHttpRequest & /*req*/,
                                         P2pHttpResponse *resp) {
  resp->status = 200;
  resp->status_text = "OK";
  resp->headers["Content-Type"] = "application/json";
  std::ostringstream os;
  os << "{\"role\":\"agent\",\"addr\":\"" << advertise_addr()
     << "\",\"served_requests\":" << served_requests()
     << ",\"served_bytes\":" << served_bytes()
     << ",\"sendfile_hits\":" << sendfile_hits()
     << ",\"rdma_enabled\":" << (rdma_enabled() ? "true" : "false")
     << ",\"rdma_qps\":" << rdma_qps()
     << ",\"rdma_hits\":" << rdma_hits()
     << ",\"rdma_zerocopy_hits\":" << rdma_zerocopy_hits()
     << ",\"rdma_served_zerocopy_hits\":" << rdma_served_zerocopy_hits()
     << ",\"tls_enabled\":" << (tls_enabled() ? "true" : "false")
     << ",\"wire_compress\":\"" << p2p_wire_compress_name(opts_.wire_compress)
     << "\",\"batch_blocks_read\":" << batch_blocks_read()
     << ",\"compressed_blocks_served\":" << compressed_blocks_served()
     << ",\"compressed_bytes_saved\":" << compressed_bytes_saved()
     << ",\"decompressed_blocks\":" << decompressed_blocks()
     << ",\"pushed_invalidations_received\":" << pushed_invalidations_received()
     << ",\"dns_refreshes\":" << dns_refreshes()
     << ",\"auth_rejected\":" << auth_rejected()
     << ",\"heartbeats_sent\":" << heartbeats_sent()
     << ",\"async_invalidations_sent\":" << async_invalidations_sent()
     << ",\"peer_hits\":" << peer_hits()
     << ",\"root_served_hits\":" << root_served_hits()
     << ",\"redirects\":" << redirects_.load(std::memory_order_relaxed) << "}";
  resp->body = os.str();
}

void P2pAgentTier::handle_inbound_metrics(const P2pHttpRequest & /*req*/,
                                          P2pHttpResponse *resp) {
  resp->status = 200;
  resp->status_text = "OK";
  resp->headers["Content-Type"] = "text/plain; version=0.0.4; charset=utf-8";
  std::string out;
  std::shared_ptr<TieredCachePipeline> pipe;
  {
    std::lock_guard<std::mutex> lk(pipe_mu_);
    pipe = serving_pipeline_.lock();
  }
  if (pipe) {
    pipe->append_prometheus_metrics(out, "ossfs2_p2p_agent");
  }
  out += "ossfs2_p2p_agent_served_requests_total " +
         std::to_string(served_requests()) + "\n";
  out += "ossfs2_p2p_agent_served_bytes_total " +
         std::to_string(served_bytes()) + "\n";
  out += "ossfs2_p2p_agent_sendfile_hits_total " +
         std::to_string(sendfile_hits()) + "\n";
  out += "ossfs2_p2p_agent_rdma_hits_total " + std::to_string(rdma_hits()) +
         "\n";
  out += "ossfs2_p2p_agent_rdma_zerocopy_hits_total " +
         std::to_string(rdma_zerocopy_hits()) + "\n";
  out += "ossfs2_p2p_agent_rdma_served_zerocopy_hits_total " +
         std::to_string(rdma_served_zerocopy_hits()) + "\n";
  out += "ossfs2_p2p_agent_heartbeats_sent_total " +
         std::to_string(heartbeats_sent()) + "\n";
  out += "ossfs2_p2p_agent_async_invalidations_sent_total " +
         std::to_string(async_invalidations_sent()) + "\n";
  out += "ossfs2_p2p_agent_peer_hits_total " + std::to_string(peer_hits()) +
         "\n";
  out += "ossfs2_p2p_agent_root_served_hits_total " +
         std::to_string(root_served_hits()) + "\n";
  out += "ossfs2_p2p_agent_loop_detections_total " +
         std::to_string(loop_detections()) + "\n";
  out += "ossfs2_p2p_agent_batch_blocks_read_total " +
         std::to_string(batch_blocks_read()) + "\n";
  out += "ossfs2_p2p_agent_compressed_blocks_served_total " +
         std::to_string(compressed_blocks_served()) + "\n";
  out += "ossfs2_p2p_agent_compressed_bytes_saved_total " +
         std::to_string(compressed_bytes_saved()) + "\n";
  out += "ossfs2_p2p_agent_decompressed_blocks_total " +
         std::to_string(decompressed_blocks()) + "\n";
  out += "ossfs2_p2p_agent_pushed_invalidations_received_total " +
         std::to_string(pushed_invalidations_received()) + "\n";
  out += "ossfs2_p2p_agent_dns_refreshes_total " +
         std::to_string(dns_refreshes()) + "\n";
  out += "ossfs2_p2p_agent_auth_rejected_total " +
         std::to_string(auth_rejected()) + "\n";
  resp->body = std::move(out);
}

TierStatsSnapshot P2pAgentTier::stats() const {
  TierStatsSnapshot snap;
  snap.kind = CacheTierKind::kP2pAgent;
  snap.name = name();
  snap.healthy = is_healthy();
  snap.bypassed =
      (bypass_.state() != clouddrive::SlidingCacheBypass::State::kNone);
  snap.entries = tracer_.size();
  snap.hits = hits_.load(std::memory_order_relaxed);
  snap.misses = misses_.load(std::memory_order_relaxed);
  snap.errors = errors_.load(std::memory_order_relaxed);
  snap.bypass_skips = bypass_.skips();
  snap.bytes_read = bytes_read_.load(std::memory_order_relaxed);
  snap.crc_errors = crc_errors_.load(std::memory_order_relaxed);
  snap.redirects = redirects_.load(std::memory_order_relaxed);
  return snap;
}

}  // namespace tiered_cache
}  // namespace OssFileSystem

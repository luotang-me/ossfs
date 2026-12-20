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
#include <netinet/in.h>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "cd_cache_bypass.h"
#include "cd_read_cache.h"
#include "common/rdma_rc_transport.h"

namespace OssFileSystem {
namespace clouddrive {

// Parses comma/whitespace-separated "host:port" peer list.
std::vector<std::string> parse_peer_addrs_csv(std::string_view csv);

// Multi-node LAN Peer Cache Cluster (P1-5):
//   - Rendezvous (HRW) consistent hashing over peer_addrs using CityHash64 so
//     multiple GPU/compute nodes share a single distributed block cache pool
//     without redundant cloud downloads.
//   - Embedded lightweight HTTP/1.1 peer server serving locally cached blocks
//     from SparseReadCache via zero-copy ::sendfile() (or transparent read_to_iov
//     fallback for LZ4-compressed blocks).
//   - Fast LAN client with bounded timeout (default 150ms) and 10s per-peer
//     circuit breaker that transparently falls back to cloud origin on miss or
//     failure.
class PeerCacheCluster {
 public:
  PeerCacheCluster(std::shared_ptr<SparseReadCache> read_cache,
                   std::string listen_addr, std::vector<std::string> peers,
                   uint64_t timeout_ms = 150, std::string auth_secret = {},
                   uint64_t bypass_slow_ms = 80, std::string rdma_dev = {},
                   uint64_t rdma_mr_mb = 64, uint32_t rdma_qps = 4,
                   uint32_t rdma_tos = 0);
  ~PeerCacheCluster();

  PeerCacheCluster(const PeerCacheCluster &) = delete;
  PeerCacheCluster &operator=(const PeerCacheCluster &) = delete;

  int start();
  void stop();

  bool running() const {
    return running_.load(std::memory_order_acquire);
  }
  std::string bound_addr() const {
    std::lock_guard<std::mutex> lk(mu_);
    return bound_addr_;
  }

  // Selects the Rendezvous (CityHash64) owner peer for (rc_key, block_idx).
  // Returns empty string when the peer list is empty or the owner is self.
  std::string select_peer(std::string_view rc_key, uint64_t block_idx) const;

  // Attempts to fetch [offset, offset + len) of (rc_key, file_size) from its
  // Rendezvous owner peer over LAN within timeout_ms_. On hit, fills *out and
  // returns true; on miss/timeout/error returns false so caller falls back to
  // cloud origin.
  bool try_fetch_block(const std::string &rc_key, uint64_t file_size,
                       uint64_t offset, uint64_t len, std::string *out);

  uint64_t hits() const {
    return hits_.load(std::memory_order_relaxed);
  }
  uint64_t misses() const {
    return misses_.load(std::memory_order_relaxed);
  }
  uint64_t served_requests() const {
    return served_requests_.load(std::memory_order_relaxed);
  }
  uint64_t served_bytes() const {
    return served_bytes_.load(std::memory_order_relaxed);
  }
  SlidingCacheBypass::State bypass_state() const {
    return bypass_.state();
  }
  uint64_t bypass_skips() const {
    return bypass_.skips();
  }
  uint64_t bypass_transitions() const {
    return bypass_.transitions();
  }
  bool suppress_prefetch() const {
    return bypass_.suppress_prefetch();
  }
  SlidingCacheBypass &bypass_for_test() {
    return bypass_;
  }

  // P12-2: Native RoCEv2 hardware one-sided RDMA_READ telemetry.
  bool rdma_enabled() const { return rdma_enabled_; }
  const std::string &rdma_device() const { return rdma_dev_; }
  uint32_t rdma_qp_count() const { return rdma_qps_; }
  uint32_t rdma_tos() const { return rdma_tos_; }
  uint64_t rdma_hits() const {
    return rdma_hits_.load(std::memory_order_relaxed);
  }
  uint64_t rdma_bytes() const {
    return rdma_bytes_.load(std::memory_order_relaxed);
  }
  uint64_t rdma_fallbacks() const {
    return rdma_fallbacks_.load(std::memory_order_relaxed);
  }
  uint64_t rdma_served_requests() const {
    return rdma_served_requests_.load(std::memory_order_relaxed);
  }
  uint64_t rdma_served_bytes() const {
    return rdma_served_bytes_.load(std::memory_order_relaxed);
  }

 private:
  struct RdmaClientSession {
    std::mutex mu;
    int ctrl_fd = -1;
    rdma::RdmaRcEndpoint ep;
    bool ready = false;
    ~RdmaClientSession();
  };

  void accept_loop();
  void handle_connection(int client_fd);
  void run_rdma_server_session(int client_fd);
  bool try_fetch_block_rdma(const std::string &peer, const std::string &rc_key,
                            uint64_t file_size, uint64_t offset, uint64_t len,
                            std::string *out, bool *confirmed_miss);
  std::shared_ptr<RdmaClientSession> get_or_connect_rdma_session(
      const std::string &peer, size_t *slot_out);
  void invalidate_rdma_session(const std::string &peer, size_t slot,
                               const std::shared_ptr<RdmaClientSession> &bad);
  bool is_rdma_cooled_down(const std::string &peer) const;
  void mark_rdma_failed(const std::string &peer);
  bool is_peer_cooled_down(const std::string &peer) const;
  void mark_peer_failed(const std::string &peer);
  bool resolve_ipv4_cached(const std::string &host, struct in_addr *out) const;
  void tcp_worker_loop();

  std::shared_ptr<SparseReadCache> read_cache_;
  std::string listen_addr_;
  std::vector<std::string> peers_;
  uint64_t timeout_ms_;
  std::string auth_secret_;
  std::string rdma_dev_;
  size_t rdma_mr_bytes_ = 64ULL * 1024 * 1024;
  uint32_t rdma_qps_ = 4;
  uint32_t rdma_tos_ = 0;
  bool rdma_enabled_ = false;
  std::atomic<uint64_t> rdma_rr_{0};

  mutable std::mutex mu_;
  std::string bound_addr_;
  uint16_t bound_port_ = 0;
  bool listen_wildcard_ = false;
  std::unordered_set<std::string> local_ipv4_addrs_;
  struct DnsCacheEntry {
    struct in_addr addr {};
    uint64_t expire_us = 0;
  };
  mutable std::unordered_map<std::string, DnsCacheEntry> dns_cache_;
  std::unordered_map<std::string, uint64_t> peer_cooldown_until_us_;
  std::unordered_map<std::string, uint64_t> rdma_cooldown_until_us_;
  std::unordered_map<std::string,
                     std::vector<std::shared_ptr<RdmaClientSession>>>
      rdma_sessions_;
  std::vector<std::thread> rdma_server_threads_;

  std::mutex tcp_q_mu_;
  std::condition_variable tcp_q_cv_;
  std::deque<int> tcp_conn_queue_;
  std::vector<std::thread> tcp_workers_;

  int listen_fd_ = -1;
  int stop_pipe_[2] = {-1, -1};
  std::atomic<bool> stopping_{false};
  std::atomic<bool> running_{false};
  std::thread accept_thread_;

  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> misses_{0};
  std::atomic<uint64_t> served_requests_{0};
  std::atomic<uint64_t> served_bytes_{0};
  std::atomic<uint64_t> rdma_hits_{0};
  std::atomic<uint64_t> rdma_bytes_{0};
  std::atomic<uint64_t> rdma_fallbacks_{0};
  std::atomic<uint64_t> rdma_served_requests_{0};
  std::atomic<uint64_t> rdma_served_bytes_{0};
  SlidingCacheBypass bypass_;
};

}  // namespace clouddrive
}  // namespace OssFileSystem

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
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include "cd_read_cache.h"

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
                   uint64_t timeout_ms = 150, std::string auth_secret = {});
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

 private:
  void accept_loop();
  void handle_connection(int client_fd);
  bool is_peer_cooled_down(const std::string &peer) const;
  void mark_peer_failed(const std::string &peer);

  std::shared_ptr<SparseReadCache> read_cache_;
  std::string listen_addr_;
  std::vector<std::string> peers_;
  uint64_t timeout_ms_;
  std::string auth_secret_;

  mutable std::mutex mu_;
  std::string bound_addr_;
  std::unordered_map<std::string, uint64_t> peer_cooldown_until_us_;

  int listen_fd_ = -1;
  int stop_pipe_[2] = {-1, -1};
  std::atomic<bool> stopping_{false};
  std::atomic<bool> running_{false};
  std::thread accept_thread_;

  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> misses_{0};
  std::atomic<uint64_t> served_requests_{0};
  std::atomic<uint64_t> served_bytes_{0};
};

}  // namespace clouddrive
}  // namespace OssFileSystem

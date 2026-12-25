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

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "cd_cancel_token.h"

namespace OssFileSystem {
namespace clouddrive {

// P30 (P1): Cross-mount SharedCurlPool keyed strictly by
// `(proto, host, port, tls_verify, dns_policy, ca_file_hash, proxy)` so
// distinct hosts sharing an IP or distinct TLS/DNS/proxy policies NEVER share
// TLS session/connection pools, with ConnectionPoolStats telemetry.
struct SharedCurlPoolKey {
  std::string proto;       // "http" or "https"
  std::string host;        // lowercase hostname (SNI identity)
  uint16_t port = 0;
  bool tls_verify = true;
  std::string dns_policy;    // "ipv4", "ipv6", "dual", or custom resolver tag
  std::string ca_file_hash;  // P41-9: Partition pools across custom CA bundles
  std::string proxy;         // P41-9: Partition pools across HTTP/SOCKS proxies

  std::string canonical_key() const;

  static SharedCurlPoolKey from_url(std::string_view url, bool tls_verify,
                                    std::string_view dns_policy = "dual",
                                    std::string_view ca_file_hash = {},
                                    std::string_view proxy = {});
};

struct ConnectionPoolStats {
  static constexpr size_t kWaitLatencyBuckets = 8;
  // Wait-latency histogram upper bounds in microseconds:
  // <=1ms, <=5ms, <=10ms, <=50ms, <=100ms, <=500ms, <=1000ms, +Inf (>1000ms).
  static inline constexpr std::array<uint64_t, kWaitLatencyBuckets - 1>
      kWaitLatencyBoundsUs = {1000ULL,   5000ULL,   10000ULL,  50000ULL,
                              100000ULL, 500000ULL, 1000000ULL};

  uint64_t active_leases = 0;
  uint64_t idle_handles = 0;
  uint64_t reuse_hits = 0;
  uint64_t new_creations = 0;
  uint64_t saturation_events = 0;
  uint64_t wait_events = 0;
  uint64_t wait_total_us = 0;
  size_t partition_count = 0;
  // P46-1 + P49 (P0-A20 / P1-13): Live waiter gauge, timeout/cancel counters,
  // client count, max_connections high-water mark, and wait latency buckets.
  uint64_t waiting_requests = 0;
  uint64_t acquire_timeout_count = 0;
  uint64_t acquire_cancel_count = 0;
  uint64_t acquire_unavailable_count = 0;
  uint64_t client_count = 0;
  uint64_t max_connections = 0;
  uint64_t shared_easy_reuse_hits = 0;
  uint64_t shared_easy_creations = 0;
  std::array<uint64_t, kWaitLatencyBuckets> wait_latency_buckets{};
};

class SharedCurlPool {
 public:
  // P49 (P0-A20, TosFuse types.h:86-87): Default 512 per partition (instead of
  // hardcoded 64) with monotonic high-water-mark growth for high-concurrency
  // intranet / multi-mount deployments.
  static constexpr size_t kDefaultMaxPerPartition = 512;

  static SharedCurlPool &global();

  explicit SharedCurlPool(size_t max_per_partition = kDefaultMaxPerPartition);

  // High-water-mark resize: raises max_per_partition_ to at least `min_cap`
  // (clamped to [1, 65536]) and wakes blocked waiters immediately.
  size_t ensure_min_per_partition(size_t min_cap);
  size_t max_per_partition() const;
  void register_client();
  void unregister_client();

  bool acquire_slot(const SharedCurlPoolKey &key, uint64_t *handle_id_out,
                    bool *reused_out = nullptr,
                    uint64_t wait_us_recorded = 0);

  // P38-5 + P46-1: Blocking partition-aware acquisition with bounded timeout,
  // cooperative CancelToken support, live waiting_requests gauge, timeout /
  // cancel counters, and wait-latency histogram buckets.
  bool acquire_slot_blocking(const SharedCurlPoolKey &key, uint64_t timeout_ms,
                             uint64_t *handle_id_out,
                             bool *reused_out = nullptr,
                             const CancelToken *cancel_token = nullptr,
                             bool *cancelled_out = nullptr,
                             uint64_t *waited_us_out = nullptr);

  void release_slot(const SharedCurlPoolKey &key, uint64_t handle_id,
                    bool keep_reusable = true);

  // P53 (P1-13) + P58 (N-P1-02): Real process-wide cross-mount CURL* easy and
  // CURLM* multi-handle sharing pools partitioned by canonical key, eliminating
  // per-mount TLS/TCP/H2 handshake storms and tracking unavailable acquisitions.
  void *acquire_shared_easy(const std::string &partition_key,
                            bool *reused_out = nullptr);
  bool release_shared_easy(const std::string &partition_key, void *handle,
                           size_t max_per_part = 64,
                           size_t max_total = 512);
  void drain_shared_easy(void (*cleanup_fn)(void *));
  void *acquire_shared_multi(const std::string &partition_key,
                             bool *reused_out = nullptr);
  bool release_shared_multi(const std::string &partition_key, void *handle,
                            size_t max_per_part = 16,
                            size_t max_total = 64);
  void drain_shared_multi(void (*cleanup_fn)(void *));
  void record_acquire_unavailable();

  uint64_t waiting_requests() const {
    return waiting_requests_.load(std::memory_order_relaxed);
  }

  ConnectionPoolStats stats() const;
  void clear_for_test();

 private:
  void record_wait_locked(uint64_t waited_us);

  struct Partition {
    size_t active = 0;
    std::vector<uint64_t> idle_ids;
  };
  size_t max_per_partition_;
  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::unordered_map<std::string, Partition> partitions_;
  uint64_t next_handle_id_ = 1;
  uint64_t active_leases_ = 0;
  uint64_t idle_handles_ = 0;
  uint64_t reuse_hits_ = 0;
  uint64_t new_creations_ = 0;
  uint64_t saturation_events_ = 0;
  uint64_t wait_events_ = 0;
  uint64_t wait_total_us_ = 0;
  uint64_t acquire_timeout_count_ = 0;
  uint64_t acquire_cancel_count_ = 0;
  uint64_t acquire_unavailable_count_ = 0;
  uint64_t shared_easy_reuse_hits_ = 0;
  uint64_t shared_easy_creations_ = 0;
  std::unordered_map<std::string, std::vector<void *>> shared_easy_pools_;
  size_t shared_easy_total_ = 0;
  std::unordered_map<std::string, std::vector<void *>> shared_multi_pools_;
  size_t shared_multi_total_ = 0;
  std::array<uint64_t, ConnectionPoolStats::kWaitLatencyBuckets>
      wait_latency_buckets_{};
  std::atomic<uint64_t> waiting_requests_{0};
  std::atomic<uint64_t> client_count_{0};
};

}  // namespace clouddrive
}  // namespace OssFileSystem

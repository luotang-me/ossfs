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

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

#include "cache_tier.h"
#include "shm_cache_engine.h"

namespace OssFileSystem {
namespace tiered_cache {

// Tier 1 / Local FS Memory Medium: Shared-Memory File Block Cache.
//
// Thin `ICacheTier` facade backed directly by the native SHM cache
// engine (`shm_engine::CacheInstance`), providing the following native capabilities:
//   - CacheInstance -> CacheSubset (per-shard AccessView / EvictView / WAL /
//     TTLReaper) -> Global MemoryAllocator -> MemorySegment -> MemorySlab ->
//     MemoryClass (16 power-of-2 classes 128B..4MiB + >4MiB Chained values) ->
//     MemoryPage
//   - Key/Value separated SHM storage with Key<->Value cross-pointers
//   - Reentrant LIFO SHM UndoJournal (WAL) + crash-safe Put/Evict ordering
//   - Hot-restart UpgradeManager flock handoff + ms-scale attach + lazy slab
//     bitmap reload + async PageScanner + chunked async mlock
//   - Dual-mode TTL (absolute + sliding idle + SetTTL/GetTTL + time-budgeted
//     TTLReaper) + per-scope NamespacePolicy quota isolation + Expand/Shrink
//     + DemandFirst MemoryClassRebalancer + SHM Ops JSON introspection.
class ShmFileCache : public ICacheTier {
 public:
  using BackendKind = shm_engine::BackendKind;
  using EvictPolicy = shm_engine::EvictPolicy;
  using ScopePolicy = shm_engine::NamespacePolicy;
  using ScanProgress = shm_engine::ScanProgress;

  struct Options {
    BackendKind backend = BackendKind::kPosixShm;
    std::string shm_dir = "/dev/shm/ossfs2_shm";
    std::string instance_name = "default";
    uint64_t max_bytes = 256ULL * 1024 * 1024;
    uint64_t segment_bytes = 64ULL * 1024 * 1024;
    uint64_t slab_bytes = 4ULL * 1024 * 1024;
    uint64_t block_size = 1024ULL * 1024;
    uint32_t num_shards = 8;
    uint32_t buckets_per_shard = 0;
    EvictPolicy evict_policy = EvictPolicy::k2Q;
    bool thick_provision = false;
    bool reattach_if_exists = true;
    bool read_only_attach = false;
    // Optional owner HTTP/UDS address (e.g. "127.0.0.1:19701" or "unix:/run/ossfs2/agent.sock")
    // notified asynchronously on throttled read-only SHM ShortCircuit hits via
    // POST /p2p/v1/admin/shm-touch so the owner refreshes 2Q/LRU recency.
    std::string readonly_touch_addr;
    std::string readonly_touch_auth_secret;
    uint64_t readonly_touch_throttle_ms = 5000;
    uint64_t reattach_wait_timeout_ms = 0;
    bool enable_crc32c = true;
    bool enable_hugepages = false;
    bool enable_mlock = false;
    bool async_mlock = true;
    uint64_t mlock_chunk_bytes = 64ULL * 1024 * 1024;
    bool async_page_scanner = true;
    size_t page_scanner_batch_pages = 1000;
    uint32_t page_scanner_interval_ms = 10;
    bool enable_rebalance = true;
    uint32_t default_ttl_sec = 0;
    uint32_t default_idle_ttl_sec = 0;
    uint32_t ttl_reap_interval_ms = 500;
    size_t ttl_reap_max_slots = 256;
    uint64_t ttl_reap_max_exec_us = 2000;
    uint64_t default_scope_quota_bytes = 0;
    uint64_t min_free_shm_bytes = 32ULL * 1024 * 1024;
    bool enable_cgroup_auto_shrink = false;
    uint32_t cgroup_high_watermark_pct = 85;
    uint64_t cgroup_min_data_bytes = 0;
    uint32_t cgroup_check_interval_ms = 2000;
    uint32_t prealloc_timeout_sec = 60;
    uint32_t hot_promote_window_sec = 30;
    double hot_ratio = 0.25;
    bool unlink_on_destroy = false;
  };

  struct EvictedBlock {
    uint64_t file_size = 0;
    uint64_t block_index = 0;
    std::string scope;
    std::string path;
    std::string version;
    std::string payload;
  };
  using EvictDemoteCallback = std::function<void(const EvictedBlock &)>;

  using ShmPinGuard = shm_engine::PinGuard;

  class PreAllocGuard {
   public:
    PreAllocGuard() = default;
    ~PreAllocGuard() = default;
    PreAllocGuard(const PreAllocGuard &) = delete;
    PreAllocGuard &operator=(const PreAllocGuard &) = delete;
    PreAllocGuard(PreAllocGuard &&) noexcept = default;
    PreAllocGuard &operator=(PreAllocGuard &&) noexcept = default;

    bool valid() const { return handle_.valid(); }
    void *data() const { return handle_.data(); }
    size_t capacity() const { return handle_.capacity(); }
    int commit(const TierCacheKey &key, size_t valid_bytes,
               const TierReadContext *ctx = nullptr);
    void abort() { handle_.abort(); }

   private:
    friend class ShmFileCache;
    shm_engine::PreAllocHandle handle_;
  };

  explicit ShmFileCache(Options opts);
  ~ShmFileCache() override;

  ShmFileCache(const ShmFileCache &) = delete;
  ShmFileCache &operator=(const ShmFileCache &) = delete;

  int init();
  void close(bool keep_shm_files = true);

  bool initialized() const { return engine_ && engine_->initialized(); }
  bool read_only() const { return opts_.read_only_attach; }
  bool reattached() const { return engine_ && engine_->reattached(); }
  uint64_t upgrade_generation() const {
    return engine_ ? engine_->upgrade_generation() : 0;
  }
  uint64_t recovered_entries() const {
    return engine_ ? engine_->recovered_items() : 0;
  }
  uint64_t wal_replayed_records() const {
    return engine_ ? engine_->wal_replayed_records() : 0;
  }
  uint64_t block_size() const { return block_size_; }
  uint64_t total_pages() const {
    return (engine_ && block_size_ > 0)
               ? (engine_->stats().data_capacity_bytes / block_size_)
               : 0;
  }
  uint32_t num_segments() const {
    return engine_ ? engine_->stats().data_segments : 0;
  }
  uint32_t num_shards() const { return opts_.num_shards; }
  uint64_t ttl_evictions() const {
    return engine_ ? engine_->stats().ttl_evictions : 0;
  }
  uint64_t quota_evictions() const {
    return engine_ ? engine_->stats().quota_evictions : 0;
  }
  uint64_t mlocked_bytes() const {
    return engine_ ? engine_->stats().mlocked_bytes : 0;
  }
  uint64_t cgroup_auto_shrinks() const {
    return engine_ ? engine_->stats().cgroup_auto_shrinks : 0;
  }
  const std::string &instance_dir() const {
    static const std::string kEmpty;
    return engine_ ? engine_->instance_dir() : kEmpty;
  }

  // Direct access to the underlying SHM CacheInstance (for native KV, Chained
  // >4 MiB values, SetTTL/GetTTL, Expand/Shrink, Rebalance, Ops JSON).
  shm_engine::CacheInstance *shm_instance() const { return engine_.get(); }

  void set_evict_demote_callback(EvictDemoteCallback cb);
  void set_readonly_touch_callback(
      shm_engine::CacheInstance::ReadonlyTouchCallback cb,
      uint64_t throttle_ms = 5000);
  bool touch_key(std::string_view scope, std::string_view key);
  uint64_t readonly_touch_emitted() const;
  uint64_t readonly_touch_forwarded() const {
    return touch_forwarded_.load(std::memory_order_relaxed);
  }
  void set_scope_policy(std::string_view scope, const ScopePolicy &policy);
  uint64_t scope_used_bytes(std::string_view scope) const;

  int preallocate_block(const TierCacheKey &key, PreAllocGuard *out);
  int pin_block(const TierCacheKey &key, ShmPinGuard *out);
  bool find_data_segment_region(const void *ptr, void **base_out,
                                size_t *size_out) const;

  int set_block_ttl(const TierCacheKey &key, uint32_t ttl_sec);
  int get_block_ttl(const TierCacheKey &key, int64_t *remaining_sec_out) const;

  size_t reap_expired(size_t max_slots = 0, uint64_t max_exec_us = 0,
                      uint32_t now_sec = 0);
  size_t run_page_scan_step(size_t max_pages = 0, uint32_t now_sec = 0);
  ScanProgress scan_progress() const;

  int expand_capacity(uint64_t new_max_bytes);
  int shrink_capacity(uint64_t target_max_bytes,
                      uint64_t *reclaimed_bytes_out = nullptr);
  size_t run_class_rebalance();

  size_t check_memory_pressure(uint64_t override_min_free_bytes = 0);
  size_t check_cgroup_memory_pressure(uint64_t override_used_bytes = 0,
                                      uint64_t override_limit_bytes = 0);
  size_t sweep_stale_preallocations(uint32_t now_sec = 0);

  void set_clock_for_test(std::function<uint32_t()> fn);
  bool corrupt_payload_byte_for_test(const TierCacheKey &key, size_t byte_off);
  bool simulate_wal_crash_for_test(const TierCacheKey &key);

  std::string status_json() const;
  std::string allocator_json() const;
  std::string subsets_json() const;

  // ICacheTier overrides:
  CacheTierKind kind() const override { return CacheTierKind::kLocalShmMem; }
  std::string name() const override { return "local_shm_mem"; }
  bool is_writable_cache() const override { return !opts_.read_only_attach; }
  bool is_healthy() const override { return initialized(); }

  ssize_t read_block(const TierCacheKey &key, uint64_t offset_in_block,
                     void *dst, size_t len, TierReadContext *ctx) override;
  int put_block(const TierCacheKey &key, const void *data, size_t len,
                const TierReadContext *ctx = nullptr) override;
  bool contains_block(const TierCacheKey &key) const override;
  void invalidate_file(std::string_view scope, std::string_view path,
                       std::string_view version = {}) override;
  void clear() override;
  TierStatsSnapshot stats() const override;

 private:
  static std::string make_block_key_str(std::string_view path,
                                        uint64_t block_index);
  static std::string make_file_prefix_str(std::string_view path);

  void start_touch_forwarder_if_needed();
  void stop_touch_forwarder();

  Options opts_;
  uint64_t block_size_ = 0;
  std::unique_ptr<shm_engine::CacheInstance> engine_;
  std::mutex touch_mu_;
  std::condition_variable touch_cv_;
  std::deque<std::pair<std::string, std::string>> touch_queue_;
  bool touch_stop_ = false;
  std::thread touch_worker_;
  std::atomic<uint64_t> touch_forwarded_{0};
};

}  // namespace tiered_cache
}  // namespace OssFileSystem

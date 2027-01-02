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
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace OssFileSystem {

// Distributed integration-test path coverage observation (inspired by UniStore
// CoverageObservation):
//   - Answers whether an integration/chaos test matrix actually exercised deep
//     production paths (P2P subhealth arbitration, compression bypass, DMA
//     quarantine, cache demotion, deadline pruning, etc.).
//   - Zero hot-path overhead when disabled (single relaxed atomic check BEFORE
//     evaluating dimension/join expressions!).
//   - Sharded canonical key table + thread-local fast cache + time-bucketed
//     counters + bounded key/memory cap + idle cold-key GC + cursor-paginated
//     JSON dump.
class CoverageObservationManager {
 public:
  static constexpr size_t kShardCount = 16;

  struct PointDesc {
    std::string name;
    std::string module;
    std::string category;
    std::string description;
  };

  struct Config {
    size_t max_keys = 65536;
    size_t memory_limit_bytes = 64ULL * 1024 * 1024;
    uint64_t time_bucket_sec = 1800;
    size_t retention_buckets = 48;
    uint64_t cold_key_idle_buckets = 4;
  };

  struct Stats {
    bool enabled = false;
    uint64_t epoch = 0;
    size_t registered_points = 0;
    size_t active_keys = 0;
    uint64_t estimated_memory_bytes = 0;
    uint64_t total_hits = 0;
    uint64_t dropped_key_limit = 0;
    uint64_t dropped_mem_limit = 0;
    uint64_t cold_keys_reclaimed = 0;
    bool key_limited = false;
    bool memory_limited = false;
  };

  struct Kv {
    std::string key;
    std::string val;
  };

  explicit CoverageObservationManager(const Config &cfg);
  CoverageObservationManager() : CoverageObservationManager(Config{}) {}

  static CoverageObservationManager &global();

  void set_enabled(bool en) { enabled_.store(en, std::memory_order_release); }
  bool enabled() const { return enabled_.load(std::memory_order_relaxed); }

  // Registers a static coverage point descriptor (returns dense point_id).
  uint32_t register_point(PointDesc desc);

  // Records a hit on `point_id` with low-cardinality `dims` and optional
  // correlation `joins`.
  void record_hit(uint32_t point_id, const std::vector<Kv> &dims,
                  const std::vector<Kv> &joins = {},
                  uint64_t now_override_sec = 0);

  // Resets all collected data and advances epoch cleanly.
  void reset();

  // Lists all registered coverage points as JSON.
  std::string list_points_json() const;

  // Paginated cursor dump of observed keys and time-bucket hit counts as JSON.
  std::string dump_json(size_t cursor = 0, size_t limit = 128) const;

  Stats stats() const;
  std::string stats_json() const;

  // Unified admin command handler: coverage-enable / coverage-disable /
  // coverage-stats / coverage-points / coverage-dump / coverage-reset.
  std::string handle_admin_command(std::string_view action,
                                   std::string_view param);

 private:
  struct Bucket {
    uint64_t bucket_id = 0;
    uint64_t hits = 0;
  };
  struct KeyRecord {
    uint32_t point_id = 0;
    std::string canonical_key;
    uint64_t total_hits = 0;
    uint64_t last_bucket_id = 0;
    std::vector<Bucket> buckets;
  };
  struct alignas(64) Shard {
    mutable std::mutex mu;
    std::unordered_map<std::string, KeyRecord> records;
    uint64_t est_bytes = 0;
  };

  size_t reclaim_cold_keys_locked(Shard &shard, uint64_t cur_bucket_id);
  static uint64_t steady_now_sec();

  Config cfg_;
  std::atomic<bool> enabled_{false};
  std::atomic<uint64_t> epoch_{1};

  mutable std::mutex reg_mu_;
  std::vector<PointDesc> points_;
  std::unordered_map<std::string, uint32_t> point_name_to_id_;

  Shard shards_[kShardCount];
  std::atomic<uint64_t> total_hits_{0};
  std::atomic<size_t> active_keys_{0};
  std::atomic<uint64_t> estimated_mem_bytes_{0};
  std::atomic<uint64_t> dropped_key_limit_{0};
  std::atomic<uint64_t> dropped_mem_limit_{0};
  std::atomic<uint64_t> cold_keys_reclaimed_{0};
};

struct StaticCoveragePointRegistrar {
  uint32_t point_id = 0;
  StaticCoveragePointRegistrar(const char *name, const char *module,
                               const char *category, const char *desc) {
    point_id = CoverageObservationManager::global().register_point(
        CoverageObservationManager::PointDesc{name, module, category, desc});
  }
};

#define OSSFS2_DEFINE_COVERAGE_POINT(var_name, module, category, desc)      \
  static ::OssFileSystem::StaticCoveragePointRegistrar                       \
      g_ossfs2_cov_point_##var_name(#var_name, module, category, desc)

// Fast-path macro: skips ALL dimension/join argument evaluation when runtime
// coverage observation is disabled (single relaxed atomic load).
#define OSSFS2_COVERAGE_HIT(var_name, dims_init, joins_init)                 \
  do {                                                                       \
    auto &_cov_mgr = ::OssFileSystem::CoverageObservationManager::global();  \
    if (__builtin_expect(_cov_mgr.enabled(), 0)) {                           \
      _cov_mgr.record_hit(g_ossfs2_cov_point_##var_name.point_id, dims_init, \
                          joins_init);                                       \
    }                                                                        \
  } while (0)

}  // namespace OssFileSystem

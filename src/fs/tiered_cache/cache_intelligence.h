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
#include <cstddef>
#include <cstdint>
#include <list>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {
namespace tiered_cache {

// ==================== 1. On-Demand Multi-Stream Readahead ====================
//
// Linux-kernel-style on-demand sequential readahead state machine (inspired by
// ByteDrive SequenceFlowSlot / ReadAheadStrategy):
//   - Each active file stream tracks:
//       * `start_pos`             : start block of current sequential run
//       * `read_ahead_start_pos`  : first block of current lookahead window
//       * `async_read_ahead_pos`  : watermark block that triggers the next
//                                   async lookahead wave
//       * `read_ahead_end_pos`    : exclusive end block of current window
//   - Observation phase prevents random reads from triggering wasteful
//     prefetch waves; sequential hits grow the window exponentially up to
//     `max_window_blocks`, while misses/seeks shrink or reset to observation.
class OnDemandReadaheadTracker {
 public:
  struct Config {
    uint32_t min_window_blocks = 2;
    uint32_t max_window_blocks = 16;
    uint32_t observation_hits = 2;  // Sequential blocks before ramp-up
    size_t max_streams = 2048;
  };

  struct Plan {
    bool should_prefetch = false;
    uint64_t start_block = 0;
    uint32_t count = 0;
    uint32_t window_blocks = 0;
  };

  struct Stats {
    size_t active_streams = 0;
    uint64_t triggers = 0;
    uint64_t planned_blocks = 0;
    uint64_t seek_resets = 0;
    uint64_t hit_feedbacks = 0;
    uint64_t miss_feedbacks = 0;
  };

  explicit OnDemandReadaheadTracker(const Config &cfg);
  OnDemandReadaheadTracker() : OnDemandReadaheadTracker(Config{}) {}

  // Observes a read of `block_index` on `file_key` (`was_local_hit` feeds
  // hit/miss feedback into adaptive window scaling) and returns whether an
  // async lookahead wave should be dispatched.
  Plan on_read(const std::string &file_key, uint64_t block_index,
               uint64_t total_blocks, bool was_local_hit);

  void forget_file(const std::string &file_key);
  void clear();
  Stats stats() const;

 private:
  struct SequenceFlowSlot {
    uint64_t last_blk = UINT64_MAX;
    uint64_t start_pos = 0;
    uint64_t read_ahead_start_pos = 0;
    uint64_t async_read_ahead_pos = 0;
    uint64_t read_ahead_end_pos = 0;
    uint32_t seq_hits = 0;
    uint32_t window_blocks = 2;
    uint32_t prefetched_hits = 0;
    uint32_t prefetched_misses = 0;
    bool in_observation = true;
    std::list<std::string>::iterator lru_it;
  };

  Config cfg_;
  mutable std::mutex mu_;
  std::list<std::string> lru_;
  std::unordered_map<std::string, SequenceFlowSlot> slots_;
  std::atomic<uint64_t> triggers_{0};
  std::atomic<uint64_t> planned_blocks_{0};
  std::atomic<uint64_t> seek_resets_{0};
  std::atomic<uint64_t> hit_feedbacks_{0};
  std::atomic<uint64_t> miss_feedbacks_{0};
};

// ==================== 2. Hierarchical 2-Tier LRU Hotspot Analyzer ============
//
// Low-memory online hotspot tracker (inspired by ByteDrive HotspotAnalyzer /
// HierarchicalLRU):
//   - Tier 1 (`candidates_`): bounded LRU sliding window counting recent block
//     accesses within `window_sec`.
//   - Tier 2 (`hot_blocks_`): blocks reaching `hot_threshold` hits promote
//     into the hot-block detail table with exact hit count, byte volume, and
//     first/last timestamps for operator visibility & cache pin hints.
class HierarchicalHotspotAnalyzer {
 public:
  struct Config {
    size_t max_candidates = 16384;
    size_t max_hot_blocks = 1024;
    uint32_t hot_threshold = 4;
    uint64_t window_sec = 300;  // 5-minute hotspot window
  };

  struct HotBlockDetail {
    std::string scope;
    std::string path;
    std::string file_key;
    uint64_t block_index = 0;
    uint64_t hits = 0;
    uint64_t bytes = 0;
    uint64_t first_seen_us = 0;
    uint64_t last_seen_us = 0;
  };

  struct Stats {
    size_t candidate_entries = 0;
    size_t hot_entries = 0;
    uint64_t total_records = 0;
    uint64_t promotions = 0;
    uint64_t expirations = 0;
  };

  explicit HierarchicalHotspotAnalyzer(const Config &cfg);
  HierarchicalHotspotAnalyzer() : HierarchicalHotspotAnalyzer(Config{}) {}

  void record_access(std::string_view scope, std::string_view path,
                     const std::string &file_key, uint64_t block_index,
                     uint64_t bytes, uint64_t now_override_us = 0);

  bool is_hot(const std::string &file_key, uint64_t block_index,
              uint64_t now_override_us = 0) const;

  std::vector<HotBlockDetail> top_hotspots(size_t limit = 32,
                                           uint64_t now_override_us = 0) const;

  size_t expire_stale(uint64_t now_override_us = 0);
  void clear();
  Stats stats() const;
  std::string format_json(size_t limit = 32,
                          uint64_t now_override_us = 0) const;

 private:
  struct CandidateEntry {
    uint32_t hits = 0;
    uint64_t bytes = 0;
    uint64_t first_seen_us = 0;
    uint64_t last_seen_us = 0;
    std::list<std::string>::iterator lru_it;
  };
  struct HotEntry {
    HotBlockDetail detail;
    std::list<std::string>::iterator lru_it;
  };

  static std::string make_block_key(const std::string &file_key,
                                    uint64_t block_index);
  static uint64_t steady_now_us();

  Config cfg_;
  mutable std::mutex mu_;
  std::list<std::string> cand_lru_;
  std::unordered_map<std::string, CandidateEntry> candidates_;
  std::list<std::string> hot_lru_;
  std::unordered_map<std::string, HotEntry> hot_blocks_;

  std::atomic<uint64_t> total_records_{0};
  std::atomic<uint64_t> promotions_{0};
  std::atomic<uint64_t> expirations_{0};
};

// ==================== 3. Unaligned RMW Range Locker ==========================
//
// Per-file 4K-aligned overlapping range serializer (inspired by ByteDrive
// UnalignedIOManager):
//   - Aligns each incoming write `[offset, offset + len)` outward to
//     `align_bytes` (default 4096).
//   - Non-overlapping intervals execute concurrently with zero blocking;
//     overlapping intervals wait cleanly until conflicting in-flight ranges
//     complete, eliminating unaligned RMW race hazards without a global lock.
class UnalignedRangeLocker {
 public:
  struct Stats {
    uint64_t acquired_total = 0;
    uint64_t overlap_waits = 0;
    size_t active_ranges = 0;
    size_t max_active_ranges = 0;
  };

  class RangeGuard {
   public:
    RangeGuard() = default;
    RangeGuard(UnalignedRangeLocker *owner, std::string key, uint64_t id)
        : owner_(owner), key_(std::move(key)), id_(id) {}
    ~RangeGuard() { release(); }

    RangeGuard(const RangeGuard &) = delete;
    RangeGuard &operator=(const RangeGuard &) = delete;
    RangeGuard(RangeGuard &&o) noexcept
        : owner_(o.owner_), key_(std::move(o.key_)), id_(o.id_) {
      o.owner_ = nullptr;
      o.id_ = 0;
    }
    RangeGuard &operator=(RangeGuard &&o) noexcept {
      if (this != &o) {
        release();
        owner_ = o.owner_;
        key_ = std::move(o.key_);
        id_ = o.id_;
        o.owner_ = nullptr;
        o.id_ = 0;
      }
      return *this;
    }

    bool valid() const { return owner_ != nullptr; }
    void release();

   private:
    UnalignedRangeLocker *owner_ = nullptr;
    std::string key_;
    uint64_t id_ = 0;
  };

  RangeGuard acquire(const std::string &file_key, uint64_t offset, uint64_t len,
                     uint64_t align_bytes = 4096);

  Stats stats() const;

 private:
  friend class RangeGuard;
  struct ActiveRange {
    uint64_t id = 0;
    uint64_t start = 0;
    uint64_t end = 0;  // exclusive, aligned
  };

  void release_range(const std::string &file_key, uint64_t id);

  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::unordered_map<std::string, std::vector<ActiveRange>> active_;
  uint64_t next_id_ = 1;
  size_t active_total_ = 0;
  size_t max_active_total_ = 0;
  std::atomic<uint64_t> acquired_total_{0};
  std::atomic<uint64_t> overlap_waits_{0};
};

}  // namespace tiered_cache
}  // namespace OssFileSystem

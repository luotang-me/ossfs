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
#include <chrono>
#include <cstdint>
#include <functional>
#include <list>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {

// Smart Shuffled Prefetch & Cross-Mount SharedPrefetchPool (inspired by
// TosFuse Smart Prefetch + ByteFuse SharedPrefetchPool):
//   1. Retention Tiers:
//        - kActiveWindow: blocks inside a reader's current sequential window.
//        - kRevisitOnly: blocks retained across random seeks (AI DataLoader
//          shuffled reads / Parquet row-group jumps) so revisits hit RAM
//          without re-fetching. Under budget pressure, kRevisitOnly blocks are
//          strictly evicted LRU-first BEFORE touching any kActiveWindow block!
//   2. Cold-Lookahead Failure Cancellation:
//        - Tracks per-stream generation + consecutive cold-prefetch error
//          breaker so failed or superseded lookahead waves abort immediately.
//   3. 60-Second Idle RAM -> O_TMPFILE Demotion:
//        - Blocks idle >= idle_demote_ms (default 60s) spill to an anonymous
//          O_TMPFILE callback (e.g. SparseReadCache::write_prefetch_spill_block)
//          and free their RAM payload immediately while keeping spill metadata.
//   4. Process-wide SharedPrefetchPool:
//        - Enforces one unified cross-mount memory budget across all mounts.
enum class PrefetchRetentionTier : uint8_t {
  kActiveWindow = 0,
  kRevisitOnly = 1,
};

struct PrefetchBlockKey {
  uint64_t mount_id = 0;
  std::string path;
  uint64_t offset = 0;

  bool operator==(const PrefetchBlockKey &o) const {
    return mount_id == o.mount_id && offset == o.offset && path == o.path;
  }
};

struct PrefetchBlockKeyHash {
  size_t operator()(const PrefetchBlockKey &k) const {
    size_t h1 = std::hash<uint64_t>{}(k.mount_id);
    size_t h2 = std::hash<std::string>{}(k.path);
    size_t h3 = std::hash<uint64_t>{}(k.offset);
    return h1 ^ (h2 * 11400714819323198485ULL) ^ (h3 + 0x9e3779b97f4a7c15ULL);
  }
};

class SharedPrefetchPool {
 public:
  static constexpr uint64_t kDefaultBudgetBytes = 512ULL * 1024 * 1024;
  static constexpr uint64_t kDefaultIdleDemoteMs = 60000;  // 60 seconds

  using SpillCallback = std::function<bool(
      const std::string &path, uint64_t offset, const std::string &data)>;

  struct Stats {
    uint64_t budget_bytes = 0;
    uint64_t active_ram_bytes = 0;
    uint64_t revisit_ram_bytes = 0;
    size_t active_blocks = 0;
    size_t revisit_blocks = 0;
    size_t spilled_blocks = 0;
    uint64_t hits_active = 0;
    uint64_t hits_revisit = 0;
    uint64_t evictions_revisit = 0;
    uint64_t evictions_active = 0;
    uint64_t idle_demotions_to_spill = 0;
    uint64_t cold_lookahead_cancellations = 0;
  };

  explicit SharedPrefetchPool(uint64_t budget_bytes = kDefaultBudgetBytes)
      : budget_bytes_(budget_bytes > 0 ? budget_bytes : kDefaultBudgetBytes) {}

  static SharedPrefetchPool &global() {
    static SharedPrefetchPool inst;
    return inst;
  }

  void set_budget_bytes(uint64_t bytes) {
    std::lock_guard<std::mutex> lk(mu_);
    budget_bytes_ = bytes;
    evict_to_budget_locked(0);
  }

  void set_spill_callback(SpillCallback cb) {
    std::lock_guard<std::mutex> lk(mu_);
    spill_cb_ = std::move(cb);
  }

  // Inserts or updates a prefetched block in RAM under `tier`, evicting
  // kRevisitOnly LRU blocks first before touching kActiveWindow blocks.
  bool insert(uint64_t mount_id, const std::string &path, uint64_t offset,
              std::string data,
              PrefetchRetentionTier tier = PrefetchRetentionTier::kActiveWindow,
              uint64_t override_now_ms = 0) {
    const uint64_t sz = data.size();
    if (sz == 0) return false;
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    PrefetchBlockKey key{mount_id, path, offset};

    std::lock_guard<std::mutex> lk(mu_);
    if (sz > budget_bytes_) return false;

    auto existing = index_.find(key);
    if (existing != index_.end()) {
      remove_locked(existing->second);
    }

    if (!evict_to_budget_locked(sz)) {
      return false;
    }

    BlockEntry ent;
    ent.key = key;
    ent.data = std::move(data);
    ent.size = sz;
    ent.tier = tier;
    ent.last_access_ms = now;
    ent.spilled = false;

    auto &target_list =
        (tier == PrefetchRetentionTier::kActiveWindow) ? active_lru_ : revisit_lru_;
    target_list.push_front(std::move(ent));
    index_[key] = Loc{tier, target_list.begin()};
    if (tier == PrefetchRetentionTier::kActiveWindow) {
      active_ram_bytes_ += sz;
    } else {
      revisit_ram_bytes_ += sz;
    }
    return true;
  }

  // Reads a prefetched block from RAM; hitting a kRevisitOnly block promotes
  // its timestamp (and optionally returns true with copied bytes).
  bool read(uint64_t mount_id, const std::string &path, uint64_t offset,
            std::string *data_out, PrefetchRetentionTier *tier_out = nullptr,
            uint64_t override_now_ms = 0) {
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    PrefetchBlockKey key{mount_id, path, offset};
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(key);
    if (it == index_.end()) return false;
    auto &loc = it->second;
    if (loc.it->spilled) return false;  // Caller reads from O_TMPFILE spill
    loc.it->last_access_ms = now;
    auto &lst =
        (loc.tier == PrefetchRetentionTier::kActiveWindow) ? active_lru_
                                                           : revisit_lru_;
    lst.splice(lst.begin(), lst, loc.it);
    if (data_out) *data_out = loc.it->data;
    if (tier_out) *tier_out = loc.tier;
    if (loc.tier == PrefetchRetentionTier::kActiveWindow) {
      hits_active_.fetch_add(1, std::memory_order_relaxed);
    } else {
      hits_revisit_.fetch_add(1, std::memory_order_relaxed);
    }
    return true;
  }

  // Demotes all kActiveWindow blocks for (mount_id, path) outside the new
  // active range [keep_start, keep_end) into kRevisitOnly instead of dropping
  // them, enabling shuffled DataLoader revisits while prioritizing them for
  // eviction under pressure. Returns number of blocks demoted.
  size_t demote_to_revisit_on_seek(uint64_t mount_id, const std::string &path,
                                   uint64_t keep_start, uint64_t keep_end) {
    std::lock_guard<std::mutex> lk(mu_);
    size_t moved = 0;
    for (auto it = active_lru_.begin(); it != active_lru_.end();) {
      if (it->key.mount_id == mount_id && it->key.path == path &&
          (it->key.offset + it->size <= keep_start ||
           it->key.offset >= keep_end)) {
        auto cur = it++;
        uint64_t sz = cur->size;
        cur->tier = PrefetchRetentionTier::kRevisitOnly;
        revisit_lru_.splice(revisit_lru_.begin(), active_lru_, cur);
        index_[cur->key] = Loc{PrefetchRetentionTier::kRevisitOnly, cur};
        if (!cur->spilled) {
          active_ram_bytes_ -= sz;
          revisit_ram_bytes_ += sz;
        }
        moved++;
      } else {
        ++it;
      }
    }
    return moved;
  }

  // Demotes RAM blocks untouched for >= `idle_threshold_ms` (default 60s) to
  // O_TMPFILE spill storage via `spill_fn` (or registered default callback),
  // releasing their RAM payloads immediately. Returns count of spilled blocks.
  size_t demote_idle_ram_blocks(uint64_t idle_threshold_ms = kDefaultIdleDemoteMs,
                                const SpillCallback &spill_fn = {},
                                uint64_t override_now_ms = 0) {
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    struct PendingSpill {
      PrefetchBlockKey key;
      std::string data;
    };
    std::vector<PendingSpill> candidates;
    SpillCallback cb;
    {
      std::lock_guard<std::mutex> lk(mu_);
      cb = spill_fn ? spill_fn : spill_cb_;
      if (!cb) return 0;
      auto scan = [&](std::list<BlockEntry> &lst) {
        for (auto &ent : lst) {
          if (!ent.spilled && !ent.data.empty() && now >= ent.last_access_ms &&
              (now - ent.last_access_ms) >= idle_threshold_ms) {
            candidates.push_back(PendingSpill{ent.key, ent.data});
          }
        }
      };
      scan(revisit_lru_);
      scan(active_lru_);
    }

    size_t demoted = 0;
    for (const auto &c : candidates) {
      if (!cb(c.key.path, c.key.offset, c.data)) continue;
      std::lock_guard<std::mutex> lk(mu_);
      auto it = index_.find(c.key);
      if (it == index_.end() || it->second.it->spilled) continue;
      auto &ent = *(it->second.it);
      // Re-verify it wasn't accessed concurrently while spilling.
      if (now >= ent.last_access_ms &&
          (now - ent.last_access_ms) >= idle_threshold_ms) {
        uint64_t sz = ent.size;
        ent.data.clear();
        ent.data.shrink_to_fit();
        ent.spilled = true;
        if (it->second.tier == PrefetchRetentionTier::kActiveWindow) {
          active_ram_bytes_ -= sz;
        } else {
          revisit_ram_bytes_ -= sz;
        }
        spilled_blocks_++;
        idle_demotions_to_spill_.fetch_add(1, std::memory_order_relaxed);
        demoted++;
      }
    }
    return demoted;
  }

  void invalidate_path(uint64_t mount_id, const std::string &path) {
    std::lock_guard<std::mutex> lk(mu_);
    auto sweep = [&](std::list<BlockEntry> &lst) {
      for (auto it = lst.begin(); it != lst.end();) {
        if (it->key.mount_id == mount_id && it->key.path == path) {
          auto cur = it++;
          remove_locked(Loc{cur->tier, cur});
        } else {
          ++it;
        }
      }
    };
    sweep(active_lru_);
    sweep(revisit_lru_);
  }

  void record_cold_lookahead_cancellation() {
    cold_lookahead_cancellations_.fetch_add(1, std::memory_order_relaxed);
  }

  void clear() {
    std::lock_guard<std::mutex> lk(mu_);
    active_lru_.clear();
    revisit_lru_.clear();
    index_.clear();
    active_ram_bytes_ = 0;
    revisit_ram_bytes_ = 0;
    spilled_blocks_ = 0;
  }

  Stats stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    Stats s;
    s.budget_bytes = budget_bytes_;
    s.active_ram_bytes = active_ram_bytes_;
    s.revisit_ram_bytes = revisit_ram_bytes_;
    s.active_blocks = active_lru_.size();
    s.revisit_blocks = revisit_lru_.size();
    s.spilled_blocks = spilled_blocks_;
    s.hits_active = hits_active_.load(std::memory_order_relaxed);
    s.hits_revisit = hits_revisit_.load(std::memory_order_relaxed);
    s.evictions_revisit = evictions_revisit_.load(std::memory_order_relaxed);
    s.evictions_active = evictions_active_.load(std::memory_order_relaxed);
    s.idle_demotions_to_spill =
        idle_demotions_to_spill_.load(std::memory_order_relaxed);
    s.cold_lookahead_cancellations =
        cold_lookahead_cancellations_.load(std::memory_order_relaxed);
    return s;
  }

 private:
  struct BlockEntry {
    PrefetchBlockKey key;
    std::string data;
    uint64_t size = 0;
    PrefetchRetentionTier tier = PrefetchRetentionTier::kActiveWindow;
    uint64_t last_access_ms = 0;
    bool spilled = false;
  };

  struct Loc {
    PrefetchRetentionTier tier = PrefetchRetentionTier::kActiveWindow;
    std::list<BlockEntry>::iterator it;
  };

  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  void remove_locked(Loc loc) {
    const auto tier = loc.tier;
    const auto list_it = loc.it;
    auto &ent = *list_it;
    if (ent.spilled) {
      if (spilled_blocks_ > 0) spilled_blocks_--;
    } else if (tier == PrefetchRetentionTier::kActiveWindow) {
      active_ram_bytes_ -= ent.size;
    } else {
      revisit_ram_bytes_ -= ent.size;
    }
    index_.erase(ent.key);
    if (tier == PrefetchRetentionTier::kActiveWindow) {
      active_lru_.erase(list_it);
    } else {
      revisit_lru_.erase(list_it);
    }
  }

  bool evict_to_budget_locked(uint64_t needed_bytes) {
    while (active_ram_bytes_ + revisit_ram_bytes_ + needed_bytes >
           budget_bytes_) {
      // Strictly evict kRevisitOnly blocks LRU-first before touching active!
      if (!revisit_lru_.empty()) {
        auto last = std::prev(revisit_lru_.end());
        remove_locked(Loc{PrefetchRetentionTier::kRevisitOnly, last});
        evictions_revisit_.fetch_add(1, std::memory_order_relaxed);
      } else if (!active_lru_.empty()) {
        auto last = std::prev(active_lru_.end());
        remove_locked(Loc{PrefetchRetentionTier::kActiveWindow, last});
        evictions_active_.fetch_add(1, std::memory_order_relaxed);
      } else {
        return false;
      }
    }
    return true;
  }

  mutable std::mutex mu_;
  uint64_t budget_bytes_;
  uint64_t active_ram_bytes_ = 0;
  uint64_t revisit_ram_bytes_ = 0;
  size_t spilled_blocks_ = 0;
  std::list<BlockEntry> active_lru_;
  std::list<BlockEntry> revisit_lru_;
  std::unordered_map<PrefetchBlockKey, Loc, PrefetchBlockKeyHash> index_;
  SpillCallback spill_cb_;

  std::atomic<uint64_t> hits_active_{0};
  std::atomic<uint64_t> hits_revisit_{0};
  std::atomic<uint64_t> evictions_revisit_{0};
  std::atomic<uint64_t> evictions_active_{0};
  std::atomic<uint64_t> idle_demotions_to_spill_{0};
  std::atomic<uint64_t> cold_lookahead_cancellations_{0};
};

}  // namespace OssFileSystem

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
#include <cstring>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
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
  uint64_t object_epoch = 0;

  bool operator==(const PrefetchBlockKey &o) const {
    return mount_id == o.mount_id && offset == o.offset &&
           object_epoch == o.object_epoch && path == o.path;
  }
};

struct PrefetchBlockKeyHash {
  size_t operator()(const PrefetchBlockKey &k) const {
    size_t h1 = std::hash<uint64_t>{}(k.mount_id);
    size_t h2 = std::hash<std::string>{}(k.path);
    size_t h3 = std::hash<uint64_t>{}(k.offset);
    size_t h4 = std::hash<uint64_t>{}(k.object_epoch);
    return h1 ^ (h2 * 11400714819323198485ULL) ^
           (h3 + 0x9e3779b97f4a7c15ULL) ^ (h4 * 0x517cc1b727220a95ULL);
  }
};

class SharedPrefetchPool {
 public:
  // P27 (P1-3, TosFuse 1ad5531ba): Default 2 GiB shared prefetch RAM pool.
  static constexpr uint64_t kDefaultBudgetBytes = 2ULL * 1024 * 1024 * 1024;
  static constexpr uint64_t kDefaultIdleDemoteMs = 60000;  // 60 seconds
  static constexpr size_t kDefaultMaxSpilledEntries = 4096;

  static uint64_t mount_id_for_ptr(const void *ptr) {
    return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(ptr));
  }

  using SpillCallback = std::function<bool(
      const std::string &path, uint64_t offset, const std::string &data)>;
  using SpillReadCallback = std::function<bool(
      const std::string &path, uint64_t offset, std::string *data_out)>;
  using SpillDeleteCallback =
      std::function<void(const std::string &path, uint64_t offset)>;
  // P26 (P0-10): Scoped per-mount spill callbacks carrying `(mount_id, path,
  // offset, object_epoch)` so multi-mount setups never clobber callbacks or
  // cross-read stale epochs/paths.
  using ScopedSpillCallback = std::function<bool(
      uint64_t mount_id, const std::string &path, uint64_t offset,
      uint64_t object_epoch, const std::string &data)>;
  using ScopedSpillReadCallback = std::function<bool(
      uint64_t mount_id, const std::string &path, uint64_t offset,
      uint64_t object_epoch, std::string *data_out)>;
  using ScopedSpillDeleteCallback = std::function<void(
      uint64_t mount_id, const std::string &path, uint64_t offset,
      uint64_t object_epoch)>;

  struct Stats {
    uint64_t budget_bytes = 0;
    uint64_t active_ram_bytes = 0;
    uint64_t revisit_ram_bytes = 0;
    size_t active_blocks = 0;
    size_t revisit_blocks = 0;
    size_t spilled_blocks = 0;
    uint64_t hits_active = 0;
    uint64_t hits_revisit = 0;
    uint64_t hits_spill = 0;
    uint64_t evictions_revisit = 0;
    uint64_t evictions_active = 0;
    uint64_t idle_demotions_to_spill = 0;
    uint64_t cold_lookahead_cancellations = 0;
    uint64_t invalidations = 0;
    uint64_t spilled_metadata_evictions = 0;
    size_t active_capacity_leases = 0;
    uint64_t orphan_spill_cleanups = 0;
    uint64_t spill_failure_evictions = 0;
  };

  explicit SharedPrefetchPool(uint64_t budget_bytes = kDefaultBudgetBytes)
      : budget_bytes_(budget_bytes > 0 ? budget_bytes : kDefaultBudgetBytes),
        base_budget_bytes_(budget_bytes > 0 ? budget_bytes
                                            : kDefaultBudgetBytes) {}

  static SharedPrefetchPool &global() {
    static SharedPrefetchPool inst;
    return inst;
  }

  void set_budget_bytes(uint64_t bytes) {
    std::lock_guard<std::mutex> lk(mu_);
    base_budget_bytes_ = bytes;
    recompute_budget_locked();
    evict_to_budget_locked(0);
  }

  // P24 (P1-1): Multi-mount max-of-leases dynamic capacity registration.
  void register_capacity_lease(uint64_t mount_id, uint64_t lease_bytes) {
    std::lock_guard<std::mutex> lk(mu_);
    if (lease_bytes == 0) {
      capacity_leases_.erase(mount_id);
    } else {
      capacity_leases_[mount_id] = lease_bytes;
    }
    recompute_budget_locked();
    evict_to_budget_locked(0);
  }

  void unregister_capacity_lease(uint64_t mount_id) {
    std::lock_guard<std::mutex> lk(mu_);
    capacity_leases_.erase(mount_id);
    recompute_budget_locked();
    evict_to_budget_locked(0);
  }

  void set_spill_callback(SpillCallback cb) {
    std::lock_guard<std::mutex> lk(mu_);
    spill_cb_ = std::move(cb);
  }

  void set_spill_read_callback(SpillReadCallback cb) {
    std::lock_guard<std::mutex> lk(mu_);
    spill_read_cb_ = std::move(cb);
  }

  void set_spill_delete_callback(SpillDeleteCallback cb) {
    std::lock_guard<std::mutex> lk(mu_);
    spill_delete_cb_ = std::move(cb);
  }

  void set_mount_spill_callbacks(uint64_t mount_id, ScopedSpillCallback spill,
                                 ScopedSpillReadCallback read,
                                 ScopedSpillDeleteCallback del = {}) {
    std::lock_guard<std::mutex> lk(mu_);
    if (spill) {
      mount_spill_cbs_[mount_id] = std::move(spill);
    } else {
      mount_spill_cbs_.erase(mount_id);
    }
    if (read) {
      mount_spill_read_cbs_[mount_id] = std::move(read);
    } else {
      mount_spill_read_cbs_.erase(mount_id);
    }
    if (del) {
      mount_spill_delete_cbs_[mount_id] = std::move(del);
    } else {
      mount_spill_delete_cbs_.erase(mount_id);
    }
  }

  void clear_mount_spill_callbacks(uint64_t mount_id) {
    std::lock_guard<std::mutex> lk(mu_);
    mount_spill_cbs_.erase(mount_id);
    mount_spill_read_cbs_.erase(mount_id);
    mount_spill_delete_cbs_.erase(mount_id);
  }

  void set_default_scoped_spill_callbacks(
      ScopedSpillCallback spill, ScopedSpillReadCallback read,
      ScopedSpillDeleteCallback del = {}) {
    std::lock_guard<std::mutex> lk(mu_);
    default_scoped_spill_cb_ = std::move(spill);
    default_scoped_spill_read_cb_ = std::move(read);
    default_scoped_spill_delete_cb_ = std::move(del);
  }

  void set_max_spilled_entries(size_t max_entries) {
    std::vector<SpillDel> trimmed_dels;
    {
      std::lock_guard<std::mutex> lk(mu_);
      max_spilled_entries_ = max_entries;
      trim_spilled_locked(&trimmed_dels);
    }
    run_spill_deletes_unlocked(trimmed_dels);
  }

  uint64_t budget_bytes() const {
    std::lock_guard<std::mutex> lk(mu_);
    return budget_bytes_;
  }

  // P30 (P1): Clean-cache eviction callback for SharedStagingQuota (evicts
  // oldest kRevisitOnly blocks first, then kActiveWindow blocks up to target).
  uint64_t evict_clean_bytes(uint64_t target_bytes) {
    if (target_bytes == 0) return 0;
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t freed = 0;
    while (freed < target_bytes && !revisit_lru_.empty()) {
      auto it = std::prev(revisit_lru_.end());
      uint64_t sz = it->size;
      remove_locked(Loc{PrefetchRetentionTier::kRevisitOnly, it});
      freed += sz;
    }
    while (freed < target_bytes && !active_lru_.empty()) {
      auto it = std::prev(active_lru_.end());
      uint64_t sz = it->size;
      remove_locked(Loc{PrefetchRetentionTier::kActiveWindow, it});
      freed += sz;
    }
    return freed;
  }

  // P34-1: Zero-extra-copy shared-buffer insertion helper.
  bool insert_shared(
      uint64_t mount_id, const std::string &path, uint64_t offset,
      std::shared_ptr<const std::string> data,
      PrefetchRetentionTier tier = PrefetchRetentionTier::kActiveWindow,
      uint64_t override_now_ms = 0, uint64_t object_epoch = 0,
      bool protect_active = false) {
    if (!data || data->empty()) return false;
    const uint64_t sz = data->size();
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    PrefetchBlockKey key{mount_id, path, offset, object_epoch};

    std::lock_guard<std::mutex> lk(mu_);
    if (sz > budget_bytes_) return false;

    auto existing = index_.find(key);
    if (existing != index_.end()) {
      remove_locked(existing->second);
    }
    erase_spilled_key_locked(key);

    if (!evict_to_budget_locked(sz, protect_active)) {
      return false;
    }

    BlockEntry ent;
    ent.key = key;
    ent.data = std::move(data);
    ent.size = sz;
    ent.tier = tier;
    ent.last_access_ms = now;
    ent.entry_version = next_entry_version_++;
    ent.spilled = false;

    auto &target_list =
        (tier == PrefetchRetentionTier::kActiveWindow) ? active_lru_ : revisit_lru_;
    target_list.push_front(std::move(ent));
    index_[key] = Loc{tier, target_list.begin()};
    // P42-5: Maintain O(1) secondary (mount_id, path) index.
    path_index_[StreamKey{mount_id, path}].insert(key);
    if (tier == PrefetchRetentionTier::kActiveWindow) {
      active_ram_bytes_ += sz;
      active_stream_counts_[StreamKey{mount_id, path}]++;
    } else {
      revisit_ram_bytes_ += sz;
    }
    return true;
  }

  // Inserts or updates a prefetched block in RAM under `tier`, evicting
  // kRevisitOnly LRU blocks first before touching kActiveWindow blocks.
  bool insert(uint64_t mount_id, const std::string &path, uint64_t offset,
              std::string data,
              PrefetchRetentionTier tier = PrefetchRetentionTier::kActiveWindow,
              uint64_t override_now_ms = 0, uint64_t object_epoch = 0) {
    if (data.empty()) return false;
    return insert_shared(
        mount_id, path, offset,
        std::make_shared<const std::string>(std::move(data)), tier,
        override_now_ms, object_epoch,
        /*protect_active=*/(tier == PrefetchRetentionTier::kRevisitOnly));
  }

  // Reads a prefetched block from RAM (or O_TMPFILE spill fallback); hitting a
  // kRevisitOnly block promotes its timestamp and copies bytes OUTSIDE `mu_`.
  bool read(uint64_t mount_id, const std::string &path, uint64_t offset,
            std::string *data_out, PrefetchRetentionTier *tier_out = nullptr,
            uint64_t override_now_ms = 0, uint64_t object_epoch = 0) {
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    PrefetchBlockKey key{mount_id, path, offset, object_epoch};
    ScopedSpillReadCallback spill_scoped_rcb;
    SpillReadCallback spill_rcb;
    std::shared_ptr<const std::string> ram_hit;
    PrefetchRetentionTier hit_tier = PrefetchRetentionTier::kActiveWindow;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = index_.find(key);
      if (it != index_.end()) {
        auto &loc = it->second;
        if (!loc.it->spilled && loc.it->data) {
          loc.it->last_access_ms = now;
          auto &lst = (loc.tier == PrefetchRetentionTier::kActiveWindow)
                          ? active_lru_
                          : revisit_lru_;
          lst.splice(lst.begin(), lst, loc.it);
          ram_hit = loc.it->data;
          hit_tier = loc.tier;
          if (loc.tier == PrefetchRetentionTier::kActiveWindow) {
            hits_active_.fetch_add(1, std::memory_order_relaxed);
          } else {
            hits_revisit_.fetch_add(1, std::memory_order_relaxed);
          }
        }
      }
      if (!ram_hit && spilled_index_.find(key) != spilled_index_.end()) {
        auto mrit = mount_spill_read_cbs_.find(mount_id);
        if (mrit != mount_spill_read_cbs_.end()) {
          spill_scoped_rcb = mrit->second;
        } else if (default_scoped_spill_read_cb_) {
          spill_scoped_rcb = default_scoped_spill_read_cb_;
        } else {
          spill_rcb = spill_read_cb_;
        }
      }
    }
    if (ram_hit) {
      if (data_out) *data_out = *ram_hit;
      if (tier_out) *tier_out = hit_tier;
      return true;
    }
    if (spill_scoped_rcb || spill_rcb) {
      std::string spilled_data;
      const bool ok =
          spill_scoped_rcb
              ? spill_scoped_rcb(mount_id, path, offset, object_epoch,
                                 &spilled_data)
              : spill_rcb(path, offset, &spilled_data);
      if (ok && !spilled_data.empty()) {
        if (data_out) *data_out = std::move(spilled_data);
        if (tier_out) *tier_out = PrefetchRetentionTier::kRevisitOnly;
        hits_spill_.fetch_add(1, std::memory_order_relaxed);
        return true;
      }
    }
    return false;
  }

  // P24 (P1-1) + P27 (P1-2) + P34-1: Sub-block, aligned-block, and
  // multi-subblock range read helper — grabs shared_ptr slices under `mu_` and
  // executes `memcpy` strictly OUTSIDE `mu_` so megabyte copies never stall
  // concurrent prefetch readers/evictors.
  bool read_range(uint64_t mount_id, const std::string &path, uint64_t offset,
                  void *dst_buf, size_t count, uint64_t aligned_block_offset,
                  uint64_t object_epoch = 0, uint64_t override_now_ms = 0) {
    if (!dst_buf || count == 0) return false;
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    ScopedSpillReadCallback spill_scoped_rcb;
    SpillReadCallback spill_rcb;
    uint64_t spill_key_off = 0;
    bool has_spill_candidate = false;

    std::shared_ptr<const std::string> single_hit;
    size_t single_rel = 0;
    std::vector<std::pair<std::shared_ptr<const std::string>, size_t>> parts;

    auto try_ram_key_locked = [&](uint64_t blk_off) -> bool {
      PrefetchBlockKey key{mount_id, path, blk_off, object_epoch};
      auto it = index_.find(key);
      if (it == index_.end()) return false;
      auto &loc = it->second;
      if (loc.it->spilled || !loc.it->data) return false;
      if (offset < blk_off) return false;
      uint64_t rel = offset - blk_off;
      if (rel + count > loc.it->data->size()) return false;
      single_hit = loc.it->data;
      single_rel = static_cast<size_t>(rel);
      loc.it->last_access_ms = now;
      auto &lst = (loc.tier == PrefetchRetentionTier::kActiveWindow)
                      ? active_lru_
                      : revisit_lru_;
      lst.splice(lst.begin(), lst, loc.it);
      if (loc.tier == PrefetchRetentionTier::kActiveWindow) {
        hits_active_.fetch_add(1, std::memory_order_relaxed);
      } else {
        hits_revisit_.fetch_add(1, std::memory_order_relaxed);
      }
      return true;
    };

    {
      std::lock_guard<std::mutex> lk(mu_);
      bool matched = try_ram_key_locked(aligned_block_offset);
      if (!matched && aligned_block_offset != offset) {
        matched = try_ram_key_locked(offset);
      }
      if (!matched) {
        uint64_t cur = offset;
        const uint64_t end = offset + count;
        size_t total_got = 0;
        while (cur < end) {
          PrefetchBlockKey k{mount_id, path, cur, object_epoch};
          auto it = index_.find(k);
          if (it == index_.end() || it->second.it->spilled ||
              !it->second.it->data || it->second.it->data->empty()) {
            break;
          }
          size_t take =
              std::min<size_t>(it->second.it->data->size(), end - cur);
          parts.emplace_back(it->second.it->data, take);
          it->second.it->last_access_ms = now;
          cur += take;
          total_got += take;
        }
        if (total_got == count) {
          hits_active_.fetch_add(1, std::memory_order_relaxed);
          matched = true;
        } else {
          parts.clear();
        }
      }
      if (!matched) {
        ScopedSpillReadCallback scoped_rcb;
        auto mrit = mount_spill_read_cbs_.find(mount_id);
        if (mrit != mount_spill_read_cbs_.end()) {
          scoped_rcb = mrit->second;
        } else if (default_scoped_spill_read_cb_) {
          scoped_rcb = default_scoped_spill_read_cb_;
        }
        if (scoped_rcb || spill_read_cb_) {
          PrefetchBlockKey k1{mount_id, path, aligned_block_offset,
                              object_epoch};
          if (spilled_index_.find(k1) != spilled_index_.end()) {
            spill_scoped_rcb = std::move(scoped_rcb);
            spill_rcb = spill_read_cb_;
            spill_key_off = aligned_block_offset;
            has_spill_candidate = true;
          } else if (aligned_block_offset != offset) {
            PrefetchBlockKey k2{mount_id, path, offset, object_epoch};
            if (spilled_index_.find(k2) != spilled_index_.end()) {
              spill_scoped_rcb = std::move(scoped_rcb);
              spill_rcb = spill_read_cb_;
              spill_key_off = offset;
              has_spill_candidate = true;
            }
          }
        }
      }
    }

    if (single_hit) {
      std::memcpy(dst_buf, single_hit->data() + single_rel, count);
      return true;
    }
    if (!parts.empty()) {
      size_t out_off = 0;
      for (const auto &p : parts) {
        std::memcpy(static_cast<char *>(dst_buf) + out_off, p.first->data(),
                    p.second);
        out_off += p.second;
      }
      return true;
    }

    if (has_spill_candidate && (spill_scoped_rcb || spill_rcb)) {
      std::string spilled_data;
      const bool got_spill =
          spill_scoped_rcb
              ? spill_scoped_rcb(mount_id, path, spill_key_off, object_epoch,
                                 &spilled_data)
              : spill_rcb(path, spill_key_off, &spilled_data);
      if (got_spill && offset >= spill_key_off &&
          (offset - spill_key_off) + count <= spilled_data.size()) {
        std::memcpy(dst_buf, spilled_data.data() + (offset - spill_key_off),
                    count);
        hits_spill_.fetch_add(1, std::memory_order_relaxed);
        return true;
      }
    }
    return false;
  }

  // Demotes all kActiveWindow blocks for (mount_id, path) outside the new
  // active range [keep_start, keep_end) into kRevisitOnly instead of dropping
  // them, enabling shuffled DataLoader revisits while prioritizing them for
  // eviction under pressure. Returns number of blocks demoted.
  size_t demote_to_revisit_on_seek(uint64_t mount_id, const std::string &path,
                                   uint64_t keep_start, uint64_t keep_end) {
    std::lock_guard<std::mutex> lk(mu_);
    size_t moved = 0;
    // P42-5: O(blocks_in_file) lookup via secondary (mount_id, path) index
    // instead of scanning all global blocks in active_lru_.
    StreamKey sk{mount_id, path};
    auto pit = path_index_.find(sk);
    if (pit == path_index_.end()) return 0;
    for (const auto &k : pit->second) {
      auto iit = index_.find(k);
      if (iit == index_.end() ||
          iit->second.tier != PrefetchRetentionTier::kActiveWindow) {
        continue;
      }
      auto cur = iit->second.it;
      if (cur->key.offset + cur->size <= keep_start ||
          cur->key.offset >= keep_end) {
        uint64_t sz = cur->size;
        cur->tier = PrefetchRetentionTier::kRevisitOnly;
        revisit_lru_.splice(revisit_lru_.begin(), active_lru_, cur);
        iit->second = Loc{PrefetchRetentionTier::kRevisitOnly, cur};
        if (!cur->spilled) {
          active_ram_bytes_ -= sz;
          revisit_ram_bytes_ += sz;
        }
        auto scit = active_stream_counts_.find(sk);
        if (scit != active_stream_counts_.end()) {
          if (scit->second <= 1) {
            active_stream_counts_.erase(scit);
          } else {
            scit->second--;
          }
        }
        moved++;
      }
    }
    return moved;
  }

  // P46-8: Read-only existence probe for a single prefetched block (RAM or
  // spilled index) without mutating LRU order, timestamps, or hit counters.
  bool lookup(uint64_t mount_id, const std::string &path, uint64_t offset,
              uint64_t object_epoch = 0) const {
    PrefetchBlockKey key{mount_id, path, offset, object_epoch};
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(key);
    if (it != index_.end() && !it->second.it->spilled && it->second.it->data &&
        !it->second.it->data->empty()) {
      return true;
    }
    const bool has_spill_reader =
        (mount_spill_read_cbs_.find(mount_id) != mount_spill_read_cbs_.end()) ||
        static_cast<bool>(default_scoped_spill_read_cb_) ||
        static_cast<bool>(spill_read_cb_);
    return has_spill_reader && spilled_index_.find(key) != spilled_index_.end();
  }

  // P46-8: Read-only existence probe matching `write_range_direct()` coverage
  // rules for `[offset, offset + count)` without mutating LRU or stats.
  bool has_range(uint64_t mount_id, const std::string &path, uint64_t offset,
                 size_t count, uint64_t aligned_block_offset,
                 uint64_t object_epoch = 0) const {
    if (count == 0) return true;
    std::lock_guard<std::mutex> lk(mu_);
    auto check_ram_key = [&](uint64_t blk_off) -> bool {
      PrefetchBlockKey key{mount_id, path, blk_off, object_epoch};
      auto it = index_.find(key);
      if (it == index_.end()) return false;
      const auto &loc = it->second;
      if (loc.it->spilled || !loc.it->data || offset < blk_off) return false;
      uint64_t rel = offset - blk_off;
      return rel + count <= loc.it->data->size();
    };
    if (check_ram_key(aligned_block_offset)) return true;
    if (aligned_block_offset != offset && check_ram_key(offset)) return true;
    {
      uint64_t cur = offset;
      const uint64_t end = offset + count;
      size_t total_got = 0;
      while (cur < end) {
        PrefetchBlockKey k{mount_id, path, cur, object_epoch};
        auto it = index_.find(k);
        if (it == index_.end() || it->second.it->spilled ||
            !it->second.it->data || it->second.it->data->empty()) {
          break;
        }
        size_t take =
            std::min<size_t>(it->second.it->data->size(), end - cur);
        cur += take;
        total_got += take;
      }
      if (total_got == count) return true;
    }
    const bool has_spill_reader =
        (mount_spill_read_cbs_.find(mount_id) != mount_spill_read_cbs_.end()) ||
        static_cast<bool>(default_scoped_spill_read_cb_) ||
        static_cast<bool>(spill_read_cb_);
    if (has_spill_reader) {
      PrefetchBlockKey k1{mount_id, path, aligned_block_offset, object_epoch};
      if (spilled_index_.find(k1) != spilled_index_.end()) return true;
      if (aligned_block_offset != offset) {
        PrefetchBlockKey k2{mount_id, path, offset, object_epoch};
        if (spilled_index_.find(k2) != spilled_index_.end()) return true;
      }
    }
    return false;
  }

  // Demotes RAM blocks untouched for >= `idle_threshold_ms` (default 60s):
  //   - P26 (P0-10, TosFuse 049cbc71c): kRevisitOnly speculative blocks are
  //     NEVER spilled to disk (dropped cleanly in RAM to eliminate SSD wear).
  //   - Active blocks pass shared_ptr<const std::string> off-lock (zero data
  //     copy while holding mu_) and honor per-mount scoped spill callbacks.
  //   - Set max_spill_blocks > 0 (e.g. 1 on periodic ticks) to bound per-cycle
  //     disk spill bursts; 0 = spill all eligible active blocks.
  //   - P46-9 fixes:
  //     (1) Reverse-iterate `active_lru_` (`rbegin()` -> `rend()`) so oldest
  //         LRU idle blocks spill first instead of MRU blocks.
  //     (2) Re-verify entry existence, `entry_version`, `last_access_ms`, AND
  //         `tier == kActiveWindow` after out-of-lock spill I/O.
  //     (3) Reclaim/delete any orphan disk spill block outside `mu_` when the
  //         entry was concurrently accessed, demoted, replaced, or invalidated.
  //     (4) Evict the idle RAM block directly if disk spill write fails so it
  //         is never permanently pinned in RAM.
  size_t demote_idle_ram_blocks(
      uint64_t idle_threshold_ms = kDefaultIdleDemoteMs,
      const SpillCallback &spill_fn = {}, uint64_t override_now_ms = 0,
      size_t max_spill_blocks = 0,
      const SpillDeleteCallback &spill_delete_fn = {}) {
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    struct PendingSpill {
      PrefetchBlockKey key;
      std::shared_ptr<const std::string> data;
      uint64_t entry_version = 0;
      uint64_t snap_last_access_ms = 0;
      ScopedSpillCallback scoped_cb;
      SpillCallback legacy_cb;
      ScopedSpillDeleteCallback scoped_del_cb;
      SpillDeleteCallback legacy_del_cb;
    };
    std::vector<PendingSpill> candidates;
    size_t ram_dropped = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      // Drop idle kRevisitOnly blocks in RAM only (never spill to disk!).
      for (auto it = revisit_lru_.begin(); it != revisit_lru_.end();) {
        if (!it->spilled && now >= it->last_access_ms &&
            (now - it->last_access_ms) >= idle_threshold_ms) {
          auto cur = it++;
          remove_locked(Loc{PrefetchRetentionTier::kRevisitOnly, cur});
          evictions_revisit_.fetch_add(1, std::memory_order_relaxed);
        } else {
          ++it;
        }
      }
      // P46-9 (Bug 1): Iterate `active_lru_` in reverse (LRU -> MRU) so the
      // oldest idle blocks are demoted/spilled first.
      for (auto rit = active_lru_.rbegin(); rit != active_lru_.rend();) {
        if (max_spill_blocks > 0 && candidates.size() >= max_spill_blocks) {
          break;
        }
        auto &ent = *rit;
        if (!ent.spilled && ent.data && !ent.data->empty() &&
            now >= ent.last_access_ms &&
            (now - ent.last_access_ms) >= idle_threshold_ms) {
          ScopedSpillCallback scb;
          SpillCallback lcb;
          ScopedSpillDeleteCallback sdcb;
          SpillDeleteCallback ldcb;
          if (spill_fn) {
            lcb = spill_fn;
            ldcb = spill_delete_fn ? spill_delete_fn : spill_delete_cb_;
          } else {
            auto mit = mount_spill_cbs_.find(ent.key.mount_id);
            if (mit != mount_spill_cbs_.end()) {
              scb = mit->second;
              auto mdit = mount_spill_delete_cbs_.find(ent.key.mount_id);
              if (mdit != mount_spill_delete_cbs_.end()) {
                sdcb = mdit->second;
              } else if (default_scoped_spill_delete_cb_) {
                sdcb = default_scoped_spill_delete_cb_;
              } else {
                ldcb = spill_delete_fn ? spill_delete_fn : spill_delete_cb_;
              }
            } else if (default_scoped_spill_cb_) {
              scb = default_scoped_spill_cb_;
              sdcb = default_scoped_spill_delete_cb_;
              if (!sdcb) {
                ldcb = spill_delete_fn ? spill_delete_fn : spill_delete_cb_;
              }
            } else {
              lcb = spill_cb_;
              ldcb = spill_delete_fn ? spill_delete_fn : spill_delete_cb_;
            }
          }
          if (!scb && !lcb) {
            // P38-3: When no disk spill callback is configured, drop idle
            // active blocks directly from RAM so idle mounts release memory.
            auto cur = std::prev(rit.base());
            auto next_base = rit.base();
            remove_locked(Loc{PrefetchRetentionTier::kActiveWindow, cur});
            rit = std::list<BlockEntry>::reverse_iterator(next_base);
            evictions_active_.fetch_add(1, std::memory_order_relaxed);
            ram_dropped++;
            continue;
          }
          candidates.push_back(PendingSpill{
              ent.key, ent.data, ent.entry_version, ent.last_access_ms,
              std::move(scb), std::move(lcb), std::move(sdcb),
              std::move(ldcb)});
        }
        ++rit;
      }
    }

    size_t demoted = ram_dropped;
    for (const auto &c : candidates) {
      bool ok = c.scoped_cb
                    ? c.scoped_cb(c.key.mount_id, c.key.path, c.key.offset,
                                  c.key.object_epoch, *c.data)
                    : c.legacy_cb(c.key.path, c.key.offset, *c.data);
      bool cleanup_orphan = false;
      std::vector<SpillDel> trimmed_dels;
      {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = index_.find(c.key);
        // P46-9 (Bug 2): Strictly verify entry still exists, has matching
        // version and access timestamp, is NOT already spilled, AND is STILL
        // in `kActiveWindow` (not demoted to `kRevisitOnly`, promoted/hit,
        // replaced, or invalidated concurrently while spill I/O ran).
        const bool still_eligible =
            (it != index_.end() &&
             it->second.tier == PrefetchRetentionTier::kActiveWindow &&
             !it->second.it->spilled &&
             it->second.it->entry_version == c.entry_version &&
             it->second.it->last_access_ms == c.snap_last_access_ms &&
             now >= it->second.it->last_access_ms &&
             (now - it->second.it->last_access_ms) >= idle_threshold_ms);
        if (!ok) {
          // P46-9 (Bug 4): Disk spill failed -> evict the still-idle active
          // RAM block directly so RAM is reclaimed instead of staying pinned.
          if (still_eligible) {
            remove_locked(it->second);
            evictions_active_.fetch_add(1, std::memory_order_relaxed);
            spill_failure_evictions_.fetch_add(1, std::memory_order_relaxed);
            demoted++;
          }
          continue;
        }
        if (still_eligible) {
          PrefetchBlockKey spilled_key = it->second.it->key;
          remove_locked(it->second);
          record_spilled_key_locked(spilled_key, &trimmed_dels,
                                    c.legacy_del_cb);
          idle_demotions_to_spill_.fetch_add(1, std::memory_order_relaxed);
          demoted++;
        } else {
          // P46-9 (Bug 3): Concurrent access/demotion/invalidation occurred
          // while spilling; refuse to publish stale spill metadata and reclaim
          // the newly written orphan disk block outside `mu_`.
          cleanup_orphan = true;
        }
      }
      run_spill_deletes_unlocked(trimmed_dels);
      if (cleanup_orphan) {
        if (c.scoped_del_cb) {
          c.scoped_del_cb(c.key.mount_id, c.key.path, c.key.offset,
                          c.key.object_epoch);
        } else if (c.legacy_del_cb) {
          c.legacy_del_cb(c.key.path, c.key.offset);
        }
        orphan_spill_cleanups_.fetch_add(1, std::memory_order_relaxed);
      }
    }
    return demoted;
  }

  size_t invalidate_path(uint64_t mount_id, const std::string &path) {
    struct SpillDel {
      PrefetchBlockKey key;
      ScopedSpillDeleteCallback scoped_cb;
      SpillDeleteCallback legacy_cb;
    };
    std::vector<SpillDel> spill_dels;
    size_t removed = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      // P42-5: O(blocks_in_file) invalidation via secondary (mount_id, path) index.
      StreamKey sk{mount_id, path};
      auto pit = path_index_.find(sk);
      if (pit != path_index_.end()) {
        std::vector<PrefetchBlockKey> keys(pit->second.begin(),
                                           pit->second.end());
        for (const auto &k : keys) {
          auto iit = index_.find(k);
          if (iit != index_.end()) {
            remove_locked(iit->second);
            ++removed;
          }
        }
      }
      auto spit = spilled_path_index_.find(sk);
      if (spit != spilled_path_index_.end()) {
        ScopedSpillDeleteCallback sdcb;
        auto mdit = mount_spill_delete_cbs_.find(mount_id);
        if (mdit != mount_spill_delete_cbs_.end()) {
          sdcb = mdit->second;
        } else if (default_scoped_spill_delete_cb_) {
          sdcb = default_scoped_spill_delete_cb_;
        }
        std::vector<PrefetchBlockKey> skeys(spit->second.begin(),
                                            spit->second.end());
        for (const auto &k : skeys) {
          erase_spilled_key_locked(k);
          if (sdcb || spill_delete_cb_) {
            spill_dels.push_back(SpillDel{k, sdcb, spill_delete_cb_});
          }
          ++removed;
        }
      }
    }
    // P64 (G63-P0-11): Purge underlying O_TMPFILE spill blocks outside mu_.
    for (const auto &d : spill_dels) {
      if (d.scoped_cb) {
        d.scoped_cb(d.key.mount_id, d.key.path, d.key.offset,
                    d.key.object_epoch);
      } else if (d.legacy_cb) {
        d.legacy_cb(d.key.path, d.key.offset);
      }
    }
    if (removed > 0) {
      invalidations_.fetch_add(removed, std::memory_order_relaxed);
    }
    return removed;
  }

  size_t invalidate_prefix(uint64_t mount_id, std::string_view prefix) {
    if (prefix.empty()) return 0;
    struct SpillDel {
      PrefetchBlockKey key;
      ScopedSpillDeleteCallback scoped_cb;
      SpillDeleteCallback legacy_cb;
    };
    std::vector<SpillDel> spill_dels;
    size_t removed = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto matches_prefix = [prefix](const std::string &p) {
        if (p.size() < prefix.size()) return false;
        if (p.compare(0, prefix.size(), prefix.data(), prefix.size()) != 0) {
          return false;
        }
        return p.size() == prefix.size() || prefix.back() == '/' ||
               p[prefix.size()] == '/';
      };
      auto sweep = [&](std::list<BlockEntry> &lst) {
        for (auto it = lst.begin(); it != lst.end();) {
          if (it->key.mount_id == mount_id && matches_prefix(it->key.path)) {
            auto cur = it++;
            remove_locked(Loc{cur->tier, cur});
            ++removed;
          } else {
            ++it;
          }
        }
      };
      sweep(active_lru_);
      sweep(revisit_lru_);
      ScopedSpillDeleteCallback sdcb;
      auto mdit = mount_spill_delete_cbs_.find(mount_id);
      if (mdit != mount_spill_delete_cbs_.end()) {
        sdcb = mdit->second;
      } else if (default_scoped_spill_delete_cb_) {
        sdcb = default_scoped_spill_delete_cb_;
      }
      for (auto it = spilled_lru_.begin(); it != spilled_lru_.end();) {
        if (it->mount_id == mount_id && matches_prefix(it->path)) {
          auto cur = it++;
          PrefetchBlockKey victim = *cur;
          erase_spilled_key_locked(victim);
          if (sdcb || spill_delete_cb_) {
            spill_dels.push_back(SpillDel{victim, sdcb, spill_delete_cb_});
          }
          ++removed;
        } else {
          ++it;
        }
      }
    }
    for (const auto &d : spill_dels) {
      if (d.scoped_cb) {
        d.scoped_cb(d.key.mount_id, d.key.path, d.key.offset,
                    d.key.object_epoch);
      } else if (d.legacy_cb) {
        d.legacy_cb(d.key.path, d.key.offset);
      }
    }
    if (removed > 0) {
      invalidations_.fetch_add(removed, std::memory_order_relaxed);
    }
    return removed;
  }

  size_t invalidate_mount(uint64_t mount_id) {
    struct SpillDel {
      PrefetchBlockKey key;
      ScopedSpillDeleteCallback scoped_cb;
      SpillDeleteCallback legacy_cb;
    };
    std::vector<SpillDel> spill_dels;
    size_t removed = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto sweep = [&](std::list<BlockEntry> &lst) {
        for (auto it = lst.begin(); it != lst.end();) {
          if (it->key.mount_id == mount_id) {
            auto cur = it++;
            remove_locked(Loc{cur->tier, cur});
            ++removed;
          } else {
            ++it;
          }
        }
      };
      sweep(active_lru_);
      sweep(revisit_lru_);
      ScopedSpillDeleteCallback sdcb;
      auto mdit = mount_spill_delete_cbs_.find(mount_id);
      if (mdit != mount_spill_delete_cbs_.end()) {
        sdcb = mdit->second;
      } else if (default_scoped_spill_delete_cb_) {
        sdcb = default_scoped_spill_delete_cb_;
      }
      for (auto it = spilled_lru_.begin(); it != spilled_lru_.end();) {
        if (it->mount_id == mount_id) {
          auto cur = it++;
          PrefetchBlockKey victim = *cur;
          erase_spilled_key_locked(victim);
          if (sdcb || spill_delete_cb_) {
            spill_dels.push_back(SpillDel{victim, sdcb, spill_delete_cb_});
          }
          ++removed;
        } else {
          ++it;
        }
      }
    }
    for (const auto &d : spill_dels) {
      if (d.scoped_cb) {
        d.scoped_cb(d.key.mount_id, d.key.path, d.key.offset,
                    d.key.object_epoch);
      } else if (d.legacy_cb) {
        d.legacy_cb(d.key.path, d.key.offset);
      }
    }
    if (removed > 0) {
      invalidations_.fetch_add(removed, std::memory_order_relaxed);
    }
    return removed;
  }

  void record_cold_lookahead_cancellation() {
    cold_lookahead_cancellations_.fetch_add(1, std::memory_order_relaxed);
  }

  // P34-1 (TosFuse 2c2a3ba0f): Zero-intermediate-allocation direct write from
  // SharedPrefetchPool slices into a target staging file descriptor, executing
  // `write_fn` strictly outside `mu_`.
  template <typename WriteSliceFn>
  bool write_range_direct(uint64_t mount_id, const std::string &path,
                          uint64_t offset, size_t count,
                          uint64_t aligned_block_offset, uint64_t object_epoch,
                          WriteSliceFn &&write_fn,
                          uint64_t override_now_ms = 0) {
    if (count == 0) return true;
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    std::shared_ptr<const std::string> single_hit;
    size_t single_rel = 0;
    std::vector<std::pair<std::shared_ptr<const std::string>, size_t>> parts;
    ScopedSpillReadCallback spill_scoped_rcb;
    SpillReadCallback spill_rcb;
    uint64_t spill_key_off = 0;
    bool has_spill_candidate = false;

    auto try_ram_key_locked = [&](uint64_t blk_off) -> bool {
      PrefetchBlockKey key{mount_id, path, blk_off, object_epoch};
      auto it = index_.find(key);
      if (it == index_.end()) return false;
      auto &loc = it->second;
      if (loc.it->spilled || !loc.it->data || offset < blk_off) return false;
      uint64_t rel = offset - blk_off;
      if (rel + count > loc.it->data->size()) return false;
      single_hit = loc.it->data;
      single_rel = static_cast<size_t>(rel);
      loc.it->last_access_ms = now;
      auto &lst = (loc.tier == PrefetchRetentionTier::kActiveWindow)
                      ? active_lru_
                      : revisit_lru_;
      lst.splice(lst.begin(), lst, loc.it);
      if (loc.tier == PrefetchRetentionTier::kActiveWindow) {
        hits_active_.fetch_add(1, std::memory_order_relaxed);
      } else {
        hits_revisit_.fetch_add(1, std::memory_order_relaxed);
      }
      return true;
    };

    {
      std::lock_guard<std::mutex> lk(mu_);
      bool matched = try_ram_key_locked(aligned_block_offset);
      if (!matched && aligned_block_offset != offset) {
        matched = try_ram_key_locked(offset);
      }
      if (!matched) {
        uint64_t cur = offset;
        const uint64_t end = offset + count;
        size_t total_got = 0;
        while (cur < end) {
          PrefetchBlockKey k{mount_id, path, cur, object_epoch};
          auto it = index_.find(k);
          if (it == index_.end() || it->second.it->spilled ||
              !it->second.it->data || it->second.it->data->empty()) {
            break;
          }
          size_t take =
              std::min<size_t>(it->second.it->data->size(), end - cur);
          parts.emplace_back(it->second.it->data, take);
          it->second.it->last_access_ms = now;
          cur += take;
          total_got += take;
        }
        if (total_got == count) {
          hits_active_.fetch_add(1, std::memory_order_relaxed);
          matched = true;
        } else {
          parts.clear();
        }
      }
      if (!matched) {
        ScopedSpillReadCallback scoped_rcb;
        auto mrit = mount_spill_read_cbs_.find(mount_id);
        if (mrit != mount_spill_read_cbs_.end()) {
          scoped_rcb = mrit->second;
        } else if (default_scoped_spill_read_cb_) {
          scoped_rcb = default_scoped_spill_read_cb_;
        }
        if (scoped_rcb || spill_read_cb_) {
          PrefetchBlockKey k1{mount_id, path, aligned_block_offset,
                              object_epoch};
          if (spilled_index_.find(k1) != spilled_index_.end()) {
            spill_scoped_rcb = std::move(scoped_rcb);
            spill_rcb = spill_read_cb_;
            spill_key_off = aligned_block_offset;
            has_spill_candidate = true;
          } else if (aligned_block_offset != offset) {
            PrefetchBlockKey k2{mount_id, path, offset, object_epoch};
            if (spilled_index_.find(k2) != spilled_index_.end()) {
              spill_scoped_rcb = std::move(scoped_rcb);
              spill_rcb = spill_read_cb_;
              spill_key_off = offset;
              has_spill_candidate = true;
            }
          }
        }
      }
    }

    if (single_hit) {
      return write_fn(single_hit->data() + single_rel, count, 0);
    }
    if (!parts.empty()) {
      size_t out_off = 0;
      for (const auto &p : parts) {
        if (!write_fn(p.first->data(), p.second, out_off)) return false;
        out_off += p.second;
      }
      return true;
    }
    if (has_spill_candidate && (spill_scoped_rcb || spill_rcb)) {
      std::string spilled_data;
      const bool ok =
          spill_scoped_rcb
              ? spill_scoped_rcb(mount_id, path, spill_key_off, object_epoch,
                                 &spilled_data)
              : spill_rcb(path, spill_key_off, &spilled_data);
      if (ok && offset >= spill_key_off) {
        uint64_t rel = offset - spill_key_off;
        if (rel + count <= spilled_data.size()) {
          hits_spill_.fetch_add(1, std::memory_order_relaxed);
          return write_fn(spilled_data.data() + rel, count, 0);
        }
      }
    }
    return false;
  }

  void clear() {
    std::lock_guard<std::mutex> lk(mu_);
    active_lru_.clear();
    revisit_lru_.clear();
    active_stream_counts_.clear();
    path_index_.clear();
    index_.clear();
    spilled_lru_.clear();
    spilled_index_.clear();
    spilled_path_index_.clear();
    active_ram_bytes_ = 0;
    revisit_ram_bytes_ = 0;
  }

  Stats stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    Stats s;
    s.budget_bytes = budget_bytes_;
    s.active_ram_bytes = active_ram_bytes_;
    s.revisit_ram_bytes = revisit_ram_bytes_;
    s.active_blocks = active_lru_.size();
    s.revisit_blocks = revisit_lru_.size();
    s.spilled_blocks = spilled_lru_.size();
    s.hits_active = hits_active_.load(std::memory_order_relaxed);
    s.hits_revisit = hits_revisit_.load(std::memory_order_relaxed);
    s.hits_spill = hits_spill_.load(std::memory_order_relaxed);
    s.evictions_revisit = evictions_revisit_.load(std::memory_order_relaxed);
    s.evictions_active = evictions_active_.load(std::memory_order_relaxed);
    s.idle_demotions_to_spill =
        idle_demotions_to_spill_.load(std::memory_order_relaxed);
    s.cold_lookahead_cancellations =
        cold_lookahead_cancellations_.load(std::memory_order_relaxed);
    s.invalidations = invalidations_.load(std::memory_order_relaxed);
    s.spilled_metadata_evictions =
        spilled_metadata_evictions_.load(std::memory_order_relaxed);
    s.active_capacity_leases = capacity_leases_.size();
    s.orphan_spill_cleanups =
        orphan_spill_cleanups_.load(std::memory_order_relaxed);
    s.spill_failure_evictions =
        spill_failure_evictions_.load(std::memory_order_relaxed);
    return s;
  }

 private:
  struct BlockEntry {
    PrefetchBlockKey key;
    std::shared_ptr<const std::string> data;
    uint64_t size = 0;
    PrefetchRetentionTier tier = PrefetchRetentionTier::kActiveWindow;
    uint64_t last_access_ms = 0;
    uint64_t entry_version = 0;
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

  struct StreamKey {
    uint64_t mount_id = 0;
    std::string path;
    bool operator==(const StreamKey &o) const {
      return mount_id == o.mount_id && path == o.path;
    }
  };
  struct StreamKeyHash {
    size_t operator()(const StreamKey &k) const {
      size_t h = std::hash<uint64_t>{}(k.mount_id);
      h ^= std::hash<std::string>{}(k.path) + 0x9e3779b97f4a7c15ULL + (h << 6) +
           (h >> 2);
      return h;
    }
  };

  void remove_locked(Loc loc) {
    const auto tier = loc.tier;
    const auto list_it = loc.it;
    auto &ent = *list_it;
    if (!ent.spilled) {
      if (tier == PrefetchRetentionTier::kActiveWindow) {
        active_ram_bytes_ =
            (active_ram_bytes_ >= ent.size) ? (active_ram_bytes_ - ent.size) : 0;
      } else {
        revisit_ram_bytes_ =
            (revisit_ram_bytes_ >= ent.size) ? (revisit_ram_bytes_ - ent.size) : 0;
      }
    }
    if (tier == PrefetchRetentionTier::kActiveWindow) {
      auto sit = active_stream_counts_.find(
          StreamKey{ent.key.mount_id, ent.key.path});
      if (sit != active_stream_counts_.end()) {
        if (sit->second <= 1) {
          active_stream_counts_.erase(sit);
        } else {
          sit->second--;
        }
      }
    }
    auto pit = path_index_.find(StreamKey{ent.key.mount_id, ent.key.path});
    if (pit != path_index_.end()) {
      pit->second.erase(ent.key);
      if (pit->second.empty()) path_index_.erase(pit);
    }
    index_.erase(ent.key);
    if (tier == PrefetchRetentionTier::kActiveWindow) {
      active_lru_.erase(list_it);
    } else {
      revisit_lru_.erase(list_it);
    }
  }

  void erase_spilled_key_locked(const PrefetchBlockKey &key) {
    auto it = spilled_index_.find(key);
    if (it != spilled_index_.end()) {
      spilled_lru_.erase(it->second);
      spilled_index_.erase(it);
      auto spit = spilled_path_index_.find(StreamKey{key.mount_id, key.path});
      if (spit != spilled_path_index_.end()) {
        spit->second.erase(key);
        if (spit->second.empty()) spilled_path_index_.erase(spit);
      }
    }
  }

  struct SpillDel {
    PrefetchBlockKey key;
    ScopedSpillDeleteCallback scoped_cb;
    SpillDeleteCallback legacy_cb;
  };

  void collect_spill_delete_locked(
      const PrefetchBlockKey &victim, std::vector<SpillDel> *out,
      const SpillDeleteCallback &fallback_legacy_cb = {}) const {
    if (!out) return;
    ScopedSpillDeleteCallback sdcb;
    auto mdit = mount_spill_delete_cbs_.find(victim.mount_id);
    if (mdit != mount_spill_delete_cbs_.end()) {
      sdcb = mdit->second;
    } else if (default_scoped_spill_delete_cb_) {
      sdcb = default_scoped_spill_delete_cb_;
    }
    SpillDeleteCallback ldcb =
        spill_delete_cb_ ? spill_delete_cb_ : fallback_legacy_cb;
    if (sdcb || ldcb) {
      out->push_back(SpillDel{victim, std::move(sdcb), std::move(ldcb)});
    }
  }

  static void run_spill_deletes_unlocked(const std::vector<SpillDel> &dels) {
    for (const auto &d : dels) {
      if (d.scoped_cb) {
        d.scoped_cb(d.key.mount_id, d.key.path, d.key.offset,
                    d.key.object_epoch);
      } else if (d.legacy_cb) {
        d.legacy_cb(d.key.path, d.key.offset);
      }
    }
  }

  void record_spilled_key_locked(
      const PrefetchBlockKey &key, std::vector<SpillDel> *trimmed_dels = nullptr,
      const SpillDeleteCallback &fallback_legacy_cb = {}) {
    erase_spilled_key_locked(key);
    if (max_spilled_entries_ == 0) {
      collect_spill_delete_locked(key, trimmed_dels, fallback_legacy_cb);
      return;
    }
    spilled_lru_.push_front(key);
    spilled_index_[key] = spilled_lru_.begin();
    spilled_path_index_[StreamKey{key.mount_id, key.path}].insert(key);
    trim_spilled_locked(trimmed_dels, fallback_legacy_cb);
  }

  // G71-P2-06: Collect trimmed spilled entries and return their delete
  // callbacks so callers purge orphaned spill blocks outside `mu_`.
  void trim_spilled_locked(
      std::vector<SpillDel> *trimmed_dels = nullptr,
      const SpillDeleteCallback &fallback_legacy_cb = {}) {
    while (spilled_lru_.size() > max_spilled_entries_) {
      auto last = std::prev(spilled_lru_.end());
      PrefetchBlockKey victim = *last;
      erase_spilled_key_locked(victim);
      collect_spill_delete_locked(victim, trimmed_dels, fallback_legacy_cb);
      spilled_metadata_evictions_.fetch_add(1, std::memory_order_relaxed);
    }
  }

  bool evict_to_budget_locked(uint64_t needed_bytes,
                              bool protect_active = false) {
    while (active_ram_bytes_ + revisit_ram_bytes_ + needed_bytes >
           budget_bytes_) {
      // Strictly evict kRevisitOnly blocks LRU-first before touching active!
      if (!revisit_lru_.empty()) {
        auto last = std::prev(revisit_lru_.end());
        remove_locked(Loc{PrefetchRetentionTier::kRevisitOnly, last});
        evictions_revisit_.fetch_add(1, std::memory_order_relaxed);
      } else if (!protect_active && !active_lru_.empty()) {
        // P27 (P1-3, TosFuse ba9165a46) + P34-1: O(1)-maintained
        // `active_stream_counts_` avoids rebuilding an unordered_map<string>
        // on every eviction under `mu_`.
        auto victim = std::prev(active_lru_.end());
        if (active_lru_.size() >= 3 && active_stream_counts_.size() >= 2) {
          const size_t equal_share = std::max<size_t>(
              1, active_lru_.size() / active_stream_counts_.size());
          for (auto rit = active_lru_.rbegin(); rit != active_lru_.rend();
               ++rit) {
            auto sit = active_stream_counts_.find(
                StreamKey{rit->key.mount_id, rit->key.path});
            if (sit != active_stream_counts_.end() &&
                sit->second > equal_share) {
              victim = std::next(rit).base();
              break;
            }
          }
        }
        remove_locked(Loc{PrefetchRetentionTier::kActiveWindow, victim});
        evictions_active_.fetch_add(1, std::memory_order_relaxed);
      } else {
        return false;
      }
    }
    return true;
  }

  void recompute_budget_locked() {
    if (capacity_leases_.empty()) {
      budget_bytes_ = base_budget_bytes_;
      return;
    }
    uint64_t mx = 0;
    for (const auto &kv : capacity_leases_) {
      if (kv.second > mx) mx = kv.second;
    }
    budget_bytes_ = (mx > 0) ? mx : base_budget_bytes_;
  }

  mutable std::mutex mu_;
  uint64_t budget_bytes_;
  uint64_t base_budget_bytes_ = kDefaultBudgetBytes;
  std::unordered_map<uint64_t, uint64_t> capacity_leases_;
  uint64_t active_ram_bytes_ = 0;
  uint64_t revisit_ram_bytes_ = 0;
  uint64_t next_entry_version_ = 1;
  size_t max_spilled_entries_ = kDefaultMaxSpilledEntries;
  std::list<BlockEntry> active_lru_;
  std::list<BlockEntry> revisit_lru_;
  std::unordered_map<StreamKey, size_t, StreamKeyHash> active_stream_counts_;
  std::unordered_map<
      StreamKey, std::unordered_set<PrefetchBlockKey, PrefetchBlockKeyHash>,
      StreamKeyHash>
      path_index_;
  std::unordered_map<PrefetchBlockKey, Loc, PrefetchBlockKeyHash> index_;
  std::list<PrefetchBlockKey> spilled_lru_;
  std::unordered_map<PrefetchBlockKey, std::list<PrefetchBlockKey>::iterator,
                     PrefetchBlockKeyHash>
      spilled_index_;
  std::unordered_map<
      StreamKey, std::unordered_set<PrefetchBlockKey, PrefetchBlockKeyHash>,
      StreamKeyHash>
      spilled_path_index_;
  SpillCallback spill_cb_;
  SpillReadCallback spill_read_cb_;
  SpillDeleteCallback spill_delete_cb_;
  ScopedSpillCallback default_scoped_spill_cb_;
  ScopedSpillReadCallback default_scoped_spill_read_cb_;
  ScopedSpillDeleteCallback default_scoped_spill_delete_cb_;
  std::unordered_map<uint64_t, ScopedSpillCallback> mount_spill_cbs_;
  std::unordered_map<uint64_t, ScopedSpillReadCallback> mount_spill_read_cbs_;
  std::unordered_map<uint64_t, ScopedSpillDeleteCallback>
      mount_spill_delete_cbs_;

  std::atomic<uint64_t> hits_active_{0};
  std::atomic<uint64_t> hits_revisit_{0};
  std::atomic<uint64_t> hits_spill_{0};
  std::atomic<uint64_t> evictions_revisit_{0};
  std::atomic<uint64_t> evictions_active_{0};
  std::atomic<uint64_t> idle_demotions_to_spill_{0};
  std::atomic<uint64_t> cold_lookahead_cancellations_{0};
  std::atomic<uint64_t> invalidations_{0};
  std::atomic<uint64_t> spilled_metadata_evictions_{0};
  std::atomic<uint64_t> orphan_spill_cleanups_{0};
  std::atomic<uint64_t> spill_failure_evictions_{0};
};

}  // namespace OssFileSystem

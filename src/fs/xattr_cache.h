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
#include <chrono>
#include <cstdint>
#include <list>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace OssFileSystem {

// Epoch-versioned positive & negative extended-attribute cache (inspired by
// ByteFuse XAttrCache + TosFuse xattr negative caching).
//
// Each entry is bound to `(nodeid, object_epoch)` with a monotonic TTL so
// content overwrites, truncates, or remote revalidations automatically
// invalidate stale xattr results in O(1) without extra synchronization.
class XAttrCache {
 public:
  static constexpr size_t kDefaultMaxNodes = 16384;
  static constexpr size_t kMaxKeysPerNode = 64;
  static constexpr size_t kMaxValueBytes = 65536;
  static constexpr size_t kSmallBundledXattrMaxBytes = 4096;  // <= 4 KiB
  static constexpr uint64_t kDefaultTtlMs = 10000;

  // P30 (P1): Bundled <=4 KiB non-empty xattr population piggybacked onto
  // HEAD/GETATTR responses, plus WritebackXattrHazard fencing concurrent
  // writeback flushes against xattr mutations.
  size_t put_bundled_small_xattrs_if_epoch(
      uint64_t nodeid, uint64_t object_epoch, uint64_t expected_mut_epoch,
      const std::vector<std::pair<std::string, std::string>> &kvs,
      bool list_is_complete = true, uint64_t ttl_ms = 0) {
    if (expected_mut_epoch == kMutatingEpochSentinel) return 0;
    size_t total_bytes = 0;
    for (const auto &kv : kvs) {
      if (kv.first.empty() || is_dynamic_uncacheable_xattr(kv.first)) continue;
      total_bytes += kv.first.size() + kv.second.size();
    }
    if (total_bytes > kSmallBundledXattrMaxBytes) return 0;
    size_t stored = 0;
    std::vector<std::string> names;
    names.reserve(kvs.size());
    for (const auto &kv : kvs) {
      if (kv.first.empty() || is_dynamic_uncacheable_xattr(kv.first)) continue;
      if (put_value_if_epoch(nodeid, object_epoch, expected_mut_epoch, kv.first,
                             kv.second, ttl_ms)) {
        stored++;
      }
      names.push_back(kv.first);
    }
    if (list_is_complete) {
      (void)put_list_if_epoch(nodeid, object_epoch, expected_mut_epoch, names,
                              ttl_ms);
    }
    return stored;
  }

  // WritebackXattrHazard: records when an async writeback flush is active on
  // `nodeid` and detects if an xattr mutation raced with it so callers know
  // to re-apply or invalidate cached xattrs after the upload lands.
  uint64_t begin_writeback_flush(uint64_t nodeid) {
    auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto &mb = sh.mutation_barriers[nodeid];
    if (mb.barrier_seq < sh.evicted_barrier_floor) {
      mb.barrier_seq = sh.evicted_barrier_floor;
    }
    mb.writeback_active++;
    return mb.barrier_seq;
  }

  bool end_writeback_flush_and_check_hazard(uint64_t nodeid,
                                            uint64_t start_barrier_seq) {
    auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto it = sh.mutation_barriers.find(nodeid);
    if (it == sh.mutation_barriers.end()) return false;
    if (it->second.writeback_active > 0) it->second.writeback_active--;
    const bool hazard =
        (it->second.barrier_seq != start_barrier_seq) ||
        (it->second.active_writers > 0);
    if (hazard) {
      auto cit = sh.index.find(nodeid);
      if (cit != sh.index.end()) {
        erase_locked(sh, cit);
        invalidations_.fetch_add(1, std::memory_order_relaxed);
      }
    }
    prune_mutation_barriers_locked(sh);
    return hazard;
  }

  enum class LookupResult : uint8_t {
    kMiss = 0,
    kHitValue = 1,
    kHitNegative = 2,
  };

  struct Stats {
    uint64_t positive_hits = 0;
    uint64_t negative_hits = 0;
    uint64_t list_hits = 0;
    uint64_t misses = 0;
    uint64_t invalidations = 0;
    size_t cached_nodes = 0;
  };

  static constexpr size_t kNumShards = 16;

  explicit XAttrCache(size_t max_nodes = kDefaultMaxNodes,
                      uint64_t default_ttl_ms = kDefaultTtlMs)
      : max_nodes_(max_nodes > 0 ? max_nodes : kDefaultMaxNodes),
        max_nodes_per_shard_(std::max<size_t>(
            1, (max_nodes_ + kNumShards - 1) / kNumShards)),
        default_ttl_ms_(default_ttl_ms) {}

  static bool is_system_or_security_xattr(std::string_view name) {
    return name.compare(0, 9, "security.") == 0 ||
           name.compare(0, 7, "system.") == 0;
  }

  static bool is_dynamic_uncacheable_xattr(std::string_view name) {
    return name == "user.clouddrive.local_cache_path";
  }

  LookupResult get(uint64_t nodeid, uint64_t object_epoch, std::string_view key,
                   std::string *val_out) {
    if (key.empty() || is_dynamic_uncacheable_xattr(key)) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      return LookupResult::kMiss;
    }
    const uint64_t now = now_ms();
    auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto it = sh.index.find(nodeid);
    if (it == sh.index.end()) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      return LookupResult::kMiss;
    }
    NodeEntry &ent = *(it->second);
    if (ent.object_epoch != object_epoch || now > ent.expire_ms) {
      erase_locked(sh, it);
      misses_.fetch_add(1, std::memory_order_relaxed);
      return LookupResult::kMiss;
    }
    touch_locked(sh, it->second);
    std::string kstr(key);
    auto vit = ent.values.find(kstr);
    if (vit != ent.values.end()) {
      if (val_out) *val_out = vit->second;
      positive_hits_.fetch_add(1, std::memory_order_relaxed);
      return LookupResult::kHitValue;
    }
    if (ent.missing_keys.find(kstr) != ent.missing_keys.end()) {
      negative_hits_.fetch_add(1, std::memory_order_relaxed);
      return LookupResult::kHitNegative;
    }
    if (ent.list_complete) {
      // Complete xattr name list is known for this epoch: any unlisted key
      // cannot exist.
      bool found = false;
      for (const auto &n : ent.listed_names) {
        if (n == key) {
          found = true;
          break;
        }
      }
      if (!found) {
        negative_hits_.fetch_add(1, std::memory_order_relaxed);
        return LookupResult::kHitNegative;
      }
    }
    misses_.fetch_add(1, std::memory_order_relaxed);
    return LookupResult::kMiss;
  }

  // P17 (P0-5) / P23 (P0-12): Per-node monotonic mutation barrier with
  // explicit `active_writers` refcount so overlapping concurrent mutations
  // (M1 + M2) can NEVER reopen caching prematurely when M1 completes before M2.
  static constexpr uint64_t kMutatingEpochSentinel = UINT64_MAX;

  uint64_t begin_mutation(uint64_t nodeid) {
    auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto it = sh.index.find(nodeid);
    if (it != sh.index.end()) {
      erase_locked(sh, it);
      invalidations_.fetch_add(1, std::memory_order_relaxed);
    }
    auto &mb = sh.mutation_barriers[nodeid];
    if (mb.barrier_seq < sh.evicted_barrier_floor) {
      mb.barrier_seq = sh.evicted_barrier_floor;
    }
    mb.active_writers++;
    mb.barrier_seq++;
    if (mb.barrier_seq == kMutatingEpochSentinel) mb.barrier_seq = 1;
    return mb.barrier_seq;
  }

  void end_mutation(uint64_t nodeid) {
    auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto it = sh.mutation_barriers.find(nodeid);
    if (it == sh.mutation_barriers.end()) return;
    if (it->second.active_writers > 0) {
      it->second.active_writers--;
    }
    it->second.barrier_seq++;
    if (it->second.barrier_seq == kMutatingEpochSentinel) {
      it->second.barrier_seq = 1;
    }
    prune_mutation_barriers_locked(sh);
  }

  // P26 (P0-15) + P38-5: Advance per-node refill epoch on ERANGE / listxattr
  // refresh / conflict invalidation and bound `mutation_barriers` map growth.
  void bump_refill_epoch(uint64_t nodeid) {
    auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto &mb = sh.mutation_barriers[nodeid];
    if (mb.barrier_seq < sh.evicted_barrier_floor) {
      mb.barrier_seq = sh.evicted_barrier_floor;
    }
    mb.barrier_seq++;
    if (mb.barrier_seq == kMutatingEpochSentinel) mb.barrier_seq = 1;
    prune_mutation_barriers_locked(sh);
  }

  uint64_t read_mutation_epoch(uint64_t nodeid) const {
    const auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto it = sh.mutation_barriers.find(nodeid);
    if (it == sh.mutation_barriers.end()) return sh.evicted_barrier_floor;
    if (it->second.active_writers > 0) return kMutatingEpochSentinel;
    return std::max(it->second.barrier_seq, sh.evicted_barrier_floor);
  }

  bool put_value_if_epoch(uint64_t nodeid, uint64_t object_epoch,
                          uint64_t expected_mut_epoch, std::string_view key,
                          std::string_view val, uint64_t ttl_ms = 0) {
    if (expected_mut_epoch == kMutatingEpochSentinel || key.empty() ||
        is_dynamic_uncacheable_xattr(key) || val.size() > kMaxValueBytes) {
      return false;
    }
    const uint64_t eff_ttl = ttl_ms > 0 ? ttl_ms : default_ttl_ms_;
    if (eff_ttl == 0) return false;
    const uint64_t exp = now_ms() + eff_ttl;
    auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto mit = sh.mutation_barriers.find(nodeid);
    if (mit != sh.mutation_barriers.end()) {
      const uint64_t eff_seq =
          std::max(mit->second.barrier_seq, sh.evicted_barrier_floor);
      if (mit->second.active_writers > 0 || eff_seq != expected_mut_epoch) {
        return false;
      }
    } else if (expected_mut_epoch != sh.evicted_barrier_floor) {
      return false;
    }
    NodeEntry *ent = get_or_reset_locked(sh, nodeid, object_epoch, exp,
                                         /*extend_ttl=*/false);
    if (!ent || ent->values.size() >= kMaxKeysPerNode) return false;
    std::string kstr(key);
    ent->missing_keys.erase(kstr);
    ent->values[std::move(kstr)] = std::string(val);
    return true;
  }

  bool put_negative_if_epoch(uint64_t nodeid, uint64_t object_epoch,
                             uint64_t expected_mut_epoch, std::string_view key,
                             uint64_t ttl_ms = 0) {
    if (expected_mut_epoch == kMutatingEpochSentinel || key.empty() ||
        is_dynamic_uncacheable_xattr(key)) {
      return false;
    }
    const uint64_t eff_ttl = ttl_ms > 0 ? ttl_ms : default_ttl_ms_;
    if (eff_ttl == 0) return false;
    const uint64_t exp = now_ms() + eff_ttl;
    auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto mit = sh.mutation_barriers.find(nodeid);
    if (mit != sh.mutation_barriers.end()) {
      const uint64_t eff_seq =
          std::max(mit->second.barrier_seq, sh.evicted_barrier_floor);
      if (mit->second.active_writers > 0 || eff_seq != expected_mut_epoch) {
        return false;
      }
    } else if (expected_mut_epoch != sh.evicted_barrier_floor) {
      return false;
    }
    NodeEntry *ent = get_or_reset_locked(sh, nodeid, object_epoch, exp,
                                         /*extend_ttl=*/false);
    if (!ent || ent->missing_keys.size() >= kMaxKeysPerNode) return false;
    std::string kstr(key);
    ent->values.erase(kstr);
    ent->missing_keys.insert(std::move(kstr));
    return true;
  }

  bool put_list_if_epoch(uint64_t nodeid, uint64_t object_epoch,
                         uint64_t expected_mut_epoch,
                         const std::vector<std::string> &names,
                         uint64_t ttl_ms = 0) {
    if (expected_mut_epoch == kMutatingEpochSentinel ||
        names.size() > kMaxKeysPerNode) {
      return false;
    }
    const uint64_t eff_ttl = ttl_ms > 0 ? ttl_ms : default_ttl_ms_;
    if (eff_ttl == 0) return false;
    const uint64_t exp = now_ms() + eff_ttl;
    auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto mit = sh.mutation_barriers.find(nodeid);
    if (mit != sh.mutation_barriers.end()) {
      const uint64_t eff_seq =
          std::max(mit->second.barrier_seq, sh.evicted_barrier_floor);
      if (mit->second.active_writers > 0 || eff_seq != expected_mut_epoch) {
        return false;
      }
    } else if (expected_mut_epoch != sh.evicted_barrier_floor) {
      return false;
    }
    NodeEntry *ent = get_or_reset_locked(sh, nodeid, object_epoch, exp,
                                         /*extend_ttl=*/true);
    if (!ent) return false;
    apply_list_reconcile_locked(*ent, names);
    return true;
  }

  // P24 (P1-12) + P27 (P1-4): Sharded reconciliation against observed remote
  // xattr key lists.
  size_t invalidate_list_conflicts(uint64_t nodeid, uint64_t object_epoch,
                                   const std::vector<std::string> &listed) {
    auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto mit = sh.mutation_barriers.find(nodeid);
    if (mit != sh.mutation_barriers.end() && mit->second.active_writers > 0) {
      return 0;
    }
    auto it = sh.index.find(nodeid);
    if (it == sh.index.end()) return 0;
    NodeEntry &ent = *(it->second);
    if (ent.object_epoch != object_epoch) return 0;
    size_t conflicts = 0;
    auto contains = [&](const std::string &k) {
      for (const auto &n : listed) {
        if (n == k) return true;
      }
      return false;
    };
    for (auto vit = ent.values.begin(); vit != ent.values.end();) {
      if (!contains(vit->first)) {
        vit = ent.values.erase(vit);
        ++conflicts;
      } else {
        ++vit;
      }
    }
    for (auto nit = ent.missing_keys.begin(); nit != ent.missing_keys.end();) {
      if (contains(*nit)) {
        nit = ent.missing_keys.erase(nit);
        ++conflicts;
      } else {
        ++nit;
      }
    }
    if (conflicts > 0) {
      ent.list_complete = false;
      invalidations_.fetch_add(conflicts, std::memory_order_relaxed);
    }
    return conflicts;
  }

  // P27 (P1-4, ByteFuse InvalidateObservedValueConflicts): Reconcile cached
  // values AND negative tombstones against authoritative observed `(key, val)`
  // pairs (evicting entries whose remote values changed!).
  size_t invalidate_observed_value_conflicts(
      uint64_t nodeid, uint64_t object_epoch,
      const std::vector<std::pair<std::string, std::string>> &observed_kvs,
      bool complete_snapshot = false, bool check_positive_values = true) {
    auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto mit = sh.mutation_barriers.find(nodeid);
    if (mit != sh.mutation_barriers.end() && mit->second.active_writers > 0) {
      return 0;
    }
    auto it = sh.index.find(nodeid);
    if (it == sh.index.end()) return 0;
    NodeEntry &ent = *(it->second);
    if (ent.object_epoch != object_epoch) return 0;
    size_t conflicts = 0;
    std::unordered_set<std::string> observed_keys;
    if (complete_snapshot) {
      observed_keys.reserve(observed_kvs.size());
    }
    for (const auto &kv : observed_kvs) {
      if (complete_snapshot) observed_keys.insert(kv.first);
      if (check_positive_values) {
        auto vit = ent.values.find(kv.first);
        if (vit != ent.values.end() && vit->second != kv.second) {
          ent.values.erase(vit);
          ++conflicts;
        }
      }
      if (ent.missing_keys.erase(kv.first) > 0) {
        ++conflicts;
      }
    }
    if (complete_snapshot) {
      // P29 (P0-17): Evict cached positive entries whose keys vanished from
      // the authoritative remote xattr snapshot.
      for (auto vit = ent.values.begin(); vit != ent.values.end();) {
        if (observed_keys.find(vit->first) == observed_keys.end()) {
          vit = ent.values.erase(vit);
          ++conflicts;
        } else {
          ++vit;
        }
      }
    }
    if (conflicts > 0) {
      ent.list_complete = false;
      invalidations_.fetch_add(conflicts, std::memory_order_relaxed);
    }
    return conflicts;
  }

  void put_value(uint64_t nodeid, uint64_t object_epoch, std::string_view key,
                 std::string_view val, uint64_t ttl_ms = 0) {
    if (key.empty() || is_dynamic_uncacheable_xattr(key) ||
        val.size() > kMaxValueBytes) {
      return;
    }
    const uint64_t eff_ttl = ttl_ms > 0 ? ttl_ms : default_ttl_ms_;
    if (eff_ttl == 0) return;
    const uint64_t exp = now_ms() + eff_ttl;
    auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    NodeEntry *ent = get_or_reset_locked(sh, nodeid, object_epoch, exp,
                                         /*extend_ttl=*/false);
    if (!ent || ent->values.size() >= kMaxKeysPerNode) return;
    std::string kstr(key);
    ent->missing_keys.erase(kstr);
    ent->values[std::move(kstr)] = std::string(val);
  }

  void put_negative(uint64_t nodeid, uint64_t object_epoch,
                    std::string_view key, uint64_t ttl_ms = 0) {
    if (key.empty() || is_dynamic_uncacheable_xattr(key)) return;
    const uint64_t eff_ttl = ttl_ms > 0 ? ttl_ms : default_ttl_ms_;
    if (eff_ttl == 0) return;
    const uint64_t exp = now_ms() + eff_ttl;
    auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    NodeEntry *ent = get_or_reset_locked(sh, nodeid, object_epoch, exp,
                                         /*extend_ttl=*/false);
    if (!ent || ent->missing_keys.size() >= kMaxKeysPerNode) return;
    std::string kstr(key);
    ent->values.erase(kstr);
    ent->missing_keys.insert(std::move(kstr));
  }

  bool get_list(uint64_t nodeid, uint64_t object_epoch,
                std::vector<std::string> *names_out) {
    const uint64_t now = now_ms();
    auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto it = sh.index.find(nodeid);
    if (it == sh.index.end()) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    NodeEntry &ent = *(it->second);
    if (ent.object_epoch != object_epoch || now > ent.expire_ms) {
      erase_locked(sh, it);
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    if (!ent.list_complete) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    touch_locked(sh, it->second);
    if (names_out) *names_out = ent.listed_names;
    list_hits_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  void put_list(uint64_t nodeid, uint64_t object_epoch,
                const std::vector<std::string> &names, uint64_t ttl_ms = 0) {
    if (names.size() > kMaxKeysPerNode) return;
    const uint64_t eff_ttl = ttl_ms > 0 ? ttl_ms : default_ttl_ms_;
    if (eff_ttl == 0) return;
    const uint64_t exp = now_ms() + eff_ttl;
    auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    NodeEntry *ent = get_or_reset_locked(sh, nodeid, object_epoch, exp,
                                         /*extend_ttl=*/true);
    if (!ent) return;
    apply_list_reconcile_locked(*ent, names);
  }

  void invalidate_node(uint64_t nodeid) {
    auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto it = sh.index.find(nodeid);
    if (it != sh.index.end()) {
      erase_locked(sh, it);
      invalidations_.fetch_add(1, std::memory_order_relaxed);
    }
  }

  void invalidate_key(uint64_t nodeid, std::string_view key) {
    auto &sh = shard_for(nodeid);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto it = sh.index.find(nodeid);
    if (it == sh.index.end()) return;
    NodeEntry &ent = *(it->second);
    std::string kstr(key);
    ent.values.erase(kstr);
    ent.missing_keys.erase(kstr);
    ent.list_complete = false;
    ent.listed_names.clear();
    invalidations_.fetch_add(1, std::memory_order_relaxed);
  }

  void clear() {
    for (auto &sh : shards_) {
      std::lock_guard<std::mutex> lk(sh.mu);
      sh.lru.clear();
      sh.index.clear();
    }
  }

  Stats stats() const {
    Stats s;
    s.positive_hits = positive_hits_.load(std::memory_order_relaxed);
    s.negative_hits = negative_hits_.load(std::memory_order_relaxed);
    s.list_hits = list_hits_.load(std::memory_order_relaxed);
    s.misses = misses_.load(std::memory_order_relaxed);
    s.invalidations = invalidations_.load(std::memory_order_relaxed);
    for (const auto &sh : shards_) {
      std::lock_guard<std::mutex> lk(sh.mu);
      s.cached_nodes += sh.index.size();
    }
    return s;
  }

 private:
  struct NodeEntry {
    uint64_t nodeid = 0;
    uint64_t object_epoch = 0;
    uint64_t expire_ms = 0;
    bool list_complete = false;
    std::vector<std::string> listed_names;
    std::unordered_map<std::string, std::string> values;
    std::unordered_set<std::string> missing_keys;
  };

  using LruList = std::list<NodeEntry>;

  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  // P17 (P0-5): Reconcile authoritative listxattr result against cached
  // per-key values and negative tombstones so contradicting entries are evicted.
  static void apply_list_reconcile_locked(
      NodeEntry &ent, const std::vector<std::string> &names) {
    std::unordered_set<std::string> name_set(names.begin(), names.end());
    for (auto vit = ent.values.begin(); vit != ent.values.end();) {
      if (name_set.find(vit->first) == name_set.end()) {
        vit = ent.values.erase(vit);
      } else {
        ++vit;
      }
    }
    for (const auto &n : names) {
      ent.missing_keys.erase(n);
    }
    ent.listed_names = names;
    ent.list_complete = true;
  }

  struct MutationBarrier {
    uint32_t active_writers = 0;
    uint32_t writeback_active = 0;
    uint64_t barrier_seq = 0;
  };

  struct Shard {
    mutable std::mutex mu;
    LruList lru;
    std::unordered_map<uint64_t, LruList::iterator> index;
    std::unordered_map<uint64_t, MutationBarrier> mutation_barriers;
    // P57 (N-P0-12): Monotonic floor preserved across idle barrier pruning so
    // an evicted node's effective barrier epoch NEVER regresses to 0 and an
    // in-flight stale getxattr can never resurrect outdated values.
    uint64_t evicted_barrier_floor = 0;
  };

  Shard &shard_for(uint64_t nodeid) {
    return shards_[nodeid & (kNumShards - 1)];
  }
  const Shard &shard_for(uint64_t nodeid) const {
    return shards_[nodeid & (kNumShards - 1)];
  }

  static void touch_locked(Shard &sh, LruList::iterator lit) {
    if (lit != sh.lru.begin()) {
      sh.lru.splice(sh.lru.begin(), sh.lru, lit);
    }
  }

  static void erase_locked(
      Shard &sh, std::unordered_map<uint64_t, LruList::iterator>::iterator it) {
    sh.lru.erase(it->second);
    sh.index.erase(it);
  }

  void prune_mutation_barriers_locked(Shard &sh) {
    if (sh.mutation_barriers.size() <= max_nodes_per_shard_ * 2) return;
    for (auto mit = sh.mutation_barriers.begin();
         mit != sh.mutation_barriers.end() &&
         sh.mutation_barriers.size() > max_nodes_per_shard_;) {
      if (mit->second.active_writers == 0 &&
          mit->second.writeback_active == 0 &&
          sh.index.count(mit->first) == 0) {
        if (mit->second.barrier_seq > sh.evicted_barrier_floor) {
          sh.evicted_barrier_floor = mit->second.barrier_seq;
        }
        mit = sh.mutation_barriers.erase(mit);
      } else {
        ++mit;
      }
    }
  }

  NodeEntry *get_or_reset_locked(Shard &sh, uint64_t nodeid,
                                 uint64_t object_epoch, uint64_t expire_ms,
                                 bool extend_ttl) {
    const uint64_t now = now_ms();
    auto it = sh.index.find(nodeid);
    if (it != sh.index.end()) {
      NodeEntry &ent = *(it->second);
      const bool expired = (now > ent.expire_ms);
      if (!expired && object_epoch < ent.object_epoch) {
        // P29 (P0-17): Never allow a stale older-epoch writer to overwrite or
        // wipe a newer epoch's cached xattrs!
        return nullptr;
      }
      touch_locked(sh, it->second);
      if (ent.object_epoch != object_epoch || expired) {
        ent.object_epoch = object_epoch;
        ent.values.clear();
        ent.missing_keys.clear();
        ent.listed_names.clear();
        ent.list_complete = false;
        ent.expire_ms = expire_ms;
      } else if (extend_ttl) {
        ent.expire_ms = expire_ms;
      }
      return &ent;
    }
    while (sh.lru.size() >= max_nodes_per_shard_) {
      auto &back = sh.lru.back();
      sh.index.erase(back.nodeid);
      sh.lru.pop_back();
    }
    NodeEntry fresh;
    fresh.nodeid = nodeid;
    fresh.object_epoch = object_epoch;
    fresh.expire_ms = expire_ms;
    sh.lru.push_front(std::move(fresh));
    try {
      sh.index[nodeid] = sh.lru.begin();
    } catch (...) {
      sh.lru.pop_front();
      throw;
    }
    return &sh.lru.front();
  }

  size_t max_nodes_;
  size_t max_nodes_per_shard_;
  uint64_t default_ttl_ms_;
  std::array<Shard, kNumShards> shards_;

  std::atomic<uint64_t> positive_hits_{0};
  std::atomic<uint64_t> negative_hits_{0};
  std::atomic<uint64_t> list_hits_{0};
  std::atomic<uint64_t> misses_{0};
  std::atomic<uint64_t> invalidations_{0};
};

}  // namespace OssFileSystem

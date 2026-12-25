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
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <functional>
#include <limits>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

using std::lock_guard;
using std::mutex;
using std::unordered_map;

template <typename K>
struct LruKeyView {
  using type = K;

  static const type &to_view(const K &key) {
    return key;
  }
};

template <>
struct LruKeyView<std::string> {
  using type = std::string_view;

  static type to_view(const std::string &key) {
    return std::string_view(key);
  }
};

// List element: pair<Key, Value>.
// Map key: the VIEW of Key in List element.
// Map value: the iterator of the element in List.
template <typename K, typename V>
class LruMap {
 public:
  using KeyType = K;
  using KeyViewType = typename LruKeyView<K>::type;
  using ValueType = V;
  using ItemType = std::pair<K, V>;
  using ListType = std::list<ItemType>;
  using MapType = unordered_map<KeyViewType, typename ListType::iterator>;
  using Filter = std::function<bool(const KeyType &, const ValueType &)>;

 public:
  LruMap() = default;
  LruMap(size_t size, Filter validator)
      : max_size_(size), validator_(std::move(validator)) {}
  LruMap(size_t size) : LruMap(size, nullptr) {}
  LruMap(Filter validator)
      : LruMap(std::numeric_limits<size_t>::max(), std::move(validator)) {}

  ~LruMap() {
    ListType retired;
    {
      lock_guard<mutex> lock(mut_);
      map_.clear();
      retired.splice(retired.end(), list_);
    }
  }

  template <typename InsertValueType>
  void insert(const KeyType &key, InsertValueType &&value) {
    ListType pending;
    pending.emplace_front(key, std::forward<InsertValueType>(value));
    ListType retired;
    {
      lock_guard<mutex> lock(mut_);
      auto it = map_.find(key);
      if (it != map_.end()) {
        auto list_it = it->second;
        list_.splice(list_.begin(), list_, list_it);
        std::swap(list_it->second, pending.front().second);
        retired.splice(retired.end(), pending);
      } else {
        // Insert into map BEFORE splicing into list so std::bad_alloc during
        // map rehash never leaves an orphaned node in list_.
        map_.emplace(key_to_view(pending.front().first), pending.begin());
        list_.splice(list_.begin(), pending);
      }

      if (list_.size() > max_size_) {
        auto last_it = std::prev(list_.end());
        map_.erase(key_to_view(last_it->first));
        retired.splice(retired.end(), list_, last_it);
      }
    }
    // `retired` / `pending` destroy values strictly outside `mut_`.
  }

  // Trim the lru map to expect_size.
  size_t prune(size_t expect_size) {
    return prune_internal(expect_size, nullptr);
  }

  // Erase keys when evict_cond_cb(k, v) returns true.
  size_t prune(Filter evict_cond_cb) {
    return prune_internal(0, evict_cond_cb);
  }

  void erase(const KeyType &key) {
    ListType retired;
    {
      lock_guard<mutex> lock(mut_);
      auto it = map_.find(key);
      if (it != map_.end()) {
        erase_node_safely(it, &retired);
      }
    }
  }

  bool probe(const KeyType &key) {
    ListType retired;
    {
      lock_guard<mutex> lock(mut_);
      auto it = map_.find(key);
      if (it != map_.end()) {
        // Use it->second->first instead of it->first (could be string_view).
        if (validator_ && !validator_(it->second->first, it->second->second)) {
          erase_node_safely(it, &retired);
          return false;
        }

        list_.splice(list_.begin(), list_, it->second);
        assert(it->second == list_.begin());
        return true;
      }
    }
    return false;
  }

  bool find_and_erase(const KeyType &key, ValueType *value) {
    ListType found_node;
    ListType retired;
    {
      lock_guard<mutex> lock(mut_);
      auto it = map_.find(key);
      if (it != map_.end()) {
        if (validator_ && !validator_(it->second->first, it->second->second)) {
          erase_node_safely(it, &retired);
          return false;
        }
        erase_node_safely(it, &found_node);
      }
    }
    if (!found_node.empty()) {
      if (value) {
        if constexpr (std::is_move_assignable_v<ValueType>) {
          *value = std::move(found_node.front().second);
        } else {
          *value = found_node.front().second;
        }
      }
      return true;
    }
    return false;
  }

  size_t size() {
    lock_guard<mutex> lock(mut_);
    return list_.size();
  }

 private:
  // If evict_cond_cb is not set, erase keys in LRU mode until expect_size is
  // reached; otherwise, erase keys only when evict_cond_cb returns true.
  size_t prune_internal(size_t expect_size, Filter evict_cond_cb) {
    ListType retired;
    size_t evict_cnt = 0;
    {
      lock_guard<mutex> l(mut_);
      auto lit = list_.end();
      while (lit != list_.begin()) {
        if (list_.size() <= expect_size) break;

        --lit;
        KeyType &key = lit->first;
        ValueType &value = lit->second;

        if (evict_cond_cb && !evict_cond_cb(key, value)) continue;

        auto victim = lit;
        ++lit;
        map_.erase(key_to_view(key));
        retired.splice(retired.end(), list_, victim);
        evict_cnt++;
      }
    }
    return evict_cnt;
  }

  void erase_node_safely(typename MapType::iterator it, ListType *retired) {
    auto list_it = it->second;
    map_.erase(it);
    if (retired) {
      retired->splice(retired->end(), list_, list_it);
    } else {
      list_.erase(list_it);
    }
  }

  static decltype(auto) key_to_view(const KeyType &key) {
    return LruKeyView<K>::to_view(key);
  }

  size_t max_size_{std::numeric_limits<size_t>::max()};
  ListType list_;
  MapType map_;
  Filter validator_{nullptr};  // check if the kv is still valid
  mutex mut_;
};

// P31 + P35-8: 16-shard LRU cache that ALWAYS destroys evicted/overwritten/
// erased/pruned values OUTSIDE the shard mutex (preventing destructor
// lock-inversion and replacing single-mutex LruMap in NegativeCache and
// StagedInodeCache).
template <typename K, typename V, size_t kNumShards = 16>
class ShardedLruMap {
 public:
  using IsValidFunc = std::function<bool(const K &, const V &)>;
  using PrunePredicate = std::function<bool(const K &, const V &)>;

  explicit ShardedLruMap(size_t total_capacity = 4096,
                         IsValidFunc is_valid = nullptr)
      : max_total_cap_(total_capacity),
        per_shard_cap_(
            total_capacity == 0
                ? 0
                : std::max<size_t>(
                      1, (total_capacity + kNumShards - 1) / kNumShards)),
        is_valid_(std::move(is_valid)) {}

  explicit ShardedLruMap(IsValidFunc is_valid)
      : max_total_cap_(0), per_shard_cap_(0), is_valid_(std::move(is_valid)) {}

  template <typename Val>
  void insert(const K &key, Val &&val) {
    // Pre-allocate node outside shard mutex so std::bad_alloc never leaves
    // map/list inconsistent and destructor of replaced/evicted values always
    // runs outside `sh.mu`.
    std::list<std::pair<K, V>> pending;
    pending.emplace_front(key, std::forward<Val>(val));
    std::list<std::pair<K, V>> retired;
    {
      auto &sh = shard_for(key);
      std::lock_guard<std::mutex> lk(sh.mu);
      auto it = sh.map.find(key);
      if (it != sh.map.end()) {
        std::swap(it->second->second, pending.front().second);
        sh.list.splice(sh.list.begin(), sh.list, it->second);
        retired.splice(retired.end(), pending);
        sh.generation.fetch_add(1, std::memory_order_acq_rel);
      } else {
        // Insert into map FIRST; only splice into list after map.emplace
        // succeeds (noexcept splice, 100% OOM-safe).
        sh.map.emplace(pending.front().first, pending.begin());
        sh.list.splice(sh.list.begin(), pending);
        if (per_shard_cap_ > 0) {
          evict_to_cap_locked(sh, per_shard_cap_, &retired);
        }
        sh.generation.fetch_add(1, std::memory_order_acq_rel);
      }
    }
    // `retired` / `pending` run destructors strictly OUTSIDE `sh.mu`!
  }

  bool get(const K &key, V *out) {
    std::list<std::pair<K, V>> retired;
    std::optional<V> copy_out;
    bool found = false;
    {
      auto &sh = shard_for(key);
      std::lock_guard<std::mutex> lk(sh.mu);
      auto it = sh.map.find(key);
      if (it != sh.map.end()) {
        if (is_valid_ && !is_valid_(it->second->first, it->second->second)) {
          auto list_it = it->second;
          sh.pin_counts.erase(list_it->first);
          sh.map.erase(it);
          retired.splice(retired.end(), sh.list, list_it);
          sh.generation.fetch_add(1, std::memory_order_acq_rel);
        } else {
          sh.list.splice(sh.list.begin(), sh.list, it->second);
          if (out) copy_out.emplace(it->second->second);
          found = true;
        }
      }
    }
    if (found && out && copy_out.has_value()) {
      *out = std::move(*copy_out);
    }
    return found;
  }

  // P49 (P1-21, ByteFuse EntryCache::TryPeek): Non-blocking lock-free-attempt
  // read that never mutates LRU order or evicts; returns 0 on hit, -ENOENT on
  // miss/expired, or -EAGAIN when shard mutex is contended.
  int try_peek(const K &key, V *out) const {
    std::optional<V> copy_out;
    {
      const auto &sh = shard_for(key);
      std::unique_lock<std::mutex> lk(sh.mu, std::try_to_lock);
      if (!lk.owns_lock()) return -EAGAIN;
      auto it = sh.map.find(key);
      if (it == sh.map.end()) return -ENOENT;
      if (is_valid_ && !is_valid_(it->second->first, it->second->second)) {
        return -ENOENT;
      }
      if (out) copy_out.emplace(it->second->second);
    }
    if (out && copy_out.has_value()) {
      *out = std::move(*copy_out);
    }
    return 0;
  }

  bool probe(const K &key) {
    std::list<std::pair<K, V>> retired;
    bool found = false;
    {
      auto &sh = shard_for(key);
      std::lock_guard<std::mutex> lk(sh.mu);
      auto it = sh.map.find(key);
      if (it != sh.map.end()) {
        if (is_valid_ && !is_valid_(it->second->first, it->second->second)) {
          auto list_it = it->second;
          sh.pin_counts.erase(list_it->first);
          sh.map.erase(it);
          retired.splice(retired.end(), sh.list, list_it);
          sh.generation.fetch_add(1, std::memory_order_acq_rel);
        } else {
          sh.list.splice(sh.list.begin(), sh.list, it->second);
          found = true;
        }
      }
    }
    return found;
  }

  bool find_and_erase(const K &key, V *out) {
    std::list<std::pair<K, V>> retired;
    std::list<std::pair<K, V>> found_node;
    bool found = false;
    {
      auto &sh = shard_for(key);
      std::lock_guard<std::mutex> lk(sh.mu);
      auto it = sh.map.find(key);
      if (it != sh.map.end()) {
        auto list_it = it->second;
        bool valid = !is_valid_ || is_valid_(list_it->first, list_it->second);
        sh.pin_counts.erase(list_it->first);
        sh.map.erase(it);
        if (valid) {
          found_node.splice(found_node.end(), sh.list, list_it);
          found = true;
        } else {
          retired.splice(retired.end(), sh.list, list_it);
        }
        sh.generation.fetch_add(1, std::memory_order_acq_rel);
      }
    }
    if (found && out && !found_node.empty()) {
      *out = std::move(found_node.front().second);
    }
    return found;
  }

  bool erase(const K &key) {
    std::list<std::pair<K, V>> retired;
    bool removed = false;
    {
      auto &sh = shard_for(key);
      std::lock_guard<std::mutex> lk(sh.mu);
      auto it = sh.map.find(key);
      if (it != sh.map.end()) {
        auto list_it = it->second;
        sh.pin_counts.erase(list_it->first);
        sh.map.erase(it);
        retired.splice(retired.end(), sh.list, list_it);
        sh.generation.fetch_add(1, std::memory_order_acq_rel);
        removed = true;
      }
    }
    return removed;
  }

  // P71 (G71-P0-11): Atomic get-or-insert helper (destroys unused/evicted
  // values strictly outside the shard mutex). Returns true if inserted.
  template <typename Val>
  bool get_or_insert(const K &key, Val &&val, V *out = nullptr) {
    std::list<std::pair<K, V>> pending;
    pending.emplace_front(key, std::forward<Val>(val));
    std::list<std::pair<K, V>> retired;
    std::optional<V> copy_out;
    bool inserted = false;
    {
      auto &sh = shard_for(key);
      std::lock_guard<std::mutex> lk(sh.mu);
      auto it = sh.map.find(key);
      if (it != sh.map.end()) {
        if (is_valid_ && !is_valid_(it->second->first, it->second->second)) {
          auto list_it = it->second;
          sh.pin_counts.erase(list_it->first);
          sh.map.erase(it);
          retired.splice(retired.end(), sh.list, list_it);
        } else {
          sh.list.splice(sh.list.begin(), sh.list, it->second);
          if (out) copy_out.emplace(it->second->second);
          retired.splice(retired.end(), pending);
          goto done_locked;
        }
      }
      sh.map.emplace(pending.front().first, pending.begin());
      sh.list.splice(sh.list.begin(), pending);
      if (out) copy_out.emplace(sh.list.front().second);
      if (per_shard_cap_ > 0) {
        evict_to_cap_locked(sh, per_shard_cap_, &retired);
      }
      sh.generation.fetch_add(1, std::memory_order_acq_rel);
      inserted = true;
    done_locked:;
    }
    if (out && copy_out.has_value()) {
      *out = std::move(*copy_out);
    }
    return inserted;
  }

  // P71 (G71-P0-11): Conditional atomic delete matching `pred(k, v)`.
  template <typename Pred>
  bool delete_if(const K &key, Pred &&pred) {
    std::list<std::pair<K, V>> retired;
    bool removed = false;
    {
      auto &sh = shard_for(key);
      std::lock_guard<std::mutex> lk(sh.mu);
      auto it = sh.map.find(key);
      if (it != sh.map.end() && pred(it->second->first, it->second->second)) {
        auto list_it = it->second;
        sh.pin_counts.erase(list_it->first);
        sh.map.erase(it);
        retired.splice(retired.end(), sh.list, list_it);
        sh.generation.fetch_add(1, std::memory_order_acq_rel);
        removed = true;
      }
    }
    return removed;
  }

  uint64_t prune(const PrunePredicate &pred) {
    std::list<std::pair<K, V>> retired;
    uint64_t evicted = 0;
    for (auto &sh : shards_) {
      std::lock_guard<std::mutex> lk(sh.mu);
      uint64_t shard_evicted = 0;
      for (auto it = sh.list.begin(); it != sh.list.end();) {
        if (is_pinned_locked(sh, it->first)) {
          ++it;
          continue;
        }
        if (pred(it->first, it->second)) {
          auto victim = it++;
          sh.map.erase(victim->first);
          sh.pin_counts.erase(victim->first);
          retired.splice(retired.end(), sh.list, victim);
          ++shard_evicted;
        } else {
          ++it;
        }
      }
      if (shard_evicted > 0) {
        sh.generation.fetch_add(1, std::memory_order_acq_rel);
        evicted += shard_evicted;
      }
    }
    return evicted;
  }

  uint64_t prune(uint64_t left_cnt) {
    std::list<std::pair<K, V>> retired;
    uint64_t evicted = 0;
    if (left_cnt == 0) {
      for (auto &sh : shards_) {
        std::lock_guard<std::mutex> lk(sh.mu);
        size_t dropped = 0;
        if (sh.pin_counts.empty()) {
          dropped = sh.list.size();
          sh.map.clear();
          retired.splice(retired.end(), sh.list);
        } else {
          dropped = evict_to_cap_locked(sh, 0, &retired);
        }
        if (dropped > 0) {
          sh.generation.fetch_add(1, std::memory_order_acq_rel);
          evicted += dropped;
        }
      }
      return evicted;
    }
    // Pass 1: evict expired (unpinned) entries across all shards.
    if (is_valid_) {
      for (auto &sh : shards_) {
        std::lock_guard<std::mutex> lk(sh.mu);
        uint64_t shard_evicted = 0;
        for (auto it = sh.list.begin(); it != sh.list.end();) {
          if (is_pinned_locked(sh, it->first)) {
            ++it;
            continue;
          }
          if (!is_valid_(it->first, it->second)) {
            auto victim = it++;
            sh.map.erase(victim->first);
            sh.pin_counts.erase(victim->first);
            retired.splice(retired.end(), sh.list, victim);
            ++shard_evicted;
          } else {
            ++it;
          }
        }
        if (shard_evicted > 0) {
          sh.generation.fetch_add(1, std::memory_order_acq_rel);
          evicted += shard_evicted;
        }
      }
    }
    // Pass 2 (P38-8 + P71 G71-P0-11): Compute global total & evictable
    // (unpinned) counts across shards first so skewed hash distributions or
    // pinned entries never over-evict populated shards or evict pinned keys.
    std::array<size_t, kNumShards> evictable{};
    size_t total = 0;
    size_t total_evictable = 0;
    for (size_t i = 0; i < kNumShards; ++i) {
      std::lock_guard<std::mutex> lk(shards_[i].mu);
      const size_t sz_i = shards_[i].list.size();
      total += sz_i;
      size_t pinned_i = 0;
      for (const auto &pkv : shards_[i].pin_counts) {
        if (pkv.second > 0 && shards_[i].map.find(pkv.first) != shards_[i].map.end()) {
          ++pinned_i;
        }
      }
      evictable[i] = (sz_i > pinned_i) ? (sz_i - pinned_i) : 0;
      total_evictable += evictable[i];
    }
    if (total <= left_cnt || total_evictable == 0) {
      return evicted;
    }
    size_t excess = std::min(total - static_cast<size_t>(left_cnt),
                             total_evictable);
    // Distribute `excess` proportionally across shards with unpinned entries.
    std::array<size_t, kNumShards> evict_plan{};
    size_t planned = 0;
    for (size_t i = 0; i < kNumShards; ++i) {
      if (evictable[i] == 0) continue;
      size_t drop = static_cast<size_t>(
          (static_cast<uint64_t>(evictable[i]) * excess) / total_evictable);
      evict_plan[i] = std::min(drop, evictable[i]);
      planned += evict_plan[i];
    }
    while (planned < excess) {
      size_t best_idx = kNumShards;
      size_t best_rem = 0;
      for (size_t i = 0; i < kNumShards; ++i) {
        size_t rem_i = evictable[i] - evict_plan[i];
        if (rem_i > best_rem) {
          best_rem = rem_i;
          best_idx = i;
        }
      }
      if (best_idx == kNumShards) break;
      evict_plan[best_idx]++;
      planned++;
    }
    for (size_t i = 0; i < kNumShards; ++i) {
      size_t to_drop = evict_plan[i];
      if (to_drop == 0) continue;
      auto &sh = shards_[i];
      std::lock_guard<std::mutex> lk(sh.mu);
      size_t dropped = evict_n_unpinned_locked(sh, to_drop, &retired);
      if (dropped > 0) {
        sh.generation.fetch_add(1, std::memory_order_acq_rel);
        evicted += dropped;
      }
    }
    return evicted;
  }

  // P69 (G63-P1-25): Reference-pinning & ABA-safe generation counter APIs on
  // ShardedLruMap so active handles cannot be evicted underneath callers.
  bool pin(const K &key) {
    auto &sh = shard_for(key);
    std::lock_guard<std::mutex> lk(sh.mu);
    if (sh.map.find(key) == sh.map.end()) return false;
    sh.pin_counts[key]++;
    return true;
  }

  void unpin(const K &key) {
    auto &sh = shard_for(key);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto it = sh.pin_counts.find(key);
    if (it == sh.pin_counts.end()) return;
    if (it->second <= 1) {
      sh.pin_counts.erase(it);
    } else {
      it->second--;
    }
  }

  bool is_pinned(const K &key) const {
    const auto &sh = shard_for(key);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto it = sh.pin_counts.find(key);
    return it != sh.pin_counts.end() && it->second > 0;
  }

  uint64_t shard_generation(const K &key) const {
    return shard_for(key).generation.load(std::memory_order_acquire);
  }

  // ABA-safe conditional insert: only inserts/updates if the shard generation
  // still matches `expected_gen`. Returns true on commit, false on ABA conflict.
  template <typename Val>
  bool insert_if_gen(const K &key, Val &&val, uint64_t expected_gen) {
    std::list<std::pair<K, V>> pending;
    pending.emplace_front(key, std::forward<Val>(val));
    std::list<std::pair<K, V>> retired;
    {
      auto &sh = shard_for(key);
      std::lock_guard<std::mutex> lk(sh.mu);
      if (sh.generation.load(std::memory_order_acquire) != expected_gen) {
        return false;
      }
      auto it = sh.map.find(key);
      if (it != sh.map.end()) {
        std::swap(it->second->second, pending.front().second);
        sh.list.splice(sh.list.begin(), sh.list, it->second);
        retired.splice(retired.end(), pending);
      } else {
        sh.map.emplace(pending.front().first, pending.begin());
        sh.list.splice(sh.list.begin(), pending);
        if (per_shard_cap_ > 0) {
          evict_to_cap_locked(sh, per_shard_cap_, &retired);
        }
      }
      sh.generation.fetch_add(1, std::memory_order_acq_rel);
    }
    return true;
  }

  size_t size() const {
    size_t total = 0;
    for (const auto &sh : shards_) {
      std::lock_guard<std::mutex> lk(sh.mu);
      total += sh.list.size();
    }
    return total;
  }

  void clear() {
    std::list<std::pair<K, V>> retired;
    for (auto &sh : shards_) {
      std::lock_guard<std::mutex> lk(sh.mu);
      if (!sh.list.empty() || !sh.pin_counts.empty()) {
        sh.map.clear();
        sh.pin_counts.clear();
        retired.splice(retired.end(), sh.list);
        sh.generation.fetch_add(1, std::memory_order_acq_rel);
      }
    }
  }

 private:
  struct alignas(64) Shard {
    mutable std::mutex mu;
    std::list<std::pair<K, V>> list;
    std::unordered_map<K, typename std::list<std::pair<K, V>>::iterator> map;
    std::unordered_map<K, uint32_t> pin_counts;
    std::atomic<uint64_t> generation{1};
  };

  static bool is_pinned_locked(const Shard &sh, const K &key) {
    auto pit = sh.pin_counts.find(key);
    return pit != sh.pin_counts.end() && pit->second > 0;
  }

  // P71 (G71-P0-11): Shared pin-aware LRU tail eviction helper used by
  // insert(), insert_if_gen(), and prune().
  static size_t evict_to_cap_locked(Shard &sh, size_t cap,
                                    std::list<std::pair<K, V>> *retired) {
    size_t evicted = 0;
    auto rit = sh.list.end();
    while (sh.list.size() > cap && rit != sh.list.begin()) {
      --rit;
      if (is_pinned_locked(sh, rit->first)) {
        continue;
      }
      auto victim = rit;
      bool was_begin = (victim == sh.list.begin());
      if (!was_begin) ++rit;
      sh.map.erase(victim->first);
      sh.pin_counts.erase(victim->first);
      retired->splice(retired->end(), sh.list, victim);
      ++evicted;
      if (was_begin) break;
    }
    return evicted;
  }

  static size_t evict_n_unpinned_locked(Shard &sh, size_t max_drop,
                                        std::list<std::pair<K, V>> *retired) {
    size_t evicted = 0;
    auto rit = sh.list.end();
    while (evicted < max_drop && rit != sh.list.begin()) {
      --rit;
      if (is_pinned_locked(sh, rit->first)) {
        continue;
      }
      auto victim = rit;
      bool was_begin = (victim == sh.list.begin());
      if (!was_begin) ++rit;
      sh.map.erase(victim->first);
      sh.pin_counts.erase(victim->first);
      retired->splice(retired->end(), sh.list, victim);
      ++evicted;
      if (was_begin) break;
    }
    return evicted;
  }

  Shard &shard_for(const K &key) {
    size_t h = std::hash<K>{}(key);
    return shards_[h % kNumShards];
  }

  const Shard &shard_for(const K &key) const {
    size_t h = std::hash<K>{}(key);
    return shards_[h % kNumShards];
  }

  size_t max_total_cap_;
  size_t per_shard_cap_;
  IsValidFunc is_valid_;
  std::array<Shard, kNumShards> shards_;
};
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
#include <functional>
#include <list>
#include <mutex>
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
    lock_guard<mutex> lock(mut_);
    map_.clear();
    list_.clear();
  }

  template <typename InsertValueType>
  void insert(const KeyType &key, InsertValueType &&value) {
    lock_guard<mutex> lock(mut_);

    auto it = map_.find(key);
    if (it != map_.end()) {
      auto list_it = it->second;
      list_.splice(list_.begin(), list_, list_it);
      list_it->second = std::forward<InsertValueType>(value);
    } else {
      list_.emplace_front(key, std::forward<InsertValueType>(value));
      map_.emplace(key_to_view(list_.begin()->first), list_.begin());
    }

    if (list_.size() > max_size_) {
      auto &pair = list_.back();
      map_.erase(key_to_view(pair.first));
      list_.pop_back();
    }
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
    lock_guard<mutex> lock(mut_);
    auto it = map_.find(key);
    if (it != map_.end()) {
      erase_node_safely(it);
    }
  }

  bool probe(const KeyType &key) {
    lock_guard<mutex> lock(mut_);
    auto it = map_.find(key);
    if (it != map_.end()) {
      // Use it->second->first instead of it->first (could be string_view).
      if (validator_ && !validator_(it->second->first, it->second->second)) {
        erase_node_safely(it);
        return false;
      }

      list_.splice(list_.begin(), list_, it->second);
      assert(it->second == list_.begin());
      return true;
    }
    return false;
  }

  bool find_and_erase(const KeyType &key, ValueType *value) {
    lock_guard<mutex> lock(mut_);
    auto it = map_.find(key);
    if (it != map_.end()) {
      if (validator_ && !validator_(it->second->first, it->second->second)) {
        erase_node_safely(it);
        return false;
      }

      if constexpr (std::is_move_constructible_v<ValueType>) {
        *value = std::move(it->second->second);
      } else {
        *value = it->second->second;
      }
      erase_node_safely(it);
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
    lock_guard<mutex> l(mut_);

    size_t evict_cnt = 0;
    auto lit = list_.end();
    while (lit != list_.begin()) {
      if (list_.size() <= expect_size) break;

      lit--;
      KeyType &key = lit->first;
      ValueType &value = lit->second;

      if (evict_cond_cb && !evict_cond_cb(key, value)) continue;

      map_.erase(key_to_view(key));
      lit = list_.erase(lit);
      evict_cnt++;
    }

    return evict_cnt;
  }

  void erase_node_safely(typename MapType::iterator it) {
    auto list_it = it->second;
    map_.erase(it);
    list_.erase(list_it);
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
    std::vector<V> to_destroy;
    {
      auto &sh = shard_for(key);
      std::lock_guard<std::mutex> lk(sh.mu);
      auto it = sh.map.find(key);
      if (it != sh.map.end()) {
        to_destroy.push_back(std::move(it->second->second));
        it->second->second = std::forward<Val>(val);
        sh.list.splice(sh.list.begin(), sh.list, it->second);
      } else {
        sh.list.emplace_front(key, std::forward<Val>(val));
        sh.map.emplace(sh.list.front().first, sh.list.begin());
        if (per_shard_cap_ > 0) {
          while (sh.list.size() > per_shard_cap_) {
            auto &back = sh.list.back();
            to_destroy.push_back(std::move(back.second));
            sh.map.erase(back.first);
            sh.list.pop_back();
          }
        }
      }
    }
    // `to_destroy` runs destructors strictly OUTSIDE `sh.mu`!
  }

  bool get(const K &key, V *out) {
    std::vector<V> expired;
    bool found = false;
    {
      auto &sh = shard_for(key);
      std::lock_guard<std::mutex> lk(sh.mu);
      auto it = sh.map.find(key);
      if (it != sh.map.end()) {
        if (is_valid_ && !is_valid_(it->second->first, it->second->second)) {
          expired.push_back(std::move(it->second->second));
          sh.list.erase(it->second);
          sh.map.erase(it);
        } else {
          sh.list.splice(sh.list.begin(), sh.list, it->second);
          if (out) *out = it->second->second;
          found = true;
        }
      }
    }
    return found;
  }

  bool probe(const K &key) {
    std::vector<V> expired;
    bool found = false;
    {
      auto &sh = shard_for(key);
      std::lock_guard<std::mutex> lk(sh.mu);
      auto it = sh.map.find(key);
      if (it != sh.map.end()) {
        if (is_valid_ && !is_valid_(it->second->first, it->second->second)) {
          expired.push_back(std::move(it->second->second));
          sh.list.erase(it->second);
          sh.map.erase(it);
        } else {
          sh.list.splice(sh.list.begin(), sh.list, it->second);
          found = true;
        }
      }
    }
    return found;
  }

  bool find_and_erase(const K &key, V *out) {
    std::vector<V> expired;
    bool found = false;
    {
      auto &sh = shard_for(key);
      std::lock_guard<std::mutex> lk(sh.mu);
      auto it = sh.map.find(key);
      if (it != sh.map.end()) {
        if (is_valid_ && !is_valid_(it->second->first, it->second->second)) {
          expired.push_back(std::move(it->second->second));
        } else {
          if (out) *out = std::move(it->second->second);
          found = true;
        }
        sh.list.erase(it->second);
        sh.map.erase(it);
      }
    }
    return found;
  }

  bool erase(const K &key) {
    std::vector<V> to_destroy;
    bool removed = false;
    {
      auto &sh = shard_for(key);
      std::lock_guard<std::mutex> lk(sh.mu);
      auto it = sh.map.find(key);
      if (it != sh.map.end()) {
        to_destroy.push_back(std::move(it->second->second));
        sh.list.erase(it->second);
        sh.map.erase(it);
        removed = true;
      }
    }
    return removed;
  }

  uint64_t prune(const PrunePredicate &pred) {
    std::vector<V> to_destroy;
    uint64_t evicted = 0;
    for (auto &sh : shards_) {
      std::lock_guard<std::mutex> lk(sh.mu);
      for (auto it = sh.list.begin(); it != sh.list.end();) {
        if (pred(it->first, it->second)) {
          to_destroy.push_back(std::move(it->second));
          sh.map.erase(it->first);
          it = sh.list.erase(it);
          ++evicted;
        } else {
          ++it;
        }
      }
    }
    return evicted;
  }

  uint64_t prune(uint64_t left_cnt) {
    std::vector<V> to_destroy;
    uint64_t evicted = 0;
    if (left_cnt == 0) {
      for (auto &sh : shards_) {
        std::lock_guard<std::mutex> lk(sh.mu);
        for (auto &kv : sh.list) {
          to_destroy.push_back(std::move(kv.second));
          ++evicted;
        }
        sh.map.clear();
        sh.list.clear();
      }
      return evicted;
    }
    // Pass 1: evict expired entries across all shards.
    if (is_valid_) {
      for (auto &sh : shards_) {
        std::lock_guard<std::mutex> lk(sh.mu);
        for (auto it = sh.list.begin(); it != sh.list.end();) {
          if (!is_valid_(it->first, it->second)) {
            to_destroy.push_back(std::move(it->second));
            sh.map.erase(it->first);
            it = sh.list.erase(it);
            ++evicted;
          } else {
            ++it;
          }
        }
      }
    }
    // Pass 2 (P38-8): Compute global total across shards first so skewed hash
    // distributions with empty shards never over-evict populated shards.
    std::array<size_t, kNumShards> sz{};
    size_t total = 0;
    for (size_t i = 0; i < kNumShards; ++i) {
      std::lock_guard<std::mutex> lk(shards_[i].mu);
      sz[i] = shards_[i].list.size();
      total += sz[i];
    }
    if (total <= left_cnt) {
      return evicted;
    }
    size_t excess = total - static_cast<size_t>(left_cnt);
    // Distribute `excess` proportionally across populated shards (largest first
    // for any integer remainder) so global remaining count == `left_cnt`.
    std::array<size_t, kNumShards> evict_plan{};
    size_t planned = 0;
    for (size_t i = 0; i < kNumShards; ++i) {
      if (sz[i] == 0) continue;
      size_t drop = static_cast<size_t>(
          (static_cast<uint64_t>(sz[i]) * excess) / total);
      evict_plan[i] = std::min(drop, sz[i]);
      planned += evict_plan[i];
    }
    while (planned < excess) {
      size_t best_idx = kNumShards;
      size_t best_rem = 0;
      for (size_t i = 0; i < kNumShards; ++i) {
        size_t rem_i = sz[i] - evict_plan[i];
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
      while (to_drop > 0 && !sh.list.empty()) {
        auto &back = sh.list.back();
        to_destroy.push_back(std::move(back.second));
        sh.map.erase(back.first);
        sh.list.pop_back();
        ++evicted;
        --to_drop;
      }
    }
    return evicted;
  }

  size_t size() const {
    size_t total = 0;
    for (const auto &sh : shards_) {
      std::lock_guard<std::mutex> lk(sh.mu);
      total += sh.list.size();
    }
    return total;
  }

  void clear() { (void)prune(static_cast<uint64_t>(0)); }

 private:
  struct alignas(64) Shard {
    mutable std::mutex mu;
    std::list<std::pair<K, V>> list;
    std::unordered_map<K, typename std::list<std::pair<K, V>>::iterator> map;
  };

  Shard &shard_for(const K &key) {
    size_t h = std::hash<K>{}(key);
    return shards_[h % kNumShards];
  }

  size_t max_total_cap_;
  size_t per_shard_cap_;
  IsValidFunc is_valid_;
  std::array<Shard, kNumShards> shards_;
};
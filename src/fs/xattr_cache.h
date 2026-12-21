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
  static constexpr uint64_t kDefaultTtlMs = 10000;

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

  explicit XAttrCache(size_t max_nodes = kDefaultMaxNodes,
                      uint64_t default_ttl_ms = kDefaultTtlMs)
      : max_nodes_(max_nodes > 0 ? max_nodes : kDefaultMaxNodes),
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
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(nodeid);
    if (it == index_.end()) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      return LookupResult::kMiss;
    }
    NodeEntry &ent = *(it->second);
    if (ent.object_epoch != object_epoch || now > ent.expire_ms) {
      erase_locked(it);
      misses_.fetch_add(1, std::memory_order_relaxed);
      return LookupResult::kMiss;
    }
    touch_locked(it->second);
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

  void put_value(uint64_t nodeid, uint64_t object_epoch, std::string_view key,
                 std::string_view val, uint64_t ttl_ms = 0) {
    if (key.empty() || is_dynamic_uncacheable_xattr(key) ||
        val.size() > kMaxValueBytes) {
      return;
    }
    const uint64_t exp = now_ms() + (ttl_ms > 0 ? ttl_ms : default_ttl_ms_);
    std::lock_guard<std::mutex> lk(mu_);
    NodeEntry &ent = get_or_reset_locked(nodeid, object_epoch, exp);
    if (ent.values.size() >= kMaxKeysPerNode) return;
    std::string kstr(key);
    ent.missing_keys.erase(kstr);
    ent.values[std::move(kstr)] = std::string(val);
  }

  void put_negative(uint64_t nodeid, uint64_t object_epoch,
                    std::string_view key, uint64_t ttl_ms = 0) {
    if (key.empty() || is_dynamic_uncacheable_xattr(key)) return;
    const uint64_t exp = now_ms() + (ttl_ms > 0 ? ttl_ms : default_ttl_ms_);
    std::lock_guard<std::mutex> lk(mu_);
    NodeEntry &ent = get_or_reset_locked(nodeid, object_epoch, exp);
    if (ent.missing_keys.size() >= kMaxKeysPerNode) return;
    std::string kstr(key);
    ent.values.erase(kstr);
    ent.missing_keys.insert(std::move(kstr));
  }

  bool get_list(uint64_t nodeid, uint64_t object_epoch,
                std::vector<std::string> *names_out) {
    const uint64_t now = now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(nodeid);
    if (it == index_.end()) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    NodeEntry &ent = *(it->second);
    if (ent.object_epoch != object_epoch || now > ent.expire_ms) {
      erase_locked(it);
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    if (!ent.list_complete) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    touch_locked(it->second);
    if (names_out) *names_out = ent.listed_names;
    list_hits_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  void put_list(uint64_t nodeid, uint64_t object_epoch,
                const std::vector<std::string> &names, uint64_t ttl_ms = 0) {
    if (names.size() > kMaxKeysPerNode) return;
    const uint64_t exp = now_ms() + (ttl_ms > 0 ? ttl_ms : default_ttl_ms_);
    std::lock_guard<std::mutex> lk(mu_);
    NodeEntry &ent = get_or_reset_locked(nodeid, object_epoch, exp);
    ent.listed_names = names;
    ent.list_complete = true;
  }

  void invalidate_node(uint64_t nodeid) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(nodeid);
    if (it != index_.end()) {
      erase_locked(it);
      invalidations_.fetch_add(1, std::memory_order_relaxed);
    }
  }

  void invalidate_key(uint64_t nodeid, std::string_view key) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(nodeid);
    if (it == index_.end()) return;
    NodeEntry &ent = *(it->second);
    std::string kstr(key);
    ent.values.erase(kstr);
    ent.missing_keys.erase(kstr);
    ent.list_complete = false;
    ent.listed_names.clear();
    invalidations_.fetch_add(1, std::memory_order_relaxed);
  }

  void clear() {
    std::lock_guard<std::mutex> lk(mu_);
    lru_.clear();
    index_.clear();
  }

  Stats stats() const {
    Stats s;
    s.positive_hits = positive_hits_.load(std::memory_order_relaxed);
    s.negative_hits = negative_hits_.load(std::memory_order_relaxed);
    s.list_hits = list_hits_.load(std::memory_order_relaxed);
    s.misses = misses_.load(std::memory_order_relaxed);
    s.invalidations = invalidations_.load(std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(mu_);
    s.cached_nodes = index_.size();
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

  void touch_locked(LruList::iterator lit) {
    if (lit != lru_.begin()) {
      lru_.splice(lru_.begin(), lru_, lit);
    }
  }

  void erase_locked(
      std::unordered_map<uint64_t, LruList::iterator>::iterator it) {
    lru_.erase(it->second);
    index_.erase(it);
  }

  NodeEntry &get_or_reset_locked(uint64_t nodeid, uint64_t object_epoch,
                                 uint64_t expire_ms) {
    auto it = index_.find(nodeid);
    if (it != index_.end()) {
      NodeEntry &ent = *(it->second);
      touch_locked(it->second);
      if (ent.object_epoch != object_epoch || now_ms() > ent.expire_ms) {
        ent.object_epoch = object_epoch;
        ent.values.clear();
        ent.missing_keys.clear();
        ent.listed_names.clear();
        ent.list_complete = false;
      }
      ent.expire_ms = expire_ms;
      return ent;
    }
    while (lru_.size() >= max_nodes_) {
      auto &back = lru_.back();
      index_.erase(back.nodeid);
      lru_.pop_back();
    }
    NodeEntry fresh;
    fresh.nodeid = nodeid;
    fresh.object_epoch = object_epoch;
    fresh.expire_ms = expire_ms;
    lru_.push_front(std::move(fresh));
    index_[nodeid] = lru_.begin();
    return lru_.front();
  }

  size_t max_nodes_;
  uint64_t default_ttl_ms_;
  mutable std::mutex mu_;
  LruList lru_;
  std::unordered_map<uint64_t, LruList::iterator> index_;

  std::atomic<uint64_t> positive_hits_{0};
  std::atomic<uint64_t> negative_hits_{0};
  std::atomic<uint64_t> list_hits_{0};
  std::atomic<uint64_t> misses_{0};
  std::atomic<uint64_t> invalidations_{0};
};

}  // namespace OssFileSystem

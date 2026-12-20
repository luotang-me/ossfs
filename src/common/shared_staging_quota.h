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

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {

// P8-1 (TosFuse Mode 2 Shared Staging Quota):
// Coordinates a single local NVMe/tmpfs staging disk budget across multiple
// co-located FUSE mounts inside one daemon (or shared cache pool):
//   - Dynamic mount registration: `join(mount_id)` / `leave(mount_id)`
//   - 3-tier fair-sharing scheduler preventing heavy mounts from starving
//     light mounts when contention rises:
//       Tier 0 (usage <= 1.0x fair_share): granted every round (interval = 1)
//       Tier 1 (usage <= 1.5x fair_share): granted every 2nd round (interval = 2)
//       Tier 2 (usage >  1.5x fair_share): granted every 3rd round (interval = 3)
//   - 2-phase eviction: requests `EvictPhase::kClean` (already-synced read/write
//     cache blocks) before touching `EvictPhase::kDirty` (staged uploads),
//     bounded by `kMaxQuotaRetries = 3` to prevent infinite reclaim loops.

class SharedStagingQuota {
 public:
  static constexpr uint32_t kMaxQuotaRetries = 3;

  enum class EvictPhase : uint8_t {
    kClean = 0,
    kDirty = 1,
  };

  // Callback returns bytes actually freed by the mount for the requested phase.
  using EvictCallback = std::function<uint64_t(EvictPhase, uint64_t target_bytes)>;

  struct Snapshot {
    uint64_t total_limit_bytes = 0;
    uint64_t total_used_bytes = 0;
    size_t active_mounts = 0;
    uint64_t clean_evicted_bytes = 0;
    uint64_t dirty_evicted_bytes = 0;
    uint64_t fair_tier_defers = 0;
    uint64_t exhausted_failures = 0;
  };

  explicit SharedStagingQuota(uint64_t total_limit_bytes = 10ULL * 1024 * 1024 * 1024)
      : total_limit_bytes_(total_limit_bytes) {}

  void set_total_limit(uint64_t total_limit_bytes) {
    std::lock_guard<std::mutex> lk(mu_);
    total_limit_bytes_ = total_limit_bytes;
  }

  bool join(const std::string &mount_id, EvictCallback cb = nullptr) {
    if (mount_id.empty()) return false;
    std::lock_guard<std::mutex> lk(mu_);
    if (mounts_.count(mount_id) != 0) return false;
    MountEntry e;
    e.id = mount_id;
    e.evict_cb = std::move(cb);
    mounts_[mount_id] = std::move(e);
    return true;
  }

  void leave(const std::string &mount_id) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = mounts_.find(mount_id);
    if (it == mounts_.end()) return;
    if (total_used_bytes_ >= it->second.used_bytes) {
      total_used_bytes_ -= it->second.used_bytes;
    } else {
      total_used_bytes_ = 0;
    }
    mounts_.erase(it);
  }

  // Returns the 3-tier fairness tier (0, 1, or 2) for `mount_id`.
  uint32_t fair_tier(const std::string &mount_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = mounts_.find(mount_id);
    if (it == mounts_.end() || mounts_.empty() || total_limit_bytes_ == 0) {
      return 0;
    }
    return compute_tier_locked(it->second.used_bytes);
  }

  // Attempts to acquire `bytes` for `mount_id`, respecting 3-tier fair-share
  // pacing (when `enforce_fairness` is true and global usage >= 75%) and
  // triggering up to `kMaxQuotaRetries` 2-phase (CLEAN -> DIRTY) evictions.
  bool try_acquire(const std::string &mount_id, uint64_t bytes,
                   bool enforce_fairness = true) {
    if (bytes == 0) return true;
    for (uint32_t attempt = 0; attempt <= kMaxQuotaRetries; ++attempt) {
      std::vector<std::pair<std::string, EvictCallback>> victims;
      uint64_t deficit = 0;
      {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = mounts_.find(mount_id);
        if (it == mounts_.end()) return false;

        // 3-tier fair pacing activates under global pressure (>= 75% full)
        // when >= 2 mounts share the pool.
        if (enforce_fairness && attempt == 0 && mounts_.size() >= 2 &&
            total_limit_bytes_ > 0 &&
            total_used_bytes_ * 4 >= total_limit_bytes_ * 3) {
          uint32_t tier = compute_tier_locked(it->second.used_bytes);
          uint32_t interval = tier + 1;  // Tier 0 -> 1, Tier 1 -> 2, Tier 2 -> 3
          uint64_t r = ++it->second.round_counter;
          if ((r % interval) != 0) {
            fair_tier_defers_++;
            return false;
          }
        }

        if (total_used_bytes_ + bytes <= total_limit_bytes_) {
          it->second.used_bytes += bytes;
          total_used_bytes_ += bytes;
          return true;
        }
        if (attempt == kMaxQuotaRetries) {
          exhausted_failures_++;
          return false;
        }
        deficit = (total_used_bytes_ + bytes) - total_limit_bytes_;
        // Collect eviction callbacks sorted by highest usage first so heavy
        // consumers give back space before light mounts.
        std::vector<std::pair<uint64_t, std::string>> order;
        order.reserve(mounts_.size());
        for (const auto &[id, me] : mounts_) {
          if (me.evict_cb && me.used_bytes > 0) {
            order.emplace_back(me.used_bytes, id);
          }
        }
        std::sort(order.begin(), order.end(),
                  [](const auto &a, const auto &b) {
                    return a.first > b.first;
                  });
        for (const auto &[_, id] : order) {
          victims.emplace_back(id, mounts_[id].evict_cb);
        }
      }

      if (victims.empty()) {
        std::lock_guard<std::mutex> lk(mu_);
        exhausted_failures_++;
        return false;
      }

      // Phase 1: CLEAN eviction across all mounts (never hold mu_ during I/O!).
      uint64_t freed_clean = 0;
      for (const auto &[vid, cb] : victims) {
        if (freed_clean >= deficit) break;
        uint64_t want = deficit - freed_clean;
        uint64_t f = cb(EvictPhase::kClean, want);
        if (f > 0) {
          release(vid, f);
          freed_clean += f;
        }
      }
      if (freed_clean > 0) {
        std::lock_guard<std::mutex> lk(mu_);
        clean_evicted_bytes_ += freed_clean;
      }
      if (freed_clean >= deficit) continue;

      // Phase 2: DIRTY eviction only when CLEAN reclaim was insufficient.
      uint64_t remaining = deficit - freed_clean;
      uint64_t freed_dirty = 0;
      for (const auto &[vid, cb] : victims) {
        if (freed_dirty >= remaining) break;
        uint64_t want = remaining - freed_dirty;
        uint64_t f = cb(EvictPhase::kDirty, want);
        if (f > 0) {
          release(vid, f);
          freed_dirty += f;
        }
      }
      if (freed_dirty > 0) {
        std::lock_guard<std::mutex> lk(mu_);
        dirty_evicted_bytes_ += freed_dirty;
      }
      if (freed_clean == 0 && freed_dirty == 0) {
        std::lock_guard<std::mutex> lk(mu_);
        exhausted_failures_++;
        return false;
      }
    }
    return false;
  }

  void release(const std::string &mount_id, uint64_t bytes) {
    if (bytes == 0) return;
    std::lock_guard<std::mutex> lk(mu_);
    auto it = mounts_.find(mount_id);
    if (it == mounts_.end()) return;
    uint64_t dec = std::min(bytes, it->second.used_bytes);
    it->second.used_bytes -= dec;
    total_used_bytes_ =
        (total_used_bytes_ >= dec) ? (total_used_bytes_ - dec) : 0;
  }

  uint64_t mount_used_bytes(const std::string &mount_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = mounts_.find(mount_id);
    return it == mounts_.end() ? 0 : it->second.used_bytes;
  }

  Snapshot snapshot() const {
    std::lock_guard<std::mutex> lk(mu_);
    Snapshot s;
    s.total_limit_bytes = total_limit_bytes_;
    s.total_used_bytes = total_used_bytes_;
    s.active_mounts = mounts_.size();
    s.clean_evicted_bytes = clean_evicted_bytes_;
    s.dirty_evicted_bytes = dirty_evicted_bytes_;
    s.fair_tier_defers = fair_tier_defers_;
    s.exhausted_failures = exhausted_failures_;
    return s;
  }

 private:
  struct MountEntry {
    std::string id;
    uint64_t used_bytes = 0;
    uint64_t round_counter = 0;
    EvictCallback evict_cb;
  };

  uint32_t compute_tier_locked(uint64_t used) const {
    if (mounts_.empty() || total_limit_bytes_ == 0) return 0;
    uint64_t fair = total_limit_bytes_ / mounts_.size();
    if (fair == 0) return 0;
    if (used <= fair) return 0;                 // <= 1.0x fair share
    if (used * 2 <= fair * 3) return 1;         // <= 1.5x fair share
    return 2;                                   // >  1.5x fair share
  }

  mutable std::mutex mu_;
  uint64_t total_limit_bytes_ = 0;
  uint64_t total_used_bytes_ = 0;
  uint64_t clean_evicted_bytes_ = 0;
  uint64_t dirty_evicted_bytes_ = 0;
  uint64_t fair_tier_defers_ = 0;
  uint64_t exhausted_failures_ = 0;
  std::unordered_map<std::string, MountEntry> mounts_;
};

}  // namespace OssFileSystem

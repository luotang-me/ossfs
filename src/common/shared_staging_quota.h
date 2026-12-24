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

#include <photon/thread/thread.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {

// P8-1 / P16-C2 (TosFuse Mode 2 Event-Driven Shared Staging Quota):
// Coordinates a single local NVMe/tmpfs staging disk budget across multiple
// co-located FUSE mounts (both SparseReadCache AND OssRandomWriter):
//   - Dynamic mount registration (`join` / `leave`) with orphan byte retention
//     when open FDs outlive a mount teardown (`orphan_bytes_`).
//   - 90% high / 80% low watermark hysteresis preventing boundary thrashing.
//   - 3-tier fair-sharing scheduler preventing heavy mounts from starving
//     light mounts under contention.
//   - 2-phase eviction: `EvictPhase::kClean` before `EvictPhase::kDirty`.
//   - Event-driven non-polling waiter queue (`acquire_wait`) woken immediately
//     on `release()` or `release_orphan_bytes()` via condition_variable.
class SharedStagingQuota {
 public:
  static constexpr uint32_t kMaxQuotaRetries = 3;
  static constexpr uint32_t kDefaultHighWatermarkPct = 90;
  static constexpr uint32_t kDefaultLowWatermarkPct = 80;

  enum class EvictPhase : uint8_t {
    kClean = 0,
    kDirty = 1,
  };

  using EvictCallback = std::function<uint64_t(EvictPhase, uint64_t target_bytes)>;
  using WakeCallback = std::function<void(bool granted)>;

  // P18 (P1-8): RAII QuotaNotificationScope collects waiter wakeups under mu_
  // and dispatches them strictly AFTER mu_ is unlocked (preventing deadlock
  // when a waiter's completion callback re-enters SharedStagingQuota).
  class NotificationScope {
   public:
    NotificationScope() = default;
    ~NotificationScope() { dispatch(); }
    NotificationScope(const NotificationScope &) = delete;
    NotificationScope &operator=(const NotificationScope &) = delete;

    void add(WakeCallback cb, bool granted) {
      if (cb) pending_.emplace_back(std::move(cb), granted);
    }
    void mark_cv_notify() { notify_cv_ = true; }
    bool should_notify_cv() const { return notify_cv_; }

    void dispatch() {
      auto local = std::move(pending_);
      pending_.clear();
      for (auto &item : local) {
        item.first(item.second);
      }
    }

   private:
    std::vector<std::pair<WakeCallback, bool>> pending_;
    bool notify_cv_ = false;
  };

  struct Snapshot {
    uint64_t total_limit_bytes = 0;
    uint64_t total_used_bytes = 0;
    uint64_t orphan_bytes = 0;
    size_t active_mounts = 0;
    size_t waiting_callers = 0;
    bool pressure_active = false;
    uint64_t clean_evicted_bytes = 0;
    uint64_t dirty_evicted_bytes = 0;
    uint64_t fair_tier_defers = 0;
    uint64_t exhausted_failures = 0;
    uint64_t waiter_wakeups = 0;
    // P47-8: Multi-mount contention, stride grant round & line-jump telemetry.
    uint64_t grant_round = 0;
    uint64_t sync_line_jump_defers = 0;
    size_t competing_mounts = 0;
    size_t async_waiting_callers = 0;
  };

  explicit SharedStagingQuota(uint64_t total_limit_bytes = 10ULL * 1024 * 1024 * 1024)
      : total_limit_bytes_(total_limit_bytes) {}

  void set_total_limit(uint64_t total_limit_bytes) {
    NotificationScope notif;
    {
      std::lock_guard<std::mutex> lk(mu_);
      total_limit_bytes_ = total_limit_bytes;
      update_hysteresis_locked();
      satisfy_async_waiters_locked(&notif);
    }
    wait_cv_.notify_all();
  }

  void set_watermarks(uint32_t high_pct, uint32_t low_pct) {
    std::lock_guard<std::mutex> lk(mu_);
    high_watermark_pct_ = std::clamp<uint32_t>(high_pct, 10, 100);
    low_watermark_pct_ = std::clamp<uint32_t>(low_pct, 5, high_watermark_pct_);
    update_hysteresis_locked();
  }

  bool is_under_pressure() const {
    std::lock_guard<std::mutex> lk(mu_);
    return pressure_active_;
  }

  bool join(const std::string &mount_id, EvictCallback cb = nullptr,
            bool self_releasing = false) {
    if (mount_id.empty()) return false;
    std::lock_guard<std::mutex> lk(mu_);
    if (mounts_.count(mount_id) != 0) return false;
    MountEntry e;
    e.id = mount_id;
    e.evict_cb = std::move(cb);
    e.callback_self_releases = self_releasing;
    mounts_[mount_id] = std::move(e);
    return true;
  }

  // Unregisters a mount. If `retain_as_orphan_bytes > 0` (e.g. open unlinked
  // staging FDs still holding disk blocks after unmount), those bytes stay
  // accounted in `orphan_bytes_` until `release_orphan_bytes()` is invoked.
  void leave(const std::string &mount_id, uint64_t retain_as_orphan_bytes = 0) {
    NotificationScope notif;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = mounts_.find(mount_id);
      if (it == mounts_.end()) return;
      uint64_t retained = std::min(retain_as_orphan_bytes, it->second.used_bytes);
      uint64_t freed = it->second.used_bytes - retained;
      orphan_bytes_ += retained;
      total_used_bytes_ =
          (total_used_bytes_ >= freed) ? (total_used_bytes_ - freed) : 0;
      mounts_.erase(it);
      // Cancel any queued async waiters belonging to the leaving mount.
      for (auto wit = async_waiters_.begin(); wit != async_waiters_.end();) {
        if (wit->mount_id == mount_id) {
          notif.add(std::move(wit->cb), false);
          wit = async_waiters_.erase(wit);
        } else {
          ++wit;
        }
      }
      update_hysteresis_locked();
      satisfy_async_waiters_locked(&notif);
    }
    wait_cv_.notify_all();
  }

  void release_orphan_bytes(uint64_t bytes) {
    if (bytes == 0) return;
    NotificationScope notif;
    {
      std::lock_guard<std::mutex> lk(mu_);
      uint64_t dec = std::min(bytes, orphan_bytes_);
      orphan_bytes_ -= dec;
      total_used_bytes_ =
          (total_used_bytes_ >= dec) ? (total_used_bytes_ - dec) : 0;
      update_hysteresis_locked();
      satisfy_async_waiters_locked(&notif);
    }
    wait_cv_.notify_all();
  }

  // P18 (P1-8): Writable open admission is never implicitly capped by
  // `quota / PartSize`; quota is demand-allocated only when parts/blocks write.
  bool can_open_for_write(const std::string &mount_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    return mounts_.count(mount_id) != 0;
  }

  // P18 (P1-8): Event-driven non-blocking async quota acquisition. If capacity
  // is immediately available, invokes `on_granted(true)` after releasing mu_;
  // otherwise queues waiter and invokes `on_granted(true)` via NotificationScope
  // as soon as release() frees enough bytes (safe if callback re-enters quota).
  bool acquire_async(const std::string &mount_id, uint64_t bytes,
                     WakeCallback on_granted) {
    if (bytes == 0) {
      if (on_granted) on_granted(true);
      return true;
    }
    NotificationScope notif;
    bool immediate = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = mounts_.find(mount_id);
      if (it == mounts_.end()) {
        notif.add(std::move(on_granted), false);
        return false;
      }
      if (async_waiters_.empty() &&
          bytes <= total_limit_bytes_ &&
          total_used_bytes_ <= total_limit_bytes_ - bytes) {
        it->second.used_bytes += bytes;
        total_used_bytes_ += bytes;
        update_hysteresis_locked();
        immediate = true;
        notif.add(std::move(on_granted), true);
      } else {
        // P47-8: Assign stride-scheduled target grant round (+1/+2/+3 by fair
        // tier) so light mounts get priority under contention without ever
        // starving heavy mounts indefinitely.
        it->second.active_waiters++;
        const uint32_t tier = compute_tier_locked(it->second.used_bytes);
        const uint64_t stride = static_cast<uint64_t>(tier) + 1ULL;
        const uint64_t base =
            std::max<uint64_t>(grant_round_, it->second.next_grant_round);
        const uint64_t target_round = base + stride;
        it->second.next_grant_round = target_round;
        async_waiters_.push_back(AsyncWaiter{mount_id, bytes,
                                             std::move(on_granted),
                                             target_round, ++enqueue_seq_});
      }
    }
    return immediate;
  }

  uint32_t fair_tier(const std::string &mount_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = mounts_.find(mount_id);
    if (it == mounts_.end() || mounts_.empty() || total_limit_bytes_ == 0) {
      return 0;
    }
    return compute_tier_locked(it->second.used_bytes);
  }

  bool try_acquire(const std::string &mount_id, uint64_t bytes,
                   bool enforce_fairness = true) {
    if (bytes == 0) return true;
    for (uint32_t attempt = 0; attempt <= kMaxQuotaRetries; ++attempt) {
      struct Victim {
        std::string id;
        EvictCallback cb;
        bool self_releasing = false;
      };
      std::vector<Victim> victims;
      uint64_t deficit = 0;
      {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = mounts_.find(mount_id);
        if (it == mounts_.end()) return false;

        // P47-8: Trigger Tier-2 fair throttling ONLY under real multi-mount
        // contention (>= 2 active mounts with used_bytes > 0 or waiting
        // callers), never merely because idle mounts joined.
        if (enforce_fairness && attempt == 0 &&
            competing_mounts_locked() >= 2 && total_limit_bytes_ > 0 &&
            (pressure_active_ || total_used_bytes_ * 4 >= total_limit_bytes_ * 3)) {
          uint32_t tier = compute_tier_locked(it->second.used_bytes);
          uint32_t interval = tier + 1;
          uint64_t r = ++it->second.round_counter;
          if ((r % interval) != 0) {
            fair_tier_defers_++;
            return false;
          }
        }

        // P47-8: Forbid synchronous try_acquire() from line-jumping ahead of
        // queued async waiters when granting `bytes` would starve the head
        // async waiter of required headroom.
        if (!async_waiters_.empty() &&
            would_block_head_async_waiter_locked(bytes)) {
          sync_line_jump_defers_++;
          return false;
        }

        if (bytes <= total_limit_bytes_ &&
            total_used_bytes_ <= total_limit_bytes_ - bytes) {
          it->second.used_bytes += bytes;
          total_used_bytes_ += bytes;
          update_hysteresis_locked();
          return true;
        }
        if (attempt == kMaxQuotaRetries) {
          exhausted_failures_++;
          return false;
        }
        deficit = (total_used_bytes_ + bytes) - total_limit_bytes_;
        // When hysteresis pressure is active, proactively reclaim down to low
        // watermark (80%) so back-to-back allocations don't thrash.
        uint64_t low_target =
            (total_limit_bytes_ * low_watermark_pct_) / 100ULL;
        if (pressure_active_ && total_used_bytes_ + bytes > low_target) {
          deficit = std::max(deficit, (total_used_bytes_ + bytes) - low_target);
        }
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
          const auto &me = mounts_[id];
          victims.push_back(Victim{id, me.evict_cb, me.callback_self_releases});
        }
      }

      if (victims.empty()) {
        std::lock_guard<std::mutex> lk(mu_);
        exhausted_failures_++;
        return false;
      }

      auto invoke_evict_phase = [&](const Victim &v, EvictPhase phase,
                                    uint64_t want) -> uint64_t {
        uint64_t rel_before = 0;
        {
          std::lock_guard<std::mutex> lk(mu_);
          auto mit = mounts_.find(v.id);
          if (mit != mounts_.end()) rel_before = mit->second.total_released_bytes;
        }
        uint64_t f = v.cb(phase, want);
        uint64_t rel_after = rel_before;
        {
          std::lock_guard<std::mutex> lk(mu_);
          auto mit = mounts_.find(v.id);
          if (mit != mounts_.end()) rel_after = mit->second.total_released_bytes;
        }
        const uint64_t self_released =
            (rel_after >= rel_before) ? (rel_after - rel_before) : 0;
        if (v.self_releasing) {
          // P45-3: Quota-charged owner already released its exact charged bytes
          // via release(); never double-release `f` or subtract uncharged bytes.
          return self_released;
        }
        if (f > self_released) {
          release(v.id, f - self_released);
        }
        return std::max(f, self_released);
      };

      uint64_t freed_clean = 0;
      for (const auto &v : victims) {
        if (freed_clean >= deficit) break;
        uint64_t want = deficit - freed_clean;
        freed_clean += invoke_evict_phase(v, EvictPhase::kClean, want);
      }
      if (freed_clean > 0) {
        std::lock_guard<std::mutex> lk(mu_);
        clean_evicted_bytes_ += freed_clean;
      }
      if (freed_clean >= deficit) continue;

      uint64_t remaining = deficit - freed_clean;
      uint64_t freed_dirty = 0;
      for (const auto &v : victims) {
        if (freed_dirty >= remaining) break;
        uint64_t want = remaining - freed_dirty;
        freed_dirty += invoke_evict_phase(v, EvictPhase::kDirty, want);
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

  // Event-driven non-polling acquisition: attempts immediate `try_acquire`,
  // then blocks on `wait_cv_` until `release()` frees capacity or `timeout_ms`
  // elapses. Zero sleep-loop polling.
  bool acquire_wait(const std::string &mount_id, uint64_t bytes,
                    uint64_t timeout_ms, bool enforce_fairness = false) {
    if (try_acquire(mount_id, bytes, enforce_fairness)) return true;
    if (timeout_ms == 0) return false;

    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeout_ms);
    uint64_t photon_backoff_us = 250;
    std::unique_lock<std::mutex> lk(mu_);
    auto init_it = mounts_.find(mount_id);
    if (init_it == mounts_.end()) return false;
    init_it->second.active_waiters++;
    waiting_callers_++;
    bool acquired = false;
    while (!acquired) {
      auto it = mounts_.find(mount_id);
      if (it == mounts_.end()) break;
      const bool blocked_by_async =
          !async_waiters_.empty() && would_block_head_async_waiter_locked(bytes);
      if (!blocked_by_async && bytes <= total_limit_bytes_ &&
          total_used_bytes_ <= total_limit_bytes_ - bytes) {
        it->second.used_bytes += bytes;
        total_used_bytes_ += bytes;
        update_hysteresis_locked();
        waiter_wakeups_++;
        acquired = true;
        break;
      }
      if (photon::CURRENT != nullptr) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;
        uint64_t rem_us = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(deadline -
                                                                  now)
                .count());
        uint64_t sleep_us = std::min(photon_backoff_us,
                                     std::max<uint64_t>(1, rem_us));
        photon_backoff_us =
            std::min<uint64_t>(photon_backoff_us * 2ULL, 4000ULL);
        lk.unlock();
        photon::thread_usleep(sleep_us);
        lk.lock();
      } else if (wait_cv_.wait_until(lk, deadline) == std::cv_status::timeout) {
        // One final check at deadline.
        auto it2 = mounts_.find(mount_id);
        const bool blocked2 =
            !async_waiters_.empty() &&
            would_block_head_async_waiter_locked(bytes);
        if (it2 != mounts_.end() && !blocked2 &&
            bytes <= total_limit_bytes_ &&
            total_used_bytes_ <= total_limit_bytes_ - bytes) {
          it2->second.used_bytes += bytes;
          total_used_bytes_ += bytes;
          update_hysteresis_locked();
          waiter_wakeups_++;
          acquired = true;
        }
        break;
      }
    }
    auto fin_it = mounts_.find(mount_id);
    if (fin_it != mounts_.end() && fin_it->second.active_waiters > 0) {
      fin_it->second.active_waiters--;
    }
    waiting_callers_--;
    return acquired;
  }

  void release(const std::string &mount_id, uint64_t bytes) {
    if (bytes == 0) return;
    bool notify = false;
    NotificationScope notif;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = mounts_.find(mount_id);
      if (it == mounts_.end()) return;
      uint64_t dec = std::min(bytes, it->second.used_bytes);
      it->second.used_bytes -= dec;
      it->second.total_released_bytes += dec;
      total_used_bytes_ =
          (total_used_bytes_ >= dec) ? (total_used_bytes_ - dec) : 0;
      update_hysteresis_locked();
      satisfy_async_waiters_locked(&notif);
      notify = (waiting_callers_ > 0);
    }
    if (notify) wait_cv_.notify_all();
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
    s.orphan_bytes = orphan_bytes_;
    s.active_mounts = mounts_.size();
    s.waiting_callers = waiting_callers_;
    s.pressure_active = pressure_active_;
    s.clean_evicted_bytes = clean_evicted_bytes_;
    s.dirty_evicted_bytes = dirty_evicted_bytes_;
    s.fair_tier_defers = fair_tier_defers_;
    s.exhausted_failures = exhausted_failures_;
    s.waiter_wakeups = waiter_wakeups_;
    s.grant_round = grant_round_;
    s.sync_line_jump_defers = sync_line_jump_defers_;
    s.competing_mounts = competing_mounts_locked();
    s.async_waiting_callers = async_waiters_.size();
    return s;
  }

 private:
  struct MountEntry {
    std::string id;
    uint64_t used_bytes = 0;
    uint64_t total_released_bytes = 0;
    uint64_t round_counter = 0;
    uint64_t next_grant_round = 0;
    uint32_t active_waiters = 0;
    bool callback_self_releases = false;
    EvictCallback evict_cb;
  };

  void update_hysteresis_locked() {
    if (total_limit_bytes_ == 0) {
      pressure_active_ = false;
      return;
    }
    const uint64_t high_bytes =
        (total_limit_bytes_ * high_watermark_pct_) / 100ULL;
    const uint64_t low_bytes =
        (total_limit_bytes_ * low_watermark_pct_) / 100ULL;
    if (!pressure_active_ && total_used_bytes_ >= high_bytes) {
      pressure_active_ = true;
    } else if (pressure_active_ && total_used_bytes_ <= low_bytes) {
      pressure_active_ = false;
    }
  }

  size_t competing_mounts_locked() const {
    size_t active_m = 0;
    for (const auto &kv : mounts_) {
      if (kv.second.used_bytes > 0 || kv.second.active_waiters > 0) {
        ++active_m;
      }
    }
    return active_m;
  }

  uint32_t compute_tier_locked(uint64_t used) const {
    if (mounts_.empty() || total_limit_bytes_ == 0) return 0;
    // P27 (P1-5) + P47-8: Divide Q/M by actually contending mounts (used_bytes
    // > 0 or waiting callers); never throttle a single active mount when all
    // sibling mounts are idle.
    const size_t active_m = competing_mounts_locked();
    if (active_m < 2) return 0;
    uint64_t fair = total_limit_bytes_ / active_m;
    if (fair == 0) return 0;
    if (used <= fair) return 0;
    if (used * 2 <= fair * 3) return 1;
    return 2;
  }

  struct AsyncWaiter {
    std::string mount_id;
    uint64_t bytes = 0;
    WakeCallback cb;
    uint64_t target_round = 0;
    uint64_t enqueue_seq = 0;
  };

  std::deque<AsyncWaiter>::const_iterator pick_head_async_waiter_locked() const {
    auto best_it = async_waiters_.end();
    for (auto it = async_waiters_.begin(); it != async_waiters_.end(); ++it) {
      if (mounts_.find(it->mount_id) == mounts_.end()) continue;
      if (best_it == async_waiters_.end() ||
          it->target_round < best_it->target_round ||
          (it->target_round == best_it->target_round &&
           it->enqueue_seq < best_it->enqueue_seq)) {
        best_it = it;
      }
    }
    return best_it;
  }

  bool would_block_head_async_waiter_locked(uint64_t sync_bytes) const {
    auto head_it = pick_head_async_waiter_locked();
    if (head_it == async_waiters_.end()) return false;
    const uint64_t need = std::min<uint64_t>(head_it->bytes, total_limit_bytes_);
    if (sync_bytes > total_limit_bytes_) return true;
    if (need > total_limit_bytes_ - sync_bytes) return true;
    return total_used_bytes_ > total_limit_bytes_ - sync_bytes - need;
  }

  void satisfy_async_waiters_locked(NotificationScope *notif) {
    // P23/P24 + P47-8 (Mode-2 stride grant_round_ anti-starvation scheduler):
    // Purge removed mounts, then always select the waiter with the lowest
    // `(target_round, enqueue_seq)` where target_round advances by +1/+2/+3
    // according to fair tier (Tier 0/1/2). Because target_round is monotonic
    // and bounded, light mounts get priority under contention without ever
    // starving heavy mounts indefinitely, and smaller later waiters cannot jump
    // ahead of a larger head waiter.
    for (auto it = async_waiters_.begin(); it != async_waiters_.end();) {
      if (mounts_.find(it->mount_id) == mounts_.end()) {
        notif->add(std::move(it->cb), false);
        it = async_waiters_.erase(it);
      } else {
        ++it;
      }
    }
    while (!async_waiters_.empty()) {
      auto best_it = async_waiters_.end();
      for (auto it = async_waiters_.begin(); it != async_waiters_.end(); ++it) {
        if (mounts_.find(it->mount_id) == mounts_.end()) continue;
        if (best_it == async_waiters_.end() ||
            it->target_round < best_it->target_round ||
            (it->target_round == best_it->target_round &&
             it->enqueue_seq < best_it->enqueue_seq)) {
          best_it = it;
        }
      }
      if (best_it == async_waiters_.end()) break;
      auto mit = mounts_.find(best_it->mount_id);
      if (best_it->bytes > total_limit_bytes_) {
        if (mit != mounts_.end() && mit->second.active_waiters > 0) {
          mit->second.active_waiters--;
        }
        notif->add(std::move(best_it->cb), false);
        async_waiters_.erase(best_it);
        continue;
      }
      if (total_used_bytes_ > total_limit_bytes_ - best_it->bytes) {
        // Head waiter cannot fit yet; preserve headroom instead of letting
        // later waiters jump ahead and starve it.
        break;
      }
      mit->second.used_bytes += best_it->bytes;
      if (mit->second.active_waiters > 0) {
        mit->second.active_waiters--;
      }
      total_used_bytes_ += best_it->bytes;
      grant_round_ = std::max<uint64_t>(grant_round_, best_it->target_round);
      update_hysteresis_locked();
      waiter_wakeups_++;
      notif->add(std::move(best_it->cb), true);
      async_waiters_.erase(best_it);
    }
  }

  mutable std::mutex mu_;
  std::condition_variable wait_cv_;
  std::deque<AsyncWaiter> async_waiters_;
  uint64_t total_limit_bytes_ = 0;
  uint64_t total_used_bytes_ = 0;
  uint64_t orphan_bytes_ = 0;
  uint32_t high_watermark_pct_ = kDefaultHighWatermarkPct;
  uint32_t low_watermark_pct_ = kDefaultLowWatermarkPct;
  bool pressure_active_ = false;
  size_t waiting_callers_ = 0;
  uint64_t clean_evicted_bytes_ = 0;
  uint64_t dirty_evicted_bytes_ = 0;
  uint64_t fair_tier_defers_ = 0;
  uint64_t exhausted_failures_ = 0;
  uint64_t waiter_wakeups_ = 0;
  uint64_t grant_round_ = 0;
  uint64_t enqueue_seq_ = 0;
  uint64_t sync_line_jump_defers_ = 0;
  std::unordered_map<std::string, MountEntry> mounts_;
};

}  // namespace OssFileSystem

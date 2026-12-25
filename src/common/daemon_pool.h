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

#include <errno.h>
#include <sys/types.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace OssFileSystem {

// P48-5 (Architectural Reserve, inspired by ByteFuse fusemonitor/daemon_pool):
// Multi-daemon Warm Pool Supervisor for multi-tenant / FaaS deployments.
//
// Design properties:
//   1. Consistent-hash client-home affinity: deterministic 64-bit FNV-1a +
//      XXH64-style avalanche hash maps `client_id` -> preferred `home = hash % N`.
//   2. Soft-limit linear failover: each daemon slot tracks `active_mounts` vs
//      `soft_mount_limit` and `hard_mount_limit`. When `home` is saturated
//      (`>= soft_mount_limit`) or Frozen / Draining / Unhealthy / Stopped,
//      probes linearly `(home + step) % N` for the first healthy slot below
//      `soft_mount_limit`, falling back to least-loaded healthy slot below
//      `hard_mount_limit` (tie-broken by linear probe order), else `-ENOSPC`
//      (all healthy slots at hard limit) or `-EAGAIN` (no healthy slot).
//   3. Generation-fenced heartbeats (`-ESTALE` / EFENCED): every daemon spawn
//      bumps a monotonic `generation`. `record_heartbeat()` rejects stale or
//      mismatched generations with `-ESTALE` so zombie daemons can never
//      overwrite active slot liveness, and `scan_stale_heartbeats()` detects
//      dead/missed-heartbeat daemons deterministically.
//   4. Zero-jitter shrink (`Freeze -> Re-check -> Stop`): `try_shrink_slot()`
//      transitions `Running -> Frozen` (immediately rejecting new placements),
//      optionally runs an unlocked freeze/re-check callback, re-checks
//      `active_mounts == 0` under lock (rolling back `Frozen -> Running` if
//      any mount raced in before freeze took effect), and transitions to
//      `Stopped` only when confirmed empty.
class DaemonPool {
 public:
  static constexpr int kErrFenced = -ESTALE;

  enum class SlotState : uint8_t {
    kStopped = 0,
    kRunning = 1,
    kFrozen = 2,
    kDraining = 3,
    kUnhealthy = 4,
  };

  struct Config {
    size_t pool_size = 4;
    uint32_t soft_mount_limit = 8;
    uint32_t hard_mount_limit = 32;
    uint64_t heartbeat_timeout_ms = 15000;
    std::string socket_dir;
  };

  struct DaemonSlot {
    size_t slot_id = 0;
    std::string name;
    std::string uds_path;
    SlotState state = SlotState::kStopped;
    uint64_t generation = 0;
    int64_t pid = 0;
    uint64_t last_heartbeat_ms = 0;
    uint32_t active_mounts = 0;
    uint32_t soft_mount_limit = 8;
    uint32_t hard_mount_limit = 32;
    bool excluded = false;
  };

  struct Assignment {
    size_t slot_id = 0;
    uint64_t generation = 0;
    int64_t pid = 0;
    std::string uds_path;
    bool hit_home = false;
    bool over_soft_limit = false;
    bool already_existed = false;
  };

  struct Stats {
    uint64_t assignments = 0;
    uint64_t home_hits = 0;
    uint64_t failovers = 0;
    uint64_t fenced_heartbeats = 0;
    uint64_t stale_detections = 0;
    uint64_t shrink_completed = 0;
    uint64_t shrink_aborted_busy = 0;
  };

  DaemonPool() : DaemonPool(Config{}) {}
  explicit DaemonPool(Config cfg) : cfg_(std::move(cfg)) {
    if (cfg_.hard_mount_limit > 0 &&
        cfg_.hard_mount_limit < cfg_.soft_mount_limit) {
      cfg_.hard_mount_limit = cfg_.soft_mount_limit;
    }
    slots_.reserve(cfg_.pool_size);
    for (size_t i = 0; i < cfg_.pool_size; ++i) {
      DaemonSlot s;
      s.slot_id = i;
      s.name = canonical_slot_name(i);
      s.uds_path = canonical_slot_uds_path(cfg_.socket_dir, i);
      s.state = SlotState::kStopped;
      s.soft_mount_limit = cfg_.soft_mount_limit;
      s.hard_mount_limit = cfg_.hard_mount_limit;
      slots_.push_back(std::move(s));
    }
  }

  DaemonPool(const DaemonPool &) = delete;
  DaemonPool &operator=(const DaemonPool &) = delete;

  // Deterministic 64-bit FNV-1a + XXH64-style avalanche hash for consistent
  // client-home slot selection across restarts and supervisor processes.
  static uint64_t hash_client_id(std::string_view client_id) noexcept {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : client_id) {
      h ^= static_cast<uint64_t>(c);
      h *= 1099511628211ULL;
    }
    h ^= h >> 33;
    h *= 0xC2B2AE3D27D4EB4FULL;
    h ^= h >> 29;
    h *= 0x165667B19E3779F9ULL;
    h ^= h >> 32;
    return h;
  }

  static const char *state_name(SlotState st) noexcept {
    switch (st) {
      case SlotState::kStopped: return "stopped";
      case SlotState::kRunning: return "running";
      case SlotState::kFrozen: return "frozen";
      case SlotState::kDraining: return "draining";
      case SlotState::kUnhealthy: return "unhealthy";
    }
    return "unknown";
  }

  // P74 (G71-P0-27): Canonical slot name and UDS path shared across monitor,
  // controller, and daemon startup scripts (`<socket_dir>/ossfs2-slot-<id>.sock`).
  static std::string canonical_slot_name(size_t slot_id) {
    return "ossfs2-slot-" + std::to_string(slot_id);
  }

  static std::string canonical_slot_uds_path(const std::string &socket_dir,
                                             size_t slot_id) {
    if (socket_dir.empty()) return {};
    std::string dir = socket_dir;
    while (dir.size() > 1 && dir.back() == '/') dir.pop_back();
    return dir + "/" + canonical_slot_name(slot_id) + ".sock";
  }

  std::string slot_uds_path(size_t slot_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (slot_id >= slots_.size()) return {};
    return slots_[slot_id].uds_path;
  }

  size_t pool_size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return slots_.size();
  }

  size_t home_slot_for(std::string_view client_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (slots_.empty()) return 0;
    return static_cast<size_t>(hash_client_id(client_id) % slots_.size());
  }

  // Spawns (or respawns) a daemon in `slot_id`, bumping its monotonic
  // generation so heartbeats from any older process are fenced with `-ESTALE`.
  int spawn_slot(size_t slot_id, int64_t pid, uint64_t now_ms = 0,
                 uint64_t *generation_out = nullptr) {
    if (pid <= 0) return -EINVAL;
    const uint64_t ts = (now_ms > 0) ? now_ms : steady_now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    if (slot_id >= slots_.size()) return -EINVAL;
    auto &slot = slots_[slot_id];
    slot.generation = ++next_generation_;
    slot.pid = pid;
    slot.state = SlotState::kRunning;
    slot.last_heartbeat_ms = ts;
    slot.excluded = false;
    if (generation_out) *generation_out = slot.generation;
    return 0;
  }

  // P74 (G71-P0-27): Non-clobbering live-slot reconciliation for monitor poll
  // loops. Updates `pid` and bumps `generation` ONLY when the slot is newly
  // discovered or its daemon PID genuinely changed; NEVER bumps generation or
  // overwrites `kFrozen` / `kDraining` / `excluded` on steady-state polls!
  int reconcile_live_slot(uint32_t slot_id, pid_t real_pid, bool is_alive,
                          uint64_t now_ms = 0) {
    const uint64_t ts = (now_ms > 0) ? now_ms : steady_now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    if (slot_id >= slots_.size()) return -EINVAL;
    auto &slot = slots_[slot_id];
    if (!is_alive) {
      if (slot.state == SlotState::kRunning ||
          slot.state == SlotState::kDraining) {
        slot.state = SlotState::kUnhealthy;
      }
      return 0;
    }
    const int64_t pid_val = static_cast<int64_t>(real_pid);
    const bool newly_discovered =
        (slot.state == SlotState::kStopped || slot.generation == 0);
    const bool pid_changed = (pid_val > 0 && slot.pid != pid_val);
    if (newly_discovered || pid_changed) {
      slot.generation = ++next_generation_;
      if (pid_val > 0) slot.pid = pid_val;
      if (slot.state == SlotState::kStopped ||
          slot.state == SlotState::kUnhealthy) {
        slot.state = SlotState::kRunning;
      }
    } else if (slot.state == SlotState::kUnhealthy) {
      slot.state = SlotState::kRunning;
    }
    if (ts >= slot.last_heartbeat_ms) {
      slot.last_heartbeat_ms = ts;
    }
    return 0;
  }

  // Reconciles observed active mount count for a slot (e.g. from
  // MountRecordStore) without disturbing routing table entries.
  int sync_slot_active_mounts(size_t slot_id, uint32_t observed_mounts) {
    std::lock_guard<std::mutex> lk(mu_);
    if (slot_id >= slots_.size()) return -EINVAL;
    slots_[slot_id].active_mounts = observed_mounts;
    return 0;
  }

  // Configures per-slot mount limits (optional override of pool defaults).
  int set_slot_limits(size_t slot_id, uint32_t soft_limit,
                      uint32_t hard_limit) {
    if (hard_limit > 0 && hard_limit < soft_limit) return -EINVAL;
    std::lock_guard<std::mutex> lk(mu_);
    if (slot_id >= slots_.size()) return -EINVAL;
    slots_[slot_id].soft_mount_limit = soft_limit;
    slots_[slot_id].hard_mount_limit = hard_limit;
    return 0;
  }

  int set_slot_draining(size_t slot_id) {
    std::lock_guard<std::mutex> lk(mu_);
    if (slot_id >= slots_.size()) return -EINVAL;
    if (slots_[slot_id].state == SlotState::kStopped) return -EINVAL;
    slots_[slot_id].state = SlotState::kDraining;
    return 0;
  }

  int set_slot_unhealthy(size_t slot_id) {
    std::lock_guard<std::mutex> lk(mu_);
    if (slot_id >= slots_.size()) return -EINVAL;
    if (slots_[slot_id].state == SlotState::kStopped) return -EINVAL;
    slots_[slot_id].state = SlotState::kUnhealthy;
    return 0;
  }

  int set_slot_excluded(size_t slot_id, bool excluded) {
    std::lock_guard<std::mutex> lk(mu_);
    if (slot_id >= slots_.size()) return -EINVAL;
    slots_[slot_id].excluded = excluded;
    return 0;
  }

  // Generation-fenced heartbeat ingestion.
  // Rejects stale/mismatched generations (or heartbeats to a stopped slot)
  // with `kErrFenced` (`-ESTALE`) and increments `stats.fenced_heartbeats`.
  int record_heartbeat(size_t slot_id, uint64_t generation,
                       uint64_t now_ms = 0) {
    if (generation == 0) return -EINVAL;
    const uint64_t ts = (now_ms > 0) ? now_ms : steady_now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    if (slot_id >= slots_.size()) return -EINVAL;
    auto &slot = slots_[slot_id];
    if (slot.state == SlotState::kStopped || generation != slot.generation) {
      stats_.fenced_heartbeats++;
      return kErrFenced;
    }
    if (ts >= slot.last_heartbeat_ms) {
      slot.last_heartbeat_ms = ts;
    }
    // Recover an unhealthy slot once a fresh heartbeat from the current
    // generation arrives, without disturbing Frozen or Draining states.
    if (slot.state == SlotState::kUnhealthy) {
      slot.state = SlotState::kRunning;
    }
    return 0;
  }

  // Scans all live slots and marks those whose last heartbeat exceeded
  // `heartbeat_timeout_ms` as `SlotState::kUnhealthy`.
  // Returns the list of slot IDs newly transitioned to `kUnhealthy`.
  std::vector<size_t> scan_stale_heartbeats(uint64_t now_ms = 0) {
    const uint64_t ts = (now_ms > 0) ? now_ms : steady_now_ms();
    std::vector<size_t> newly_stale;
    if (cfg_.heartbeat_timeout_ms == 0) return newly_stale;
    std::lock_guard<std::mutex> lk(mu_);
    for (auto &slot : slots_) {
      if (slot.state != SlotState::kRunning &&
          slot.state != SlotState::kDraining) {
        continue;
      }
      if (ts >= slot.last_heartbeat_ms &&
          (ts - slot.last_heartbeat_ms) >= cfg_.heartbeat_timeout_ms) {
        slot.state = SlotState::kUnhealthy;
        stats_.stale_detections++;
        newly_stale.push_back(slot.slot_id);
      }
    }
    return newly_stale;
  }

  bool is_mount_assigned(std::string_view mount_id) const {
    if (mount_id.empty()) return false;
    std::lock_guard<std::mutex> lk(mu_);
    return routes_.find(std::string(mount_id)) != routes_.end();
  }

  bool find_mount_slot(std::string_view mount_id, size_t *slot_id_out,
                       std::string *uds_path_out = nullptr) const {
    if (mount_id.empty()) return false;
    std::lock_guard<std::mutex> lk(mu_);
    auto it = routes_.find(std::string(mount_id));
    if (it == routes_.end()) return false;
    const size_t sid = it->second.slot_id;
    if (slot_id_out) *slot_id_out = sid;
    if (uds_path_out && sid < slots_.size()) {
      *uds_path_out = slots_[sid].uds_path;
    }
    return true;
  }

  // Places `mount_id` for `client_id` using consistent-hash client-home
  // affinity + linear soft-limit failover.
  //   - Idempotent for an already-assigned `mount_id`.
  //   - Pass 1: linear probe `(home + step) % N` for first healthy slot with
  //     `active_mounts < soft_mount_limit` (and `< hard_mount_limit`).
  //   - Pass 2: fallback to least-loaded healthy slot with
  //     `active_mounts < hard_mount_limit` (tie-broken by linear probe order).
  //   - Returns `-ENOSPC` if healthy slots exist but all hit `hard_mount_limit`,
  //     or `-EAGAIN` if no healthy slot is available.
  int assign_mount(std::string_view client_id, std::string_view mount_id,
                   Assignment *out, uint64_t now_ms = 0) {
    if (mount_id.empty()) return -EINVAL;
    std::lock_guard<std::mutex> lk(mu_);
    if (slots_.empty()) return -ENOSPC;

    const std::string mount_key(mount_id);
    auto existing = routes_.find(mount_key);
    if (existing != routes_.end()) {
      const auto &slot = slots_[existing->second.slot_id];
      if (!is_slot_alive_locked(slot, now_ms)) {
        return -EAGAIN;
      }
      if (out) {
        const size_t home =
            static_cast<size_t>(hash_client_id(client_id) % slots_.size());
        out->slot_id = slot.slot_id;
        out->generation = slot.generation;
        out->pid = slot.pid;
        out->uds_path = slot.uds_path;
        out->hit_home = (slot.slot_id == home);
        out->over_soft_limit = (slot.active_mounts > slot.soft_mount_limit);
        out->already_existed = true;
      }
      return 0;
    }

    const size_t n = slots_.size();
    const size_t home = static_cast<size_t>(hash_client_id(client_id) % n);

    DaemonSlot *selected = nullptr;
    DaemonSlot *hard_fallback = nullptr;
    bool any_healthy = false;
    bool over_soft = false;

    for (size_t step = 0; step < n; ++step) {
      auto &cand = slots_[(home + step) % n];
      if (!is_eligible_for_placement_locked(cand, now_ms)) continue;
      any_healthy = true;
      const bool below_hard =
          (cand.hard_mount_limit == 0 ||
           cand.active_mounts < cand.hard_mount_limit);
      if (!below_hard) continue;
      if (!hard_fallback || cand.active_mounts < hard_fallback->active_mounts) {
        hard_fallback = &cand;
      }
      if (cand.active_mounts < cand.soft_mount_limit) {
        selected = &cand;
        break;
      }
    }

    if (!selected) {
      if (!hard_fallback) {
        return any_healthy ? -ENOSPC : -EAGAIN;
      }
      selected = hard_fallback;
      over_soft = true;
    }

    selected->active_mounts++;
    routes_.emplace(mount_key, MountRoute{selected->slot_id,
                                          std::string(client_id)});
    stats_.assignments++;
    const bool hit_home = (selected->slot_id == home);
    if (hit_home) {
      stats_.home_hits++;
    } else {
      stats_.failovers++;
    }

    if (out) {
      out->slot_id = selected->slot_id;
      out->generation = selected->generation;
      out->pid = selected->pid;
      out->uds_path = selected->uds_path;
      out->hit_home = hit_home;
      out->over_soft_limit = over_soft;
      out->already_existed = false;
    }
    return 0;
  }

  // Releases a previously assigned mount from its owning daemon slot.
  int release_mount(std::string_view mount_id) {
    if (mount_id.empty()) return -EINVAL;
    std::lock_guard<std::mutex> lk(mu_);
    auto it = routes_.find(std::string(mount_id));
    if (it == routes_.end()) return -ENOENT;
    auto &slot = slots_[it->second.slot_id];
    if (slot.active_mounts > 0) slot.active_mounts--;
    routes_.erase(it);
    return 0;
  }

  // Looks up the owning slot for an already-assigned mount.
  bool lookup_mount(std::string_view mount_id, size_t *slot_id_out) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = routes_.find(std::string(mount_id));
    if (it == routes_.end()) return false;
    if (slot_id_out) *slot_id_out = it->second.slot_id;
    return true;
  }

  // Zero-jitter shrink (`Freeze -> Re-check -> Stop`):
  //   1. Under lock: transitions `Running`/`Draining` -> `Frozen` so no new
  //      mounts can be placed on this slot.
  //   2. Optional unlocked callback `on_frozen_check(snap)`: allows external
  //      record verification (or concurrency testing) while the slot is Frozen;
  //      returning `false` aborts the shrink cleanly.
  //   3. Under lock: re-checks `active_mounts == 0`; if busy or external check
  //      failed, atomically rolls back `Frozen -> prev_state`, increments
  //      `shrink_aborted_busy`, and returns `-EBUSY`.
  //   4. Optional unlocked `on_stop(snap)` callback (still `Frozen`, rolling
  //      back to `prev_state` if stop fails).
  //   5. Under lock: final `active_mounts == 0` confirmation -> transitions to
  //      `Stopped`, clears `pid`, and increments `shrink_completed`.
  int try_shrink_slot(
      size_t slot_id,
      const std::function<bool(const DaemonSlot &)> &on_frozen_check = nullptr,
      const std::function<int(const DaemonSlot &)> &on_stop = nullptr) {
    SlotState prev_state = SlotState::kRunning;
    DaemonSlot snap;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (slot_id >= slots_.size()) return -EINVAL;
      auto &slot = slots_[slot_id];
      if (slot.state == SlotState::kFrozen) return -EBUSY;
      if (slot.state != SlotState::kRunning &&
          slot.state != SlotState::kDraining) {
        return -EINVAL;
      }
      prev_state = slot.state;
      slot.state = SlotState::kFrozen;
      snap = slot;
    }

    bool external_empty = true;
    if (on_frozen_check) {
      external_empty = on_frozen_check(snap);
    }

    {
      std::lock_guard<std::mutex> lk(mu_);
      auto &slot = slots_[slot_id];
      if (slot.generation != snap.generation ||
          slot.state != SlotState::kFrozen) {
        return -ESTALE;
      }
      if (slot.active_mounts > 0 || !external_empty) {
        slot.state = prev_state;
        stats_.shrink_aborted_busy++;
        return -EBUSY;
      }
      if (!on_stop) {
        slot.state = SlotState::kStopped;
        slot.pid = 0;
        stats_.shrink_completed++;
        return 0;
      }
      snap = slot;
    }

    int stop_rc = on_stop(snap);
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto &slot = slots_[slot_id];
      if (slot.generation != snap.generation ||
          slot.state != SlotState::kFrozen) {
        return -ESTALE;
      }
      if (stop_rc != 0 || slot.active_mounts > 0) {
        slot.state = prev_state;
        stats_.shrink_aborted_busy++;
        return (stop_rc != 0) ? stop_rc : -EBUSY;
      }
      slot.state = SlotState::kStopped;
      slot.pid = 0;
      stats_.shrink_completed++;
      return 0;
    }
  }

  DaemonSlot get_slot(size_t slot_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (slot_id >= slots_.size()) return DaemonSlot{};
    return slots_[slot_id];
  }

  std::vector<DaemonSlot> snapshot_slots() const {
    std::lock_guard<std::mutex> lk(mu_);
    return slots_;
  }

  Stats stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    return stats_;
  }

 private:
  struct MountRoute {
    size_t slot_id = 0;
    std::string client_id;
  };

  static std::string make_slot_name(size_t index) {
    return canonical_slot_name(index);
  }

  static uint64_t steady_now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  bool is_heartbeat_fresh_locked(const DaemonSlot &slot,
                                 uint64_t now_ms) const {
    if (now_ms == 0 || cfg_.heartbeat_timeout_ms == 0 ||
        slot.last_heartbeat_ms == 0) {
      return true;
    }
    if (now_ms < slot.last_heartbeat_ms) return true;
    return (now_ms - slot.last_heartbeat_ms) < cfg_.heartbeat_timeout_ms;
  }

  bool is_slot_alive_locked(const DaemonSlot &slot, uint64_t now_ms) const {
    if (slot.state == SlotState::kStopped ||
        slot.state == SlotState::kUnhealthy) {
      return false;
    }
    return is_heartbeat_fresh_locked(slot, now_ms);
  }

  bool is_eligible_for_placement_locked(const DaemonSlot &slot,
                                        uint64_t now_ms) const {
    if (slot.state != SlotState::kRunning || slot.excluded) return false;
    return is_heartbeat_fresh_locked(slot, now_ms);
  }

  Config cfg_;
  mutable std::mutex mu_;
  uint64_t next_generation_ = 0;
  std::vector<DaemonSlot> slots_;
  std::unordered_map<std::string, MountRoute> routes_;
  Stats stats_;
};

}  // namespace OssFileSystem

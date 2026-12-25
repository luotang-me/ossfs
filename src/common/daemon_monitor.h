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

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "common/daemon_pool.h"
#include "common/resource_guard.h"

namespace OssFileSystem {

// P56 (P0-B01 / W13): Host-level multi-daemon supervisor wiring `DaemonPool` +
// `ResourceGuard` + advisory `monitor.lock` leader flock + bounded 8s UDS
// Prometheus scrape aggregation with `fsx_pool_slot` injection and `# HELP`/
// `# TYPE` deduplication (inspired by ByteFuse fusemonitor/*).
class DaemonMonitor {
 public:
  struct Config {
    std::string lock_path = "/run/ossfs2/monitor.lock";
    size_t min_slots = 1;
    size_t max_slots = 8;
    uint32_t soft_mount_limit = 8;
    uint32_t hard_mount_limit = 32;
    uint64_t scrape_deadline_ms = 8000;
    DaemonPool::Config pool_cfg;
    ResourceGuard::BudgetConfig budget_cfg;
  };

  struct ResizePlan {
    size_t desired_running = 0;
    std::vector<size_t> slots_to_start;
    std::vector<size_t> slots_to_shrink;
  };

  DaemonMonitor() : DaemonMonitor(Config()) {}
  explicit DaemonMonitor(Config cfg);
  ~DaemonMonitor();

  DaemonMonitor(const DaemonMonitor &) = delete;
  DaemonMonitor &operator=(const DaemonMonitor &) = delete;

  // Advisory non-blocking leader flock on `monitor.lock`.
  bool try_acquire_leader_lock(std::string *err_out = nullptr);
  void release_leader_lock();
  bool is_leader() const { return lock_fd_ >= 0; }

  DaemonPool &pool() { return pool_; }
  const DaemonPool &pool() const { return pool_; }
  ResourceGuard &resource_guard() { return guard_; }
  const ResourceGuard &resource_guard() const { return guard_; }

  // Predictive resource-guarded admission for a new mount across the pool.
  ResourceGuard::Decision check_host_mount_admission(
      uint64_t observed_mem_bytes = 0) const;

  // Compute pool scale-up / shrink-idle actions based on active mounts and
  // soft_mount_limit while respecting [min_slots, max_slots].
  ResizePlan plan_resize() const;

  // Execute zero-jitter shrink on idle slots listed in `plan.slots_to_shrink`.
  size_t reap_idle_slots(
      const std::vector<size_t> &candidate_slots,
      std::function<bool(size_t)> freeze_hook = nullptr,
      std::function<int(const DaemonPool::DaemonSlot &)> stop_hook = nullptr);

  // Bounded multi-daemon Prometheus scrape aggregator. Injects
  // `fsx_pool_slot="<slot_name>"` into each sample line and deduplicates
  // `# HELP` / `# TYPE` headers across slots.
  using SlotScraperFn =
      std::function<bool(const DaemonPool::DaemonSlot &, std::string *body_out)>;
  std::string aggregate_prometheus_scrapes(SlotScraperFn scraper = nullptr) const;

  // Static helper exposed for deterministic unit testing of line rewriting.
  static std::string merge_prometheus_payloads(
      const std::vector<std::pair<std::string, std::string>> &slot_payloads);

 private:
  Config cfg_;
  DaemonPool pool_;
  ResourceGuard guard_;
  int lock_fd_ = -1;
};

}  // namespace OssFileSystem

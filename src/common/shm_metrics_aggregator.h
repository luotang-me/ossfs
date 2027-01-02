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

#include <pthread.h>
#include <sys/types.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace OssFileSystem {

// Cross-process POSIX SHM Metrics Aggregator with multi-process Prometheus
// rollup and leader election.
//
// Enables multiple FUSE daemons, P2P Agents, or `libossfs2_bypass.so` worker
// processes on the same host to publish counters/gauges into a shared mmap
// region protected by `PTHREAD_PROCESS_SHARED` + `PTHREAD_MUTEX_ROBUST`
// (surviving SIGKILL crashes cleanly via `EOWNERDEAD` recovery):
//   - Non-blocking `flock()` leader election so only 1 process owns scraping /
//     ring-buffer history snapshots.
//   - Automatic dead-PID reaping (`kill(pid, 0) == -1 && errno == ESRCH`) so
//     crashed workers never leak stale gauges or exhaust the 64-slot table.
//   - 60-slot circular history ring for rate/window analytics.
//   - Native Prometheus exposition formatter (`render_prometheus`).
class ShmMetricsAggregator {
 public:
  static constexpr uint64_t kMagic = 0x314747414D48534FULL;  // "OSHMAGG1"
  static constexpr uint32_t kVersion = 1;
  static constexpr size_t kMaxProcesses = 64;
  static constexpr size_t kMaxMetricsPerProc = 16;
  static constexpr size_t kMaxMetricNameLen = 48;
  static constexpr size_t kMaxRoleLen = 24;
  static constexpr size_t kHistoryRingSize = 60;

  struct HistoryPoint {
    uint64_t timestamp_sec = 0;
    uint32_t active_processes = 0;
    uint64_t total_reads = 0;
    uint64_t total_bytes_read = 0;
    uint64_t total_cache_hits = 0;
    uint64_t total_errors = 0;
  };

  struct AggregatedMetric {
    std::string name;
    bool is_gauge = false;
    uint64_t total_value = 0;
    uint32_t contributors = 0;
  };

  ShmMetricsAggregator() = default;
  ~ShmMetricsAggregator();

  ShmMetricsAggregator(const ShmMetricsAggregator &) = delete;
  ShmMetricsAggregator &operator=(const ShmMetricsAggregator &) = delete;

  // Opens or creates the shared-memory backing file at `shm_file_path`.
  int open(const std::string &shm_file_path, bool unlink_on_destroy = false);
  void close();
  bool is_open() const { return region_ != nullptr; }

  // Non-blocking leader election via `flock(LOCK_EX | LOCK_NB)`.
  bool try_acquire_leader();
  void release_leader();
  bool is_leader() const { return is_leader_; }

  // Registers (or re-binds) a process slot (default `pid == 0` uses getpid()).
  int register_process(std::string_view role, pid_t pid = 0);
  void unregister_process(pid_t pid = 0);

  // Updates a counter (monotonic total) or gauge for `pid` (default getpid()).
  int report_counter(std::string_view name, uint64_t value, pid_t pid = 0);
  int report_gauge(std::string_view name, uint64_t value, pid_t pid = 0);

  // Reaps slots belonging to dead PIDs (`kill(pid, 0) == -1 && errno == ESRCH`)
  // and returns number of reaped slots.
  size_t reap_dead_processes();

  // Aggregates all live processes' metrics (reaping dead PIDs first).
  std::vector<AggregatedMetric> aggregate(uint32_t *active_procs_out = nullptr);

  // Appends one point to the circular 60-slot history ring.
  int record_history_snapshot(uint64_t override_ts_sec = 0);
  std::vector<HistoryPoint> history_snapshots();

  // Formats aggregated cross-process metrics in Prometheus text exposition.
  std::string render_prometheus(std::string_view prefix = "ossfs2_host_agg");

  uint64_t owner_dead_recoveries() const;

 private:
  struct MetricSlot {
    char name[kMaxMetricNameLen];
    uint64_t value;
    uint8_t occupied;
    uint8_t is_gauge;
    uint8_t pad[6];
  };

  struct ProcessSlot {
    int32_t pid;
    uint8_t active;
    uint8_t pad[3];
    uint64_t last_update_sec;
    char role[kMaxRoleLen];
    MetricSlot metrics[kMaxMetricsPerProc];
  };

  struct SharedRegion {
    uint64_t magic;
    uint32_t version;
    uint32_t init_done;
    pthread_mutex_t mu;
    uint64_t owner_dead_recoveries;
    uint32_t history_head;
    uint32_t history_count;
    HistoryPoint history[kHistoryRingSize];
    ProcessSlot procs[kMaxProcesses];
  };

  int lock_robust();
  void unlock_robust();
  int report_metric_internal(std::string_view name, uint64_t value,
                             bool is_gauge, pid_t pid);

  std::string path_;
  std::string leader_lock_path_;
  bool unlink_on_destroy_ = false;
  int shm_fd_ = -1;
  int leader_fd_ = -1;
  bool is_leader_ = false;
  SharedRegion *region_ = nullptr;
  pid_t registered_pid_ = 0;
};

}  // namespace OssFileSystem

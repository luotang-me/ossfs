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
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>

namespace OssFileSystem {

struct CgroupMemoryInfo {
  uint64_t limit_bytes = 0;     // 0 = unlimited / not detected
  uint64_t current_bytes = 0;   // 0 = unavailable
  uint64_t oom_kill_count = 0;  // P25 (P2-3): memory.events(.local) / oom_control
  int cgroup_version = 0;       // 0 = none, 1 = cgroup v1, 2 = cgroup v2
  std::string cgroup_dir;       // Resolved directory containing memory.current / usage
  // P55 (P3-01) + P58 (N-P1-28): Optional fields distinguish "unreadable"
  // (nullopt) from "unlimited" (`is_unlimited = true`, `limit_opt = 0`) and
  // zero OOM kills (populated ONLY when memory.events/oom_control was readable).
  bool is_unlimited = false;
  std::optional<uint64_t> limit_opt;
  std::optional<uint64_t> current_opt;
  std::optional<uint64_t> oom_kill_opt;
};

struct SliceMemoryAggregate {
  size_t units_scanned = 0;
  uint64_t total_current_bytes = 0;
  uint64_t total_oom_kills = 0;
  std::optional<uint64_t> slice_limit_bytes;
};

// P55 (P3-01): Aggregates memory.current and oom_kill across all child service
// cgroup directories under a systemd slice directory (e.g. ossfs2-pool.slice).
SliceMemoryAggregate aggregate_systemd_slice_memory(
    const std::string &slice_cgroup_dir);

// P76 (G71-P1-26): Fast d_type-filtered pool cgroup memory aggregator scanning
// only `<slice_prefix>*.service` / `<slice_prefix>*.slice` /
// `system-<slice_prefix>*.slice` cgroups under `cgroup_root` without issuing
// `lstat()` storms on regular cgroup files.
SliceMemoryAggregate aggregate_ossfs2_pool_cgroup_memory(
    const std::string &cgroup_root = "/sys/fs/cgroup",
    const std::string &slice_prefix = "ossfs2");

// Reads cgroup v2 (`memory.events.local` / `memory.events`) or cgroup v1
// (`memory.oom_control`) `oom_kill` counter without requiring CAP_SYSLOG.
uint64_t read_cgroup_oom_kill_count(const std::string &cgroup_dir,
                                    int cgroup_version);

// Detects the tightest finite cgroup v1/v2 memory limit governing the current
// process. Accepts custom roots/paths for deterministic unit testing.
CgroupMemoryInfo detect_cgroup_memory(
    const std::string &cgroup_root = "/sys/fs/cgroup",
    const std::string &proc_cgroup = "/proc/self/cgroup");

// Reads the current process resident set size (RSS) in bytes from statm.
uint64_t read_process_rss_bytes(const std::string &statm_path = "/proc/self/statm");

// Reads host MemTotal and MemAvailable in bytes from /proc/meminfo.
bool read_host_meminfo_bytes(uint64_t *mem_total_out, uint64_t *mem_avail_out,
                             const std::string &meminfo_path = "/proc/meminfo");

// Returns min(host_mem_bytes, cgroup_limit) when a tighter cgroup limit exists.
uint64_t get_effective_total_memory(
    uint64_t host_mem_bytes,
    const std::string &cgroup_root = "/sys/fs/cgroup",
    const std::string &proc_cgroup = "/proc/self/cgroup",
    CgroupMemoryInfo *cg_out = nullptr);

// Process-wide adaptive memory pressure monitor shared across FUSE and
// CloudDrive subsystems. Samples usage at most once every 250ms unless forced.
class MemoryPressureMonitor {
 public:
  enum class Level : uint8_t {
    kNormal = 0,    // < 75% of budget (or budget == 0)
    kElevated = 1,  // [75%, 85%) -> halve prefetch / read-ahead
    kHigh = 2,      // >= 85% -> pause background prefetch & trim pools/caches
  };

  static MemoryPressureMonitor &instance();

  void configure(uint64_t budget_bytes,
                 const std::string &cgroup_root = "/sys/fs/cgroup",
                 const std::string &proc_cgroup = "/proc/self/cgroup");

  // Samples memory usage (rate-limited to 250ms unless force == true) and
  // returns the current pressure level.
  Level sample(bool force = false);

  Level level() {
    return sample(false);
  }

  // Fast lock-free read of last sampled level (for hot paths).
  Level cached_level() const {
    return static_cast<Level>(cached_level_.load(std::memory_order_acquire));
  }

  // Returns prefetch multiplier: 1.0 (normal), 0.5 (elevated), 0.0 (high).
  double prefetch_scale() {
    switch (sample(false)) {
      case Level::kNormal:
        return 1.0;
      case Level::kElevated:
        return 0.5;
      case Level::kHigh:
      default:
        return 0.0;
    }
  }

  uint64_t budget_bytes() const {
    return budget_bytes_.load(std::memory_order_acquire);
  }
  uint64_t last_usage_bytes() const {
    return last_usage_bytes_.load(std::memory_order_acquire);
  }
  uint64_t high_pressure_events() const {
    return high_pressure_events_.load(std::memory_order_relaxed);
  }
  int cgroup_version() const {
    return cgroup_version_.load(std::memory_order_acquire);
  }
  uint64_t oom_kill_count() const {
    return oom_kill_count_.load(std::memory_order_acquire);
  }

  // Test hooks for deterministic unit tests.
  void set_usage_reader_for_test(std::function<uint64_t()> reader);
  void set_meminfo_path_for_test(const std::string &meminfo_path);
  void reset_for_test();

 private:
  MemoryPressureMonitor() = default;
  bool read_cgroup_working_set_locked(uint64_t *out) const;

  std::mutex mu_;
  std::string usage_file_;
  std::string stat_file_;
  std::string stat_reclaimable_key_;
  std::string cgroup_dir_;
  std::string meminfo_path_ = "/proc/meminfo";
  uint64_t cg_limit_bytes_ = 0;
  std::function<uint64_t()> test_usage_reader_;
  std::atomic<uint64_t> budget_bytes_{0};
  std::atomic<uint64_t> last_usage_bytes_{0};
  std::atomic<uint64_t> last_sample_us_{0};
  std::atomic<uint64_t> high_pressure_events_{0};
  std::atomic<uint64_t> oom_kill_count_{0};
  std::atomic<int> cgroup_version_{0};
  std::atomic<uint8_t> cached_level_{static_cast<uint8_t>(Level::kNormal)};
};

}  // namespace OssFileSystem

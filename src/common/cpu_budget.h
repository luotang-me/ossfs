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
#include <string>

namespace OssFileSystem {

// Effective CPU count discovered from host online CPUs, sched_getaffinity(),
// and cgroup v2 (cpu.max) / cgroup v1 (cpu.cfs_quota_us / cpu.cfs_period_us).
struct EffectiveCpuInfo {
  uint32_t online_cpus = 1;
  uint32_t affinity_cpus = 1;
  double cgroup_quota_cpus = 0.0;  // 0.0 = unlimited / not configured
  double effective_cpus = 1.0;
  std::string source = "online";
};

// Dynamic resource budget sized from effective CPU count (inspired by
// ByteFuse TosVhostResourceDefaults::FromCpu).
struct AutoResourceBudget {
  double effective_cpus = 1.0;
  bool managed_pool = false;
  uint32_t fuse_max_background = 256;
  uint32_t fuse_congestion_threshold = 192;
  uint32_t http_max_host_connections = 256;
  uint32_t upload_concurrency = 4;
  uint32_t parallel_download_concurrency = 4;
  // P69 (G63-P1-21): Recommended worker thread budget = max(16, ceil(eff * 1.2)).
  uint32_t worker_threads = 16;

  static AutoResourceBudget from_effective_cpus(double cpus,
                                                bool managed_pool = false);
};

// Probes the current process's effective CPU count (respecting >1024-CPU
// dynamic CPU_ALLOC affinity, /proc/self/mountinfo-resolved cgroup v1/v2
// mounts with column-4 root relative mapping, and an optional probe deadline
// timeout in milliseconds).
EffectiveCpuInfo probe_effective_cpus(uint64_t timeout_ms = 500);

// P30 (P1): Process-wide cached CPU probe (avoids spawning repeated detached
// probe threads when queried across mounts/subsystems).
EffectiveCpuInfo probe_effective_cpus_cached(uint64_t timeout_ms = 500);

// Testable helper parsing /proc/self/mountinfo to resolve the cgroup v2
// unified mountpoint or cgroup v1 cpu controller mountpoint.
std::string find_cgroup_mount_from_mountinfo(const std::string &mountinfo,
                                             bool cgroup_v2);

// P30 (P1): Resolves effective cgroup filesystem path from mountinfo column 4
// (`root`) + column 5 (`mountpoint`) + `/proc/self/cgroup` relative path,
// fixing containerized cgroup-namespace mounts where `root != "/"`.
std::string resolve_cgroup_dir_from_mountinfo_root(
    const std::string &mount_root, const std::string &mountpoint,
    const std::string &proc_cgroup_rel);

// Testable helper parsing a cgroup v2 cpu.max line (e.g. "400000 100000" or
// "max 100000"). Returns 0.0 when unlimited or unparseable.
double parse_cgroup_v2_cpu_max(const std::string &content);

// Testable helper computing quota CPUs from cgroup v1 quota/period values.
double compute_cgroup_v1_quota_cpus(int64_t quota_us, int64_t period_us);

// Testable helper querying sched_getaffinity with dynamically allocated
// CPU_ALLOC sets supporting >1024-CPU hosts without EINVAL.
uint32_t probe_affinity_cpu_count();

}  // namespace OssFileSystem

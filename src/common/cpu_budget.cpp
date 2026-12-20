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

#include "cpu_budget.h"

#include <sched.h>
#include <unistd.h>

#include <algorithm>
#include <cmath>
#include <fstream>
#include <sstream>
#include <thread>

namespace OssFileSystem {

namespace {

bool read_first_line(const std::string &path, std::string *out) {
  std::ifstream ifs(path);
  if (!ifs.is_open()) return false;
  if (!std::getline(ifs, *out)) return false;
  return true;
}

bool read_int64_file(const std::string &path, int64_t *out) {
  std::string line;
  if (!read_first_line(path, &line)) return false;
  try {
    *out = std::stoll(line);
    return true;
  } catch (...) {
    return false;
  }
}

std::string find_proc_cgroup_v2_path() {
  std::ifstream ifs("/proc/self/cgroup");
  std::string line;
  while (std::getline(ifs, line)) {
    if (line.rfind("0::", 0) == 0) {
      std::string rel = line.substr(3);
      if (rel.empty() || rel == "/") return "/sys/fs/cgroup";
      if (rel.front() != '/') rel.insert(rel.begin(), '/');
      return "/sys/fs/cgroup" + rel;
    }
  }
  return "/sys/fs/cgroup";
}

double probe_cgroup_v2_quota_cpus() {
  std::string cur = find_proc_cgroup_v2_path();
  double min_quota = 0.0;
  // Walk up ancestor directories to respect parent slice CPUQuota limits.
  for (int depth = 0; depth < 16 && !cur.empty(); ++depth) {
    std::string line;
    if (read_first_line(cur + "/cpu.max", &line)) {
      double q = parse_cgroup_v2_cpu_max(line);
      if (q > 0.0 && (min_quota == 0.0 || q < min_quota)) {
        min_quota = q;
      }
    }
    if (cur == "/sys/fs/cgroup") break;
    size_t slash = cur.rfind('/');
    if (slash == std::string::npos || slash < 14) break;
    cur.resize(slash);
  }
  return min_quota;
}

double probe_cgroup_v1_quota_cpus() {
  int64_t quota = -1;
  int64_t period = 0;
  if (read_int64_file("/sys/fs/cgroup/cpu/cpu.cfs_quota_us", &quota) &&
      read_int64_file("/sys/fs/cgroup/cpu/cpu.cfs_period_us", &period)) {
    return compute_cgroup_v1_quota_cpus(quota, period);
  }
  if (read_int64_file("/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_quota_us", &quota) &&
      read_int64_file("/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_period_us",
                      &period)) {
    return compute_cgroup_v1_quota_cpus(quota, period);
  }
  return 0.0;
}

}  // namespace

double parse_cgroup_v2_cpu_max(const std::string &content) {
  std::istringstream iss(content);
  std::string quota_tok;
  int64_t period_us = 0;
  if (!(iss >> quota_tok >> period_us)) return 0.0;
  if (quota_tok == "max" || period_us <= 0) return 0.0;
  try {
    int64_t quota_us = std::stoll(quota_tok);
    if (quota_us <= 0) return 0.0;
    return static_cast<double>(quota_us) / static_cast<double>(period_us);
  } catch (...) {
    return 0.0;
  }
}

double compute_cgroup_v1_quota_cpus(int64_t quota_us, int64_t period_us) {
  if (quota_us <= 0 || period_us <= 0) return 0.0;
  return static_cast<double>(quota_us) / static_cast<double>(period_us);
}

EffectiveCpuInfo probe_effective_cpus() {
  EffectiveCpuInfo info;
  long nprocs = ::sysconf(_SC_NPROCESSORS_ONLN);
  if (nprocs <= 0) {
    nprocs = static_cast<long>(std::thread::hardware_concurrency());
  }
  info.online_cpus = static_cast<uint32_t>(std::max<long>(1, nprocs));
  info.affinity_cpus = info.online_cpus;
  info.effective_cpus = static_cast<double>(info.online_cpus);
  info.source = "online";

  cpu_set_t set;
  CPU_ZERO(&set);
  if (::sched_getaffinity(0, sizeof(set), &set) == 0) {
    int cnt = CPU_COUNT(&set);
    if (cnt > 0 && static_cast<uint32_t>(cnt) < info.online_cpus) {
      info.affinity_cpus = static_cast<uint32_t>(cnt);
      info.effective_cpus = static_cast<double>(cnt);
      info.source = "sched_affinity";
    }
  }

  double cg = probe_cgroup_v2_quota_cpus();
  const char *cg_src = "cgroup_v2";
  if (cg <= 0.0) {
    cg = probe_cgroup_v1_quota_cpus();
    cg_src = "cgroup_v1";
  }
  if (cg > 0.0) {
    info.cgroup_quota_cpus = cg;
    if (cg < info.effective_cpus) {
      info.effective_cpus = std::max(0.25, cg);
      info.source = cg_src;
    }
  }
  return info;
}

AutoResourceBudget AutoResourceBudget::from_effective_cpus(double cpus,
                                                           bool managed_pool) {
  AutoResourceBudget b;
  double eff = std::max(1.0, cpus);
  b.effective_cpus = eff;
  b.managed_pool = managed_pool;

  // ByteFuse TosVhostResourceDefaults formula:
  //   2 inflight requests per effective CPU, 3 shared connections per CPU,
  //   with distinct floors for standalone vs managed pool slots.
  const uint32_t min_bg = managed_pool ? 64U : 128U;
  const uint32_t min_conn = managed_pool ? 128U : 256U;
  uint32_t raw_bg = static_cast<uint32_t>(std::ceil(eff * 2.0));
  uint32_t raw_conn = static_cast<uint32_t>(std::ceil(eff * 3.0));

  b.fuse_max_background = std::clamp<uint32_t>(raw_bg, min_bg, 4096U);
  b.fuse_congestion_threshold =
      std::max<uint32_t>(16U, (b.fuse_max_background * 3U) / 4U);
  b.http_max_host_connections =
      std::clamp<uint32_t>(raw_conn, min_conn, 65536U);

  uint32_t io_par = static_cast<uint32_t>(std::ceil(eff / 4.0));
  b.upload_concurrency = std::clamp<uint32_t>(io_par, 2U, 16U);
  b.parallel_download_concurrency = std::clamp<uint32_t>(io_par, 2U, 16U);
  return b;
}

}  // namespace OssFileSystem

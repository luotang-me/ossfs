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

#include <errno.h>
#include <sched.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <fstream>
#include <memory>
#include <mutex>
#include <sstream>
#include <thread>
#include <vector>

namespace OssFileSystem {

namespace {

bool read_first_line(const std::string &path, std::string *out) {
  std::ifstream ifs(path);
  if (!ifs.is_open()) return false;
  if (!std::getline(ifs, *out)) return false;
  return true;
}

bool read_entire_file(const std::string &path, std::string *out) {
  std::ifstream ifs(path);
  if (!ifs.is_open()) return false;
  std::ostringstream ss;
  ss << ifs.rdbuf();
  *out = ss.str();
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

bool deadline_exceeded(std::chrono::steady_clock::time_point deadline) {
  return std::chrono::steady_clock::now() >= deadline;
}

bool has_dotdot_segment(std::string_view rel) {
  size_t i = 0;
  while (i < rel.size()) {
    size_t slash = rel.find('/', i);
    if (slash == std::string_view::npos) slash = rel.size();
    std::string_view seg = rel.substr(i, slash - i);
    if (seg == "..") return true;
    i = slash + 1;
  }
  return false;
}

std::string unescape_mountinfo_path(std::string_view raw) {
  std::string out;
  out.reserve(raw.size());
  for (size_t i = 0; i < raw.size(); ++i) {
    if (raw[i] == '\\' && i + 3 < raw.size() &&
        raw[i + 1] >= '0' && raw[i + 1] <= '7' &&
        raw[i + 2] >= '0' && raw[i + 2] <= '7' &&
        raw[i + 3] >= '0' && raw[i + 3] <= '7') {
      int val = (raw[i + 1] - '0') * 64 + (raw[i + 2] - '0') * 8 +
                (raw[i + 3] - '0');
      out.push_back(static_cast<char>(val));
      i += 3;
    } else {
      out.push_back(raw[i]);
    }
  }
  return out;
}

}  // namespace

// P30 (P1): Resolve cgroup directory respecting mountinfo column 4 (`root`),
// fixing containerized cgroup-ns mounts where root != "/".
std::string resolve_cgroup_dir_from_mountinfo_root(
    const std::string &mount_root, const std::string &mountpoint,
    const std::string &proc_cgroup_rel) {
  auto trim_slash = [](std::string s) {
    while (s.size() > 1 && s.back() == '/') s.pop_back();
    return s;
  };
  std::string mp = trim_slash(mountpoint);
  std::string mroot = mount_root.empty() ? std::string("/") : trim_slash(mount_root);
  std::string rel = proc_cgroup_rel.empty() ? std::string("/") : trim_slash(proc_cgroup_rel);
  if (has_dotdot_segment(rel) || has_dotdot_segment(mroot)) return mp;
  if (rel.front() != '/') rel.insert(rel.begin(), '/');
  if (mroot.front() != '/') mroot.insert(mroot.begin(), '/');

  std::string sub;
  if (mroot == "/") {
    sub = (rel == "/") ? "" : rel;
  } else if (rel == mroot) {
    sub = "";
  } else if (rel.size() > mroot.size() &&
             rel.compare(0, mroot.size(), mroot) == 0 &&
             rel[mroot.size()] == '/') {
    sub = rel.substr(mroot.size());
  } else {
    // Container cgroup-ns where /proc/self/cgroup already reports namespace-local
    // path (e.g. "/") while mount_root reflects host-side subtree path.
    sub = (rel == "/") ? "" : rel;
  }
  return sub.empty() ? mp : (mp + sub);
}

namespace {

struct CgroupMountEntry {
  std::string root;
  std::string mountpoint;
};

std::vector<CgroupMountEntry> find_all_cgroup_mounts_from_mountinfo(
    const std::string &mountinfo, bool cgroup_v2) {
  std::vector<CgroupMountEntry> out;
  std::istringstream iss(mountinfo);
  std::string line;
  while (std::getline(iss, line)) {
    size_t sep = line.find(" - ");
    if (sep == std::string::npos) continue;
    std::istringstream left(line.substr(0, sep));
    std::string id, parent, dev, root, mp;
    if (!(left >> id >> parent >> dev >> root >> mp)) continue;
    std::istringstream right(line.substr(sep + 3));
    std::string fstype, src, super_opts;
    if (!(right >> fstype >> src >> super_opts)) continue;
    if (cgroup_v2) {
      if (fstype == "cgroup2") {
        out.push_back(CgroupMountEntry{unescape_mountinfo_path(root),
                                       unescape_mountinfo_path(mp)});
      }
    } else if (fstype == "cgroup") {
      std::string padded = "," + super_opts + ",";
      if (padded.find(",cpu,") != std::string::npos) {
        out.push_back(CgroupMountEntry{unescape_mountinfo_path(root),
                                       unescape_mountinfo_path(mp)});
      }
    }
  }
  return out;
}

std::string read_proc_cgroup_rel(bool cgroup_v2) {
  std::ifstream ifs("/proc/self/cgroup");
  std::string line;
  while (std::getline(ifs, line)) {
    if (cgroup_v2) {
      if (line.rfind("0::", 0) == 0) {
        std::string rel = line.substr(3);
        return rel.empty() ? std::string("/") : rel;
      }
    } else {
      size_t c1 = line.find(':');
      if (c1 == std::string::npos) continue;
      size_t c2 = line.find(':', c1 + 1);
      if (c2 == std::string::npos) continue;
      std::string ctrls = "," + line.substr(c1 + 1, c2 - c1 - 1) + ",";
      if (ctrls.find(",cpu,") == std::string::npos) continue;
      std::string rel = line.substr(c2 + 1);
      return rel.empty() ? std::string("/") : rel;
    }
  }
  return "/";
}

double probe_cgroup_v2_quota_cpus(
    const std::vector<CgroupMountEntry> &mounts,
    std::chrono::steady_clock::time_point deadline) {
  if (deadline_exceeded(deadline)) return 0.0;
  std::vector<CgroupMountEntry> candidates = mounts;
  if (candidates.empty()) {
    candidates.push_back(CgroupMountEntry{"/", "/sys/fs/cgroup"});
  }
  const std::string proc_rel = read_proc_cgroup_rel(/*cgroup_v2=*/true);
  double min_quota = 0.0;
  for (const auto &m : candidates) {
    if (deadline_exceeded(deadline)) break;
    std::string mp = m.mountpoint.empty() ? std::string("/sys/fs/cgroup") : m.mountpoint;
    std::string cur = resolve_cgroup_dir_from_mountinfo_root(m.root, mp, proc_rel);
    // P30 (P1): Walk all ancestor slices up to mountpoint without 16-level cap.
    while (!cur.empty()) {
      if (deadline_exceeded(deadline)) break;
      std::string line;
      if (read_first_line(cur + "/cpu.max", &line)) {
        double q = parse_cgroup_v2_cpu_max(line);
        if (q > 0.0 && (min_quota == 0.0 || q < min_quota)) {
          min_quota = q;
        }
      }
      if (cur == mp || cur.size() <= mp.size()) break;
      size_t slash = cur.rfind('/');
      if (slash == std::string::npos || slash < mp.size()) break;
      cur.resize(slash);
    }
  }
  return min_quota;
}

double probe_cgroup_v1_quota_cpus(
    const std::vector<CgroupMountEntry> &mounts,
    std::chrono::steady_clock::time_point deadline) {
  if (deadline_exceeded(deadline)) return 0.0;
  std::vector<CgroupMountEntry> candidates = mounts;
  candidates.push_back(CgroupMountEntry{"/", "/sys/fs/cgroup/cpu"});
  candidates.push_back(CgroupMountEntry{"/", "/sys/fs/cgroup/cpu,cpuacct"});
  const std::string proc_rel = read_proc_cgroup_rel(/*cgroup_v2=*/false);
  double min_quota = 0.0;
  for (const auto &m : candidates) {
    if (deadline_exceeded(deadline)) break;
    std::string mp = m.mountpoint;
    std::string cur = resolve_cgroup_dir_from_mountinfo_root(m.root, mp, proc_rel);
    while (!cur.empty()) {
      if (deadline_exceeded(deadline)) break;
      int64_t quota = -1;
      int64_t period = 0;
      if (read_int64_file(cur + "/cpu.cfs_quota_us", &quota) &&
          read_int64_file(cur + "/cpu.cfs_period_us", &period)) {
        double q = compute_cgroup_v1_quota_cpus(quota, period);
        if (q > 0.0 && (min_quota == 0.0 || q < min_quota)) {
          min_quota = q;
        }
      }
      if (cur == mp || cur.size() <= mp.size()) break;
      size_t slash = cur.rfind('/');
      if (slash == std::string::npos || slash < mp.size()) break;
      cur.resize(slash);
    }
  }
  return min_quota;
}

}  // namespace

std::string find_cgroup_mount_from_mountinfo(const std::string &mountinfo,
                                             bool cgroup_v2) {
  auto list = find_all_cgroup_mounts_from_mountinfo(mountinfo, cgroup_v2);
  return list.empty() ? std::string{} : list.front().mountpoint;
}

uint32_t probe_affinity_cpu_count() {
  // P21 (P1-10) / P24 (P1-9): Dynamic CPU_ALLOC sizing up to 1M CPUs without
  // failing with EINVAL on fixed 128-byte stack cpu_set_t.
  for (size_t ncpus = 1024; ncpus <= 1048576; ncpus *= 2) {
    cpu_set_t *set = CPU_ALLOC(ncpus);
    if (!set) break;
    size_t sz = CPU_ALLOC_SIZE(ncpus);
    CPU_ZERO_S(sz, set);
    int r = ::sched_getaffinity(0, sz, set);
    if (r == 0) {
      int cnt = CPU_COUNT_S(sz, set);
      CPU_FREE(set);
      return cnt > 0 ? static_cast<uint32_t>(cnt) : 0;
    }
    int err = errno;
    CPU_FREE(set);
    if (err != EINVAL) break;
  }
  return 0;
}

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

EffectiveCpuInfo probe_effective_cpus(uint64_t timeout_ms) {
  const auto deadline =
      std::chrono::steady_clock::now() +
      std::chrono::milliseconds(timeout_ms > 0 ? timeout_ms : 500ULL);
  EffectiveCpuInfo info;
  long nprocs = ::sysconf(_SC_NPROCESSORS_ONLN);
  if (nprocs <= 0) {
    nprocs = static_cast<long>(std::thread::hardware_concurrency());
  }
  info.online_cpus = static_cast<uint32_t>(std::max<long>(1, nprocs));
  info.affinity_cpus = info.online_cpus;
  info.effective_cpus = static_cast<double>(info.online_cpus);
  info.source = "online";

  uint32_t aff = probe_affinity_cpu_count();
  if (aff > 0 && aff < info.online_cpus) {
    info.affinity_cpus = aff;
    info.effective_cpus = static_cast<double>(aff);
    info.source = "sched_affinity";
  }

  // P24 (P1-9): Run cgroupfs/proc probes on a detached helper thread bounded
  // by `deadline` so a hung cgroupfs never stalls mount startup indefinitely.
  struct AsyncProbeState {
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    double cg = 0.0;
    const char *cg_src = "cgroup_v2";
  };
  auto pstate = std::make_shared<AsyncProbeState>();
  std::thread([pstate, deadline]() {
    std::string mountinfo;
    std::vector<CgroupMountEntry> cg2_mounts;
    std::vector<CgroupMountEntry> cg1_mounts;
    if (!deadline_exceeded(deadline) &&
        read_entire_file("/proc/self/mountinfo", &mountinfo)) {
      cg2_mounts = find_all_cgroup_mounts_from_mountinfo(mountinfo, true);
      cg1_mounts = find_all_cgroup_mounts_from_mountinfo(mountinfo, false);
    }
    double cg = probe_cgroup_v2_quota_cpus(cg2_mounts, deadline);
    const char *cg_src = "cgroup_v2";
    if (cg <= 0.0) {
      cg = probe_cgroup_v1_quota_cpus(cg1_mounts, deadline);
      cg_src = "cgroup_v1";
    }
    {
      std::lock_guard<std::mutex> lk(pstate->mu);
      pstate->cg = cg;
      pstate->cg_src = cg_src;
      pstate->done = true;
    }
    pstate->cv.notify_one();
  }).detach();

  double cg = 0.0;
  const char *cg_src = "cgroup_v2";
  {
    std::unique_lock<std::mutex> lk(pstate->mu);
    if (pstate->cv.wait_until(lk, deadline, [&]() { return pstate->done; })) {
      cg = pstate->cg;
      cg_src = pstate->cg_src;
    }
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

EffectiveCpuInfo probe_effective_cpus_cached(uint64_t timeout_ms) {
  static std::once_flag once;
  static EffectiveCpuInfo cached;
  std::call_once(once, [&]() { cached = probe_effective_cpus(timeout_ms); });
  return cached;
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

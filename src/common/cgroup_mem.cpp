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

#include "common/cgroup_mem.h"

#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string_view>
#include <vector>

namespace OssFileSystem {

namespace {

// Values >= 1 EiB are treated as kernel "unlimited" sentinels (e.g.
// PAGE_COUNTER_MAX ~ 9223372036854771712 in cgroup v1).
constexpr uint64_t kUnlimitedSentinel = (1ULL << 60);
constexpr uint64_t kSampleIntervalUs = 250ULL * 1000;

uint64_t steady_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

std::string trim_ws(std::string s) {
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' ||
                        s.back() == ' ' || s.back() == '\t')) {
    s.pop_back();
  }
  size_t pos = 0;
  while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t')) pos++;
  if (pos > 0) s.erase(0, pos);
  return s;
}

bool read_uint64_file(const std::string &path, uint64_t *out,
                      bool *is_max = nullptr) {
  std::ifstream ifs(path);
  if (!ifs.is_open()) return false;
  std::string line;
  if (!std::getline(ifs, line)) return false;
  line = trim_ws(std::move(line));
  if (line.empty()) return false;
  if (line == "max") {
    if (is_max) *is_max = true;
    return false;
  }
  char *end = nullptr;
  unsigned long long v = std::strtoull(line.c_str(), &end, 10);
  if (!end || *end != '\0') return false;
  *out = static_cast<uint64_t>(v);
  return true;
}

bool read_cgroup_stat_field(const std::string &path, std::string_view key,
                            uint64_t *out) {
  std::ifstream ifs(path);
  if (!ifs.is_open()) return false;
  std::string line;
  while (std::getline(ifs, line)) {
    size_t sp = line.find(' ');
    if (sp == std::string::npos) continue;
    if (std::string_view(line.data(), sp) != key) continue;
    std::string val = trim_ws(line.substr(sp + 1));
    if (val.empty()) return false;
    char *end = nullptr;
    unsigned long long v = std::strtoull(val.c_str(), &end, 10);
    if (!end || *end != '\0') return false;
    *out = static_cast<uint64_t>(v);
    return true;
  }
  return false;
}

std::string join_cgroup_path(const std::string &root,
                             const std::string &rel) {
  if (rel.empty() || rel == "/") return root;
  if (rel.front() == '/') return root + rel;
  return root + "/" + rel;
}

// Walks from start_dir up to stop_dir (inclusive), collecting the tightest
// finite limit from `limit_file` and the deepest readable `usage_file`.
bool walk_cgroup_hierarchy(const std::string &start_dir,
                           const std::string &stop_dir,
                           const std::string &limit_file,
                           const std::string &usage_file,
                           uint64_t *min_limit_out, uint64_t *usage_out,
                           std::string *usage_dir_out) {
  bool saw_any_file = false;
  uint64_t min_limit = 0;
  uint64_t usage = 0;
  std::string usage_dir;

  std::string cur = start_dir;
  while (cur.size() > 1 && cur.back() == '/') cur.pop_back();
  std::string stop = stop_dir;
  while (stop.size() > 1 && stop.back() == '/') stop.pop_back();

  for (int depth = 0; depth < 64; ++depth) {
    uint64_t lim = 0;
    bool is_max = false;
    if (read_uint64_file(cur + "/" + limit_file, &lim, &is_max)) {
      saw_any_file = true;
      if (lim > 0 && lim < kUnlimitedSentinel) {
        if (min_limit == 0 || lim < min_limit) min_limit = lim;
      }
    } else if (is_max) {
      saw_any_file = true;
    }

    if (usage_dir.empty()) {
      uint64_t u = 0;
      if (read_uint64_file(cur + "/" + usage_file, &u)) {
        saw_any_file = true;
        usage = u;
        usage_dir = cur;
      }
    }

    if (cur == stop || cur.size() <= stop.size()) break;
    size_t slash = cur.rfind('/');
    if (slash == std::string::npos || slash < stop.size()) break;
    cur.erase(slash);
    if (cur.empty()) cur = "/";
  }

  if (min_limit_out) *min_limit_out = min_limit;
  if (usage_out) *usage_out = usage;
  if (usage_dir_out) *usage_dir_out = std::move(usage_dir);
  return saw_any_file;
}

}  // namespace

uint64_t read_cgroup_oom_kill_count(const std::string &cgroup_dir,
                                    int cgroup_version) {
  if (cgroup_dir.empty()) return 0;
  uint64_t v = 0;
  if (cgroup_version == 2) {
    if (read_cgroup_stat_field(cgroup_dir + "/memory.events.local", "oom_kill",
                               &v)) {
      return v;
    }
    if (read_cgroup_stat_field(cgroup_dir + "/memory.events", "oom_kill", &v)) {
      return v;
    }
    return 0;
  }
  if (cgroup_version == 1) {
    if (read_cgroup_stat_field(cgroup_dir + "/memory.oom_control", "oom_kill",
                               &v)) {
      return v;
    }
  }
  return 0;
}

CgroupMemoryInfo detect_cgroup_memory(const std::string &cgroup_root,
                                      const std::string &proc_cgroup) {
  CgroupMemoryInfo info;
  std::string v2_rel;
  std::string v1_mem_rel;
  bool has_v2 = false;
  bool has_v1_mem = false;

  std::ifstream ifs(proc_cgroup);
  if (ifs.is_open()) {
    std::string line;
    while (std::getline(ifs, line)) {
      line = trim_ws(std::move(line));
      if (line.empty()) continue;
      size_t c1 = line.find(':');
      if (c1 == std::string::npos) continue;
      size_t c2 = line.find(':', c1 + 1);
      if (c2 == std::string::npos) continue;
      std::string hier = line.substr(0, c1);
      std::string controllers = line.substr(c1 + 1, c2 - c1 - 1);
      std::string rel = line.substr(c2 + 1);
      if (hier == "0" && controllers.empty()) {
        has_v2 = true;
        v2_rel = rel;
      } else {
        // Check if "memory" is one of the comma-separated controllers.
        size_t pos = 0;
        while (pos <= controllers.size()) {
          size_t comma = controllers.find(',', pos);
          std::string tok = (comma == std::string::npos)
                                ? controllers.substr(pos)
                                : controllers.substr(pos, comma - pos);
          if (tok == "memory") {
            has_v1_mem = true;
            v1_mem_rel = rel;
            break;
          }
          if (comma == std::string::npos) break;
          pos = comma + 1;
        }
      }
    }
  }

  // Prefer cgroup v2 when unified hierarchy files exist.
  if (has_v2) {
    uint64_t lim = 0;
    uint64_t cur = 0;
    std::string udir;
    std::string start_dir = join_cgroup_path(cgroup_root, v2_rel);
    bool found = walk_cgroup_hierarchy(start_dir, cgroup_root, "memory.max",
                                       "memory.current", &lim, &cur, &udir);
    if (!found && start_dir != cgroup_root) {
      // Container cgroup namespace may mount the container's cgroup at root.
      found = walk_cgroup_hierarchy(cgroup_root, cgroup_root, "memory.max",
                                    "memory.current", &lim, &cur, &udir);
    }
    if (found) {
      info.cgroup_version = 2;
      info.limit_bytes = lim;
      info.current_bytes = cur;
      info.cgroup_dir = std::move(udir);
      info.oom_kill_count =
          read_cgroup_oom_kill_count(info.cgroup_dir, info.cgroup_version);
      return info;
    }
  }

  // Fallback to cgroup v1 memory controller.
  if (has_v1_mem) {
    std::string v1_root = cgroup_root + "/memory";
    uint64_t lim = 0;
    uint64_t cur = 0;
    std::string udir;
    std::string start_dir = join_cgroup_path(v1_root, v1_mem_rel);
    bool found = walk_cgroup_hierarchy(start_dir, v1_root,
                                       "memory.limit_in_bytes",
                                       "memory.usage_in_bytes", &lim, &cur,
                                       &udir);
    if (!found && start_dir != v1_root) {
      found = walk_cgroup_hierarchy(v1_root, v1_root, "memory.limit_in_bytes",
                                    "memory.usage_in_bytes", &lim, &cur, &udir);
    }
    if (found) {
      info.cgroup_version = 1;
      info.limit_bytes = lim;
      info.current_bytes = cur;
      info.cgroup_dir = std::move(udir);
      info.oom_kill_count =
          read_cgroup_oom_kill_count(info.cgroup_dir, info.cgroup_version);
      return info;
    }
  }

  // Last-resort probe directly at cgroup_root (e.g. minimal container roots).
  uint64_t lim = 0;
  uint64_t cur = 0;
  std::string udir;
  if (walk_cgroup_hierarchy(cgroup_root, cgroup_root, "memory.max",
                            "memory.current", &lim, &cur, &udir)) {
    info.cgroup_version = 2;
    info.limit_bytes = lim;
    info.current_bytes = cur;
    info.cgroup_dir = std::move(udir);
    info.oom_kill_count =
        read_cgroup_oom_kill_count(info.cgroup_dir, info.cgroup_version);
  } else if (walk_cgroup_hierarchy(cgroup_root + "/memory",
                                   cgroup_root + "/memory",
                                   "memory.limit_in_bytes",
                                   "memory.usage_in_bytes", &lim, &cur,
                                   &udir)) {
    info.cgroup_version = 1;
    info.limit_bytes = lim;
    info.current_bytes = cur;
    info.cgroup_dir = std::move(udir);
    info.oom_kill_count =
        read_cgroup_oom_kill_count(info.cgroup_dir, info.cgroup_version);
  }
  return info;
}

uint64_t read_process_rss_bytes(const std::string &statm_path) {
  std::ifstream ifs(statm_path);
  if (!ifs.is_open()) return 0;
  uint64_t total_pages = 0;
  uint64_t rss_pages = 0;
  if (!(ifs >> total_pages >> rss_pages)) return 0;
  long page_sz = ::sysconf(_SC_PAGESIZE);
  if (page_sz <= 0) page_sz = 4096;
  return rss_pages * static_cast<uint64_t>(page_sz);
}

bool read_host_meminfo_bytes(uint64_t *mem_total_out, uint64_t *mem_avail_out,
                             const std::string &meminfo_path) {
  if (!mem_total_out || !mem_avail_out) return false;
  std::ifstream in(meminfo_path);
  if (!in.is_open()) return false;
  uint64_t total_kb = 0, avail_kb = 0;
  bool got_total = false, got_avail = false;
  std::string line;
  while (std::getline(in, line)) {
    if (line.compare(0, 9, "MemTotal:") == 0) {
      std::istringstream iss(line.substr(9));
      if (iss >> total_kb) got_total = true;
    } else if (line.compare(0, 13, "MemAvailable:") == 0) {
      std::istringstream iss(line.substr(13));
      if (iss >> avail_kb) got_avail = true;
    }
    if (got_total && got_avail) break;
  }
  if (!got_total || !got_avail || total_kb == 0) return false;
  *mem_total_out = total_kb * 1024ULL;
  *mem_avail_out = avail_kb * 1024ULL;
  return true;
}

uint64_t get_effective_total_memory(uint64_t host_mem_bytes,
                                    const std::string &cgroup_root,
                                    const std::string &proc_cgroup,
                                    CgroupMemoryInfo *cg_out) {
  CgroupMemoryInfo cg = detect_cgroup_memory(cgroup_root, proc_cgroup);
  if (cg_out) *cg_out = cg;
  if (cg.limit_bytes > 0) {
    if (host_mem_bytes == 0 || cg.limit_bytes < host_mem_bytes) {
      return cg.limit_bytes;
    }
  }
  return host_mem_bytes;
}

MemoryPressureMonitor &MemoryPressureMonitor::instance() {
  static MemoryPressureMonitor mon;
  return mon;
}

void MemoryPressureMonitor::configure(uint64_t budget_bytes,
                                      const std::string &cgroup_root,
                                      const std::string &proc_cgroup) {
  CgroupMemoryInfo cg = detect_cgroup_memory(cgroup_root, proc_cgroup);
  std::lock_guard<std::mutex> lk(mu_);
  budget_bytes_.store(budget_bytes, std::memory_order_release);
  cgroup_version_.store(cg.cgroup_version, std::memory_order_release);
  usage_file_.clear();
  stat_file_.clear();
  stat_reclaimable_key_.clear();
  cgroup_dir_ = cg.cgroup_dir;
  oom_kill_count_.store(cg.oom_kill_count, std::memory_order_release);
  cg_limit_bytes_ = cg.limit_bytes;
  // Only bind to cgroup memory counters when a finite cgroup memory limit
  // actually governs this process. On bare-metal/VM hosts without a container
  // cap (limit_bytes == 0), reading a shared systemd slice's memory.current
  // includes unrelated processes and kernel page cache and would cause false
  // high-pressure throttling.
  if (cg.limit_bytes > 0 && !cg.cgroup_dir.empty()) {
    if (cg.cgroup_version == 2) {
      usage_file_ = cg.cgroup_dir + "/memory.current";
      stat_file_ = cg.cgroup_dir + "/memory.stat";
      stat_reclaimable_key_ = "inactive_file";
    } else if (cg.cgroup_version == 1) {
      usage_file_ = cg.cgroup_dir + "/memory.usage_in_bytes";
      stat_file_ = cg.cgroup_dir + "/memory.stat";
      stat_reclaimable_key_ = "total_inactive_file";
    }
  }
  last_sample_us_.store(0, std::memory_order_release);
  if (budget_bytes == 0) {
    cached_level_.store(static_cast<uint8_t>(Level::kNormal),
                        std::memory_order_release);
  }
}

bool MemoryPressureMonitor::read_cgroup_working_set_locked(
    uint64_t *out) const {
  if (usage_file_.empty()) return false;
  uint64_t current = 0;
  if (!read_uint64_file(usage_file_, &current)) return false;
  // Exclude reclaimable inactive file page cache (Kubernetes/cAdvisor working
  // set formula) so FUSE/local read-cache page cache does not falsely trigger
  // high-pressure backpressure.
  uint64_t reclaimable = 0;
  if (!stat_file_.empty() && !stat_reclaimable_key_.empty() &&
      read_cgroup_stat_field(stat_file_, stat_reclaimable_key_, &reclaimable)) {
    current = (current > reclaimable) ? (current - reclaimable) : 0;
  }
  *out = current;
  return true;
}

MemoryPressureMonitor::Level MemoryPressureMonitor::sample(bool force) {
  const uint64_t budget = budget_bytes_.load(std::memory_order_acquire);
  if (budget == 0) {
    cached_level_.store(static_cast<uint8_t>(Level::kNormal),
                        std::memory_order_release);
    return Level::kNormal;
  }
  const uint64_t now = steady_now_us();
  if (!force) {
    uint64_t last = last_sample_us_.load(std::memory_order_acquire);
    if (last != 0 && now >= last && (now - last) < kSampleIntervalUs) {
      return cached_level();
    }
  }
  std::lock_guard<std::mutex> lk(mu_);
  if (!force) {
    uint64_t last = last_sample_us_.load(std::memory_order_acquire);
    if (last != 0 && now >= last && (now - last) < kSampleIntervalUs) {
      return cached_level();
    }
  }

  uint64_t usage = 0;
  double ratio = 0.0;
  if (test_usage_reader_) {
    usage = test_usage_reader_();
    ratio = static_cast<double>(usage) / static_cast<double>(budget);
  } else {
    uint64_t cg_ws = 0;
    const bool have_cg =
        (cg_limit_bytes_ > 0 && read_cgroup_working_set_locked(&cg_ws));
    if (have_cg && budget >= cg_limit_bytes_) {
      // Container-wide budget mode.
      usage = cg_ws;
      ratio = static_cast<double>(cg_ws) / static_cast<double>(budget);
    } else {
      // Per-process budget mode (bare-metal host or explicit --memory_target
      // tighter than an enclosing cgroup/scope). Still guard against container
      // OOM if the enclosing finite cgroup working set approaches its own cap.
      const uint64_t rss = read_process_rss_bytes();
      const double rss_ratio =
          static_cast<double>(rss) / static_cast<double>(budget);
      ratio = rss_ratio;
      usage = rss;
      if (have_cg) {
        const double cg_ratio =
            static_cast<double>(cg_ws) / static_cast<double>(cg_limit_bytes_);
        if (cg_ratio > ratio) {
          ratio = cg_ratio;
          if (cg_ratio >= 0.75) usage = cg_ws;
        }
      } else {
        // Bare-metal / VM without a finite cgroup cap: also guard against
        // multi-process host OOM by sampling /proc/meminfo MemAvailable/MemTotal
        // (<20% available -> kElevated, <10% available -> kHigh) (H10).
        uint64_t host_total = 0, host_avail = 0;
        if (read_host_meminfo_bytes(&host_total, &host_avail, meminfo_path_) &&
            host_total > 0) {
          const double avail_frac = static_cast<double>(host_avail) /
                                    static_cast<double>(host_total);
          double host_ratio = 0.0;
          if (avail_frac <= 0.10) {
            host_ratio = 0.90;  // -> kHigh (>= 0.85)
          } else if (avail_frac <= 0.20) {
            host_ratio = 0.78;  // -> kElevated (>= 0.75)
          }
          if (host_ratio > ratio) {
            ratio = host_ratio;
            usage = (host_total > host_avail) ? (host_total - host_avail) : 0;
          }
        }
      }
    }
  }
  if (!cgroup_dir_.empty() && cgroup_version_.load(std::memory_order_relaxed) > 0) {
    oom_kill_count_.store(
        read_cgroup_oom_kill_count(
            cgroup_dir_, cgroup_version_.load(std::memory_order_relaxed)),
        std::memory_order_release);
  }
  last_usage_bytes_.store(usage, std::memory_order_release);
  last_sample_us_.store(now, std::memory_order_release);

  Level lvl = Level::kNormal;
  // Compare using double ratio (75% elevated, 85% high).
  if (ratio >= 0.85) {
    lvl = Level::kHigh;
    high_pressure_events_.fetch_add(1, std::memory_order_relaxed);
  } else if (ratio >= 0.75) {
    lvl = Level::kElevated;
  }
  cached_level_.store(static_cast<uint8_t>(lvl), std::memory_order_release);
  return lvl;
}

void MemoryPressureMonitor::set_usage_reader_for_test(
    std::function<uint64_t()> reader) {
  std::lock_guard<std::mutex> lk(mu_);
  test_usage_reader_ = std::move(reader);
  last_sample_us_.store(0, std::memory_order_release);
}

void MemoryPressureMonitor::set_meminfo_path_for_test(
    const std::string &meminfo_path) {
  std::lock_guard<std::mutex> lk(mu_);
  meminfo_path_ = meminfo_path.empty() ? "/proc/meminfo" : meminfo_path;
  last_sample_us_.store(0, std::memory_order_release);
}

void MemoryPressureMonitor::reset_for_test() {
  std::lock_guard<std::mutex> lk(mu_);
  test_usage_reader_ = nullptr;
  usage_file_.clear();
  stat_file_.clear();
  stat_reclaimable_key_.clear();
  cgroup_dir_.clear();
  meminfo_path_ = "/proc/meminfo";
  cg_limit_bytes_ = 0;
  budget_bytes_.store(0, std::memory_order_release);
  last_usage_bytes_.store(0, std::memory_order_release);
  last_sample_us_.store(0, std::memory_order_release);
  high_pressure_events_.store(0, std::memory_order_relaxed);
  oom_kill_count_.store(0, std::memory_order_release);
  cgroup_version_.store(0, std::memory_order_release);
  cached_level_.store(static_cast<uint8_t>(Level::kNormal),
                      std::memory_order_release);
}

}  // namespace OssFileSystem

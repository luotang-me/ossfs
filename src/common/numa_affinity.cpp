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

#include "numa_affinity.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>

#include "common/logger.h"

namespace OssFileSystem {

namespace {

bool read_sysfs_small_text(const std::string &path, std::string *out) {
  int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  char buf[4096];
  ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
  ::close(fd);
  if (n <= 0) return false;
  buf[n] = '\0';
  while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
                   buf[n - 1] == ' ' || buf[n - 1] == '\t')) {
    buf[--n] = '\0';
  }
  out->assign(buf, static_cast<size_t>(n));
  return true;
}

}  // namespace

NumaPinningMode parse_numa_pinning_mode(std::string_view s) {
  if (s == "on" || s == "true" || s == "1") return NumaPinningMode::kOn;
  if (s == "off" || s == "false" || s == "0") return NumaPinningMode::kOff;
  return NumaPinningMode::kAuto;
}

const char *numa_pinning_mode_name(NumaPinningMode m) {
  switch (m) {
    case NumaPinningMode::kOff:
      return "off";
    case NumaPinningMode::kOn:
      return "on";
    case NumaPinningMode::kAuto:
    default:
      return "auto";
  }
}

std::vector<int> parse_sysfs_cpulist(std::string_view spec) {
  std::vector<int> cpus;
  size_t i = 0;
  while (i < spec.size()) {
    while (i < spec.size() &&
           (spec[i] == ',' || std::isspace(static_cast<unsigned char>(spec[i])))) {
      ++i;
    }
    if (i >= spec.size()) break;
    size_t start = i;
    while (i < spec.size() && spec[i] != ',') ++i;
    std::string_view tok = spec.substr(start, i - start);
    while (!tok.empty() &&
           std::isspace(static_cast<unsigned char>(tok.back()))) {
      tok.remove_suffix(1);
    }
    if (tok.empty()) continue;
    size_t dash = tok.find('-');
    if (dash == std::string_view::npos) {
      char *endp = nullptr;
      std::string s(tok);
      long v = std::strtol(s.c_str(), &endp, 10);
      if (endp != s.c_str() && v >= 0 && v < CPU_SETSIZE) {
        cpus.push_back(static_cast<int>(v));
      }
    } else {
      std::string lo_s(tok.substr(0, dash));
      std::string hi_s(tok.substr(dash + 1));
      char *e1 = nullptr;
      char *e2 = nullptr;
      long lo = std::strtol(lo_s.c_str(), &e1, 10);
      long hi = std::strtol(hi_s.c_str(), &e2, 10);
      if (e1 != lo_s.c_str() && e2 != hi_s.c_str() && lo >= 0 && hi >= lo &&
          hi < CPU_SETSIZE) {
        for (long c = lo; c <= hi; ++c) {
          cpus.push_back(static_cast<int>(c));
        }
      }
    }
  }
  std::sort(cpus.begin(), cpus.end());
  cpus.erase(std::unique(cpus.begin(), cpus.end()), cpus.end());
  return cpus;
}

const NumaNodeInfo *NumaTopology::find_node(int node_id) const {
  for (const auto &n : nodes) {
    if (n.node_id == node_id) return &n;
  }
  return nullptr;
}

NumaTopology detect_numa_topology(const std::string &sys_node_root,
                                  const std::string &sys_net_root) {
  NumaTopology topo;
  if (DIR *dp = ::opendir(sys_node_root.c_str())) {
    while (struct dirent *de = ::readdir(dp)) {
      std::string name(de->d_name);
      if (name.size() <= 4 || name.compare(0, 4, "node") != 0) continue;
      bool all_digits = true;
      for (size_t i = 4; i < name.size(); ++i) {
        if (!std::isdigit(static_cast<unsigned char>(name[i]))) {
          all_digits = false;
          break;
        }
      }
      if (!all_digits) continue;
      int nid = std::atoi(name.c_str() + 4);
      std::string cpulist;
      if (!read_sysfs_small_text(sys_node_root + "/" + name + "/cpulist",
                                 &cpulist)) {
        continue;
      }
      auto cpus = parse_sysfs_cpulist(cpulist);
      if (!cpus.empty()) {
        topo.nodes.push_back(NumaNodeInfo{nid, std::move(cpus)});
      }
    }
    ::closedir(dp);
  }
  std::sort(topo.nodes.begin(), topo.nodes.end(),
            [](const NumaNodeInfo &a, const NumaNodeInfo &b) {
              return a.node_id < b.node_id;
            });

  if (DIR *dp = ::opendir(sys_net_root.c_str())) {
    while (struct dirent *de = ::readdir(dp)) {
      std::string iface(de->d_name);
      if (iface == "." || iface == ".." || iface == "lo") continue;
      std::string raw;
      if (!read_sysfs_small_text(
              sys_net_root + "/" + iface + "/device/numa_node", &raw)) {
        continue;
      }
      char *endp = nullptr;
      long nid = std::strtol(raw.c_str(), &endp, 10);
      if (endp != raw.c_str() && nid >= 0) {
        topo.nic_numa_nodes[iface] = static_cast<int>(nid);
      }
    }
    ::closedir(dp);
  }
  return topo;
}

NumaAffinityScheduler &NumaAffinityScheduler::instance() {
  static NumaAffinityScheduler sched;
  return sched;
}

void NumaAffinityScheduler::configure(NumaPinningMode mode,
                                      const std::string &sys_node_root,
                                      const std::string &sys_net_root) {
  std::lock_guard<std::mutex> lk(mu_);
  mode_ = mode;
  topo_ = detect_numa_topology(sys_node_root, sys_net_root);
  if (mode_ == NumaPinningMode::kOff) {
    active_ = false;
  } else if (mode_ == NumaPinningMode::kAuto) {
    active_ = topo_.is_multi_numa();
  } else {
    active_ = !topo_.nodes.empty();
  }
  LOG_INFO("NUMA affinity scheduler configured: mode=` nodes=` nics=` active=`",
           numa_pinning_mode_name(mode_), topo_.nodes.size(),
           topo_.nic_numa_nodes.size(), active_ ? 1 : 0);
}

bool NumaAffinityScheduler::enabled() const {
  std::lock_guard<std::mutex> lk(mu_);
  return active_;
}

NumaPinningMode NumaAffinityScheduler::mode() const {
  std::lock_guard<std::mutex> lk(mu_);
  return mode_;
}

NumaTopology NumaAffinityScheduler::topology() const {
  std::lock_guard<std::mutex> lk(mu_);
  return topo_;
}

int NumaAffinityScheduler::select_node_for_worker(size_t worker_index,
                                                  int preferred_node) const {
  std::lock_guard<std::mutex> lk(mu_);
  if (!active_ || topo_.nodes.empty()) return -1;
  if (preferred_node >= 0 && topo_.find_node(preferred_node) != nullptr) {
    return preferred_node;
  }
  return topo_.nodes[worker_index % topo_.nodes.size()].node_id;
}

size_t NumaAffinityScheduler::select_nearest_vq_for_numa(
    size_t num_request_queues, size_t numa_node_count, size_t numa_ordinal) {
  if (num_request_queues == 0) return 0;
  if (numa_node_count == 0) return 0;
  size_t ord = numa_ordinal % numa_node_count;
  if (num_request_queues >= numa_node_count) {
    // Round-robin assignment: VQ q lives on NUMA (q % numa_node_count), so
    // the first VQ owned by ordinal `ord` is exactly `ord`.
    return ord;
  }
  // Fewer VQs than NUMA nodes: fold NUMA ordinals evenly across available VQs.
  return (ord * num_request_queues) / numa_node_count;
}

size_t NumaAffinityScheduler::compute_nearest_divisor_vq_per_numa(
    size_t cpus_per_numa, size_t desired_vqs_per_numa) {
  if (cpus_per_numa <= 1) return 1;
  size_t target = std::clamp<size_t>(desired_vqs_per_numa, 1, cpus_per_numa);
  if (cpus_per_numa % target == 0) return target;
  size_t best = 1;
  size_t best_dist = cpus_per_numa;
  for (size_t d = 1; d * d <= cpus_per_numa; ++d) {
    if (cpus_per_numa % d != 0) continue;
    auto consider = [&](size_t cand) {
      size_t dist = (cand >= target) ? (cand - target) : (target - cand);
      if (dist < best_dist || (dist == best_dist && cand < best)) {
        best_dist = dist;
        best = cand;
      }
    };
    consider(d);
    if (d != cpus_per_numa / d) consider(cpus_per_numa / d);
  }
  return best;
}

size_t NumaAffinityScheduler::get_nearest_vq_per_numa(size_t num_request_queues,
                                                      int numa_node_id) const {
  if (num_request_queues == 0) return 0;
  std::lock_guard<std::mutex> lk(mu_);
  if (topo_.nodes.empty()) return 0;
  size_t ord = 0;
  bool found = false;
  for (size_t i = 0; i < topo_.nodes.size(); ++i) {
    if (topo_.nodes[i].node_id == numa_node_id) {
      ord = i;
      found = true;
      break;
    }
  }
  if (!found) {
    ord = (numa_node_id >= 0)
              ? (static_cast<size_t>(numa_node_id) % topo_.nodes.size())
              : 0;
  }
  return select_nearest_vq_for_numa(num_request_queues, topo_.nodes.size(),
                                    ord);
}

std::vector<size_t> NumaAffinityScheduler::get_vqs_for_numa(
    size_t num_request_queues, int numa_node_id) const {
  std::vector<size_t> out;
  if (num_request_queues == 0) return out;
  std::lock_guard<std::mutex> lk(mu_);
  if (topo_.nodes.empty()) {
    for (size_t q = 0; q < num_request_queues; ++q) out.push_back(q);
    return out;
  }
  size_t ord = topo_.nodes.size();
  for (size_t i = 0; i < topo_.nodes.size(); ++i) {
    if (topo_.nodes[i].node_id == numa_node_id) {
      ord = i;
      break;
    }
  }
  if (ord == topo_.nodes.size()) {
    out.push_back(select_nearest_vq_for_numa(
        num_request_queues, topo_.nodes.size(),
        numa_node_id >= 0 ? static_cast<size_t>(numa_node_id) : 0));
    return out;
  }
  for (size_t q = 0; q < num_request_queues; ++q) {
    if ((q % topo_.nodes.size()) == ord) {
      out.push_back(q);
    }
  }
  if (out.empty()) {
    out.push_back(select_nearest_vq_for_numa(num_request_queues,
                                             topo_.nodes.size(), ord));
  }
  return out;
}

int NumaAffinityScheduler::pin_current_thread(size_t worker_index,
                                              const char *role,
                                              int preferred_node) {
  int chosen_node = -1;
  std::vector<int> cpus;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (!active_ || topo_.nodes.empty()) return -1;
    const NumaNodeInfo *ni = nullptr;
    if (preferred_node >= 0) {
      ni = topo_.find_node(preferred_node);
    }
    if (!ni) {
      ni = &topo_.nodes[worker_index % topo_.nodes.size()];
    }
    chosen_node = ni->node_id;
    cpus = ni->cpus;
  }
  if (cpus.empty()) return -1;

  // Intersect with the process's current allowed CPU mask (respects cgroup
  // cpuset / taskset constraints cleanly so pthread_setaffinity_np never fails
  // with EINVAL in restricted containers).
  cpu_set_t allowed;
  CPU_ZERO(&allowed);
  bool have_allowed =
      (::pthread_getaffinity_np(::pthread_self(), sizeof(allowed), &allowed) ==
       0);

  cpu_set_t target;
  CPU_ZERO(&target);
  int added = 0;
  for (int c : cpus) {
    if (c < 0 || c >= CPU_SETSIZE) continue;
    if (!have_allowed || CPU_ISSET(c, &allowed)) {
      CPU_SET(c, &target);
      added++;
    }
  }
  if (added == 0) {
    pin_failures_.fetch_add(1, std::memory_order_relaxed);
    return -1;
  }
  int rc = ::pthread_setaffinity_np(::pthread_self(), sizeof(target), &target);
  if (rc != 0) {
    pin_failures_.fetch_add(1, std::memory_order_relaxed);
    LOG_WARN("NUMA pin failed for role=` worker=` node=`: rc=`",
             role ? role : "worker", worker_index, chosen_node, rc);
    return -1;
  }
  pinned_threads_.fetch_add(1, std::memory_order_relaxed);
  LOG_DEBUG("NUMA pinned role=` worker=` to node=` (` CPUs)",
            role ? role : "worker", worker_index, chosen_node, added);
  return chosen_node;
}

void NumaAffinityScheduler::reset_for_test() {
  std::lock_guard<std::mutex> lk(mu_);
  mode_ = NumaPinningMode::kOff;
  topo_ = NumaTopology{};
  active_ = false;
  pinned_threads_.store(0, std::memory_order_relaxed);
  pin_failures_.store(0, std::memory_order_relaxed);
}

}  // namespace OssFileSystem

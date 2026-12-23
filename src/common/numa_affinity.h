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
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {

enum class NumaPinningMode : uint8_t {
  kOff = 0,
  kAuto = 1,  // Active only on multi-NUMA (>= 2 online nodes) hosts
  kOn = 2,    // Active whenever >= 1 NUMA node with CPUs is available
};

NumaPinningMode parse_numa_pinning_mode(std::string_view s);
const char *numa_pinning_mode_name(NumaPinningMode m);

// Parses Linux sysfs cpulist strings (e.g. "0-3,8-11,16") into sorted CPU IDs.
std::vector<int> parse_sysfs_cpulist(std::string_view spec);

struct NumaNodeInfo {
  int node_id = 0;
  std::vector<int> cpus;
};

struct NumaTopology {
  std::vector<NumaNodeInfo> nodes;
  // Maps interface name (e.g. "eth0", "ens3f0") -> NUMA node id (>= 0).
  std::unordered_map<std::string, int> nic_numa_nodes;

  bool is_multi_numa() const {
    return nodes.size() >= 2;
  }
  const NumaNodeInfo *find_node(int node_id) const;
};

// Zero-dependency sysfs NUMA topology detector (reads
// /sys/devices/system/node/node*/cpulist and /sys/class/net/*/device/numa_node).
// Custom root paths allow deterministic unit testing with synthetic sysfs trees.
NumaTopology detect_numa_topology(
    const std::string &sys_node_root = "/sys/devices/system/node",
    const std::string &sys_net_root = "/sys/class/net");

// Process-wide NUMA 1:1 pinning scheduler (P2-2): binds FUSE worker threads,
// Curl multi-shard threads, and async writeback workers onto NUMA-aligned CPU
// sets to eliminate cross-socket UPI/InfinityFabric cache-line bounces on
// multi-socket servers.
class NumaAffinityScheduler {
 public:
  static NumaAffinityScheduler &instance();

  void configure(NumaPinningMode mode,
                 const std::string &sys_node_root = "/sys/devices/system/node",
                 const std::string &sys_net_root = "/sys/class/net");

  bool enabled() const;
  NumaPinningMode mode() const;
  NumaTopology topology() const;

  // Selects the target NUMA node for a worker index (optionally preferring a
  // specific node such as a NIC's local NUMA node). Returns -1 if inactive.
  int select_node_for_worker(size_t worker_index,
                             int preferred_node = -1) const;

  // Returns the nearest VirtioFS request VQ index assigned to `numa_node_id`
  // out of `num_request_queues` queues (distributed evenly across online NUMA
  // nodes). Returns 0 if `num_request_queues == 0`.
  size_t get_nearest_vq_per_numa(size_t num_request_queues,
                                 int numa_node_id) const;

  // Returns all request VQ indices affinitized to `numa_node_id`.
  std::vector<size_t> get_vqs_for_numa(size_t num_request_queues,
                                       int numa_node_id) const;

  // Deterministic mapping helper (usable independently of live sysfs state).
  static size_t select_nearest_vq_for_numa(size_t num_request_queues,
                                           size_t numa_node_count,
                                           size_t numa_ordinal);

  // P24 (P1-4): Computes the divisor of `cpus_per_numa` nearest to
  // `desired_vqs_per_numa` (tie-breaking downward, clamped to [1, cpus_per_numa])
  // so VirtioFS request queues divide evenly across per-NUMA cores.
  static size_t compute_nearest_divisor_vq_per_numa(
      size_t cpus_per_numa, size_t desired_vqs_per_numa);

  // Pins the calling OS thread onto the CPU set of the selected NUMA node via
  // pthread_setaffinity_np(). Returns the pinned NUMA node id (>= 0), or -1 if
  // pinning is inactive / skipped / unsupported.
  int pin_current_thread(size_t worker_index, const char *role,
                         int preferred_node = -1);

  uint64_t pinned_threads_total() const {
    return pinned_threads_.load(std::memory_order_relaxed);
  }
  uint64_t pin_failures_total() const {
    return pin_failures_.load(std::memory_order_relaxed);
  }

  void reset_for_test();

 private:
  NumaAffinityScheduler() = default;

  mutable std::mutex mu_;
  NumaPinningMode mode_ = NumaPinningMode::kOff;
  NumaTopology topo_;
  bool active_ = false;
  std::atomic<uint64_t> pinned_threads_{0};
  std::atomic<uint64_t> pin_failures_{0};
};

}  // namespace OssFileSystem

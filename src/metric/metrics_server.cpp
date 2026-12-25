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

#include "metrics_server.h"

#include <dirent.h>
#include <gflags/gflags.h>
#include <photon/thread/thread.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <fstream>
#include <map>
#include <mutex>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "common/bandwidth_governor.h"
#include "common/build_version.h"
#include "common/cgroup_mem.h"
#include "common/ebpf_fuse_tracer.h"
#include "common/jemalloc_helper.h"
#include "common/logger.h"
#include "common/mount_manager.h"
#include "common/mountpoint_qos.h"
#include "common/op_amplification.h"
#include "common/op_hang_monitor.h"
#include "common/ops_self_heal.h"
#include "common/pool_monitor.h"
#include "common/request_cpu_scope.h"
#include "common/sharded_histogram.h"
#include "common/staging_fs_guard.h"
#include "common/virtiofs_transport.h"
#include "fs/disk_cache.h"
#include "fs/node_table_budget.h"
#include "fs/smart_prefetch.h"
#include "metric/metric_tag_schema.h"
#include "metric/metrics.h"
#include "oss/clouddrive/cd_curl_pool.h"

DEFINE_uint64(metrics_interval, 60, "metrics collection interval in seconds");

namespace OssFileSystem {
namespace Metric {

namespace {
void flush_fuse_op_series_to_ttl_registry(MetricSeriesTtlRegistry &ttl_reg);

struct ExtraProviderRegistry {
  std::mutex mu;
  std::condition_variable cv;
  std::atomic<uint64_t> next_id{1};
  std::unordered_map<uint64_t, std::function<void(std::string &)>> providers;
  std::unordered_map<uint64_t, uint32_t> active_calls;
};

ExtraProviderRegistry &extra_registry() {
  static ExtraProviderRegistry reg;
  return reg;
}

struct MetricsScrapeCacheState {
  std::mutex mu;
  std::condition_variable cv;
  bool collecting = false;
  uint64_t cache_gen = 0;
  std::string cached_body;
  uint64_t cached_at_ms = 0;
};

MetricsScrapeCacheState &metrics_scrape_cache() {
  static MetricsScrapeCacheState st;
  return st;
}

struct VirtioTelemetryRegistry {
  std::mutex mu;
  std::condition_variable cv;
  std::atomic<uint64_t> next_id{1};
  std::unordered_map<uint64_t, VirtioTelemetryProvider> providers;
  std::unordered_map<uint64_t, uint32_t> active_calls;
};

VirtioTelemetryRegistry &virtio_telemetry_registry() {
  static VirtioTelemetryRegistry reg;
  return reg;
}

std::vector<VirtioTransportTelemetrySnapshot>
collect_virtio_telemetry_snapshots() {
  auto &reg = virtio_telemetry_registry();
  std::vector<std::pair<uint64_t, VirtioTelemetryProvider>> entries;
  {
    std::lock_guard<std::mutex> lk(reg.mu);
    entries.reserve(reg.providers.size());
    for (const auto &kv : reg.providers) {
      if (kv.second) {
        reg.active_calls[kv.first]++;
        entries.emplace_back(kv.first, kv.second);
      }
    }
  }
  std::vector<VirtioTransportTelemetrySnapshot> out;
  out.reserve(entries.size());
  for (const auto &entry : entries) {
    try {
      out.push_back(entry.second());
    } catch (...) {
    }
    std::lock_guard<std::mutex> lk(reg.mu);
    auto it = reg.active_calls.find(entry.first);
    if (it != reg.active_calls.end()) {
      if (it->second <= 1) {
        reg.active_calls.erase(it);
      } else {
        it->second--;
      }
    }
    reg.cv.notify_all();
  }
  return out;
}

bool is_valid_prom_suffix(const std::string &k) {
  for (char c : k) {
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
          (c >= '0' && c <= '9') || c == '_')) {
      return false;
    }
  }
  return !k.empty();
}

double read_host_boot_time_seconds() {
  std::ifstream ifs("/proc/stat");
  if (!ifs.is_open()) return 0.0;
  std::string line;
  while (std::getline(ifs, line)) {
    if (line.compare(0, 6, "btime ") == 0) {
      unsigned long long btime = 0;
      if (std::sscanf(line.c_str() + 6, "%llu", &btime) == 1) {
        return static_cast<double>(btime);
      }
      break;
    }
  }
  return 0.0;
}

double fallback_process_start_time_seconds() {
  static const double start_ts =
      std::chrono::duration<double>(
          std::chrono::system_clock::now().time_since_epoch())
          .count();
  return start_ts;
}

void append_process_metrics(std::string &output) {
  uint64_t vm_size_bytes = 0;
  uint64_t vm_rss_bytes = 0;
  uint64_t vm_hwm_bytes = 0;
  uint64_t vm_swap_bytes = 0;
  uint64_t threads = 0;

  if (std::ifstream ifs("/proc/self/status"); ifs.is_open()) {
    std::string line;
    while (std::getline(ifs, line)) {
      unsigned long long val = 0;
      if (line.compare(0, 7, "VmSize:") == 0) {
        if (std::sscanf(line.c_str() + 7, "%llu", &val) == 1) {
          vm_size_bytes = static_cast<uint64_t>(val) * 1024ULL;
        }
      } else if (line.compare(0, 6, "VmRSS:") == 0) {
        if (std::sscanf(line.c_str() + 6, "%llu", &val) == 1) {
          vm_rss_bytes = static_cast<uint64_t>(val) * 1024ULL;
        }
      } else if (line.compare(0, 6, "VmHWM:") == 0) {
        if (std::sscanf(line.c_str() + 6, "%llu", &val) == 1) {
          vm_hwm_bytes = static_cast<uint64_t>(val) * 1024ULL;
        }
      } else if (line.compare(0, 7, "VmSwap:") == 0) {
        if (std::sscanf(line.c_str() + 7, "%llu", &val) == 1) {
          vm_swap_bytes = static_cast<uint64_t>(val) * 1024ULL;
        }
      } else if (line.compare(0, 8, "Threads:") == 0) {
        if (std::sscanf(line.c_str() + 8, "%llu", &val) == 1) {
          threads = static_cast<uint64_t>(val);
        }
      }
    }
  }

  double cpu_user_sec = 0.0;
  double cpu_sys_sec = 0.0;
  double start_time_sec = fallback_process_start_time_seconds();

  const long clk_tck_raw = ::sysconf(_SC_CLK_TCK);
  const double clk_tck =
      (clk_tck_raw > 0) ? static_cast<double>(clk_tck_raw) : 100.0;
  static const double host_btime = read_host_boot_time_seconds();

  if (std::ifstream ifs("/proc/self/stat"); ifs.is_open()) {
    std::string line;
    if (std::getline(ifs, line)) {
      const size_t rparen = line.rfind(')');
      if (rparen != std::string::npos && rparen + 2 < line.size()) {
        std::istringstream iss(line.substr(rparen + 2));
        std::string tok;
        // Tokens after ") ": index 0 is field 3 (state), index 11 is field 14
        // (utime), index 12 is field 15 (stime), index 17 is field 20
        // (num_threads), index 19 is field 22 (starttime).
        unsigned long long utime = 0;
        unsigned long long stime = 0;
        unsigned long long num_threads = 0;
        unsigned long long start_ticks = 0;
        for (int idx = 0; idx <= 19 && (iss >> tok); ++idx) {
          if (idx == 11) {
            std::sscanf(tok.c_str(), "%llu", &utime);
          } else if (idx == 12) {
            std::sscanf(tok.c_str(), "%llu", &stime);
          } else if (idx == 17) {
            std::sscanf(tok.c_str(), "%llu", &num_threads);
          } else if (idx == 19) {
            std::sscanf(tok.c_str(), "%llu", &start_ticks);
          }
        }
        cpu_user_sec = static_cast<double>(utime) / clk_tck;
        cpu_sys_sec = static_cast<double>(stime) / clk_tck;
        if (threads == 0 && num_threads > 0) {
          threads = static_cast<uint64_t>(num_threads);
        }
        if (host_btime > 0.0 && start_ticks > 0) {
          start_time_sec =
              host_btime + static_cast<double>(start_ticks) / clk_tck;
        }
      }
    }
  }

  uint64_t open_fds = 0;
  if (DIR *dir = ::opendir("/proc/self/fd")) {
    uint64_t entries = 0;
    while (struct dirent *de = ::readdir(dir)) {
      if (de->d_name[0] == '.' &&
          (de->d_name[1] == '\0' ||
           (de->d_name[1] == '.' && de->d_name[2] == '\0'))) {
        continue;
      }
      ++entries;
    }
    ::closedir(dir);
    // Exclude the directory FD opened by opendir() itself.
    open_fds = (entries > 0) ? (entries - 1) : 0;
  }

  uint64_t max_fds = 0;
  struct rlimit rl {};
  if (::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
    max_fds = static_cast<uint64_t>(rl.rlim_cur);
  }

  uint64_t io_rchar_bytes = 0;
  uint64_t io_wchar_bytes = 0;
  uint64_t io_read_bytes = 0;
  uint64_t io_write_bytes = 0;
  bool has_proc_io = false;
  if (std::ifstream ifs("/proc/self/io"); ifs.is_open()) {
    has_proc_io = true;
    std::string line;
    while (std::getline(ifs, line)) {
      unsigned long long val = 0;
      if (line.compare(0, 6, "rchar:") == 0) {
        if (std::sscanf(line.c_str() + 6, "%llu", &val) == 1) {
          io_rchar_bytes = static_cast<uint64_t>(val);
        }
      } else if (line.compare(0, 6, "wchar:") == 0) {
        if (std::sscanf(line.c_str() + 6, "%llu", &val) == 1) {
          io_wchar_bytes = static_cast<uint64_t>(val);
        }
      } else if (line.compare(0, 11, "read_bytes:") == 0) {
        if (std::sscanf(line.c_str() + 11, "%llu", &val) == 1) {
          io_read_bytes = static_cast<uint64_t>(val);
        }
      } else if (line.compare(0, 12, "write_bytes:") == 0) {
        if (std::sscanf(line.c_str() + 12, "%llu", &val) == 1) {
          io_write_bytes = static_cast<uint64_t>(val);
        }
      }
    }
  }

  auto emit_u64 = [&](const char *name, const char *type, const char *help,
                      uint64_t v) {
    output += "# HELP ";
    output += name;
    output += " ";
    output += help;
    output += "\n# TYPE ";
    output += name;
    output += " ";
    output += type;
    output += "\n";
    output += name;
    output += " ";
    output += std::to_string(v);
    output += "\n";
  };

  auto emit_f64 = [&](const char *name, const char *type, const char *help,
                      double v) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.3f", v);
    output += "# HELP ";
    output += name;
    output += " ";
    output += help;
    output += "\n# TYPE ";
    output += name;
    output += " ";
    output += type;
    output += "\n";
    output += name;
    output += " ";
    output += buf;
    output += "\n";
  };

  emit_f64("process_cpu_seconds_total", "counter",
           "Total user and system CPU time spent in seconds.",
           cpu_user_sec + cpu_sys_sec);
  emit_f64("process_cpu_user_seconds_total", "counter",
           "Total user CPU time spent in seconds.", cpu_user_sec);
  emit_f64("process_cpu_system_seconds_total", "counter",
           "Total system CPU time spent in seconds.", cpu_sys_sec);
  emit_u64("process_resident_memory_bytes", "gauge",
           "Resident memory size in bytes.", vm_rss_bytes);
  emit_u64("process_virtual_memory_bytes", "gauge",
           "Virtual memory size in bytes.", vm_size_bytes);
  emit_u64("process_max_rss_bytes", "gauge",
           "Peak resident memory size (VmHWM) in bytes.", vm_hwm_bytes);
  emit_u64("process_swap_bytes", "gauge",
           "Swapped-out anonymous memory size (VmSwap) in bytes.",
           vm_swap_bytes);
  emit_u64("process_threads", "gauge", "Number of OS threads in the process.",
           threads);
  emit_u64("process_open_fds", "gauge", "Number of open file descriptors.",
           open_fds);
  emit_u64("process_max_fds", "gauge",
           "Maximum number of open file descriptors.", max_fds);
  emit_f64("process_start_time_seconds", "gauge",
           "Start time of the process since unix epoch in seconds.",
           start_time_sec);
  if (has_proc_io) {
    emit_u64("process_io_read_bytes_total", "counter",
             "Physical storage bytes read by the process (/proc/self/io).",
             io_read_bytes);
    emit_u64("process_io_write_bytes_total", "counter",
             "Physical storage bytes written by the process (/proc/self/io).",
             io_write_bytes);
    emit_u64("process_io_rchar_bytes_total", "counter",
             "Logical characters read by the process (/proc/self/io).",
             io_rchar_bytes);
    emit_u64("process_io_wchar_bytes_total", "counter",
             "Logical characters written by the process (/proc/self/io).",
             io_wchar_bytes);
  }
}

// P22 (P2-1) / P25 (P2-1): Immortal singletons prevent static-destruction UAF
// when worker threads exit and flush their thread_local TlsSampleRing32.
MetricSeriesTtlRegistry &global_metrics_ttl_registry() {
  static MetricSeriesTtlRegistry *reg = new MetricSeriesTtlRegistry();
  return *reg;
}

ShardedLatencyHistogram &metrics_fuse_op_histogram() {
  static ShardedLatencyHistogram *hist = new ShardedLatencyHistogram();
  return *hist;
}

ShardedLatencyHistogram &metrics_scrape_histogram() {
  static ShardedLatencyHistogram *hist = new ShardedLatencyHistogram();
  return *hist;
}

std::array<ShardedLatencyHistogram, 4> &metrics_io_size_histograms() {
  static auto *hists = new std::array<ShardedLatencyHistogram, 4>();
  return *hists;
}

void append_p17_p21_metrics(std::string &output) {
  auto emit_u64 = [&](const char *name, const char *type, const char *help,
                      uint64_t v) {
    output += "# HELP ";
    output += name;
    output += " ";
    output += help;
    output += "\n# TYPE ";
    output += name;
    output += " ";
    output += type;
    output += "\n";
    output += name;
    output += " ";
    output += std::to_string(v);
    output += "\n";
  };

  auto emit_f64 = [&](const char *name, const char *type, const char *help,
                      double v) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.4f", v);
    output += "# HELP ";
    output += name;
    output += " ";
    output += help;
    output += "\n# TYPE ";
    output += name;
    output += " ";
    output += type;
    output += "\n";
    output += name;
    output += " ";
    output += buf;
    output += "\n";
  };

  // 1. Per-category thread CPU attribution (RequestCpuTracker)
  static constexpr std::array<std::pair<CpuOpCategory, const char *>, 4> kCats =
      {{{CpuOpCategory::kMeta, "meta"},
        {CpuOpCategory::kRead, "read"},
        {CpuOpCategory::kWrite, "write"},
        {CpuOpCategory::kAdmin, "admin"}}};
  output +=
      "# HELP ossfs2_request_cpu_requests_total Request count per CPU category\n"
      "# TYPE ossfs2_request_cpu_requests_total counter\n";
  for (const auto &[cat, cname] : kCats) {
    auto st = RequestCpuTracker::global().stats(cat);
    output += "ossfs2_request_cpu_requests_total{category=\"";
    output += cname;
    output += "\"} ";
    output += std::to_string(st.requests);
    output += "\n";
  }
  output +=
      "# HELP ossfs2_request_cpu_ns_total Thread CPU nanoseconds per category\n"
      "# TYPE ossfs2_request_cpu_ns_total counter\n";
  for (const auto &[cat, cname] : kCats) {
    auto st = RequestCpuTracker::global().stats(cat);
    output += "ossfs2_request_cpu_ns_total{category=\"";
    output += cname;
    output += "\"} ";
    output += std::to_string(st.total_cpu_ns);
    output += "\n";
  }
  output +=
      "# HELP ossfs2_request_cpu_max_ns Max single-request CPU ns per category\n"
      "# TYPE ossfs2_request_cpu_max_ns gauge\n";
  for (const auto &[cat, cname] : kCats) {
    auto st = RequestCpuTracker::global().stats(cat);
    output += "ossfs2_request_cpu_max_ns{category=\"";
    output += cname;
    output += "\"} ";
    output += std::to_string(st.max_cpu_ns);
    output += "\n";
  }

  // 2. BandwidthGovernor foreground/background & live EWMA prefetch hit ratio
  auto bw = BandwidthGovernor::global().stats();
  emit_u64("ossfs2_bandwidth_limit_bps", "gauge",
           "Configured BandwidthGovernor limit in bytes/sec.", bw.limit_bps);
  emit_u64("ossfs2_bandwidth_fg_bytes_total", "counter",
           "Foreground read bytes accounted by BandwidthGovernor.",
           bw.fg_bytes);
  emit_u64("ossfs2_bandwidth_bg_bytes_total", "counter",
           "Background prefetch bytes accounted by BandwidthGovernor.",
           bw.bg_bytes);
  emit_u64("ossfs2_bandwidth_bg_throttled_ops_total", "counter",
           "Background prefetch chunks delayed by BandwidthGovernor.",
           bw.bg_throttled_ops);
  emit_f64("ossfs2_bandwidth_prefetch_hit_ratio", "gauge",
           "Live EWMA prefetch hit ratio feeding BandwidthGovernor.",
           bw.prefetch_hit_ratio);

  // 3. DiskCache dual-CRC32C integrity counters
  auto dc = DiskCachePageCrcVerifier::global_stats();
  emit_u64("ossfs2_disk_cache_pages_hashed_total", "counter",
           "Total DiskCache pages hashed with dual-CRC32C.", dc.pages_hashed);
  emit_u64("ossfs2_disk_cache_pages_verified_total", "counter",
           "Total DiskCache pages verified with dual-CRC32C.",
           dc.pages_verified);
  emit_u64("ossfs2_disk_cache_corruptions_total", "counter",
           "Total DiskCache page corruptions detected.",
           dc.corruptions_detected);
  emit_u64("ossfs2_disk_cache_corrupt_evicted_total", "counter",
           "Total corrupt DiskCache blocks evicted.",
           dc.corrupt_blocks_evicted);

  // 4. Process-wide NodeTableBudget
  auto nb = NodeTableBudget::global().snapshot();
  emit_u64("ossfs2_node_table_active_nodes", "gauge",
           "Active inode count in NodeTableBudget.", nb.active_nodes);
  emit_u64("ossfs2_node_table_active_bytes", "gauge",
           "Active inode RAM bytes in NodeTableBudget.", nb.active_bytes);
  emit_u64("ossfs2_node_table_ordinary_rejects_total", "counter",
           "Ordinary lookups rejected/deferred by NodeTableBudget.",
           nb.ordinary_rejects);
  emit_u64("ossfs2_node_table_readdir_rejects_total", "counter",
           "Readdir requests rejected by NodeTableBudget.", nb.readdir_rejects);

  // 5. Cross-mount SharedPrefetchPool
  auto sp = SharedPrefetchPool::global().stats();
  emit_u64("ossfs2_prefetch_pool_active_ram_bytes", "gauge",
           "Active-window RAM bytes in SharedPrefetchPool.",
           sp.active_ram_bytes);
  emit_u64("ossfs2_prefetch_pool_revisit_ram_bytes", "gauge",
           "Revisit-tier RAM bytes in SharedPrefetchPool.",
           sp.revisit_ram_bytes);
  emit_u64("ossfs2_prefetch_pool_hits_total", "counter",
           "Total hits in SharedPrefetchPool (active + revisit).",
           sp.hits_active + sp.hits_revisit);
  emit_u64("ossfs2_prefetch_pool_spilled_blocks", "gauge",
           "Number of O_TMPFILE-spilled blocks in SharedPrefetchPool.",
           sp.spilled_blocks);
  emit_u64("ossfs2_prefetch_pool_invalidations_total", "counter",
           "Total SharedPrefetchPool invalidations.", sp.invalidations);

  // 6. Vhost-user-fs global inflight QoS
  emit_u64("ossfs2_vhost_global_inflight", "gauge",
           "Current global inflight requests across vhost-user-fs mounts.",
           virtiofs::VhostInflightQos::global_inflight_counter().load(
               std::memory_order_relaxed));
  emit_u64("ossfs2_vhost_global_limit", "gauge",
           "Configured global inflight limit for vhost-user-fs mounts.",
           virtiofs::VhostInflightQos::global_limit_value().load(
               std::memory_order_relaxed));

  // 7. 5-min double-buffered OpAmplificationRecorder
  output +=
      "# HELP ossfs2_op_amplification_avg Average backend RPCs per op (5m)\n"
      "# TYPE ossfs2_op_amplification_avg gauge\n";
  for (size_t i = 0; i < static_cast<size_t>(AmplifiedOpKind::kCount); ++i) {
    auto k = static_cast<AmplifiedOpKind>(i);
    auto snap = WindowedOpAmplificationRecorder::global().snapshot(k);
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.3f", snap.avg);
    output += "ossfs2_op_amplification_avg{op=\"";
    output += amplified_op_name(k);
    output += "\"} ";
    output += buf;
    output += "\n";
  }
  output +=
      "# HELP ossfs2_op_amplification_p99 P99 backend RPCs per op (5m)\n"
      "# TYPE ossfs2_op_amplification_p99 gauge\n";
  for (size_t i = 0; i < static_cast<size_t>(AmplifiedOpKind::kCount); ++i) {
    auto k = static_cast<AmplifiedOpKind>(i);
    auto snap = WindowedOpAmplificationRecorder::global().snapshot(k);
    output += "ossfs2_op_amplification_p99{op=\"";
    output += amplified_op_name(k);
    output += "\"} ";
    output += std::to_string(snap.p99);
    output += "\n";
  }
  output +=
      "# HELP ossfs2_op_amplification_max Max backend RPCs per op (5m)\n"
      "# TYPE ossfs2_op_amplification_max gauge\n";
  for (size_t i = 0; i < static_cast<size_t>(AmplifiedOpKind::kCount); ++i) {
    auto k = static_cast<AmplifiedOpKind>(i);
    auto snap = WindowedOpAmplificationRecorder::global().snapshot(k);
    output += "ossfs2_op_amplification_max{op=\"";
    output += amplified_op_name(k);
    output += "\"} ";
    output += std::to_string(snap.max);
    output += "\n";
  }

  // 8. 38-stage RequestStageStatsTable (emit active stages)
  bool any_stage = false;
  for (size_t i = 0; i < kNumRequestStages38; ++i) {
    auto st =
        RequestStageStatsTable::global().stats(static_cast<RequestStage38>(i));
    if (st.calls == 0) continue;
    if (!any_stage) {
      output +=
          "# HELP ossfs2_request_stage_calls_total Calls per 38-stage pipeline\n"
          "# TYPE ossfs2_request_stage_calls_total counter\n";
      any_stage = true;
    }
    output += "ossfs2_request_stage_calls_total{stage=\"";
    output += request_stage38_name(static_cast<RequestStage38>(i));
    output += "\"} ";
    output += std::to_string(st.calls);
    output += "\n";
  }

  // 9. DiskMonitor (bytes + inodes capacity and alerts)
  auto dm = DiskMonitor::global().snapshot();
  emit_u64("ossfs2_disk_monitor_avail_bytes", "gauge",
           "Available bytes on monitored local cache/staging filesystem.",
           dm.avail_bytes);
  emit_u64("ossfs2_disk_monitor_avail_inodes", "gauge",
           "Available inodes on monitored local cache/staging filesystem.",
           dm.avail_inodes);
  emit_f64("ossfs2_disk_monitor_free_bytes_ratio", "gauge",
           "Free byte ratio on monitored local cache/staging filesystem.",
           dm.free_bytes_ratio);
  emit_f64("ossfs2_disk_monitor_free_inodes_ratio", "gauge",
           "Free inode ratio on monitored local cache/staging filesystem.",
           dm.free_inodes_ratio);
  emit_u64("ossfs2_disk_monitor_space_alerts_total", "counter",
           "Disk space low-water alerts triggered by DiskMonitor.",
           dm.space_alerts);
  emit_u64("ossfs2_disk_monitor_inode_alerts_total", "counter",
           "Disk inode low-water alerts triggered by DiskMonitor.",
           dm.inode_alerts);

  // 10. P51 (W14 / P1-34) + P69 (G63-P1-20): SharedStagingQuota telemetry
  // export validated against compile-time `kStagingQuotaTags` schema.
  {
    auto sq = MountInstanceManager::global().shared_quota().snapshot();
    const auto q_schema =
        MetricTagSchemaFor("ossfs2_shared_staging_quota_bytes");
    auto q_used_tags = q_schema.format_prometheus_tags(
        {{"mount_id", "all"}, {"tier", "used"}});
    auto q_limit_tags = q_schema.format_prometheus_tags(
        {{"mount_id", "all"}, {"tier", "limit"}});
    output +=
        "# HELP ossfs2_shared_staging_quota_bytes Schema-validated shared staging quota bytes.\n"
        "# TYPE ossfs2_shared_staging_quota_bytes gauge\n";
    output += "ossfs2_shared_staging_quota_bytes" + q_used_tags + " " +
              std::to_string(sq.total_used_bytes) + "\n";
    output += "ossfs2_shared_staging_quota_bytes" + q_limit_tags + " " +
              std::to_string(sq.total_limit_bytes) + "\n";
    emit_u64("ossfs2_shared_staging_quota_limit_bytes", "gauge",
             "Configured SharedStagingQuota total limit bytes.",
             sq.total_limit_bytes);
    emit_u64("ossfs2_shared_staging_quota_used_bytes", "gauge",
             "Used bytes in SharedStagingQuota.", sq.total_used_bytes);
    emit_u64("ossfs2_shared_staging_quota_orphan_bytes", "gauge",
             "Orphaned bytes pending cleanup in SharedStagingQuota.",
             sq.orphan_bytes);
    emit_u64("ossfs2_shared_staging_quota_active_mounts", "gauge",
             "Active mounts participating in SharedStagingQuota.",
             sq.active_mounts);
    emit_u64("ossfs2_shared_staging_quota_waiting_callers", "gauge",
             "Synchronous callers waiting on SharedStagingQuota.",
             sq.waiting_callers);
    emit_u64("ossfs2_shared_staging_quota_pressure_active", "gauge",
             "1 when SharedStagingQuota high-watermark hysteresis is active.",
             sq.pressure_active ? 1ULL : 0ULL);
    emit_u64("ossfs2_shared_staging_quota_clean_evicted_bytes_total", "counter",
             "Total clean staging bytes evicted under quota pressure.",
             sq.clean_evicted_bytes);
    emit_u64("ossfs2_shared_staging_quota_dirty_evicted_bytes_total", "counter",
             "Total dirty staging bytes flushed/evicted under quota pressure.",
             sq.dirty_evicted_bytes);
    emit_u64("ossfs2_shared_staging_quota_fair_tier_defers_total", "counter",
             "Fair-share tier deferrals in SharedStagingQuota.",
             sq.fair_tier_defers);
    emit_u64("ossfs2_shared_staging_quota_exhausted_failures_total", "counter",
             "Total ENOSPC quota-exhausted failures in SharedStagingQuota.",
             sq.exhausted_failures);
    emit_u64("ossfs2_shared_staging_quota_waiter_wakeups_total", "counter",
             "Total waiter wakeups delivered by SharedStagingQuota.",
             sq.waiter_wakeups);
    emit_u64("ossfs2_shared_staging_quota_grant_round", "counter",
             "Monotonic fair-stride grant round in SharedStagingQuota.",
             sq.grant_round);
    emit_u64("ossfs2_shared_staging_quota_sync_line_jump_defers_total",
             "counter",
             "Sync line-jump deferrals protecting queued async waiters.",
             sq.sync_line_jump_defers);
    emit_u64("ossfs2_shared_staging_quota_competing_mounts", "gauge",
             "Number of actively competing mounts in SharedStagingQuota.",
             sq.competing_mounts);
    emit_u64("ossfs2_shared_staging_quota_async_waiting_callers", "gauge",
             "Async callers currently queued on SharedStagingQuota.",
             sq.async_waiting_callers);
  }

  // 11. P51 (W15 / P1-33): Schema-validated QoS & S3 RPC dimension summary
  // using compile-time `kQosDimTags` and `kS3RpcTags`.
  {
    const auto qos_schema = MetricTagSchemaFor("ossfs2_qos_events");
    const auto s3_schema = MetricTagSchemaFor("ossfs2_s3_rpc_requests");
    auto qos_tags = qos_schema.format_prometheus_tags(
        {{"dim", "all"}, {"action", "throttle"}});
    auto s3_tags = s3_schema.format_prometheus_tags(
        {{"method", "all"}, {"status", "200"}, {"provider", "s3"}});
    output +=
        "# HELP ossfs2_qos_events Schema-validated QoS admission/delay summary\n"
        "# TYPE ossfs2_qos_events counter\n";
    output += "ossfs2_qos_events" + qos_tags + " " +
              std::to_string(
                  MountpointQosController::global().throttled_ops()) +
              "\n";
    output +=
        "# HELP ossfs2_s3_rpc_requests Schema-validated S3/object RPC request summary by op\n"
        "# TYPE ossfs2_s3_rpc_requests counter\n";
    static constexpr const char *kAmpOpNames[] = {
        "lookup", "getattr", "open", "read", "write", "flush",
        "create", "unlink", "rename", "readdir", "mkdir", "rmdir"};
    for (size_t i = 0; i < static_cast<size_t>(AmplifiedOpKind::kCount); ++i) {
      const auto amp_snap = WindowedOpAmplificationRecorder::global().snapshot(
          static_cast<AmplifiedOpKind>(i));
      const char *op_nm = (i < (sizeof(kAmpOpNames) / sizeof(kAmpOpNames[0])))
                              ? kAmpOpNames[i]
                              : "other";
      auto per_op_tags = s3_schema.format_prometheus_tags(
          {{"method", op_nm}, {"status", "ok"}, {"provider", "s3"}});
      output += "ossfs2_s3_rpc_requests" + per_op_tags + " " +
                std::to_string(amp_snap.samples) + "\n";
    }
    (void)s3_tags;
  }

  // 12. P51 (W16 / P1-36): Continuous daemon-mode NativeEbpfFuseCollector
  // telemetry export so Prometheus alerts in ossfs2-alert-rules.yml fire live.
  {
    auto &ebpf = NativeEbpfFuseCollector::global();
    if (ebpf.active()) {
      output += ebpf.format_prometheus();
    } else {
      NativeEbpfSnapshot idle_snap{};
      idle_snap.active = false;
      idle_snap.mode = "inactive";
      output += NativeEbpfFuseCollector::format_prometheus_from_snapshot(
          idle_snap);
    }
  }

  // 10. MetricSeriesTtlRegistry + lock-free per-(op,transport,result) rollup +
  // cgroup oom_kill + Prometheus native histograms
  auto &ttl_reg = global_metrics_ttl_registry();
  flush_fuse_op_series_to_ttl_registry(ttl_reg);
  std::vector<std::string> reclaimed_series_keys;
  (void)ttl_reg.reclaim_idle(0, &reclaimed_series_keys);
  auto fuse_hist_snap = metrics_fuse_op_histogram().snapshot();
  // P34-8 + P58 (N-P1-28): Compute windowed delta P99 on a fixed 5s tumble
  // cadence so concurrent/multiple Prometheus scrapers NEVER steal each other's
  // delta window!
  static std::mutex prev_hist_mu;
  static ShardedLatencyHistogram::Snapshot prev_fuse_snap;
  static uint64_t prev_fuse_window_ms = 0;
  static uint64_t cached_windowed_fuse_p99 = 0;
  uint64_t windowed_fuse_p99 = fuse_hist_snap.p99_us();
  {
    const uint64_t now_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    std::lock_guard<std::mutex> hlk(prev_hist_mu);
    if (prev_fuse_window_ms == 0 ||
        (now_ms >= prev_fuse_window_ms &&
         (now_ms - prev_fuse_window_ms) >= 5000ULL)) {
      auto delta = fuse_hist_snap.delta_since(prev_fuse_snap);
      if (delta.total_count > 0) {
        cached_windowed_fuse_p99 = delta.p99_us();
        prev_fuse_snap = fuse_hist_snap;
      } else {
        // P76 (G71-P1-27): Idle window with zero new ops exports 0, NOT stale
        // lifetime p99!
        cached_windowed_fuse_p99 = 0;
      }
      prev_fuse_window_ms = now_ms;
    }
    windowed_fuse_p99 = cached_windowed_fuse_p99;
  }
  emit_u64("ossfs2_fuse_op_tls_samples_total", "counter",
           "Total real FUSE/VirtioFS op latency samples recorded via TlsSampleRing32.",
           fuse_hist_snap.total_count);
  emit_u64("ossfs2_fuse_op_tls_p99_us", "gauge",
           "Windowed P99 FUSE/VirtioFS op latency in microseconds from ShardedLatencyHistogram.",
           windowed_fuse_p99);
  // P39-2: Emit Prometheus native histogram (_bucket, _sum, _count) for
  // overall FUSE op latency AND IO-size-segmented latency buckets.
  {
    static constexpr std::array<uint64_t, 10> kPromBoundsUs = {
        100, 500, 1000, 5000, 10000, 50000, 100000, 500000, 1000000, 5000000};
    auto emit_native_hist = [&](const char *metric_name, const char *help,
                                const char *extra_label_prefix,
                                const ShardedLatencyHistogram::Snapshot &snap,
                                bool emit_header) {
      if (emit_header) {
        output += std::string("# HELP ") + metric_name + " " + help + "\n";
        output += std::string("# TYPE ") + metric_name + " histogram\n";
      }
      for (uint64_t le : kPromBoundsUs) {
        uint64_t cum = 0;
        for (size_t b = 0; b < ShardedLatencyHistogram::kNumBuckets; ++b) {
          const uint64_t cnt = snap.buckets[b];
          if (cnt == 0) continue;
          const uint64_t lo = ShardedLatencyHistogram::bucket_lower_us(b);
          const uint64_t hi = ShardedLatencyHistogram::bucket_upper_us(b);
          if (hi != UINT64_MAX && hi - 1ULL <= le) {
            cum += cnt;
          } else if (lo <= le && hi != UINT64_MAX && hi > lo) {
            const uint64_t width = hi - lo;
            const uint64_t inside = std::min<uint64_t>((le - lo) + 1ULL, width);
            cum += (cnt * inside) / width;
          }
        }
        output += std::string(metric_name) + "_bucket{" + extra_label_prefix +
                  "le=\"" + std::to_string(le) + "\"} " + std::to_string(cum) +
                  "\n";
      }
      output += std::string(metric_name) + "_bucket{" + extra_label_prefix +
                "le=\"+Inf\"} " + std::to_string(snap.total_count) + "\n";
      std::string lbl_trim(extra_label_prefix);
      if (!lbl_trim.empty() && lbl_trim.back() == ',') lbl_trim.pop_back();
      std::string lbl_wrap =
          lbl_trim.empty() ? std::string() : ("{" + lbl_trim + "}");
      output += std::string(metric_name) + "_sum" + lbl_wrap + " " +
                std::to_string(snap.sum_us) + "\n";
      output += std::string(metric_name) + "_count" + lbl_wrap + " " +
                std::to_string(snap.total_count) + "\n";
    };
    emit_native_hist("ossfs2_fuse_op_latency_us",
                     "Native Prometheus histogram of FUSE/VirtioFS op latency in microseconds.",
                     "", fuse_hist_snap, /*emit_header=*/true);
    static constexpr std::array<const char *, 4> kSizeLabels = {
        "<=4K", "<=64K", "<=1M", ">1M"};
    bool emitted_io_hdr = false;
    for (size_t si = 0; si < 4; ++si) {
      auto io_snap = metrics_io_size_histograms()[si].snapshot();
      if (io_snap.total_count == 0) continue;
      std::string pfx = std::string("io_size=\"") + kSizeLabels[si] + "\",";
      emit_native_hist("ossfs2_io_latency_by_size_us",
                       "IO-size-segmented latency histogram in microseconds.",
                       pfx.c_str(), io_snap, !emitted_io_hdr);
      emitted_io_hdr = true;
    }
  }
  auto hist_snap = metrics_scrape_histogram().snapshot();
  emit_u64("ossfs2_metrics_scrape_samples_total", "counter",
           "Total /metrics scrape latency samples recorded via TlsSampleRing32.",
           hist_snap.total_count);
  emit_u64("ossfs2_metrics_scrape_p99_us", "gauge",
           "P99 /metrics scrape duration in microseconds.",
           hist_snap.p99_us());
  emit_u64("ossfs2_metrics_ttl_active_series", "gauge",
           "Active dynamic metric series tracked by MetricSeriesTtlRegistry.",
           ttl_reg.active_series());
  emit_u64("ossfs2_metrics_ttl_reclaimed_total", "counter",
           "Idle dynamic metric series reclaimed by MetricSeriesTtlRegistry.",
           ttl_reg.reclaimed_total());
  emit_u64("ossfs2_cgroup_oom_kill_total", "counter",
           "Cgroup memory oom_kill counter from memory.events(.local)/oom_control.",
           MemoryPressureMonitor::instance().oom_kill_count());

  // 11. P28 (P2-1): Build info, local staging capacity usage %, jemalloc arena
  // gauges, and 4-component prefetch wait breakdown.
#if defined(__aarch64__)
  static constexpr const char *kBuildArch = "aarch64";
#elif defined(__x86_64__)
  static constexpr const char *kBuildArch = "x86_64";
#else
  static constexpr const char *kBuildArch = "unknown";
#endif
  output += "# HELP ossfs2_build_info Build and architecture info.\n";
  output += "# TYPE ossfs2_build_info gauge\n";
  {
    std::string_view ver_sv = ossfs2_version_id() ? ossfs2_version_id() : "unknown";
    std::string_view com_sv = ossfs2_commit_id() ? ossfs2_commit_id() : "unknown";
    if (com_sv.size() > 12) com_sv = com_sv.substr(0, 12);
    output += "ossfs2_build_info{version=\"" + escape_prom_label_value(ver_sv) +
              "\",commit=\"" + escape_prom_label_value(com_sv) + "\",arch=\"";
    output += kBuildArch;
    output += "\"} 1\n";
  }

  {
    auto sqs = MountInstanceManager::global().shared_quota().snapshot();
    double pct = (sqs.total_limit_bytes > 0)
                     ? (static_cast<double>(sqs.total_used_bytes) * 100.0 /
                        static_cast<double>(sqs.total_limit_bytes))
                     : 0.0;
    // P69 (G63-P1-20): Clamp capacity percentage strictly to [0.0, 100.0].
    pct = std::clamp(pct, 0.0, 100.0);
    emit_f64("ossfs2_local_part_capacity_usage_percent", "gauge",
             "Shared local staging/part capacity usage percentage.", pct);
  }
  {
    auto jm = JemallocHelper::read_stats();
    emit_u64("ossfs2_jemalloc_allocated_bytes", "gauge",
             "Allocator allocated bytes (jemalloc or glibc).",
             jm.allocated_bytes);
    emit_u64("ossfs2_jemalloc_allocated_bytes_valid", "gauge",
             "1 when jemalloc allocated<=active consistency check succeeded.",
             jm.allocated_bytes_valid ? 1ULL : 0ULL);
    emit_u64("ossfs2_jemalloc_active_bytes", "gauge",
             "Jemalloc active bytes.", jm.active_bytes);
    emit_u64("ossfs2_jemalloc_resident_bytes", "gauge",
             "Jemalloc resident bytes.", jm.resident_bytes);
    emit_u64("ossfs2_jemalloc_retained_bytes", "gauge",
             "Jemalloc retained bytes.", jm.retained_bytes);
    emit_u64("ossfs2_jemalloc_mapped_bytes", "gauge",
             "Jemalloc mapped bytes.", jm.mapped_bytes);
  }
  {
    auto &st_tbl = RequestStageStatsTable::global();
    auto stage_sum = [&](RequestStage38 s) -> uint64_t {
      return st_tbl.stats(s).total_us;
    };
    auto bw_st = BandwidthGovernor::global().stats();
    output +=
        "# HELP ossfs2_prefetch_wait_us Prefetch/read wait attribution by component.\n";
    output += "# TYPE ossfs2_prefetch_wait_us counter\n";
    output += "ossfs2_prefetch_wait_us{component=\"memory\"} " +
              std::to_string(stage_sum(RequestStage38::kPrefetchPoolRead)) + "\n";
    output += "ossfs2_prefetch_wait_us{component=\"bw_governor\"} " +
              std::to_string(bw_st.bg_throttled_us) + "\n";
    output += "ossfs2_prefetch_wait_us{component=\"concurrency\"} " +
              std::to_string(stage_sum(RequestStage38::kQosAdmission)) + "\n";
    output += "ossfs2_prefetch_wait_us{component=\"spill\"} " +
              std::to_string(stage_sum(RequestStage38::kDiskCacheRead)) + "\n";
  }
  // 12. P31 + P47-10: Per-opcode inflight ops gauge with zero-once emission
  // (when an op transitions from >0 back to 0, emit 0 ONCE on the next scrape
  // so Prometheus does not hold a stale non-zero gauge for its 5m staleness
  // window, while remaining sparse during idle periods) + series overflow.
  {
    struct InflightZeroOnceState {
      std::mutex mu;
      std::unordered_set<std::string> was_nonzero;
    };
    static InflightZeroOnceState inflight_state;

    std::vector<HungOpSnapshot> inflight_ops;
    InflightOpTracker::global().scan_hung_ops(0, &inflight_ops);
    std::map<std::string, uint64_t> active_by_op;
    for (const auto &h : inflight_ops) {
      active_by_op[fuse_op_name(h.op)]++;
    }
    std::map<std::string, uint64_t> emit_by_op;
    {
      std::lock_guard<std::mutex> lk(inflight_state.mu);
      for (const auto &kv : active_by_op) {
        if (kv.second > 0) {
          emit_by_op[kv.first] = kv.second;
          inflight_state.was_nonzero.insert(kv.first);
        }
      }
      for (auto it = inflight_state.was_nonzero.begin();
           it != inflight_state.was_nonzero.end();) {
        if (active_by_op.find(*it) == active_by_op.end()) {
          emit_by_op[*it] = 0;
          it = inflight_state.was_nonzero.erase(it);
        } else {
          ++it;
        }
      }
    }
    if (!emit_by_op.empty()) {
      output +=
          "# HELP ossfs2_fuse_inflight_ops Current in-flight FUSE ops by opcode (emits 0 once on drain).\n"
          "# TYPE ossfs2_fuse_inflight_ops gauge\n";
      for (const auto &kv : emit_by_op) {
        output += "ossfs2_fuse_inflight_ops{op=\"" +
                  escape_prom_label_value(kv.first) + "\"} " +
                  std::to_string(kv.second) + "\n";
      }
    }
    emit_u64("ossfs2_fuse_op_series_overflows_total", "counter",
             "Overflow events in lock-free FUSE op series hash table.",
             fuse_op_series_overflow_count());
  }

  // 12b. P47-10: Export VDUSE / VirtioFS per-VQ, blocked-vring, and
  // VIRTIO_F_NOTIFY_ON_EMPTY telemetry counters into /metrics.
  {
    auto qos_wait = virtiofs::VhostQosWaitRegistry::global().stats();
    auto v_snaps = collect_virtio_telemetry_snapshots();
    uint64_t total_blocked_vrings = qos_wait.pending_waiters;
    for (const auto &snap : v_snaps) {
      for (const auto &vq : snap.vqs) {
        if (vq.blocked) total_blocked_vrings++;
      }
    }
    emit_u64("ossfs2_vduse_registered_transports", "gauge",
             "Number of registered VDUSE/VirtioFS transports exporting live telemetry.",
             v_snaps.size());
    emit_u64("ossfs2_vduse_blocked_vrings", "gauge",
             "Total blocked VDUSE/VirtioFS virtqueues (inuse cap or QoS backpressure).",
             total_blocked_vrings);
    emit_u64("ossfs2_virtio_qos_blocked_vrings", "gauge",
             "Current vhost-user-fs vrings waiting on QoS inflight backpressure.",
             qos_wait.pending_waiters);
    emit_u64("ossfs2_virtio_qos_wait_enqueued_total", "counter",
             "Total vhost-user-fs vring QoS backpressure waits enqueued.",
             qos_wait.enqueued_total);
    emit_u64("ossfs2_virtio_qos_wait_woken_total", "counter",
             "Total vhost-user-fs vring QoS backpressure waits woken.",
             qos_wait.woken_total);
    emit_u64("ossfs2_virtio_qos_cross_mount_wakes_total", "counter",
             "Cross-mount fair FIFO QoS wakeups delivered to stalled vrings.",
             qos_wait.cross_mount_wakes);

    if (!v_snaps.empty()) {
      output +=
          "# HELP ossfs2_vduse_transport_requests_total Total FUSE requests handled by a VDUSE/VirtioFS transport.\n"
          "# TYPE ossfs2_vduse_transport_requests_total counter\n";
      for (const auto &s : v_snaps) {
        output += "ossfs2_vduse_transport_requests_total{transport=\"" +
                  escape_prom_label_value(s.transport) + "\",device=\"" +
                  escape_prom_label_value(s.device) + "\"} " +
                  std::to_string(s.requests_total) + "\n";
      }
      output +=
          "# HELP ossfs2_vduse_transport_errors_total Total FUSE error responses on a VDUSE/VirtioFS transport.\n"
          "# TYPE ossfs2_vduse_transport_errors_total counter\n";
      for (const auto &s : v_snaps) {
        output += "ossfs2_vduse_transport_errors_total{transport=\"" +
                  escape_prom_label_value(s.transport) + "\",device=\"" +
                  escape_prom_label_value(s.device) + "\"} " +
                  std::to_string(s.errors_total) + "\n";
      }
      output +=
          "# HELP ossfs2_vduse_irq_injects_total Total guest completion IRQs/call signals delivered.\n"
          "# TYPE ossfs2_vduse_irq_injects_total counter\n";
      for (const auto &s : v_snaps) {
        output += "ossfs2_vduse_irq_injects_total{transport=\"" +
                  escape_prom_label_value(s.transport) + "\",device=\"" +
                  escape_prom_label_value(s.device) + "\"} " +
                  std::to_string(s.irq_injects_total) + "\n";
      }
      output +=
          "# HELP ossfs2_vduse_irq_suppressed_total Total guest completion IRQs suppressed by EVENT_IDX/NO_INTERRUPT.\n"
          "# TYPE ossfs2_vduse_irq_suppressed_total counter\n";
      for (const auto &s : v_snaps) {
        output += "ossfs2_vduse_irq_suppressed_total{transport=\"" +
                  escape_prom_label_value(s.transport) + "\",device=\"" +
                  escape_prom_label_value(s.device) + "\"} " +
                  std::to_string(s.irq_suppressed_total) + "\n";
      }
      output +=
          "# HELP ossfs2_vduse_notify_on_empty_irqs_total Completion IRQs triggered by VIRTIO_F_NOTIFY_ON_EMPTY.\n"
          "# TYPE ossfs2_vduse_notify_on_empty_irqs_total counter\n";
      for (const auto &s : v_snaps) {
        output += "ossfs2_vduse_notify_on_empty_irqs_total{transport=\"" +
                  escape_prom_label_value(s.transport) + "\",device=\"" +
                  escape_prom_label_value(s.device) + "\"} " +
                  std::to_string(s.notify_on_empty_irqs_total) + "\n";
      }
      output +=
          "# HELP ossfs2_vduse_notify_on_empty_enabled Whether VIRTIO_F_NOTIFY_ON_EMPTY is negotiated on this transport.\n"
          "# TYPE ossfs2_vduse_notify_on_empty_enabled gauge\n";
      for (const auto &s : v_snaps) {
        output += "ossfs2_vduse_notify_on_empty_enabled{transport=\"" +
                  escape_prom_label_value(s.transport) + "\",device=\"" +
                  escape_prom_label_value(s.device) + "\"} " +
                  std::to_string(s.notify_on_empty_enabled ? 1 : 0) + "\n";
      }
      output +=
          "# HELP ossfs2_virtio_snapshot_restored 1 when this virtio transport has restored live-migration snapshot state.\n"
          "# TYPE ossfs2_virtio_snapshot_restored gauge\n";
      for (const auto &s : v_snaps) {
        output += "ossfs2_virtio_snapshot_restored{transport=\"" +
                  escape_prom_label_value(s.transport) + "\",device=\"" +
                  escape_prom_label_value(s.device) + "\"} " +
                  std::to_string(s.snapshot_restored ? 1 : 0) + "\n";
      }

      bool any_vq = false;
      for (const auto &s : v_snaps) {
        if (!s.vqs.empty()) {
          any_vq = true;
          break;
        }
      }
      if (any_vq) {
        output +=
            "# HELP ossfs2_vduse_vq_inflight Current in-flight descriptor chains on each VDUSE/VirtioFS virtqueue.\n"
            "# TYPE ossfs2_vduse_vq_inflight gauge\n";
        for (const auto &s : v_snaps) {
          const std::string tr = escape_prom_label_value(s.transport);
          const std::string dev = escape_prom_label_value(s.device);
          for (const auto &vq : s.vqs) {
            output += "ossfs2_vduse_vq_inflight{transport=\"" + tr +
                      "\",device=\"" + dev + "\",vq=\"" +
                      std::to_string(vq.vq_index) + "\"} " +
                      std::to_string(vq.inflight) + "\n";
          }
        }
        output +=
            "# HELP ossfs2_vduse_vq_completed_total Total completed descriptor chains committed to used_ring per virtqueue.\n"
            "# TYPE ossfs2_vduse_vq_completed_total counter\n";
        for (const auto &s : v_snaps) {
          const std::string tr = escape_prom_label_value(s.transport);
          const std::string dev = escape_prom_label_value(s.device);
          for (const auto &vq : s.vqs) {
            output += "ossfs2_vduse_vq_completed_total{transport=\"" + tr +
                      "\",device=\"" + dev + "\",vq=\"" +
                      std::to_string(vq.vq_index) + "\"} " +
                      std::to_string(vq.completed_total) + "\n";
          }
        }
        output +=
            "# HELP ossfs2_vduse_vq_blocked Whether a VDUSE/VirtioFS virtqueue is currently blocked (1=blocked, 0=active).\n"
            "# TYPE ossfs2_vduse_vq_blocked gauge\n";
        for (const auto &s : v_snaps) {
          const std::string tr = escape_prom_label_value(s.transport);
          const std::string dev = escape_prom_label_value(s.device);
          for (const auto &vq : s.vqs) {
            output += "ossfs2_vduse_vq_blocked{transport=\"" + tr +
                      "\",device=\"" + dev + "\",vq=\"" +
                      std::to_string(vq.vq_index) + "\"} " +
                      std::to_string(vq.blocked ? 1 : 0) + "\n";
          }
        }
        output +=
            "# HELP ossfs2_vduse_vq_dead_timeouts_total Total watchdog dead-timeout detections per virtqueue.\n"
            "# TYPE ossfs2_vduse_vq_dead_timeouts_total counter\n";
        for (const auto &s : v_snaps) {
          const std::string tr = escape_prom_label_value(s.transport);
          const std::string dev = escape_prom_label_value(s.device);
          for (const auto &vq : s.vqs) {
            output += "ossfs2_vduse_vq_dead_timeouts_total{transport=\"" + tr +
                      "\",device=\"" + dev + "\",vq=\"" +
                      std::to_string(vq.vq_index) + "\"} " +
                      std::to_string(vq.dead_timeouts_total) + "\n";
          }
        }
      }
    }
  }

  // 13. P35-9 + P39-2: Export bounded per-series TTL registry snapshots via
  // DynamicCardinalityGuard (releasing TTL-evicted keys to prevent lockup!),
  // SharedCurlPool wait statistics, and logger health counters.
  {
    static DynamicCardinalityGuard series_guard(128);
    for (const auto &rk : reclaimed_series_keys) {
      series_guard.erase(rk);
    }
    auto all_series = ttl_reg.snapshot_all_series(256);
    if (!all_series.empty()) {
      std::unordered_map<std::string, uint64_t> folded_counts;
      std::unordered_map<std::string, uint64_t> folded_p99;
      for (const auto &kv : all_series) {
        std::string folded = series_guard.fold(kv.first);
        folded_counts[folded] += kv.second.total_count;
        uint64_t p99 = kv.second.p99_us();
        if (p99 > folded_p99[folded]) folded_p99[folded] = p99;
      }
      output +=
          "# HELP ossfs2_fuse_op_series_count Per-series FUSE op sample count (cardinality-guarded).\n"
          "# TYPE ossfs2_fuse_op_series_count counter\n";
      for (const auto &kv : folded_counts) {
        output += "ossfs2_fuse_op_series_count{series=\"" +
                  escape_prom_label_value(kv.first) + "\"} " +
                  std::to_string(kv.second) + "\n";
      }
      output +=
          "# HELP ossfs2_fuse_op_series_p99_us Per-series FUSE op P99 latency in microseconds.\n"
          "# TYPE ossfs2_fuse_op_series_p99_us gauge\n";
      for (const auto &kv : folded_p99) {
        output += "ossfs2_fuse_op_series_p99_us{series=\"" +
                  escape_prom_label_value(kv.first) + "\"} " +
                  std::to_string(kv.second) + "\n";
      }
    }
    emit_u64("ossfs2_metrics_cardinality_active", "gauge",
             "Active dynamic metric label cardinality tracked by DynamicCardinalityGuard.",
             series_guard.active_cardinality());
    emit_u64("ossfs2_metrics_cardinality_folded_total", "counter",
             "Overflow label values folded to __other__ by DynamicCardinalityGuard.",
             series_guard.folded_overflow_count());

    auto cp = clouddrive::SharedCurlPool::global().stats();
    emit_u64("ossfs2_http_pool_active_leases", "gauge",
             "Active HTTP connection-pool leases in SharedCurlPool.",
             cp.active_leases);
    emit_u64("ossfs2_http_pool_idle_handles", "gauge",
             "Idle reusable HTTP handles in SharedCurlPool.", cp.idle_handles);
    emit_u64("ossfs2_http_pool_reuse_hits_total", "counter",
             "SharedCurlPool partition handle reuse hits.", cp.reuse_hits);
    emit_u64("ossfs2_http_pool_new_creations_total", "counter",
             "SharedCurlPool new handle creations.", cp.new_creations);
    emit_u64("ossfs2_http_pool_saturation_events_total", "counter",
             "SharedCurlPool per-partition saturation events.",
             cp.saturation_events);
    emit_u64("ossfs2_http_pool_wait_events_total", "counter",
             "SharedCurlPool blocking wait events.", cp.wait_events);
    emit_u64("ossfs2_http_pool_wait_us_total", "counter",
             "SharedCurlPool cumulative blocking wait microseconds.",
             cp.wait_total_us);
    emit_u64("ossfs2_http_pool_waiting_requests", "gauge",
             "Current requests blocked waiting for a SharedCurlPool slot.",
             cp.waiting_requests);
    emit_u64("ossfs2_http_pool_acquire_timeouts_total", "counter",
             "SharedCurlPool slot acquisition timeouts.",
             cp.acquire_timeout_count);
    emit_u64("ossfs2_http_pool_acquire_cancels_total", "counter",
             "SharedCurlPool slot acquisitions cancelled via CancelToken.",
             cp.acquire_cancel_count);
    {
      output +=
          "# HELP ossfs2_http_pool_wait_latency_us SharedCurlPool slot wait latency in microseconds.\n"
          "# TYPE ossfs2_http_pool_wait_latency_us histogram\n";
      uint64_t cum = 0;
      for (size_t i = 0;
           i < clouddrive::ConnectionPoolStats::kWaitLatencyBoundsUs.size();
           ++i) {
        cum += cp.wait_latency_buckets[i];
        output += "ossfs2_http_pool_wait_latency_us_bucket{le=\"";
        output += std::to_string(
            clouddrive::ConnectionPoolStats::kWaitLatencyBoundsUs[i]);
        output += "\"} ";
        output += std::to_string(cum);
        output += "\n";
      }
      cum += cp.wait_latency_buckets
                 [clouddrive::ConnectionPoolStats::kWaitLatencyBuckets - 1];
      output += "ossfs2_http_pool_wait_latency_us_bucket{le=\"+Inf\"} ";
      output += std::to_string(cum);
      output += "\nossfs2_http_pool_wait_latency_us_sum ";
      output += std::to_string(cp.wait_total_us);
      output += "\nossfs2_http_pool_wait_latency_us_count ";
      output += std::to_string(cum);
      output += "\n";
    }
    emit_u64("ossfs2_http_pool_partitions", "gauge",
             "Distinct (proto,host,port,tls,dns) partitions in SharedCurlPool.",
             cp.partition_count);
    emit_u64("ossfs2_log_dropped_total", "counter",
             "Log lines dropped by non-blocking logger rate throttling.",
             ossfs_log_dropped_total());
    emit_u64("ossfs2_log_write_errors_total", "counter",
             "Log writev errors (e.g. ENOSPC/EDQUOT/EIO) handled without blocking.",
             ossfs_log_write_errors_total());
  }
}
// P27 (P1-1) + P31 + P39-2: Lock-free, zero-allocation hot-path FUSE/VirtioFS
// op latency recorder preserving exact count, sum, and max latency per slot.
struct FuseOpSeriesSlot {
  std::atomic<uint64_t> hash{0};
  std::atomic<uint8_t> state{0};  // 0=empty, 1=init, 2=ready
  std::atomic<const char *> op{nullptr};
  std::atomic<const char *> transport{nullptr};
  std::atomic<uint8_t> is_err{0};
  std::atomic<uint64_t> pending_count{0};
  std::atomic<uint64_t> pending_sum_us{0};
  std::atomic<uint64_t> pending_max_us{0};
};

inline void atomic_update_max(std::atomic<uint64_t> &target, uint64_t val) {
  uint64_t cur = target.load(std::memory_order_relaxed);
  while (val > cur &&
         !target.compare_exchange_weak(cur, val, std::memory_order_relaxed,
                                       std::memory_order_relaxed)) {
  }
}

constexpr size_t kFuseOpSeriesSlots = 256;
std::array<FuseOpSeriesSlot, kFuseOpSeriesSlots> &fuse_op_series_slots() {
  static std::array<FuseOpSeriesSlot, kFuseOpSeriesSlots> slots{};
  return slots;
}
std::atomic<uint64_t> &fuse_op_series_overflows() {
  static std::atomic<uint64_t> cnt{0};
  return cnt;
}

uint64_t hash_fuse_op_series(const char *op, const char *transport,
                             bool is_err) {
  uint64_t h = 1469598103934665603ULL;
  auto mix = [&](const char *s) {
    if (!s) return;
    for (; *s != '\0'; ++s) {
      h ^= static_cast<uint8_t>(*s);
      h *= 1099511628211ULL;
    }
    h ^= 0xffu;
    h *= 1099511628211ULL;
  };
  mix(op);
  mix(transport);
  h ^= is_err ? 1ULL : 0ULL;
  h *= 1099511628211ULL;
  return h == 0 ? 1ULL : h;
}

void flush_fuse_op_series_to_ttl_registry(MetricSeriesTtlRegistry &ttl_reg) {
  constexpr auto kFuseSchema = MetricTagSchemaFor("ossfs2_fuse_op_latency_us");
  auto &slots = fuse_op_series_slots();
  for (auto &slot : slots) {
    if (slot.state.load(std::memory_order_acquire) != 2u) continue;
    uint64_t cnt = slot.pending_count.exchange(0, std::memory_order_acq_rel);
    if (cnt == 0) continue;
    uint64_t sum = slot.pending_sum_us.exchange(0, std::memory_order_acq_rel);
    uint64_t mx = slot.pending_max_us.exchange(0, std::memory_order_acq_rel);
    const char *op = slot.op.load(std::memory_order_acquire);
    const char *tr = slot.transport.load(std::memory_order_acquire);
    bool is_err = slot.is_err.load(std::memory_order_acquire) != 0;
    auto sanitized = kFuseSchema.sanitize_tags(
        {{"op", op ? op : "unknown"},
         {"transport", tr ? tr : "fuse"},
         {"result", is_err ? "err" : "ok"}});
    std::string series_key;
    series_key.reserve(64);
    for (const auto &kv : sanitized) {
      if (!series_key.empty()) series_key.push_back(',');
      series_key += kv.first + "=" + escape_prom_label_value(kv.second);
    }
    // P39-2: Record exact batch count, sum, and peak latency (never collapse
    // `cnt` operations into 1 synthetic average sample!).
    ttl_reg.record_batch(series_key, cnt, sum, mx);
  }
}
}  // namespace

std::atomic<bool> &suppress_low_priority_hist_flag() {
  static std::atomic<bool> flag{false};
  return flag;
}
std::atomic<bool> &detail_metrics_enabled_flag() {
  static std::atomic<bool> flag{false};
  return flag;
}
ShardedLatencyHistogram &qos_queue_wait_histogram() {
  static ShardedLatencyHistogram h;
  return h;
}
ShardedLatencyHistogram &qos_exec_latency_histogram() {
  static ShardedLatencyHistogram h;
  return h;
}
struct StructuredCounterRegistry {
  std::mutex mu;
  std::map<std::string, uint64_t> cd_api_errors;
  std::map<std::string, uint64_t> cred_refresh_fails;
  std::map<std::string, uint64_t> pool_alerts;
};
StructuredCounterRegistry &structured_counters() {
  static StructuredCounterRegistry reg;
  return reg;
}

std::string escape_prom_label_value(std::string_view raw) {
  std::string out;
  out.reserve(raw.size() + 8);
  for (char c : raw) {
    if (c == '\\') {
      out += "\\\\";
    } else if (c == '"') {
      out += "\\\"";
    } else if (c == '\n') {
      out += "\\n";
    } else if (c == '\r') {
      out += "\\r";
    } else {
      out.push_back(c);
    }
  }
  return out;
}

std::string sanitize_prom_label_value(std::string_view raw, size_t max_len) {
  std::string s(raw);
  for (std::string_view tok : {"request_id=", "req_id=", "trace_id="}) {
    size_t pos = 0;
    while ((pos = s.find(tok, pos)) != std::string::npos) {
      size_t end = pos + tok.size();
      while (end < s.size() && s[end] != ' ' && s[end] != ',' &&
             s[end] != ';' && s[end] != '&' && s[end] != ')' &&
             s[end] != ']' && s[end] != '"') {
        ++end;
      }
      s.replace(pos, end - pos, std::string(tok) + "<redacted>");
      pos += tok.size() + 10;
    }
  }
  if (max_len > 0 && s.size() > max_len) {
    s.resize(max_len);
  }
  return escape_prom_label_value(s);
}

std::string strip_url_query_params(std::string_view url) {
  size_t q = url.find('?');
  size_t frag = url.find('#');
  size_t cut = std::min(q, frag);
  if (cut == std::string_view::npos) return std::string(url);
  return std::string(url.substr(0, cut));
}

static std::atomic<uint64_t> g_alias_policy_id_seq{1};

BoundedAliasTagPolicy::BoundedAliasTagPolicy(size_t max_slots)
    : max_slots_(max_slots > 0 ? max_slots : 1),
      policy_id_(g_alias_policy_id_seq.fetch_add(1, std::memory_order_relaxed)),
      slot_in_use_(max_slots_, false) {
  auto init = std::make_shared<Snapshot>();
  init->gen = 1;
  std::atomic_store_explicit(&snap_, std::shared_ptr<const Snapshot>(init),
                             std::memory_order_release);
}

void BoundedAliasTagPolicy::publish_snapshot_locked() {
  auto next = std::make_shared<Snapshot>();
  next->gen = gen_.fetch_add(1, std::memory_order_acq_rel) + 1;
  next->static_override = static_override_;
  for (const auto &kv : active_) {
    next->raw_to_alias.emplace(kv.first, kv.second.alias);
  }
  std::atomic_store_explicit(&snap_, std::shared_ptr<const Snapshot>(next),
                             std::memory_order_release);
}

void BoundedAliasTagPolicy::set_static_override(std::string constant_val) {
  std::lock_guard<std::mutex> lk(mu_);
  static_override_ = std::move(constant_val);
  publish_snapshot_locked();
}

void BoundedAliasTagPolicy::clear_static_override() {
  std::lock_guard<std::mutex> lk(mu_);
  static_override_.clear();
  publish_snapshot_locked();
}

std::string BoundedAliasTagPolicy::acquire(std::string_view raw_key) {
  std::lock_guard<std::mutex> lk(mu_);
  // P76 (G71-P1-27): Always maintain slot mapping even while `static_override_`
  // is active so clearing the override later reveals valid slot aliases instead
  // of dropping every acquired key into `"__other__"`!
  auto it = active_.find(raw_key);
  if (it != active_.end()) {
    it->second.ref_count++;
    return !static_override_.empty() ? static_override_ : it->second.alias;
  }
  for (size_t i = 0; i < slot_in_use_.size(); ++i) {
    if (!slot_in_use_[i]) {
      slot_in_use_[i] = true;
      SlotEntry ent;
      ent.alias = std::to_string(i);
      ent.slot_idx = i;
      ent.ref_count = 1;
      std::string alias = ent.alias;
      active_.emplace(std::string(raw_key), std::move(ent));
      publish_snapshot_locked();
      return !static_override_.empty() ? static_override_ : alias;
    }
  }
  overflow_count_.fetch_add(1, std::memory_order_relaxed);
  return !static_override_.empty() ? static_override_ : std::string("__other__");
}

void BoundedAliasTagPolicy::release(std::string_view raw_key) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = active_.find(raw_key);
  if (it == active_.end()) return;
  if (it->second.ref_count > 1) {
    it->second.ref_count--;
    return;
  }
  if (it->second.slot_idx < slot_in_use_.size()) {
    slot_in_use_[it->second.slot_idx] = false;
  }
  active_.erase(it);
  publish_snapshot_locked();
}

std::string BoundedAliasTagPolicy::resolve(std::string_view raw_key) const {
  struct TlsCache {
    uint64_t policy_id = 0;
    uint64_t gen = 0;
    std::shared_ptr<const Snapshot> snap;
  };
  thread_local TlsCache tls;
  const uint64_t cur_gen = gen_.load(std::memory_order_acquire);
  if (tls.policy_id != policy_id_ || tls.gen != cur_gen || !tls.snap) {
    tls.snap = std::atomic_load_explicit(&snap_, std::memory_order_acquire);
    tls.policy_id = policy_id_;
    tls.gen = tls.snap ? tls.snap->gen : cur_gen;
  }
  if (!tls.snap) return "__other__";
  if (!tls.snap->static_override.empty()) return tls.snap->static_override;
  auto it = tls.snap->raw_to_alias.find(raw_key);
  if (it != tls.snap->raw_to_alias.end()) return it->second;
  return "__other__";
}

size_t BoundedAliasTagPolicy::active_slots() const {
  std::lock_guard<std::mutex> lk(mu_);
  return active_.size();
}

uint64_t BoundedAliasTagPolicy::overflow_count() const {
  return overflow_count_.load(std::memory_order_relaxed);
}

void set_suppress_low_priority_histograms(bool suppress) {
  suppress_low_priority_hist_flag().store(suppress, std::memory_order_release);
}

bool suppress_low_priority_histograms() {
  return suppress_low_priority_hist_flag().load(std::memory_order_acquire);
}

void set_detail_metrics_enabled(bool enabled) {
  detail_metrics_enabled_flag().store(enabled, std::memory_order_release);
}

bool detail_metrics_enabled() {
  return detail_metrics_enabled_flag().load(std::memory_order_acquire);
}

void record_qos_queue_wait_us(uint64_t wait_us) {
  qos_queue_wait_histogram().record(wait_us);
}

void record_qos_exec_latency_us(uint64_t exec_us) {
  qos_exec_latency_histogram().record(exec_us);
}

void record_cd_api_error(const char *op, int http_status,
                         const char *inner_code, const char *mount_ctx) {
  auto &reg = structured_counters();
  std::string key = "op=\"" + sanitize_prom_label_value(op ? op : "unknown", 64) +
                    "\",http_status=\"" + std::to_string(http_status) +
                    "\",inner_code=\"" +
                    sanitize_prom_label_value(
                        (inner_code && *inner_code) ? inner_code : "none", 64) +
                    "\"";
  if (detail_metrics_enabled() && mount_ctx && *mount_ctx) {
    key += ",__mount_context=\"" + sanitize_prom_label_value(mount_ctx, 64) +
           "\"";
  }
  std::lock_guard<std::mutex> lk(reg.mu);
  if (reg.cd_api_errors.size() < 256 || reg.cd_api_errors.count(key)) {
    reg.cd_api_errors[key]++;
  }
}

void record_cred_refresh_fail(const char *provider) {
  auto &reg = structured_counters();
  std::string k = sanitize_prom_label_value(
      (provider && *provider) ? provider : "unknown", 64);
  std::lock_guard<std::mutex> lk(reg.mu);
  if (reg.cred_refresh_fails.size() < 64 || reg.cred_refresh_fails.count(k)) {
    reg.cred_refresh_fails[k]++;
  }
}

void record_pool_alert(const char *reason) {
  auto &reg = structured_counters();
  std::string k = sanitize_prom_label_value(
      (reason && *reason) ? reason : "unknown", 64);
  std::lock_guard<std::mutex> lk(reg.mu);
  if (reg.pool_alerts.size() < 64 || reg.pool_alerts.count(k)) {
    reg.pool_alerts[k]++;
  }
}

std::string DynamicCardinalityGuard::fold(std::string_view value) {
  std::string s(value);
  std::lock_guard<std::mutex> lk(mu_);
  if (seen_.find(s) != seen_.end()) return s;
  if (seen_.size() < max_cardinality_) {
    seen_.insert(s);
    return s;
  }
  folded_count_++;
  return "__other__";
}

void DynamicCardinalityGuard::erase(std::string_view value) {
  std::lock_guard<std::mutex> lk(mu_);
  seen_.erase(std::string(value));
}

size_t DynamicCardinalityGuard::active_cardinality() const {
  std::lock_guard<std::mutex> lk(mu_);
  return seen_.size();
}

uint64_t DynamicCardinalityGuard::folded_overflow_count() const {
  std::lock_guard<std::mutex> lk(mu_);
  return folded_count_;
}

uint64_t fuse_op_series_overflow_count() {
  return fuse_op_series_overflows().load(std::memory_order_relaxed);
}

void record_io_size_latency_us(uint64_t io_bytes, uint64_t latency_us) {
  size_t idx = 3;
  if (io_bytes <= 4096ULL) {
    idx = 0;
  } else if (io_bytes <= 65536ULL) {
    idx = 1;
  } else if (io_bytes <= 1048576ULL) {
    idx = 2;
  }
  metrics_io_size_histograms()[idx].record(latency_us);
}

void record_fuse_op_latency_us(const char *op, const char *transport,
                               uint64_t latency_us, int err) {
  // P34-8: Record directly into ShardedLatencyHistogram (which handles TLS
  // batching AND immediate flush when low-volume <32 samples so <=31 samples
  // are never stranded in a thread-local ring on scrape!).
  metrics_fuse_op_histogram().record(latency_us);
  const char *op_s = op ? op : "unknown";
  const char *tr_s = transport ? transport : "fuse";
  const bool is_err = (err != 0);
  const uint64_t h = hash_fuse_op_series(op_s, tr_s, is_err);
  auto &slots = fuse_op_series_slots();
  const size_t start = static_cast<size_t>(h & (kFuseOpSeriesSlots - 1));
  for (size_t probe = 0; probe < 16; ++probe) {
    auto &slot = slots[(start + probe) & (kFuseOpSeriesSlots - 1)];
    uint8_t st = slot.state.load(std::memory_order_acquire);
    // P34-8: Spin briefly if another thread is mid-publish (`state == 1`) so
    // we never allocate a duplicate slot for the same `(op,transport,err)`.
    for (int spin = 0; st == 1u && spin < 64; ++spin) {
      st = slot.state.load(std::memory_order_acquire);
    }
    if (st == 2u) {
      if (slot.hash.load(std::memory_order_acquire) == h) {
        slot.pending_count.fetch_add(1, std::memory_order_relaxed);
        slot.pending_sum_us.fetch_add(latency_us, std::memory_order_relaxed);
        atomic_update_max(slot.pending_max_us, latency_us);
        return;
      }
      continue;
    }
    if (st == 0u) {
      uint8_t st_expected = 0;
      if (slot.state.compare_exchange_strong(st_expected, 1u,
                                             std::memory_order_acq_rel)) {
        slot.op.store(op_s, std::memory_order_relaxed);
        slot.transport.store(tr_s, std::memory_order_relaxed);
        slot.is_err.store(is_err ? 1u : 0u, std::memory_order_relaxed);
        slot.hash.store(h, std::memory_order_release);
        slot.state.store(2u, std::memory_order_release);
        slot.pending_count.fetch_add(1, std::memory_order_relaxed);
        slot.pending_sum_us.fetch_add(latency_us, std::memory_order_relaxed);
        atomic_update_max(slot.pending_max_us, latency_us);
        return;
      }
      for (int spin = 0;
           slot.state.load(std::memory_order_acquire) == 1u && spin < 64;
           ++spin) {
      }
      if (slot.state.load(std::memory_order_acquire) == 2u &&
          slot.hash.load(std::memory_order_acquire) == h) {
        slot.pending_count.fetch_add(1, std::memory_order_relaxed);
        slot.pending_sum_us.fetch_add(latency_us, std::memory_order_relaxed);
        atomic_update_max(slot.pending_max_us, latency_us);
        return;
      }
    }
  }
  fuse_op_series_overflows().fetch_add(1, std::memory_order_relaxed);
}

uint64_t register_extra_metrics_provider(
    std::function<void(std::string &)> provider) {
  auto &reg = extra_registry();
  uint64_t id = reg.next_id.fetch_add(1, std::memory_order_relaxed);
  {
    std::lock_guard<std::mutex> lk(reg.mu);
    reg.providers[id] = std::move(provider);
  }
  // P69 (G63-P1-20): Immediately invalidate cached scrape text so newly
  // registered providers are visible on the very next /metrics request.
  invalidate_prometheus_metrics_cache();
  return id;
}

void unregister_extra_metrics_provider(uint64_t id) {
  if (id == 0) return;
  auto &reg = extra_registry();
  {
    std::unique_lock<std::mutex> lk(reg.mu);
    reg.providers.erase(id);
    // P49 (P0-A28): Drain in-flight collect_metrics() callbacks for `id`
    // before returning so callers destroying `this` cannot hit UAF.
    reg.cv.wait(lk, [&]() { return reg.active_calls.count(id) == 0; });
  }
  invalidate_prometheus_metrics_cache();
}

uint64_t register_virtio_telemetry_provider(VirtioTelemetryProvider provider) {
  if (!provider) return 0;
  auto &reg = virtio_telemetry_registry();
  uint64_t id = reg.next_id.fetch_add(1, std::memory_order_relaxed);
  {
    std::lock_guard<std::mutex> lk(reg.mu);
    reg.providers[id] = std::move(provider);
  }
  invalidate_prometheus_metrics_cache();
  return id;
}

void unregister_virtio_telemetry_provider(uint64_t id) {
  if (id == 0) return;
  auto &reg = virtio_telemetry_registry();
  {
    std::unique_lock<std::mutex> lk(reg.mu);
    reg.providers.erase(id);
    reg.cv.wait(lk, [&]() { return reg.active_calls.count(id) == 0; });
  }
  invalidate_prometheus_metrics_cache();
}

enum PrometheusMetrics {
  kReadSize = 0,
  kReadQps = 1,
  kReadLatency = 2,
  kWriteSize = 3,
  kWriteQps = 4,
  kWriteLatency = 5,
  kMetricsCount = 6
};

static std::array<std::string, PrometheusMetrics::kMetricsCount> kMetricsNames =
    {"read_bytes",  "read_qps",  "read_latency",
     "write_bytes", "write_qps", "write_latency"};

// Output last `FLAGS_metrics_interval` seconds metrics in prometheus format.
static int collect_metrics(std::string &output) {
  const auto scrape_t0 = std::chrono::steady_clock::now();
  auto cur_metrics = get_metrics_map(FLAGS_metrics_interval);
  auto get_metric_val = [&](const std::string &key) -> uint64_t {
    auto iter = cur_metrics.find(key);
    if (iter == cur_metrics.end()) {
      return 0;
    }
    return iter->second;
  };

  for (int i = 0; i < int(PrometheusMetrics::kMetricsCount); i++) {
    std::string type = "gauge";
    std::string metric_str = "ossfs2_" + kMetricsNames[i];
    output += ("# HELP " + metric_str + "\n");
    output += ("# TYPE " + metric_str + " " + type + "\n");

    uint64_t val = get_metric_val(kMetricsNames[i]);
    output += (metric_str + " " + std::to_string(val)) + "\n";
  }

  // Export all CloudDrive (cd_*) metrics collected by MetricsCollector.
  for (const auto &[key, val] : cur_metrics) {
    if (key.compare(0, 3, "cd_") != 0) continue;
    if (!is_valid_prom_suffix(key)) continue;
    std::string metric_str = "ossfs2_" + key;
    output += ("# HELP " + metric_str + "\n");
    output += ("# TYPE " + metric_str + " gauge\n");
    output += (metric_str + " " + std::to_string(val) + "\n");
  }

  // Export standard Linux process_* metrics (CPU, RSS, VmHWM, Swap, threads,
  // open/max FDs, start time) so each ossfs2 mount is self-observable without
  // requiring an external process/node exporter.
  append_process_metrics(output);

  // P22 (P2-1): Export full P17-P21 subsystem counters & gauges.
  append_p17_p21_metrics(output);

  // Append live runtime gauges from registered extra providers (e.g. CloudDrive)
  // while pinning active_calls[id] so concurrent unregister drains safely.
  std::vector<std::pair<uint64_t, std::function<void(std::string &)>>> snapshot;
  {
    auto &reg = extra_registry();
    std::lock_guard<std::mutex> lk(reg.mu);
    snapshot.reserve(reg.providers.size());
    for (const auto &kv : reg.providers) {
      if (kv.second) {
        reg.active_calls[kv.first]++;
        snapshot.emplace_back(kv.first, kv.second);
      }
    }
  }
  for (const auto &entry : snapshot) {
    try {
      entry.second(output);
    } catch (...) {
    }
    auto &reg = extra_registry();
    std::lock_guard<std::mutex> lk(reg.mu);
    auto it = reg.active_calls.find(entry.first);
    if (it != reg.active_calls.end()) {
      if (it->second <= 1) {
        reg.active_calls.erase(it);
      } else {
        it->second--;
      }
    }
    reg.cv.notify_all();
  }

  // P55 (P1-32 / P1-33) + P69 (G63-P1-20): Always-on QoS queue vs exec latency
  // summary (suppress_low_priority_histograms only suppresses extra tail quantiles,
  // NEVER deleting the core QoS summary!).
  {
    const bool suppress_extra = suppress_low_priority_histograms();
    auto emit_simple_hist = [&](const char *name, const char *help,
                                const ShardedLatencyHistogram::Snapshot &s) {
      output += "# HELP ";
      output += name;
      output += " ";
      output += help;
      output += "\n# TYPE ";
      output += name;
      output += " summary\n";
      output += name;
      output += "{quantile=\"0.5\"} " + std::to_string(s.p50_us()) + "\n";
      if (!suppress_extra) {
        output += name;
        output += "{quantile=\"0.95\"} " +
                  std::to_string(s.percentile_us(0.95)) + "\n";
      }
      output += name;
      output += "{quantile=\"0.99\"} " + std::to_string(s.p99_us()) + "\n";
      if (!suppress_extra) {
        output += name;
        output += "{quantile=\"0.999\"} " + std::to_string(s.p999_us()) + "\n";
      }
      output += name;
      output += "_sum " + std::to_string(s.sum_us) + "\n";
      output += name;
      output += "_count " + std::to_string(s.total_count) + "\n";
    };
    emit_simple_hist("ossfs2_qos_queue_wait_us",
                     "Always-on QoS queue wait latency in microseconds.",
                     qos_queue_wait_histogram().snapshot());
    emit_simple_hist("ossfs2_qos_exec_latency_us",
                     "Always-on QoS backend execution latency in microseconds.",
                     qos_exec_latency_histogram().snapshot());
  }
  // P69 (G63-P1-20): Export process thread-pool accounting gap (OS threads from
  // /proc/self/status minus active tracked mounts/pools baseline).
  {
    uint64_t os_threads = 0;
    std::ifstream sfs("/proc/self/status");
    std::string sline;
    while (std::getline(sfs, sline)) {
      if (sline.compare(0, 8, "Threads:") == 0) {
        std::istringstream iss(sline.substr(8));
        iss >> os_threads;
        break;
      }
    }
    const uint64_t tracked =
        1ULL + MountInstanceManager::global().active_mount_count();
    const uint64_t gap = (os_threads > tracked) ? (os_threads - tracked) : 0ULL;
    output += "# HELP ossfs2_thread_pool_accounting_gap Difference between OS thread count and tracked mount baseline.\n"
              "# TYPE ossfs2_thread_pool_accounting_gap gauge\n"
              "ossfs2_thread_pool_accounting_gap " +
              std::to_string(gap) + "\n";
  }
  {
    auto &reg = structured_counters();
    std::map<std::string, uint64_t> api_errs, cred_fails, alerts;
    {
      std::lock_guard<std::mutex> lk(reg.mu);
      api_errs = reg.cd_api_errors;
      cred_fails = reg.cred_refresh_fails;
      alerts = reg.pool_alerts;
    }
    if (!api_errs.empty()) {
      output += "# HELP ossfs2_cd_api_errors_total Structured CloudDrive/S3 API errors by op, HTTP status, and inner_code.\n"
                "# TYPE ossfs2_cd_api_errors_total counter\n";
      for (const auto &kv : api_errs) {
        output += "ossfs2_cd_api_errors_total{" + kv.first + "} " +
                  std::to_string(kv.second) + "\n";
      }
    }
    if (!cred_fails.empty()) {
      output += "# HELP ossfs2_cred_refresh_fail_total Credential refresh failures by provider.\n"
                "# TYPE ossfs2_cred_refresh_fail_total counter\n";
      for (const auto &kv : cred_fails) {
        output += "ossfs2_cred_refresh_fail_total{provider=\"" + kv.first +
                  "\"} " + std::to_string(kv.second) + "\n";
      }
    }
    if (!alerts.empty()) {
      output += "# HELP ossfs2_pool_alert_total Bounded host/pool operational alert events by reason.\n"
                "# TYPE ossfs2_pool_alert_total counter\n";
      for (const auto &kv : alerts) {
        output += "ossfs2_pool_alert_total{reason=\"" + kv.first + "\"} " +
                  std::to_string(kv.second) + "\n";
      }
    }
  }
  // P58 (N-P1-02 / N-P1-28): Export SharedCurlPool unavailable counter and
  // KmodMonitor orphan VDUSE count (excluding active /proc/mounts devices).
  {
    auto curl_st = clouddrive::SharedCurlPool::global().stats();
    output += "# HELP ossfs2_curl_pool_acquire_unavailable_total Total CURL/CURLM acquisition failures in SharedCurlPool.\n"
              "# TYPE ossfs2_curl_pool_acquire_unavailable_total counter\n"
              "ossfs2_curl_pool_acquire_unavailable_total " +
              std::to_string(curl_st.acquire_unavailable_count) + "\n";
    auto kmod_snap = KmodMonitor::sample();
    output += "# HELP ossfs2_kmod_orphan_vduse_devices Orphaned /dev/vduse/* devices not backed by active /proc/mounts entries.\n"
              "# TYPE ossfs2_kmod_orphan_vduse_devices gauge\n"
              "ossfs2_kmod_orphan_vduse_devices " +
              std::to_string(kmod_snap.remaining_vduse_num) + "\n";
  }

  const uint64_t scrape_us = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - scrape_t0)
          .count());
  thread_local TlsSampleRing32 tls_scrape_ring(&metrics_scrape_histogram());
  tls_scrape_ring.push(scrape_us);
  tls_scrape_ring.flush();
  constexpr auto kScrapeSchema = MetricTagSchemaFor("ossfs2_fuse_op_latency_us");
  auto sc_tags = kScrapeSchema.sanitize_tags(
      {{"op", "metrics_scrape"}, {"transport", "http"}, {"result", "ok"}});
  std::string sc_key;
  for (const auto &kv : sc_tags) {
    if (!sc_key.empty()) sc_key.push_back(',');
    sc_key += kv.first + "=" + kv.second;
  }
  global_metrics_ttl_registry().record(sc_key, scrape_us);

  return 0;
}

std::string format_prometheus_metrics() {
  std::string out;
  collect_metrics(out);
  return out;
}

void invalidate_prometheus_metrics_cache() {
  auto &cs = metrics_scrape_cache();
  std::lock_guard<std::mutex> lk(cs.mu);
  cs.cache_gen++;
  cs.cached_body.clear();
  cs.cached_at_ms = 0;
}

std::string format_prometheus_metrics_cached(uint64_t ttl_ms) {
  if (ttl_ms == 0) return format_prometheus_metrics();
  auto &cs = metrics_scrape_cache();
  auto steady_now_ms = []() -> uint64_t {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  };
  uint64_t obs_gen = 0;
  {
    std::unique_lock<std::mutex> lk(cs.mu);
    // P34-8 + P76 (G71-P1-27): Single-flight scrape guard with generation
    // fencing so mid-scrape invalidation can NEVER be overwritten by a stale
    // pre-invalidation snapshot!
    while (true) {
      const uint64_t now_ms = steady_now_ms();
      if (!cs.cached_body.empty() && now_ms >= cs.cached_at_ms &&
          (now_ms - cs.cached_at_ms) < ttl_ms) {
        return cs.cached_body;
      }
      if (!cs.collecting) {
        cs.collecting = true;
        obs_gen = cs.cache_gen;
        break;
      }
      if (photon::CURRENT != nullptr) {
        lk.unlock();
        photon::thread_usleep(1000);
        lk.lock();
      } else {
        cs.cv.wait(lk, [&]() { return !cs.collecting; });
      }
    }
  }
  std::string fresh;
  try {
    collect_metrics(fresh);
  } catch (...) {
    {
      std::lock_guard<std::mutex> lk(cs.mu);
      cs.collecting = false;
    }
    cs.cv.notify_all();
    throw;
  }
  const uint64_t done_ms = steady_now_ms();
  {
    std::lock_guard<std::mutex> lk(cs.mu);
    if (cs.cache_gen == obs_gen) {
      cs.cached_body = fresh;
      cs.cached_at_ms = done_ms;
    }
    cs.collecting = false;
  }
  cs.cv.notify_all();
  return fresh;
}

// P47-10: Readiness defaults to `false` until mount/initialization explicitly
// promotes the service via `set_service_ready(true)` so /readyz never reports
// HTTP 200 prematurely during cold boot.
static std::atomic<bool> g_service_ready{false};

void set_service_ready(bool ready) {
  g_service_ready.store(ready, std::memory_order_release);
}

bool is_service_ready() {
  return g_service_ready.load(std::memory_order_acquire);
}

void MetricHandler::failed_resp(photon::net::http::Response &resp, int result) {
  resp.set_result(result);
  resp.headers.content_length(0);
  resp.keep_alive(true);
}

int MetricHandler::handle_request(photon::net::http::Request &req,
                                  photon::net::http::Response &resp,
                                  std::string_view not_used) {
  auto target = req.target();
  if (target == "/metrics") {
    std::string metric_str = format_prometheus_metrics_cached(1000);
    resp.set_result(200);
    resp.headers.insert("Content-Type",
                        "text/plain; version=0.0.4; charset=utf-8");
    resp.headers.insert("Content-Length", std::to_string(metric_str.size()));
    return resp.write(metric_str.c_str(), metric_str.size());
  } else if (target == "/healthz") {
    static constexpr std::string_view kOkBody = "{\"status\":\"ok\"}\n";
    resp.set_result(200);
    resp.headers.insert("Content-Type", "application/json");
    resp.headers.insert("Content-Length", std::to_string(kOkBody.size()));
    return resp.write(kOkBody.data(), kOkBody.size());
  } else if (target == "/readyz") {
    const bool ready = is_service_ready();
    const std::string_view body =
        ready ? std::string_view("{\"status\":\"ready\"}\n")
              : std::string_view("{\"status\":\"not_ready\"}\n");
    resp.set_result(ready ? 200 : 503);
    resp.headers.insert("Content-Type", "application/json");
    resp.headers.insert("Content-Length", std::to_string(body.size()));
    return resp.write(body.data(), body.size());
  } else {
    failed_resp(resp);
    LOG_ERROR_RETURN(0, 0, "` not supported", target);
  }

  return 0;
}

}  // namespace Metric
}  // namespace OssFileSystem

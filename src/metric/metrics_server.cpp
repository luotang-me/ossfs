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
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <mutex>
#include <sstream>
#include <unordered_map>
#include <vector>

#include "common/logger.h"
#include "metric/metrics.h"

DEFINE_uint64(metrics_interval, 60, "metrics collection interval in seconds");

namespace OssFileSystem {
namespace Metric {

namespace {
struct ExtraProviderRegistry {
  std::mutex mu;
  std::atomic<uint64_t> next_id{1};
  std::unordered_map<uint64_t, std::function<void(std::string &)>> providers;
};

ExtraProviderRegistry &extra_registry() {
  static ExtraProviderRegistry reg;
  return reg;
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
}  // namespace

uint64_t register_extra_metrics_provider(
    std::function<void(std::string &)> provider) {
  auto &reg = extra_registry();
  uint64_t id = reg.next_id.fetch_add(1, std::memory_order_relaxed);
  std::lock_guard<std::mutex> lk(reg.mu);
  reg.providers[id] = std::move(provider);
  return id;
}

void unregister_extra_metrics_provider(uint64_t id) {
  if (id == 0) return;
  auto &reg = extra_registry();
  std::lock_guard<std::mutex> lk(reg.mu);
  reg.providers.erase(id);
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

  // Append live runtime gauges from registered extra providers (e.g. CloudDrive).
  std::vector<std::function<void(std::string &)>> snapshot;
  {
    auto &reg = extra_registry();
    std::lock_guard<std::mutex> lk(reg.mu);
    snapshot.reserve(reg.providers.size());
    for (const auto &kv : reg.providers) {
      if (kv.second) snapshot.push_back(kv.second);
    }
  }
  for (const auto &fn : snapshot) {
    fn(output);
  }

  return 0;
}

std::string format_prometheus_metrics() {
  std::string out;
  collect_metrics(out);
  return out;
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
    std::string metric_str;
    collect_metrics(metric_str);
    resp.set_result(200);
    resp.headers.insert("Content-Type",
                        "text/plain; version=0.0.4; charset=utf-8");
    resp.headers.insert("Content-Length", std::to_string(metric_str.size()));
    return resp.write(metric_str.c_str(), metric_str.size());
  } else {
    failed_resp(resp);
    LOG_ERROR_RETURN(0, 0, "` not supported", target);
  }

  return 0;
}

}  // namespace Metric
}  // namespace OssFileSystem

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

#include <dirent.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>
#include <vector>

namespace OssFileSystem {

// P8-3 (ByteFuse 5-Stage Kernel FUSE Latency & Hang Tracer for Linux 7.3+):
// Tracks the 5-stage FUSE kernel-to-daemon lifecycle:
//   Stage 0 -> 1 (start  -> init  ): VFS syscall enters FUSE & allocates req
//   Stage 1 -> 2 (init   -> issue ): Request waits in kernel queue until daemon
//                                    reads /dev/fuse or io_uring SQE pops it
//   Stage 2 -> 3 (issue  -> finish): Daemon executes FUSE handler & cloud RPC
//   Stage 3 -> 4 (finish -> end   ): Kernel processes reply & wakes VFS caller
//
// Also probes live Linux kernel facilities directly (zero external runtime
// dependency):
//   - `/sys/fs/fuse/connections/<id>/waiting` (live kernel inflight depth)
//   - `/sys/kernel/tracing/events/fuse/` (or `/sys/kernel/debug/tracing/...`)
//   - `/sys/kernel/btf/vmlinux` (CO-RE eBPF BTF readiness on Linux 7.3)
// Paired with `tools/fuse_latency_5stage.bt` for kernel-side bpftrace capture.

struct KernelFuseProbeInfo {
  std::string kernel_release;
  bool tracefs_available = false;
  bool fuse_tracepoints_available = false;
  bool btf_vmlinux_available = false;
  bool fuse_io_uring_sysfs_present = false;
  uint32_t active_fuse_connections = 0;
  uint64_t total_kernel_waiting_reqs = 0;
};

struct FuseFiveStageSample {
  uint64_t unique_id = 0;
  uint32_t opcode = 0;
  uint64_t t_start_us = 0;
  uint64_t t_init_us = 0;
  uint64_t t_issue_us = 0;
  uint64_t t_finish_us = 0;
  uint64_t t_end_us = 0;

  uint64_t start_to_init_us() const {
    return t_init_us >= t_start_us ? (t_init_us - t_start_us) : 0;
  }
  uint64_t init_to_issue_us() const {
    return t_issue_us >= t_init_us ? (t_issue_us - t_init_us) : 0;
  }
  uint64_t issue_to_finish_us() const {
    return t_finish_us >= t_issue_us ? (t_finish_us - t_issue_us) : 0;
  }
  uint64_t finish_to_end_us() const {
    return t_end_us >= t_finish_us ? (t_end_us - t_finish_us) : 0;
  }
  uint64_t total_us() const {
    return t_end_us >= t_start_us ? (t_end_us - t_start_us) : 0;
  }
};

struct StageLatencySummary {
  uint64_t samples = 0;
  uint64_t p50_us = 0;
  uint64_t p99_us = 0;
  uint64_t max_us = 0;
  uint64_t sum_us = 0;
};

class KernelFuseTracer {
 public:
  static constexpr size_t kMaxRingSamples = 2048;

  static KernelFuseTracer &global() {
    static KernelFuseTracer inst;
    return inst;
  }

  static KernelFuseProbeInfo probe_kernel() {
    KernelFuseProbeInfo info;
    struct utsname uts {};
    if (::uname(&uts) == 0) {
      info.kernel_release = uts.release;
    }

    auto path_exists = [](const char *p) {
      struct stat st {};
      return ::stat(p, &st) == 0;
    };
    info.tracefs_available = path_exists("/sys/kernel/tracing") ||
                             path_exists("/sys/kernel/debug/tracing");
    info.fuse_tracepoints_available =
        path_exists("/sys/kernel/tracing/events/fuse") ||
        path_exists("/sys/kernel/debug/tracing/events/fuse");
    info.btf_vmlinux_available = path_exists("/sys/kernel/btf/vmlinux");
    info.fuse_io_uring_sysfs_present =
        path_exists("/sys/module/fuse/parameters/enable_uring");

    // Enumerate live FUSE kernel connections under /sys/fs/fuse/connections/.
    DIR *d = ::opendir("/sys/fs/fuse/connections");
    if (d != nullptr) {
      struct dirent *ent = nullptr;
      while ((ent = ::readdir(d)) != nullptr) {
        if (ent->d_name[0] == '.') continue;
        info.active_fuse_connections++;
        std::string wpath = std::string("/sys/fs/fuse/connections/") +
                            std::string(ent->d_name) + "/waiting";
        std::ifstream wf(wpath);
        uint64_t waiting = 0;
        if (wf >> waiting) {
          info.total_kernel_waiting_reqs += waiting;
        }
      }
      ::closedir(d);
    }
    return info;
  }

  void record_sample(const FuseFiveStageSample &s) {
    std::lock_guard<std::mutex> lk(mu_);
    if (samples_.size() < kMaxRingSamples) {
      samples_.push_back(s);
    } else {
      samples_[ring_pos_] = s;
      ring_pos_ = (ring_pos_ + 1) % kMaxRingSamples;
    }
    total_recorded_++;
  }

  struct FiveStageReport {
    StageLatencySummary start_to_init;
    StageLatencySummary init_to_issue;
    StageLatencySummary issue_to_finish;
    StageLatencySummary finish_to_end;
    StageLatencySummary total;
    uint64_t total_recorded = 0;
    uint64_t slow_queue_events = 0;   // init->issue > 10ms
    uint64_t slow_daemon_events = 0;  // issue->finish > 100ms
  };

  FiveStageReport report() const {
    std::vector<FuseFiveStageSample> copy;
    uint64_t total_rec = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      copy = samples_;
      total_rec = total_recorded_;
    }
    FiveStageReport rep;
    rep.total_recorded = total_rec;
    if (copy.empty()) return rep;

    std::vector<uint64_t> s01, s12, s23, s34, stot;
    s01.reserve(copy.size());
    s12.reserve(copy.size());
    s23.reserve(copy.size());
    s34.reserve(copy.size());
    stot.reserve(copy.size());
    for (const auto &x : copy) {
      uint64_t d01 = x.start_to_init_us();
      uint64_t d12 = x.init_to_issue_us();
      uint64_t d23 = x.issue_to_finish_us();
      uint64_t d34 = x.finish_to_end_us();
      uint64_t dt = x.total_us();
      s01.push_back(d01);
      s12.push_back(d12);
      s23.push_back(d23);
      s34.push_back(d34);
      stot.push_back(dt);
      if (d12 > 10000ULL) rep.slow_queue_events++;
      if (d23 > 100000ULL) rep.slow_daemon_events++;
    }
    rep.start_to_init = summarize(s01);
    rep.init_to_issue = summarize(s12);
    rep.issue_to_finish = summarize(s23);
    rep.finish_to_end = summarize(s34);
    rep.total = summarize(stot);
    return rep;
  }

  void clear() {
    std::lock_guard<std::mutex> lk(mu_);
    samples_.clear();
    ring_pos_ = 0;
    total_recorded_ = 0;
  }

  std::string format_json() const {
    auto k = probe_kernel();
    auto r = report();
    auto fmt_stage = [](const StageLatencySummary &s) {
      return "{\"samples\":" + std::to_string(s.samples) +
             ",\"p50_us\":" + std::to_string(s.p50_us) +
             ",\"p99_us\":" + std::to_string(s.p99_us) +
             ",\"max_us\":" + std::to_string(s.max_us) + "}";
    };
    std::string out = "{";
    out += "\"kernel_release\":\"" + k.kernel_release + "\"";
    out += ",\"tracefs_available\":" +
           std::string(k.tracefs_available ? "true" : "false");
    out += ",\"fuse_tracepoints_available\":" +
           std::string(k.fuse_tracepoints_available ? "true" : "false");
    out += ",\"btf_vmlinux_available\":" +
           std::string(k.btf_vmlinux_available ? "true" : "false");
    out += ",\"fuse_io_uring_sysfs_present\":" +
           std::string(k.fuse_io_uring_sysfs_present ? "true" : "false");
    out += ",\"active_fuse_connections\":" +
           std::to_string(k.active_fuse_connections);
    out += ",\"total_kernel_waiting_reqs\":" +
           std::to_string(k.total_kernel_waiting_reqs);
    out += ",\"total_recorded_samples\":" + std::to_string(r.total_recorded);
    out += ",\"slow_queue_events\":" + std::to_string(r.slow_queue_events);
    out += ",\"slow_daemon_events\":" + std::to_string(r.slow_daemon_events);
    out += ",\"stages\":{";
    out += "\"start_to_init\":" + fmt_stage(r.start_to_init);
    out += ",\"init_to_issue\":" + fmt_stage(r.init_to_issue);
    out += ",\"issue_to_finish\":" + fmt_stage(r.issue_to_finish);
    out += ",\"finish_to_end\":" + fmt_stage(r.finish_to_end);
    out += ",\"total\":" + fmt_stage(r.total);
    out += "}}\n";
    return out;
  }

 private:
  static StageLatencySummary summarize(std::vector<uint64_t> &v) {
    StageLatencySummary s;
    if (v.empty()) return s;
    std::sort(v.begin(), v.end());
    s.samples = v.size();
    s.p50_us = v[(v.size() - 1) * 50 / 100];
    s.p99_us = v[(v.size() - 1) * 99 / 100];
    s.max_us = v.back();
    uint64_t total = 0;
    for (uint64_t x : v) total += x;
    s.sum_us = total;
    return s;
  }

  mutable std::mutex mu_;
  std::vector<FuseFiveStageSample> samples_;
  size_t ring_pos_ = 0;
  uint64_t total_recorded_ = 0;
};

// P13: Zero-dependency native Linux kernel eBPF collector.
// Attaches verifier-clean eBPF kprobe/kretprobe programs directly via Linux
// `bpf(2)` syscall + `perf_event_open` dynamic kprobe PMU (or optional CO-RE
// `.bpf.o` via dynamic `dlopen("libbpf.so.1")` / `"libbpf.so.0"`) with ZERO
// external `bpftrace`, `clang`, or compile-time `libbpf` dependency.
struct NativeEbpfSnapshot {
  bool active = false;
  std::string mode;  // "builtin-bpf2" or "libbpf-core" or "unavailable"
  std::string error;
  uint32_t attached_probes = 0;
  std::vector<std::string> attached_symbols;
  uint64_t requests_started = 0;
  uint64_t requests_completed = 0;
  uint64_t dispatch_count = 0;
  uint64_t request_end_count = 0;
  uint64_t reply_count = 0;
  uint64_t total_latency_ns = 0;
  uint64_t max_latency_ns = 0;
  uint64_t p50_us = 0;
  uint64_t p99_us = 0;
  uint64_t avg_us = 0;
  uint64_t buckets[24] = {};
  // P61 (N-P1-26): 5-stage FUSE latency & hang/CO-RE metadata.
  std::string core_bpf_obj_path;
  uint64_t five_stage_samples = 0;
  uint64_t slow_queue_events = 0;
  uint64_t slow_daemon_events = 0;
};

class NativeEbpfFuseCollector {
 public:
  NativeEbpfFuseCollector() = default;
  ~NativeEbpfFuseCollector() { stop(); }

  NativeEbpfFuseCollector(const NativeEbpfFuseCollector &) = delete;
  NativeEbpfFuseCollector &operator=(const NativeEbpfFuseCollector &) = delete;

  // P51 (W16 / P1-36): Process-wide continuous daemon eBPF collector so
  // Prometheus `/metrics` continuously populates `ossfs2_ebpf_fuse_*` series
  // required by `deploy/prometheus/ossfs2-alert-rules.yml`.
  static NativeEbpfFuseCollector &global() {
    static NativeEbpfFuseCollector inst;
    return inst;
  }

  // Starts built-in bpf(2) kprobe/kretprobe FUSE collector. Optionally loads
  // a compiled CO-RE `.bpf.o` ELF via `dlopen("libbpf.so.1")` if
  // `core_bpf_obj_path` is provided and libbpf is present.
  int start(const std::string &core_bpf_obj_path = "",
            std::string *err_out = nullptr);
  void stop();

  bool active() const { return active_.load(std::memory_order_acquire); }
  NativeEbpfSnapshot snapshot() const;
  std::string format_json() const;
  std::string format_prometheus() const;
  static std::string format_prometheus_from_snapshot(
      const NativeEbpfSnapshot &s);
  bool write_prometheus_textfile(const std::string &path) const;

  // Probes whether dynamic libbpf shared library is loadable on this host.
  static bool probe_libbpf_available(std::string *soname_out = nullptr);

 private:
  int start_builtin_bpf2(std::string *err_out);
  int attach_kprobe_prog(const std::string &symbol, bool is_retprobe,
                         int prog_fd, std::string *err_out);

  std::atomic<bool> active_{false};
  std::string mode_ = "unavailable";
  std::string core_bpf_obj_path_;
  int ts_map_fd_ = -1;
  int stat_map_fd_ = -1;
  std::vector<int> prog_fds_;
  std::vector<int> perf_fds_;
  std::vector<std::string> attached_symbols_;
};

}  // namespace OssFileSystem

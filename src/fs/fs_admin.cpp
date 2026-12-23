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

#include <sys/types.h>
#include <unistd.h>

#include "admin/uds_server.h"
#include "common/access_log.h"
#include "common/failpoint.h"
#include "common/jemalloc_helper.h"
#include "common/live_config.h"
#include "common/mount_tracer.h"
#include "common/mountpoint_qos.h"
#include "common/op_amplification.h"
#include "common/op_hang_monitor.h"
#include "common/posix_lock_manager.h"
#include "common/request_cpu_scope.h"
#include "common/staging_fs_guard.h"
#include "common/utils.h"
#include "fs.h"
#include "fs/node_table_budget.h"
#include "fs/smart_prefetch.h"
#include "metric/metrics.h"

#include <sstream>
#include <vector>

namespace OssFileSystem {

std::string OssFs::process_uds_request(std::string_view action,
                                       std::string_view param) {
  RequestCpuScope cpu_scope(CpuOpCategory::kAdmin);
  auto trim = [](std::string_view sv) {
    while (!sv.empty() &&
           (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\n' ||
            sv.front() == '\r')) {
      sv.remove_prefix(1);
    }
    while (!sv.empty() &&
           (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\n' ||
            sv.back() == '\r')) {
      sv.remove_suffix(1);
    }
    return std::string(sv);
  };
  auto split_ws = [](const std::string &s) {
    std::vector<std::string> out;
    std::istringstream iss(s);
    std::string tok;
    while (iss >> tok) out.push_back(std::move(tok));
    return out;
  };

  if (action == "help") {
    return "{\"commands\":[\"stats\",\"set-metrics\",\"warmup\",\"dump-status\","
           "\"nodetable-exact\",\"cd-mem-stats\",\"cd-mem-purge\",\"cd-mem-prof\","
           "\"cd-qos\",\"cd-flags\",\"cd-accesslog\",\"cd-inflight\","
           "\"cd-failpoint\",\"lock-list\",\"lock-clear\",\"debug-bundle\"]}";
  } else if (action == "stats") {
    return Metric::get_metrics_string(std::atoll(param.data()));
  } else if (action == "set-metrics") {
    return Metric::set_enabled_metrics(param);
  } else if (action == "warmup") {
    return warmup(param);
  } else if (action == "dump-status") {
    return dump_status();
  } else if (action == "nodetable-exact") {
    unsigned long long nodeid = 0;
    unsigned long long expected_gen = 0;
    std::string p(param);
    if (std::sscanf(p.c_str(), "%llu %llu", &nodeid, &expected_gen) >= 1 &&
        nodeid > 0) {
      return inspect_node_exact(static_cast<uint64_t>(nodeid),
                                static_cast<uint64_t>(expected_gen));
    }
    return "{\"error\":\"usage: nodetable-exact <nodeid> [expected_gen]\"}";
  } else if (action == "cd-mem-stats") {
    return JemallocHelper::format_stats_json();
  } else if (action == "cd-mem-purge") {
    auto res =
        JemallocHelper::reclaim(JemallocHelper::ReclaimMode::kDecayAndPurge);
    std::ostringstream oss;
    oss << "{\"ok\":true,\"busy_skipped\":"
        << (res.busy_skipped ? "true" : "false")
        << ",\"used_jemalloc\":" << (res.used_jemalloc ? "true" : "false")
        << ",\"decay_ok\":" << (res.decay_ok ? "true" : "false")
        << ",\"purge_ok\":" << (res.purge_ok ? "true" : "false")
        << ",\"malloc_trim_ret\":" << res.malloc_trim_ret
        << ",\"duration_us\":" << res.duration_us
        << ",\"stats\":" << JemallocHelper::format_stats_json() << "}";
    return oss.str();
  } else if (action == "cd-qos") {
    std::string p = trim(param);
    if (p.empty() || p == "status") {
      return MountpointQosController::global().format_status_json();
    } else if (p == "reset") {
      MountpointQosController::global().reset_all();
      return "{\"ok\":true,\"qos\":" +
             MountpointQosController::global().format_status_json() + "}";
    } else if (p.rfind("set ", 0) == 0) {
      std::string err;
      bool ok = MountpointQosController::global().apply_spec(p.substr(4), &err);
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"error\":\"" + err + "\",\"qos\":" +
             MountpointQosController::global().format_status_json() + "}";
    }
    return "{\"error\":\"usage: cd-qos <status|reset|set key=val ...>\"}";
  } else if (action == "cd-flags") {
    auto toks = split_ws(trim(param));
    if (toks.empty() || toks[0] == "list") {
      return LiveConfigRegistry::global().format_list_json();
    } else if (toks[0] == "get" && toks.size() >= 2) {
      int64_t val = 0;
      if (LiveConfigRegistry::global().get(toks[1], &val)) {
        return "{\"ok\":true,\"name\":\"" + toks[1] +
               "\",\"value\":" + std::to_string(val) + "}";
      }
      return "{\"ok\":false,\"error\":\"unknown flag\"}";
    } else if (toks[0] == "set" && toks.size() >= 3) {
      std::string err;
      int64_t val = std::strtoll(toks[2].c_str(), nullptr, 10);
      bool ok = LiveConfigRegistry::global().set(toks[1], val, &err);
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"error\":\"" + err + "\"}";
    }
    return "{\"error\":\"usage: cd-flags <list|get name|set name val>\"}";
  } else if (action == "cd-accesslog") {
    auto toks = split_ws(trim(param));
    if (toks.empty() || toks[0] == "status") {
      return FuseAccessLog::global().format_status_json();
    } else if (toks[0] == "enable" || toks[0] == "on") {
      uint64_t sec =
          (toks.size() >= 2) ? std::strtoull(toks[1].c_str(), nullptr, 10) : 60;
      FuseAccessLog::global().enable_for_seconds(sec);
      return FuseAccessLog::global().format_status_json();
    } else if (toks[0] == "disable" || toks[0] == "off") {
      FuseAccessLog::global().disable();
      return FuseAccessLog::global().format_status_json();
    } else if (toks[0] == "clear") {
      FuseAccessLog::global().clear();
      return "{\"ok\":true}";
    } else if (toks[0] == "dump") {
      size_t n = (toks.size() >= 2)
                     ? static_cast<size_t>(
                           std::strtoull(toks[1].c_str(), nullptr, 10))
                     : 128;
      return FuseAccessLog::global().format_dump_json(n);
    } else if (toks[0] == "jsonl") {
      size_t n = (toks.size() >= 2)
                     ? static_cast<size_t>(
                           std::strtoull(toks[1].c_str(), nullptr, 10))
                     : 256;
      return FuseAccessLog::global().format_jsonl_v2(n);
    } else if (toks[0] == "file" && toks.size() >= 2) {
      if (toks[1] == "off" || toks[1] == "disable") {
        FuseAccessLog::global().disable_async_file_sink();
        return FuseAccessLog::global().format_status_json();
      }
      size_t max_q =
          (toks.size() >= 3)
              ? static_cast<size_t>(std::strtoull(toks[2].c_str(), nullptr, 10))
              : FuseAccessLog::kDefaultAsyncQueueBytes;
      bool ok = FuseAccessLog::global().enable_async_file_sink(toks[1], max_q);
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"status\":" + FuseAccessLog::global().format_status_json() + "}";
    }
    return "{\"error\":\"usage: cd-accesslog <status|enable [sec]|disable|file <path|off> [max_q]|dump [n]|jsonl [n]|clear>\"}";
  } else if (action == "cd-inflight") {
    std::string p = trim(param);
    uint64_t slow_ms = p.empty() ? 5000ULL : std::strtoull(p.c_str(), nullptr, 10);
    return InflightOpTracker::global().format_inflight_json(slow_ms * 1000ULL);
  } else if (action == "cd-failpoint") {
    auto toks = split_ws(trim(param));
    if (toks.empty() || toks[0] == "status") {
      return FailpointRegistry::global().format_status_json();
    } else if (toks[0] == "clear") {
      if (toks.size() >= 2) {
        FailpointRegistry::global().clear(toks[1]);
      } else {
        FailpointRegistry::global().clear_all();
      }
      return FailpointRegistry::global().format_status_json();
    } else if (toks[0] == "set" && toks.size() >= 4) {
      FailpointRegistry::Action act = FailpointRegistry::Action::kNone;
      if (toks[2] == "errno") {
        act = FailpointRegistry::Action::kReturnErrno;
      } else if (toks[2] == "delay") {
        act = FailpointRegistry::Action::kDelayMs;
      } else if (toks[2] == "abort") {
        act = FailpointRegistry::Action::kAbort;
      } else {
        return "{\"ok\":false,\"error\":\"invalid action (errno|delay|abort)\"}";
      }
      int val = std::atoi(toks[3].c_str());
      int times = (toks.size() >= 5) ? std::atoi(toks[4].c_str()) : -1;
      FailpointRegistry::global().set(toks[1], act, val, times);
      return FailpointRegistry::global().format_status_json();
    }
    return "{\"error\":\"usage: cd-failpoint <status|clear [name]|set name errno|delay|abort val [times]>\"}";
  } else if (action == "lock-list") {
    auto recs = PosixLockManager::global().export_all_locks();
    auto st = PosixLockManager::global().stats();
    std::ostringstream oss;
    oss << "{\"active_inodes\":" << st.active_inodes
        << ",\"active_ranges\":" << st.active_ranges
        << ",\"active_flocks\":" << st.active_flocks
        << ",\"conflicts\":" << st.conflicts
        << ",\"locks\":[";
    for (size_t i = 0; i < recs.size(); ++i) {
      if (i > 0) oss << ',';
      oss << "{\"ino\":" << recs[i].ino << ",\"owner\":" << recs[i].owner
          << ",\"pid\":" << recs[i].pid << ",\"type\":" << recs[i].type
          << ",\"start\":" << recs[i].start << ",\"end\":" << recs[i].end
          << ",\"is_flock\":" << (recs[i].is_flock ? "true" : "false") << "}";
    }
    oss << "]}";
    return oss.str();
  } else if (action == "lock-clear") {
    auto toks = split_ws(trim(param));
    if (toks.size() >= 2) {
      uint64_t ino = std::strtoull(toks[0].c_str(), nullptr, 10);
      uint64_t owner = std::strtoull(toks[1].c_str(), nullptr, 10);
      size_t n1 = PosixLockManager::global().release_owner(ino, owner);
      size_t n2 = PosixLockManager::global().release_flock_owner(ino, owner);
      return "{\"ok\":true,\"cleared\":" + std::to_string(n1 + n2) + "}";
    }
    PosixLockManager::global().clear();
    return "{\"ok\":true,\"cleared_all\":true}";
  } else if (action == "debug-bundle") {
    auto nb = NodeTableBudget::global().snapshot();
    auto dm = DiskMonitor::global().snapshot();
    auto lk = PosixLockManager::global().stats();
    auto rd_amp = WindowedOpAmplificationRecorder::global().snapshot(
        AmplifiedOpKind::kReaddir);
    auto rn_amp = WindowedOpAmplificationRecorder::global().snapshot(
        AmplifiedOpKind::kRename);
    auto cpu_r = RequestCpuTracker::global().stats(CpuOpCategory::kRead);
    auto cpu_w = RequestCpuTracker::global().stats(CpuOpCategory::kWrite);
    auto cpu_m = RequestCpuTracker::global().stats(CpuOpCategory::kMeta);
    auto cpu_a = RequestCpuTracker::global().stats(CpuOpCategory::kAdmin);
    std::ostringstream oss;
    oss << "{\"mount_tracer\":" << MountTracer::global().format_json()
        << ",\"memory\":" << JemallocHelper::format_stats_json()
        << ",\"qos\":" << MountpointQosController::global().format_status_json()
        << ",\"accesslog\":" << FuseAccessLog::global().format_status_json()
        << ",\"node_budget\":{\"active_nodes\":" << nb.active_nodes
        << ",\"active_bytes\":" << nb.active_bytes
        << ",\"max_nodes\":" << nb.max_nodes
        << ",\"max_bytes\":" << nb.max_bytes
        << ",\"ordinary_rejects\":" << nb.ordinary_rejects
        << ",\"readdir_rejects\":" << nb.readdir_rejects << "}"
        << ",\"disk_monitor\":{\"avail_bytes\":" << dm.avail_bytes
        << ",\"avail_inodes\":" << dm.avail_inodes
        << ",\"space_alerts\":" << dm.space_alerts
        << ",\"inode_alerts\":" << dm.inode_alerts << "}"
        << ",\"locks\":{\"active_inodes\":" << lk.active_inodes
        << ",\"active_ranges\":" << lk.active_ranges
        << ",\"active_flocks\":" << lk.active_flocks << "}"
        << ",\"cpu_ns\":{\"read\":" << cpu_r.total_cpu_ns
        << ",\"write\":" << cpu_w.total_cpu_ns
        << ",\"meta\":" << cpu_m.total_cpu_ns
        << ",\"admin\":" << cpu_a.total_cpu_ns << "}"
        << ",\"op_amplification\":{\"readdir\":{\"samples\":" << rd_amp.samples
        << ",\"avg\":" << rd_amp.avg << ",\"p99\":" << rd_amp.p99
        << ",\"max\":" << rd_amp.max
        << "},\"rename\":{\"samples\":" << rn_amp.samples
        << ",\"avg\":" << rn_amp.avg << ",\"p99\":" << rn_amp.p99
        << ",\"max\":" << rn_amp.max << "}}}";
    return oss.str();
  } else if (action == "cd-mem-prof") {
    std::string p(param);
    while (!p.empty() && p.front() == ' ') p.erase(p.begin());
    while (!p.empty() && (p.back() == ' ' || p.back() == '\n' || p.back() == '\r')) {
      p.pop_back();
    }
    std::string err;
    if (p.empty() || p == "status") {
      return JemallocHelper::format_prof_status_json();
    } else if (p == "start" || p == "on") {
      bool ok = JemallocHelper::set_prof_active(true, &err);
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"error\":\"" + err + "\",\"status\":" +
             JemallocHelper::format_prof_status_json() + "}";
    } else if (p == "stop" || p == "off") {
      bool ok = JemallocHelper::set_prof_active(false, &err);
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"error\":\"" + err + "\",\"status\":" +
             JemallocHelper::format_prof_status_json() + "}";
    } else if (p.rfind("dump", 0) == 0) {
      std::string path = (p.size() > 5) ? p.substr(5) : std::string();
      std::string actual;
      bool ok = JemallocHelper::dump_heap_profile(path, &actual, &err);
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"path\":\"" + actual + "\",\"error\":\"" + err +
             "\",\"status\":" + JemallocHelper::format_prof_status_json() + "}";
    }
    return "{\"error\":\"usage: cd-mem-prof <status|start|stop|dump [path]>\"}";
  }

  std::string output = "Not supported for action \"" + std::string(action) +
                       "\" and param \"" + std::string(param) + "\"";
  return output;
}

void OssFs::start_uds_server(std::promise<bool> &uds_server_running) {
  INIT_PHOTON();

  auto uds_path = Admin::generate_uds_path_from_pid(getpid());

  photon::net::ISocketServer *uds_server = nullptr;
  int r = 0;
  DEFER({
    if (r != 0 || !uds_server) uds_server_running.set_value(false);
    if (uds_server) {
      LOG_INFO("Destroy uds server");
      Admin::destroy_uds_server(uds_server);
      ::unlink(uds_path.c_str());
    }
  });

  auto process_func = [this](std::string_view action, std::string_view param) {
    return this->process_uds_request(action, param);
  };
  uds_server = Admin::create_uds_server(uds_path, process_func);
  if (!uds_server) {
    int error_number = errno;
    LOG_ERROR("Failed to create uds server, errno: `", error_number);
    return;
  }

  r = uds_server->start_loop();
  if (r != 0) {
    int error_number = errno;
    LOG_ERROR("Failed to start Unix Domain Socket loop `, errno: `", uds_path,
              error_number);
    return;
  }

  LOG_INFO("Start uds server: `", uds_path);
  uds_server_running.set_value(true);

  while (!is_stopping_) photon::thread_usleep(100 * 1000);
}

std::string OssFs::warmup(std::string_view warm_path) {
  return async_task_manager_->add_task(
      std::make_shared<WarmupTask>(warm_path, this));
}

std::string OssFs::dump_status() {
  return async_task_manager_->dump_task_status();
}

}  // namespace OssFileSystem

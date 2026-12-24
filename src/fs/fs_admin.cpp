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
#include "common/mount_record_store.h"
#include "common/mount_tracer.h"
#include "common/mountpoint_qos.h"
#include "common/multi_mount_control_plane.h"
#include "common/op_amplification.h"
#include "common/op_hang_monitor.h"
#include "common/pool_monitor.h"
#include "common/posix_lock_manager.h"
#include "common/request_cpu_scope.h"
#include "common/staging_fs_guard.h"
#include "common/utils.h"
#include "fs.h"
#include "fs/node_table_budget.h"
#include "fs/premount_guard.h"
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
    return "{\"commands\":[\"stats\",\"set-metrics\",\"set-log-level\",\"warmup\",\"dump-status\","
           "\"nodetable-exact\",\"debug-nodetable\",\"cd-mem-stats\","
           "\"cd-mem-purge\",\"cd-mem-prof\",\"cd-qos\",\"cd-flags\","
           "\"cd-accesslog\",\"cd-inflight\",\"cd-failpoint\",\"lock-list\","
           "\"lock-clear\",\"mountpoint\",\"debug-bundle\"]}";
  } else if (action == "set-log-level") {
    std::string lvl = trim(param);
    if (lvl.empty()) {
      return "{\"ok\":true,\"level\":\"" +
             std::string(get_ossfs_log_level_name()) + "\"}";
    }
    const char *prev = get_ossfs_log_level_name();
    if (!set_ossfs_log_level(lvl)) {
      return "{\"ok\":false,\"error\":\"usage: set-log-level <debug|info|warn|error|fatal>\"}";
    }
    return "{\"ok\":true,\"previous\":\"" + std::string(prev) +
           "\",\"level\":\"" + std::string(get_ossfs_log_level_name()) + "\"}";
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
  } else if (action == "debug-nodetable") {
    unsigned long long start_ino = 0;
    unsigned long long limit = 128;
    std::string p(param);
    (void)std::sscanf(p.c_str(), "%llu %llu", &start_ino, &limit);
    return inspect_nodetable_paginated(static_cast<uint64_t>(start_ino),
                                       static_cast<size_t>(limit));
  } else if (action == "cd-mem-stats") {
    return JemallocHelper::format_stats_json();
  } else if (action == "cd-mem-purge") {
    // P36-2: Support independent `decay` mode (`cd-mem-purge decay|purge|all`)
    // in addition to default decay+purge reclaim.
    std::string mode_str = trim(param);
    auto rmode = JemallocHelper::ReclaimMode::kDecayAndPurge;
    const char *mode_label = "all";
    if (mode_str == "decay") {
      rmode = JemallocHelper::ReclaimMode::kDecay;
      mode_label = "decay";
    } else if (mode_str == "purge") {
      rmode = JemallocHelper::ReclaimMode::kPurge;
      mode_label = "purge";
    } else if (!mode_str.empty() && mode_str != "all") {
      return "{\"error\":\"usage: cd-mem-purge [decay|purge|all]\"}";
    }
    auto before_jm = JemallocHelper::read_stats();
    auto res = JemallocHelper::reclaim(rmode);
    auto after_jm = JemallocHelper::read_stats();
    const uint64_t reclaimed =
        (before_jm.resident_bytes > after_jm.resident_bytes)
            ? (before_jm.resident_bytes - after_jm.resident_bytes)
            : 0ULL;
    std::ostringstream oss;
    oss << "{\"ok\":true,\"mode\":\"" << mode_label << "\",\"busy_skipped\":"
        << (res.busy_skipped ? "true" : "false")
        << ",\"used_jemalloc\":" << (res.used_jemalloc ? "true" : "false")
        << ",\"decay_ok\":" << (res.decay_ok ? "true" : "false")
        << ",\"purge_ok\":" << (res.purge_ok ? "true" : "false")
        << ",\"malloc_trim_ret\":" << res.malloc_trim_ret
        << ",\"duration_us\":" << res.duration_us
        << ",\"before\":{\"allocated_bytes\":" << before_jm.allocated_bytes
        << ",\"resident_bytes\":" << before_jm.resident_bytes << "}"
        << ",\"after\":{\"allocated_bytes\":" << after_jm.allocated_bytes
        << ",\"resident_bytes\":" << after_jm.resident_bytes << "}"
        << ",\"reclaimed_resident_bytes\":" << reclaimed
        << ",\"stats\":" << JemallocHelper::format_stats_json() << "}";
    return oss.str();
  } else if (action == "cd-qos") {
    std::string p = trim(param);
    if (p.empty() || p == "status") {
      std::string vrings_json = "[]";
      {
        std::shared_lock<std::shared_mutex> tlk(fuse_transport_mu_);
        if (fuse_transport_) {
          vrings_json = fuse_transport_->format_vring_diagnostics_json();
        }
      }
      std::string qos_json =
          MountpointQosController::global().format_status_json();
      if (!qos_json.empty() && qos_json.back() == '}') {
        qos_json.pop_back();
        qos_json += ",\"vrings\":" + vrings_json + "}";
      }
      return qos_json;
    } else if (p == "reset") {
      MountpointQosController::global().reset_all();
      return "{\"ok\":true,\"qos\":" +
             MountpointQosController::global().format_status_json() + "}";
    } else if (p.rfind("set ", 0) == 0) {
      std::string err;
      bool ok = MountpointQosController::global().apply_spec(p.substr(4), &err);
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"error\":\"" + MultiMountControlPlane::escape_json_bounded(err) +
             "\",\"qos\":" +
             MountpointQosController::global().format_status_json() + "}";
    }
    return "{\"error\":\"usage: cd-qos <status|reset|set key=val ...>\"}";
  } else if (action == "cd-flags") {
    auto parse_strict_i64 = [](const std::string &s, int64_t *out) -> bool {
      if (s.empty()) return false;
      errno = 0;
      char *end = nullptr;
      long long v = std::strtoll(s.c_str(), &end, 10);
      if (errno != 0 || end == s.c_str() || *end != '\0') return false;
      *out = static_cast<int64_t>(v);
      return true;
    };
    auto toks = split_ws(trim(param));
    if (toks.empty() || toks[0] == "list") {
      return LiveConfigRegistry::global().format_list_json();
    } else if (toks[0] == "get" && toks.size() >= 3 && toks[1] == "--prefix") {
      return LiveConfigRegistry::global().format_prefix_json(toks[2]);
    } else if (toks[0] == "get" && toks.size() >= 2) {
      int64_t val = 0;
      if (LiveConfigRegistry::global().get(toks[1], &val)) {
        return "{\"ok\":true,\"name\":\"" +
               MultiMountControlPlane::escape_json_bounded(toks[1]) +
               "\",\"value\":" + std::to_string(val) + "}";
      }
      return "{\"ok\":false,\"error\":\"unknown flag\"}";
    } else if (toks[0] == "set" && toks.size() >= 3) {
      int64_t val = 0;
      if (!parse_strict_i64(toks[2], &val)) {
        return "{\"ok\":false,\"error\":\"invalid integer value\"}";
      }
      std::string err;
      bool ok = LiveConfigRegistry::global().set(toks[1], val, &err);
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"error\":\"" + MultiMountControlPlane::escape_json_bounded(err) +
             "\"}";
    }
    return "{\"error\":\"usage: cd-flags <list|get name|set name val>\"}";
  } else if (action == "cd-accesslog") {
    auto parse_strict_u64 = [](const std::string &s, uint64_t *out) -> bool {
      if (s.empty() || s[0] == '-') return false;
      errno = 0;
      char *end = nullptr;
      unsigned long long v = std::strtoull(s.c_str(), &end, 10);
      if (errno != 0 || end == s.c_str() || *end != '\0') return false;
      *out = static_cast<uint64_t>(v);
      return true;
    };
    auto is_safe_accesslog_path = [](const std::string &p) -> bool {
      if (p.empty() || p[0] != '/' || p.size() > 1024) return false;
      for (unsigned char c : p) {
        if (c < 0x20 || c == 0x7f) return false;
      }
      if (p == "/.." || p.find("/../") != std::string::npos ||
          (p.size() >= 3 && p.compare(p.size() - 3, 3, "/..") == 0)) {
        return false;
      }
      if (p.rfind("/etc/", 0) == 0 || p.rfind("/proc/", 0) == 0 ||
          p.rfind("/sys/", 0) == 0 || p.rfind("/dev/", 0) == 0) {
        return false;
      }
      return true;
    };
    auto toks = split_ws(trim(param));
    if (toks.empty() || toks[0] == "status") {
      return FuseAccessLog::global().format_status_json();
    } else if (toks[0] == "enable" || toks[0] == "on") {
      uint64_t sec = 60;
      if (toks.size() >= 2 && !parse_strict_u64(toks[1], &sec)) {
        return "{\"ok\":false,\"error\":\"invalid seconds value\"}";
      }
      FuseAccessLog::global().enable_for_seconds(sec);
      return FuseAccessLog::global().format_status_json();
    } else if (toks[0] == "disable" || toks[0] == "off") {
      FuseAccessLog::global().disable();
      return FuseAccessLog::global().format_status_json();
    } else if (toks[0] == "clear") {
      FuseAccessLog::global().clear();
      return "{\"ok\":true}";
    } else if (toks[0] == "dump") {
      uint64_t n = 128;
      if (toks.size() >= 2 && !parse_strict_u64(toks[1], &n)) {
        return "{\"ok\":false,\"error\":\"invalid count\"}";
      }
      return FuseAccessLog::global().format_dump_json(static_cast<size_t>(n));
    } else if (toks[0] == "jsonl") {
      uint64_t n = 256;
      if (toks.size() >= 2 && !parse_strict_u64(toks[1], &n)) {
        return "{\"ok\":false,\"error\":\"invalid count\"}";
      }
      return FuseAccessLog::global().format_jsonl_v2(static_cast<size_t>(n));
    } else if (toks[0] == "file" && toks.size() >= 2) {
      if (toks[1] == "off" || toks[1] == "disable") {
        FuseAccessLog::global().disable_async_file_sink();
        return FuseAccessLog::global().format_status_json();
      }
      if (!is_safe_accesslog_path(toks[1])) {
        return "{\"ok\":false,\"error\":\"invalid accesslog file path\"}";
      }
      uint64_t max_q = FuseAccessLog::kDefaultAsyncQueueBytes;
      if (toks.size() >= 3 && !parse_strict_u64(toks[2], &max_q)) {
        return "{\"ok\":false,\"error\":\"invalid max_queue_bytes\"}";
      }
      bool ok = FuseAccessLog::global().enable_async_file_sink(
          toks[1], static_cast<size_t>(max_q));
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
      } else if (toks[2] == "delay" || toks[2] == "delay_ms") {
        act = FailpointRegistry::Action::kDelayMs;
      } else if (toks[2] == "abort") {
        act = FailpointRegistry::Action::kAbort;
      } else {
        return "{\"ok\":false,\"error\":\"invalid action (errno|delay|delay_ms|abort)\"}";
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
    auto parse_u64 = [](const std::string &s, uint64_t *out) -> bool {
      if (s.empty() || s[0] == '-') return false;
      errno = 0;
      char *end = nullptr;
      unsigned long long v = std::strtoull(s.c_str(), &end, 10);
      if (errno != 0 || end == s.c_str() || *end != '\0') return false;
      *out = static_cast<uint64_t>(v);
      return true;
    };
    auto toks = split_ws(trim(param));
    if (toks.size() == 1 && toks[0] == "--force") {
      PosixLockManager::global().clear();
      return "{\"ok\":true,\"cleared_all\":true}";
    }
    if (toks.size() >= 2) {
      uint64_t ino = 0;
      uint64_t owner = 0;
      if (!parse_u64(toks[0], &ino) || !parse_u64(toks[1], &owner)) {
        return "{\"ok\":false,\"error\":\"invalid ino or owner\"}";
      }
      size_t n1 = PosixLockManager::global().release_owner(ino, owner);
      size_t n2 = PosixLockManager::global().release_flock_owner(ino, owner);
      return "{\"ok\":true,\"cleared\":" + std::to_string(n1 + n2) + "}";
    }
    return "{\"ok\":false,\"error\":\"usage: lock-clear <ino> <owner> | lock-clear --force\"}";
  } else if (action == "mountpoint") {
    auto toks = split_ws(trim(param));
    if (toks.empty() || toks[0] == "status") {
      return MultiMountControlPlane::global().format_status_json();
    } else if (toks[0] == "preflush" && toks.size() >= 2) {
      uint64_t budget_ms = 5000;
      if (toks.size() >= 3) {
        errno = 0;
        char *end = nullptr;
        unsigned long long v = std::strtoull(toks[2].c_str(), &end, 10);
        if (errno != 0 || end == toks[2].c_str() || *end != '\0' || v == 0) {
          return "{\"ok\":false,\"error\":\"invalid budget_ms\"}";
        }
        budget_ms = static_cast<uint64_t>(v);
      }
      auto pf = MultiMountControlPlane::global().preflush_mountpoint(
          toks[1], budget_ms);
      std::ostringstream oss;
      oss << "{\"ok\":"
          << ((pf.status == MultiMountControlPlane::PreflushStatus::kClean ||
               pf.status == MultiMountControlPlane::PreflushStatus::kPending)
                  ? "true"
                  : "false")
          << ",\"status\":\""
          << MultiMountControlPlane::preflush_status_name(pf.status)
          << "\",\"slot_id\":\""
          << MultiMountControlPlane::escape_json_bounded(pf.slot_id)
          << "\",\"mountpoint\":\""
          << MultiMountControlPlane::escape_json_bounded(pf.mountpoint)
          << "\",\"flushed_files\":" << pf.flushed_files
          << ",\"remaining_dirty\":" << pf.remaining_dirty
          << ",\"elapsed_ms\":" << pf.elapsed_ms << "}";
      return oss.str();
    } else if (toks[0] == "update_opt" && toks.size() >= 3) {
      std::map<std::string, std::string> updates;
      for (size_t i = 2; i < toks.size(); ++i) {
        size_t eq = toks[i].find('=');
        if (eq == std::string::npos || eq == 0) continue;
        updates[toks[i].substr(0, eq)] = toks[i].substr(eq + 1);
      }
      bool ok = MultiMountControlPlane::global().update_mount_options(toks[1],
                                                                      updates);
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"slot_id\":\"" +
             MultiMountControlPlane::escape_json_bounded(toks[1]) + "\"}";
    }
    return "{\"error\":\"usage: mountpoint <status|preflush <slot_or_path> [budget_ms]|update_opt <slot_id> k=v ...>\"}";
  } else if (action == "debug-bundle") {
    auto nb = NodeTableBudget::global().snapshot();
    auto dm = DiskMonitor::global().snapshot();
    auto lk = PosixLockManager::global().stats();
    auto ph = PoolHealthMonitor::global().snapshot(5000);
    auto rd_amp = WindowedOpAmplificationRecorder::global().snapshot(
        AmplifiedOpKind::kReaddir);
    auto rn_amp = WindowedOpAmplificationRecorder::global().snapshot(
        AmplifiedOpKind::kRename);
    auto cpu_r = RequestCpuTracker::global().stats(CpuOpCategory::kRead);
    auto cpu_w = RequestCpuTracker::global().stats(CpuOpCategory::kWrite);
    auto cpu_m = RequestCpuTracker::global().stats(CpuOpCategory::kMeta);
    auto cpu_a = RequestCpuTracker::global().stats(CpuOpCategory::kAdmin);
    std::string vrings_json = "[]";
    {
      std::shared_lock<std::shared_mutex> tlk(fuse_transport_mu_);
      if (fuse_transport_) {
        vrings_json = fuse_transport_->format_vring_diagnostics_json();
      }
    }
    std::ostringstream oss;
    oss << "{\"mount_tracer\":" << MountTracer::global().format_json()
        << ",\"memory\":" << JemallocHelper::format_stats_json()
        << ",\"qos\":" << MountpointQosController::global().format_status_json()
        << ",\"vrings\":" << vrings_json
        << ",\"accesslog\":" << FuseAccessLog::global().format_status_json()
        << ",\"control_plane\":"
        << MultiMountControlPlane::global().format_status_json()
        << ",\"pool_health\":{\"lanes\":" << ph.lanes
        << ",\"stalled_lanes\":" << ph.stalled_lanes
        << ",\"pending_diff\":" << ph.pending_accounting_diff
        << ",\"stalled_lane_indices\":[";
    for (size_t i = 0; i < ph.stalled_lane_indices.size(); ++i) {
      if (i > 0) oss << ',';
      oss << ph.stalled_lane_indices[i];
    }
    oss << "]}"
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
             ",\"error\":\"" + JemallocHelper::escape_json_bounded(err) +
             "\",\"status\":" + JemallocHelper::format_prof_status_json() + "}";
    } else if (p == "stop" || p == "off") {
      bool ok = JemallocHelper::set_prof_active(false, &err);
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"error\":\"" + JemallocHelper::escape_json_bounded(err) +
             "\",\"status\":" + JemallocHelper::format_prof_status_json() + "}";
    } else if (p.rfind("dump", 0) == 0) {
      std::string path = (p.size() > 5) ? p.substr(5) : std::string();
      std::string actual;
      bool ok = JemallocHelper::dump_heap_profile(path, &actual, &err);
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"path\":\"" + JemallocHelper::escape_json_bounded(actual) +
             "\",\"error\":\"" + JemallocHelper::escape_json_bounded(err) +
             "\",\"status\":" + JemallocHelper::format_prof_status_json() + "}";
    }
    return "{\"error\":\"usage: cd-mem-prof <status|start|stop|dump [path]>\"}";
  } else if (action == "cd-premount") {
    // P43-5 + P47-4: Wire PreMountGuardFs + MultiMountControlPlane warm-pool
    // premount with multi-segment placeholder directory support.
    std::istringstream iss{std::string(param)};
    std::string slot_id, mp, placeholder;
    int raw_fd = -1;
    iss >> slot_id >> mp >> placeholder;
    if (slot_id.empty() || mp.empty()) {
      return "{\"error\":\"usage: cd-premount <slot_id> <mountpoint> [placeholder_dir]\"}";
    }
    bool added = MultiMountControlPlane::global().premount_raw_fuse(
        slot_id, mp, raw_fd, FuseTransportKind::kNativeFuse);
    (void)premount_guard().enable_guard();
    uint64_t wire_ino = 0;
    int prc = 0;
    if (!placeholder.empty()) {
      std::vector<std::string> segs;
      size_t pos = 0;
      while (pos < placeholder.size()) {
        size_t slash = placeholder.find('/', pos);
        std::string seg = (slash == std::string::npos)
                              ? placeholder.substr(pos)
                              : placeholder.substr(pos, slash - pos);
        if (!seg.empty()) {
          if (seg == "." || seg == "..") {
            prc = -EINVAL;
            segs.clear();
            break;
          }
          segs.push_back(std::move(seg));
        }
        if (slash == std::string::npos) break;
        pos = slash + 1;
      }
      if (prc == 0 && segs.empty()) {
        prc = -EINVAL;
      } else if (prc == 0) {
        uint64_t cur_parent = PreMountGuardFs::kRootNodeId;
        for (size_t i = 0; i < segs.size(); ++i) {
          uint64_t next_ino = 0;
          int mr = premount_guard().mkdir_placeholder(cur_parent, segs[i], 0755,
                                                     &next_ino);
          if (mr == 0 || (mr == -EEXIST && next_ino != 0)) {
            cur_parent = next_ino;
            wire_ino = next_ino;
            if (i + 1 == segs.size()) {
              prc = mr;
            }
          } else {
            prc = mr;
            wire_ino = 0;
            break;
          }
        }
      }
    }
    return std::string("{\"ok\":") + (added ? "true" : "false") +
           ",\"slot_id\":\"" + MultiMountControlPlane::escape_json_bounded(slot_id) +
           "\",\"placeholder_rc\":" + std::to_string(prc) +
           ",\"wire_ino\":" + std::to_string(wire_ino) + "}";
  } else if (action == "cd-switch-backend") {
    // P43-5 + P47-4: Two-phase PreMountGuardFs freeze -> multi-segment
    // backend path resolution (with zero lookup_cnt leaks) -> activate_backend.
    std::istringstream iss{std::string(param)};
    std::string slot_id, backend, bucket;
    iss >> slot_id >> backend >> bucket;
    if (slot_id.empty() || backend.empty()) {
      return "{\"error\":\"usage: cd-switch-backend <slot_id> <backend> [bucket]\"}";
    }
    MultiMountControlPlane::MountSpec spec;
    spec.mount_id = slot_id;
    spec.backend = backend;
    spec.bucket = bucket;
    std::string err;
    int rc = MultiMountControlPlane::global().switch_backend(
        slot_id, spec,
        [this](const std::string &, int, const MultiMountControlPlane::MountSpec &,
               std::string *bind_err) -> int {
          if (premount_guard().phase() == PreMountGuardFs::Phase::kGuardActive) {
            int fr = premount_guard().begin_freeze();
            if (fr != 0) {
              if (bind_err) *bind_err = "premount freeze failed";
              return fr;
            }
            std::vector<uint64_t> pinned_targets;
            int ar = premount_guard().activate_backend(
                [this, &pinned_targets](const std::string &rel,
                                        uint64_t *bino) -> int {
                  std::vector<std::string> segs;
                  size_t pos = 0;
                  while (pos < rel.size()) {
                    size_t slash = rel.find('/', pos);
                    std::string seg = (slash == std::string::npos)
                                          ? rel.substr(pos)
                                          : rel.substr(pos, slash - pos);
                    if (!seg.empty()) {
                      if (seg == "." || seg == "..") return -EINVAL;
                      segs.push_back(std::move(seg));
                    }
                    if (slash == std::string::npos) break;
                    pos = slash + 1;
                  }
                  if (segs.empty()) return -EINVAL;

                  uint64_t cur = kMountPointNodeId;
                  for (const auto &seg : segs) {
                    uint64_t next = 0;
                    struct stat st {};
                    int lr = lookup(cur, seg, &next, &st);
                    // Release every intermediate lookup_cnt reference immediately
                    // whether the next hop succeeded or failed.
                    if (cur != kMountPointNodeId) {
                      (void)forget(cur, 1);
                    }
                    if (lr != 0) return lr;
                    cur = next;
                  }
                  if (cur != kMountPointNodeId) {
                    pinned_targets.push_back(cur);
                  }
                  if (bino) *bino = cur;
                  return 0;
                });
            if (ar != 0) {
              for (uint64_t nid : pinned_targets) {
                (void)forget(nid, 1);
              }
              premount_guard().rollback_freeze();
              if (bind_err) *bind_err = "premount activate_backend failed";
              return ar;
            }
          }
          return 0;
        },
        &err);
    return std::string("{\"ok\":") + (rc == 0 ? "true" : "false") +
           ",\"rc\":" + std::to_string(rc) + ",\"mapped_proxy_inodes\":" +
           std::to_string(premount_guard().node_id_proxy().mapped_entries()) +
           ",\"error\":\"" + MultiMountControlPlane::escape_json_bounded(err) +
           "\"}";
  } else if (action == "cd-recover-mounts") {
    // P43-5: Recover persisted mount specs newest-first via MultiMountControlPlane.
    const std::string rec_dir =
        options_.temp_dir.empty()
            ? MountRecordStore::default_mount_records_dir()
            : (options_.temp_dir + "/mounts");
    MountRecordStore rstore(rec_dir);
    std::vector<MultiMountControlPlane::MountSpec> specs;
    for (const auto &r : rstore.list_all()) {
      MultiMountControlPlane::MountSpec sp;
      sp.mount_id = r.mount_id;
      sp.mountpoint = r.mountpoint;
      sp.backend = r.backend;
      sp.bucket = r.bucket;
      sp.created_at_ns = r.started_at_sec * 1000000000ULL;
      specs.push_back(std::move(sp));
    }
    auto sum = MultiMountControlPlane::global().recover_mountpoints(
        std::move(specs), nullptr);
    return "{\"attempted\":" + std::to_string(sum.order_attempted.size()) +
           ",\"recovered\":" + std::to_string(sum.recovered_now.size()) +
           ",\"background\":" + std::to_string(sum.scheduled_background.size()) +
           "}";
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

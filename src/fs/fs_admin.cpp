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
#include "common/build_version.h"
#include "common/compute_offload.h"
#include "common/coverage_observation.h"
#include "common/failpoint.h"
#include "common/fault_injector.h"
#include "common/jemalloc_helper.h"
#include "common/live_config.h"
#include "common/mount_manager.h"
#include "common/ops_self_heal.h"
#include "common/sharded_doubly_buffered_data.h"
#include "common/shm_metrics_aggregator.h"
#include "oss/clouddrive/cd_cache_bypass.h"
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
#include "metric/metrics_server.h"
#include "options.h"

#include <mutex>
#include <sstream>
#include <vector>

namespace OssFileSystem {

namespace {

ShardedDoublyBufferedData<std::string> &daemon_heartbeat_store() {
  static ShardedDoublyBufferedData<std::string> store;
  return store;
}

}  // namespace

// P74 (G71-P1-28): Shared lock-free heartbeat JSON store written by host
// watchdogs and queried over daemon UDS (`heartbeat` / `cd-heartbeat`).
void set_daemon_heartbeat_json(std::string json) {
  daemon_heartbeat_store().modify(
      [&json](std::string &slot) { slot = std::move(json); });
}

std::string get_daemon_heartbeat_json() {
  auto hb = daemon_heartbeat_store().read();
  return *hb;
}

// P74 (G71-P0-32): Unconditional startup-only read-only flag denylist so
// immutable mount identity, credential, transport, and SSE flags can never be
// mutated via `cd-flags set ... [--force]`.
void register_startup_readonly_live_config_denylist() {
  static std::once_flag once;
  std::call_once(once, []() {
    auto &reg = LiveConfigRegistry::global();
    static const char *const kReadonlyFlags[] = {
        "oss_bucket",
        "oss_endpoint",
        "oss_bucket_prefix",
        "oss_region",
        "oss_access_key_id",
        "oss_access_key_secret",
        "ram_role",
        "credential_process",
        "cloud_drive_config",
        "temp_dir",
        "disk_data_cache_dir",
        "disk_data_cache_size",
        "node_table_mmap_dir",
        "node_table_mmap_path",
        "vhost_user_socket",
        "vhost_user_tag",
        "vhost_user_queues",
        "vduse_name",
        "vduse_dev",
        "vduse_tag",
        "vduse_queues",
        "s3_sse_mode",
        "s3_sse_kms_key_id",
        "s3_sse_c_key",
        "s3_sse_c_key_file",
        "s3_sse_c_key_md5",
        "ro",
        "allow_other",
        "allow_root",
        "default_permissions",
        "uid",
        "gid",
        "log_dir",
        "upgrade_socket",
        "upgrade_archive_dir",
        "fuse_device_fd",
        "quota_config",
    };
    for (const char *name : kReadonlyFlags) {
      reg.register_readonly_denylist(name);
    }
  });
}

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
    return "{\"commands\":[\"stats\",\"metrics\",\"heartbeat\",\"cd-heartbeat\",\"set-metrics\",\"set-log-level\",\"warmup\",\"dump-status\","
           "\"nodetable-exact\",\"debug-nodetable\",\"cd-mem-stats\","
           "\"cd-mem-purge\",\"cd-mem-prof\",\"cd-qos\",\"cd-flags\","
           "\"cd-accesslog\",\"cd-inflight\",\"cd-failpoint\",\"lock-list\","
           "\"lock-clear\",\"mountpoint\",\"debug-bundle\","
           "\"tiered-cache\",\"tiered-cache-chain\",\"tiered-cache-roots\","
           "\"shm-status\",\"shm-allocator\",\"shm-subsets\","
           "\"shm-resize\",\"shm-rebalance\",\"shm-touch\","
           "\"ssd-status\",\"ssd-scrub\",\"ssd-scope-quota\",\"host-metrics\"]}";
  } else if (action == "metrics") {
    return Metric::format_prometheus_metrics_cached();
  } else if (action == "heartbeat" || action == "cd-heartbeat") {
    std::string hb = get_daemon_heartbeat_json();
    if (hb.empty()) {
      HeartBeat::Payload p;
      char host_buf[256] = {};
      if (::gethostname(host_buf, sizeof(host_buf) - 1) == 0 && host_buf[0]) {
        p.hostname = host_buf;
      } else {
        p.hostname = "localhost";
      }
      p.version = ossfs2_version_id() ? ossfs2_version_id() : "unknown";
      p.pid = static_cast<int64_t>(::getpid());
      p.active_mounts = MountInstanceManager::global().active_mount_count();
      hb = HeartBeat::format_redacted_json(p);
    }
    return hb;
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
    long long interval =
        param.empty() ? 0 : std::atoll(std::string(param).c_str());
    return Metric::get_metrics_string(
        interval > 0 ? static_cast<size_t>(interval) : static_cast<size_t>(0));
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
    } else if (p == "reset-to-base" || p.rfind("reset-to-base ", 0) == 0) {
      std::string mid =
          (p.size() > 14) ? trim(p.substr(14)) : std::string();
      if (!mid.empty()) {
        auto ctrl = MountpointQosController::for_mount(mid);
        ctrl->reset_to_base();
        return "{\"ok\":true,\"mount_id\":\"" +
               MultiMountControlPlane::escape_json_bounded(mid) +
               "\",\"qos\":" + ctrl->format_status_json() + "}";
      }
      MountpointQosController::global().reset_to_base();
      return "{\"ok\":true,\"qos\":" +
             MountpointQosController::global().format_status_json() + "}";
    } else if (p.rfind("mount ", 0) == 0) {
      std::string rest = trim(p.substr(6));
      auto sp = rest.find(' ');
      std::string mid = (sp == std::string::npos) ? rest : rest.substr(0, sp);
      std::string subcmd =
          (sp == std::string::npos) ? "status" : trim(rest.substr(sp + 1));
      auto ctrl = MountpointQosController::for_mount(mid);
      if (subcmd == "reset-to-base") {
        ctrl->reset_to_base();
        return "{\"ok\":true,\"mount_id\":\"" +
               MultiMountControlPlane::escape_json_bounded(mid) +
               "\",\"qos\":" + ctrl->format_status_json() + "}";
      } else if (subcmd == "reset") {
        ctrl->reset_all();
        return "{\"ok\":true,\"mount_id\":\"" +
               MultiMountControlPlane::escape_json_bounded(mid) +
               "\",\"qos\":" + ctrl->format_status_json() + "}";
      } else if (subcmd.rfind("set ", 0) == 0) {
        std::string err;
        bool ok = ctrl->apply_spec(subcmd.substr(4), &err);
        return std::string("{\"ok\":") + (ok ? "true" : "false") +
               ",\"mount_id\":\"" +
               MultiMountControlPlane::escape_json_bounded(mid) +
               "\",\"error\":\"" +
               MultiMountControlPlane::escape_json_bounded(err) +
               "\",\"qos\":" + ctrl->format_status_json() + "}";
      }
      return "{\"mount_id\":\"" +
             MultiMountControlPlane::escape_json_bounded(mid) +
             "\",\"qos\":" + ctrl->format_status_json() + "}";
    } else if (p.rfind("set ", 0) == 0) {
      std::string err;
      bool ok = MountpointQosController::global().apply_spec(p.substr(4), &err);
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"error\":\"" + MultiMountControlPlane::escape_json_bounded(err) +
             "\",\"qos\":" +
             MountpointQosController::global().format_status_json() + "}";
    }
    return "{\"error\":\"usage: cd-qos <status|reset|reset-to-base [mount_id]|set key=val ...|mount <id> <status|reset|reset-to-base|set ...>>\"}";
  } else if (action == "cd-bypass-cache") {
    // P55 (P2-03): Runtime UDS cache bypass control with optional TTL expiry.
    auto toks = split_ws(trim(param));
    auto &cb = clouddrive::SlidingCacheBypass::global_control();
    if (toks.empty() || toks[0] == "status") {
      return "{\"ok\":true,\"state\":\"" +
             std::string(clouddrive::SlidingCacheBypass::state_name(
                 cb.effective_state())) +
             "\",\"override_active\":" +
             std::string(cb.is_override_active() ? "true" : "false") +
             ",\"skips\":" + std::to_string(cb.skips()) + "}";
    }
    if (toks[0] == "clear") {
      cb.clear_override();
      return "{\"ok\":true,\"override_active\":false}";
    }
    if (toks[0] == "set" && toks.size() >= 2) {
      clouddrive::SlidingCacheBypass::State mode;
      if (toks[1] == "none") {
        mode = clouddrive::SlidingCacheBypass::State::kNone;
      } else if (toks[1] == "partial") {
        mode = clouddrive::SlidingCacheBypass::State::kPartial;
      } else if (toks[1] == "all") {
        mode = clouddrive::SlidingCacheBypass::State::kAll;
      } else {
        return "{\"ok\":false,\"error\":\"invalid mode (none|partial|all)\"}";
      }
      uint64_t keep_sec = 0;
      if (toks.size() >= 3) {
        errno = 0;
        char *ep = nullptr;
        unsigned long long v = std::strtoull(toks[2].c_str(), &ep, 10);
        if (errno != 0 || ep != toks[2].c_str() + toks[2].size()) {
          return "{\"ok\":false,\"error\":\"invalid keep_sec\"}";
        }
        keep_sec = static_cast<uint64_t>(v);
      }
      cb.force_override(mode, keep_sec);
      return "{\"ok\":true,\"state\":\"" +
             std::string(clouddrive::SlidingCacheBypass::state_name(mode)) +
             "\",\"keep_sec\":" + std::to_string(keep_sec) + "}";
    }
    return "{\"ok\":false,\"error\":\"usage: cd-bypass-cache <status|clear|set none|partial|all [keep_sec]>\"}";
  } else if (action == "cd-flags") {
    register_startup_readonly_live_config_denylist();
    auto toks = split_ws(trim(param));
    if (toks.empty() || toks[0] == "list") {
      return LiveConfigRegistry::global().format_list_json();
    } else if (toks[0] == "get" && toks.size() >= 3 && toks[1] == "--prefix") {
      return LiveConfigRegistry::global().format_prefix_json(toks[2]);
    } else if (toks[0] == "get" && toks.size() >= 2) {
      std::string val_str;
      LiveConfigRegistry::ValueType vtype = LiveConfigRegistry::ValueType::kInt64;
      bool is_def = false;
      if (LiveConfigRegistry::global().get_as_string(toks[1], &val_str, &vtype,
                                                     &is_def)) {
        if (vtype == LiveConfigRegistry::ValueType::kInt64) {
          return "{\"ok\":true,\"name\":\"" +
                 MultiMountControlPlane::escape_json_bounded(toks[1]) +
                 "\",\"type\":\"int64\",\"value\":" + val_str +
                 ",\"is_default\":" + (is_def ? "true" : "false") + "}";
        }
        return "{\"ok\":true,\"name\":\"" +
               MultiMountControlPlane::escape_json_bounded(toks[1]) +
               "\",\"type\":\"" + LiveConfigRegistry::type_name(vtype) +
               "\",\"value\":\"" +
               MultiMountControlPlane::escape_json_bounded(val_str) +
               "\",\"is_default\":" + (is_def ? "true" : "false") + "}";
      }
      return "{\"ok\":false,\"error\":\"unknown flag\"}";
    } else if (toks[0] == "set" && toks.size() >= 3) {
      bool force = false;
      std::string fname = toks[1];
      std::string fval = toks[2];
      for (size_t i = 3; i < toks.size(); ++i) {
        if (toks[i] == "--force") force = true;
      }
      std::string err;
      bool ok =
          LiveConfigRegistry::global().set_from_string(fname, fval, &err, force);
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"error\":\"" + MultiMountControlPlane::escape_json_bounded(err) +
             "\"}";
    }
    return "{\"error\":\"usage: cd-flags <list|get name|set name val [--force]>\"}";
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
      std::string persist_path;
      for (size_t i = 2; i < toks.size(); ++i) {
        if (toks[i] == "--persist" && i + 1 < toks.size()) {
          persist_path = toks[++i];
          continue;
        }
        if (toks[i].rfind("--persist=", 0) == 0) {
          persist_path = toks[i].substr(10);
          continue;
        }
        size_t eq = toks[i].find('=');
        if (eq == std::string::npos || eq == 0) continue;
        updates[toks[i].substr(0, eq)] = toks[i].substr(eq + 1);
      }
      bool ok = MultiMountControlPlane::global().update_mount_options(toks[1],
                                                                      updates);
      bool persisted = false;
      if (ok && !persist_path.empty()) {
        // P55 (P2-05): Persist dynamic option updates atomically so hot
        // upgrades/restarts do not silently revert them.
        MultiMountControlPlane::SlotInfo st;
        if (MultiMountControlPlane::global().get_slot(toks[1], &st)) {
          std::string tag = PrefixMountOptionsCodec::encode(st.spec.options);
          persisted = PrefixMountOptionsCodec::persist_to_file(persist_path, tag);
          // P68 (G63-P1-29): Also encode non-secret compressed v2 audit tag
          // (`2.<12hex>.<b64url>`) and persist onto remote prefix marker best-effort.
          std::string v2_tag = PrefixMountOptionsCodec::encode_v2_compressed(
              st.spec.options, /*has_dir_attr_metadata=*/true);
          if (!v2_tag.empty() && is_cloud_drive_mode() && !options_.readonly) {
            (void)PERFORM_BACKGROUND_OBJ_REQUEST(
                this, set_xattr, "/", "user.ossfs2.prefix_opts", v2_tag.data(),
                v2_tag.size(), 0);
          }
        }
      }
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"persisted\":" + (persisted ? "true" : "false") +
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
        [this](const std::string &slot_id_cb, int,
               const MultiMountControlPlane::MountSpec &target_spec,
               std::string *bind_err) -> int {
          // P61 (N-P0-20): Validate target backend/bucket spec before switching.
          if (target_spec.backend.empty()) {
            if (bind_err) *bind_err = "empty target backend";
            return -EINVAL;
          }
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
            // P65 (G63-P0-26): ONLY release temporary lookup pins on failure!
            // On success, the backend inode MUST stay pinned in the inode table
            // so the bound wire->backend proxy mapping remains valid!
            if (ar != 0) {
              for (uint64_t nid : pinned_targets) {
                (void)forget(nid, 1);
              }
              premount_guard().rollback_freeze();
              if (bind_err) *bind_err = "premount activate_backend failed";
              return ar;
            }
            // P61 (N-P0-20): Persist premount proxy + placeholder tree state so
            // it survives live restart/upgrade.
            if (!options_.temp_dir.empty()) {
              std::string pstate = options_.temp_dir + "/premount_proxy_" +
                                   slot_id_cb + ".state";
              (void)premount_guard().save_state_to_file(pstate);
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
  } else if (action == "tiered-cache" || action == "tiered-cache-chain" ||
             action == "tiered-cache-roots" ||
             action == "tiered-cache-hotspots" || action == "shm-status" ||
             action == "shm-allocator" || action == "shm-subsets" ||
             action == "shm-resize" || action == "shm-rebalance" ||
             action == "shm-touch" || action == "ssd-status" ||
             action == "ssd-scrub" || action == "ssd-scope-quota" ||
             action == "cd-tiered-cache" || action == "cd-tiered-cache-chain" ||
             action == "cd-tiered-cache-roots" ||
             action == "cd-tiered-cache-hotspots" ||
             action == "cd-shm-status" ||
             action == "cd-shm-allocator" || action == "cd-shm-subsets" ||
             action == "cd-shm-resize" || action == "cd-shm-rebalance" ||
             action == "cd-shm-touch" || action == "cd-ssd-status" ||
             action == "cd-ssd-scrub" || action == "cd-ssd-scope-quota") {
    if (auto *store = get_obj_store_direct()) {
      std::string out = store->handle_tiered_cache_admin(action, param);
      if (!out.empty()) return out;
    }
    return "{\"enabled\":false,\"error\":\"tiered_cache disabled\"}";
  } else if (action == "fault-list" || action == "fault-apply" ||
             action == "fault-disable" || action == "fault-disable-all") {
    return DynamicFaultRegistry::global().handle_admin_command(action, param);
  } else if (action == "coverage-enable" || action == "coverage-disable" ||
             action == "coverage-stats" || action == "coverage-points" ||
             action == "coverage-dump" || action == "coverage-reset") {
    return CoverageObservationManager::global().handle_admin_command(action,
                                                                     param);
  } else if (action == "compute-offload-stats") {
    return ComputeOffloadPool::global().stats_json();
  } else if (action == "host-metrics" || action == "cd-host-metrics") {
    std::string shm_path = !param.empty() ? std::string(param)
                                          : FLAGS_host_metrics_shm;
    if (shm_path.empty()) {
      return "# host_metrics_shm disabled (set --host_metrics_shm=<path>)\n";
    }
    ShmMetricsAggregator agg;
    if (agg.open(shm_path, /*unlink_on_destroy=*/false) != 0) {
      return "{\"ok\":false,\"error\":\"failed to open host_metrics_shm\"}";
    }
    (void)agg.reap_dead_processes();
    std::string out = agg.render_prometheus("ossfs2_host");
    agg.close();
    return out;
  }

  std::string output = "Not supported for action \"" + std::string(action) +
                       "\" and param \"" + std::string(param) + "\"";
  return output;
}

void OssFs::start_uds_server(std::promise<bool> &uds_server_running) {
  INIT_PHOTON();

  register_startup_readonly_live_config_denylist();
  Admin::set_uds_metrics_callback([]() {
    return Metric::format_prometheus_metrics_cached();
  });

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

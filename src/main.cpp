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

#include <CLI11.h>
#include <dlfcn.h>
#include <execinfo.h>
#include <malloc.h>
#include <photon/common/executor/executor.h>
#include <photon/io/signal.h>
#include <photon/thread/stack-allocator.h>
#include <pwd.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cinttypes>
#include <cstdlib>
#include <filesystem>
#include <tuple>
#include <unordered_set>

#include "admin/cli_handler.h"
#include "admin/http_server.h"
#include "admin/uds_server.h"
#include "common/bandwidth_governor.h"
#include "common/cgroup_mem.h"
#include "common/control_admission.h"
#include "common/control_error.h"
#include "common/control_worker.h"
#include "common/cpu_budget.h"
#include "common/daemon_monitor.h"
#include "common/fuse_client_proxy.h"
#include "common/op_hang_monitor.h"
#include "common/resource_guard.h"
#include "common/shm_metrics_aggregator.h"
#include "common/staging_fs_guard.h"
#include "common/uds_path_util.h"
#include "common/erofs_export.h"
#include "common/ebpf_fuse_tracer.h"
#include "common/fast_init_probe.h"
#include "common/fdstore_handoff.h"
#include "common/fstab.h"
#include "common/fuse_bdi.h"
#include "common/fuse_bpf_filter.h"
#include "common/fuse_sys_probe.h"
#include "common/init_error.h"
#include "common/jemalloc_helper.h"
#include "common/live_config.h"
#include "common/build_version.h"
#include "common/logger.h"
#include "common/macros.h"
#include "common/mount_manager.h"
#include "common/mount_record_store.h"
#include "common/mount_tracer.h"
#include "common/mountpoint_qos.h"
#include "common/multi_mount_control_plane.h"
#include "common/net_address.h"
#include "common/numa_affinity.h"
#include "common/oplog_persist_engine.h"
#include "common/ops_self_heal.h"
#include "common/p53_scaling_helpers.h"
#include "common/persist_slot_table.h"
#include "common/persisted_dir_cursor.h"
#include "common/prctl_guard.h"
#include "common/posix_lock_manager.h"
#include "common/rdma_rc_transport.h"
#include "common/sharded_doubly_buffered_data.h"
#include "common/ssl_probe.h"
#include "common/utils.h"
#include "common/vduse_virtiofs_server.h"
#include "common/vhost_user_fs_server.h"
#include "credentials/creds_provider.h"
#include "fs/disk_cache_env.h"
#include "fs/fs.h"
#include "fs/overlaybd/overlaybd_fuse_fs.h"
#include "fs/mmap_node_table.h"
#include "fs/premount_guard.h"
#include "fs/smart_prefetch.h"
#include "fs/tiered_cache/chain_builder.h"
#include "fs/tiered_cache/local_fs_tier.h"
#include "fs/tiered_cache/local_ssd_tier.h"
#include "fs/tiered_cache/p2p_agent_tier.h"
#include "fs/tiered_cache/p2p_root_fs.h"
#include "fs/tiered_cache/remote_origin_tier.h"
#include "fs/tiered_cache/shm_file_cache.h"
#include "fs/tiered_cache/tiered_cache_pipeline.h"
#include "fs/vduse_bridge.h"
#include "fuse_adapter_ll.h"
#include "fuse_passthrough.h"
#include "fuse_upgrade.h"
#include "metric/metrics.h"
#include "metric/metrics_server.h"
#include "options.h"
#include "workload_profile.h"
#include "oss/clouddrive/cd_admin.h"
#include "oss/clouddrive/cd_authorize.h"
#include "oss/clouddrive/cd_rdma_http.h"
#include "oss/clouddrive/cd_store.h"
#include "oss/oss_store.h"

#define DEV_STDOUT "/dev/stdout"
#define LOG_SYSLOG "syslog"
#define LOG_FILE_PREFIX "ossfs2.log"

static const std::string kUserAgentPrefix = "ossfs2-";

static OssFileSystem::BackgroundVCpuEnv g_bg_vcpu_env;
static std::string g_mountpoint;
static std::string g_upgrade_mountpoint;
static bool g_recovered_from_fdstore = false;
static std::string g_fdstore_mountpoint;
static bool g_log_to_stdout = false;
static bool g_log_to_syslog = false;
static bool g_use_default_permissions = false;

namespace OssFileSystem {
void set_daemon_heartbeat_json(std::string json);
std::string get_daemon_heartbeat_json();
void register_startup_readonly_live_config_denylist();
}  // namespace OssFileSystem

static OssFileSystem::Metric::BoundedAliasTagPolicy &g_mount_alias_policy() {
  static OssFileSystem::Metric::BoundedAliasTagPolicy policy(32);
  return policy;
}

static bool has_control_chars(std::string_view sv) {
  for (unsigned char c : sv) {
    if (c < 0x20u || c == 0x7fu) return true;
  }
  return false;
}

static bool is_safe_ctl_token(std::string_view sv) {
  if (sv.empty()) return false;
  for (unsigned char c : sv) {
    if (c <= 0x20u || c == 0x7fu) return false;
  }
  return true;
}

static bool is_safe_ctl_path(std::string_view sv) {
  if (sv.empty() || sv[0] != '/') return false;
  return !has_control_chars(sv);
}

static bool parse_u32_caps_auto_base(const std::string &tok, uint32_t *out) {
  if (!out || tok.empty()) return false;
  char *ep = nullptr;
  errno = 0;
  unsigned long v = 0;
  if (tok.size() >= 2 && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X')) {
    v = std::strtoul(tok.c_str(), &ep, 16);
  } else {
    bool has_hex_alpha = false;
    for (char c : tok) {
      if ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
        has_hex_alpha = true;
        break;
      }
    }
    v = std::strtoul(tok.c_str(), &ep, has_hex_alpha ? 16 : 10);
  }
  if (errno != 0 || ep != tok.c_str() + tok.size() ||
      v > std::numeric_limits<uint32_t>::max()) {
    return false;
  }
  *out = static_cast<uint32_t>(v);
  return true;
}

static bool is_upgrade_tempfail_reply(std::string_view resp) {
  return resp.find("BUSY") != std::string_view::npos ||
         resp.find("EAGAIN") != std::string_view::npos ||
         resp.find("PENDING") != std::string_view::npos ||
         resp.find("RETRY") != std::string_view::npos;
}

// Writes the complete buffer to fd, retrying on EINTR and short writes.
// Logs unexpected write errors (ignoring peer-closed EPIPE/ECONNRESET on
// control sockets unless caller checks the bool return).
static bool write_all_fd(int fd, const void *buf, size_t len,
                         const char *ctx) {
  const char *p = static_cast<const char *>(buf);
  size_t off = 0;
  while (off < len) {
    ssize_t wn = ::write(fd, p + off, len - off);
    if (wn < 0) {
      if (errno == EINTR) continue;
      const int saved_err = errno;
      if (saved_err != EPIPE && saved_err != ECONNRESET) {
        LOG_WARN("` write failed (fd=`, written=`/`): errno=`", ctx, fd, off,
                 len, saved_err);
      }
      errno = saved_err;
      return false;
    }
    if (wn == 0) {
      LOG_WARN("` short write EOF (fd=`, written=`/`)", ctx, fd, off, len);
      return false;
    }
    off += static_cast<size_t>(wn);
  }
  return true;
}

static std::string extract_top_level_json_string(std::string_view body,
                                                 std::string_view key) {
  auto skip_ws = [&](size_t *p) {
    while (*p < body.size() &&
           (body[*p] == ' ' || body[*p] == '\t' || body[*p] == '\r' ||
            body[*p] == '\n')) {
      ++(*p);
    }
  };
  auto parse_str = [&](size_t *p, std::string *out) -> bool {
    if (*p >= body.size() || body[*p] != '"') return false;
    ++(*p);
    std::string val;
    while (*p < body.size()) {
      char c = body[(*p)++];
      if (c == '"') {
        if (out) *out = std::move(val);
        return true;
      }
      if (c == '\\') {
        if (*p >= body.size()) return false;
        char e = body[(*p)++];
        switch (e) {
          case '"': val.push_back('"'); break;
          case '\\': val.push_back('\\'); break;
          case '/': val.push_back('/'); break;
          case 'b': val.push_back('\b'); break;
          case 'f': val.push_back('\f'); break;
          case 'n': val.push_back('\n'); break;
          case 'r': val.push_back('\r'); break;
          case 't': val.push_back('\t'); break;
          default: val.push_back(e); break;
        }
      } else {
        val.push_back(c);
      }
    }
    return false;
  };
  auto skip_val = [&](size_t *p) -> bool {
    skip_ws(p);
    if (*p >= body.size()) return false;
    if (body[*p] == '"') return parse_str(p, nullptr);
    if (body[*p] == '{' || body[*p] == '[') {
      int depth = 0;
      while (*p < body.size()) {
        char ch = body[*p];
        if (ch == '"') {
          if (!parse_str(p, nullptr)) return false;
          continue;
        }
        if (ch == '{' || ch == '[') {
          ++depth;
        } else if (ch == '}' || ch == ']') {
          if (--depth == 0) {
            ++(*p);
            return true;
          }
        }
        ++(*p);
      }
      return false;
    }
    while (*p < body.size() && body[*p] != ',' && body[*p] != '}' &&
           body[*p] != ']' && body[*p] != ' ' && body[*p] != '\t' &&
           body[*p] != '\r' && body[*p] != '\n') {
      ++(*p);
    }
    return true;
  };

  size_t i = 0;
  skip_ws(&i);
  if (i >= body.size() || body[i] != '{') return {};
  ++i;
  while (i < body.size()) {
    skip_ws(&i);
    if (i >= body.size() || body[i] == '}') return {};
    if (body[i] == ',') {
      ++i;
      continue;
    }
    std::string fk;
    if (!parse_str(&i, &fk)) return {};
    skip_ws(&i);
    if (i >= body.size() || body[i] != ':') return {};
    ++i;
    skip_ws(&i);
    if (fk == key) {
      std::string val;
      if (i < body.size() && body[i] == '"' && parse_str(&i, &val)) {
        return val;
      }
      return {};
    }
    if (!skip_val(&i)) return {};
  }
  return {};
}

static bool probe_uds_peer_pid(const std::string &uds_path, pid_t *pid_out) {
  if (pid_out) *pid_out = 0;
  if (uds_path.empty()) return false;
  int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0) return false;
  int cr = OssFileSystem::connect_uds_socket_long_path(fd, uds_path);
  bool alive = false;
  if (cr == 0) {
    alive = true;
  } else if (cr == -EINPROGRESS || cr == -EAGAIN) {
    struct pollfd pfd { fd, POLLOUT, 0 };
    if (::poll(&pfd, 1, 200) > 0) {
      int so_err = 0;
      socklen_t slen = sizeof(so_err);
      if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 &&
          so_err == 0) {
        alive = true;
      }
    }
  }
  if (alive && pid_out) {
#ifdef SO_PEERCRED
    struct ucred cred {};
    socklen_t clen = sizeof(cred);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0 &&
        clen == sizeof(cred) && cred.pid > 0) {
      *pid_out = cred.pid;
    }
#endif
  }
  ::close(fd);
  return alive;
}

static int send_posix_uds_line_cmd_long(const std::string &uds_path,
                                        const std::string &cmd_line,
                                        std::string *resp_out,
                                        uint64_t timeout_ms) {
  if (resp_out) resp_out->clear();
  if (uds_path.empty()) return -EINVAL;
  int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -errno;
  struct timeval tv {};
  tv.tv_sec = static_cast<time_t>(timeout_ms / 1000ULL);
  tv.tv_usec = static_cast<suseconds_t>((timeout_ms % 1000ULL) * 1000ULL);
  (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  int cr = OssFileSystem::connect_uds_socket_long_path(fd, uds_path);
  if (cr < 0) {
    ::close(fd);
    return cr;
  }
  std::string payload = cmd_line;
  if (payload.empty() || payload.back() != '\n') payload.push_back('\n');
  size_t off = 0;
  while (off < payload.size()) {
    ssize_t n =
        ::send(fd, payload.data() + off, payload.size() - off, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR) continue;
      int err = -errno;
      ::close(fd);
      return err;
    }
    off += static_cast<size_t>(n);
  }
  (void)::shutdown(fd, SHUT_WR);
  char buf[4096];
  std::string acc;
  while (acc.size() < 4 * 1024 * 1024) {
    ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      if (errno == ECONNRESET && !acc.empty()) break;
      int err = -errno;
      ::close(fd);
      return err;
    }
    if (n == 0) break;
    acc.append(buf, static_cast<size_t>(n));
  }
  ::close(fd);
  if (resp_out) *resp_out = std::move(acc);
  return 0;
}

static std::string format_pool_instance_state_json(
    const OssFileSystem::DaemonPool &pool) {
  auto slots = pool.snapshot_slots();
  size_t idle = 0, busy = 0, dead = 0, frozen = 0, stopped = 0, draining = 0;
  uint64_t total_mounts = 0;
  for (const auto &s : slots) {
    total_mounts += s.active_mounts;
    switch (s.state) {
      case OssFileSystem::DaemonPool::SlotState::kStopped:
        ++stopped;
        break;
      case OssFileSystem::DaemonPool::SlotState::kRunning:
        if (s.active_mounts == 0) {
          ++idle;
        } else {
          ++busy;
        }
        break;
      case OssFileSystem::DaemonPool::SlotState::kFrozen:
        ++frozen;
        break;
      case OssFileSystem::DaemonPool::SlotState::kDraining:
        ++draining;
        ++busy;
        break;
      case OssFileSystem::DaemonPool::SlotState::kUnhealthy:
        ++dead;
        break;
    }
  }
  std::ostringstream oss;
  oss << "{\"service_ready\":"
      << (OssFileSystem::Metric::is_service_ready() ? "true" : "false")
      << ",\"pid\":" << static_cast<long long>(::getpid())
      << ",\"total_slots\":" << slots.size()
      << ",\"idle\":" << idle
      << ",\"busy\":" << busy
      << ",\"dead\":" << dead
      << ",\"frozen\":" << frozen
      << ",\"stopped\":" << stopped
      << ",\"draining\":" << draining
      << ",\"total_active_mounts\":" << total_mounts << "}";
  return oss.str();
}

static std::string read_kmsg_rolling_tail(size_t tail_window_bytes = 65536) {
  int kmsg_fd = ::open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (kmsg_fd < 0) return {};
  std::string kbuf;
  kbuf.reserve(tail_window_bytes * 2);
  char chunk[4096];
  for (int iter = 0; iter < 4096; ++iter) {
    ssize_t n = ::read(kmsg_fd, chunk, sizeof(chunk));
    if (n < 0) {
      if (errno == EPIPE) continue;
      break;
    }
    if (n == 0) break;
    kbuf.append(chunk, static_cast<size_t>(n));
    if (kbuf.size() > tail_window_bytes * 2) {
      kbuf.erase(0, kbuf.size() - tail_window_bytes);
    }
  }
  ::close(kmsg_fd);
  return kbuf;
}

static std::string make_control_error_json(
    const OssFileSystem::ControlError &ce, uint64_t queue_wait_us,
    uint64_t execution_us) {
  std::ostringstream oss;
  oss << "{\"ok\":" << (ce.ok() ? "true" : "false")
      << ",\"code\":" << ce.code
      << ",\"errno\":" << ce.code
      << ",\"error_domain\":\""
      << OssFileSystem::MultiMountControlPlane::escape_json_bounded(
             ce.error_domain)
      << "\",\"detail_code\":\""
      << OssFileSystem::MultiMountControlPlane::escape_json_bounded(
             ce.detail_code)
      << "\",\"detail\":\""
      << OssFileSystem::MultiMountControlPlane::escape_json_bounded(ce.message)
      << "\",\"error\":\""
      << OssFileSystem::MultiMountControlPlane::escape_json_bounded(ce.message)
      << "\",\"request_id\":\""
      << OssFileSystem::MultiMountControlPlane::escape_json_bounded(
             ce.request_id)
      << "\",\"static_mount_auth_failure\":"
      << (ce.static_mount_auth_failure ? "true" : "false")
      << ",\"queue_wait_us\":" << queue_wait_us
      << ",\"execution_us\":" << execution_us << "}";
  return oss.str();
}

std::tuple<std::string, std::string> get_oss_credentials() {
  // Use env vars if they are not specified in the command line or the config
  // file.
  if (gflags::GetCommandLineFlagInfoOrDie("oss_access_key_id").is_default ||
      gflags::GetCommandLineFlagInfoOrDie("oss_access_key_secret").is_default) {
    std::string access_key_id, access_key_secret;
    char *env_access_key_id = std::getenv("OSS_ACCESS_KEY_ID");
    char *env_access_key_secret = std::getenv("OSS_ACCESS_KEY_SECRET");
    if (env_access_key_id != nullptr) access_key_id.assign(env_access_key_id);
    if (env_access_key_secret != nullptr)
      access_key_secret.assign(env_access_key_secret);

    return std::make_tuple(access_key_id, access_key_secret);
  }

  return std::make_tuple(FLAGS_oss_access_key_id, FLAGS_oss_access_key_secret);
}

// Build the fsname shown in `mount` output.
// Format: bucket.endpoint:/prefix
static std::string build_fsname(const std::string &bucket,
                                const std::string &endpoint,
                                const std::string &prefix) {
  std::string_view ep = endpoint;
  if (ep.substr(0, 8) == "https://") {
    ep = ep.substr(8);
  } else if (ep.substr(0, 7) == "http://") {
    ep = ep.substr(7);
  }
  auto is_slash = [](char c) { return c == '/'; };
  ep = trim_string_view(ep, is_slash);
  return bucket + "." + ep + ":/" + prefix;
}

static std::string get_log_file_base_dir(const std::string &root) {
  std::string base = root;
  auto uid = getuid();
  struct passwd *pw = getpwuid(uid);
  if (pw) {
    base = join_paths(base, std::string(pw->pw_name));
  } else {
    base = join_paths(base, std::to_string(uid));
  }
  return base;
}

static OssFileSystem::IObjStore *create_obj_store(
    photon::Executor *eth, const std::string &access_key_id,
    const std::string &access_key_secret,
    const OssFileSystem::ObjStoreOptions &options) {
  return eth->perform([&]() {
    return OssFileSystem::new_obj_store(access_key_id.c_str(),
                                        access_key_secret.c_str(), options);
  });
}

static bool g_cloud_drive_change_poll_active = false;

int create_background_obj_stores() {
  const std::string &endpoint = FLAGS_oss_endpoint;
  const std::string &bucket = FLAGS_oss_bucket;
  std::string prefix = FLAGS_oss_bucket_prefix;
  auto [access_key_id, access_key_secret] = get_oss_credentials();

  // HDFS mode: credentials can be provided via hdfs_client_options
  // (e.g., fs.oss.provider.endpoint=provider://ASSUME_ROLE), so skip
  // the empty credential check.
  bool is_cloud_drive = !FLAGS_cloud_drive_config.empty();
  bool is_hdfs = !is_cloud_drive && OssFileSystem::is_hdfs_endpoint(endpoint);
  if (!is_cloud_drive && !is_hdfs &&
      (access_key_id.empty() || access_key_secret.empty()) &&
      FLAGS_ram_role.empty() && FLAGS_credential_process.empty()) {
    LOG_ERROR(
        "empty credential, please set ak/sk, ram_role or credential_process");
    return -EINVAL;
  }

  // Reset ak and sk if ram_role/process is specified.
  if (!FLAGS_ram_role.empty() || !FLAGS_credential_process.empty()) {
    access_key_id.clear();
    access_key_secret.clear();
  }

  OssFileSystem::ObjStoreOptions options;
  options.max_list_ret_cnt = FLAGS_max_list_ret_count;
  options.use_list_obj_v2 = FLAGS_use_list_obj_v2;
  options.user_agent = kUserAgentPrefix + MACRO_STR(OSSFS_VERSION_ID);
  options.region = FLAGS_oss_region;
  options.request_timeout_us = FLAGS_oss_request_timeout_ms * 1000;
  if (FLAGS_oss_max_idle_timeout_ms > 0) {
    options.connection_idle_expiration_us =
        FLAGS_oss_max_idle_timeout_ms * 1000;
  }
  options.retry_times = FLAGS_oss_request_max_retries;
  if (!parse_oss_additional_headers(FLAGS_oss_additional_headers,
                                    &options.custom_headers)) {
    LOG_ERROR("Invalid oss_additional_headers");
    return -EINVAL;
  }
  options.qps_limit_total_retry_time_us =
      FLAGS_oss_qps_limit_retry_timeout_ms * 1000;
  options.endpoint = endpoint;
  options.bucket = bucket;
  // TODO: validate all ip addresses that can access OSS.
  options.bind_ips = FLAGS_bind_ips;
  options.ip_version = OssFileSystem::ip_version_for(FLAGS_enable_ipv6);
  if (!FLAGS_enable_ipv6) {
    LOG_INFO(
        "IPv6 disabled, resolving the endpoint and proxy host to IPv4 only");
  }
  options.path_style = FLAGS_path_style;
  options.prefix = prefix;
  options.use_auth_cache = FLAGS_use_auth_cache;
  options.enable_symlink = FLAGS_enable_symlink;
  options.auto_create_bucket = FLAGS_auto_create_bucket;
  options.agentic_bucket = FLAGS_agentic_bucket;
  if (FLAGS_skip_check_bucket && FLAGS_auto_create_bucket) {
    LOG_ERROR(
        "skip_check_bucket and auto_create_bucket are mutually exclusive");
    return -EINVAL;
  }

  // Fallback to OSSFS_PROXY env var when --http_proxy is not explicitly set.
  if (gflags::GetCommandLineFlagInfoOrDie("http_proxy").is_default) {
    char *env_proxy = std::getenv("OSSFS_PROXY");
    if (env_proxy != nullptr) {
      LOG_INFO("Detected OSSFS_PROXY env var");
      FLAGS_http_proxy = env_proxy;
    }
  }

  options.proxy = FLAGS_http_proxy;
  if (!options.proxy.empty()) {
    LOG_INFO("HTTP proxy is enabled");
  }

  if (!access_key_id.empty() &&
      !OssFileSystem::is_safe_sse_or_key_option_value(access_key_id)) {
    LOG_ERROR("invalid characters in oss_access_key_id");
    return -EINVAL;
  }
  if (!access_key_secret.empty() &&
      !OssFileSystem::is_safe_sse_or_key_option_value(access_key_secret)) {
    LOG_ERROR("invalid characters in oss_access_key_secret");
    return -EINVAL;
  }
  if (!FLAGS_ram_role.empty() &&
      !OssFileSystem::is_safe_sse_or_key_option_value(FLAGS_ram_role)) {
    LOG_ERROR("invalid characters in ram_role");
    return -EINVAL;
  }

  if (is_cloud_drive) {
    options.cloud_drive_config_path = FLAGS_cloud_drive_config;
    if (!FLAGS_ro && !FLAGS_temp_dir.empty()) {
      options.cloud_drive_journal_dir = FLAGS_temp_dir;
    }
    std::string err;
    int cr = 0;
    {
      // Block signals while initializing CloudDriveShared so all background
      // threads (admin UDS, SHM ring, peer cache, Socket.IO, quota probe,
      // metadata writeback) inherit a masked signal set and cannot swallow
      // SIGTERM/SIGINT from the main FUSE thread (H22).
      ScopedBlockAllSignal block_cd_signals;
      cr = OssFileSystem::clouddrive::init_cloud_drive_shared(
          FLAGS_cloud_drive_config, options, &options.cloud_drive_shared, &err);
    }
    if (cr < 0) {
      LOG_ERROR("failed to load cloud drive config `: `",
                FLAGS_cloud_drive_config, err);
      return cr;
    }
    if (options.cloud_drive_shared) {
      // P78 (G71-P2-18): Validate SSE and key-file options against control
      // characters, commas, and backslashes before serving requests.
      const auto &cd_cfg = options.cloud_drive_shared->config;
      auto check_sse_opt = [](const char *name, const std::string &val) -> bool {
        if (val.empty()) return true;
        if (!OssFileSystem::is_safe_sse_or_key_option_value(val)) {
          LOG_ERROR("invalid SSE/key option `: `", name,
                    OssFileSystem::format_init_error_json(
                        OssFileSystem::InitErrorCode::kInvalidSseConfig,
                        std::string("unsafe character in ") + name, EINVAL));
          return false;
        }
        return true;
      };
      if (!check_sse_opt("s3_sse_mode", cd_cfg.s3_sse_mode) ||
          !check_sse_opt("s3_sse_kms_key_id", cd_cfg.s3_sse_kms_key_id) ||
          !check_sse_opt("s3_sse_c_key", cd_cfg.s3_sse_c_key) ||
          !check_sse_opt("s3_sse_c_key_file", cd_cfg.s3_sse_c_key_file) ||
          !check_sse_opt("s3_sse_c_key_md5", cd_cfg.s3_sse_c_key_md5)) {
        return -EINVAL;
      }
      // P75 (G71-P1-03): Propagate explicit --uid / --gid mount flags into
      // CloudDriveConfig so chown/chgrp fallback uses mount defaults instead
      // of raw ::geteuid()/::getegid().
      if (!gflags::GetCommandLineFlagInfoOrDie("uid").is_default) {
        options.cloud_drive_shared->config.has_default_uid = true;
        options.cloud_drive_shared->config.default_uid =
            static_cast<uint32_t>(FLAGS_uid);
      }
      if (!gflags::GetCommandLineFlagInfoOrDie("gid").is_default) {
        options.cloud_drive_shared->config.has_default_gid = true;
        options.cloud_drive_shared->config.default_gid =
            static_cast<uint32_t>(FLAGS_gid);
      }
    }
    if (FLAGS_s3_fast_fail_sec > 0 && options.cloud_drive_shared) {
      options.cloud_drive_shared->config.s3_fast_fail_sec =
          FLAGS_s3_fast_fail_sec;
      if (options.cloud_drive_shared->provider_shared) {
        options.cloud_drive_shared->provider_shared->s3_fast_fail.configure(
            FLAGS_s3_fast_fail_sec * 1000ULL);
      }
    }
    g_cloud_drive_change_poll_active =
        options.cloud_drive_shared &&
        options.cloud_drive_shared->config.change_poll_interval_sec > 0;
    LOG_INFO("Cloud drive mode enabled (provider=`, config=`)",
             OssFileSystem::clouddrive::provider_name(
                 options.cloud_drive_shared->config.provider),
             FLAGS_cloud_drive_config);
  }

  // Clamp default oss_vcpu_count to host hardware concurrency BEFORE deriving
  // store_count so small-vCPU hosts (e.g. 2 vCPU VPS) don't allocate excess
  // Photon executors and HTTP connection pools per mount (H1).
  auto hw_concurrency = std::thread::hardware_concurrency();
  if (hw_concurrency > 0 &&
      gflags::GetCommandLineFlagInfoOrDie("oss_vcpu_count").is_default &&
      FLAGS_oss_vcpu_count > hw_concurrency) {
    FLAGS_oss_vcpu_count = hw_concurrency;
    LOG_DEBUG("oss_vcpu_count is set to `", hw_concurrency);
  }

  // HDFS mode: only need 1 store (SDK manages its own threads,
  // get_obj_store_direct uses index 0).
  // OSS mode: need multiple stores (one per vCPU for photon executor I/O).
  uint64_t store_count = FLAGS_oss_vcpu_count;
  if (is_hdfs) {
    store_count = 1;
    options.hdfs_client_options = FLAGS_oss_hdfs_client_options;
    options.append_hdfs_client_option("fs.oss.upload.async.concurrency", "64");
    options.append_hdfs_client_option(
        "fs.oss.upload.max.pending.tasks.per.stream", "64");
    options.append_hdfs_client_option("fs.oss.download.async.concurrency",
                                      "64");
    options.append_hdfs_client_option("fs.oss.prefetchsize", "32");
    options.append_hdfs_client_option(
        "fs.oss.async.executor.number",
        std::to_string(std::max(16u, std::thread::hardware_concurrency())));

    if (!FLAGS_log_dir.empty() && FLAGS_log_dir != "/dev/stdout") {
      options.append_hdfs_client_option(
          OssFileSystem::kHdfsSdkOptLoggerAppender, "file");
      options.append_hdfs_client_option(
          OssFileSystem::kHdfsSdkOptLoggerDir,
          get_log_file_base_dir(FLAGS_log_dir.c_str()));
    }

    // Identify ourselves to the DLS backend; "-hdfs" suffix distinguishes
    // this from the HTTP OSS user agent.
    options.append_hdfs_client_option(
        OssFileSystem::kHdfsSdkOptUserAgentModule,
        kUserAgentPrefix + MACRO_STR(OSSFS_VERSION_ID) + "-hdfs");

    if (gflags::GetCommandLineFlagInfoOrDie("enable_symlink").is_default) {
      options.enable_symlink = true;
    }

    // HDFS mode: use larger default list count for better readdir performance.
    if (gflags::GetCommandLineFlagInfoOrDie("max_list_ret_count").is_default) {
      options.max_list_ret_cnt = 1000;
    }
    // Sync random write at attr_timeout interval so cross-mount getattr
    // sees up-to-date metadata. Skipped if user already set it.
    options.append_hdfs_client_option(
        OssFileSystem::kHdfsSdkOptRandomWriteSyncInterval,
        std::to_string(FLAGS_attr_timeout * 1000));
  }

  ScopedBlockAllSignal block_signals;

  // P33-9: Share one OssStoreSharedState across all per-vCPU OssStore
  // instances so xattrs, hardlinks, MPU tracking, and fast-fail circuit
  // breaker never split-brain under round-robin dispatch.
  options.fast_fail_sec = FLAGS_s3_fast_fail_sec;
  options.oss_shared_state =
      OssFileSystem::create_oss_store_shared_state(FLAGS_s3_fast_fail_sec);

  // Unified composable file cache pipeline for native OSS/HDFS mounts when
  // --tiered_cache is enabled (CloudDrive mounts wire it inside
  // CloudDriveShared automatically).
  if (!is_cloud_drive && FLAGS_tiered_cache) {
    uint64_t tc_bs =
        parse_bytes_string(FLAGS_tiered_cache_block_size).value_or(1048576ULL);
    tc_bs = std::clamp<uint64_t>(tc_bs, 4096ULL, 4ULL * 1024 * 1024);
    uint64_t shm_bytes =
        parse_bytes_string(FLAGS_shm_cache_size).value_or(256ULL * 1024 * 1024);
    auto roots =
        OssFileSystem::tiered_cache::parse_addr_list(FLAGS_p2p_root_addrs);

    OssFileSystem::tiered_cache::ChainBuildOptions copts;
    copts.chain_spec = FLAGS_tiered_cache_chain;
    copts.block_size = tc_bs;
    copts.enable_singleflight = true;
    copts.promote_on_hit = true;
    copts.parallel_fetch_concurrency = FLAGS_tiered_cache_parallel_fetch;
    copts.prefetch_blocks_ahead = FLAGS_tiered_cache_prefetch_ahead;
    copts.enable_local_mem = FLAGS_shm_cache_enabled;
    copts.mem_opts.backend =
        (FLAGS_shm_cache_backend == "dram")
            ? OssFileSystem::tiered_cache::ShmFileCache::BackendKind::kDramAnon
            : OssFileSystem::tiered_cache::ShmFileCache::BackendKind::kPosixShm;
    copts.mem_opts.evict_policy =
        (FLAGS_shm_cache_evict_policy == "lru")
            ? OssFileSystem::tiered_cache::ShmFileCache::EvictPolicy::kLRU
        : (FLAGS_shm_cache_evict_policy == "fifo")
            ? OssFileSystem::tiered_cache::ShmFileCache::EvictPolicy::kFIFO
            : OssFileSystem::tiered_cache::ShmFileCache::EvictPolicy::k2Q;
    copts.mem_opts.shm_dir = FLAGS_shm_cache_dir;
    copts.mem_opts.instance_name = "oss_" + options.bucket;
    copts.mem_opts.max_bytes = shm_bytes;
    copts.mem_opts.block_size = tc_bs;
    copts.mem_opts.read_only_attach = FLAGS_shm_cache_read_only;
    copts.mem_opts.readonly_touch_addr = FLAGS_shm_readonly_touch_addr;
    copts.mem_opts.readonly_touch_auth_secret = FLAGS_p2p_auth_secret;
    copts.mem_opts.enable_cgroup_auto_shrink = FLAGS_shm_cgroup_auto_shrink;
    copts.mem_opts.cgroup_high_watermark_pct =
        FLAGS_shm_cgroup_high_watermark_pct;
    copts.mem_opts.default_ttl_sec = FLAGS_shm_cache_ttl_sec;
    copts.mem_opts.default_idle_ttl_sec = FLAGS_shm_cache_idle_ttl_sec;
    copts.mem_opts.reattach_wait_timeout_ms = FLAGS_shm_cache_reattach_wait_ms;
    copts.mem_opts.default_scope_quota_bytes =
        FLAGS_shm_cache_scope_quota_bytes;

    copts.enable_local_ssd = !FLAGS_disk_data_cache_dir.empty() ||
                             !FLAGS_ssd_device_path.empty() ||
                             FLAGS_ssd_io_engine == "memory";
    if (copts.enable_local_ssd) {
      if (!FLAGS_disk_data_cache_dir.empty()) {
        copts.ssd_opts.dir = FLAGS_disk_data_cache_dir + "/tiered_ssd";
      }
      copts.ssd_opts.max_bytes = parse_bytes_string(FLAGS_disk_data_cache_size)
                                     .value_or(2ULL * 1024 * 1024 * 1024);
      copts.ssd_opts.block_size = tc_bs;
      copts.ssd_opts.cache_engine =
          OssFileSystem::tiered_cache::engine::parse_disk_cache_engine_kind(
              FLAGS_ssd_cache_engine);
      copts.ssd_opts.io_engine =
          OssFileSystem::tiered_cache::storage::parse_storage_io_engine_kind(
              FLAGS_ssd_io_engine);
      copts.ssd_opts.device_path = FLAGS_ssd_device_path;
      copts.ssd_opts.io_depth = FLAGS_ssd_io_depth;
      copts.ssd_opts.io_queues = FLAGS_ssd_io_queues;
      copts.ssd_opts.io_uring_sqpoll = FLAGS_ssd_io_uring_sqpoll;
      copts.ssd_opts.io_uring_iopoll = FLAGS_ssd_io_uring_iopoll;
      copts.ssd_opts.spdk_poll_mode =
          OssFileSystem::tiered_cache::storage::parse_spdk_poll_mode(
              FLAGS_ssd_spdk_poll_mode);
      copts.ssd_opts.spdk_reactor_threads = FLAGS_ssd_spdk_reactors;
      copts.ssd_opts.spdk_mem_mb = FLAGS_ssd_spdk_mem_mb;
      copts.ssd_opts.spdk_io_timeout_ms = FLAGS_ssd_spdk_io_timeout_ms;
      copts.ssd_opts.spdk_enable_wrr = FLAGS_ssd_spdk_enable_wrr;
      copts.ssd_opts.admission_policy =
          OssFileSystem::tiered_cache::engine::parse_admission_policy_kind(
              FLAGS_ssd_admission_policy);
      copts.ssd_opts.seq_cutoff_bytes =
          parse_bytes_string(FLAGS_ssd_seq_cutoff_bytes)
              .value_or(4ULL * 1024 * 1024);
      copts.ssd_opts.crc_verify_mode =
          OssFileSystem::tiered_cache::engine::ChunkBlockCacheEngine::
              parse_crc_verify_mode(FLAGS_ssd_crc_mode);
      copts.ssd_opts.high_priority_reserve_pct =
          FLAGS_ssd_high_priority_reserve_pct;
      copts.ssd_opts.scope_quotas = FLAGS_ssd_scope_quotas;
      copts.ssd_opts.watermark_l1_pct = FLAGS_ssd_watermark_l1_pct;
      copts.ssd_opts.watermark_l2_pct = FLAGS_ssd_watermark_l2_pct;
      copts.ssd_opts.qos_fg_read_mbps = FLAGS_ssd_qos_fg_read_mbps;
      copts.ssd_opts.qos_bg_write_mbps = FLAGS_ssd_qos_bg_write_mbps;
      copts.ssd_opts.enable_discard = FLAGS_ssd_enable_discard;
    }

    OssFileSystem::tiered_cache::P2pTlsOptions tls_opts;
    tls_opts.enabled = FLAGS_p2p_tls_enabled;
    tls_opts.cert_file = FLAGS_p2p_tls_cert;
    tls_opts.key_file = FLAGS_p2p_tls_key;
    tls_opts.ca_file = FLAGS_p2p_tls_ca;
    tls_opts.require_client_cert = FLAGS_p2p_tls_require_client_cert;
    tls_opts.insecure_skip_verify = FLAGS_p2p_tls_insecure_skip_verify;
    const auto wire_comp =
        OssFileSystem::tiered_cache::parse_p2p_wire_compress(
            FLAGS_p2p_wire_compress);
    const bool has_roots_cfg =
        !roots.empty() || !FLAGS_p2p_root_discovery_dns.empty() ||
        !FLAGS_p2p_root_prefix_groups.empty() ||
        !FLAGS_p2p_root_backup_file.empty();

    copts.enable_p2p = FLAGS_p2p_enabled || !FLAGS_p2p_listen_addr.empty() ||
                       (has_roots_cfg && !FLAGS_root_fs_enabled);
    copts.p2p_opts.root_addrs = roots;
    copts.p2p_opts.root_discovery_dns = FLAGS_p2p_root_discovery_dns;
    copts.p2p_opts.root_discovery_backup_file = FLAGS_p2p_root_backup_file;
    copts.p2p_opts.root_prefix_groups = FLAGS_p2p_root_prefix_groups;
    copts.p2p_opts.domain = FLAGS_p2p_domain;
    copts.p2p_opts.listen_addr = FLAGS_p2p_listen_addr;
    copts.p2p_opts.advertise_addr = FLAGS_p2p_advertise_addr;
    copts.p2p_opts.auth_secret = FLAGS_p2p_auth_secret;
    copts.p2p_opts.auth_require_hmac = FLAGS_p2p_auth_require_hmac;
    copts.p2p_opts.tls = tls_opts;
    copts.p2p_opts.wire_compress = wire_comp;
    const uint64_t stripe_bytes =
        parse_bytes_string(FLAGS_p2p_root_stripe_bytes)
            .value_or(256ULL * 1024 * 1024);
    copts.p2p_opts.rdma_dev = FLAGS_p2p_rdma_dev;
    copts.p2p_opts.rdma_qps = FLAGS_p2p_rdma_qps;
    copts.p2p_opts.rdma_gid_idx = FLAGS_p2p_rdma_gid_idx;
    copts.p2p_opts.peer_soft_timeout_ms = FLAGS_p2p_peer_soft_timeout_ms;
    copts.p2p_opts.peer_hedge_delay_ms = FLAGS_p2p_peer_hedge_delay_ms;
    copts.p2p_opts.peer_slow_consecutive_eject =
        FLAGS_p2p_peer_slow_consecutive_eject;
    copts.p2p_opts.root_stripe_bytes = stripe_bytes;
    copts.p2p_opts.heartbeat_interval_sec = FLAGS_p2p_heartbeat_interval_sec;
    copts.p2p_opts.host_metrics_shm = FLAGS_host_metrics_shm;
    copts.p2p_opts.async_root_invalidate = has_roots_cfg;
    copts.async_ssd_writeback = FLAGS_ssd_async_writeback;
    copts.ssd_admit_min_hits = FLAGS_ssd_admit_min_hits;
    copts.ssd_backpressure_high_watermark_pct =
        FLAGS_ssd_backpressure_high_watermark_pct;
    copts.adaptive_batch_prefetch = FLAGS_tiered_cache_adaptive_batch_prefetch;

    copts.enable_root_fs = FLAGS_root_fs_enabled || has_roots_cfg;
    copts.root_opts.root_addrs = roots;
    copts.root_opts.root_discovery_dns = FLAGS_p2p_root_discovery_dns;
    copts.root_opts.root_discovery_backup_file = FLAGS_p2p_root_backup_file;
    copts.root_opts.root_prefix_groups = FLAGS_p2p_root_prefix_groups;
    copts.root_opts.auth_secret = FLAGS_p2p_auth_secret;
    copts.root_opts.tls = tls_opts;
    copts.root_opts.tls.require_client_cert = false;
    copts.root_opts.wire_compress = wire_comp;
    copts.root_opts.rdma_dev = FLAGS_p2p_rdma_dev;
    copts.root_opts.rdma_qps = FLAGS_p2p_rdma_qps;
    copts.root_opts.rdma_gid_idx = FLAGS_p2p_rdma_gid_idx;
    copts.root_opts.root_stripe_bytes = stripe_bytes;

    OssFileSystem::tiered_cache::BuiltChain built;
    std::string build_err;
    if (OssFileSystem::tiered_cache::build_tiered_cache_chain(
            copts, &built, &build_err) == 0 &&
        built.pipeline) {
      LOG_INFO("native OSS tiered cache chain active: `",
               built.chain_description);
      std::weak_ptr<OssFileSystem::tiered_cache::TieredCachePipeline> wpipe =
          built.pipeline;
      std::shared_ptr<OssFileSystem::ShmMetricsAggregator> host_agg;
      if (!FLAGS_host_metrics_shm.empty()) {
        auto hm = std::make_shared<OssFileSystem::ShmMetricsAggregator>();
        if (hm->open(FLAGS_host_metrics_shm, /*unlink_on_destroy=*/false) == 0) {
          (void)hm->try_acquire_leader();
          (void)hm->register_process("fuse_mount");
          host_agg = std::move(hm);
        }
      }
      OssFileSystem::Metric::register_extra_metrics_provider(
          [wpipe, host_agg](std::string &out) {
            if (auto p = wpipe.lock()) {
              p->append_prometheus_metrics(out);
              if (host_agg && host_agg->is_open()) {
                (void)host_agg->report_counter("reads_total", p->total_reads());
                (void)host_agg->report_counter("bytes_read_total",
                                               p->total_read_bytes());
                if (host_agg->is_leader() || host_agg->try_acquire_leader()) {
                  (void)host_agg->reap_dead_processes();
                  out += host_agg->render_prometheus("ossfs2_host");
                }
              }
            }
          });
      options.tiered_cache_pipeline = std::move(built.pipeline);
      options.tiered_cache_scope =
          "oss:" + options.endpoint + "/" + options.bucket;
    } else {
      LOG_WARN("native OSS tiered cache chain build failed: `", build_err);
    }
  }

  g_bg_vcpu_env.bg_obj_store_env = new OssFileSystem::BGVCpuObjStoreEnv;

  for (unsigned i = 0; i < store_count; i++) {
    auto executor = new photon::Executor(
        OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE, {}, EXECUTOR_QUEUE_OPTION);
    auto obj_store =
        create_obj_store(executor, access_key_id, access_key_secret, options);
    g_bg_vcpu_env.bg_obj_store_env->add_obj_store_env(executor, obj_store);
  }

  return 0;
}

static int create_background_disk_cache(OssFileSystem::OssFsOptions *fs_opts) {
  uint64_t cache_size = parse_bytes_string(FLAGS_disk_data_cache_size).value();
  if (cache_size < (1ULL << 30)) {
    LOG_ERROR("Disk cache size must be at least 1GB, got ` bytes", cache_size);
    return -1;
  }

  if (fs_opts->prefetch_concurrency == 0) {
    LOG_ERROR("prefetch_concurrency must be greater than 0 for disk cache");
    return -1;
  }
  fs_opts->cache_type = OssFileSystem::CacheType::kDiskCache;
  fs_opts->share_fd_read_buffer = true;

  ScopedBlockAllSignal block_signals;

  int io_engine_type = photon::fs::ioengine_libaio;
  uint64_t photon_io_init = photon::INIT_IO_LIBAIO;
  if (FLAGS_disk_data_cache_io_engine == "psync") {
    io_engine_type = photon::fs::ioengine_psync;
    photon_io_init = photon::INIT_IO_NONE;
  }
  // psync runs all disk cache requests inline, so a single primary
  // executor (env lifecycle / recycle timer owner) is enough.
  int executor_num = FLAGS_libaio_vcpu_count;
  if (io_engine_type == photon::fs::ioengine_psync) {
    executor_num = 1;
  }
  auto bg_disk_cache_env = new OssFileSystem::BGVCpuDiskCacheEnv();
  for (int i = 0; i < executor_num; i++) {
    auto executor =
        new photon::Executor(OSSFS_EVENT_ENGINE, photon_io_init,
                             LIBAIO_PHOTON_OPTION, EXECUTOR_QUEUE_OPTION);
    bg_disk_cache_env->add_executor(executor);
  }

  OssFileSystem::DiskCacheOptions cache_opts(
      FLAGS_disk_data_cache_dir, cache_size >> 30, 1024 * 1024, io_engine_type,
      parse_bytes_string(FLAGS_disk_available_space).value());
  auto r = bg_disk_cache_env->init(cache_opts);
  if (r != 0) {
    delete bg_disk_cache_env;
    return r;
  }
  g_bg_vcpu_env.bg_disk_cache_env = bg_disk_cache_env;
  return 0;
}

static int start_http_server(const std::atomic<bool> &is_stopping) {
  photon::block_all_signal();
  INIT_PHOTON();
  return OssFileSystem::Admin::start_http_server(is_stopping, FLAGS_metrics_ip,
                                                 uint16_t(FLAGS_metrics_port));
}

static uint64_t get_sys_total_memory() {
  FILE *meminfo = fopen("/proc/meminfo", "r");
  if (meminfo == NULL) {
    LOG_ERROR("Failed to get total memory, `", strerror(errno));
    return 0;
  }

  char line[256];
  size_t total_memory = 0;

  while (fgets(line, sizeof(line), meminfo)) {
    if (strncmp(line, "MemTotal:", 9) == 0) {
      // Skip "MemTotal:" and spaces
      char *mem_value = line + 9;
      while (*mem_value == ' ') {
        mem_value++;
      }

      total_memory = strtoul(mem_value, NULL, 10);

      // Convert from kB to bytes
      total_memory *= 1024;
      break;
    }
  }

  fclose(meminfo);
  return total_memory;
}

static int adjust_fs_options_with_mem_limit(
    OssFileSystem::OssFsOptions *fs_options) {
  uint64_t total_mem_limit = parse_bytes_string(FLAGS_total_mem_limit).value();
  uint64_t memory_target = parse_bytes_string(FLAGS_memory_target).value();
  OssFileSystem::NumaAffinityScheduler::instance().configure(
      OssFileSystem::parse_numa_pinning_mode(FLAGS_numa_pinning));
  (void)probe_advanced_fuse_features();
  if (total_mem_limit == 0 && memory_target > 0) {
    total_mem_limit = memory_target;
  }

  OssFileSystem::CgroupMemoryInfo cg_info;
  uint64_t host_mem = get_sys_total_memory();
  uint64_t avail_mem = OssFileSystem::get_effective_total_memory(
      host_mem, "/sys/fs/cgroup", "/proc/self/cgroup", &cg_info);
  const bool has_tighter_cgroup =
      (cg_info.limit_bytes > 0 &&
       (host_mem == 0 || cg_info.limit_bytes < host_mem));
  if (has_tighter_cgroup) {
    LOG_INFO(
        "Detected cgroup v` memory limit: ` MiB (host ` MiB)",
        cg_info.cgroup_version, cg_info.limit_bytes / (1024ULL * 1024),
        host_mem / (1024ULL * 1024));
  }

  uint64_t pressure_budget = memory_target > 0 ? memory_target : total_mem_limit;
  if (pressure_budget == 0 && cg_info.limit_bytes > 0) {
    pressure_budget = cg_info.limit_bytes;
  }

  if (total_mem_limit == 0) {
    if (avail_mem == 0) {
      LOG_WARN("Failed to get total memory");
      OssFileSystem::MemoryPressureMonitor::instance().configure(pressure_budget);
      return 0;
    }

    // Only auto-cap for effective memory (min of host and cgroup) < 16 GiB.
    if (avail_mem >= 16ULL * 1024 * 1024 * 1024) {
      OssFileSystem::MemoryPressureMonitor::instance().configure(pressure_budget);
      return 0;
    }

    total_mem_limit = align_down(avail_mem / 2, 1048576);
    LOG_WARN(
        "total_mem_limit is not set, use half of available memory ` Bytes (cgroup_v`)",
        total_mem_limit, cg_info.cgroup_version);
    if (pressure_budget == 0) {
      // Align auto memory-pressure budget with total_mem_limit (avail/2) rather
      // than 0.8*host so co-located mounts on small-RAM VPS trigger backpressure
      // well before host OOM (H10).
      pressure_budget = total_mem_limit;
    }
    // Bound inode cache by default on constrained (<8 GiB) hosts unless the
    // user explicitly configured --max_inode_cache_count.
    if (avail_mem < 8ULL * 1024 * 1024 * 1024 &&
        fs_options->max_inode_cache_count == 0 &&
        gflags::GetCommandLineFlagInfoOrDie("max_inode_cache_count")
            .is_default) {
      fs_options->max_inode_cache_count = 100000;
      if (fs_options->inode_cache_eviction_interval_ms == 0) {
        fs_options->inode_cache_eviction_interval_ms = 5000;
      }
      LOG_INFO(
          "Auto-set max_inode_cache_count=100000 on constrained host (` MiB)",
          avail_mem / (1024ULL * 1024));
    }
  }

  const uint64_t kMinTotalMemLimit = 128ULL * 1024 * 1024;
  if (total_mem_limit < kMinTotalMemLimit) {
    LOG_WARN("total_mem_limit is too small, force set to 128MB");
    total_mem_limit = kMinTotalMemLimit;
  }
  if (pressure_budget > 0 && pressure_budget < kMinTotalMemLimit) {
    pressure_budget = kMinTotalMemLimit;
  }
  OssFileSystem::MemoryPressureMonitor::instance().configure(pressure_budget);

  // use 64MB for threads
  if (fs_options->memory_data_cache_size == 0) {
    total_mem_limit -= 64ULL * 1024 * 1024;
  }

  return OssFileSystem::OssFsOptions::apply_mem_limit(
      fs_options, total_mem_limit, FLAGS_total_rw_mem_ratio);
}

static int init_fs_options(OssFileSystem::OssFsOptions *fs_options) {
  fs_options->readonly = FLAGS_ro;
  fs_options->attr_timeout = FLAGS_attr_timeout;
  fs_options->close_to_open = FLAGS_close_to_open;

  fs_options->oss_negative_cache_size = FLAGS_oss_negative_cache_size;
  fs_options->oss_negative_cache_timeout = FLAGS_oss_negative_cache_timeout;

  fs_options->prefetch_chunk_size =
      parse_bytes_string(FLAGS_prefetch_chunk_size).value();
  fs_options->prefetch_concurrency = FLAGS_prefetch_concurrency;
  fs_options->prefetch_chunks = FLAGS_prefetch_chunks;

  fs_options->prefetch_concurrency_per_file =
      std::min(FLAGS_prefetch_concurrency_per_file,
               static_cast<int>(fs_options->prefetch_concurrency));

  fs_options->upload_buffer_size =
      align_up(parse_bytes_string(FLAGS_upload_buffer_size).value(),
               fs_options->cache_block_size);
  fs_options->upload_concurrency = FLAGS_upload_concurrency;
  fs_options->upload_copy_concurrency = FLAGS_upload_copy_concurrency;
  fs_options->enable_appendable_object = FLAGS_enable_appendable_object;
  fs_options->appendable_object_autoswitch_threshold =
      FLAGS_appendable_object_autoswitch_threshold;

  fs_options->temp_dir = FLAGS_temp_dir;
  fs_options->log_dir = FLAGS_log_dir;
  fs_options->random_write_chunk_size =
      parse_bytes_string(FLAGS_random_write_chunk_size).value();
  if (!FLAGS_temp_dir.empty()) {
    // Random write uploads read staging data from local disk; cap the
    // default upload concurrency to limit disk pressure.
    constexpr uint32_t kRandomWriteUploadConcurrency = 8;
    if (gflags::GetCommandLineFlagInfoOrDie("upload_concurrency").is_default) {
      fs_options->upload_concurrency = kRandomWriteUploadConcurrency;
      LOG_INFO("random write mode: upload_concurrency set to `",
               fs_options->upload_concurrency);
    }

    fs_options->temp_dir_free_bytes =
        parse_bytes_string(FLAGS_temp_dir_free_bytes).value();
    fs_options->random_write_max_file_size =
        parse_bytes_string(FLAGS_random_write_max_file_size).value();
    struct statvfs vfs;
    if (::statvfs(FLAGS_temp_dir.c_str(), &vfs) == 0) {
      if (FLAGS_temp_dir_free_percent > 0) {
        uint64_t root_reserved_blocks = 0;
        if (vfs.f_bfree > vfs.f_bavail) {
          root_reserved_blocks =
              static_cast<uint64_t>(vfs.f_bfree - vfs.f_bavail);
        }

        if (static_cast<uint64_t>(vfs.f_blocks) <= root_reserved_blocks) {
          LOG_ERROR("vfs.f_blocks ` <= root_reserved_blocks `", vfs.f_blocks,
                    root_reserved_blocks);
          return -EINVAL;
        }

        uint64_t usable =
            (static_cast<uint64_t>(vfs.f_blocks) - root_reserved_blocks) *
            static_cast<uint64_t>(vfs.f_frsize);
        double ratio = FLAGS_temp_dir_free_percent / 100.0;
        uint64_t ratio_bytes = static_cast<uint64_t>(usable * ratio);
        fs_options->temp_dir_free_bytes =
            std::max(fs_options->temp_dir_free_bytes, ratio_bytes);
        LOG_INFO("total usable bytes: `, multiplied by ratio: `", usable,
                 ratio_bytes);
      }

      uint64_t avail = static_cast<uint64_t>(vfs.f_bavail) *
                       static_cast<uint64_t>(vfs.f_frsize);
      if (avail < fs_options->temp_dir_free_bytes) {
        LOG_ERROR("temp_dir ` has only ` bytes available, required ` bytes",
                  FLAGS_temp_dir, avail, fs_options->temp_dir_free_bytes);
        return -EINVAL;
      }
      struct statfs sfs {};
      constexpr unsigned long kTmpfsMagic = 0x01021994UL;
      if (::statfs(FLAGS_temp_dir.c_str(), &sfs) == 0 &&
          static_cast<unsigned long>(sfs.f_type) == kTmpfsMagic) {
        LOG_WARN(
            "temp_dir ` is mounted on tmpfs (RAM-backed); large staged writes "
            "or write-passthrough may consume host RAM/swap",
            FLAGS_temp_dir);
      }
    } else {
      LOG_WARN("statvfs(`) failed: `, ignored temp_dir_free_percent",
               FLAGS_temp_dir, strerror(errno));
    }

    LOG_INFO("Using temp directory ` with free disk space threshold ` Bytes",
             FLAGS_temp_dir, fs_options->temp_dir_free_bytes);
  }

  fs_options->readdir_remember_count = FLAGS_max_list_ret_count;
  fs_options->kernel_readdir_cache_timeout = FLAGS_kernel_readdir_cache_timeout;

  fs_options->allow_rename_dir = FLAGS_allow_rename_dir;
  fs_options->rename_dir_concurrency = FLAGS_rename_dir_concurrency;
  fs_options->rename_dir_limit = FLAGS_rename_dir_limit;
  fs_options->rmdir_complete_empty_check = FLAGS_rmdir_complete_empty_check;

  fs_options->enable_crc64 = FLAGS_enable_crc64;
  fs_options->enable_transmission_control = FLAGS_enable_transmission_control;
  fs_options->tc_max_latency_threshold_us = FLAGS_tc_max_latency_threshold_us;
  fs_options->seq_read_detect_count = FLAGS_seq_read_detect_count;
  fs_options->inode_cache_eviction_threshold =
      FLAGS_inode_cache_eviction_threshold;
  fs_options->inode_cache_eviction_interval_ms =
      FLAGS_inode_cache_eviction_interval_ms;
  fs_options->max_inode_cache_count = FLAGS_max_inode_cache_count;
  fs_options->async_task_limit = FLAGS_async_task_limit;

  fs_options->disk_data_cache_max_file_size =
      parse_bytes_string(FLAGS_disk_data_cache_max_file_size).value();

  fs_options->enable_symlink = FLAGS_enable_symlink;
  fs_options->enable_xattr = FLAGS_enable_xattr;
  fs_options->hdfs_set_owner_on_create = FLAGS_hdfs_set_owner_on_create;
  fs_options->mountpoint = g_mountpoint;

  if (gflags::GetCommandLineFlagInfoOrDie("uid").is_default) {
    fs_options->uid = getuid();
  } else {
    fs_options->uid = FLAGS_uid;
  }

  if (gflags::GetCommandLineFlagInfoOrDie("gid").is_default) {
    fs_options->gid = getgid();
  } else {
    fs_options->gid = FLAGS_gid;
  }

  fs_options->dir_mode = std::strtol(FLAGS_dir_mode.c_str(), nullptr, 8);
  fs_options->file_mode = std::strtol(FLAGS_file_mode.c_str(), nullptr, 8);

  fs_options->set_mime_for_rename_dst = FLAGS_set_mime_for_rename_dst;
  fs_options->ram_role = FLAGS_ram_role;
  fs_options->credential_process = FLAGS_credential_process;
  if (FLAGS_cloud_drive_config.empty() && FLAGS_oss_access_key_id.empty() &&
      FLAGS_ram_role.empty() && FLAGS_credential_process.empty()) {
    auto oidc_env =
        OssFileSystem::OidcIrsaCredentialsProvider::from_environment();
    if (!oidc_env.token_file.empty()) {
      fs_options->oidc_irsa_token_file = oidc_env.token_file;
    }
  }
  fs_options->credential_refresh_interval = FLAGS_credential_refresh_interval;
  fs_options->credential_refresh_backoff = FLAGS_credential_refresh_backoff;
  fs_options->skip_check_bucket = FLAGS_skip_check_bucket;

  fs_options->cache_refill_unit = fs_options->cache_block_size;
  fs_options->min_reserved_buffer_size_per_file =
      FLAGS_min_reserved_buffer_size_per_file;

  fs_options->memory_data_cache_size =
      parse_bytes_string(FLAGS_memory_data_cache_size).value();

  fs_options->share_fd_read_buffer = FLAGS_share_fd_read_buffer;
  if (fs_options->memory_data_cache_size > 0) {
    fs_options->share_fd_read_buffer = true;
    if (fs_options->prefetch_concurrency == 0) {
      LOG_ERROR("prefetch_concurrency must be greater than 0.");
      return -EINVAL;
    }

    if (fs_options->prefetch_chunks > 0) {
      LOG_INFO("Memory cache is enabled, prefetch_chunks will be overwritten.");
    }

    uint64_t prefetch_chunks =
        fs_options->memory_data_cache_size / fs_options->prefetch_chunk_size;
    if (prefetch_chunks == 0) {
      LOG_ERROR("Memory cache size is too small.");
      return -EINVAL;
    }
    fs_options->prefetch_chunks = prefetch_chunks;
  }

  if (!FLAGS_cloud_drive_config.empty()) {
    fs_options->storage_backend =
        OssFileSystem::IObjStore::StorageBackend::kCloudDrive;
    fs_options->enable_appendable_object = false;
    if (gflags::GetCommandLineFlagInfoOrDie("kernel_readdir_cache_timeout")
            .is_default) {
      int64_t entry_timeout = FLAGS_fuse_entry_timeout == -1
                                  ? FLAGS_attr_timeout
                                  : FLAGS_fuse_entry_timeout;
      fs_options->kernel_readdir_cache_timeout = entry_timeout;
    }
    if (adjust_fs_options_with_mem_limit(fs_options) < 0) return -EINVAL;
  } else if (OssFileSystem::is_hdfs_endpoint(FLAGS_oss_endpoint)) {
    // HDFS-specific fs_options defaults
    fs_options->storage_backend =
        OssFileSystem::IObjStore::StorageBackend::kHDFS;

    if (gflags::GetCommandLineFlagInfoOrDie("kernel_readdir_cache_timeout")
            .is_default) {
      int64_t entry_timeout = FLAGS_fuse_entry_timeout == -1
                                  ? FLAGS_attr_timeout
                                  : FLAGS_fuse_entry_timeout;
      fs_options->kernel_readdir_cache_timeout = entry_timeout;
      LOG_INFO("HDFS mode: auto-set kernel_readdir_cache_timeout = `",
               entry_timeout);
    }

    // Auto-enable symlink in HDFS mode unless user explicitly disabled it.
    if (gflags::GetCommandLineFlagInfoOrDie("enable_symlink").is_default) {
      fs_options->enable_symlink = true;
      LOG_INFO("HDFS mode: auto-enabled symlink");
    }
  } else {
    if (adjust_fs_options_with_mem_limit(fs_options) < 0) return -EINVAL;
  }

  if (OssFileSystem::OssFsOptions::validate_random_write(*fs_options) < 0) {
    return -EINVAL;
  }

  fs_options->open_cache_sec = FLAGS_open_cache_sec;
  if (!FLAGS_umask.empty()) {
    char *endp = nullptr;
    unsigned long mask = std::strtoul(FLAGS_umask.c_str(), &endp, 8);
    if (endp && *endp == '\0' && mask <= 0777) {
      fs_options->has_umask = true;
      fs_options->umask = static_cast<mode_t>(mask);
    } else {
      LOG_ERROR("Invalid --umask value: ` (expected octal 0000..0777)",
                FLAGS_umask);
      return -EINVAL;
    }
  }

  if (!FLAGS_mp_umask.empty()) {
    char *endp = nullptr;
    unsigned long mask = std::strtoul(FLAGS_mp_umask.c_str(), &endp, 8);
    if (endp && *endp == '\0' && mask <= 0777) {
      fs_options->has_mp_umask = true;
      fs_options->mp_umask = static_cast<mode_t>(mask);
    } else {
      LOG_ERROR("Invalid --mp_umask value: ` (expected octal 0000..0777)",
                FLAGS_mp_umask);
      return -EINVAL;
    }
  }
  fs_options->escape_permission = FLAGS_escape_permission;
  fs_options->staging_write_through = FLAGS_staging_write_through;
  fs_options->staging_write_through_bytes = FLAGS_staging_write_through_bytes;

  fs_options->enable_admin_server = FLAGS_enable_admin_server;
  fs_options->periodic_sync_interval_sec = FLAGS_periodic_sync_interval_sec;
  fs_options->fuse_notify_store = FLAGS_fuse_notify_store;
  // P38-5: Wire previously-unused CLI flags `--allow_mark_dir_stale_recursively`
  // and `--cache_type` (`standard`/`fh` vs `disk`).
  fs_options->allow_mark_dir_stale_recursively =
      FLAGS_allow_mark_dir_stale_recursively;
  if (FLAGS_cache_type == "disk") {
    if (FLAGS_disk_data_cache_dir.empty()) {
      LOG_ERROR("--cache_type=disk requires --disk_data_cache_dir");
      return -EINVAL;
    }
    fs_options->cache_type = OssFileSystem::CacheType::kDiskCache;
  } else {
    fs_options->cache_type = OssFileSystem::CacheType::kFhCache;
  }
  if (fs_options->prefetch_concurrency_per_file > 0) {
    OssFileSystem::BandwidthGovernor::global()
        .concurrency_limiter()
        .set_max_concurrency(fs_options->prefetch_concurrency_per_file);
  }
  if (FLAGS_bandwidth_limit_mb > 0) {
    const uint64_t bw_bps = FLAGS_bandwidth_limit_mb * 1024ULL * 1024ULL;
    OssFileSystem::BandwidthGovernor::global().set_limit_bps(bw_bps);
    LOG_INFO("BandwidthGovernor enabled: limit=` MiB/s",
             FLAGS_bandwidth_limit_mb);
  }
  {
    // P21 (P1-3): Emit compact CRC16-verified PrefixMountOptionsCodec audit tag
    // on mount startup for log/telemetry correlation.
    std::map<std::string, std::string> tag_opts;
    tag_opts["bucket"] = FLAGS_oss_bucket;
    tag_opts["ro"] = FLAGS_ro ? "1" : "0";
    tag_opts["attr_ttl"] = std::to_string(fs_options->attr_timeout);
    tag_opts["bw_mb"] = std::to_string(FLAGS_bandwidth_limit_mb);
    const std::string audit_tag =
        OssFileSystem::PrefixMountOptionsCodec::encode(tag_opts);
    LOG_INFO("Mount audit options tag: `", audit_tag);
    if (!FLAGS_log_dir.empty()) {
      OssFileSystem::PrefixMountOptionsCodec::persist_to_file(
          join_paths(FLAGS_log_dir, "prefix_mount_options.tag"), audit_tag);
    }
    // P21 (P1-3) / P25 (P2-3): Non-blocking rolling-tail drain of /dev/kmsg
    // (up to 4096 records, retaining the latest 64 KiB) so recent OOM/segfault
    // restart events are captured even on long-uptime hosts with huge dmesg.
    int kmsg_fd = ::open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (kmsg_fd >= 0) {
      constexpr size_t kTailWindowBytes = 65536;
      std::string kbuf;
      kbuf.reserve(kTailWindowBytes * 2);
      char chunk[4096];
      for (int iter = 0; iter < 4096; ++iter) {
        ssize_t n = ::read(kmsg_fd, chunk, sizeof(chunk));
        if (n < 0) {
          if (errno == EPIPE) continue;  // Ring buffer wrapped; keep reading.
          break;
        }
        if (n == 0) break;
        kbuf.append(chunk, static_cast<size_t>(n));
        if (kbuf.size() > kTailWindowBytes * 2) {
          kbuf.erase(0, kbuf.size() - kTailWindowBytes);
        }
      }
      ::close(kmsg_fd);
      auto prev_events =
          OssFileSystem::RestartEventCollector::parse_dmesg(kbuf, "ossfs2");
      if (!prev_events.empty()) {
        LOG_WARN("Prior ossfs2 kernel restart events detected: `",
                 OssFileSystem::RestartEventCollector::format_events_json(
                     prev_events));
      }
    }
  }
  return 0;
}

static void parse_fuse_options() {
  FuseLLOptions fuse_opt;
  fuse_opt.attr_timeout = FLAGS_fuse_attr_timeout == -1
                              ? FLAGS_attr_timeout
                              : FLAGS_fuse_attr_timeout;
  fuse_opt.entry_timeout = FLAGS_fuse_entry_timeout == -1
                               ? FLAGS_attr_timeout
                               : FLAGS_fuse_entry_timeout;
  fuse_opt.negative_timeout = FLAGS_negative_timeout;
  fuse_opt.direct_io = FLAGS_direct_io;
  fuse_opt.writeback_cache = FLAGS_writeback_cache;
  fuse_opt.clone_fd = FLAGS_fuse_clone_fd;
  fuse_opt.splice_write = FLAGS_fuse_splice_write;
  fuse_opt.explicit_inval_data = FLAGS_fuse_explicit_inval_data;
  fuse_opt.parallel_direct_writes = FLAGS_fuse_parallel_direct_writes;
  fuse_opt.max_background = FLAGS_fuse_max_background;
  fuse_opt.congestion_threshold = FLAGS_fuse_congestion_threshold;
  fuse_opt.slow_req_threshold_ms = FLAGS_fuse_slow_req_threshold_ms;
  {
    auto &qos = OssFileSystem::MountpointQosController::global();
    using Dim = OssFileSystem::MountpointQosController::Dim;
    qos.configure(Dim::kReadIops, FLAGS_qos_read_iops);
    qos.configure(Dim::kReadBw, FLAGS_qos_read_bw_bps);
    qos.configure(Dim::kWriteIops, FLAGS_qos_write_iops);
    qos.configure(Dim::kWriteBw, FLAGS_qos_write_bw_bps);
    qos.configure(Dim::kMetaReadIops, FLAGS_qos_meta_read_iops);
    qos.configure(Dim::kMetaWriteIops, FLAGS_qos_meta_write_iops);
    qos.configure(Dim::kReaddirIops, FLAGS_qos_readdir_iops);
    if (qos.any_enabled()) {
      LOG_INFO("Mountpoint QoS controller configured: `",
               qos.format_status_json());
    }
  }
  if (FLAGS_fuse_auto_resource_budget) {
    auto cpu_info = OssFileSystem::probe_effective_cpus_cached();
    auto budget = OssFileSystem::AutoResourceBudget::from_effective_cpus(
        cpu_info.effective_cpus, false);
    if (FLAGS_fuse_max_background == 256) {
      fuse_opt.max_background = budget.fuse_max_background;
    }
    if (FLAGS_fuse_congestion_threshold == 0) {
      fuse_opt.congestion_threshold = budget.fuse_congestion_threshold;
    }
    LOG_INFO(
        "FUSE auto_resource_budget applied (effective_cpus=`, source=`, "
        "max_background=`, congestion_threshold=`)",
        cpu_info.effective_cpus, cpu_info.source, fuse_opt.max_background,
        fuse_opt.congestion_threshold);
  }
  fuse_opt.max_readahead = FLAGS_fuse_max_readahead;
  fuse_opt.max_write = FLAGS_fuse_max_write;
  fuse_opt.passthrough = FLAGS_fuse_passthrough;
  fuse_opt.passthrough_write = FLAGS_fuse_passthrough_write;
  fuse_opt.readonly = FLAGS_ro;
  fuse_opt.no_open = FLAGS_fuse_no_open && FLAGS_ro;
  if (FLAGS_fuse_no_open && !FLAGS_ro) {
    LOG_WARN("--fuse_no_open=true requires read-only mount (--ro); ignoring");
  }
  fuse_opt.no_opendir = FLAGS_fuse_no_opendir && FLAGS_ro;
  if (FLAGS_fuse_no_opendir && !FLAGS_ro) {
    LOG_WARN("--fuse_no_opendir=true requires read-only mount (--ro); ignoring");
  }
  if (FLAGS_fuse_passthrough_write &&
      (!FLAGS_fuse_passthrough || FLAGS_writeback_cache)) {
    LOG_WARN(
        "--fuse_passthrough_write=true requires --fuse_passthrough=true and --writeback_cache=false; write passthrough will stay inactive");
  }
  if (fuse_opt.writeback_cache && fuse_opt.passthrough) {
    fuse_opt.passthrough = false;
    LOG_INFO(
        "FUSE writeback_cache enabled: auto-disabling fuse_passthrough "
        "(mutually exclusive in Linux 6.9+ FUSE)");
  }
  if (fuse_opt.writeback_cache && FLAGS_temp_dir.empty() &&
      FLAGS_cloud_drive_config.empty()) {
    LOG_WARN(
        "--writeback_cache=true without --temp_dir (random-write staging) may "
        "fail on read-modify-write or non-zero truncate; set --temp_dir for "
        "full writeback cache compatibility");
  }
  if (FLAGS_fuse_io_uring == "on") {
    fuse_opt.io_uring = FuseIoUringMode::kOn;
  } else if (FLAGS_fuse_io_uring == "off") {
    fuse_opt.io_uring = FuseIoUringMode::kOff;
  } else {
    fuse_opt.io_uring = FuseIoUringMode::kAuto;
  }
  fuse_opt.io_uring_q_depth = FLAGS_fuse_io_uring_q_depth;
  fuse_opt.io_uring_async_workers = FLAGS_fuse_io_uring_async_workers;
  if (FLAGS_fuse_io_uring_bufpool == "on") {
    fuse_opt.io_uring_bufpool = FuseIoUringMode::kOn;
  } else if (FLAGS_fuse_io_uring_bufpool == "off") {
    fuse_opt.io_uring_bufpool = FuseIoUringMode::kOff;
  } else {
    fuse_opt.io_uring_bufpool = FuseIoUringMode::kAuto;
  }
  fuse_opt.no_interrupt = FLAGS_fuse_no_interrupt;
  fuse_opt.direct_io_allow_mmap = FLAGS_fuse_direct_io_allow_mmap;
  fuse_opt.mountpoint = !g_mountpoint.empty()
                            ? g_mountpoint
                            : (!g_upgrade_mountpoint.empty()
                                   ? g_upgrade_mountpoint
                                   : g_fdstore_mountpoint);
  fuse_opt.bdi_read_ahead_kb = FLAGS_fuse_bdi_read_ahead_kb;
  fuse_opt.bdi_max_ratio = FLAGS_fuse_bdi_max_ratio;
  fuse_opt.bdi_min_ratio = FLAGS_fuse_bdi_min_ratio;
  fuse_opt.bdi_strict_limit = FLAGS_fuse_bdi_strict_limit;
  fuse_opt.atomic_o_trunc = FLAGS_fuse_atomic_o_trunc;
  fuse_opt.allow_idmap = g_use_default_permissions;
  fuse_opt.dont_mask = !FLAGS_umask.empty();
  const bool is_hdfs_mode = FLAGS_cloud_drive_config.empty() &&
                            OssFileSystem::is_hdfs_endpoint(FLAGS_oss_endpoint);
  fuse_opt.skip_access = !is_hdfs_mode && FLAGS_fuse_skip_access;
  fuse_opt.passthrough_backing_pool_size =
      FLAGS_fuse_passthrough_backing_pool_size;
  fuse_opt.notify_store = FLAGS_fuse_notify_store;
  fuse_opt.io_uring_sqpoll = FLAGS_fuse_io_uring_sqpoll;
  fuse_opt.ignore_open_flags = FLAGS_fuse_ignore_open_flags;
  auto parse_tri = [](const std::string &v) {
    if (v == "on") return FuseIoUringMode::kOn;
    if (v == "off") return FuseIoUringMode::kOff;
    return FuseIoUringMode::kAuto;
  };
  fuse_opt.io_uring_kmbuf = parse_tri(FLAGS_fuse_io_uring_kmbuf);
  fuse_opt.iomap = parse_tri(FLAGS_fuse_iomap);
  if (!FLAGS_fuse_deny_names.empty()) {
    std::vector<std::string> exacts;
    std::vector<std::string> prefixes;
    size_t pos = 0;
    while (pos <= FLAGS_fuse_deny_names.size()) {
      size_t comma = FLAGS_fuse_deny_names.find(',', pos);
      std::string tok =
          comma == std::string::npos
              ? FLAGS_fuse_deny_names.substr(pos)
              : FLAGS_fuse_deny_names.substr(pos, comma - pos);
      if (!tok.empty()) {
        if (tok.back() == '*' && tok.size() > 1) {
          prefixes.push_back(tok.substr(0, tok.size() - 1));
        } else {
          exacts.push_back(tok);
        }
      }
      if (comma == std::string::npos) break;
      pos = comma + 1;
    }
    if (!exacts.empty() || !prefixes.empty()) {
      OssFileSystem::register_fuse_metadata_filter(
          std::make_shared<OssFileSystem::NameDenyMetadataFilter>(
              std::move(exacts), std::move(prefixes), ENOENT));
      LOG_INFO("Registered FUSE metadata negative-deny filter (`)",
               FLAGS_fuse_deny_names);
    }
  }
  fuse_opt.readdirplus =
      FLAGS_readdirplus ? ReaddirplusMode::kOn : ReaddirplusMode::kOff;
  if (FLAGS_attr_timeout == 0 && fuse_opt.attr_timeout == 0 &&
      fuse_opt.entry_timeout == 0) {
    fuse_opt.readdirplus = ReaddirplusMode::kOff;
  }

  if (!FLAGS_cloud_drive_config.empty()) {
    if (fuse_opt.readdirplus == ReaddirplusMode::kOn) {
      fuse_opt.readdirplus = ReaddirplusMode::kAuto;
    }
    if (gflags::GetCommandLineFlagInfoOrDie("negative_timeout").is_default) {
      fuse_opt.negative_timeout = 30;
    }
    if (g_cloud_drive_change_poll_active &&
        gflags::GetCommandLineFlagInfoOrDie("fuse_explicit_inval_data")
            .is_default) {
      fuse_opt.explicit_inval_data = true;
      LOG_INFO(
          "CloudDrive change_poll active: auto-enabled fuse_explicit_inval_data (disabling FUSE_CAP_AUTO_INVAL_DATA)");
    }
  }

  if (FLAGS_cloud_drive_config.empty() &&
      OssFileSystem::is_hdfs_endpoint(FLAGS_oss_endpoint)) {
    fuse_opt.ignore_fsync = false;
    fuse_opt.replace_unresolved_uid_gid = true;
    fuse_opt.enable_flock = true;
    // HDFS mode: use adaptive readdirplus so plain ls uses READDIR (more
    // entries per call) while ls -l uses READDIRPLUS (avoids extra lookups).
    if (fuse_opt.readdirplus == ReaddirplusMode::kOn) {
      fuse_opt.readdirplus = ReaddirplusMode::kAuto;
    }
    // Default negative_timeout to 30s in HDFS mode unless explicitly set.
    if (gflags::GetCommandLineFlagInfoOrDie("negative_timeout").is_default) {
      fuse_opt.negative_timeout = 30;
    }
    LOG_INFO("HDFS endpoint detected");
    LOG_INFO("HDFS mode: ignore_fsync set to false");
    LOG_INFO("HDFS mode: negative_timeout set to `", fuse_opt.negative_timeout);
  } else {
    // OSS and CloudDrive do not store POSIX setuid/setgid bits or
    // security.capability xattrs; negotiating HANDLE_KILLPRIV_V2 lets Linux
    // set SB_NOSEC and skip a synchronous getxattr("security.capability")
    // round-trip on every write() (essential for both FUSE_WRITE and
    // write-path FUSE_PASSTHROUGH).
    fuse_opt.handle_killpriv = true;
    fuse_opt.ignore_fsync = FLAGS_ignore_fsync;
    if (!FLAGS_temp_dir.empty() &&
        gflags::GetCommandLineFlagInfoOrDie("ignore_fsync").is_default) {
      // Random write mode honors fsync for correct POSIX semantics unless the
      // user explicitly opts out.
      fuse_opt.ignore_fsync = false;
      LOG_INFO("random write mode: ignore_fsync set to false");
    }
  }

  if (FLAGS_close_to_open && !FLAGS_sync_upload) {
    FLAGS_sync_upload = true;
    LOG_WARN("close_to_open is enabled, sync_upload is ignored.");
  }
  fuse_opt.ignore_flush = !FLAGS_sync_upload;

  set_fuse_ll_options(fuse_opt);
}

static void dump_mount_options() {
  std::vector<gflags::CommandLineFlagInfo> flags;
  gflags::GetAllFlags(&flags);
  auto all_options = OptionsRegistry::get_all_options();
  std::vector<std::pair<std::string, std::string>> common_options;
  std::vector<std::pair<std::string, std::string>> experimental_options;

  for (const auto &options_category : all_options) {
    for (const auto &option : options_category) {
      if (OptionsRegistry::kSensitiveOptions.find(option.name) !=
              OptionsRegistry::kSensitiveOptions.end() ||
          is_sensitive_option_key(option.name)) {
        continue;
      }

      auto flag = gflags::GetCommandLineFlagInfoOrDie(option.name.c_str());
      if (option.hidden && flag.is_default) {
        continue;
      }

      if (option.experimental) {
        experimental_options.emplace_back(flag.name, flag.current_value);
      } else {
        common_options.emplace_back(flag.name, flag.current_value);
      }
    }
  }

  LOG_INFO("Mount options: ");

  for (const auto &it : common_options) {
    LOG_INFO("Add mount option: --`=`", it.first, it.second);
  }

  for (const auto &it : experimental_options) {
    LOG_INFO("Add mount option(experimental): --`=`", it.first, it.second);
  }
}

static bool is_flag_explicit(std::string_view name) {
  return !gflags::GetCommandLineFlagInfoOrDie(std::string(name).c_str())
              .is_default;
}

// Keyed on path value: explicit --log_dir=/tmp/ossfs2 is still the default dir.
static bool is_default_log_dir_path(const std::string &log_dir) {
  const auto info = gflags::GetCommandLineFlagInfoOrDie("log_dir");
  return normalize_path(log_dir) == normalize_path(info.default_value);
}

static void warn_inapplicable_options(bool is_hdfs) {
  for (const auto &name :
       OptionsRegistry::get_inapplicable_options(is_hdfs, is_flag_explicit)) {
    LOG_WARN("option --` only applies to ` mode, ignored in ` mode", name,
             is_hdfs ? "OSS" : "HDFS", is_hdfs ? "HDFS" : "OSS");
  }
}

// OSS objects carry no POSIX metadata, so kernel permission checks only break
// owner-only ops for everyone but the mounter. Enforce them in OSS mode only
// when a permission policy was actually configured.
static bool resolve_default_permissions(bool is_hdfs) {
  if (is_hdfs || is_flag_explicit("default_permissions")) {
    return FLAGS_default_permissions;
  }
  for (const char *name : {"uid", "gid", "file_mode", "dir_mode"}) {
    if (is_flag_explicit(name)) return true;
  }
  return false;
}

static void trim_mount_options() {
  if (FLAGS_skip_trim_options) return;

  std::vector<gflags::CommandLineFlagInfo> flags;
  gflags::GetAllFlags(&flags);
  for (auto &flag : flags) {
    if (!flag.is_default && flag.type == "string") {
      gflags::SetCommandLineOption(
          flag.name.c_str(),
          std::string(trim_string_view(flag.current_value)).c_str());
    }
  }
}

// File logging is mandatory: an unsafe log dir fails the mount.
static int init_logger() {
  std::string lvl = FLAGS_log_level;
  std::transform(lvl.begin(), lvl.end(), lvl.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  int log_level = ALOG_INFO;
  if (lvl == "debug") {
    log_level = ALOG_DEBUG;
  } else if (lvl == "warn" || lvl == "warning") {
    log_level = ALOG_WARN;
  } else if (lvl == "error") {
    log_level = ALOG_ERROR;
  }

  if (g_log_to_syslog) {
    // Syslog mode: send all logs to syslog (collected by journald).
    // Triggered by --log_dir=syslog.
    // This is useful for systemd-managed environments (e.g., cmdmounter in VM)
    // where journald provides unified log management with automatic rotation.
    log_output_level = ALOG_ERROR;
    set_ossfs_log_to_syslog(log_level);
    set_default_logger_output_to_syslog(ALOG_ERROR);
    return 0;
  }

  if (!g_log_to_stdout) {
    // Isolate per-instance log filenames when multiple mounts share the
    // default /tmp/ossfs2/<user>/ directory so rotation does not collide (H22).
    std::string log_name = LOG_FILE_PREFIX;
    if (is_default_log_dir_path(FLAGS_log_dir) &&
        !FLAGS_cloud_drive_config.empty()) {
      std::string stem =
          std::filesystem::path(FLAGS_cloud_drive_config).stem().string();
      std::string safe;
      for (char c : stem) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '-' ||
            c == '_') {
          safe.push_back(c);
          if (safe.size() >= 32) break;
        }
      }
      if (!safe.empty()) {
        log_name = "ossfs2-" + safe + ".log";
      }
    }
    std::string base =
        join_paths(get_log_file_base_dir(FLAGS_log_dir), log_name);
    if (FLAGS_enable_photon_logs) {
      if (log_output_file(base.c_str(), FLAGS_log_file_max_size,
                          FLAGS_log_file_max_count) != 0) {
        fprintf(stderr, "ERROR: failed to open log file %s: %s\n", base.c_str(),
                strerror(errno));
        return -1;
      }
      log_output_level = log_level;
    } else {
      // Cache is_default so runtime recreate reuses the mount-time policy.
      if (set_ossfs_log_setting(base.c_str(), FLAGS_log_file_max_size,
                                FLAGS_log_file_max_count, -1UL, log_level,
                                is_default_log_dir_path(FLAGS_log_dir)) != 0) {
        fprintf(stderr, "ERROR: failed to open log file %s: %s\n", base.c_str(),
                strerror(errno));
        return -1;
      }
      set_default_logger_output_to_ossfs_log_file(ALOG_ERROR);
    }
  } else {
    if (FLAGS_enable_photon_logs) {
      log_output_level = log_level;
    } else {
      log_output_level = ALOG_ERROR;
      set_ossfs_log_to_stdout(log_level);
    }
  }
  return 0;
}

// M10: Raise RLIMIT_NOFILE in the common startup path (for OSS, HDFS, and
// CloudDrive alike). Under non-root where raising rlim_max returns EPERM,
// gracefully fall back to raising rlim_cur up to the existing rlim_max.
static void raise_nofile_rlimit() {
  constexpr rlim_t kTargetNofile = 1048576;
  struct rlimit cur {};
  if (::getrlimit(RLIMIT_NOFILE, &cur) != 0) {
    LOG_WARN("getrlimit(RLIMIT_NOFILE) failed, errno `", errno);
    return;
  }
  if (cur.rlim_cur >= kTargetNofile) return;
  struct rlimit target {};
  target.rlim_cur = std::max(cur.rlim_cur, kTargetNofile);
  target.rlim_max = std::max(cur.rlim_max, kTargetNofile);
  if (::setrlimit(RLIMIT_NOFILE, &target) == 0) {
    LOG_INFO("Raised RLIMIT_NOFILE from `/` to `/`", cur.rlim_cur,
             cur.rlim_max, target.rlim_cur, target.rlim_max);
    return;
  }
  int saved_errno = errno;
  if (cur.rlim_cur < cur.rlim_max) {
    struct rlimit fallback {.rlim_cur = cur.rlim_max, .rlim_max = cur.rlim_max};
    if (::setrlimit(RLIMIT_NOFILE, &fallback) == 0) {
      LOG_INFO(
          "Raised RLIMIT_NOFILE soft limit from ` to hard limit ` (target ` denied: errno `)",
          cur.rlim_cur, fallback.rlim_cur, kTargetNofile, saved_errno);
      return;
    }
  }
  LOG_WARN("Failed to raise RLIMIT_NOFILE (current `/` target `), errno `",
           cur.rlim_cur, cur.rlim_max, kTargetNofile, saved_errno);
}

static void test_handler(int sig) {
  LOG_INFO("[TestSignalHandler] thread ` got `", syscall(SYS_gettid), sig);
}

static void clouddrive_sighup_handler(int /*sig*/) {
  OssFileSystem::clouddrive::signal_clouddrive_cache_forget();
}

static volatile sig_atomic_t g_vduse_stop_requested = 0;
static void vduse_stop_signal_handler(int /*sig*/) {
  g_vduse_stop_requested = 1;
}

static int set_one_signal_handler(int sig, void (*handler)(int)) {
  struct sigaction sa;
  struct sigaction old_sa;

  memset(&sa, 0, sizeof(struct sigaction));
  sa.sa_handler = handler;
  sigemptyset(&(sa.sa_mask));
  sa.sa_flags = 0;

  if (sigaction(sig, NULL, &old_sa) == -1) {
    LOG_ERROR("cannot get old signal handler");
    return -1;
  }

  if (old_sa.sa_handler == SIG_DFL && sigaction(sig, &sa, NULL) == -1) {
    LOG_ERROR("cannot set signal handler");
    return -1;
  }
  return 0;
}

// P35-3: Helper to bind an active mountpoint slot into MultiMountControlPlane
// with a bounded single-mount preflush callback (`mountpoint preflush`).
static OssFileSystem::MultiMountControlPlane::PreflushCallback
make_control_plane_preflush_cb(OssFileSystem::OssFs **oss_fs_ptr) {
  return [oss_fs_ptr](uint64_t budget_ms)
             -> OssFileSystem::MultiMountControlPlane::PreflushResult {
    OssFileSystem::MultiMountControlPlane::PreflushResult res;
    OssFileSystem::OssFs *raw = oss_fs_ptr ? *oss_fs_ptr : nullptr;
    if (!raw) {
      res.status =
          OssFileSystem::MultiMountControlPlane::PreflushStatus::kClean;
      return res;
    }
    uint64_t flushed = 0, remaining = 0;
    auto run_flush = [&]() {
      // P38-5: Drain dirty file buffers, coalesced parent-dir mtimes, and
      // CloudDrive background metadata/upload writeback queues cleanly.
      (void)raw->sync_dirty_inodes_bounded(budget_ms, &flushed, &remaining);
      raw->flush_parent_meta_coalescer(/*force_all=*/true);
      if (raw->is_cloud_drive_mode()) {
        auto bg = raw->bg_vcpu_env().bg_obj_store_env->get_obj_store_env_next();
        if (bg.executor && bg.obj_store) {
          (void)bg.executor->perform([&]() {
            bg.obj_store->flush_background_work(/*wait=*/true);
            return 0;
          });
        }
      }
    };
    if (photon::CURRENT != nullptr) {
      run_flush();
    } else {
      std::thread fl_th([&]() {
        photon::block_all_signal();
        photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE);
        DEFER(photon::fini());
        run_flush();
      });
      fl_th.join();
    }
    res.flushed_files = flushed;
    res.remaining_dirty = remaining;
    res.status =
        (remaining == 0)
            ? OssFileSystem::MultiMountControlPlane::PreflushStatus::kClean
            : OssFileSystem::MultiMountControlPlane::PreflushStatus::kPending;
    return res;
  };
}

static int create_ossfs_and_run_fuse(struct fuse_args &args,
                                     struct fuse_cmdline_opts &fuse_opts,
                                     int pipefd) {
  if (init_logger() != 0) return -1;

  LOG_INFO("Ossfs2 version: `(`)", OssFileSystem::ossfs2_version_id(),
           std::string_view(OssFileSystem::ossfs2_commit_id()).substr(0, 8));

  int err = -1;
  char completed = 1;
  struct fuse_session *session = nullptr;
  struct fuse_lowlevel_ops *fs_ops_ll;
  OssFileSystem::OssFsOptions fs_options;
  std::unique_ptr<IFileSystemFuseLL> fs;
  OssFileSystem::OssFs *oss_fs_raw = nullptr;
  std::unique_ptr<OssFileSystem::NativeFuseTransportView> native_transport_view;
  bool did_upgrade_handoff = false;
  auto http_server_thread_deleter = [](std::thread *t) {
    if (t) {
      t->join();
      delete t;
    }
  };
  std::unique_ptr<std::thread, decltype(http_server_thread_deleter)>
      http_server_thread(nullptr, http_server_thread_deleter);
  std::atomic<bool> is_stopping{false};

  auto mount_start = std::chrono::steady_clock::now();

  raise_nofile_rlimit();
  OssFileSystem::register_startup_readonly_live_config_denylist();
  OssFileSystem::Admin::set_uds_metrics_callback([]() {
    return OssFileSystem::Metric::format_prometheus_metrics_cached();
  });
  OssFileSystem::Metric::set_suppress_low_priority_histograms(
      FLAGS_metrics_disable_low_priority_histograms);
  OssFileSystem::Metric::set_detail_metrics_enabled(
      FLAGS_metrics_detail_enabled);
  if (!FLAGS_metrics_override_tags.empty()) {
    g_mount_alias_policy().set_static_override(FLAGS_metrics_override_tags);
  } else {
    g_mount_alias_policy().clear_static_override();
  }
  {
    auto &lcr = OssFileSystem::LiveConfigRegistry::global();
    lcr.register_bool(
        "metrics_detail_enabled",
        []() { return OssFileSystem::Metric::detail_metrics_enabled(); },
        [](bool v) { OssFileSystem::Metric::set_detail_metrics_enabled(v); });
    lcr.register_bool(
        "metrics_disable_low_priority_histograms",
        []() {
          return OssFileSystem::Metric::suppress_low_priority_histograms();
        },
        [](bool v) {
          OssFileSystem::Metric::set_suppress_low_priority_histograms(v);
        });
  }
  const std::string mount_alias_key =
      !g_mountpoint.empty()
          ? g_mountpoint
          : (!FLAGS_vhost_user_socket.empty()
                 ? FLAGS_vhost_user_socket
                 : ("pid-" + std::to_string(::getpid())));
  const std::string acquired_mount_alias =
      g_mount_alias_policy().acquire(mount_alias_key);
  DEFER(g_mount_alias_policy().release(mount_alias_key));
  LOG_INFO(
      "Metrics startup config: alias=` override_tags=` suppress_low_pri_hist=` detail_enabled=`",
      acquired_mount_alias, FLAGS_metrics_override_tags,
      FLAGS_metrics_disable_low_priority_histograms ? 1 : 0,
      FLAGS_metrics_detail_enabled ? 1 : 0);
  if (!FLAGS_metrics_filter.empty()) {
    std::string mf_msg =
        OssFileSystem::Metric::set_enabled_metrics(FLAGS_metrics_filter);
    LOG_INFO("Metrics filter applied: `", mf_msg);
  }

  if (!SSLProbe::setup_ssl_env()) {
    LOG_WARN("Failed to get SSL certificate file");
  }

  err = create_background_obj_stores();
  if (err != 0) {
    LOG_ERROR(
        "create_background_obj_stores failed, please check your ` config",
        FLAGS_cloud_drive_config.empty() ? "oss" : "cloud drive");
    goto exit;
  }

#if defined(__SANITIZE_ADDRESS__)
  LOG_INFO("AddressSanitizer is enabled.");
#endif

  warn_inapplicable_options(
      FLAGS_cloud_drive_config.empty() &&
      OssFileSystem::is_hdfs_endpoint(FLAGS_oss_endpoint));
  dump_mount_options();
  // dump_mount_options() logs the raw flag; log the resolved value here.
  LOG_INFO("kernel permission checks (default_permissions): `",
           g_use_default_permissions ? "enabled" : "disabled");
  err = init_fs_options(&fs_options);
  if (err != 0) {
    goto exit;
  }

  if (!FLAGS_disk_data_cache_dir.empty()) {
    err = create_background_disk_cache(&fs_options);
    if (err != 0) {
      LOG_ERROR("Failed to initial disk cache, cache dir `, cache size `",
                FLAGS_disk_data_cache_dir, FLAGS_disk_data_cache_size);
      goto exit;
    }
    LOG_INFO("Enable disk cache, cache dir `, cache size `",
             FLAGS_disk_data_cache_dir, FLAGS_disk_data_cache_size);
  }

  {
    auto oss_fs =
        std::make_unique<OssFileSystem::OssFs>(fs_options, g_bg_vcpu_env);
    auto t0 = std::chrono::steady_clock::now();
    {
      ScopedBlockAllSignal block_fs_signals;
      err = oss_fs->init();
    }
    auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
                       std::chrono::steady_clock::now() - t0)
                       .count();
    LOG_INFO("[MountTiming] fs->init completed in ` us", elapsed);
    if (err != 0) {
      const bool is_recovery_boot =
          !FLAGS_upgrade_state_file.empty() ||
          (!FLAGS_vduse_dev.empty() &&
           (::access(("/dev/vduse/" + FLAGS_vduse_dev).c_str(), F_OK) == 0));
      if (OssFileSystem::should_defer_init_failure(is_recovery_boot, err)) {
        LOG_WARN("Init OssFileSystem transient error ` deferred during crash recovery",
                 err);
        err = 0;
      } else {
        LOG_ERROR("Init OssFileSystem failed with error `", err);
        completed = static_cast<char>(err);
        goto exit;
      }
    }
    oss_fs_raw = oss_fs.get();
    fs = std::move(oss_fs);
  }

  // P38-5: Align BandwidthGovernor per-mount key with `file_reader.cpp`
  // (`SharedPrefetchPool::mount_id_for_ptr(oss_fs_raw)`) and wire live
  // `MultiMountControlPlane::update_mount_options()` updates into
  // LiveConfigRegistry, BandwidthGovernor, and MountpointQosController.
  if (oss_fs_raw != nullptr) {
    const uint64_t mount_key =
        OssFileSystem::SharedPrefetchPool::mount_id_for_ptr(oss_fs_raw);
    if (FLAGS_bandwidth_limit_mb > 0) {
      OssFileSystem::BandwidthGovernor::global().set_mount_limit_bps(
          mount_key, FLAGS_bandwidth_limit_mb * 1024ULL * 1024ULL);
    }
    OssFileSystem::MultiMountControlPlane::global().set_option_update_callback(
        [mount_key](const std::string & /*slot_id*/,
                    const std::map<std::string, std::string> &updates) {
          for (const auto &kv : updates) {
            if (kv.first == "bandwidth_limit_mb") {
              char *ep = nullptr;
              unsigned long long mb =
                  std::strtoull(kv.second.c_str(), &ep, 10);
              if (ep && *ep == '\0') {
                uint64_t bps = static_cast<uint64_t>(mb) * 1024ULL * 1024ULL;
                OssFileSystem::BandwidthGovernor::global().set_limit_bps(bps);
                OssFileSystem::BandwidthGovernor::global().set_mount_limit_bps(
                    mount_key, bps);
              }
            } else if (kv.first.rfind("qos.", 0) == 0) {
              std::string qspec = kv.first.substr(4) + "=" + kv.second;
              (void)OssFileSystem::MountpointQosController::global().apply_spec(
                  qspec);
            } else {
              char *ep = nullptr;
              long long v = std::strtoll(kv.second.c_str(), &ep, 10);
              if (ep && *ep == '\0') {
                (void)OssFileSystem::LiveConfigRegistry::global().set(
                    kv.first, static_cast<int64_t>(v));
              }
            }
          }
        });
  }

  // P63 (G63-P0-01 / G63-P1-22): Run DiskQuotaProbeService & SharedLoopRegistry
  // host watchdogs STRICTLY AFTER daemonize() (fork) so child daemon retains
  // live worker threads, and ungate watchdogs from --temp_dir!
  if (!FLAGS_temp_dir.empty()) {
    if (const char *sl_env = ::getenv("OSSFS2_STORAGE_LIMIT_BYTES");
        sl_env && sl_env[0] != '\0') {
      uint64_t sl_bytes = std::strtoull(sl_env, nullptr, 10);
      if (sl_bytes > 0) {
        OssFileSystem::DiskQuotaProbeService::global().set_storage_limit_bytes(
            sl_bytes);
      }
    }
    OssFileSystem::MountInstanceManager::global()
        .configure_auto_staging_rebalance(FLAGS_temp_dir, 8ULL * 1024 * 1024);
    size_t active_mounts = std::max<size_t>(
        1, OssFileSystem::MountInstanceManager::global().active_mount_count() + 1);
    uint64_t auto_quota =
        OssFileSystem::StagingFsGuard::reconfigure_auto_quota_shares(
            FLAGS_temp_dir, static_cast<uint32_t>(active_mounts),
            8ULL * 1024 * 1024);
    if (auto_quota > 0) {
      struct stat td_st {};
      if (::stat(FLAGS_temp_dir.c_str(), &td_st) == 0) {
        std::string conflict_detail;
        if (!OssFileSystem::StagingFsGuard::register_or_check_dev_domain_budget(
                static_cast<uint64_t>(td_st.st_dev), "staging", auto_quota,
                &conflict_detail)) {
          OssFileSystem::Metric::record_pool_alert("staging_quota_conflict");
          LOG_WARN(
              "StagingFsGuard detected (st_dev, domain) budget mismatch: `",
              conflict_detail);
        }
      }
      const uint64_t total_quota =
          (auto_quota <= UINT64_MAX / active_mounts)
              ? (auto_quota * active_mounts)
              : UINT64_MAX;
      OssFileSystem::MountInstanceManager::global()
          .shared_quota()
          .set_total_limit(total_quota);
      LOG_INFO(
          "StagingFsGuard applied auto staging quota for ` (shares=`): per_mount=` MiB total=` MiB",
          FLAGS_temp_dir, active_mounts, auto_quota >> 20, total_quota >> 20);
    }
  }
  {
    static std::atomic<uint64_t> g_last_watchdog_log_bytes{0};
    static std::once_flag g_watchdog_once;
    std::call_once(g_watchdog_once, [mount_alias_key]() {
      const std::string host_ip =
          OssFileSystem::discover_routable_host_ip(/*prefer_ipv6=*/false);
      const uint64_t start_sec = static_cast<uint64_t>(::time(nullptr));
      OssFileSystem::Metric::register_extra_metrics_provider(
          [mount_alias_key](std::string &out) {
            out += "# TYPE ossfs2_runtime_log_dir_bytes gauge\n";
            out += "ossfs2_runtime_log_dir_bytes " +
                   std::to_string(
                       g_last_watchdog_log_bytes.load(std::memory_order_relaxed)) +
                   "\n";
            if (!OssFileSystem::get_daemon_heartbeat_json().empty()) {
              out += "# TYPE ossfs2_host_heartbeat_ready gauge\n";
              out += "ossfs2_host_heartbeat_ready 1\n";
            }
            const std::string resolved_alias =
                OssFileSystem::Metric::sanitize_prom_label_value(
                    g_mount_alias_policy().resolve(mount_alias_key), 64);
            out += "# TYPE ossfs2_metric_mount_alias_info gauge\n";
            out += "ossfs2_metric_mount_alias_info{alias=\"" + resolved_alias +
                   "\"} 1\n";
            out += "# TYPE ossfs2_metric_alias_active_slots gauge\n";
            out += "ossfs2_metric_alias_active_slots " +
                   std::to_string(g_mount_alias_policy().active_slots()) + "\n";
            out += "# TYPE ossfs2_metric_alias_overflow_total counter\n";
            out += "ossfs2_metric_alias_overflow_total " +
                   std::to_string(g_mount_alias_policy().overflow_count()) +
                   "\n";
          });
      (void)OssFileSystem::SharedLoopRegistry::global().register_task(
          "host_watchdogs", 60000ULL, [host_ip, start_sec]() {
            auto km = OssFileSystem::KmodMonitor::sample();
            if (km.version_drift) {
              OssFileSystem::Metric::record_pool_alert("kmod_version_drift");
            }
            if (km.remaining_vduse_num > 0) {
              OssFileSystem::Metric::record_pool_alert("orphan_vduse_dev");
            }
            auto rm = OssFileSystem::RuntimeMonitor::scan_log_dirs(
                {FLAGS_log_dir.empty() ? std::string("/var/log/ossfs2")
                                       : FLAGS_log_dir},
                256);
            g_last_watchdog_log_bytes.store(rm.total_log_bytes,
                                            std::memory_order_relaxed);
            OssFileSystem::HeartBeat::Payload hb;
            hb.hostname = host_ip.empty() ? std::string("localhost") : host_ip;
            hb.version = OssFileSystem::ossfs2_version_id()
                             ? OssFileSystem::ossfs2_version_id()
                             : "unknown";
            hb.pid = static_cast<int64_t>(::getpid());
            hb.active_mounts =
                OssFileSystem::MountInstanceManager::global()
                    .active_mount_count();
            hb.remaining_vduse = km.remaining_vduse_num;
            hb.log_bytes = rm.total_log_bytes;
            const uint64_t now_s = static_cast<uint64_t>(::time(nullptr));
            hb.uptime_sec = (now_s >= start_sec) ? (now_s - start_sec) : 0;
            std::string json =
                OssFileSystem::HeartBeat::format_redacted_json(hb);
            OssFileSystem::set_daemon_heartbeat_json(std::move(json));
          });
    });
  }

  // P35-1: Open crash-consistent MmapNodeTable (+ WAL) when configured so live
  // inode mutations and FUSE oplog dedup persist cleanly across restarts.
  if (oss_fs_raw && !FLAGS_node_table_mmap_path.empty()) {
    int mrc = oss_fs_raw->open_mmap_node_table(
        FLAGS_node_table_mmap_path, FLAGS_node_table_mmap_path + ".wal");
    if (mrc != 0) {
      LOG_WARN("Failed to open MmapNodeTable at `: err=`",
               FLAGS_node_table_mmap_path, mrc);
    } else {
      LOG_INFO("Opened crash-consistent MmapNodeTable at `",
               FLAGS_node_table_mmap_path);
    }
  }

  if (FLAGS_metrics_port > 0) {
    if (FLAGS_enable_ebpf_fuse_metrics) {
      std::string ebpf_err;
      int erc = OssFileSystem::NativeEbpfFuseCollector::global().start(
          "", &ebpf_err);
      if (erc == 0) {
        LOG_INFO("Started continuous daemon NativeEbpfFuseCollector for /metrics");
      } else {
        LOG_WARN("NativeEbpfFuseCollector unavailable (rc=`, `); /metrics will "
                 "export idle eBPF gauges",
                 erc, ebpf_err);
      }
    }
    ScopedBlockAllSignal block_http_signals;
    http_server_thread.reset(
        new std::thread([&]() { start_http_server(is_stopping); }));
    LOG_INFO("http server started");
  }

  // P65 (G63-P0-26): Restore persisted PreMountGuardFs placeholder/proxy state
  // if present in temp_dir before accepting requests.
  if (oss_fs_raw && !FLAGS_temp_dir.empty()) {
    DIR *pdir = ::opendir(FLAGS_temp_dir.c_str());
    if (pdir) {
      while (struct dirent *de = ::readdir(pdir)) {
        std::string nm(de->d_name);
        if (nm.rfind("premount_proxy_", 0) == 0 &&
            nm.size() > 6 && nm.compare(nm.size() - 6, 6, ".state") == 0) {
          std::string spath = FLAGS_temp_dir + "/" + nm;
          if (oss_fs_raw->premount_guard().load_state_from_file(spath) == 0) {
            LOG_INFO("Restored PreMountGuardFs state from `", spath);
            break;
          }
        }
      }
      ::closedir(pdir);
    }
  }

  // P65 (G63-P0-23): Parse FUSE options (timeouts, QoS, deny filters, direct_io,
  // ignore_fsync/ignore_flush) BEFORE dispatching VDUSE or vhost-user so
  // non-/dev/fuse transports honor the full option surface!
  parse_fuse_options();

  // P11-1: Real Linux 7.3+ kernel VDUSE Virtio-FS transport (zero /dev/fuse).
  if (!FLAGS_vduse_dev.empty()) {
    std::string tag =
        FLAGS_vduse_tag.empty() ? FLAGS_vduse_dev : FLAGS_vduse_tag;
    std::string mnt_path =
        !g_mountpoint.empty()
            ? g_mountpoint
            : (fuse_opts.mountpoint ? std::string(fuse_opts.mountpoint)
                                    : std::string());
    if (mnt_path.empty()) {
      LOG_ERROR("VDUSE mount requires a non-empty mountpoint");
      err = -EINVAL;
      goto exit;
    }

    const std::string vduse_dev_path = "/dev/vduse/" + FLAGS_vduse_dev;
    const bool vduse_preexisting = (::access(vduse_dev_path.c_str(), F_OK) == 0);
    const std::string vduse_slot_path =
        "/tmp/ossfs2_vduse_" + FLAGS_vduse_dev + ".slot";
    const std::string vduse_handles_path =
        "/tmp/ossfs2_vduse_" + FLAGS_vduse_dev + ".handles";
    if (!vduse_preexisting) {
      ::unlink(vduse_slot_path.c_str());
      ::unlink(vduse_handles_path.c_str());
    }
    OssFileSystem::MmapPersistSlotTable vduse_slot_table;
    size_t vduse_recovered_inodes = 0;
    if (vduse_slot_table.open_or_create(vduse_slot_path, 65536) == 0) {
      if (vduse_preexisting && oss_fs_raw &&
          vduse_slot_table.active_slot_count() > 0) {
        vduse_recovered_inodes =
            oss_fs_raw->recover_inodes_from_persist_table(vduse_slot_table);
        LOG_INFO(
            "VDUSE reconnect recovered ` inodes from persist slot table `",
            vduse_recovered_inodes, vduse_slot_path);
      }
    } else {
      LOG_WARN("Failed to open VDUSE persist slot table `", vduse_slot_path);
    }

    uint32_t eff_vduse_queues = FLAGS_vduse_queues;
    {
      auto topo = OssFileSystem::NumaAffinityScheduler::instance().topology();
      if (!topo.nodes.empty() && !topo.nodes[0].cpus.empty() &&
          gflags::GetCommandLineFlagInfoOrDie("vduse_queues").is_default) {
        // P54 (P2-26): Divide total target queues by NUMA node count BEFORE
        // computing per-NUMA nearest divisor so multi-NUMA hosts do not double
        // over-provision VQs!
        size_t target_per_numa = std::max<size_t>(
            1u, (eff_vduse_queues + topo.nodes.size() - 1u) / topo.nodes.size());
        size_t per_numa = OssFileSystem::NumaAffinityScheduler::
            compute_nearest_divisor_vq_per_numa(topo.nodes[0].cpus.size(),
                                                target_per_numa);
        eff_vduse_queues = static_cast<uint32_t>(
            std::clamp<size_t>(per_numa * topo.nodes.size(), 1, 16));
      }
    }
    OssFileSystem::OssFsVirtioBridge bridge(oss_fs_raw);
    bridge.set_mount_id(mnt_path);
    bridge.set_direct_io(FLAGS_direct_io);
    const int64_t eff_vduse_entry_ttl = (FLAGS_fuse_entry_timeout == -1)
                                            ? FLAGS_attr_timeout
                                            : FLAGS_fuse_entry_timeout;
    const int64_t eff_vduse_attr_ttl = (FLAGS_fuse_attr_timeout == -1)
                                           ? FLAGS_attr_timeout
                                           : FLAGS_fuse_attr_timeout;
    bridge.set_cache_timeouts(
        static_cast<uint64_t>(std::max<int64_t>(0, eff_vduse_entry_ttl)),
        static_cast<uint64_t>(std::max<int64_t>(0, eff_vduse_attr_ttl)),
        static_cast<uint64_t>(std::max<int64_t>(0, FLAGS_negative_timeout)));
    uint32_t bridge_workers =
        std::clamp<uint32_t>(eff_vduse_queues * 2, 4, 32);
    bridge.start(bridge_workers);

    size_t vduse_reopened_fhs = 0;
    size_t vduse_tombstoned_fhs = 0;
    if (vduse_preexisting) {
      vduse_reopened_fhs = bridge.restore_handles_state(
          vduse_handles_path, &vduse_tombstoned_fhs,
          /*enable_strict_guard=*/true);
      LOG_INFO(
          "VDUSE reconnect handle recovery from `: reopened=` tombstoned=` strict_fh_guard=1",
          vduse_handles_path, vduse_reopened_fhs, vduse_tombstoned_fhs);
    }

    OssFileSystem::virtiofs::VduseVirtioFsServer vduse_srv;
    // P24 (P1-4) + P73 (G71-P0-24): Enforce -o allow_other / -o allow_root,
    // default_permissions, POSIX ACL / HANDLE_KILLPRIV gating, and negotiated
    // FUSE_INIT flag forwarding onto OssFsVirtioBridge.
    const bool vduse_is_hdfs =
        FLAGS_cloud_drive_config.empty() &&
        OssFileSystem::is_hdfs_endpoint(FLAGS_oss_endpoint);
    vduse_srv.set_access_policy(FLAGS_allow_other, FLAGS_allow_root,
                                static_cast<uint32_t>(::geteuid()));
    vduse_srv.set_default_permissions(g_use_default_permissions);
    vduse_srv.set_posix_acl_enabled(g_use_default_permissions &&
                                    FLAGS_enable_xattr);
    vduse_srv.set_handle_killpriv(!vduse_is_hdfs);
    vduse_srv.set_on_init_negotiated([&bridge](uint32_t f1, uint32_t f2) {
      bridge.set_negotiated_init_flags(f1, f2);
    });
    vduse_srv.set_writeback_cache(FLAGS_writeback_cache && !FLAGS_direct_io);
    {
      OssFileSystem::virtiofs::VirtioFsDispatcher::FuseInitParams ip{};
      if (FLAGS_fuse_max_readahead > 0) ip.max_readahead = FLAGS_fuse_max_readahead;
      if (FLAGS_fuse_max_write > 0) ip.max_write = FLAGS_fuse_max_write;
      if (FLAGS_fuse_max_background > 0) {
        ip.max_background = static_cast<uint16_t>(
            std::min<uint32_t>(FLAGS_fuse_max_background, 65535u));
      }
      if (FLAGS_fuse_congestion_threshold > 0) {
        ip.congestion_threshold = static_cast<uint16_t>(
            std::min<uint32_t>(FLAGS_fuse_congestion_threshold, ip.max_background));
      } else {
        ip.congestion_threshold =
            static_cast<uint16_t>(std::max<uint32_t>(1u, (ip.max_background * 3u) / 4u));
      }
      ip.time_gran = 1;
      vduse_srv.set_fuse_init_params(ip);
    }
    std::string verr;
    int vr = vduse_srv.start(
        FLAGS_vduse_dev, tag, eff_vduse_queues,
        bridge.make_direct_handler(), /*auto_attach_vdpa=*/true, &verr,
        [&bridge](std::function<void()> fn) {
          bridge.submit_async(std::move(fn));
        },
        /*allow_reconnect=*/true, /*reconnect_state_path=*/"",
        bridge.make_direct_iov_handler(), FLAGS_vduse_notify_queue);
    if (vr != 0) {
      LOG_ERROR("VduseVirtioFsServer::start failed: ` (`) `", verr, vr,
                OssFileSystem::format_init_error_json(
                    OssFileSystem::InitErrorCode::kVduseControlMissing, verr,
                    -vr));
      bridge.stop();
      vduse_slot_table.close();
      err = vr;
      goto exit;
    }

    if (vduse_srv.reconnected()) {
      OssFileSystem::Metric::mark_metrics_recovered();
      LOG_INFO(
          "VDUSE reconnected to live virtiofs mount (skipping ::mount): dev=/dev/vduse/` tag=` mnt=` recovered_inodes=` reopened_fhs=` tombstoned_fhs=`",
          FLAGS_vduse_dev, tag, mnt_path, vduse_recovered_inodes,
          vduse_reopened_fhs, vduse_tombstoned_fhs);
    } else {
      int mr = -1;
      int last_errno = 0;
      {
        // P23 (P0-12): Suspend PR_SET_IO_FLUSHER around mount(2) so kernel
        // mount allocations do not fail with premature OOM under GFP_NOFS.
        OssFileSystem::ScopedSuspendIoFlusher io_flusher_guard;
        for (int attempt = 0; attempt < 40; ++attempt) {
          mr = ::mount(tag.c_str(), mnt_path.c_str(), "virtiofs",
                       FLAGS_ro ? MS_RDONLY : 0, nullptr);
          if (mr == 0) break;
          last_errno = errno;
          if (last_errno != ENOENT && last_errno != ENODEV &&
              last_errno != EAGAIN) {
            break;
          }
          ::usleep(50000);
        }
      }
      if (mr != 0) {
        LOG_ERROR("mount(-t virtiofs, tag=`, mnt=`) failed: ` (`)", tag,
                  mnt_path, strerror(last_errno), last_errno);
        vduse_srv.stop();
        bridge.stop();
        vduse_slot_table.close();
        err = -last_errno;
        goto exit;
      }
    }

    // P46-11b: Schedule post-init Linux BDI auto-tuning for VDUSE virtiofs
    // mounts (both fresh mount and reconnect) so virtiofs does not stay stuck
    // at Linux's default 128 KiB read_ahead_kb / 1% max_ratio.
    {
      OssFileSystem::FuseBdiTuningConfig vduse_bdi_cfg;
      vduse_bdi_cfg.read_ahead_kb = FLAGS_fuse_bdi_read_ahead_kb;
      vduse_bdi_cfg.max_ratio = FLAGS_fuse_bdi_max_ratio;
      vduse_bdi_cfg.min_ratio = FLAGS_fuse_bdi_min_ratio;
      vduse_bdi_cfg.strict_limit = FLAGS_fuse_bdi_strict_limit;
      const uint32_t vduse_max_ra =
          (FLAGS_fuse_max_readahead > 0)
              ? std::min<uint32_t>(FLAGS_fuse_max_readahead,
                                   4U * 1024U * 1024U)
              : (4U * 1024U * 1024U);
      const bool vduse_writeback = FLAGS_writeback_cache && !FLAGS_direct_io;
      OssFileSystem::schedule_post_init_fuse_bdi_tuning(
          mnt_path, vduse_bdi_cfg, vduse_max_ra, vduse_writeback);
    }

    const std::string vduse_mount_id = "pid-" + std::to_string(::getpid());
    {
      OssFileSystem::MountInstanceDescriptor mdesc;
      mdesc.mount_id = vduse_mount_id;
      mdesc.mountpoint = mnt_path;
      mdesc.backend =
          !FLAGS_cloud_drive_config.empty() ? "clouddrive" : "oss";
      mdesc.bucket = FLAGS_oss_bucket;
      mdesc.transport_endpoint = vduse_srv.transport_endpoint();
      mdesc.transport = OssFileSystem::FuseTransportKind::kVduse;
      mdesc.readonly = FLAGS_ro;
      (void)OssFileSystem::MountInstanceManager::global().register_mount(
          std::move(mdesc));
      OssFileSystem::MountInstanceManager::global().attach_transport(
          vduse_mount_id, &vduse_srv);
      {
        OssFileSystem::MultiMountControlPlane::MountSpec cp_spec;
        cp_spec.mount_id = vduse_mount_id;
        cp_spec.mountpoint = mnt_path;
        cp_spec.backend =
            !FLAGS_cloud_drive_config.empty() ? "clouddrive" : "oss";
        cp_spec.bucket = FLAGS_oss_bucket;
        cp_spec.transport = OssFileSystem::FuseTransportKind::kVduse;
        (void)OssFileSystem::MultiMountControlPlane::global()
            .register_active_slot(cp_spec,
                                  make_control_plane_preflush_cb(&oss_fs_raw));
      }
      OssFileSystem::MountTracer::global().mark_phase(
          OssFileSystem::MountPhase::kReady, 1, mnt_path);
      const std::string vrec_dir =
          FLAGS_temp_dir.empty()
              ? OssFileSystem::MountRecordStore::default_mount_records_dir()
              : (FLAGS_temp_dir + "/mounts");
      OssFileSystem::MountRecordStore vrec_store(vrec_dir);
      (void)vrec_store.archive_dead_pids();
      OssFileSystem::Metric::set_service_ready(true);
      OssFileSystem::MountRecord vmrec;
      vmrec.mount_id = vduse_mount_id;
      vmrec.pid = static_cast<int64_t>(::getpid());
      vmrec.mountpoint = mnt_path;
      vmrec.bucket = FLAGS_oss_bucket;
      vmrec.prefix = FLAGS_oss_bucket_prefix;
      vmrec.backend =
          !FLAGS_cloud_drive_config.empty() ? "clouddrive" : "oss";
      vmrec.transport = "vduse_virtiofs";
      vmrec.started_at_sec = static_cast<int64_t>(::time(nullptr));
      vmrec.updated_at_sec = vmrec.started_at_sec;
      (void)vrec_store.save(vmrec);
    }
    if (oss_fs_raw) {
      oss_fs_raw->set_fuse_transport(&vduse_srv);
    }

    g_vduse_stop_requested = 0;
    struct sigaction vsa {};
    vsa.sa_handler = vduse_stop_signal_handler;
    sigemptyset(&vsa.sa_mask);
    vsa.sa_flags = 0;
    ::sigaction(SIGINT, &vsa, nullptr);
    ::sigaction(SIGTERM, &vsa, nullptr);

    LOG_INFO(
        "Mounted VDUSE Virtio-FS (zero /dev/fuse): dev=/dev/vduse/` tag=` mnt=` reconnected=` notify_q=`",
        FLAGS_vduse_dev, tag, mnt_path, vduse_srv.reconnected() ? 1 : 0,
        vduse_srv.notification_queue_enabled() ? 1 : 0);

    completed = 0;
    if (!FLAGS_f) {
      ssize_t wn = ::write(pipefd, &completed, sizeof(completed));
      (void)wn;
    }

    uint64_t vduse_ticks = 0;
    while (!g_vduse_stop_requested && !vduse_srv.destroy_requested()) {
      ::usleep(50000);
      if (++vduse_ticks % 10 == 0) {
        if (vduse_slot_table.is_open() && oss_fs_raw) {
          (void)oss_fs_raw->checkpoint_inodes_to_persist_table(
              &vduse_slot_table);
        }
        (void)bridge.save_handles_state(vduse_handles_path);
      }
    }

    LOG_INFO("Unmounting VDUSE Virtio-FS mountpoint `...", mnt_path);
    OssFileSystem::Metric::set_service_ready(false);
    OssFileSystem::cancel_post_init_fuse_bdi_tuning();
    bool clean_umount = true;
    if (::umount2(mnt_path.c_str(), 0) != 0) {
      if (errno != EINVAL && errno != ENOENT) {
        clean_umount = false;
        LOG_WARN("umount2(`) returned errno=`, falling back to MNT_DETACH",
                 mnt_path, errno);
        (void)::umount2(mnt_path.c_str(), MNT_DETACH);
      }
    }
    auto vstats = vduse_srv.stats();
    LOG_INFO(
        "VDUSE Virtio-FS session stats: reqs=` ctrl=` iotlb_miss=` iotlb_evict=` umem=` irqs=` irq_sup=` indirect=` scatter_zc=` replays=` notifies=` in_bytes=` out_bytes=` errs=`",
        vstats.requests_total, vstats.control_msgs, vstats.iotlb_misses,
        vstats.iotlb_evictions, vstats.umem_regions, vstats.irq_injects,
        vstats.irq_suppressed, vstats.indirect_descs,
        vstats.scatter_zero_copy_ops, vstats.inflight_replays,
        vstats.notifications_sent, vstats.bytes_in, vstats.bytes_out,
        vstats.errors);
    OssFileSystem::MultiMountControlPlane::global().remove_slot(vduse_mount_id);
    OssFileSystem::MountInstanceManager::global().unregister_mount(
        vduse_mount_id);
    vduse_srv.stop();
    // P65 (G63-P0-22): Flush dirty inodes inside a dedicated Photon thread
    // (NEVER directly on the non-Photon main thread, which SIGSEGVs/deadlocks
    // on Photon sync primitives!).
    if (oss_fs_raw) {
      std::thread vduse_flush_th([&]() {
        photon::block_all_signal();
        photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE);
        DEFER(photon::fini());
        int fr = oss_fs_raw->flush_all_dirty_inodes();
        if (fr < 0) {
          LOG_WARN("VDUSE post-umount flush_all_dirty_inodes returned `", fr);
        }
      });
      vduse_flush_th.join();
      oss_fs_raw->set_shutdown_requests_drained(clean_umount &&
                                                vduse_srv.last_drain_clean());
      oss_fs_raw->detach_fuse_transport();
    }
    bridge.stop();
    vduse_slot_table.close();
    if (clean_umount && vduse_srv.last_drain_clean()) {
      ::unlink(vduse_slot_path.c_str());
      ::unlink(vduse_handles_path.c_str());
    }
    err = 0;
    goto exit;
  }

  // Production QEMU / Cloud-Hypervisor / Kata `vhost-user-fs` transport
  // (zero /dev/fuse, guest VMs mount via `mount -t virtiofs <tag> /mnt`).
  if (!FLAGS_vhost_user_socket.empty()) {
    std::string tag =
        FLAGS_vhost_user_tag.empty() ? "ossfs2" : FLAGS_vhost_user_tag;
    uint32_t eff_vhost_queues = FLAGS_vhost_user_queues;
    {
      auto topo = OssFileSystem::NumaAffinityScheduler::instance().topology();
      if (!topo.nodes.empty() && !topo.nodes[0].cpus.empty() &&
          gflags::GetCommandLineFlagInfoOrDie("vhost_user_queues").is_default) {
        // P54 (P2-26): Compute target_per_numa before nearest-divisor sizing.
        size_t target_per_numa = std::max<size_t>(
            1u, (eff_vhost_queues + topo.nodes.size() - 1u) / topo.nodes.size());
        size_t per_numa = OssFileSystem::NumaAffinityScheduler::
            compute_nearest_divisor_vq_per_numa(topo.nodes[0].cpus.size(),
                                                target_per_numa);
        eff_vhost_queues = static_cast<uint32_t>(
            std::clamp<size_t>(per_numa * topo.nodes.size(), 1, 16));
      }
    }
    OssFileSystem::OssFsVirtioBridge bridge(oss_fs_raw);
    bridge.set_mount_id(!g_mountpoint.empty() ? g_mountpoint
                                              : ("virtiofs:" + tag));
    bridge.set_direct_io(FLAGS_direct_io);
    const int64_t eff_vhost_entry_ttl = (FLAGS_fuse_entry_timeout == -1)
                                            ? FLAGS_attr_timeout
                                            : FLAGS_fuse_entry_timeout;
    const int64_t eff_vhost_attr_ttl = (FLAGS_fuse_attr_timeout == -1)
                                           ? FLAGS_attr_timeout
                                           : FLAGS_fuse_attr_timeout;
    bridge.set_cache_timeouts(
        static_cast<uint64_t>(std::max<int64_t>(0, eff_vhost_entry_ttl)),
        static_cast<uint64_t>(std::max<int64_t>(0, eff_vhost_attr_ttl)),
        static_cast<uint64_t>(std::max<int64_t>(0, FLAGS_negative_timeout)));
    bridge.set_snapshot_identity(FLAGS_oss_bucket, FLAGS_oss_bucket_prefix);
    uint32_t bridge_workers =
        std::clamp<uint32_t>(eff_vhost_queues * 2, 4, 16);
    bridge.start(bridge_workers);

    OssFileSystem::virtiofs::VhostUserFsServer vhost_srv;
    const bool vhost_is_hdfs =
        FLAGS_cloud_drive_config.empty() &&
        OssFileSystem::is_hdfs_endpoint(FLAGS_oss_endpoint);
    vhost_srv.set_access_policy(FLAGS_allow_other, FLAGS_allow_root,
                                static_cast<uint32_t>(::geteuid()));
    vhost_srv.set_default_permissions(g_use_default_permissions);
    vhost_srv.set_posix_acl_enabled(g_use_default_permissions &&
                                    FLAGS_enable_xattr);
    vhost_srv.set_handle_killpriv(!vhost_is_hdfs);
    vhost_srv.set_on_init_negotiated([&bridge](uint32_t f1, uint32_t f2) {
      bridge.set_negotiated_init_flags(f1, f2);
    });
    vhost_srv.set_snapshot_mount_options_mutex(
        &OssFileSystem::MultiMountControlPlane::global().option_update_mutex());
    // P27 (P1-8) + P76 (G71-P1-17): Derive container-aware effective-CPU QoS
    // limits when --vhost_user_enable_qos=true (0 = auto-derive; set
    // --vhost_user_enable_qos=false for unlimited) and reject invalid
    // mount_inflight_limit > global_inflight_limit upfront with -EINVAL.
    const uint32_t eff_cpus_vhost = std::max<uint32_t>(
        1u, static_cast<uint32_t>(
                OssFileSystem::probe_effective_cpus_cached(250).effective_cpus));
    const uint64_t eff_global_inflight =
        !FLAGS_vhost_user_enable_qos
            ? FLAGS_vhost_user_global_inflight_limit
            : ((FLAGS_vhost_user_global_inflight_limit > 0)
                   ? FLAGS_vhost_user_global_inflight_limit
                   : std::max<uint64_t>(
                         256ULL, static_cast<uint64_t>(eff_cpus_vhost) * 2ULL));
    const uint64_t eff_mount_inflight =
        !FLAGS_vhost_user_enable_qos
            ? FLAGS_vhost_user_mount_inflight_limit
            : ((FLAGS_vhost_user_mount_inflight_limit > 0)
                   ? FLAGS_vhost_user_mount_inflight_limit
                   : std::max<uint64_t>(64ULL, eff_global_inflight / 4ULL));
    if (eff_global_inflight > 0 && eff_mount_inflight > eff_global_inflight) {
      LOG_ERROR(
          "Invalid vhost-user QoS limits: mount_inflight_limit (`) > "
          "global_inflight_limit (`)",
          eff_mount_inflight, eff_global_inflight);
      bridge.stop();
      err = -EINVAL;
      goto exit;
    }
    OssFileSystem::virtiofs::VhostUserFsServer::set_global_inflight_limit(
        eff_global_inflight);
    vhost_srv.set_device_state_callbacks(
        [&bridge]() { return bridge.serialize_full_state_archive(); },
        [&bridge](std::string_view payload) {
          return bridge.restore_full_state_archive(payload);
        });
    vhost_srv.set_writeback_cache(FLAGS_writeback_cache && !FLAGS_direct_io);
    vhost_srv.set_advertise_notify_on_empty(FLAGS_vhost_user_notify_on_empty);
    {
      OssFileSystem::virtiofs::VirtioFsDispatcher::FuseInitParams ip{};
      if (FLAGS_fuse_max_readahead > 0) ip.max_readahead = FLAGS_fuse_max_readahead;
      if (FLAGS_fuse_max_write > 0) ip.max_write = FLAGS_fuse_max_write;
      if (FLAGS_fuse_max_background > 0) {
        ip.max_background = static_cast<uint16_t>(
            std::min<uint32_t>(FLAGS_fuse_max_background, 65535u));
      }
      if (FLAGS_fuse_congestion_threshold > 0) {
        ip.congestion_threshold = static_cast<uint16_t>(
            std::min<uint32_t>(FLAGS_fuse_congestion_threshold, ip.max_background));
      } else {
        ip.congestion_threshold =
            static_cast<uint16_t>(std::max<uint32_t>(1u, (ip.max_background * 3u) / 4u));
      }
      ip.time_gran = 1;
      vhost_srv.set_fuse_init_params(ip);
    }
    std::string verr;
    int vr = vhost_srv.start(
        FLAGS_vhost_user_socket, tag, eff_vhost_queues,
        bridge.make_direct_handler(), &verr,
        [&bridge](std::function<void()> fn) {
          bridge.submit_async(std::move(fn));
        },
        bridge.make_direct_iov_handler(), FLAGS_vhost_user_notify_queue);
    if (vr != 0) {
      LOG_ERROR("VhostUserFsServer::start failed: ` (`)", verr, vr);
      bridge.stop();
      err = vr;
      goto exit;
    }
    vhost_srv.set_mount_inflight_limit(eff_mount_inflight);

    const std::string vhost_mount_id = "pid-" + std::to_string(::getpid());
    {
      OssFileSystem::MountInstanceDescriptor mdesc;
      mdesc.mount_id = vhost_mount_id;
      mdesc.mountpoint =
          !g_mountpoint.empty() ? g_mountpoint : ("virtiofs:" + tag);
      mdesc.backend =
          !FLAGS_cloud_drive_config.empty() ? "clouddrive" : "oss";
      mdesc.bucket = FLAGS_oss_bucket;
      mdesc.transport_endpoint = vhost_srv.transport_endpoint();
      mdesc.transport = OssFileSystem::FuseTransportKind::kVhostUser;
      mdesc.readonly = FLAGS_ro;
      (void)OssFileSystem::MountInstanceManager::global().register_mount(
          std::move(mdesc));
      OssFileSystem::MountInstanceManager::global().attach_transport(
          vhost_mount_id, &vhost_srv);
      {
        OssFileSystem::MultiMountControlPlane::MountSpec cp_spec;
        cp_spec.mount_id = vhost_mount_id;
        cp_spec.mountpoint =
            !g_mountpoint.empty() ? g_mountpoint : ("virtiofs:" + tag);
        cp_spec.backend =
            !FLAGS_cloud_drive_config.empty() ? "clouddrive" : "oss";
        cp_spec.bucket = FLAGS_oss_bucket;
        cp_spec.transport = OssFileSystem::FuseTransportKind::kVhostUser;
        (void)OssFileSystem::MultiMountControlPlane::global()
            .register_active_slot(cp_spec,
                                  make_control_plane_preflush_cb(&oss_fs_raw));
      }
      OssFileSystem::MountTracer::global().mark_phase(
          OssFileSystem::MountPhase::kReady, 1,
          !g_mountpoint.empty() ? g_mountpoint : ("virtiofs:" + tag));
      const std::string hrec_dir =
          FLAGS_temp_dir.empty()
              ? OssFileSystem::MountRecordStore::default_mount_records_dir()
              : (FLAGS_temp_dir + "/mounts");
      OssFileSystem::MountRecordStore hrec_store(hrec_dir);
      (void)hrec_store.archive_dead_pids();
      OssFileSystem::Metric::set_service_ready(true);
      OssFileSystem::MountRecord hmrec;
      hmrec.mount_id = vhost_mount_id;
      hmrec.pid = static_cast<int64_t>(::getpid());
      hmrec.mountpoint =
          !g_mountpoint.empty() ? g_mountpoint : ("virtiofs:" + tag);
      hmrec.bucket = FLAGS_oss_bucket;
      hmrec.prefix = FLAGS_oss_bucket_prefix;
      hmrec.backend =
          !FLAGS_cloud_drive_config.empty() ? "clouddrive" : "oss";
      hmrec.transport = "vhost_user_fs";
      hmrec.started_at_sec = static_cast<int64_t>(::time(nullptr));
      hmrec.updated_at_sec = hmrec.started_at_sec;
      (void)hrec_store.save(hmrec);
    }
    if (oss_fs_raw) {
      oss_fs_raw->set_fuse_transport(&vhost_srv);
    }

    g_vduse_stop_requested = 0;
    struct sigaction vsa {};
    vsa.sa_handler = vduse_stop_signal_handler;
    sigemptyset(&vsa.sa_mask);
    vsa.sa_flags = 0;
    ::sigaction(SIGINT, &vsa, nullptr);
    ::sigaction(SIGTERM, &vsa, nullptr);

    LOG_INFO(
        "Listening vhost-user-fs backend (zero /dev/fuse): socket=` tag=` queues=` notify_q=`",
        FLAGS_vhost_user_socket, tag, eff_vhost_queues,
        FLAGS_vhost_user_notify_queue ? 1 : 0);

    completed = 0;
    if (!FLAGS_f) {
      ssize_t wn = ::write(pipefd, &completed, sizeof(completed));
      (void)wn;
    }

    while (!g_vduse_stop_requested) {
      ::usleep(50000);
    }

    LOG_INFO("Stopping vhost-user-fs backend on `...", FLAGS_vhost_user_socket);
    OssFileSystem::Metric::set_service_ready(false);
    vhost_srv.begin_unmount_drain();
    const bool vhost_drained = vhost_srv.drain_all_vrings(5000);
    if (oss_fs_raw) {
      oss_fs_raw->set_shutdown_requests_drained(vhost_drained);
      oss_fs_raw->detach_fuse_transport();
    }
    OssFileSystem::MultiMountControlPlane::global().remove_slot(vhost_mount_id);
    OssFileSystem::MountInstanceManager::global().unregister_mount(
        vhost_mount_id);
    auto vstats = vhost_srv.stats();
    LOG_INFO(
        "vhost-user-fs session stats: reqs=` ctrl=` sessions=` calls=` call_sup=` indirect=` scatter_zc=` notifies=` in_bytes=` out_bytes=` errs=`",
        vstats.requests_total, vstats.control_msgs, vstats.client_sessions,
        vstats.call_signals, vstats.call_suppressed, vstats.indirect_descs,
        vstats.scatter_zero_copy_ops, vstats.notifications_sent,
        vstats.bytes_in, vstats.bytes_out, vstats.errors);
    vhost_srv.stop();
    if (oss_fs_raw != nullptr) {
      std::thread flush_th([&]() {
        photon::block_all_signal();
        photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE);
        DEFER(photon::fini());
        int fr = oss_fs_raw->flush_all_dirty_inodes();
        if (fr < 0) {
          LOG_WARN("vhost-user-fs shutdown flush_all_dirty_inodes returned `",
                   fr);
        }
      });
      flush_th.join();
    }
    bridge.stop();
    err = 0;
    goto exit;
  }

  set_fuse_ll_fs(fs.get());
  fs_ops_ll = get_fuse_ll_oper();

  if (FLAGS_cloud_drive_config.empty() &&
      OssFileSystem::is_hdfs_endpoint(FLAGS_oss_endpoint)) {
    enable_fuse_ll_xattr_and_lock();
    LOG_INFO("HDFS mode: xattr/lock fuse hooks enabled");
  } else if (!FLAGS_cloud_drive_config.empty()) {
    enable_fuse_ll_cloud_drive_ops();
    LOG_INFO("Cloud drive mode: read-only xattr & copy_file_range fuse hooks enabled");
  } else {
    // P20 (P0-3) + P30 (P1): Enable native OSS POSIX xattr, copy_file_range,
    // and advisory POSIX/BSD locks (unless stateless --fuse_no_open disables
    // open/locks).
    enable_fuse_ll_oss_posix_ops(FLAGS_enable_xattr,
                                 !(FLAGS_fuse_no_open && FLAGS_ro));
  }
  if (FLAGS_fuse_no_open && FLAGS_ro) {
    enable_fuse_ll_no_open();
    LOG_INFO("Read-only stateless FUSE_NO_OPEN_SUPPORT enabled (open/flush/release hooks disabled)");
  }
  if (FLAGS_fuse_no_opendir && FLAGS_ro) {
    enable_fuse_ll_no_opendir();
    LOG_INFO("Read-only stateless FUSE_NO_OPENDIR_SUPPORT enabled (opendir/releasedir hooks disabled)");
  }
  if (FLAGS_fuse_skip_access &&
      !(FLAGS_cloud_drive_config.empty() &&
        OssFileSystem::is_hdfs_endpoint(FLAGS_oss_endpoint))) {
    disable_fuse_ll_access();
    LOG_INFO("Non-HDFS FUSE_ACCESS hook disabled (--fuse_skip_access=true; kernel handles access(2) without upcalls)");
  }

  {
    auto t0 = std::chrono::steady_clock::now();
    if ((session = fuse_session_new(
             &args, fs_ops_ll, sizeof(struct fuse_lowlevel_ops), fs.get())) ==
        nullptr) {
      LOG_ERROR("fuse_session_new failed with error: `", strerror(errno));
      goto exit;
    }

    if (fuse_set_signal_handlers(session) != 0) {
      LOG_ERROR("set_signal_handlers failed with error: `", strerror(errno));
      goto sighandler_error;
    }

    if (fs_options.storage_backend ==
        OssFileSystem::IObjStore::StorageBackend::kCloudDrive) {
      OssFileSystem::clouddrive::set_fuse_telemetry_provider([oss_fs_raw]() {
        const auto rt = get_fuse_runtime_telemetry();
        OssFileSystem::clouddrive::FuseTelemetrySnapshot snap;
        snap.valid = true;
        snap.uring_ops = rt.uring_ops;
        snap.dev_fuse_ops = rt.dev_fuse_ops;
        snap.uring_async_offloaded = rt.uring_async_offloaded;
        snap.uring_async_inline_fallbacks = rt.uring_async_inline_fallbacks;
        snap.uring_async_workers = rt.uring_async_workers;
        snap.uring_async_in_flight = rt.uring_async_in_flight;
        snap.uring_negotiated = rt.uring_negotiated;
        snap.uring_bufpool_negotiated = rt.uring_bufpool_negotiated;
        snap.uring_kmbuf_negotiated = rt.uring_kmbuf_negotiated;
        snap.pt_attach_hits = rt.passthrough.attach_hits;
        snap.pt_attach_reuses = rt.passthrough.attach_reuses;
        snap.pt_attach_misses = rt.passthrough.attach_misses;
        snap.pt_active_backing_ids = rt.passthrough.active_backing_ids;
        snap.pt_pooled_backing_ids = rt.passthrough.pooled_backing_ids;
        snap.pt_pool_reuses = rt.passthrough.pool_reuses;
        snap.pt_pool_evictions = rt.passthrough.pool_evictions;
        snap.pt_active_handles = rt.passthrough.active_handles;
        snap.pt_peak_active_backing_ids =
            rt.passthrough.peak_active_backing_ids;
        snap.pt_peak_active_handles = rt.passthrough.peak_active_handles;
        snap.pt_fdstore_reuses = rt.passthrough.fdstore_reuses;
        snap.pt_conflict_ebusy = rt.passthrough.conflict_ebusy;
        snap.pt_disabled = rt.passthrough.disabled;
        if (oss_fs_raw) {
          const auto ns = oss_fs_raw->get_notify_store_stats();
          snap.notify_store_injected_ops = ns.injected_ops;
          snap.notify_store_injected_bytes = ns.injected_bytes;
          snap.notify_store_reused_ops = ns.reused_ops;
          snap.notify_store_unused_fast_closes = ns.unused_fast_closes;
          snap.notify_store_skipped_backoff = ns.skipped_backoff;
          snap.notify_store_failed_ops = ns.failed_ops;
          snap.xattr_empty_fastpath_hits = oss_fs_raw->xattr_empty_fastpath_hits();
        }
        return snap;
      });
      struct sigaction hup_sa {};
      hup_sa.sa_handler = clouddrive_sighup_handler;
      sigemptyset(&hup_sa.sa_mask);
      hup_sa.sa_flags = SA_RESTART;
      if (sigaction(SIGHUP, &hup_sa, nullptr) == 0) {
        LOG_INFO("installed SIGHUP cache-forget handler for CloudDrive mount");
      }
    }

    if (FLAGS_enable_test_signal_handler) {
      if (set_one_signal_handler(SIGUSR1, test_handler) != 0) {
        LOG_ERROR("set_test_signal_handlers failed with error: `",
                  strerror(errno));
        goto sighandler_error;
      }
    }

    {
      // P23 (P0-12): Temporarily drop PR_SET_IO_FLUSHER across
      // fuse_session_mount() so kernel mount(2) / fusermount3 allocations can
      // invoke direct reclaim safely.
      OssFileSystem::ScopedSuspendIoFlusher io_flusher_guard;
      if ((fuse_session_mount(session, fuse_opts.mountpoint)) != 0) {
        int mount_errno = errno;
        LOG_ERROR("fuse_session_mount failed with error: ` (`)",
                  strerror(mount_errno),
                  OssFileSystem::format_init_error_json(
                      OssFileSystem::InitErrorCode::kFuseMountFailed,
                      strerror(mount_errno), mount_errno));
        goto mnt_error;
      }
    }
    if (std::getenv("NOTIFY_SOCKET") != nullptr) {
      if (!g_recovered_from_fdstore) {
        std::string fdstore_err;
        int sfd = fuse_session_fd(session);
        if (sfd >= 0 && OssFileSystem::fdstore_send_fuse_fd(
                            sfd, OssFileSystem::kDefaultFuseFdStoreName, "",
                            &fdstore_err)) {
          LOG_INFO("Pushed /dev/fuse fd ` to systemd FDSTORE (`)", sfd,
                   OssFileSystem::kDefaultFuseFdStoreName);
        } else if (!fdstore_err.empty()) {
          LOG_WARN("systemd FDSTORE handoff skipped: `", fdstore_err);
        }
        (void)OssFileSystem::fdstore_notify_ready("mounted");
      } else {
        LOG_INFO(
            "Reusing /dev/fuse fd ` already held in systemd FDSTORE (`)",
            fuse_session_fd(session), OssFileSystem::kDefaultFuseFdStoreName);
      }
    }
    auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
                       std::chrono::steady_clock::now() - t0)
                       .count();
    LOG_INFO("[MountTiming] fuse session setup and mount completed in ` us",
             elapsed);
    {
      const std::string native_mount_id = "pid-" + std::to_string(::getpid());
      const auto native_kind =
          get_fuse_runtime_telemetry().uring_negotiated
              ? OssFileSystem::FuseTransportKind::kFuseIoUring
              : OssFileSystem::FuseTransportKind::kNativeFuse;
      native_transport_view =
          std::make_unique<OssFileSystem::NativeFuseTransportView>(
              native_kind, "/dev/fuse", []() {
                auto tel = get_fuse_runtime_telemetry();
                OssFileSystem::FuseTransportStats ts;
                ts.kind = tel.uring_negotiated
                              ? OssFileSystem::FuseTransportKind::kFuseIoUring
                              : OssFileSystem::FuseTransportKind::kNativeFuse;
                ts.running = true;
                ts.active_queues = tel.uring_negotiated ? 1u : 1u;
                ts.requests_total = tel.uring_ops + tel.dev_fuse_ops;
                return ts;
              });
      OssFileSystem::MountInstanceDescriptor mdesc;
      mdesc.mount_id = native_mount_id;
      mdesc.mountpoint =
          g_mountpoint.empty() ? std::string(fuse_opts.mountpoint ? fuse_opts.mountpoint : "")
                               : g_mountpoint;
      mdesc.backend =
          !FLAGS_cloud_drive_config.empty() ? "clouddrive" : "oss";
      mdesc.bucket = FLAGS_oss_bucket;
      mdesc.transport_endpoint = "/dev/fuse";
      mdesc.transport = native_kind;
      mdesc.readonly = FLAGS_ro;
      (void)OssFileSystem::MountInstanceManager::global().register_mount(
          std::move(mdesc));
      OssFileSystem::MountInstanceManager::global().attach_transport(
          native_mount_id, native_transport_view.get());
      {
        OssFileSystem::MultiMountControlPlane::MountSpec cp_spec;
        cp_spec.mount_id = native_mount_id;
        cp_spec.mountpoint =
            g_mountpoint.empty()
                ? std::string(fuse_opts.mountpoint ? fuse_opts.mountpoint : "")
                : g_mountpoint;
        cp_spec.backend =
            !FLAGS_cloud_drive_config.empty() ? "clouddrive" : "oss";
        cp_spec.bucket = FLAGS_oss_bucket;
        cp_spec.transport = native_kind;
        (void)OssFileSystem::MultiMountControlPlane::global()
            .register_active_slot(cp_spec,
                                  make_control_plane_preflush_cb(&oss_fs_raw));
      }
      // P21 (P1-14) + P22 (P2-2): Record per-mount atomic MountRecord JSON
      // and MountTracer lifecycle milestone.
      OssFileSystem::MountTracer::global().mark_phase(
          OssFileSystem::MountPhase::kReady, 0,
          g_mountpoint.empty()
              ? std::string(fuse_opts.mountpoint ? fuse_opts.mountpoint : "")
              : g_mountpoint);
      const std::string rec_dir =
          FLAGS_temp_dir.empty()
              ? OssFileSystem::MountRecordStore::default_mount_records_dir()
              : (FLAGS_temp_dir + "/mounts");
      OssFileSystem::MountRecordStore rec_store(rec_dir);
      (void)rec_store.archive_dead_pids();
      OssFileSystem::Metric::set_service_ready(true);
      OssFileSystem::MountRecord mrec;
      mrec.mount_id = native_mount_id;
      mrec.pid = static_cast<int64_t>(::getpid());
      mrec.mountpoint =
          g_mountpoint.empty()
              ? std::string(fuse_opts.mountpoint ? fuse_opts.mountpoint : "")
              : g_mountpoint;
      mrec.bucket = FLAGS_oss_bucket;
      mrec.prefix = FLAGS_oss_bucket_prefix;
      mrec.backend =
          !FLAGS_cloud_drive_config.empty() ? "clouddrive" : "oss";
      mrec.transport =
          (native_kind == OssFileSystem::FuseTransportKind::kFuseIoUring)
              ? "fuse_io_uring"
              : "fuse";
      mrec.state = "active";
      mrec.started_at_sec = static_cast<int64_t>(::time(nullptr));
      mrec.updated_at_sec = mrec.started_at_sec;
      (void)rec_store.save(mrec);
    }
  }

  {
    auto total_elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
                             std::chrono::steady_clock::now() - mount_start)
                             .count();
    LOG_INFO("[MountTiming] total mount time: ` us (from entry to mount ready)",
             total_elapsed);
  }

  completed = 0;

  if (!FLAGS_f) {
    (void)write_all_fd(pipefd, &completed, sizeof(completed),
                       "daemon_ready_pipe");
  }

  fs->set_fuse_session(session);
  reset_fuse_loop_handoff_state();

  {  // FDSTORE & smooth upgrade scope (keeps goto mnt_error well-formed).
  bool need_uring_drain_kick = false;
  std::string uring_kick_mountpoint;
  const bool systemd_fdstore_active =
      (std::getenv("NOTIFY_SOCKET") != nullptr) || g_recovered_from_fdstore;
  const std::string fdstore_mp =
      !g_mountpoint.empty() ? g_mountpoint : g_fdstore_mountpoint;
  std::string fdstore_state_dir =
      !FLAGS_log_dir.empty() ? FLAGS_log_dir : "/tmp/ossfs2_fdstore";
  std::string fdstore_init_path;
  std::string fdstore_slot_path;
  std::string fdstore_pt_path;
  OssFileSystem::MmapPersistSlotTable fdstore_slot_table;
  if (systemd_fdstore_active && !fdstore_mp.empty()) {
    (void)::mkdir(fdstore_state_dir.c_str(), 0700);
    fdstore_init_path =
        OssFileSystem::fdstore_init_state_path(fdstore_state_dir, fdstore_mp);
    fdstore_slot_path =
        OssFileSystem::fdstore_slot_table_path(fdstore_state_dir, fdstore_mp);
    fdstore_pt_path = OssFileSystem::fdstore_passthrough_state_path(
        fdstore_state_dir, fdstore_mp);
    if (!g_recovered_from_fdstore) {
      ::unlink(fdstore_pt_path.c_str());
    }
    if (fdstore_slot_table.open_or_create(fdstore_slot_path, 65536) == 0) {
      LOG_INFO("systemd FDSTORE persist slot table ready at ` (active=`)",
               fdstore_slot_path, fdstore_slot_table.active_slot_count());
    } else {
      LOG_WARN("systemd FDSTORE persist slot table failed to open at `",
               fdstore_slot_path);
    }
    set_fuse_init_complete_callback(
        [init_path = fdstore_init_path](const FuseNegotiatedCaps &caps) {
          OssFileSystem::FuseUpgradeState st;
          st.capabilities = OssFileSystem::UpgradeCapabilityVector::current();
          st.proto_major = caps.proto_major;
          st.proto_minor = caps.proto_minor;
          st.max_readahead = caps.max_readahead;
          st.max_write = caps.max_write;
          st.max_background = caps.max_background;
          st.congestion_threshold = caps.congestion_threshold;
          st.splice_read = caps.splice_read;
          st.splice_write = caps.splice_write;
          st.explicit_inval_data = caps.explicit_inval_data;
          st.auto_inval_data = caps.auto_inval_data;
          st.async_dio = caps.async_dio;
          st.writeback_cache = caps.writeback_cache;
          st.direct_io_allow_mmap = caps.direct_io_allow_mmap;
          st.passthrough = caps.passthrough;
          st.io_uring = caps.io_uring;
          st.io_uring_bufpool = caps.io_uring_bufpool;
          st.io_uring_q_depth =
              caps.io_uring
                  ? static_cast<uint32_t>(FLAGS_fuse_io_uring_q_depth)
                  : 0u;
          st.atomic_o_trunc = caps.atomic_o_trunc;
          st.expire_only = caps.expire_only;
          st.no_open = caps.no_open;
          st.no_opendir = caps.no_opendir;
          st.handle_killpriv = caps.handle_killpriv;
          st.handle_killpriv_v1 = caps.handle_killpriv_v1;
          st.handle_killpriv_v2 = caps.handle_killpriv_v2;
          st.posix_locks = caps.posix_locks;
          st.flock_locks = caps.flock_locks;
          st.ioctl_dir = caps.ioctl_dir;
          st.allow_idmap = caps.allow_idmap;
          st.dont_mask = caps.dont_mask;
          std::string save_err;
          if (OssFileSystem::save_upgrade_state_file(init_path, st,
                                                     &save_err)) {
            LOG_INFO("Saved systemd FDSTORE init state to ` (io_uring=` pt=`)",
                     init_path, st.io_uring ? 1 : 0, st.passthrough ? 1 : 0);
          } else {
            LOG_WARN("Failed to save systemd FDSTORE init state `: `",
                     init_path, save_err);
          }
        });
  }

  // If this process was launched by `ossfs2 upgrade`, restore the inode table,
  // re-open legacy file handles, replay synthetic FUSE_INIT into libfuse, and
  // signal readiness BEFORE entering the FUSE loop.
  if (!FLAGS_upgrade_state_file.empty()) {
    // Defer SIGTERM/SIGINT during the pre-ready takeover window so an early
    // signal cannot abort mid-replay before the FUSE loop drain guard is
    // installed (H13).
    sigset_t takeover_block_set, takeover_old_mask;
    sigemptyset(&takeover_block_set);
    sigaddset(&takeover_block_set, SIGTERM);
    sigaddset(&takeover_block_set, SIGINT);
    const bool masked_takeover_sigs =
        (::pthread_sigmask(SIG_BLOCK, &takeover_block_set,
                           &takeover_old_mask) == 0);
    DEFER({
      if (masked_takeover_sigs) {
        ::pthread_sigmask(SIG_SETMASK, &takeover_old_mask, nullptr);
      }
    });

    OssFileSystem::FuseUpgradeState up_state;
    std::string load_err;
    if (!OssFileSystem::load_upgrade_state_file(FLAGS_upgrade_state_file,
                                                &up_state, &load_err)) {
      LOG_ERROR("Smooth upgrade failed to load state file `: `",
                FLAGS_upgrade_state_file, load_err);
      err = -EINVAL;
      goto mnt_error;
    }
    {
      std::string cap_err;
      if (!OssFileSystem::check_upgrade_capability_compatibility(
              up_state.capabilities,
              OssFileSystem::UpgradeCapabilityVector::current(), &cap_err)) {
        LOG_ERROR("Smooth upgrade rejected due to capability mismatch: `",
                  cap_err);
        err = -ENOTSUP;
        goto mnt_error;
      }
    }
    ::unlink(FLAGS_upgrade_state_file.c_str());
    // P35-12: Extract optional StreamingSnapshotArchive (.tar.gz) when
    // --upgrade_archive_dir is configured during smooth upgrade takeover.
    if (!FLAGS_upgrade_archive_dir.empty()) {
      const std::string arch_gz = FLAGS_upgrade_state_file + ".tar.gz";
      if (::access(arch_gz.c_str(), R_OK) == 0) {
        OssFileSystem::StreamingSnapshotArchive::Manifest mf;
        std::string arch_err;
        auto first_entry_check =
            [](const OssFileSystem::StreamingSnapshotArchive::Manifest &m,
               const std::string &first_rel, std::string *verr) -> bool {
          if (m.file_count == 0 || first_rel.empty()) {
            if (verr) *verr = "empty snapshot archive";
            return false;
          }
          if (m.total_uncompressed_bytes > 4ULL * 1024 * 1024 * 1024) {
            if (verr) *verr = "snapshot archive exceeds 4 GiB safety cap";
            return false;
          }
          return true;
        };
        if (OssFileSystem::StreamingSnapshotArchive::extract_to_dir(
                arch_gz, FLAGS_upgrade_archive_dir, &mf, &arch_err, UINT64_MAX,
                UINT64_MAX, first_entry_check, /*allow_overwrite=*/true)) {
          LOG_INFO("Extracted StreamingSnapshotArchive ` (` files) into `",
                   OssFileSystem::log_escaped(arch_gz), mf.file_count,
                   OssFileSystem::log_escaped(FLAGS_upgrade_archive_dir));
          ::unlink(arch_gz.c_str());
        } else {
          LOG_WARN("StreamingSnapshotArchive extract failed for `: `",
                   OssFileSystem::log_escaped(arch_gz),
                   OssFileSystem::log_escaped(arch_err));
        }
      }
    }

    size_t restored_inodes =
        oss_fs_raw->import_upgrade_inodes(up_state.inodes, up_state.next_nodeid);
    // P29 (NEW-P0-18): Restore persisted fcntl/flock POSIX lock state across
    // native FUSE smooth upgrade.
    if (!up_state.posix_locks_blob.empty()) {
      size_t restored_locks =
          OssFileSystem::PosixLockManager::global().deserialize_state(
              up_state.posix_locks_blob);
      LOG_INFO("Smooth upgrade restored ` POSIX/flock locks", restored_locks);
    }
    std::unordered_map<uint64_t, void *> remapped;
    std::vector<FuseLiveHandleInfo> live_info;
    std::unordered_map<uint64_t, void *> remapped_dirs;
    std::vector<FuseLiveDirHandleInfo> live_dir_info;
    size_t reopened_fhs = 0;
    size_t tombstoned_fhs = 0;
    size_t reopened_dir_fhs = 0;
    size_t tombstoned_dir_fhs = 0;
    if (!up_state.open_handles.empty() || !up_state.open_dir_handles.empty()) {
      std::thread reopen_th([&]() {
        photon::block_all_signal();
        photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE);
        DEFER(photon::fini());
        for (const auto &oh : up_state.open_handles) {
          // Strip creation/truncation flags when re-opening a live handle.
          int reopen_flags = oh.flags & ~(O_CREAT | O_EXCL | O_TRUNC);
          if (oh.dead) {
            remapped[oh.old_fh] = nullptr;
            live_info.push_back(
                FuseLiveHandleInfo{oh.old_fh, oh.nodeid, reopen_flags, true});
            tombstoned_fhs++;
            continue;
          }
          void *new_fh = nullptr;
          bool keep_cache = false;
          int orr = fs->open(oh.nodeid, reopen_flags, &new_fh, &keep_cache);
          if (orr == 0 && new_fh != nullptr) {
            remapped[oh.old_fh] = new_fh;
            live_info.push_back(
                FuseLiveHandleInfo{oh.old_fh, oh.nodeid, reopen_flags, false});
            reopened_fhs++;
          } else {
            // Install a nullptr tombstone so subsequent FUSE requests carrying
            // old_fh return -ESTALE (or 0 on flush/release) instead of casting
            // the stale old-process pointer and crashing.
            remapped[oh.old_fh] = nullptr;
            live_info.push_back(
                FuseLiveHandleInfo{oh.old_fh, oh.nodeid, reopen_flags, true});
            tombstoned_fhs++;
            LOG_WARN(
                "Smooth upgrade failed to reopen handle old_fh=` nodeid=` err=`; installed dead tombstone",
                oh.old_fh, oh.nodeid, orr);
          }
        }
        for (const auto &dh : up_state.open_dir_handles) {
          if (dh.dead) {
            remapped_dirs[dh.old_fh] = nullptr;
            live_dir_info.push_back(
                FuseLiveDirHandleInfo{dh.old_fh, dh.nodeid, true});
            tombstoned_dir_fhs++;
            continue;
          }
          struct fuse_file_info dfi {};
          int drr = fs->opendir(dh.nodeid, &dfi);
          if (drr == 0 && dfi.fh != 0) {
            void *new_dh = reinterpret_cast<void *>(dfi.fh);
            if (oss_fs_raw &&
                (dh.offset > 0 || !dh.last_marker.empty() || dh.is_eof ||
                 dh.persistent_fh_id != 0)) {
              OssFileSystem::PersistedDirCursorStore::CursorRecord cur;
              cur.fh = dh.persistent_fh_id;
              cur.dir_nodeid = dh.nodeid;
              cur.offset = dh.offset;
              cur.last_marker_name = dh.last_marker;
              cur.is_eof = dh.is_eof;
              (void)oss_fs_raw->restore_dir_cursor_for_handle(new_dh, cur);
            }
            remapped_dirs[dh.old_fh] = new_dh;
            live_dir_info.push_back(
                FuseLiveDirHandleInfo{dh.old_fh, dh.nodeid, false});
            reopened_dir_fhs++;
          } else {
            remapped_dirs[dh.old_fh] = nullptr;
            live_dir_info.push_back(
                FuseLiveDirHandleInfo{dh.old_fh, dh.nodeid, true});
            tombstoned_dir_fhs++;
            LOG_WARN(
                "Smooth upgrade failed to reopen dir handle old_fh=` nodeid=` err=`; installed dead tombstone",
                dh.old_fh, dh.nodeid, drr);
          }
        }
      });
      reopen_th.join();
    }
    install_upgraded_fuse_handles(remapped, live_info);
    install_upgraded_fuse_dir_handles(remapped_dirs, live_dir_info);
    // Seed passthrough backing_ids & loop thread hint BEFORE
    // replay_fuse_init_for_upgrade() so when FUSE_IO_URING starts ring threads
    // inside _do_init() -> fuse_uring_start(), async pool sizing and
    // passthrough tracking are already active with zero race window.
    set_fuse_loop_threads_hint(FLAGS_fuse_threads);
    if (!up_state.passthrough_backings.empty() ||
        !up_state.open_handles.empty()) {
      std::vector<OssFileSystem::FusePassthroughTracker::UpgradeBackingSnapshot>
          pt_backings;
      pt_backings.reserve(up_state.passthrough_backings.size());
      for (const auto &pb : up_state.passthrough_backings) {
        pt_backings.push_back(
            OssFileSystem::FusePassthroughTracker::UpgradeBackingSnapshot{
                pb.nodeid, pb.backing_id, pb.version, pb.invalidated});
      }
      std::vector<OssFileSystem::FusePassthroughTracker::UpgradeHandleSnapshot>
          pt_handles;
      pt_handles.reserve(up_state.open_handles.size());
      for (const auto &oh : up_state.open_handles) {
        pt_handles.push_back(
            OssFileSystem::FusePassthroughTracker::UpgradeHandleSnapshot{
                oh.old_fh, oh.nodeid, oh.is_passthrough, false});
      }
      restore_fuse_passthrough_from_upgrade(pt_backings, pt_handles);
    }
    OssFileSystem::replay_fuse_init_for_upgrade(session, up_state);
    OssFileSystem::Metric::mark_metrics_recovered();
    if (up_state.io_uring && !get_fuse_negotiated_caps().io_uring) {
      LOG_ERROR(
          "Smooth upgrade FUSE_IO_URING restoration failed after synthetic "
          "FUSE_INIT replay; aborting takeover");
      if (FLAGS_upgrade_ready_fd >= 0) {
        const char err_msg[] = "ERROR: io_uring restore failed\n";
        ssize_t wn = ::write(FLAGS_upgrade_ready_fd, err_msg,
                             sizeof(err_msg) - 1);
        (void)wn;
        ::close(FLAGS_upgrade_ready_fd);
        FLAGS_upgrade_ready_fd = -1;
      }
      err = -EIO;
      goto mnt_error;
    }
    if (up_state.io_uring && !g_upgrade_mountpoint.empty()) {
      need_uring_drain_kick = true;
      uring_kick_mountpoint = g_upgrade_mountpoint;
    }
    LOG_INFO(
        "Smooth upgrade takeover ready: io_uring=` restored_inodes=` reopened_handles=`/` (tombstoned=`) reopened_dir_handles=`/` (tombstoned=`) passthrough_backings=`",
        up_state.io_uring ? 1 : 0, restored_inodes, reopened_fhs,
        up_state.open_handles.size(), tombstoned_fhs, reopened_dir_fhs,
        up_state.open_dir_handles.size(), tombstoned_dir_fhs,
        up_state.passthrough_backings.size());
    if (FLAGS_upgrade_ready_fd >= 0) {
      std::string ok_msg = "OK " + std::to_string(::getpid()) + "\n";
      ssize_t wn =
          ::write(FLAGS_upgrade_ready_fd, ok_msg.data(), ok_msg.size());
      (void)wn;
      ::close(FLAGS_upgrade_ready_fd);
      FLAGS_upgrade_ready_fd = -1;
    }
  } else if (g_recovered_from_fdstore) {
    // Crash-survival takeover via systemd FDSTORE=1: restore persisted inode
    // mappings from A/B MmapPersistSlotTable, enable strict live-handle guard
    // (so stale pre-crash fi->fh pointers safely return -ESTALE / 0 instead of
    // dereferencing dead heap memory), and replay synthetic FUSE_INIT so
    // libfuse sets se->got_init = 1 on the surviving /dev/fuse fd.
    size_t recovered_inodes = 0;
    if (fdstore_slot_table.is_open()) {
      recovered_inodes =
          oss_fs_raw->recover_inodes_from_persist_table(fdstore_slot_table);
    }
    set_fuse_strict_live_handle_guard(true);

    OssFileSystem::FuseUpgradeState fdstore_st;
    std::string load_err;
    bool loaded_init =
        !fdstore_init_path.empty() &&
        OssFileSystem::load_upgrade_state_file(fdstore_init_path, &fdstore_st,
                                               &load_err);
    if (!loaded_init) {
      fdstore_st.passthrough = FLAGS_fuse_passthrough && !FLAGS_writeback_cache;
      fdstore_st.io_uring = (FLAGS_fuse_io_uring == "on");
      fdstore_st.io_uring_bufpool = false;
      fdstore_st.writeback_cache = FLAGS_writeback_cache;
      fdstore_st.direct_io_allow_mmap = FLAGS_fuse_direct_io_allow_mmap;
      LOG_WARN(
          "systemd FDSTORE init state unavailable (`), synthesizing defaults "
          "(io_uring=` passthrough=`)",
          load_err, fdstore_st.io_uring ? 1 : 0, fdstore_st.passthrough ? 1 : 0);
    }
    set_fuse_loop_threads_hint(FLAGS_fuse_threads);
    size_t restored_pt_backings = 0;
    size_t restored_pt_handles = 0;
    if (!fdstore_pt_path.empty() &&
        restore_fuse_passthrough_from_fdstore(
            fdstore_pt_path, &restored_pt_backings, &restored_pt_handles)) {
      LOG_INFO(
          "systemd FDSTORE=1 restored FUSE_PASSTHROUGH state from `: "
          "backings=` handles=`",
          fdstore_pt_path, restored_pt_backings, restored_pt_handles);
    }
    OssFileSystem::replay_fuse_init_for_upgrade(session, fdstore_st);
    OssFileSystem::Metric::mark_metrics_recovered();
    if (fdstore_st.io_uring && !g_fdstore_mountpoint.empty()) {
      need_uring_drain_kick = true;
      uring_kick_mountpoint = g_fdstore_mountpoint;
    }
    LOG_INFO(
        "systemd FDSTORE=1 crash-survival takeover ready: fd=` mp=` "
        "recovered_inodes=` loaded_init=` io_uring=` passthrough=` "
        "pt_backings=` pt_handles=` strict_fh_guard=1",
        fuse_session_fd(session), g_fdstore_mountpoint, recovered_inodes,
        loaded_init ? 1 : 0, fdstore_st.io_uring ? 1 : 0,
        fdstore_st.passthrough ? 1 : 0, restored_pt_backings,
        restored_pt_handles);
    if (std::getenv("NOTIFY_SOCKET") != nullptr) {
      (void)OssFileSystem::fdstore_notify_ready("recovered-fdstore");
    }
  }
  if (systemd_fdstore_active && !fdstore_pt_path.empty()) {
    enable_fuse_passthrough_fdstore_persist(fdstore_pt_path);
  }

  // Start lightweight Smooth Upgrade SCM_RIGHTS UDS listener when enabled.
  {
    const std::string peer_cap_dir =
        FLAGS_temp_dir.empty() ? "/tmp" : FLAGS_temp_dir;
    const std::string peer_mount_key =
        !g_mountpoint.empty()
            ? g_mountpoint
            : (!g_upgrade_mountpoint.empty()
                   ? g_upgrade_mountpoint
                   : (!g_fdstore_mountpoint.empty()
                          ? g_fdstore_mountpoint
                          : (fuse_opts.mountpoint
                                 ? std::string(fuse_opts.mountpoint)
                                 : std::string())));
    uint64_t peer_lock_dev = 0;
    uint64_t peer_lock_ino = 0;
    (void)OssFileSystem::PeerCapabilityRegistry::resolve_mount_lock_identity(
        peer_cap_dir, peer_mount_key, &peer_lock_dev, &peer_lock_ino);
    OssFileSystem::PeerCapabilityRegistry::PersistSchema self_schema;
    self_schema.pid = ::getpid();
    self_schema.lock_dev = peer_lock_dev;
    self_schema.lock_ino = peer_lock_ino;
    auto peer_cap_lease = OssFileSystem::PeerCapabilityRegistry::advertise_self(
        peer_cap_dir, self_schema);
    (void)peer_cap_lease;

    std::string upgrade_sock_path;
    int upgrade_stop_pipe[2] = {-1, -1};
    std::thread upgrade_listener_th;
    std::mutex handoff_mu;
    int handoff_client_fd = -1;
    std::string handoff_state_path;
    bool handoff_is_downgrade = false;
    uint32_t handoff_target_ver = 0;
    uint32_t handoff_target_caps = 0;

  if (FLAGS_enable_admin_server || !FLAGS_upgrade_socket.empty()) {
    if (FLAGS_upgrade_socket.empty()) {
      size_t swept = OssFileSystem::sweep_stale_upgrade_sockets();
      if (swept > 0) {
        LOG_INFO("Swept ` stale smooth upgrade UDS socket(s) from /tmp", swept);
      }
    }
    upgrade_sock_path = FLAGS_upgrade_socket.empty()
                            ? OssFileSystem::default_upgrade_socket_path(
                                  ::getpid())
                            : FLAGS_upgrade_socket;
    if (upgrade_sock_path.size() < sizeof(sockaddr_un::sun_path) &&
        ::pipe2(upgrade_stop_pipe, O_CLOEXEC | O_NONBLOCK) == 0) {
      int listen_fd =
          ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
      if (listen_fd >= 0) {
        // P29 (NEW-P0-14): Never blindly unlink an active listener socket.
        if (probe_uds_socket_alive(upgrade_sock_path)) {
          LOG_WARN("Smooth upgrade UDS socket ` already live; skipping bind",
                   upgrade_sock_path);
          ::close(listen_fd);
          listen_fd = -1;
        }
      }
      if (listen_fd >= 0) {
        ::unlink(upgrade_sock_path.c_str());
        struct sockaddr_un addr {};
        addr.sun_family = AF_UNIX;
        strncpy(addr.sun_path, upgrade_sock_path.c_str(),
                sizeof(addr.sun_path) - 1);
        if (::bind(listen_fd, reinterpret_cast<struct sockaddr *>(&addr),
                   sizeof(addr)) == 0 &&
            ::chmod(upgrade_sock_path.c_str(), 0600) == 0 &&
            ::listen(listen_fd, 4) == 0) {
          LOG_INFO("Smooth upgrade UDS listening on `", upgrade_sock_path);
          upgrade_listener_th = std::thread([session, oss_fs_raw, listen_fd,
                                             stop_fd = upgrade_stop_pipe[0],
                                             &handoff_mu, &handoff_client_fd,
                                             &handoff_state_path,
                                             &handoff_is_downgrade,
                                             &handoff_target_ver,
                                             &handoff_target_caps]() {
            sigset_t all_sigs;
            sigfillset(&all_sigs);
            pthread_sigmask(SIG_BLOCK, &all_sigs, nullptr);

            struct pollfd pfds[2] {};
            pfds[0].fd = stop_fd;
            pfds[0].events = POLLIN;
            pfds[1].fd = listen_fd;
            pfds[1].events = POLLIN;
            while (true) {
              int pr = ::poll(pfds, 2, -1);
              if (pr < 0) {
                if (errno == EINTR) continue;
                break;
              }
              if (pfds[0].revents & POLLIN) break;
              if (pfds[1].revents & POLLIN) {
                int cfd = ::accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
                if (cfd < 0) continue;
                if (!OssFileSystem::verify_uds_peer_uid(cfd)) {
                  const char denied[] = "ERROR: permission denied\n";
                  (void)write_all_fd(cfd, denied, sizeof(denied) - 1,
                                     "handoff_uds_denied");
                  ::close(cfd);
                  continue;
                }
                struct pollfd cpfd {};
                cpfd.fd = cfd;
                cpfd.events = POLLIN;
                if (::poll(&cpfd, 1, 5000) <= 0) {
                  ::close(cfd);
                  continue;
                }
                char cmd_buf[1024] = {};
                ssize_t rn = ::read(cfd, cmd_buf, sizeof(cmd_buf) - 1);
                if (rn <= 0) {
                  ::close(cfd);
                  continue;
                }
                std::string cmd_str(cmd_buf, static_cast<size_t>(rn));
                while (!cmd_str.empty() &&
                       (cmd_str.back() == '\n' || cmd_str.back() == '\r')) {
                  cmd_str.pop_back();
                }
                // P56 (P0-B04): Read-only GETVERSION capability probe before
                // upgrade/downgrade handoff (does not freeze or alter state).
                if (cmd_str == "GETVERSION") {
                  std::string vresp =
                      "OK version=" +
                      std::string(OssFileSystem::ossfs2_version_id()) +
                      " schema=2 caps=0x1f\n";
                  (void)write_all_fd(cfd, vresp.data(), vresp.size(),
                                     "handoff_uds_getversion");
                  ::close(cfd);
                  continue;
                }
                // P66 (G63-P0-28) + P74 (G71-P0-30): Real daemon-side rollback
                // seal protocol (`PREPARE_ROLLBACK`, `SEAL_ROLLBACK`, `THAW`).
                // `PREPARE_ROLLBACK` validates peer capabilities and executes
                // online preflush ONLY (keeping writes admitted); ONLY
                // `SEAL_ROLLBACK` activates `ShardedRollbackSealGate`!
                if (cmd_str.rfind("PREPARE_ROLLBACK", 0) == 0 ||
                    cmd_str.rfind("SEAL_ROLLBACK", 0) == 0) {
                  const bool is_seal =
                      (cmd_str.rfind("SEAL_ROLLBACK", 0) == 0);
                  uint32_t req_ver = 1;
                  uint32_t req_caps = 0;
                  uint64_t ttl_ms = is_seal ? 60000ULL : 3000ULL;
                  std::istringstream rss(cmd_str);
                  std::string verb, ver_tok, caps_tok;
                  if (!(rss >> verb >> ver_tok >> caps_tok) ||
                      !parse_u32_caps_auto_base(ver_tok, &req_ver) ||
                      !parse_u32_caps_auto_base(caps_tok, &req_caps)) {
                    const char bad[] =
                        "ERROR: expected PREPARE_ROLLBACK|SEAL_ROLLBACK <ver> <caps> [ttl_ms]\n";
                    (void)write_all_fd(cfd, bad, sizeof(bad) - 1,
                                       "handoff_uds_bad_rollback");
                    ::close(cfd);
                    continue;
                  }
                  uint64_t parsed_ttl = 0;
                  if (rss >> parsed_ttl && parsed_ttl > 0 &&
                      parsed_ttl <= 300000ULL) {
                    ttl_ms = parsed_ttl;
                  }
                  const auto cur_caps =
                      OssFileSystem::UpgradeCapabilityVector::current();
                  if (req_ver == 0 || req_ver > cur_caps.state_format_ver) {
                    std::string eresp =
                        "ERROR: incompatible target_ver=" +
                        std::to_string(req_ver) + " active_ver=" +
                        std::to_string(cur_caps.state_format_ver) + "\n";
                    (void)write_all_fd(cfd, eresp.data(), eresp.size(),
                                       "handoff_uds_incompat_ver");
                    ::close(cfd);
                    continue;
                  }
                  auto active_vec = cur_caps;
                  active_vec.state_format_ver = req_ver;
                  const auto neg_caps = get_fuse_negotiated_caps();
                  if (req_ver >= 2) {
                    if (neg_caps.io_uring) {
                      active_vec.required_caps |=
                          OssFileSystem::UpgradeCapabilityVector::kCapIoUring;
                    }
                    if (neg_caps.passthrough) {
                      active_vec.required_caps |=
                          OssFileSystem::UpgradeCapabilityVector::kCapPassthrough;
                    }
                  }
                  auto target_vec = cur_caps;
                  target_vec.state_format_ver = req_ver;
                  target_vec.supported_caps = req_caps;
                  std::string cap_err;
                  if (!OssFileSystem::check_upgrade_capability_compatibility(
                          active_vec, target_vec, &cap_err) ||
                      (req_ver >= 2 && req_caps == 0)) {
                    if (cap_err.empty()) {
                      cap_err = "target binary advertises zero capabilities";
                    }
                    std::string eresp =
                        "ERROR: incompatible target capabilities: " + cap_err +
                        "\n";
                    (void)write_all_fd(cfd, eresp.data(), eresp.size(),
                                       "handoff_uds_incompat_caps");
                    ::close(cfd);
                    continue;
                  }
                  if (is_seal) {
                    OssFileSystem::ShardedRollbackSealGate::global().seal_for_ms(
                        ttl_ms);
                  }
                  int flush_rc = 0;
                  if (oss_fs_raw != nullptr) {
                    std::thread flush_th([&]() {
                      photon::block_all_signal();
                      photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE);
                      DEFER(photon::fini());
                      flush_rc = oss_fs_raw->flush_all_dirty_inodes();
                    });
                    flush_th.join();
                  }
                  if (flush_rc < 0) {
                    if (is_seal) {
                      OssFileSystem::ShardedRollbackSealGate::global().unseal();
                    }
                    const bool is_transient =
                        (flush_rc == -EAGAIN || flush_rc == -EBUSY);
                    std::string eresp =
                        std::string(is_transient ? "BUSY preflush_busy rc="
                                                 : "ERROR preflush_failed rc=") +
                        std::to_string(flush_rc) + "\n";
                    (void)write_all_fd(cfd, eresp.data(), eresp.size(),
                                       "handoff_uds_preflush_err");
                  } else {
                    std::string okresp =
                        std::string(is_seal ? "OK SEALED " : "OK PREPARED ") +
                        "target_ver=" + std::to_string(req_ver) +
                        " ttl_ms=" + std::to_string(ttl_ms) + "\n";
                    (void)write_all_fd(cfd, okresp.data(), okresp.size(),
                                       "handoff_uds_preflush_ok");
                  }
                  ::close(cfd);
                  continue;
                }
                if (cmd_str == "THAW") {
                  OssFileSystem::ShardedRollbackSealGate::global().unseal();
                  const char thawed[] = "OK THAWED\n";
                  (void)write_all_fd(cfd, thawed, sizeof(thawed) - 1,
                                     "handoff_uds_thawed");
                  ::close(cfd);
                  continue;
                }
                const std::string kPrefix = "HANDOFF ";
                const std::string kDgPrefix = "HANDOFF_DOWNGRADE ";
                bool is_dg = false;
                uint32_t dg_ver = 0;
                uint32_t dg_caps = 0;
                std::string parsed_state_path;
                if (cmd_str.rfind(kDgPrefix, 0) == 0 &&
                    cmd_str.size() > kDgPrefix.size()) {
                  std::istringstream dss(cmd_str.substr(kDgPrefix.size()));
                  std::string dg_ver_tok, dg_caps_tok;
                  if (!(dss >> dg_ver_tok >> dg_caps_tok >> parsed_state_path) ||
                      !parse_u32_caps_auto_base(dg_ver_tok, &dg_ver) ||
                      !parse_u32_caps_auto_base(dg_caps_tok, &dg_caps) ||
                      parsed_state_path.empty()) {
                    const char bad[] =
                        "ERROR: expected HANDOFF_DOWNGRADE <ver> <caps> <state_path>\n";
                    (void)write_all_fd(cfd, bad, sizeof(bad) - 1,
                                       "handoff_uds_bad_dg");
                    ::close(cfd);
                    continue;
                  }
                  is_dg = true;
                } else if (cmd_str.rfind(kPrefix, 0) == 0 &&
                           cmd_str.size() > kPrefix.size()) {
                  parsed_state_path = cmd_str.substr(kPrefix.size());
                } else {
                  const char bad[] = "ERROR: expected HANDOFF <state_path>\n";
                  (void)write_all_fd(cfd, bad, sizeof(bad) - 1,
                                     "handoff_uds_bad_cmd");
                  ::close(cfd);
                  continue;
                }
#ifndef FUSE_CAP_OVER_IO_URING
                auto caps = get_fuse_negotiated_caps();
                if (caps.io_uring) {
                  const char no_uring[] =
                      "ERROR: smooth upgrade with FUSE_IO_URING requires libfuse >= 3.18\n";
                  (void)write_all_fd(cfd, no_uring, sizeof(no_uring) - 1,
                                     "handoff_uds_no_uring");
                  ::close(cfd);
                  continue;
                }
#endif
                if (!begin_smooth_upgrade_write_pt_freeze()) {
                  const char busy_wpt[] =
                      "ERROR: active write-passthrough handle(s) open; retry upgrade after writers close\n";
                  (void)write_all_fd(cfd, busy_wpt, sizeof(busy_wpt) - 1,
                                     "handoff_uds_busy_wpt");
                  ::close(cfd);
                  continue;
                }
                {
                  std::lock_guard<std::mutex> lk(handoff_mu);
                  handoff_client_fd = cfd;
                  handoff_state_path = std::move(parsed_state_path);
                  handoff_is_downgrade = is_dg;
                  handoff_target_ver = dg_ver;
                  handoff_target_caps = dg_caps;
                }
                LOG_INFO("Smooth ` handoff requested (state=`)",
                         is_dg ? "downgrade" : "upgrade", handoff_state_path);
                request_fuse_loop_handoff(session);
                break;
              }
            }
            ::close(listen_fd);
          });
        } else {
          LOG_WARN("Failed to bind smooth upgrade UDS `: `", upgrade_sock_path,
                   strerror(errno));
          ::close(listen_fd);
          ::close(upgrade_stop_pipe[0]);
          ::close(upgrade_stop_pipe[1]);
          upgrade_stop_pipe[0] = upgrade_stop_pipe[1] = -1;
          upgrade_sock_path.clear();
        }
      }
    }
  }

  std::atomic<bool> fdstore_ckpt_stop{false};
  std::thread fdstore_ckpt_th;
  if (systemd_fdstore_active && fdstore_slot_table.is_open() && oss_fs_raw) {
    fdstore_ckpt_th = std::thread(
        [&fdstore_ckpt_stop, &fdstore_slot_table, oss_fs_raw]() {
          sigset_t all_sigs;
          sigfillset(&all_sigs);
          pthread_sigmask(SIG_BLOCK, &all_sigs, nullptr);
          while (!fdstore_ckpt_stop.load(std::memory_order_acquire)) {
            for (int i = 0; i < 10 &&
                            !fdstore_ckpt_stop.load(std::memory_order_acquire);
                 ++i) {
              ::usleep(50 * 1000);
            }
            if (fdstore_ckpt_stop.load(std::memory_order_acquire)) break;
            (void)oss_fs_raw->checkpoint_inodes_to_persist_table(
                &fdstore_slot_table);
          }
        });
  }

  std::thread uring_kick_th;
  if (need_uring_drain_kick && !uring_kick_mountpoint.empty()) {
    uring_kick_th = std::thread([mp = uring_kick_mountpoint]() {
      sigset_t all_sigs;
      sigfillset(&all_sigs);
      pthread_sigmask(SIG_BLOCK, &all_sigs, nullptr);
      // Let FUSE_IO_URING ring threads finish registering all per-CPU entries
      // before issuing per-CPU statfs(2) drain kicks.
      ::usleep(30 * 1000);
      int kicked = OssFileSystem::kick_fuse_uring_per_cpu_drain(mp, 2);
      LOG_INFO(
          "FUSE_IO_URING post-handoff per-CPU drain kick completed: mp=` "
          "statfs_kicks=`",
          mp, kicked);
    });
  }

  err = fuse_session_loop_mt_with_photon(session, FLAGS_fuse_threads,
                                         FLAGS_fuse_clone_fd);

  if (uring_kick_th.joinable()) {
    uring_kick_th.join();
  }
  if (fdstore_ckpt_th.joinable()) {
    fdstore_ckpt_stop.store(true, std::memory_order_release);
    fdstore_ckpt_th.join();
  }
  set_fuse_init_complete_callback(nullptr);

  // Stop smooth upgrade listener before handling handoff or normal unmount.
  if (upgrade_listener_th.joinable()) {
    if (upgrade_stop_pipe[1] >= 0) {
      char b = 1;
      ssize_t wn = ::write(upgrade_stop_pipe[1], &b, 1);
      (void)wn;
    }
    upgrade_listener_th.join();
  }
  if (upgrade_stop_pipe[0] >= 0) ::close(upgrade_stop_pipe[0]);
  if (upgrade_stop_pipe[1] >= 0) ::close(upgrade_stop_pipe[1]);
  if (!upgrade_sock_path.empty()) ::unlink(upgrade_sock_path.c_str());

  if (is_fuse_loop_handoff_requested() && handoff_client_fd >= 0) {
    // All FUSE workers have exited: filesystem state is 100% quiescent while
    // /dev/fuse remains open and mounted. Flush dirty inodes, snapshot state,
    // pass /dev/fuse fd via SCM_RIGHTS, and wait for new process COMMIT.
    std::thread flush_th([&]() {
      photon::block_all_signal();
      photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE);
      DEFER(photon::fini());
      int fr = oss_fs_raw->flush_all_dirty_inodes();
      if (fr < 0) {
        LOG_WARN("Smooth upgrade flush_all_dirty_inodes returned `", fr);
      }
    });
    flush_th.join();

    auto caps = get_fuse_negotiated_caps();
    OssFileSystem::FuseUpgradeState st;
    st.capabilities = OssFileSystem::UpgradeCapabilityVector::current();
    st.proto_major = caps.proto_major;
    st.proto_minor = caps.proto_minor;
    st.max_readahead = caps.max_readahead;
    st.max_write = caps.max_write;
    st.max_background = caps.max_background;
    st.congestion_threshold = caps.congestion_threshold;
    st.splice_read = caps.splice_read;
    st.splice_write = caps.splice_write;
    st.explicit_inval_data = caps.explicit_inval_data;
    st.auto_inval_data = caps.auto_inval_data;
    st.async_dio = caps.async_dio;
    st.writeback_cache = caps.writeback_cache;
    st.direct_io_allow_mmap = caps.direct_io_allow_mmap;
    st.passthrough = caps.passthrough;
    st.io_uring = caps.io_uring;
    st.io_uring_bufpool = caps.io_uring_bufpool;
    st.io_uring_q_depth =
        caps.io_uring ? static_cast<uint32_t>(FLAGS_fuse_io_uring_q_depth) : 0u;
    st.atomic_o_trunc = caps.atomic_o_trunc;
    st.expire_only = caps.expire_only;
    st.no_open = caps.no_open;
    st.no_opendir = caps.no_opendir;
    st.handle_killpriv = caps.handle_killpriv;
    st.handle_killpriv_v1 = caps.handle_killpriv_v1;
    st.handle_killpriv_v2 = caps.handle_killpriv_v2;
    st.posix_locks = caps.posix_locks;
    st.flock_locks = caps.flock_locks;
    st.ioctl_dir = caps.ioctl_dir;
    st.allow_idmap = caps.allow_idmap;
    st.dont_mask = caps.dont_mask;
    oss_fs_raw->export_upgrade_inodes(&st.inodes, &st.next_nodeid);
    // Drain any idle pooled RO backing_ids before snapshotting active handles
    // so no unreferenced kernel backing_id leaks across smooth upgrade.
    drain_idle_fuse_passthrough_pool(fuse_session_fd(session));
    std::vector<OssFileSystem::FusePassthroughTracker::UpgradeBackingSnapshot>
        pt_backings;
    std::vector<OssFileSystem::FusePassthroughTracker::UpgradeHandleSnapshot>
        pt_handles;
    snapshot_fuse_passthrough_for_upgrade(&pt_backings, &pt_handles);
    std::unordered_set<uint64_t> pt_fh_set;
    for (const auto &ph : pt_handles) {
      if (ph.is_passthrough) pt_fh_set.insert(ph.fh);
    }
    for (const auto &pb : pt_backings) {
      st.passthrough_backings.push_back(
          OssFileSystem::FuseUpgradePassthroughBacking{
              pb.nodeid, pb.backing_id, pb.version, pb.invalidated});
    }
    for (const auto &lh : snapshot_fuse_live_handles()) {
      st.open_handles.push_back(OssFileSystem::FuseUpgradeOpenHandle{
          lh.fh, lh.nodeid, lh.flags, pt_fh_set.count(lh.fh) > 0, lh.dead});
    }
    for (const auto &ldh : snapshot_fuse_live_dir_handles()) {
      OssFileSystem::FuseUpgradeOpenDirHandle uh;
      uh.old_fh = ldh.fh;
      uh.nodeid = ldh.nodeid;
      uh.dead = ldh.dead;
      if (!ldh.dead && oss_fs_raw) {
        bool is_dead_dir = false;
        void *live_dh =
            resolve_upgraded_fuse_dir_fh_checked(ldh.fh, &is_dead_dir);
        OssFileSystem::PersistedDirCursorStore::CursorRecord cur;
        if (!is_dead_dir && live_dh &&
            oss_fs_raw->export_dir_cursor_for_handle(live_dh, &cur)) {
          uh.offset = cur.offset;
          uh.last_marker = std::move(cur.last_marker_name);
          uh.is_eof = cur.is_eof;
          uh.persistent_fh_id = cur.fh;
        }
      }
      st.open_dir_handles.push_back(std::move(uh));
    }
    // P29 (NEW-P0-18): Persist active fcntl/flock locks across native upgrade.
    st.posix_locks_blob =
        OssFileSystem::PosixLockManager::global().serialize_state();

    std::string save_err;
    int fuse_fd = fuse_session_fd(session);
    // P24 (P1-5): Wire DowngradeHandoffCoordinator (PREPARE -> SEAL -> COMMIT /
    // ROLLBACK) when peer requests a cross-version downgrade handoff.
    const std::string dg_txn_dir =
        FLAGS_temp_dir.empty() ? "/tmp" : FLAGS_temp_dir;
    OssFileSystem::DowngradeHandoffCoordinator dg_coord(dg_txn_dir);
    bool dg_prepared = false;
    std::string dg_state_backup_path;
    if (handoff_is_downgrade) {
      OssFileSystem::FuseUpgradeState dg_st;
      OssFileSystem::DowngradeHandoffCoordinator::PeerCapabilities peer{
          handoff_target_ver, handoff_target_caps};
      // P27 (P1-9) + P45-12a: Cross-check flock-locked peer capability files
      // scoped to this mount's lockfile (st_dev, st_ino), excluding self PID,
      // reaping dead peers, and failing closed when >1 concurrent live peer
      // waiter is present.
      bool ambiguous_peers = false;
      size_t reaped_dead_peers = 0;
      auto live_peers =
          OssFileSystem::PeerCapabilityRegistry::inspect_live_peers(
              dg_txn_dir, &reaped_dead_peers, ::getpid(), peer_lock_dev,
              peer_lock_ino, &ambiguous_peers);
      if (reaped_dead_peers > 0) {
        LOG_INFO("Reaped ` stale peer capability file(s) from `",
                 reaped_dead_peers, dg_txn_dir);
      }
      if (ambiguous_peers) {
        save_err = "ambiguous downgrade handoff: " +
                   std::to_string(live_peers.size()) +
                   " concurrent live peer waiters registered for mount";
        LOG_ERROR("Smooth downgrade handoff refused (fail-closed): `",
                  OssFileSystem::log_escaped(save_err));
      } else {
        for (const auto &lp : live_peers) {
          peer.max_format_ver = std::min(peer.max_format_ver, lp.format_ver);
          peer.supported_caps &= lp.supported_caps;
        }
      }
      // P35-12: Wire remaining DowngradeHandoffCoordinator primitives:
      // compact tmpfs headroom check, versioned FH ABA guard, and downgrade
      // MountRecord normalization.
      const uint64_t est_snap_bytes =
          static_cast<uint64_t>(st.inodes.size()) * 256ULL + 65536ULL;
      bool headroom_ok =
          !ambiguous_peers &&
          OssFileSystem::DowngradeHandoffCoordinator::
              prepare_compact_tmpfs_inplace_upgrade(dg_txn_dir, est_snap_bytes,
                                                    &save_err);
      bool fh_ok = true;
      OssFileSystem::RollbackStop dg_rollback_stop;
      std::unordered_map<uint64_t, uint64_t> pre_flush_fh_gens;
      auto check_live_fhs = [&](std::string *err_out) -> bool {
        pre_flush_fh_gens.clear();
        auto live_snap = snapshot_fuse_live_handles();
        for (const auto &lh : live_snap) {
          pre_flush_fh_gens[lh.fh] = lh.dead ? 0ULL : 1ULL;
        }
        for (const auto &oh : st.open_handles) {
          // P43-4: Skip already-tombstoned handles (oh.dead == true) so
          // closed tombstones never falsely abort downgrade handoff!
          if (oh.dead) continue;
          auto git = pre_flush_fh_gens.find(oh.old_fh);
          uint64_t cur_gen = (git != pre_flush_fh_gens.end()) ? git->second : 0ULL;
          OssFileSystem::DowngradeHandoffCoordinator::VersionedFhRef expected{
              oh.old_fh, /*generation=*/1, oh.nodeid};
          OssFileSystem::DowngradeHandoffCoordinator::VersionedFhRef actual{
              oh.old_fh, cur_gen, oh.nodeid};
          if (!OssFileSystem::DowngradeHandoffCoordinator::
                  verify_versioned_fh_pre_flush(expected, actual)) {
            if (err_out) {
              *err_out =
                  "open handle generation mismatch/closed during downgrade pre-flush";
            }
            return false;
          }
        }
        return true;
      };
      if (headroom_ok) {
        fh_ok = check_live_fhs(&save_err);
      }
      // P37-22 + P43-4: Execute flush_all_dirty_inodes() under RollbackStop
      // lease AND re-verify live handles AFTER flush before sealing!
      auto pre_flush_fn = [&oss_fs_raw, &dg_rollback_stop, &check_live_fhs,
                           &save_err]() -> int {
        if (!dg_rollback_stop.acquire_lease()) return -ECANCELED;
        DEFER(dg_rollback_stop.release_lease());
        if (!oss_fs_raw) return 0;
        int fr = 0;
        if (photon::CURRENT != nullptr) {
          fr = oss_fs_raw->flush_all_dirty_inodes();
        } else {
          photon::Executor ex(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE, {},
                              EXECUTOR_QUEUE_OPTION);
          fr = ex.perform([&]() { return oss_fs_raw->flush_all_dirty_inodes(); });
        }
        if (fr == 0 && !check_live_fhs(&save_err)) {
          return -ESTALE;
        }
        return fr;
      };
      if (!headroom_ok || !fh_ok ||
          !dg_coord.prepare(st, peer, pre_flush_fn, {}, &dg_st, &save_err) ||
          !dg_coord.seal(&save_err)) {
        (void)dg_rollback_stop.stop_and_drain(5000);
        std::string emsg = "ERROR: downgrade negotiation failed: " + save_err + "\n";
        (void)write_all_fd(handoff_client_fd, emsg.data(), emsg.size(),
                           "handoff_dg_failed");
        LOG_ERROR("Smooth downgrade handoff aborted: `",
                  OssFileSystem::log_escaped(save_err));
        dg_coord.abort_and_rollback();
        ::close(handoff_client_fd);
        handoff_client_fd = -1;
      } else {
        st = std::move(dg_st);
        dg_prepared = true;
        const std::string rec_dir =
            FLAGS_temp_dir.empty()
                ? OssFileSystem::MountRecordStore::default_mount_records_dir()
                : (FLAGS_temp_dir + "/mounts");
        OssFileSystem::MountRecordStore rec_store(rec_dir);
        OssFileSystem::MountRecord cur_rec;
        cur_rec.mount_id = "pid-" + std::to_string(::getpid());
        cur_rec.pid = static_cast<int64_t>(::getpid());
        cur_rec.mountpoint = g_mountpoint;
        cur_rec.bucket = FLAGS_oss_bucket;
        cur_rec.prefix = FLAGS_oss_bucket_prefix;
        cur_rec.backend =
            !FLAGS_cloud_drive_config.empty() ? "clouddrive" : "oss";
        cur_rec.transport = "fuse_io_uring";
        cur_rec.state = "downgrading";
        // P43-4: Filter exported snapshot options through SnapshotOptionFilter
        // so secrets and host-local paths never leak into downgrade records.
        std::map<std::string, std::string> raw_opts{
            {"bucket", FLAGS_oss_bucket},
            {"prefix", FLAGS_oss_bucket_prefix},
            {"backend", cur_rec.backend},
            {"temp_dir", FLAGS_temp_dir},
            {"log_dir", FLAGS_log_dir},
            {"oss_access_key_secret", FLAGS_oss_access_key_secret}};
        auto safe_opts = OssFileSystem::SnapshotOptionFilter::filter(raw_opts);
        std::string opt_tag;
        for (const auto &kv : safe_opts) {
          if (!opt_tag.empty()) opt_tag.push_back(',');
          opt_tag += kv.first + "=" + kv.second;
        }
        cur_rec.options_tag = std::move(opt_tag);
        auto dg_rec = OssFileSystem::DowngradeHandoffCoordinator::
            build_downgrade_mount_record(cur_rec, peer.max_format_ver);
        (void)rec_store.save(dg_rec);
      }
    }
    if (handoff_client_fd >= 0) {
    // Verify the upgrade coordinator is still connected before tearing down
    // OssFs so a dead/timed-out client does not trigger an irreversible blind
    // teardown (H13).
    struct pollfd liveness_pfd {};
    liveness_pfd.fd = handoff_client_fd;
    liveness_pfd.events = POLLHUP | POLLERR;
    const bool client_alive =
        (::poll(&liveness_pfd, 1, 0) >= 0 &&
         (liveness_pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) == 0);
    if (!client_alive) {
      if (dg_prepared) dg_coord.abort_and_rollback();
      LOG_ERROR(
          "Smooth upgrade client disconnected during flush; aborting handoff "
          "before fs teardown");
    } else if (fuse_fd >= 0 &&
               OssFileSystem::save_upgrade_state_file(handoff_state_path, st,
                                                      &save_err)) {
      // P35-12: Create EXDEV-safe CRC32-verified downgrade state backup and
      // optional StreamingSnapshotArchive (.tar.gz) when requested.
      if (dg_prepared) {
        dg_state_backup_path =
            dg_txn_dir + "/.downgrade_state_" + std::to_string(::getpid()) + ".bak";
        std::string bak_err;
        if (!OssFileSystem::DowngradeHandoffCoordinator::
                backup_dirty_part_exdev_safe(handoff_state_path,
                                             dg_state_backup_path, &bak_err)) {
          LOG_WARN("Downgrade EXDEV-safe state backup warning: `", bak_err);
          dg_state_backup_path.clear();
        }
      }
      if (!FLAGS_upgrade_archive_dir.empty()) {
        std::vector<OssFileSystem::StreamingSnapshotArchive::EntrySpec> entries;
        std::error_code fec;
        if (std::filesystem::is_directory(FLAGS_upgrade_archive_dir, fec)) {
          for (const auto &de : std::filesystem::recursive_directory_iterator(
                   FLAGS_upgrade_archive_dir, fec)) {
            if (!de.is_regular_file(fec)) continue;
            auto rel = std::filesystem::relative(
                de.path(), FLAGS_upgrade_archive_dir, fec);
            if (!fec && !rel.empty()) {
              entries.push_back(
                  OssFileSystem::StreamingSnapshotArchive::EntrySpec{
                      rel.generic_string(), de.path().string()});
            }
          }
        }
        if (!entries.empty()) {
          std::string arch_err;
          const std::string arch_gz = handoff_state_path + ".tar.gz";
          if (!OssFileSystem::StreamingSnapshotArchive::create_archive(
                  arch_gz, entries, &arch_err)) {
            LOG_WARN("StreamingSnapshotArchive creation warning for `: `",
                     FLAGS_upgrade_archive_dir, arch_err);
          }
        }
      }
      // All FUSE workers are stopped and the snapshot is safely on disk. Tear
      // down OssFs and background stores NOW (while keeping session /dev/fuse
      // fd open!) so journal_dir, read_cache_dir, disk_data_cache_dir, and
      // admin_socket_path locks are cleanly released and metadata snapshots
      // flushed before the new process boots and adopts them.
      // Stop metrics HTTP server and clear telemetry callback BEFORE fs.reset()
      // so /metrics requests cannot race with teardown during smooth upgrade
      // handoff (H22).
      OssFileSystem::MultiMountControlPlane::global().remove_slot(
          "pid-" + std::to_string(::getpid()));
      OssFileSystem::MountInstanceManager::global().unregister_mount(
          "pid-" + std::to_string(::getpid()));
      OssFileSystem::clouddrive::set_fuse_telemetry_provider(nullptr);
      set_fuse_ll_fs(nullptr);
      is_stopping.store(true, std::memory_order_release);
      http_server_thread.reset();
      // P72 (G71-P0-07): Never purge hidden/open-unlinked objects during smooth
      // upgrade handoff — the successor process is taking over the live mount.
      if (oss_fs_raw != nullptr) {
        oss_fs_raw->set_shutdown_requests_drained(false);
      }
      oss_fs_raw = nullptr;
      fs.reset();
      fdstore_slot_table.close();
      if (g_bg_vcpu_env.bg_obj_store_env) {
        delete g_bg_vcpu_env.bg_obj_store_env;
        g_bg_vcpu_env.bg_obj_store_env = nullptr;
      }
      if (g_bg_vcpu_env.bg_disk_cache_env) {
        delete g_bg_vcpu_env.bg_disk_cache_env;
        g_bg_vcpu_env.bg_disk_cache_env = nullptr;
      }

      std::string send_err;
      if (OssFileSystem::send_fd_over_uds(
              handoff_client_fd, fuse_fd, "OK " + handoff_state_path + "\n",
              &send_err)) {
        // Hold /dev/fuse fd open until new process confirms takeover.
        const int handoff_timeout_ms = static_cast<int>(
            std::max<uint64_t>(5, FLAGS_upgrade_handoff_timeout_sec) * 1000ULL);
        struct pollfd cpfd {};
        cpfd.fd = handoff_client_fd;
        cpfd.events = POLLIN;
        if (::poll(&cpfd, 1, handoff_timeout_ms) > 0) {
          char cbuf[64] = {};
          ssize_t cn = ::read(handoff_client_fd, cbuf, sizeof(cbuf) - 1);
          if (cn > 0 && strncmp(cbuf, "COMMIT", 6) == 0) {
            if (dg_prepared) dg_coord.commit();
            if (!dg_state_backup_path.empty()) {
              ::unlink(dg_state_backup_path.c_str());
            }
            did_upgrade_handoff = true;
            err = 0;
            LOG_INFO(
                "Smooth ` handoff committed: exported_inodes=` open_handles=`",
                dg_prepared ? "downgrade" : "upgrade", st.inodes.size(),
                st.open_handles.size());
          } else if (dg_prepared) {
            dg_coord.abort_and_rollback();
            if (!dg_state_backup_path.empty()) {
              ::unlink(dg_state_backup_path.c_str());
            }
          }
        } else if (dg_prepared) {
          dg_coord.abort_and_rollback();
          if (!dg_state_backup_path.empty()) {
            ::unlink(dg_state_backup_path.c_str());
          }
        }
      } else {
        if (dg_prepared) dg_coord.abort_and_rollback();
        if (!dg_state_backup_path.empty()) {
          ::unlink(dg_state_backup_path.c_str());
        }
        LOG_ERROR("Smooth upgrade send_fd_over_uds failed: `", send_err);
      }
    } else {
      if (dg_prepared) dg_coord.abort_and_rollback();
      std::string emsg = "ERROR: export state failed: " + save_err + "\n";
      (void)write_all_fd(handoff_client_fd, emsg.data(), emsg.size(),
                         "handoff_export_failed");
      LOG_ERROR("Smooth upgrade save state failed: `", save_err);
    }
    ::close(handoff_client_fd);
    handoff_client_fd = -1;
    }
  }
  }  // end smooth upgrade listener & handoff scope
  }  // end FDSTORE & smooth upgrade scope

  if (!did_upgrade_handoff) {
    OssFileSystem::Metric::set_service_ready(false);
    // P72 (G71-P0-07): Do NOT unconditionally force shutdown_requests_drained
    // to true! Preserve ossfs2_destroy()'s `!g_fuse_forced_abort &&
    // InflightOpTracker::global().active_count() == 0` verdict (evaluated on
    // kernel FUSE_DESTROY or during fuse_session_destroy() below), and fail
    // closed to false whenever the loop exited with an error or active ops
    // remain in flight.
    if (oss_fs_raw != nullptr &&
        (err != 0 ||
         OssFileSystem::InflightOpTracker::global().active_count() != 0)) {
      oss_fs_raw->set_shutdown_requests_drained(false);
    }
    // On normal shutdown (SIGTERM/SIGINT/umount), flush any still-dirty or
    // active write-passthrough inodes before tearing down the FUSE session so
    // buffered writes are persisted instead of silently discarded in ~OssFs().
    if (oss_fs_raw != nullptr) {
      std::thread flush_th([&]() {
        photon::block_all_signal();
        photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE);
        DEFER(photon::fini());
        int fr = oss_fs_raw->flush_all_dirty_inodes();
        if (fr < 0) {
          LOG_WARN("Shutdown flush_all_dirty_inodes returned `", fr);
        }
      });
      flush_th.join();
    }
    drain_idle_fuse_passthrough_pool(fuse_session_fd(session));
    if (fs) {
      fs->detach_fuse_session();
    }
    if (FLAGS_fuse_device_fd < 0) {
      fuse_session_unmount(session);
    }
  }

mnt_error:
  fuse_remove_signal_handlers(session);

sighandler_error:
  if (fs) {
    fs->detach_fuse_session();
  }
  fuse_session_destroy(session);
  disable_fuse_passthrough_fdstore_persist();
  clear_upgraded_fuse_handles();
  set_fuse_strict_live_handle_guard(false);

  if (!did_upgrade_handoff && !g_upgrade_mountpoint.empty()) {
    if (::umount2(g_upgrade_mountpoint.c_str(), UMOUNT_NOFOLLOW) != 0) {
      (void)::umount2(g_upgrade_mountpoint.c_str(),
                      MNT_DETACH | UMOUNT_NOFOLLOW);
    }
  } else if (!did_upgrade_handoff && g_recovered_from_fdstore &&
             !g_fdstore_mountpoint.empty()) {
    if (::umount2(g_fdstore_mountpoint.c_str(), UMOUNT_NOFOLLOW) != 0) {
      (void)::umount2(g_fdstore_mountpoint.c_str(),
                      MNT_DETACH | UMOUNT_NOFOLLOW);
    }
  }

exit:
  OssFileSystem::SharedLoopRegistry::global().stop();
  if (FLAGS_enable_ebpf_fuse_metrics) {
    OssFileSystem::NativeEbpfFuseCollector::global().stop();
  }
  OssFileSystem::Metric::set_service_ready(false);
  OssFileSystem::MountTracer::global().mark_phase(
      OssFileSystem::MountPhase::kStopped, err, "exit");
  {
    // P28 (P2-2): Match the exact directory used on mount save
    // (`default_mount_records_dir()`) so clean unmounts never leak `pid-*.json`.
    const std::string rec_dir =
        FLAGS_temp_dir.empty()
            ? OssFileSystem::MountRecordStore::default_mount_records_dir()
            : (FLAGS_temp_dir + "/mounts");
    OssFileSystem::MountRecordStore rec_store(rec_dir);
    (void)rec_store.remove("pid-" + std::to_string(::getpid()));
  }
  OssFileSystem::MultiMountControlPlane::global().remove_slot(
      "pid-" + std::to_string(::getpid()));
  OssFileSystem::MountInstanceManager::global().unregister_mount(
      "pid-" + std::to_string(::getpid()));
  native_transport_view.reset();
  OssFileSystem::clouddrive::set_fuse_telemetry_provider(nullptr);
  set_fuse_ll_fs(nullptr);
  oss_fs_raw = nullptr;
  is_stopping.store(true, std::memory_order_release);
  http_server_thread.reset();
  fs.reset();

  if (g_bg_vcpu_env.bg_obj_store_env) {
    delete g_bg_vcpu_env.bg_obj_store_env;
    g_bg_vcpu_env.bg_obj_store_env = nullptr;
  }
  if (g_bg_vcpu_env.bg_disk_cache_env) {
    delete g_bg_vcpu_env.bg_disk_cache_env;
    g_bg_vcpu_env.bg_disk_cache_env = nullptr;
  }

  if (!FLAGS_f) {
    (void)write_all_fd(pipefd, &completed, sizeof(completed),
                       "daemon_ready_pipe");
  }

  return err;
}

static void log_exit_error(char r) {
  if (r != 0) {
    if (g_log_to_stdout) {
      fprintf(stderr,
              "ERROR: failed to mount ossfs2, see more details in logs\n");
    } else if (g_log_to_syslog) {
      fprintf(stderr,
              "ERROR: failed to mount ossfs2, see more details via: "
              "journalctl -t ossfs2\n");
    } else {
      fprintf(
          stderr,
          "ERROR: failed to mount ossfs2, see more details in log dir: %s\n",
          get_log_file_base_dir(FLAGS_log_dir).c_str());
    }
    return;
  }

  if (!FLAGS_f) {
    if (!FLAGS_cloud_drive_config.empty()) {
      printf("Mount clouddrive://%s to %s successfully\n",
             FLAGS_cloud_drive_config.c_str(), g_mountpoint.c_str());
    } else {
      auto oss_path = join_paths(FLAGS_oss_bucket, FLAGS_oss_bucket_prefix);
      printf("Mount oss://%s to %s successfully\n", oss_path.c_str(),
             g_mountpoint.c_str());
    }
  }
}

// Check if a local directory is empty (contains only "." and "..").
// Returns: 0 if empty, 1 if not empty, -1 on error (errno is set).
static int check_dir_empty(const std::string &path) {
  DIR *dh = opendir(path.c_str());
  if (dh == nullptr) return -1;

  int result = 0;
  errno = 0;
  struct dirent *ent;
  while ((ent = readdir(dh)) != nullptr) {
    if (strcmp(ent->d_name, ".") != 0 && strcmp(ent->d_name, "..") != 0) {
      result = 1;
      break;
    }
  }
  if (errno != 0) result = -1;
  closedir(dh);
  return result;
}

static void do_show_mount_help() {
  auto print_one = [](const OptionsRegistry::OptionAttribute &option) {
    if (option.hidden || option.experimental) return;
    auto flag = gflags::GetCommandLineFlagInfoOrDie(option.name.c_str());

    const int name_width = 48;
    const int max_width = 120;
    std::string name_part = "--" + flag.name;
    std::string type_part = ". Type: " + flag.type;
    std::string default_part;
    if (flag.type == "string") {
      default_part = ". Default: \"" + flag.default_value + "\"";
    } else {
      default_part = ". Default: " + flag.default_value;
    }

    std::string mode_part;
    if (option.modes == OptionsRegistry::kModeOss) {
      mode_part = " [OSS only]";
    } else if (option.modes == OptionsRegistry::kModeHdfs) {
      mode_part = " [HDFS only]";
    }

    std::string info_part =
        flag.description + mode_part + type_part + default_part;

    printf("  %-*s", name_width, name_part.c_str());

    bool first_line = true;
    const int indent = 50;  // 2 spaces + 48 name_width
    size_t start = 0;
    while (start < info_part.length()) {
      size_t end = start + (max_width - indent);
      if (end >= info_part.length()) {
        end = info_part.length();
      } else {
        size_t space_pos = info_part.rfind(' ', end);
        if (space_pos != std::string::npos && space_pos > start) {
          end = space_pos;
        }
      }

      printf("%*s%.*s\n", first_line ? 0 : indent, "",
             static_cast<int>(end - start), info_part.c_str() + start);
      first_line = false;
      start = end;

      while (start < info_part.length() && info_part[start] == ' ') {
        start++;
      }
    }
  };

  auto has_visible_options =
      [](const std::vector<OptionsRegistry::OptionAttribute> &options) {
        for (const auto &option : options) {
          if (!option.hidden && !option.experimental) {
            return true;
          }
        }
        return false;
      };

  auto all_options = OptionsRegistry::get_all_options();
  printf("Usage: ossfs2 mount [MOUNTPOINT] [OPTIONS]\n\n");
  printf("Positionals:\n  %-48sTarget directory to mount to. Type: %s.\n\n",
         "MOUNTPOINT", "string");
  printf("GeneralOptions:\n");
  printf("  %-48sConfigure file path. Type: %s. Default: %s\n", "-c,--conf",
         "string", "\"\"");

  for (const auto &option : all_options[0]) {
    print_one(option);
  }

  for (size_t i = 1; i < all_options.size(); i++) {
    if (!has_visible_options(all_options[i])) continue;
    printf("\n%s:\n", OptionsRegistry::kCategoryNames[i].data());
    for (const auto &option : all_options[i]) {
      print_one(option);
    }
  }
}

// P29 (NEW-P0-17): Async-signal-safe crash backtrace handler for fatal signals
// (SIGSEGV, SIGABRT, SIGBUS, SIGFPE). Dumps stack frames to stderr via
// backtrace_symbols_fd and re-raises with default disposition for core dump.
static void ossfs_crash_signal_handler(int sig) {
  static const char kBanner[] = "\n=== ossfs2 fatal signal caught; stack trace ===\n";
  ssize_t ignored = ::write(STDERR_FILENO, kBanner, sizeof(kBanner) - 1);
  (void)ignored;
  void *frames[64];
  int n = ::backtrace(frames, 64);
  if (n > 0) {
    ::backtrace_symbols_fd(frames, n, STDERR_FILENO);
  }
  struct sigaction def_sa {};
  def_sa.sa_handler = SIG_DFL;
  sigemptyset(&def_sa.sa_mask);
  ::sigaction(sig, &def_sa, nullptr);
  ::raise(sig);
}

static void install_crash_signal_handlers() {
  // P34-7: Warm up libgcc_s backtrace() once at startup so dlopen() never
  // executes inside async-signal context on SIGSEGV/SIGABRT.
  void *warmup[2];
  (void)::backtrace(warmup, 2);
  struct sigaction sa {};
  sa.sa_handler = ossfs_crash_signal_handler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_RESETHAND;
  (void)::sigaction(SIGSEGV, &sa, nullptr);
  (void)::sigaction(SIGABRT, &sa, nullptr);
  (void)::sigaction(SIGBUS, &sa, nullptr);
  (void)::sigaction(SIGFPE, &sa, nullptr);
}

int main(int argc, char *argv[]) {
  install_crash_signal_handlers();
  (void)::signal(SIGPIPE, SIG_IGN);
  // Kernel hardening for FUSE/VDUSE daemons:
  // 1. PR_SET_IO_FLUSHER avoids direct-reclaim writeback deadlocks.
  // 2. PR_SET_THP_DISABLE eliminates khugepaged latency spikes & RSS bloat.
  // 3. jemalloc background_thread=true (when linked/preloaded) enables smooth
  //    async page decay without blocking FUSE request workers.
  (void)OssFileSystem::apply_process_runtime_guards();
  (void)OssFileSystem::JemallocHelper::enable_background_thread();

  mallopt(M_MMAP_THRESHOLD, 128 * 1024);
  const long phys_pages = ::sysconf(_SC_PHYS_PAGES);
  const long page_sz = ::sysconf(_SC_PAGE_SIZE);
  const uint64_t host_bytes =
      (phys_pages > 0 && page_sz > 0)
          ? static_cast<uint64_t>(phys_pages) * static_cast<uint64_t>(page_sz)
          : 0;
  // On constrained hosts (<=8 GiB), trim glibc arenas & Photon pooled stacks at
  // 16 MiB instead of 64 MiB to curb RSS bloat across multiple co-located mounts.
  const size_t trim_threshold =
      (host_bytes > 0 && host_bytes <= 8ULL * 1024 * 1024 * 1024)
          ? (16UL * 1024 * 1024)
          : (64UL * 1024 * 1024);
  mallopt(M_TRIM_THRESHOLD, static_cast<int>(trim_threshold));

  photon::use_pooled_stack_allocator();
  photon::pooled_stack_trim_threshold(trim_threshold);

  int r = 0;
  bool stats_continue = false;
  std::string mount_config, mountpoint, mountpoint_param, metrics_filter;
  bool show_version = false, show_mount_help = false;
  uint64_t pid = 0, interval = 1;
  CLI::App app("This is used to mount an OSS bucket to a local directory.");
  CLI::App *sub_mount = app.add_subcommand(
      "mount", "Mount an OSS bucket to the target directory.");
  CLI::App *sub_stats = app.add_subcommand("stats", "Manage metrics of ossfs2.")
                            ->group("");  // make it hidden
  CLI::App *sub_stats_set =
      sub_stats->add_subcommand("set", "Enable metrics of ossfs2.")
          ->group("Subcommands");
  CLI::App *sub_stats_show =
      sub_stats->add_subcommand("show", "Show metrics of ossfs2.")
          ->group("Subcommands");

  sub_mount->add_option("-c,--conf", mount_config, "Configure file path")
      ->check(CLI::ExistingFile);
  sub_mount->add_option("MOUNTPOINT", mountpoint, "Directory to mount to");
  sub_mount->allow_extras();
  sub_mount->set_help_flag("--original-help",
                           "Print this help message and exit");
  sub_mount->add_flag("-h,--help", show_mount_help,
                      "Show help information for mount cmd");

  sub_stats_show->add_flag("-l,--live", stats_continue,
                           "Show metrics continuously");
  sub_stats_show->add_option("-p,--pid", pid, "Show metrics of specified pid");
  sub_stats_show->add_option("-i,--interval", interval,
                             "Interval in seconds to show metrics");

  sub_stats_set->add_option("-p,--pid", pid, "Enable metrics of specified pid");
  sub_stats_set->add_option(
      "-f,--filter", metrics_filter,
      "Enable metrics by filter (e.g. fs, oss)\n"
      "Set empty or not set will have io metrics enabled only");

  std::string warmup_dir;
  CLI::App *sub_run_task =
      app.add_subcommand("run_task", "Run an asynchronous task.")->group("");
  sub_run_task->add_option(
      "-p,--pid", pid, "Run asynchronous tasks of ossfs2 of a specified pid");
  CLI::App *sub_warmup =
      sub_run_task->add_subcommand("warmup", "Warmup a directory.")
          ->group("Subcommands");
  sub_warmup->add_option("-d,--dir", warmup_dir,
                         "Warmup the specific directory");

  CLI::App *sub_dump =
      sub_run_task->add_subcommand("dump", "Dump asynchronous task status.")
          ->group("Subcommands");

  OssFileSystem::clouddrive::AuthorizeOptions auth_opts;
  std::string auth_format_str;
  bool auth_manual = false;
  bool auth_device_code = false;
  bool auth_no_tls_verify = false;
  bool auth_disable_site = false;
  std::string auth_pos_cid, auth_pos_csec;
  {
    const char *prog = argv[0] ? argv[0] : "";
    const char *slash = strrchr(prog, '/');
    std::string base = slash ? std::string(slash + 1) : std::string(prog);
    if (base == "rclone" || base == "ossfs2-rclone") {
      auth_opts.format = OssFileSystem::clouddrive::AuthorizeOutputFormat::kRclone;
    }
  }

  CLI::App *sub_authorize = app.add_subcommand(
      "authorize",
      "Authorize OneDrive, Google Drive, or Baidu Netdisk and generate OAuth "
      "tokens.");
  sub_authorize
      ->add_option("PROVIDER", auth_opts.backend,
                   "Cloud provider: onedrive, drive, gdrive, or baidu")
      ->required();
  sub_authorize->add_option("CLIENT_ID", auth_pos_cid,
                            "Optional OAuth client_id (positional)");
  sub_authorize->add_option("CLIENT_SECRET", auth_pos_csec,
                            "Optional OAuth client_secret (positional)");
  sub_authorize->add_option("--client_id,--client-id", auth_opts.client_id,
                            "OAuth client_id (or RCLONE_*_CLIENT_ID)");
  sub_authorize->add_option("--client_secret,--client-secret",
                            auth_opts.client_secret,
                            "OAuth client_secret (or RCLONE_*_CLIENT_SECRET)");
  sub_authorize->add_option(
      "--scope", auth_opts.scope,
      "OAuth scopes (or RCLONE_ONEDRIVE_ACCESS_SCOPES / RCLONE_DRIVE_SCOPE)");
  sub_authorize->add_flag(
      "--disable_site_permission,--disable-site-permission",
      auth_disable_site,
      "Drop Sites.Read.All scope for OneDrive");
  sub_authorize->add_option("--region", auth_opts.region,
                            "OneDrive region: global, cn, us, de");
  sub_authorize->add_option("--tenant", auth_opts.tenant,
                            "OneDrive Entra tenant (default: common)");
  sub_authorize->add_option("--auth_url,--auth-url", auth_opts.auth_url,
                            "Override OAuth authorization endpoint URL");
  sub_authorize->add_option("--token_url,--token-url", auth_opts.token_url,
                            "Override OAuth token endpoint URL");
  sub_authorize->add_option("--device_code_url,--device-code-url",
                            auth_opts.device_code_url,
                            "Override OneDrive device code endpoint URL");
  sub_authorize->add_option("--api_base_url,--api-base-url",
                            auth_opts.api_base_url,
                            "Override API base URL");
  sub_authorize->add_option("--upload_base_url,--upload-base-url",
                            auth_opts.upload_base_url,
                            "Override upload base URL");
  sub_authorize->add_option("--redirect_uri,--redirect-uri",
                            auth_opts.redirect_uri,
                            "Override OAuth redirect URI");
  sub_authorize->add_option("--listen_host,--listen-host",
                            auth_opts.listen_host,
                            "Callback listen host (default: 127.0.0.1)");
  sub_authorize->add_option("--port", auth_opts.listen_port,
                            "Callback listen port (default: 53682)");
  sub_authorize->add_flag(
      "--no_browser,--no-browser,--auth-no-open-browser",
      auth_opts.no_browser,
      "Do not attempt to open a browser automatically");
  sub_authorize->add_flag("--manual", auth_manual,
                          "Read redirected URL or code from stdin");
  sub_authorize->add_flag("--device_code,--device-code", auth_device_code,
                          "Use OAuth2 Device Code flow (OneDrive / Baidu)");
  sub_authorize->add_option("--code", auth_opts.manual_code,
                            "Exchange an already captured callback URL or code");
  sub_authorize->add_option("-c,--config", auth_opts.template_config_path,
                            "Template/existing JSON config to read defaults");
  sub_authorize->add_option("-o,--output", auth_opts.output_path,
                            "Write ossfs2 cloud_drive_config JSON (mode 0600)");
  sub_authorize->add_option("--format", auth_format_str,
                            "Output format: both, rclone, ossfs2");
  sub_authorize->add_flag("--fetch_drive_id,--fetch-drive-id",
                          auth_opts.fetch_drive_id,
                          "Query OneDrive /me/drive to populate drive_id");
  sub_authorize->add_flag(
      "--list_drives,--list-drives", auth_opts.list_drives,
      "Enumerate OneDrive Business and SharePoint sites/drives after login");
  sub_authorize->add_flag(
      "--discover_only,--discover-only", auth_opts.discover_only,
      "List OneDrive/SharePoint drives using an existing -c/--config token");
  sub_authorize->add_option(
      "--site_search,--site-search", auth_opts.site_search,
      "SharePoint site search filter for --list_drives (default: *)");
  sub_authorize->add_option(
      "--site_url,--site-url", auth_opts.site_url,
      "Resolve a SharePoint site URL (https://tenant.sharepoint.com/sites/...) "
      "directly to site_id and document library drives");
  sub_authorize->add_option(
      "--select_drive,--select-drive", auth_opts.select_drive_index,
      "1-based drive index to select non-interactively with --list_drives");
  sub_authorize->add_option("--ca_file,--ca-file", auth_opts.ca_file,
                            "Custom TLS CA bundle file");
  sub_authorize->add_flag("--no_tls_verify,--no-tls-verify", auth_no_tls_verify,
                          "Disable TLS certificate verification (testing)");
  sub_authorize->add_option("--timeout", auth_opts.timeout_sec,
                            "Timeout in seconds waiting for user login");
  sub_authorize->add_flag("--allow_no_refresh_token,--allow-no-refresh-token",
                          auth_opts.allow_no_refresh_token,
                          "Allow token responses without refresh_token");
  sub_authorize->add_flag(
      "--use_domain_admin_access,--use-domain-admin-access",
      auth_opts.use_domain_admin_access,
      "Google Drive: pass useDomainAdminAccess=true when listing Shared Drives");

  std::string link_config_path;
  std::string link_remote_path;
  std::string link_scope_opt;
  std::string link_type_opt;
  std::string link_role_opt;
  std::string link_password_opt;
  std::string link_expire_opt;
  std::string link_domain_opt;
  std::string link_revoke_opt;
  std::string link_invite_opt;
  bool link_direct_opt = false;
  bool link_allow_discovery_opt = false;
  bool link_notify_opt = false;
  CLI::App *sub_link = app.add_subcommand(
      "link",
      "Create, invite, or revoke share links/permissions on Google Drive or "
      "OneDrive.");
  sub_link
      ->add_option("-c,--config", link_config_path,
                   "Path to cloud_drive_config JSON file")
      ->required()
      ->check(CLI::ExistingFile);
  sub_link
      ->add_option("REMOTE_PATH", link_remote_path,
                   "Path inside the cloud drive mount (e.g. /dir/file.txt)")
      ->required();
  sub_link->add_option("--scope", link_scope_opt,
                       "Link scope: anonymous/anyone, organization/domain, users");
  sub_link->add_option("--type", link_type_opt,
                       "OneDrive link type: view, edit, embed");
  sub_link->add_option("--role", link_role_opt,
                       "Permission role: reader/view, writer/edit, commenter");
  sub_link->add_option("--password", link_password_opt,
                       "Optional OneDrive link password");
  sub_link->add_option("--expire", link_expire_opt,
                       "Optional RFC 3339 link expiration timestamp");
  sub_link->add_option("--domain", link_domain_opt,
                       "Google Workspace domain (with --scope domain)");
  sub_link->add_flag("--direct", link_direct_opt,
                     "Convert OneDrive sharing URL to a direct-download URL");
  sub_link->add_flag("--allow_discovery,--allow-discovery",
                     link_allow_discovery_opt,
                     "Google Drive: allow file discovery by search");
  sub_link->add_flag("--notify", link_notify_opt,
                     "Send email notification when inviting users");
  sub_link->add_option("--revoke", link_revoke_opt,
                       "Revoke an existing permission ID on REMOTE_PATH");
  sub_link->add_option("--invite", link_invite_opt,
                       "Invite a user email address to access REMOTE_PATH");

  std::string cd_admin_socket;
  pid_t cd_admin_pid = 0;
  std::vector<std::string> cd_admin_args;
  CLI::App *sub_cd_admin = app.add_subcommand(
      "admin",
      "Send live control commands to a running ossfs2 / CloudDrive mount over "
      "its UDS admin socket (run `help` for full list: cd-status, cd-forget, "
      "cd-refresh, cd-poll-now, cd-queue, cd-resolve-conflict, "
      "cd-read-cache-purge, cd-versions, cd-restore-version, "
      "cd-delete-version, cd-keep-version, cd-modify-label, cd-update-perm, "
      "cd-checkout, cd-checkin, cd-rapid-upload, cd-cloud-dl, cd-search, "
      "cd-thumbnails, cd-export-pdf, cd-transfer-share, cd-streaming-url, "
      "cd-category-list, cd-shared-drives, cd-empty-trash, cd-untrash, "
      "cd-warmup, heartbeat, metrics).");
  sub_cd_admin->add_option(
      "-s,--socket", cd_admin_socket,
      "Path to daemon/CloudDrive UDS admin socket (optional: auto-discovers "
      "single live daemon under /run/ossfs2 when omitted)");
  sub_cd_admin->add_option(
      "-p,--pid", cd_admin_pid,
      "Target ossfs2 daemon PID (resolves /run/ossfs2/ossfs2_uds_<pid>.sock)");
  sub_cd_admin
      ->add_option("CMD", cd_admin_args,
                   "Admin command and arguments (e.g. cd-status)")
      ->required();

  std::string ver_config_path;
  std::string ver_remote_path;
  std::string ver_restore_id;
  bool ver_json_output = false;
  CLI::App *sub_versions = app.add_subcommand(
      "versions",
      "List or restore historical file versions on OneDrive / SharePoint.");
  sub_versions
      ->add_option("-c,--config", ver_config_path,
                   "Path to cloud_drive_config JSON file")
      ->required()
      ->check(CLI::ExistingFile);
  sub_versions
      ->add_option("REMOTE_PATH", ver_remote_path,
                   "Path inside the cloud drive mount (e.g. /dir/file.txt)")
      ->required();
  sub_versions->add_option("--restore", ver_restore_id,
                           "Restore the specified version ID");
  sub_versions->add_flag("--json", ver_json_output,
                         "Print versions list as JSON");

  std::string trash_config_path;
  bool trash_empty_flag = false;
  std::string trash_untrash_id;
  CLI::App *sub_trash = app.add_subcommand(
      "trash",
      "Empty remote trash or untrash an item by ID (Google Drive).");
  sub_trash
      ->add_option("-c,--config", trash_config_path,
                   "Path to cloud_drive_config JSON file")
      ->required()
      ->check(CLI::ExistingFile);
  sub_trash->add_flag("--empty", trash_empty_flag,
                      "Permanently empty remote trash");
  sub_trash->add_option("--untrash", trash_untrash_id,
                        "Restore a trashed item by remote item ID");

  pid_t upgrade_old_pid = 0;
  std::string upgrade_sock_arg;
  std::string upgrade_new_bin;
  CLI::App *sub_upgrade = app.add_subcommand(
      "upgrade",
      "Smoothly hand off an active /dev/fuse mount to a new ossfs2 process "
      "via SCM_RIGHTS without disconnecting active workloads.");
  sub_upgrade->prefix_command();
  sub_upgrade->allow_extras();
  sub_upgrade->add_option("--pid", upgrade_old_pid,
                          "PID of the running ossfs2 process to upgrade");
  sub_upgrade->add_option(
      "--socket", upgrade_sock_arg,
      "Explicit upgrade UDS path (default: /tmp/ossfs2_upgrade_<pid>.sock)");
  sub_upgrade->add_option(
      "--binary", upgrade_new_bin,
      "Path to the new ossfs2 binary (default: current executable)");

  bool sys_probe_json = false;
  CLI::App *sub_sys_probe = app.add_subcommand(
      "sys-probe",
      "Probe Linux kernel FUSE / io_uring / passthrough / IOMAP / BPF / "
      "EROFS / VDUSE / virtio-fs acceleration stack and print recommended "
      "mount flags.");
  sub_sys_probe->add_flag("--json", sys_probe_json,
                          "Emit capability report in JSON format");

  OssFileSystem::ErofsExportOptions erofs_opts;
  bool erofs_manifest_only = false;
  CLI::App *sub_erofs = app.add_subcommand(
      "erofs-export",
      "Export a mounted or cached directory tree into an EROFS read-only "
      "dataset image & deterministic manifest (for zero-FUSE kernel reads).");
  sub_erofs->add_option("SOURCE_DIR", erofs_opts.source_dir,
                        "Source directory to export")
      ->required();
  sub_erofs->add_option("-o,--output", erofs_opts.output_image,
                        "Output .erofs image path");
  sub_erofs->add_option("--manifest", erofs_opts.manifest_path,
                        "Explicit JSON manifest output path");
  sub_erofs->add_option("--compression", erofs_opts.compression,
                        "EROFS compression: lz4hc (default), lz4, zstd, none");
  sub_erofs->add_option("--fsid", erofs_opts.fsid,
                        "EROFS fscache fsid (used with --fscache)");
  sub_erofs->add_flag("--manifest-only,--manifest_only", erofs_manifest_only,
                      "Write JSON manifest only without invoking mkfs.erofs");
  sub_erofs->add_flag("--fscache", erofs_opts.fscache_mode,
                      "Emit EROFS-over-fscache on-demand mount recipe");

  std::string rdma_mode = "server";
  std::string rdma_dev = "mlx5_0";
  std::string rdma_host = "127.0.0.1";
  uint16_t rdma_port = 19400;
  uint64_t rdma_mr_mb = 64;
  uint64_t rdma_chunk_kb = 4096;
  uint32_t rdma_iters = 512;
  uint32_t rdma_qd = 16;
  std::string rdma_file;
  bool rdma_once = true;
  CLI::App *sub_rdma_peer = app.add_subcommand(
      "rdma-peer",
      "P11-2 Real libibverbs/mlx5 RoCEv2 RC Queue-Pair peer-cache server & "
      "100GbE one-sided RDMA_READ/WRITE benchmark.");
  sub_rdma_peer->add_option("MODE", rdma_mode, "Mode: server or client")
      ->required();
  sub_rdma_peer->add_option("--dev", rdma_dev,
                            "RDMA HCA device name (default: mlx5_0)");
  sub_rdma_peer->add_option("--host", rdma_host,
                            "Peer server IP/hostname (client mode)");
  sub_rdma_peer->add_option("--port", rdma_port,
                            "TCP QP-handshake port (default: 19400)");
  sub_rdma_peer->add_option("--mr-mb,--mr_mb", rdma_mr_mb,
                            "Registered MR size in MiB (default: 64)");
  sub_rdma_peer->add_option("--chunk-kb,--chunk_kb", rdma_chunk_kb,
                            "Benchmark WR chunk size in KiB (default: 4096)");
  sub_rdma_peer->add_option("--iters", rdma_iters,
                            "Benchmark WR iterations (default: 512)");
  sub_rdma_peer->add_option("--qd", rdma_qd,
                            "Benchmark in-flight queue depth (default: 16)");
  sub_rdma_peer->add_option("--file", rdma_file,
                            "Optional file to load into server MR");
  sub_rdma_peer->add_flag("--once,!--loop", rdma_once,
                          "Server exits after serving one client (default)");

  std::string gw_listen = "0.0.0.0:19600";
  std::string gw_upstream = "http://127.0.0.1:9000";
  std::string gw_dev = "auto";
  uint64_t gw_mr_mb = 32;
  uint32_t gw_tos = 0;
  CLI::App *sub_rdma_gw = app.add_subcommand(
      "rdma-s3-gateway",
      "Run native RoCEv2 S3-over-RDMA gateway proxying rdma:// requests to "
      "local/LAN RustFS or S3 upstream.");
  sub_rdma_gw->add_option("--listen", gw_listen,
                          "Listen host:port (default: 0.0.0.0:19600)");
  sub_rdma_gw->add_option("--upstream", gw_upstream,
                          "Upstream HTTP S3/RustFS URL (default: http://127.0.0.1:9000)");
  sub_rdma_gw->add_option("--dev", gw_dev,
                          "RDMA HCA device name or 'auto' (default: auto)");
  sub_rdma_gw->add_option("--mr-mb,--mr_mb", gw_mr_mb,
                          "Registered hardware MR per session in MiB (default: 32)");
  sub_rdma_gw->add_option("--tos", gw_tos,
                          "RoCEv2 IPv4 DSCP/TOS value (default: 0)");

  // Standalone Tier 4 Root FS daemon (Root Local SHM Mem + Root Local SSD +
  // P2P TreeManager + TTL StatCache -> Remote S3/OneDrive/GDrive/Baidu/OSS).
  std::string p2p_root_listen = "0.0.0.0:19700";
  std::string p2p_root_shm_dir = "/dev/shm/ossfs2_shm";
  std::string p2p_root_shm_name = "p2p_root";
  std::string p2p_root_shm_size = "256MiB";
  std::string p2p_root_shm_backend = "posix_shm";
  std::string p2p_root_ssd_dir;
  std::string p2p_root_ssd_size = "2GiB";
  std::string p2p_root_ssd_engine = "sparse_file";
  std::string p2p_root_ssd_io_engine = "posix";
  std::string p2p_root_ssd_device;
  uint32_t p2p_root_ssd_io_depth = 64;
  uint32_t p2p_root_ssd_io_queues = 4;
  bool p2p_root_ssd_io_uring_sqpoll = false;
  bool p2p_root_ssd_io_uring_iopoll = false;
  std::string p2p_root_ssd_spdk_poll_mode = "hybrid";
  uint32_t p2p_root_ssd_spdk_reactors = 1;
  uint32_t p2p_root_ssd_spdk_mem_mb = 512;
  uint64_t p2p_root_ssd_spdk_io_timeout_ms = 5000;
  bool p2p_root_ssd_spdk_enable_wrr = false;
  std::string p2p_root_ssd_admission = "always";
  std::string p2p_root_ssd_seq_cutoff = "4MiB";
  std::string p2p_root_ssd_crc_mode = "always";
  uint32_t p2p_root_ssd_hp_reserve_pct = 0;
  std::string p2p_root_ssd_scope_quotas;
  std::string p2p_root_host_metrics_shm;
  uint32_t p2p_root_ssd_wm_l1 = 75;
  uint32_t p2p_root_ssd_wm_l2 = 90;
  uint64_t p2p_root_ssd_qos_fg_mbps = 0;
  uint64_t p2p_root_ssd_qos_bg_mbps = 0;
  bool p2p_root_ssd_discard = false;
  std::string p2p_root_block_size = "1MiB";
  std::string p2p_root_secret;
  std::string p2p_root_cd_config;
  std::string p2p_root_oss_endpoint;
  std::string p2p_root_oss_bucket;
  std::string p2p_root_oss_region;
  std::string p2p_root_oss_ak;
  std::string p2p_root_oss_sk;
  std::string p2p_root_evict_policy = "2q";
  bool p2p_root_enable_shm = true;
  uint32_t p2p_root_ttl_sec = 0;
  uint32_t p2p_root_idle_ttl_sec = 0;
  uint64_t p2p_root_reattach_wait_ms = 0;
  uint32_t p2p_root_direct_children = 6;
  uint32_t p2p_root_agent_children = 4;
  uint64_t p2p_root_stat_ttl = 10;
  std::string p2p_root_rdma_dev;
  uint32_t p2p_root_rdma_qps = 8;
  int32_t p2p_root_rdma_gid_idx = -1;
  uint64_t p2p_root_slow_parent_ms = 120;
  std::string p2p_root_stripe_bytes = "256MiB";
  uint64_t p2p_root_idle_prune_sec = 30;
  bool p2p_root_auth_require_hmac = false;
  bool p2p_root_tls_enabled = false;
  std::string p2p_root_tls_cert;
  std::string p2p_root_tls_key;
  std::string p2p_root_tls_ca;
  bool p2p_root_tls_require_client_cert = false;
  std::string p2p_root_wire_compress = "auto";
  bool p2p_root_inval_fanout = true;
  bool p2p_root_cgroup_auto_shrink = false;
  uint32_t p2p_root_cgroup_watermark = 85;
  uint64_t p2p_root_stat_neg_ttl = 3;
  uint64_t p2p_root_egress_mbps = 0;
  std::string p2p_root_scope_breaker;
  CLI::App *sub_p2p_root = app.add_subcommand(
      "p2p-root",
      "Run Root FS daemon (independently toggleable Local Mem [SHM] & "
      "Local SSD/File + P2P TreeManager + TTL StatCache) backed by "
      "S3/OneDrive/GDrive/Baidu/OSS.");
  sub_p2p_root->add_option("--listen", p2p_root_listen,
                           "Listen host:port (default: 0.0.0.0:19700)");
  sub_p2p_root->add_flag("--enable-shm,!--no-shm,--enable_shm,!--no_shm",
                         p2p_root_enable_shm,
                         "Enable Root Local Mem (SHM) cache (default: on)");
  sub_p2p_root->add_option("--shm-dir,--shm_dir", p2p_root_shm_dir,
                           "Root SHM directory (default: /dev/shm/ossfs2_shm)");
  sub_p2p_root->add_option("--shm-name,--shm_name", p2p_root_shm_name,
                           "Root SHM instance name (default: p2p_root)");
  sub_p2p_root->add_option("--shm-size,--shm_size", p2p_root_shm_size,
                           "Root SHM capacity (default: 256MiB)");
  sub_p2p_root->add_option("--shm-backend,--shm_backend", p2p_root_shm_backend,
                           "Root SHM backend: posix_shm or dram (default: posix_shm)");
  sub_p2p_root->add_option("--shm-evict-policy,--shm_evict_policy",
                           p2p_root_evict_policy,
                           "Root SHM evict policy: 2q, lru, or fifo (default: 2q)");
  sub_p2p_root->add_option("--shm-ttl-sec,--shm_ttl_sec", p2p_root_ttl_sec,
                           "Root SHM absolute TTL seconds (default: 0 = off)");
  sub_p2p_root->add_option("--shm-idle-ttl-sec,--shm_idle_ttl_sec",
                           p2p_root_idle_ttl_sec,
                           "Root SHM sliding idle TTL seconds (default: 0 = off)");
  sub_p2p_root->add_option("--reattach-wait-ms,--reattach_wait_ms",
                           p2p_root_reattach_wait_ms,
                           "Hot-upgrade flock wait timeout ms (default: 0)");
  sub_p2p_root->add_option("--ssd-dir,--ssd_dir", p2p_root_ssd_dir,
                           "Root Local SSD/File cache directory (optional)");
  sub_p2p_root->add_option("--ssd-size,--ssd_size", p2p_root_ssd_size,
                           "Root Local SSD/File capacity (default: 2GiB)");
  sub_p2p_root->add_option("--ssd-engine,--ssd_cache_engine",
                           p2p_root_ssd_engine,
                           "Root SSD cache engine: sparse_file | fiemap | chunk_block");
  sub_p2p_root->add_option("--ssd-io-engine,--ssd_io_engine",
                           p2p_root_ssd_io_engine,
                           "Root SSD I/O engine: auto|posix|posix_direct|libaio|io_uring|spdk|memory");
  sub_p2p_root->add_option("--ssd-device,--ssd_device_path",
                           p2p_root_ssd_device,
                           "Root SSD single file / /dev/nvme* / spdk:* path");
  sub_p2p_root->add_option("--ssd-io-depth,--ssd_io_depth",
                           p2p_root_ssd_io_depth,
                           "Root SSD async I/O queue depth (default: 64)");
  sub_p2p_root->add_option("--ssd-io-queues,--ssd_io_queues",
                           p2p_root_ssd_io_queues,
                           "Root SSD parallel I/O ring/context queues (default: 4)");
  sub_p2p_root->add_flag("--ssd-io-uring-sqpoll", p2p_root_ssd_io_uring_sqpoll,
                         "Enable io_uring SQPOLL on Root SSD");
  sub_p2p_root->add_flag("--ssd-io-uring-iopoll", p2p_root_ssd_io_uring_iopoll,
                         "Enable io_uring IOPOLL on Root SSD");
  sub_p2p_root->add_option("--ssd-spdk-poll-mode", p2p_root_ssd_spdk_poll_mode,
                           "Root SPDK poll mode: hybrid | polling | interrupt");
  sub_p2p_root->add_option("--ssd-spdk-reactors", p2p_root_ssd_spdk_reactors,
                           "Root SPDK reactor threads per shard (1..8)");
  sub_p2p_root->add_option("--ssd-spdk-mem-mb", p2p_root_ssd_spdk_mem_mb,
                           "Root SPDK DPDK hugepage budget MiB (default: 512)");
  sub_p2p_root->add_option("--ssd-spdk-io-timeout-ms",
                           p2p_root_ssd_spdk_io_timeout_ms,
                           "Root SPDK in-flight I/O watchdog timeout ms");
  sub_p2p_root->add_flag("--ssd-spdk-enable-wrr", p2p_root_ssd_spdk_enable_wrr,
                         "Enable Root SPDK WRR / priority reactor lane isolation");
  sub_p2p_root->add_option("--ssd-admission,--ssd_admission_policy",
                           p2p_root_ssd_admission,
                           "Root SSD admission policy: always | tinylfu | seq_cutoff");
  sub_p2p_root->add_option("--ssd-seq-cutoff-bytes,--ssd_seq_cutoff_bytes",
                           p2p_root_ssd_seq_cutoff,
                           "Root SSD sequential cutoff threshold (default: 4MiB)");
  sub_p2p_root->add_option("--ssd-crc-mode,--ssd_crc_mode",
                           p2p_root_ssd_crc_mode,
                           "Root ChunkBlock CRC mode: always | once_per_boot | off");
  sub_p2p_root->add_option("--ssd-high-priority-reserve-pct,--ssd_high_priority_reserve_pct",
                           p2p_root_ssd_hp_reserve_pct,
                           "Root ChunkBlock high-priority slot reserve pct (0..50)");
  sub_p2p_root->add_option("--ssd-scope-quotas,--ssd_scope_quotas",
                           p2p_root_ssd_scope_quotas,
                           "Root per-scope SSD quotas ('scopeA=1GiB;scopeB=512MiB')");
  sub_p2p_root->add_option("--host-metrics-shm,--host_metrics_shm",
                           p2p_root_host_metrics_shm,
                           "Shared POSIX SHM path for cross-process host metrics aggregation");
  sub_p2p_root->add_option("--ssd-watermark-l1", p2p_root_ssd_wm_l1,
                           "Root SSD L1 reclaim watermark pct (default: 75)");
  sub_p2p_root->add_option("--ssd-watermark-l2", p2p_root_ssd_wm_l2,
                           "Root SSD L2 emergency watermark pct (default: 90)");
  sub_p2p_root->add_option("--ssd-qos-fg-read-mbps", p2p_root_ssd_qos_fg_mbps,
                           "Root SSD foreground read cap MiB/s (0=unlimited)");
  sub_p2p_root->add_option("--ssd-qos-bg-write-mbps", p2p_root_ssd_qos_bg_mbps,
                           "Root SSD background write cap MiB/s (0=unlimited)");
  sub_p2p_root->add_flag("--ssd-discard", p2p_root_ssd_discard,
                         "Enable hole-punch/BLKDISCARD/SPDK unmap on Root SSD evictions");
  sub_p2p_root->add_option("--block-size,--block_size", p2p_root_block_size,
                           "Cache block size (default: 1MiB)");
  sub_p2p_root->add_option("--direct-children,--direct_children",
                           p2p_root_direct_children,
                           "Max direct Agent children under Root per file (default: 6)");
  sub_p2p_root->add_option("--agent-children,--agent_children",
                           p2p_root_agent_children,
                           "Max downstream children per Agent node (default: 4)");
  sub_p2p_root->add_option("--stat-ttl,--stat_ttl", p2p_root_stat_ttl,
                           "Root StatCache TTL seconds (default: 10)");
  sub_p2p_root->add_option("--stat-neg-ttl,--stat_neg_ttl",
                           p2p_root_stat_neg_ttl,
                           "Root negative ENOENT StatCache TTL sec (default: 3)");
  sub_p2p_root->add_option("--egress-mbps,--egress_mbps", p2p_root_egress_mbps,
                           "Root egress bandwidth throttle MB/s (0=unlimited)");
  sub_p2p_root->add_option("--scope-breaker,--scope_breaker",
                           p2p_root_scope_breaker,
                           "Dynamic prefix/regex breaker rules ('/pfx/=500;^/bad/=0')");
  sub_p2p_root->add_option("--rdma-dev,--rdma_dev", p2p_root_rdma_dev,
                           "Optional RoCEv2 RDMA device ('auto' or 'mlx5_0')");
  sub_p2p_root->add_option("--rdma-qps,--rdma_qps", p2p_root_rdma_qps,
                           "Max concurrent RoCEv2 RC QPs per peer (default: 8)");
  sub_p2p_root->add_option(
      "--rdma-gid-idx,--rdma_gid_idx", p2p_root_rdma_gid_idx,
      "RoCEv2 GID index override (-1 = auto-match TCP socket IPv4/IPv6)");
  sub_p2p_root->add_option(
      "--slow-parent-latency-ms,--slow_parent_latency_ms",
      p2p_root_slow_parent_ms,
      "Heartbeat latency threshold (ms) to penalize/rebalance slow parent Agent (default: 120)");
  sub_p2p_root->add_option(
      "--root-stripe-bytes,--root_stripe_bytes", p2p_root_stripe_bytes,
      "Large-file HRW stripe size across Roots (default: 256MiB, 0=off)");
  sub_p2p_root->add_option(
      "--idle-agent-prune-sec,--idle_agent_prune_sec", p2p_root_idle_prune_sec,
      "Proactively evict silent Agents after N idle seconds (default: 30, 0=off)");
  sub_p2p_root->add_option("--auth-secret,--auth_secret", p2p_root_secret,
                           "Optional shared HMAC-SHA256 / token secret");
  sub_p2p_root->add_flag("--auth-require-hmac,--auth_require_hmac",
                         p2p_root_auth_require_hmac,
                         "Require HMAC-SHA256 timestamp+nonce auth");
  sub_p2p_root->add_flag("--tls,--tls-enabled", p2p_root_tls_enabled,
                         "Enable OpenSSL 3.5 TLS/mTLS listener");
  sub_p2p_root->add_option("--tls-cert", p2p_root_tls_cert,
                           "TLS server PEM certificate path");
  sub_p2p_root->add_option("--tls-key", p2p_root_tls_key,
                           "TLS server PEM private key path");
  sub_p2p_root->add_option("--tls-ca", p2p_root_tls_ca,
                           "TLS CA PEM bundle (for mTLS client verification)");
  sub_p2p_root->add_flag("--tls-require-client-cert",
                         p2p_root_tls_require_client_cert,
                         "Enforce mTLS client certificate verification");
  sub_p2p_root->add_option("--wire-compress,--wire_compress",
                           p2p_root_wire_compress,
                           "Wire compression: off | auto | lz4 | zstd (default: auto)");
  sub_p2p_root->add_flag("--inval-fanout,!--no-inval-fanout",
                         p2p_root_inval_fanout,
                         "Push invalidations asynchronously to active Agents (default: on)");
  sub_p2p_root->add_flag("--shm-cgroup-auto-shrink",
                         p2p_root_cgroup_auto_shrink,
                         "Auto-shrink Root SHM under cgroup memory pressure");
  sub_p2p_root->add_option("--shm-cgroup-watermark",
                           p2p_root_cgroup_watermark,
                           "Cgroup memory watermark pct (default: 85)");
  sub_p2p_root->add_option(
      "--cloud-drive-config,--cloud_drive_config", p2p_root_cd_config,
      "CloudDrive JSON config (S3 / OneDrive / Google Drive / Baidu)");
  sub_p2p_root->add_option("--oss-endpoint,--oss_endpoint",
                           p2p_root_oss_endpoint,
                           "Native OSS/HDFS endpoint (alternative to --cloud-drive-config)");
  sub_p2p_root->add_option("--oss-bucket,--oss_bucket", p2p_root_oss_bucket,
                           "Native OSS/HDFS bucket name");
  sub_p2p_root->add_option("--oss-region,--oss_region", p2p_root_oss_region,
                           "Native OSS region (optional)");
  sub_p2p_root->add_option("--oss-access-key-id,--oss_access_key_id",
                           p2p_root_oss_ak, "Native OSS AccessKey ID");
  sub_p2p_root->add_option("--oss-access-key-secret,--oss_access_key_secret",
                           p2p_root_oss_sk, "Native OSS AccessKey Secret");

  // Standalone P2P FS Agent daemon (composable Local FS [mem & ssd/file] +
  // P2P peer server -> Root FS -> optional direct Remote Cloud fallback).
  std::string p2p_agent_listen = "0.0.0.0:19701";
  std::string p2p_agent_advertise;
  std::string p2p_agent_roots;
  std::string p2p_agent_chain = "auto";
  bool p2p_agent_enable_shm = true;
  std::string p2p_agent_shm_dir = "/dev/shm/ossfs2_shm";
  std::string p2p_agent_shm_name = "p2p_agent";
  std::string p2p_agent_shm_size = "256MiB";
  std::string p2p_agent_shm_backend = "posix_shm";
  std::string p2p_agent_evict_policy = "2q";
  uint32_t p2p_agent_ttl_sec = 0;
  uint32_t p2p_agent_idle_ttl_sec = 0;
  uint64_t p2p_agent_reattach_wait_ms = 0;
  std::string p2p_agent_ssd_dir;
  std::string p2p_agent_ssd_size = "2GiB";
  std::string p2p_agent_ssd_engine = "sparse_file";
  std::string p2p_agent_ssd_io_engine = "posix";
  std::string p2p_agent_ssd_device;
  uint32_t p2p_agent_ssd_io_depth = 64;
  uint32_t p2p_agent_ssd_io_queues = 4;
  bool p2p_agent_ssd_io_uring_sqpoll = false;
  bool p2p_agent_ssd_io_uring_iopoll = false;
  std::string p2p_agent_ssd_spdk_poll_mode = "hybrid";
  uint32_t p2p_agent_ssd_spdk_reactors = 1;
  uint32_t p2p_agent_ssd_spdk_mem_mb = 512;
  uint64_t p2p_agent_ssd_spdk_io_timeout_ms = 5000;
  bool p2p_agent_ssd_spdk_enable_wrr = false;
  std::string p2p_agent_ssd_admission = "always";
  std::string p2p_agent_ssd_seq_cutoff = "4MiB";
  std::string p2p_agent_ssd_crc_mode = "always";
  uint32_t p2p_agent_ssd_hp_reserve_pct = 0;
  std::string p2p_agent_ssd_scope_quotas;
  std::string p2p_agent_shm_readonly_touch_addr;
  std::string p2p_agent_host_metrics_shm;
  uint32_t p2p_agent_ssd_wm_l1 = 75;
  uint32_t p2p_agent_ssd_wm_l2 = 90;
  uint64_t p2p_agent_ssd_qos_fg_mbps = 0;
  uint64_t p2p_agent_ssd_qos_bg_mbps = 0;
  bool p2p_agent_ssd_discard = false;
  std::string p2p_agent_block_size = "1MiB";
  std::string p2p_agent_secret;
  std::string p2p_agent_cd_config;
  std::string p2p_agent_rdma_dev;
  uint32_t p2p_agent_rdma_qps = 8;
  int32_t p2p_agent_rdma_gid_idx = -1;
  uint64_t p2p_agent_timeout_ms = 3000;
  uint64_t p2p_agent_peer_soft_timeout_ms = 400;
  uint64_t p2p_agent_peer_hedge_delay_ms = 120;
  uint32_t p2p_agent_peer_slow_eject = 3;
  std::string p2p_agent_root_stripe_bytes = "256MiB";
  uint32_t p2p_agent_ssd_admit_min_hits = 1;
  uint32_t p2p_agent_ssd_bp_watermark = 75;
  uint32_t p2p_agent_heartbeat_sec = 5;
  bool p2p_agent_shm_readonly = false;
  std::string p2p_agent_root_discovery_dns;
  uint32_t p2p_agent_root_discovery_sec = 15;
  bool p2p_agent_auth_require_hmac = false;
  bool p2p_agent_tls_enabled = false;
  std::string p2p_agent_tls_cert;
  std::string p2p_agent_tls_key;
  std::string p2p_agent_tls_ca;
  bool p2p_agent_tls_require_client_cert = false;
  bool p2p_agent_tls_insecure_skip_verify = false;
  std::string p2p_agent_wire_compress = "auto";
  bool p2p_agent_cgroup_auto_shrink = false;
  uint32_t p2p_agent_cgroup_watermark = 85;
  std::string p2p_agent_root_backup_file;
  std::string p2p_agent_root_prefix_groups;
  std::string p2p_agent_domain;
  uint64_t p2p_agent_egress_mbps = 0;
  std::string p2p_agent_scope_breaker;
  bool p2p_agent_primary_self_root = false;
  CLI::App *sub_p2p_agent = app.add_subcommand(
      "p2p-agent",
      "Run P2P FS Agent daemon (composable Local FS [mem & ssd/file] + P2P "
      "peer tree server -> Root FS -> optional Remote fallback).");
  sub_p2p_agent->add_option("--listen", p2p_agent_listen,
                            "Listen host:port (default: 0.0.0.0:19701)");
  sub_p2p_agent->add_option("--advertise", p2p_agent_advertise,
                            "Advertised host:port sent to Root (default: bound_addr)");
  sub_p2p_agent->add_option("--roots", p2p_agent_roots,
                            "Comma-separated Root FS host:port list");
  sub_p2p_agent->add_option("--root-discovery-dns,--root_discovery_dns",
                            p2p_agent_root_discovery_dns,
                            "Dynamic Root discovery ('dns:host:port' or 'srv:_svc._tcp.dom')");
  sub_p2p_agent->add_option("--root-discovery-sec", p2p_agent_root_discovery_sec,
                            "Root DNS discovery refresh interval sec (default: 15)");
  sub_p2p_agent->add_option("--root-backup-file,--root_backup_file",
                            p2p_agent_root_backup_file,
                            "Atomic .rootlist disk backup file for DNS outages");
  sub_p2p_agent->add_option("--root-prefix-groups,--root_prefix_groups",
                            p2p_agent_root_prefix_groups,
                            "Prefix-mux Root groups ('/models/=r1:p;/data/=r2:p')");
  sub_p2p_agent->add_option("--domain,--p2p_domain", p2p_agent_domain,
                            "VPC/AZ domain isolation tag for P2P tree routing");
  sub_p2p_agent->add_option("--egress-mbps,--egress_mbps", p2p_agent_egress_mbps,
                            "Agent peer-serve egress throttle MB/s (0=unlimited)");
  sub_p2p_agent->add_option("--scope-breaker,--scope_breaker",
                            p2p_agent_scope_breaker,
                            "Dynamic prefix/regex breaker rules ('/pfx/=500;^/bad/=0')");
  sub_p2p_agent->add_flag("--enable-primary-self-root,--enable_primary_self_root",
                          p2p_agent_primary_self_root,
                          "Short-circuit P2P hop when HRW selects self as primary Root");
  sub_p2p_agent->add_option("--chain", p2p_agent_chain,
                            "Declarative cache chain (default: auto)");
  sub_p2p_agent->add_flag("--enable-shm,!--no-shm,--enable_shm,!--no_shm",
                          p2p_agent_enable_shm,
                          "Enable Agent Local Mem (SHM) cache (default: on)");
  sub_p2p_agent->add_option("--shm-dir,--shm_dir", p2p_agent_shm_dir,
                            "Agent SHM directory (default: /dev/shm/ossfs2_shm)");
  sub_p2p_agent->add_option("--shm-name,--shm_name", p2p_agent_shm_name,
                            "Agent SHM instance name (default: p2p_agent)");
  sub_p2p_agent->add_option("--shm-size,--shm_size", p2p_agent_shm_size,
                            "Agent SHM capacity (default: 256MiB)");
  sub_p2p_agent->add_option("--shm-backend,--shm_backend",
                            p2p_agent_shm_backend,
                            "Agent SHM backend: posix_shm or dram (default: posix_shm)");
  sub_p2p_agent->add_option("--shm-evict-policy,--shm_evict_policy",
                            p2p_agent_evict_policy,
                            "Agent SHM evict policy: 2q, lru, or fifo (default: 2q)");
  sub_p2p_agent->add_option("--shm-ttl-sec,--shm_ttl_sec", p2p_agent_ttl_sec,
                            "Agent SHM absolute TTL seconds (default: 0 = off)");
  sub_p2p_agent->add_option("--shm-idle-ttl-sec,--shm_idle_ttl_sec",
                            p2p_agent_idle_ttl_sec,
                            "Agent SHM sliding idle TTL seconds (default: 0 = off)");
  sub_p2p_agent->add_option("--reattach-wait-ms,--reattach_wait_ms",
                            p2p_agent_reattach_wait_ms,
                            "Hot-upgrade flock wait timeout ms (default: 0)");
  sub_p2p_agent->add_option("--ssd-dir,--ssd_dir", p2p_agent_ssd_dir,
                            "Agent Local SSD/File cache directory (optional)");
  sub_p2p_agent->add_option("--ssd-size,--ssd_size", p2p_agent_ssd_size,
                            "Agent Local SSD/File capacity (default: 2GiB)");
  sub_p2p_agent->add_option("--ssd-engine,--ssd_cache_engine",
                            p2p_agent_ssd_engine,
                            "Agent SSD cache engine: sparse_file | fiemap | chunk_block");
  sub_p2p_agent->add_option("--ssd-io-engine,--ssd_io_engine",
                            p2p_agent_ssd_io_engine,
                            "Agent SSD I/O engine: auto|posix|posix_direct|libaio|io_uring|spdk|memory");
  sub_p2p_agent->add_option("--ssd-device,--ssd_device_path",
                            p2p_agent_ssd_device,
                            "Agent SSD single file / /dev/nvme* / spdk:* path");
  sub_p2p_agent->add_option("--ssd-io-depth,--ssd_io_depth",
                            p2p_agent_ssd_io_depth,
                            "Agent SSD async I/O queue depth (default: 64)");
  sub_p2p_agent->add_option("--ssd-io-queues,--ssd_io_queues",
                            p2p_agent_ssd_io_queues,
                            "Agent SSD parallel I/O ring/context queues (default: 4)");
  sub_p2p_agent->add_flag("--ssd-io-uring-sqpoll",
                          p2p_agent_ssd_io_uring_sqpoll,
                          "Enable io_uring SQPOLL on Agent SSD");
  sub_p2p_agent->add_flag("--ssd-io-uring-iopoll",
                          p2p_agent_ssd_io_uring_iopoll,
                          "Enable io_uring IOPOLL on Agent SSD");
  sub_p2p_agent->add_option("--ssd-spdk-poll-mode",
                            p2p_agent_ssd_spdk_poll_mode,
                            "Agent SPDK poll mode: hybrid | polling | interrupt");
  sub_p2p_agent->add_option("--ssd-spdk-reactors", p2p_agent_ssd_spdk_reactors,
                            "Agent SPDK reactor threads per shard (1..8)");
  sub_p2p_agent->add_option("--ssd-spdk-mem-mb", p2p_agent_ssd_spdk_mem_mb,
                            "Agent SPDK DPDK hugepage budget MiB (default: 512)");
  sub_p2p_agent->add_option("--ssd-spdk-io-timeout-ms",
                            p2p_agent_ssd_spdk_io_timeout_ms,
                            "Agent SPDK in-flight I/O watchdog timeout ms");
  sub_p2p_agent->add_flag("--ssd-spdk-enable-wrr",
                          p2p_agent_ssd_spdk_enable_wrr,
                          "Enable Agent SPDK WRR / priority reactor lane isolation");
  sub_p2p_agent->add_option("--ssd-admission,--ssd_admission_policy",
                            p2p_agent_ssd_admission,
                            "Agent SSD admission policy: always | tinylfu | seq_cutoff");
  sub_p2p_agent->add_option("--ssd-seq-cutoff-bytes,--ssd_seq_cutoff_bytes",
                            p2p_agent_ssd_seq_cutoff,
                            "Agent SSD sequential cutoff threshold (default: 4MiB)");
  sub_p2p_agent->add_option("--ssd-crc-mode,--ssd_crc_mode",
                            p2p_agent_ssd_crc_mode,
                            "Agent ChunkBlock CRC mode: always | once_per_boot | off");
  sub_p2p_agent->add_option("--ssd-high-priority-reserve-pct,--ssd_high_priority_reserve_pct",
                            p2p_agent_ssd_hp_reserve_pct,
                            "Agent ChunkBlock high-priority slot reserve pct (0..50)");
  sub_p2p_agent->add_option("--ssd-scope-quotas,--ssd_scope_quotas",
                            p2p_agent_ssd_scope_quotas,
                            "Agent per-scope SSD quotas ('scopeA=1GiB;scopeB=512MiB')");
  sub_p2p_agent->add_option("--shm-readonly-touch-addr,--shm_readonly_touch_addr",
                            p2p_agent_shm_readonly_touch_addr,
                            "Owner P2P/admin host:port or unix:<path> for read-only SHM touch");
  sub_p2p_agent->add_option("--host-metrics-shm,--host_metrics_shm",
                            p2p_agent_host_metrics_shm,
                            "Shared POSIX SHM path for cross-process host metrics aggregation");
  sub_p2p_agent->add_option("--ssd-watermark-l1", p2p_agent_ssd_wm_l1,
                            "Agent SSD L1 reclaim watermark pct (default: 75)");
  sub_p2p_agent->add_option("--ssd-watermark-l2", p2p_agent_ssd_wm_l2,
                            "Agent SSD L2 emergency watermark pct (default: 90)");
  sub_p2p_agent->add_option("--ssd-qos-fg-read-mbps", p2p_agent_ssd_qos_fg_mbps,
                            "Agent SSD foreground read cap MiB/s (0=unlimited)");
  sub_p2p_agent->add_option("--ssd-qos-bg-write-mbps",
                            p2p_agent_ssd_qos_bg_mbps,
                            "Agent SSD background write cap MiB/s (0=unlimited)");
  sub_p2p_agent->add_flag("--ssd-discard", p2p_agent_ssd_discard,
                          "Enable hole-punch/BLKDISCARD/SPDK unmap on Agent SSD evictions");
  sub_p2p_agent->add_option("--block-size,--block_size", p2p_agent_block_size,
                            "Cache block size (default: 1MiB)");
  sub_p2p_agent->add_option("--auth-secret,--auth_secret", p2p_agent_secret,
                            "Optional shared HMAC-SHA256 / token secret");
  sub_p2p_agent->add_flag("--auth-require-hmac,--auth_require_hmac",
                          p2p_agent_auth_require_hmac,
                          "Require HMAC-SHA256 timestamp+nonce auth");
  sub_p2p_agent->add_flag("--tls,--tls-enabled", p2p_agent_tls_enabled,
                          "Enable OpenSSL 3.5 TLS/mTLS for Agent server & client");
  sub_p2p_agent->add_option("--tls-cert", p2p_agent_tls_cert,
                            "TLS PEM certificate path");
  sub_p2p_agent->add_option("--tls-key", p2p_agent_tls_key,
                            "TLS PEM private key path");
  sub_p2p_agent->add_option("--tls-ca", p2p_agent_tls_ca,
                            "TLS CA PEM bundle");
  sub_p2p_agent->add_flag("--tls-require-client-cert",
                          p2p_agent_tls_require_client_cert,
                          "Enforce mTLS client cert on Agent listener");
  sub_p2p_agent->add_flag("--tls-insecure-skip-verify",
                          p2p_agent_tls_insecure_skip_verify,
                          "Skip server cert verify (dev/self-signed only)");
  sub_p2p_agent->add_option("--wire-compress,--wire_compress",
                            p2p_agent_wire_compress,
                            "Wire compression: off | auto | lz4 | zstd (default: auto)");
  sub_p2p_agent->add_flag("--shm-cgroup-auto-shrink",
                          p2p_agent_cgroup_auto_shrink,
                          "Auto-shrink Agent SHM under cgroup memory pressure");
  sub_p2p_agent->add_option("--shm-cgroup-watermark",
                            p2p_agent_cgroup_watermark,
                            "Cgroup memory watermark pct (default: 85)");
  sub_p2p_agent->add_option("--rdma-dev,--rdma_dev", p2p_agent_rdma_dev,
                            "Optional RoCEv2 RDMA device ('auto' or 'mlx5_0')");
  sub_p2p_agent->add_option("--rdma-qps,--rdma_qps", p2p_agent_rdma_qps,
                            "Max concurrent RoCEv2 RC QPs per peer (default: 8)");
  sub_p2p_agent->add_option(
      "--rdma-gid-idx,--rdma_gid_idx", p2p_agent_rdma_gid_idx,
      "RoCEv2 GID index override (-1 = auto-match TCP socket IPv4/IPv6)");
  sub_p2p_agent->add_option("--timeout-ms,--timeout_ms", p2p_agent_timeout_ms,
                            "Per-RPC timeout to Root/peers in ms (default: 3000)");
  sub_p2p_agent->add_option(
      "--peer-soft-timeout-ms,--peer_soft_timeout_ms",
      p2p_agent_peer_soft_timeout_ms,
      "Tighter peer Agent soft timeout ms (default: 400)");
  sub_p2p_agent->add_option(
      "--peer-hedge-delay-ms,--peer_hedge_delay_ms",
      p2p_agent_peer_hedge_delay_ms,
      "Hedged read delay ms to Root on peer stall (default: 120, 0=off)");
  sub_p2p_agent->add_option(
      "--peer-slow-eject,--peer_slow_consecutive_eject",
      p2p_agent_peer_slow_eject,
      "Consecutive slow RPCs before surgical peer ejection (default: 3)");
  sub_p2p_agent->add_option(
      "--root-stripe-bytes,--root_stripe_bytes", p2p_agent_root_stripe_bytes,
      "Large-file HRW stripe size across Roots (default: 256MiB, 0=off)");
  sub_p2p_agent->add_option(
      "--ssd-admit-min-hits,--ssd_admit_min_hits",
      p2p_agent_ssd_admit_min_hits,
      "Min hits before persisting L1 SHM block to L2 SSD (1=always, 2=2Q)");
  sub_p2p_agent->add_option(
      "--ssd-backpressure-watermark,--ssd_backpressure_high_watermark_pct",
      p2p_agent_ssd_bp_watermark,
      "Async SSD queue high-watermark pct skipping 1-hit scans (default: 75)");
  sub_p2p_agent->add_option(
      "--heartbeat-sec,--heartbeat_sec", p2p_agent_heartbeat_sec,
      "Periodic heartbeat interval to Root in seconds (default: 5, 0=off)");
  sub_p2p_agent->add_flag("--shm-read-only,--shm_read_only",
                          p2p_agent_shm_readonly,
                          "Attach Agent SHM in lock-free PROT_READ mode");
  sub_p2p_agent->add_option(
      "--cloud-drive-config,--cloud_drive_config", p2p_agent_cd_config,
      "Optional CloudDrive JSON config for direct Remote FS fallback");

  // Standalone P2P operational & diagnostic CLI suite (`ossfs2 p2p ...`):
  //   query | hit | prefetch | put | cat
  CLI::App *sub_p2p_cli = app.add_subcommand(
      "p2p",
      "P2P cache operational CLI (query HRW routing, hit probe, prefetch, "
      "put-seed block, or cat object via HTTP Range gateway).");
  std::string p2p_cli_addr;
  std::string p2p_cli_roots;
  std::string p2p_cli_prefix_groups;
  std::string p2p_cli_scope = "default";
  std::string p2p_cli_path;
  std::string p2p_cli_ver;
  std::string p2p_cli_secret;
  std::string p2p_cli_file;
  std::string p2p_cli_output;
  std::string p2p_cli_range;
  std::string p2p_cli_bs = "1MiB";
  std::string p2p_cli_stripe_bytes = "256MiB";
  uint64_t p2p_cli_size = 0;
  uint64_t p2p_cli_blk = 0;
  uint64_t p2p_cli_count = 4;
  bool p2p_cli_skip_if_cached = false;

  CLI::App *sub_p2p_query = sub_p2p_cli->add_subcommand(
      "query", "Inspect HRW Root selection and large-file stripe mapping");
  sub_p2p_query->add_option("--roots", p2p_cli_roots, "Comma-separated Root list");
  sub_p2p_query->add_option("--prefix-groups", p2p_cli_prefix_groups,
                            "Optional prefix-mux Root groups");
  sub_p2p_query->add_option("--scope", p2p_cli_scope, "Object scope");
  sub_p2p_query->add_option("--path", p2p_cli_path, "Object path")->required();
  sub_p2p_query->add_option("--ver", p2p_cli_ver, "Object version/ETag");
  sub_p2p_query->add_option("--size", p2p_cli_size, "File size in bytes");
  sub_p2p_query->add_option("--blk", p2p_cli_blk, "Block index");
  sub_p2p_query->add_option("--bs", p2p_cli_bs, "Block size (default: 1MiB)");
  sub_p2p_query->add_option("--stripe-bytes", p2p_cli_stripe_bytes,
                            "Stripe size (default: 256MiB)");

  CLI::App *sub_p2p_hit = sub_p2p_cli->add_subcommand(
      "hit", "Zero-payload cache hit probe (GET /p2p/v1/hit)");
  sub_p2p_hit->add_option("--addr", p2p_cli_addr, "Target Root/Agent host:port")
      ->required();
  sub_p2p_hit->add_option("--scope", p2p_cli_scope, "Object scope");
  sub_p2p_hit->add_option("--path", p2p_cli_path, "Object path")->required();
  sub_p2p_hit->add_option("--ver", p2p_cli_ver, "Object version/ETag");
  sub_p2p_hit->add_option("--size", p2p_cli_size, "File size in bytes")->required();
  sub_p2p_hit->add_option("--blk", p2p_cli_blk, "Block index (default: 0)");
  sub_p2p_hit->add_option("--bs", p2p_cli_bs, "Block size (default: 1MiB)");
  sub_p2p_hit->add_option("--auth-secret", p2p_cli_secret, "Shared HMAC secret");

  CLI::App *sub_p2p_prefetch = sub_p2p_cli->add_subcommand(
      "prefetch", "Server-side block pre-warming (POST /p2p/v1/prefetch)");
  sub_p2p_prefetch->add_option("--addr", p2p_cli_addr, "Target Root/Agent host:port")
      ->required();
  sub_p2p_prefetch->add_option("--scope", p2p_cli_scope, "Object scope");
  sub_p2p_prefetch->add_option("--path", p2p_cli_path, "Object path")->required();
  sub_p2p_prefetch->add_option("--ver", p2p_cli_ver, "Object version/ETag");
  sub_p2p_prefetch->add_option("--size", p2p_cli_size, "File size in bytes")
      ->required();
  sub_p2p_prefetch->add_option("--start-blk", p2p_cli_blk, "Start block index");
  sub_p2p_prefetch->add_option("--count", p2p_cli_count, "Blocks to warm (default: 4)");
  sub_p2p_prefetch->add_option("--bs", p2p_cli_bs, "Block size (default: 1MiB)");
  sub_p2p_prefetch->add_option("--auth-secret", p2p_cli_secret, "Shared HMAC secret");

  CLI::App *sub_p2p_put = sub_p2p_cli->add_subcommand(
      "put", "Push-seed a local file into Root/Agent cache (PUT /p2p/v1/block)");
  sub_p2p_put->add_option("--addr", p2p_cli_addr, "Target Root/Agent host:port")
      ->required();
  sub_p2p_put->add_option("--scope", p2p_cli_scope, "Object scope");
  sub_p2p_put->add_option("--path", p2p_cli_path, "Target object path")->required();
  sub_p2p_put->add_option("--ver", p2p_cli_ver, "Object version/ETag");
  sub_p2p_put->add_option("--file", p2p_cli_file, "Local source file path")
      ->required();
  sub_p2p_put->add_option("--bs", p2p_cli_bs, "Block size (default: 1MiB)");
  sub_p2p_put->add_flag("--skip-if-cached", p2p_cli_skip_if_cached,
                        "Skip blocks already present in target cache");
  sub_p2p_put->add_option("--auth-secret", p2p_cli_secret, "Shared HMAC secret");

  CLI::App *sub_p2p_cat = sub_p2p_cli->add_subcommand(
      "cat", "Fetch object or byte range via P2P HTTP Range gateway without FUSE");
  sub_p2p_cat->add_option("--addr", p2p_cli_addr, "Target Root/Agent host:port")
      ->required();
  sub_p2p_cat->add_option("--scope", p2p_cli_scope, "Object scope");
  sub_p2p_cat->add_option("--path", p2p_cli_path, "Object path")->required();
  sub_p2p_cat->add_option("--ver", p2p_cli_ver, "Object version/ETag");
  sub_p2p_cat->add_option("--size", p2p_cli_size, "Optional explicit file size");
  sub_p2p_cat->add_option("--range", p2p_cli_range,
                          "Optional byte range (e.g. '0-4095' or 'bytes=0-4095')");
  sub_p2p_cat->add_option("-o,--output", p2p_cli_output,
                          "Output file path (default: stdout)");
  sub_p2p_cat->add_option("--auth-secret", p2p_cli_secret, "Shared HMAC secret");

  uint32_t ebpf_duration_sec = 5;
  uint32_t ebpf_flush_interval_sec = 0;
  std::string ebpf_format = "json";
  std::string ebpf_prom_textfile;

  // Read-only OverlayBD (ZFile + LSMT + Ext4 / EROFS / TurboOCI) FUSE mount
  // suitable as a Linux kernel OverlayFS lowerdir.
  std::string obd_mountpoint;
  std::string obd_config_json;
  std::string obd_layers_csv;
  std::string obd_target_file;
  std::string obd_gzip_index;
  std::string obd_extra_devs_csv;
  std::string obd_ssd_dir;
  std::string obd_ssd_engine = "fiemap";
  std::string obd_ssd_size = "2GiB";
  std::string obd_shm_size = "128MiB";
  std::string obd_roots;
  std::string obd_overlay_upper;
  std::string obd_overlay_work;
  std::string obd_overlay_merged;
  bool obd_allow_other = true;
  bool obd_inspect_only = false;
  int obd_threads = 8;
  CLI::App *sub_overlaybd = app.add_subcommand(
      "overlaybd-mount",
      "Mount compressed OverlayBD (ZFile+LSMT+Ext4 / EROFS / TurboOCI) as a "
      "read-only FUSE directory (usable directly as kernel OverlayFS lowerdir).");
  sub_overlaybd->add_option("mountpoint", obd_mountpoint,
                            "FUSE mountpoint directory (optional with --inspect-only)");
  sub_overlaybd->add_option("--config", obd_config_json,
                            "OverlayBD config.v1.json manifest path");
  sub_overlaybd->add_option(
      "--layers", obd_layers_csv,
      "Comma-separated bottom-to-top layer paths (ZFile/LSMT/Ext4/EROFS)");
  sub_overlaybd->add_option("--target-file", obd_target_file,
                            "Optional TurboOCI backing OCI .tar / .tar.gz blob");
  sub_overlaybd->add_option("--gzip-index", obd_gzip_index,
                            "Optional TurboOCI ddgzidx index for --target-file");
  sub_overlaybd->add_option(
      "--extra-devices", obd_extra_devs_csv,
      "Optional comma-separated extra external chunk blobs for multi-device EROFS");
  sub_overlaybd->add_option("--ssd-dir", obd_ssd_dir,
                            "Optional local SSD cache directory (default engine: fiemap)");
  sub_overlaybd->add_option("--ssd-engine", obd_ssd_engine,
                            "Local SSD cache engine: fiemap | sparse_file | chunk_block");
  sub_overlaybd->add_option("--ssd-size", obd_ssd_size,
                            "Local SSD cache capacity (default: 2GiB)");
  sub_overlaybd->add_option("--shm-size", obd_shm_size,
                            "Local SHM cache capacity when caching enabled (default: 128MiB)");
  sub_overlaybd->add_option("--roots", obd_roots,
                            "Optional comma-separated P2P Root FS host:port list");
  sub_overlaybd->add_option("--overlay-upper", obd_overlay_upper,
                            "Optional OverlayFS upperdir path");
  sub_overlaybd->add_option("--overlay-work", obd_overlay_work,
                            "Optional OverlayFS workdir path");
  sub_overlaybd->add_option("--overlay-merged", obd_overlay_merged,
                            "Optional OverlayFS merged mountpoint");
  sub_overlaybd->add_flag("--allow-other,!--no-allow-other", obd_allow_other,
                          "Pass -o allow_other to FUSE for OverlayFS lowerdir (default: on)");
  sub_overlaybd->add_flag("--inspect-only", obd_inspect_only,
                          "Parse image and print root summary JSON without mounting FUSE");
  sub_overlaybd->add_option("--threads", obd_threads,
                            "FUSE worker threads (default: 8)");

  // Read-only POSIX virtual directory FUSE mount for `.tar` / `.tar.gz`
  // archives (WebDataset shards, OCI layers) backed by TarVirtualArchive +
  // optional GzIndexReader & multi-tier cache.
  std::string arc_mountpoint;
  std::string arc_file;
  std::string arc_gzip_index;
  std::string arc_ssd_dir;
  std::string arc_ssd_engine = "fiemap";
  std::string arc_ssd_size = "2GiB";
  std::string arc_shm_size = "128MiB";
  std::string arc_roots;
  bool arc_allow_other = true;
  bool arc_inspect_only = false;
  int arc_threads = 8;
  CLI::App *sub_archive = app.add_subcommand(
      "archive-mount",
      "Mount a .tar or .tar.gz archive (with optional ddgzidx gzip index) as "
      "a read-only FUSE virtual directory tree.");
  sub_archive->add_option("mountpoint", arc_mountpoint,
                          "Target read-only FUSE mountpoint directory");
  sub_archive->add_option("--archive", arc_file,
                          "Path to .tar or .tar.gz archive blob")->required();
  sub_archive->add_option("--gzip-index", arc_gzip_index,
                          "Optional ddgzidx index for O(1) random access over .tar.gz");
  sub_archive->add_option("--ssd-dir", arc_ssd_dir,
                          "Optional local SSD cache directory (default engine: fiemap)");
  sub_archive->add_option("--ssd-engine", arc_ssd_engine,
                          "Local SSD cache engine: fiemap | sparse_file | chunk_block");
  sub_archive->add_option("--ssd-size", arc_ssd_size,
                          "Local SSD cache capacity (default: 2GiB)");
  sub_archive->add_option("--shm-size", arc_shm_size,
                          "Local SHM cache capacity when caching enabled (default: 128MiB)");
  sub_archive->add_option("--roots", arc_roots,
                          "Optional comma-separated P2P Root FS host:port list");
  sub_archive->add_flag("--allow-other,!--no-allow-other", arc_allow_other,
                        "Pass -o allow_other to FUSE (default: on)");
  sub_archive->add_flag("--inspect-only", arc_inspect_only,
                        "Parse archive and print root summary JSON without mounting FUSE");
  sub_archive->add_option("--threads", arc_threads,
                          "FUSE worker threads (default: 8)");
  CLI::App *sub_ebpf = app.add_subcommand(
      "ebpf-trace",
      "Run native zero-dependency Linux bpf(2) FUSE kernel latency tracer "
      "(no bpftrace required).");
  sub_ebpf->add_option("--duration", ebpf_duration_sec,
                       "Capture duration in seconds (default: 5)");
  sub_ebpf->add_option("--format", ebpf_format,
                       "Output format: json or prometheus (default: json)");
  sub_ebpf->add_option(
      "--prom-textfile,--prom_textfile", ebpf_prom_textfile,
      "Atomically write Prometheus textfile exposition to this path (for "
      "node_exporter textfile collector)");
  sub_ebpf->add_option(
      "--interval", ebpf_flush_interval_sec,
      "Periodic textfile flush interval in seconds during capture (0 = end "
      "only)");

  std::string cache_check_path;
  bool cache_check_repair = false;
  bool cache_check_dump_records = false;
  CLI::App *sub_cache_check = app.add_subcommand(
      "cache-check",
      "Offline validator & repair engine for dual-CRC32C DiskCache pages, "
      "unlink WAL, and MmapPersistSlotTable.");
  sub_cache_check->add_option("path", cache_check_path,
                              "Path to cache/WAL/slot-table file to inspect");
  sub_cache_check->add_flag(
      "--repair", cache_check_repair,
      "Truncate corrupted trailing framed DiskCache pages to last valid offset");
  sub_cache_check->add_flag(
      "--dump-records", cache_check_dump_records,
      "Dump decoded per-record JSON entries from DiskCache, slot table, or WAL");

  app.add_flag("-v,--version", show_version, "Show version");

  if (argc >= 2 && strcmp(argv[1], "cache-check") == 0) {
    std::string target_path;
    bool dump_records = false;
    OssFileSystem::OfflineCacheInspector::Mode mode =
        OssFileSystem::OfflineCacheInspector::Mode::kInspect;
    OssFileSystem::OfflineCacheInspector::RunOptions run_opts;
    for (int i = 2; i < argc; ++i) {
      std::string a(argv[i]);
      if (a == "-h" || a == "--help") {
        printf(
            "Usage: ossfs2 cache-check "
            "[--mode=inspect|verify|repair|seal|abandon|export | --repair | "
            "--verify | --seal | --abandon | --export-to <file> | --offline | "
            "--authorize-abandon | --expected-etag <etag> | "
            "--expected-crc64 <u64> | --dump-records] <path>\n");
        return 0;
      }
      if (a == "--repair") {
        mode = OssFileSystem::OfflineCacheInspector::Mode::kRepair;
      } else if (a == "--dump-records") {
        dump_records = true;
      } else if (a == "--inspect") {
        mode = OssFileSystem::OfflineCacheInspector::Mode::kInspect;
      } else if (a == "--verify") {
        mode = OssFileSystem::OfflineCacheInspector::Mode::kVerify;
      } else if (a == "--seal") {
        mode = OssFileSystem::OfflineCacheInspector::Mode::kSeal;
      } else if (a == "--abandon") {
        mode = OssFileSystem::OfflineCacheInspector::Mode::kAbandon;
      } else if (a == "--offline") {
        run_opts.offline = true;
      } else if (a == "--authorize-abandon") {
        run_opts.authorize_abandon = true;
      } else if (a == "--export-to" && i + 1 < argc) {
        mode = OssFileSystem::OfflineCacheInspector::Mode::kExport;
        run_opts.export_path = argv[++i];
      } else if (a.rfind("--export-to=", 0) == 0) {
        mode = OssFileSystem::OfflineCacheInspector::Mode::kExport;
        run_opts.export_path = a.substr(12);
      } else if (a == "--expected-etag" && i + 1 < argc) {
        run_opts.expected_etag = argv[++i];
      } else if (a.rfind("--expected-etag=", 0) == 0) {
        run_opts.expected_etag = a.substr(16);
      } else if (a == "--expected-crc64" && i + 1 < argc) {
        run_opts.expected_crc64 = std::strtoull(argv[++i], nullptr, 0);
        run_opts.has_expected_crc64 = true;
      } else if (a.rfind("--expected-crc64=", 0) == 0) {
        run_opts.expected_crc64 = std::strtoull(a.c_str() + 17, nullptr, 0);
        run_opts.has_expected_crc64 = true;
      } else if (a == "--mode" && i + 1 < argc) {
        if (!OssFileSystem::OfflineCacheInspector::parse_mode(argv[++i],
                                                              &mode)) {
          fprintf(stderr, "ERROR: invalid --mode value\n");
          return 2;
        }
      } else if (a.rfind("--mode=", 0) == 0) {
        if (!OssFileSystem::OfflineCacheInspector::parse_mode(a.substr(7),
                                                              &mode)) {
          fprintf(stderr, "ERROR: invalid --mode value\n");
          return 2;
        }
      } else if (a == "--path" && i + 1 < argc) {
        target_path = argv[++i];
      } else if (a.rfind("--path=", 0) == 0) {
        target_path = a.substr(7);
      } else if (!a.empty() && a[0] != '-') {
        target_path = a;
      }
    }
    if (target_path.empty()) {
      fprintf(stderr,
              "Usage: ossfs2 cache-check "
              "[--mode=inspect|verify|repair|seal|abandon|export] <path>\n");
      return 2;
    }
    if (dump_records) {
      printf("%s\n",
             OssFileSystem::OfflineCacheInspector::dump_records_json(target_path)
                 .c_str());
      return 0;
    }
    auto rep = OssFileSystem::OfflineCacheInspector::run_mode(target_path, mode,
                                                              run_opts);
    printf("%s\n",
           OssFileSystem::OfflineCacheInspector::format_report_json(rep).c_str());
    const bool do_repair =
        (mode == OssFileSystem::OfflineCacheInspector::Mode::kRepair);
    return (rep.ok || (do_repair && rep.repaired_bytes > 0)) ? 0 : 1;
  }

  // P55 (P3-07) + P59 (N-P0-28): Fast dlopen backend library preflight check
  // with RTLD_NODELETE (never dlclose() Go/atexit plugin runtimes) and ELF
  // (st_dev, st_ino) identity verification via /proc/self/maps.
  if (argc >= 3 && strcmp(argv[1], "--check-backend-library") == 0) {
    struct stat req_st {};
    const bool have_req_st = (::stat(argv[2], &req_st) == 0);
    void *h = ::dlopen(argv[2], RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
    if (!h) {
      fprintf(stderr, "ERROR: dlopen(%s) failed: %s\n", argv[2],
              ::dlerror() ? ::dlerror() : "unknown");
      return 1;
    }
    if (have_req_st) {
      bool inode_matched = false;
      std::ifstream mfs("/proc/self/maps");
      std::string line;
      while (std::getline(mfs, line)) {
        // Format: addr perms offset dev inode pathname
        std::istringstream iss(line);
        std::string addr, perms, off, dev_hex;
        unsigned long long ino = 0;
        if (iss >> addr >> perms >> off >> dev_hex >> ino) {
          if (ino == static_cast<unsigned long long>(req_st.st_ino)) {
            inode_matched = true;
            break;
          }
        }
      }
      if (!inode_matched) {
        fprintf(stderr, "ERROR: loaded library inode mismatch for %s\n", argv[2]);
        return 1;
      }
    }
    printf("OK backend library loadable: %s\n", argv[2]);
    return 0;
  }

  // P55 (P1-40) + P59 (N-P1-30) + P76 (G71-P1-30): Native C++ `kctl` emergency
  // VDUSE/FUSE control helper supporting `--mountpoint <mp>` resolution on BOTH
  // `abort_vduse` and `del_vduse`, returning ENOENT (2) if unresolvable, and
  // issuing `VDUSE_DESTROY_DEV` ioctl alongside `vdpa dev del`.
  if (argc >= 2 && strcmp(argv[1], "kctl") == 0) {
    if (argc < 4) {
      fprintf(stderr,
              "Usage: ossfs2 kctl <del_vduse|abort_vduse> "
              "(<dev_name> | --mountpoint <mp>)\n");
      return 2;
    }
    std::string sub(argv[2]);
    if (sub != "abort_vduse" && sub != "del_vduse") {
      fprintf(stderr, "ERROR: unknown kctl subcommand: %s\n", sub.c_str());
      return 2;
    }
    std::string dev;
    std::string match_mp;
    std::string arg3(argv[3]);
    if (arg3 == "--mountpoint") {
      if (argc < 5 || argv[4][0] == '\0') {
        fprintf(stderr, "ERROR: --mountpoint requires a non-empty path\n");
        return 2;
      }
      match_mp = argv[4];
    } else if (arg3.rfind("--mountpoint=", 0) == 0) {
      match_mp = arg3.substr(13);
      if (match_mp.empty()) {
        fprintf(stderr, "ERROR: --mountpoint requires a non-empty path\n");
        return 2;
      }
    } else {
      dev = arg3;
      if (dev.empty() || dev.find('/') != std::string::npos ||
          dev.find("..") != std::string::npos || has_control_chars(dev) ||
          dev.size() >= 256) {
        fprintf(stderr, "ERROR: invalid device name\n");
        return 2;
      }
    }
    while (match_mp.size() > 1 && match_mp.back() == '/') {
      match_mp.pop_back();
    }

    // P63 (G63-P0-08): Resolve virtiofs device & major:minor ONLY from
    // /proc/self/mountinfo — NEVER call ::stat() on a hung mountpoint!
    std::unordered_set<unsigned int> target_minors;
    if (!match_mp.empty() || sub == "abort_vduse") {
      std::ifstream mfs("/proc/self/mountinfo");
      std::string line;
      while (std::getline(mfs, line)) {
        size_t sep = line.find(" - ");
        if (sep == std::string::npos) continue;
        std::istringstream pre(line.substr(0, sep));
        std::string mnt_id, parent_id, majmin, root, mnt_point;
        if (!(pre >> mnt_id >> parent_id >> majmin >> root >> mnt_point)) {
          continue;
        }
        while (mnt_point.size() > 1 && mnt_point.back() == '/') {
          mnt_point.pop_back();
        }
        std::istringstream post(line.substr(sep + 3));
        std::string fstype, src;
        if (!(post >> fstype >> src)) continue;
        if (fstype != "virtiofs") continue;
        bool matched = false;
        if (!match_mp.empty()) {
          if (mnt_point == match_mp) {
            matched = true;
            if (dev.empty()) dev = src;
          }
        } else if (src == dev) {
          matched = true;
        }
        if (matched) {
          unsigned int maj = 0, min = 0;
          if (std::sscanf(majmin.c_str(), "%u:%u", &maj, &min) == 2 &&
              maj == 0) {
            target_minors.insert(min);
          }
        }
      }
    }
    if (dev.empty()) {
      fprintf(stderr,
              "ERROR: %s failed: no virtiofs device found in /proc/self/mountinfo "
              "for mountpoint %s\n",
              sub.c_str(), match_mp.c_str());
      return 2;  // ENOENT: never invoke ioctl or vdpa with empty device name!
    }
    if (dev.find('/') != std::string::npos ||
        dev.find("..") != std::string::npos || has_control_chars(dev) ||
        dev.size() >= 256) {
      fprintf(stderr, "ERROR: resolved invalid virtiofs device name: %s\n",
              dev.c_str());
      return 2;
    }

    constexpr unsigned long kIoctlVduseDestroyDev = 0x41008103UL;
    auto try_vduse_destroy_ioctl = [&](int *ioctl_errno_out) -> bool {
      if (ioctl_errno_out) *ioctl_errno_out = 0;
      int cfd = ::open("/dev/vduse/control", O_RDWR | O_CLOEXEC);
      if (cfd < 0) {
        if (ioctl_errno_out) *ioctl_errno_out = errno;
        return false;
      }
      char name_buf[256] = {};
      std::strncpy(name_buf, dev.c_str(), sizeof(name_buf) - 1);
      int irc = ::ioctl(cfd, kIoctlVduseDestroyDev, name_buf);
      int saved_err = (irc == 0) ? 0 : errno;
      ::close(cfd);
      if (ioctl_errno_out) *ioctl_errno_out = saved_err;
      return irc == 0;
    };

    if (sub == "abort_vduse") {
      for (unsigned int min : target_minors) {
        std::string ab_path = "/sys/fs/fuse/connections/" +
                              std::to_string(min) + "/abort";
        int afd = ::open(ab_path.c_str(), O_WRONLY | O_CLOEXEC);
        if (afd >= 0) {
          const char one = '1';
          if (!write_all_fd(afd, &one, 1, "fuse_conn_abort")) {
            fprintf(stderr, "WARN: failed to write abort to %s: errno=%d\n",
                    ab_path.c_str(), errno);
          }
          ::close(afd);
        }
      }
      int ioctl_err = 0;
      if (try_vduse_destroy_ioctl(&ioctl_err)) {
        printf("OK abort_vduse %s (ioctl)\n", dev.c_str());
        return 0;
      }
      auto res = OssFileSystem::SubprocessRunner::run(
          {"vdpa", "dev", "del", dev}, 5000);
      if (res.exit_code == 0) {
        (void)try_vduse_destroy_ioctl(nullptr);
        printf("OK abort_vduse %s\n", dev.c_str());
        return 0;
      }
      fprintf(stderr, "ERROR: abort_vduse %s failed (ioctl=%d vdpa=%d): %s\n",
              dev.c_str(), ioctl_err, res.exit_code, res.output.c_str());
      return (res.exit_code == EAGAIN || ioctl_err == EAGAIN ||
              ioctl_err == EBUSY)
                 ? 75
                 : 1;
    }

    // del_vduse: detach vdpa bus device AND issue VDUSE_DESTROY_DEV ioctl.
    auto vdpa_res =
        OssFileSystem::SubprocessRunner::run({"vdpa", "dev", "del", dev}, 5000);
    int ioctl_err = 0;
    bool ioctl_ok = try_vduse_destroy_ioctl(&ioctl_err);
    if (vdpa_res.exit_code == 0 || ioctl_ok) {
      printf("OK del_vduse %s (vdpa=%d ioctl=%s)\n", dev.c_str(),
             vdpa_res.exit_code, ioctl_ok ? "ok" : strerror(ioctl_err));
      return 0;
    }
    fprintf(stderr, "ERROR: del_vduse %s failed (vdpa=%d ioctl=%d): %s\n",
            dev.c_str(), vdpa_res.exit_code, ioctl_err,
            vdpa_res.output.c_str());
    return (vdpa_res.exit_code == EAGAIN || ioctl_err == EAGAIN ||
            ioctl_err == EBUSY)
               ? 75
               : 1;
  }

  // P56 (P0-B01) + P59 (N-P0-22) + P66 (G63-P0-29) + P74 (G71-P0-27/P0-38/P1-28):
  // Host multi-daemon pool monitor (`ossfs2 monitor`) with canonical UDS paths,
  // non-clobbering live-slot reconciliation, verified idle-slot reaping with
  // real stop_hook, QuotaTable loading, and resident host watchdogs + optional
  // eBPF collector exported on `/metrics`.
  if (argc >= 2 && strcmp(argv[1], "monitor") == 0) {
    OssFileSystem::DaemonMonitor::Config mcfg;
    mcfg.pool_cfg.socket_dir = "/run/ossfs2";
    std::string metrics_sock = "/run/ossfs2/monitor.sock";
    std::string quota_cfg_path = FLAGS_quota_config;
    std::string mon_log_dir =
        FLAGS_log_dir.empty() ? std::string("/var/log/ossfs2") : FLAGS_log_dir;
    bool enable_ebpf = FLAGS_enable_ebpf_fuse_metrics;
    bool once = false;
    for (int i = 2; i < argc; ++i) {
      std::string a(argv[i]);
      if (a == "--lock" && i + 1 < argc) {
        mcfg.lock_path = argv[++i];
      } else if (a == "--metrics-socket" && i + 1 < argc) {
        metrics_sock = argv[++i];
      } else if (a == "--socket-dir" && i + 1 < argc) {
        mcfg.pool_cfg.socket_dir = argv[++i];
      } else if (a == "--pool-size" && i + 1 < argc) {
        mcfg.pool_cfg.pool_size =
            std::max<size_t>(1, std::strtoull(argv[++i], nullptr, 10));
      } else if (a == "--quota-config" && i + 1 < argc) {
        quota_cfg_path = argv[++i];
      } else if (a == "--log-dir" && i + 1 < argc) {
        mon_log_dir = argv[++i];
      } else if (a == "--enable-ebpf") {
        enable_ebpf = true;
      } else if (a == "--once") {
        once = true;
      }
    }

    OssFileSystem::ResourceGuard::QuotaTable mon_quota_table;
    {
      std::string qerr;
      if (!quota_cfg_path.empty()) {
        (void)mon_quota_table.load_from_file(quota_cfg_path, &qerr);
      }
      mon_quota_table.load_from_env();
      mcfg.budget_cfg = mon_quota_table.config_for("default");
    }

    OssFileSystem::DaemonMonitor mon(mcfg);
    std::string lerr;
    if (!mon.try_acquire_leader_lock(&lerr)) {
      fprintf(stderr, "ERROR: monitor leader lock failed: %s\n", lerr.c_str());
      return 75;
    }

    // Reconcile live canonical slot sockets (`ossfs2-slot-<sid>.sock`) and
    // persisted MountRecordStore records without clobbering slot generations,
    // Frozen/Draining states, or excluded flags!
    auto reconcile_live_slots = [&]() {
      const size_t nslots = mon.pool().pool_size();
      std::vector<pid_t> slot_pids(nslots, 0);
      std::vector<uint32_t> slot_active_counts(nslots, 0);
      for (size_t sid = 0; sid < nslots; ++sid) {
        const std::string sp =
            OssFileSystem::DaemonPool::canonical_slot_uds_path(
                mcfg.pool_cfg.socket_dir, sid);
        pid_t real_pid = 0;
        const bool alive = probe_uds_peer_pid(sp, &real_pid);
        slot_pids[sid] = real_pid;
        (void)mon.pool().reconcile_live_slot(static_cast<uint32_t>(sid),
                                             real_pid, alive);
      }
      OssFileSystem::MountRecordStore mrs(mcfg.pool_cfg.socket_dir + "/mounts");
      (void)mrs.archive_dead_pids();
      auto recs = mrs.list_all_checked();
      if (recs.damaged > 0) {
        OssFileSystem::Metric::record_pool_alert("corrupt_record");
      }
      if (recs.scan_failed) {
        OssFileSystem::Metric::record_pool_alert("record_scan_failed");
      }
      for (const auto &r : recs.records) {
        if (!OssFileSystem::MountRecordStore::is_record_alive(r)) continue;
        size_t matched_sid = nslots;
        if (r.pid > 1) {
          for (size_t sid = 0; sid < nslots; ++sid) {
            if (slot_pids[sid] > 0 &&
                static_cast<int64_t>(slot_pids[sid]) == r.pid) {
              matched_sid = sid;
              break;
            }
          }
        }
        if (matched_sid == nslots) {
          size_t existing_sid = 0;
          if (mon.pool().find_mount_slot(r.mountpoint, &existing_sid) &&
              existing_sid < nslots) {
            matched_sid = existing_sid;
          } else {
            OssFileSystem::DaemonPool::Assignment asgn;
            if (mon.pool().assign_mount(
                    r.mount_id.empty() ? r.mountpoint : r.mount_id,
                    r.mountpoint, &asgn) == 0 &&
                asgn.slot_id < nslots) {
              matched_sid = asgn.slot_id;
            }
          }
        } else if (!mon.pool().is_mount_assigned(r.mountpoint)) {
          OssFileSystem::DaemonPool::Assignment asgn;
          (void)mon.pool().assign_mount(
              r.mount_id.empty() ? r.mountpoint : r.mount_id, r.mountpoint,
              &asgn);
        }
        if (matched_sid < nslots) {
          slot_active_counts[matched_sid]++;
        }
      }
      for (size_t sid = 0; sid < nslots; ++sid) {
        (void)mon.pool().sync_slot_active_mounts(sid, slot_active_counts[sid]);
      }
    };

    OssFileSystem::AsyncRestartEventCollector restart_collector(64, "ossfs2");
    restart_collector.start();
    DEFER(restart_collector.stop());

    bool mon_ebpf_started = false;
    if (enable_ebpf) {
      std::string ebpf_err;
      if (OssFileSystem::NativeEbpfFuseCollector::global().start("",
                                                                 &ebpf_err) ==
          0) {
        mon_ebpf_started = true;
      }
    }
    DEFER({
      if (mon_ebpf_started) {
        OssFileSystem::NativeEbpfFuseCollector::global().stop();
      }
    });

    std::atomic<uint64_t> mon_vduse_remaining{0};
    std::atomic<uint64_t> mon_kmod_drift{0};
    std::atomic<uint64_t> mon_kmod_sysfs_errs{0};
    std::atomic<uint64_t> mon_log_bytes{0};
    std::atomic<uint64_t> mon_log_files{0};
    auto run_monitor_watchdogs = [&]() {
      std::string kmsg_tail = read_kmsg_rolling_tail(65536);
      if (!kmsg_tail.empty()) {
        (void)restart_collector.enqueue_dmesg_sample(std::move(kmsg_tail));
      }
      auto km = OssFileSystem::KmodMonitor::sample();
      mon_vduse_remaining.store(km.remaining_vduse_num,
                                std::memory_order_relaxed);
      mon_kmod_drift.store(km.version_drift ? 1ULL : 0ULL,
                           std::memory_order_relaxed);
      mon_kmod_sysfs_errs.store(km.sysfs_errors, std::memory_order_relaxed);
      if (km.version_drift) {
        OssFileSystem::Metric::record_pool_alert("kmod_version_drift");
      }
      if (km.remaining_vduse_num > 0) {
        OssFileSystem::Metric::record_pool_alert("orphan_vduse_dev");
      }
      auto rm = OssFileSystem::RuntimeMonitor::scan_log_dirs({mon_log_dir},
                                                             1024);
      mon_log_bytes.store(rm.total_log_bytes, std::memory_order_relaxed);
      mon_log_files.store(rm.log_files_counted, std::memory_order_relaxed);
    };

    reconcile_live_slots();
    run_monitor_watchdogs();
    auto plan = mon.plan_resize();
    for (size_t sid : plan.slots_to_start) {
      const std::string sp = OssFileSystem::DaemonPool::canonical_slot_uds_path(
          mcfg.pool_cfg.socket_dir, sid);
      pid_t real_pid = 0;
      if (probe_uds_peer_pid(sp, &real_pid)) {
        (void)mon.pool().reconcile_live_slot(static_cast<uint32_t>(sid),
                                             real_pid, true);
      }
    }
    printf("MONITOR_READY leader=true desired_running=%zu start=%zu shrink=%zu\n",
           plan.desired_running, plan.slots_to_start.size(),
           plan.slots_to_shrink.size());
    fflush(stdout);
    if (once) return 0;

    static std::atomic<bool> g_mon_stop{false};
    auto sig_fn = [](int) { g_mon_stop.store(true, std::memory_order_release); };
    std::signal(SIGINT, sig_fn);
    std::signal(SIGTERM, sig_fn);
    OssFileSystem::Metric::set_service_ready(true);

    OssFileSystem::Admin::HttpUdsServerOptions mon_srv_opts;
    mon_srv_opts.pool_slice_name = "ossfs2";
    mon_srv_opts.cgroup_root = "/sys/fs/cgroup";
    mon_srv_opts.instance_state_cb = [&mon]() {
      return format_pool_instance_state_json(mon.pool());
    };

    std::thread mon_http_th([&]() {
      (void)OssFileSystem::Admin::start_http_uds_server(
          g_mon_stop, metrics_sock, nullptr,
          [&](const OssFileSystem::Admin::HttpUdsRequest &req) {
            OssFileSystem::Admin::HttpUdsResponse r;
            const size_t qpos = req.target.find('?');
            const std::string_view route =
                (qpos == std::string::npos)
                    ? std::string_view(req.target)
                    : std::string_view(req.target).substr(0, qpos);
            if (route == "/metrics") {
              r.status = 200;
              r.content_type = "text/plain; version=0.0.4; charset=utf-8";
              r.body = mon.aggregate_prometheus_scrapes();
              if (r.body.empty()) {
                r.body = OssFileSystem::Metric::format_prometheus_metrics_cached(
                    1000);
              }
              auto revents = restart_collector.recent_events();
              uint64_t oom_cnt = 0, segv_cnt = 0, sig_cnt = 0;
              for (const auto &ev : revents) {
                if (ev.kind == "oom_kill") {
                  ++oom_cnt;
                } else if (ev.kind == "segfault") {
                  ++segv_cnt;
                } else if (ev.kind == "signal") {
                  ++sig_cnt;
                }
              }
              const auto pool_cg =
                  OssFileSystem::aggregate_ossfs2_pool_cgroup_memory(
                      "/sys/fs/cgroup", "ossfs2");
              std::ostringstream mss;
              mss << "# TYPE ossfs2_monitor_restart_events_total gauge\n"
                  << "ossfs2_monitor_restart_events_total{kind=\"oom_kill\"} "
                  << oom_cnt << "\n"
                  << "ossfs2_monitor_restart_events_total{kind=\"segfault\"} "
                  << segv_cnt << "\n"
                  << "ossfs2_monitor_restart_events_total{kind=\"signal\"} "
                  << sig_cnt << "\n"
                  << "# TYPE ossfs2_monitor_restart_samples_dropped_total counter\n"
                  << "ossfs2_monitor_restart_samples_dropped_total "
                  << restart_collector.dropped_samples() << "\n"
                  << "# TYPE ossfs2_monitor_remaining_vduse_devices gauge\n"
                  << "ossfs2_monitor_remaining_vduse_devices "
                  << mon_vduse_remaining.load(std::memory_order_relaxed) << "\n"
                  << "# TYPE ossfs2_monitor_kmod_version_drift gauge\n"
                  << "ossfs2_monitor_kmod_version_drift "
                  << mon_kmod_drift.load(std::memory_order_relaxed) << "\n"
                  << "# TYPE ossfs2_monitor_kmod_sysfs_errors_total gauge\n"
                  << "ossfs2_monitor_kmod_sysfs_errors_total "
                  << mon_kmod_sysfs_errs.load(std::memory_order_relaxed) << "\n"
                  << "# TYPE ossfs2_monitor_runtime_log_bytes gauge\n"
                  << "ossfs2_monitor_runtime_log_bytes "
                  << mon_log_bytes.load(std::memory_order_relaxed) << "\n"
                  << "# TYPE ossfs2_monitor_runtime_log_files gauge\n"
                  << "ossfs2_monitor_runtime_log_files "
                  << mon_log_files.load(std::memory_order_relaxed) << "\n"
                  << "# TYPE ossfs2_monitor_pool_cgroup_memory_bytes gauge\n"
                  << "ossfs2_monitor_pool_cgroup_memory_bytes "
                  << pool_cg.total_current_bytes << "\n";
              r.body += mss.str();
              if (OssFileSystem::NativeEbpfFuseCollector::global().active() &&
                  r.body.find("ossfs2_ebpf_fuse_") == std::string::npos) {
                r.body +=
                    OssFileSystem::NativeEbpfFuseCollector::global()
                        .format_prometheus();
              }
              return r;
            }
            if (route == "/v1/slots") {
              std::ostringstream oss;
              oss << "{\"ok\":true,\"slots\":[";
              auto slots = mon.pool().snapshot_slots();
              for (size_t i = 0; i < slots.size(); ++i) {
                if (i > 0) oss << ',';
                oss << "{\"slot_id\":" << slots[i].slot_id
                    << ",\"pid\":" << slots[i].pid
                    << ",\"generation\":" << slots[i].generation
                    << ",\"state\":\""
                    << OssFileSystem::DaemonPool::state_name(slots[i].state)
                    << "\",\"active_mounts\":" << slots[i].active_mounts
                    << ",\"uds_path\":\""
                    << OssFileSystem::MultiMountControlPlane::escape_json_bounded(
                           slots[i].uds_path)
                    << "\"}";
              }
              oss << "]}\n";
              r.status = 200;
              r.body = oss.str();
              return r;
            }
            if (route == "/v1/status") {
              const auto pool_cg =
                  OssFileSystem::aggregate_ossfs2_pool_cgroup_memory(
                      "/sys/fs/cgroup", "ossfs2");
              auto dec =
                  mon.check_host_mount_admission(pool_cg.total_current_bytes);
              std::ostringstream oss;
              oss << "{\"ok\":true,\"leader\":true,\"slots\":"
                  << mon.pool().pool_size()
                  << ",\"socket_dir\":\""
                  << OssFileSystem::MultiMountControlPlane::escape_json_bounded(
                         mcfg.pool_cfg.socket_dir)
                  << "\",\"quota_tiers\":" << mon_quota_table.tier_count()
                  << ",\"pool_cgroup_mem_bytes\":"
                  << pool_cg.total_current_bytes
                  << ",\"admit_new_mount\":"
                  << (dec.status ==
                              OssFileSystem::ResourceGuard::AdmitStatus::kOk
                          ? "true"
                          : "false")
                  << "}\n";
              r.status = 200;
              r.body = oss.str();
              return r;
            }
            r.status = 404;
            r.body = "{\"ok\":false,\"error\":\"not_found\"}\n";
            return r;
          },
          &mon_srv_opts);
    });

    uint64_t mon_ticks = 0;
    while (!g_mon_stop.load(std::memory_order_acquire)) {
      reconcile_live_slots();
      if (++mon_ticks % 20 == 0) {
        run_monitor_watchdogs();
      }
      auto p = mon.plan_resize();
      (void)mon.reap_idle_slots(
          p.slots_to_shrink,
          [&](size_t sid) -> bool {
            // Confirm active_mounts == 0 via MountRecordStore AND live UDS!
            auto snap = mon.pool().get_slot(sid);
            if (snap.active_mounts > 0) return false;
            OssFileSystem::MountRecordStore mrs(mcfg.pool_cfg.socket_dir +
                                                "/mounts");
            for (const auto &rec : mrs.list_all()) {
              if (!OssFileSystem::MountRecordStore::is_record_alive(rec)) {
                continue;
              }
              if (snap.pid > 1 && rec.pid == snap.pid) return false;
            }
            const std::string sp =
                OssFileSystem::DaemonPool::canonical_slot_uds_path(
                    mcfg.pool_cfg.socket_dir, sid);
            if (!::probe_uds_socket_alive(sp)) {
              return true;
            }
            std::string resp;
            if (send_posix_uds_line_cmd_long(sp, "mountpoint status", &resp,
                                             2000) != 0) {
              return false;
            }
            return resp.find("\"slot_count\":0") != std::string::npos ||
                   resp.find("\"slot_count\": 0") != std::string::npos ||
                   resp.find("\"active_mounts\":0") != std::string::npos;
          },
          [&](const OssFileSystem::DaemonPool::DaemonSlot &slot) -> int {
            // Real stop_hook: never signal monitor's own PID or PID <= 1.
            if (slot.pid > 1 && slot.pid != static_cast<int64_t>(::getpid())) {
              if (::kill(static_cast<pid_t>(slot.pid), SIGTERM) == 0 ||
                  errno == ESRCH) {
                return 0;
              }
              return -errno;
            }
            if (!::probe_uds_socket_alive(slot.uds_path)) {
              return 0;
            }
            auto sr = OssFileSystem::SubprocessRunner::run(
                {"systemctl", "stop", slot.name + ".service"}, 5000);
            return (sr.exit_code == 0) ? 0 : -EIO;
          });
      ::usleep(500 * 1000);
    }
    OssFileSystem::Metric::set_service_ready(false);
    if (mon_http_th.joinable()) mon_http_th.join();
    return 0;
  }

  // P56 (P0-B02) + P59 (N-P0-22) + P66 (G63-P0-29) + P74 (G71-P0-28/P1-26):
  // Real HTTP-over-UDS controller wired with MountRecordStore reconciliation,
  // QuotaTable + pool-wide cgroup memory, query_params support, HttpUdsServerOptions,
  // canonical UDS long-path routing, control-char injection guards, and
  // owning-daemon preflush before umount2().
  if (argc >= 2 && strcmp(argv[1], "controller") == 0) {
    std::string sock = "/run/ossfs2/controller.socket";
    std::string socket_dir = "/run/ossfs2";
    std::string quota_cfg_path = FLAGS_quota_config;
    std::string pool_slice_prefix = "ossfs2";
    size_t max_inflight = 32;
    size_t pool_size = 4;
    for (int i = 2; i < argc; ++i) {
      std::string a(argv[i]);
      if (a == "--socket" && i + 1 < argc) {
        sock = argv[++i];
      } else if (a == "--socket-dir" && i + 1 < argc) {
        socket_dir = argv[++i];
      } else if (a == "--max-inflight" && i + 1 < argc) {
        max_inflight =
            std::max<size_t>(1, std::strtoull(argv[++i], nullptr, 10));
      } else if (a == "--pool-size" && i + 1 < argc) {
        pool_size = std::max<size_t>(1, std::strtoull(argv[++i], nullptr, 10));
      } else if (a == "--quota-config" && i + 1 < argc) {
        quota_cfg_path = argv[++i];
      } else if (a == "--slice-prefix" && i + 1 < argc) {
        pool_slice_prefix = argv[++i];
      }
    }
    static std::atomic<bool> g_ctrl_stop{false};
    auto sig_fn = [](int) { g_ctrl_stop.store(true, std::memory_order_release); };
    std::signal(SIGINT, sig_fn);
    std::signal(SIGTERM, sig_fn);

    OssFileSystem::ControlAdmissionGate gate(max_inflight, 10000);
    OssFileSystem::DaemonPool::Config pcfg;
    pcfg.pool_size = pool_size;
    pcfg.socket_dir = socket_dir;
    OssFileSystem::DaemonPool ctrl_pool(pcfg);

    auto reconcile_ctrl_pool = [&]() {
      const size_t nslots = ctrl_pool.pool_size();
      std::vector<pid_t> slot_pids(nslots, 0);
      for (size_t s = 0; s < nslots; ++s) {
        const std::string sp =
            OssFileSystem::DaemonPool::canonical_slot_uds_path(socket_dir, s);
        pid_t real_pid = 0;
        const bool alive = probe_uds_peer_pid(sp, &real_pid);
        slot_pids[s] = real_pid;
        if (alive) {
          (void)ctrl_pool.reconcile_live_slot(static_cast<uint32_t>(s),
                                              real_pid, true);
        }
      }
      OssFileSystem::MountRecordStore ctrl_mrs(socket_dir + "/mounts");
      (void)ctrl_mrs.archive_dead_pids();
      auto recs = ctrl_mrs.list_all_checked();
      for (const auto &r : recs.records) {
        if (!OssFileSystem::MountRecordStore::is_record_alive(r)) continue;
        size_t matched_sid = nslots;
        if (r.pid > 1) {
          for (size_t s = 0; s < nslots; ++s) {
            if (slot_pids[s] > 0 &&
                static_cast<int64_t>(slot_pids[s]) == r.pid) {
              matched_sid = s;
              break;
            }
          }
          if (matched_sid == nslots) {
            size_t home = ctrl_pool.home_slot_for(
                r.mount_id.empty() ? r.mountpoint : r.mount_id);
            if (home < nslots) {
              (void)ctrl_pool.reconcile_live_slot(
                  static_cast<uint32_t>(home), static_cast<pid_t>(r.pid), true);
              slot_pids[home] = static_cast<pid_t>(r.pid);
              matched_sid = home;
            }
          }
        }
        OssFileSystem::DaemonPool::Assignment asgn;
        (void)ctrl_pool.assign_mount(
            r.mount_id.empty() ? r.mountpoint : r.mount_id, r.mountpoint,
            &asgn);
      }
    };
    reconcile_ctrl_pool();

    OssFileSystem::ResourceGuard::QuotaTable qt;
    {
      std::string qerr;
      if (!quota_cfg_path.empty()) {
        (void)qt.load_from_file(quota_cfg_path, &qerr);
      }
      qt.load_from_env();
    }

    OssFileSystem::FuseClientProxy proxy(&ctrl_pool, /*max_retries=*/2);

    auto extract_param = [](const OssFileSystem::Admin::HttpUdsRequest &req,
                            const std::string &key) -> std::string {
      std::string val = extract_top_level_json_string(req.body, key);
      if (!val.empty()) return val;
      auto it = req.query_params.find(key);
      if (it != req.query_params.end()) return it->second;
      return {};
    };

    auto lookup_owner_mount_uds =
        [&](const std::string &mp, size_t *owner_slot_out, bool *mapped_out,
            std::string *owner_uds_out) {
          if (owner_slot_out) *owner_slot_out = 0;
          if (mapped_out) *mapped_out = false;
          if (owner_uds_out) owner_uds_out->clear();
          size_t sid = 0;
          std::string uds;
          if (ctrl_pool.find_mount_slot(mp, &sid, &uds)) {
            if (owner_slot_out) *owner_slot_out = sid;
            if (mapped_out) *mapped_out = true;
            if (owner_uds_out) {
              *owner_uds_out =
                  uds.empty()
                      ? OssFileSystem::DaemonPool::canonical_slot_uds_path(
                            socket_dir, sid)
                      : uds;
            }
            return;
          }
          const std::vector<std::string> rec_dirs = {
              socket_dir + "/mounts",
              OssFileSystem::MountRecordStore::default_mount_records_dir()};
          for (const auto &rdir : rec_dirs) {
            OssFileSystem::MountRecordStore mrs(rdir);
            for (const auto &rec : mrs.list_all()) {
              if (rec.mountpoint != mp ||
                  !OssFileSystem::MountRecordStore::is_record_alive(rec)) {
                continue;
              }
              auto slots = ctrl_pool.snapshot_slots();
              for (const auto &sl : slots) {
                if (rec.pid > 1 && sl.pid == rec.pid) {
                  if (owner_slot_out) *owner_slot_out = sl.slot_id;
                  if (mapped_out) *mapped_out = true;
                  if (owner_uds_out) {
                    *owner_uds_out =
                        OssFileSystem::DaemonPool::canonical_slot_uds_path(
                            socket_dir, sl.slot_id);
                  }
                  return;
                }
              }
              if (rec.pid > 1 && owner_uds_out) {
                *owner_uds_out =
                    OssFileSystem::Admin::generate_uds_path_from_pid(
                        static_cast<pid_t>(rec.pid));
              }
              return;
            }
          }
        };

    OssFileSystem::Metric::set_service_ready(true);
    OssFileSystem::Admin::HttpUdsRouteHandler ctrl_handler =
        [&](const OssFileSystem::Admin::HttpUdsRequest &req) {
          OssFileSystem::Admin::HttpUdsResponse resp;
          const size_t qpos = req.target.find('?');
          const std::string_view route =
              (qpos == std::string::npos)
                  ? std::string_view(req.target)
                  : std::string_view(req.target).substr(0, qpos);
          const std::string mp = extract_param(req, "mountpoint");
          if (!is_safe_ctl_path(mp)) {
            resp.status = 400;
            resp.body =
                "{\"ok\":false,\"error\":\"invalid_mountpoint\",\"request_id\":\"" +
                req.request_id + "\"}\n";
            return resp;
          }
          if (route == "/v1/mount") {
            const std::string backend = extract_param(req, "backend");
            const std::string profile = extract_param(req, "profile");
            const std::string opts_str = extract_param(req, "options");
            if (has_control_chars(opts_str)) {
              resp.status = 400;
              resp.body =
                  "{\"ok\":false,\"error\":\"invalid_options\",\"request_id\":\"" +
                  req.request_id + "\"}\n";
              return resp;
            }
            size_t total_active = 0;
            size_t running_slots = 0;
            for (const auto &sl : ctrl_pool.snapshot_slots()) {
              total_active += sl.active_mounts;
              if (sl.state == OssFileSystem::DaemonPool::SlotState::kRunning) {
                ++running_slots;
              }
            }
            if (running_slots == 0) {
              reconcile_ctrl_pool();
              for (const auto &sl : ctrl_pool.snapshot_slots()) {
                if (sl.state ==
                    OssFileSystem::DaemonPool::SlotState::kRunning) {
                  ++running_slots;
                }
              }
              if (running_slots == 0) {
                // Standalone controller mode (spawning ossfs2 mount directly).
                (void)ctrl_pool.spawn_slot(0, static_cast<int64_t>(::getpid()));
              }
            }
            const auto pool_cg =
                OssFileSystem::aggregate_ossfs2_pool_cgroup_memory(
                    "/sys/fs/cgroup", pool_slice_prefix);
            const std::string qtag = qt.pick_tag(backend, profile);
            auto rdec = qt.admit_for_tag(qtag, total_active,
                                         pool_cg.total_current_bytes);
            if (rdec.status != OssFileSystem::ResourceGuard::AdmitStatus::kOk) {
              resp.status = 503;
              resp.body =
                  "{\"ok\":false,\"error\":\"resource_limited\",\"quota_tag\":\"" +
                  OssFileSystem::MultiMountControlPlane::escape_json_bounded(
                      qtag) +
                  "\",\"detail\":\"" +
                  OssFileSystem::MultiMountControlPlane::escape_json_bounded(
                      rdec.reason) +
                  "\",\"request_id\":\"" + req.request_id + "\"}\n";
              return resp;
            }
            OssFileSystem::FuseClientProxy::MountRequest mreq;
            mreq.client_id = extract_param(req, "client_id");
            if (mreq.client_id.empty()) mreq.client_id = "ctrl";
            mreq.mountpoint = mp;
            mreq.options = opts_str;
            auto mres = proxy.mount(
                mreq,
                [&](const OssFileSystem::DaemonPool::Assignment &,
                    const OssFileSystem::FuseClientProxy::MountRequest &r) {
                  OssFileSystem::ControlError ce;
                  if (r.options.find("dry_run=1") != std::string::npos) {
                    return ce;
                  }
                  std::vector<std::string> cmd = {"/proc/self/exe", "mount",
                                                  r.mountpoint};
                  if (!r.options.empty()) {
                    auto opt_toks =
                        split_mount_options(r.options, /*decode=*/true);
                    if (opt_toks.empty()) {
                      ce.code = EINVAL;
                      ce.error_domain = "mount";
                      ce.detail_code = "INVALID_ARG";
                      return ce;
                    }
                    for (const auto &tok : opt_toks) {
                      if (tok.rfind("--", 0) == 0) {
                        cmd.push_back(tok);
                      } else {
                        cmd.push_back("--" + tok);
                      }
                    }
                  }
                  auto sr = OssFileSystem::SubprocessRunner::run(cmd, 15000);
                  if (sr.exit_code != 0) {
                    ce.code = sr.timed_out ? ETIMEDOUT : EIO;
                    ce.error_domain = "mount";
                    ce.detail_code = sr.timed_out ? "TIMEOUT" : "MOUNT_FAILED";
                  }
                  return ce;
                });
            resp.status = mres.ok ? 200
                                  : (mres.posix_errno == EEXIST
                                         ? 409
                                         : (mres.posix_errno == EINVAL ? 400
                                                                       : 500));
            resp.body = std::string("{\"ok\":") + (mres.ok ? "true" : "false") +
                        ",\"slot_id\":" + std::to_string(mres.slot_id) +
                        ",\"errno\":" + std::to_string(mres.posix_errno) +
                        ",\"request_id\":\"" + req.request_id + "\"}\n";
            return resp;
          }
          if (route == "/v1/umount") {
            size_t owner_slot = 0;
            bool owner_mapped = false;
            std::string owner_uds;
            lookup_owner_mount_uds(mp, &owner_slot, &owner_mapped, &owner_uds);
            auto do_umount =
                [&](size_t, const std::string &target_mp)
                    -> OssFileSystem::ControlError {
                  OssFileSystem::ControlError ce;
                  if (!owner_uds.empty() &&
                      ::probe_uds_socket_alive(owner_uds) &&
                      is_safe_ctl_token(target_mp)) {
                    std::string pf_resp;
                    (void)send_posix_uds_line_cmd_long(
                        owner_uds, "mountpoint preflush " + target_mp + " 5000",
                        &pf_resp, 5000);
                  }
                  if (::umount2(target_mp.c_str(), 0) != 0) {
                    int uerr = errno;
                    if (uerr != EINVAL && uerr != ENOENT) {
                      auto sr = OssFileSystem::SubprocessRunner::run(
                          {"umount", target_mp}, 10000);
                      if (sr.exit_code != 0) {
                        ce.code =
                            sr.timed_out ? ETIMEDOUT : (uerr ? uerr : EBUSY);
                        ce.error_domain = "umount";
                        ce.detail_code = "UMOUNT_FAILED";
                      }
                    }
                  }
                  return ce;
                };
            if (owner_mapped) {
              auto ures = proxy.umount(owner_slot, mp, do_umount);
              resp.status =
                  ures.ok ? 200 : (ures.posix_errno == EBUSY ? 409 : 500);
              resp.body =
                  std::string("{\"ok\":") + (ures.ok ? "true" : "false") +
                  ",\"owner_mapped\":true,\"slot_id\":" +
                  std::to_string(owner_slot) + ",\"slot_released\":" +
                  (ures.slot_released ? "true" : "false") +
                  ",\"request_id\":\"" + req.request_id + "\"}\n";
              return resp;
            }
            auto ce = do_umount(0, mp);
            resp.status = ce.ok() ? 200 : (ce.code == EBUSY ? 409 : 500);
            resp.body =
                std::string("{\"ok\":") + (ce.ok() ? "true" : "false") +
                ",\"owner_mapped\":false,\"slot_released\":false,\"errno\":" +
                std::to_string(ce.code) + ",\"request_id\":\"" +
                req.request_id + "\"}\n";
            return resp;
          }
          if (route == "/v1/switchbackend") {
            const std::string target_backend = extract_param(req, "backend");
            const std::string target_cfg = extract_param(req, "config");
            const std::string target_bucket = extract_param(req, "bucket");
            const std::string eff_backend =
                !target_backend.empty() ? target_backend : target_cfg;
            if (eff_backend.empty()) {
              resp.status = 400;
              resp.body =
                  "{\"ok\":false,\"error\":\"missing_backend\",\"request_id\":\"" +
                  req.request_id + "\"}\n";
              return resp;
            }
            size_t owner_slot = 0;
            bool owner_mapped = false;
            std::string slot_sock = extract_param(req, "socket");
            std::string slot_id = extract_param(req, "slot_id");
            if (slot_sock.empty()) {
              lookup_owner_mount_uds(mp, &owner_slot, &owner_mapped, &slot_sock);
            }
            if (slot_id.empty()) {
              slot_id = "slot-" + std::to_string(owner_slot);
            }
            if (!is_safe_ctl_token(slot_id) ||
                !is_safe_ctl_token(eff_backend) ||
                (!target_bucket.empty() && !is_safe_ctl_token(target_bucket)) ||
                (!slot_sock.empty() && has_control_chars(slot_sock))) {
              resp.status = 400;
              resp.body =
                  "{\"ok\":false,\"error\":\"invalid_argument\",\"detail\":"
                  "\"control characters or whitespace not permitted\","
                  "\"request_id\":\"" +
                  req.request_id + "\"}\n";
              return resp;
            }
            if (slot_sock.empty()) {
              slot_sock = OssFileSystem::DaemonPool::canonical_slot_uds_path(
                  socket_dir, owner_slot);
            }
            std::string rpc_cmd =
                "cd-switch-backend " + slot_id + " " + eff_backend;
            if (!target_bucket.empty()) rpc_cmd += " " + target_bucket;
            std::string rpc_resp;
            int rrc = send_posix_uds_line_cmd_long(slot_sock, rpc_cmd,
                                                   &rpc_resp, 10000);
            const bool ok =
                (rrc == 0 && rpc_resp.find("\"ok\":true") != std::string::npos);
            resp.status = ok ? 200 : (rrc == -ENOENT ? 404 : 500);
            resp.body =
                std::string("{\"ok\":") + (ok ? "true" : "false") +
                ",\"slot_id\":\"" +
                OssFileSystem::MultiMountControlPlane::escape_json_bounded(
                    slot_id) +
                "\",\"request_id\":\"" + req.request_id + "\"}\n";
            return resp;
          }
          resp.status = 404;
          resp.body = "{\"ok\":false,\"error\":\"not_found\"}\n";
          return resp;
        };

    OssFileSystem::Admin::HttpUdsServerOptions ctrl_srv_opts;
    ctrl_srv_opts.pool_slice_name = pool_slice_prefix;
    ctrl_srv_opts.cgroup_root = "/sys/fs/cgroup";
    ctrl_srv_opts.instance_state_cb = [&ctrl_pool]() {
      return format_pool_instance_state_json(ctrl_pool);
    };

    int rc = OssFileSystem::Admin::start_http_uds_server(
        g_ctrl_stop, sock, &gate, std::move(ctrl_handler), &ctrl_srv_opts);
    OssFileSystem::Metric::set_service_ready(false);
    if (rc < 0) {
      fprintf(stderr, "ERROR: controller failed on %s: %s\n", sock.c_str(),
              strerror(-rc));
      return 1;
    }
    return 0;
  }

  // P56 (P0-B05) + P59 (N-P0-22) + P66 (G63-P0-30) + P74 (G71-P0-29):
  // Persistent multi-threaded control worker supporting mount, umount (with
  // owning-daemon preflush), switch_backend, status, and ping in both JSON and
  // line protocols with control-char injection guards, structured ControlError
  // payloads, and queue_wait_us/execution_us timing stats.
  if (argc >= 2 && strcmp(argv[1], "control-worker") == 0) {
    std::string sock = "/run/ossfs2/control_worker.sock";
    std::string socket_dir = "/run/ossfs2";
    size_t nworkers = 4;
    for (int i = 2; i < argc; ++i) {
      std::string a(argv[i]);
      if (a == "--socket" && i + 1 < argc) {
        sock = argv[++i];
      } else if (a == "--socket-dir" && i + 1 < argc) {
        socket_dir = argv[++i];
      } else if (a == "--workers" && i + 1 < argc) {
        nworkers = std::max<size_t>(1, std::strtoull(argv[++i], nullptr, 10));
      }
    }
    static std::atomic<bool> g_cw_stop{false};
    auto sig_fn = [](int) { g_cw_stop.store(true, std::memory_order_release); };
    std::signal(SIGINT, sig_fn);
    std::signal(SIGTERM, sig_fn);

    auto cw_find_owner_uds = [&](const std::string &mp,
                                 const std::string &explicit_sock) -> std::string {
      if (!explicit_sock.empty()) return explicit_sock;
      const std::vector<std::string> rec_dirs = {
          socket_dir + "/mounts",
          OssFileSystem::MountRecordStore::default_mount_records_dir()};
      for (const auto &rdir : rec_dirs) {
        OssFileSystem::MountRecordStore mrs(rdir);
        for (const auto &rec : mrs.list_all()) {
          if (rec.mountpoint == mp &&
              OssFileSystem::MountRecordStore::is_record_alive(rec) &&
              rec.pid > 1) {
            return OssFileSystem::Admin::generate_uds_path_from_pid(
                static_cast<pid_t>(rec.pid));
          }
        }
      }
      return {};
    };

    OssFileSystem::ControlWorker *worker_ptr = nullptr;
    OssFileSystem::ControlWorker worker(
        sock, nworkers,
        [&cw_find_owner_uds, &worker_ptr](
            const std::string &line,
            const OssFileSystem::ControlWorker::CancelCheckFn &cancelled) {
          const auto req_t0 = std::chrono::steady_clock::now();
          auto cur_qwait_us = [&]() -> uint64_t {
            return worker_ptr ? worker_ptr->timing_stats().last_queue_wait_us
                              : 0ULL;
          };
          auto cur_exec_us = [&]() -> uint64_t {
            return static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(
                    std::chrono::steady_clock::now() - req_t0)
                    .count());
          };
          auto make_err = [&](int code, const char *domain,
                              const char *detail_code, const std::string &msg,
                              const std::string &req_id = {}) {
            OssFileSystem::ControlError ce;
            ce.code = code;
            ce.error_domain = domain;
            ce.detail_code = detail_code;
            ce.request_id = req_id;
            ce.message = msg;
            return make_control_error_json(ce, cur_qwait_us(), cur_exec_us());
          };

          if (cancelled()) {
            if (!line.empty() && line.front() == '{') {
              return make_err(ECANCELED, "control", "CANCELLED", "cancelled");
            }
            return std::string("ERROR cancelled");
          }

          if (!line.empty() && line.front() == '{') {
            const std::string cmd = extract_top_level_json_string(line, "cmd");
            const std::string req_id =
                extract_top_level_json_string(line, "request_id");
            if (cmd == "ping") {
              return std::string("{\"ok\":true,\"reply\":\"PONG\",\"queue_wait_us\":") +
                     std::to_string(cur_qwait_us()) + ",\"execution_us\":" +
                     std::to_string(cur_exec_us()) + "}";
            }
            if (cmd == "status") {
              auto ts = worker_ptr
                            ? worker_ptr->timing_stats()
                            : OssFileSystem::ControlWorker::TimingStats{};
              std::ostringstream oss;
              oss << "{\"ok\":true,\"pid\":" << static_cast<long long>(::getpid())
                  << ",\"version\":\""
                  << (OssFileSystem::ossfs2_version_id()
                          ? OssFileSystem::ossfs2_version_id()
                          : "unknown")
                  << "\",\"requests\":" << ts.requests
                  << ",\"queue_wait_us\":" << ts.last_queue_wait_us
                  << ",\"max_queue_wait_us\":" << ts.max_queue_wait_us
                  << ",\"execution_us\":" << ts.last_execution_us
                  << ",\"max_execution_us\":" << ts.max_execution_us << "}";
              return oss.str();
            }
            if (cmd == "mount") {
              const std::string mp =
                  extract_top_level_json_string(line, "mountpoint");
              const std::string opts =
                  extract_top_level_json_string(line, "options");
              if (!is_safe_ctl_path(mp)) {
                return make_err(EINVAL, "mount", "INVALID_ARG",
                                "invalid_mountpoint", req_id);
              }
              if (has_control_chars(opts)) {
                return make_err(EINVAL, "mount", "INVALID_ARG",
                                "invalid_options", req_id);
              }
              if (cancelled()) {
                return make_err(ECANCELED, "mount", "CANCELLED", "cancelled",
                                req_id);
              }
              if (opts.find("dry_run=1") != std::string::npos) {
                return std::string("{\"ok\":true,\"mountpoint\":\"") +
                       OssFileSystem::MultiMountControlPlane::escape_json_bounded(
                           mp) +
                       "\",\"queue_wait_us\":" + std::to_string(cur_qwait_us()) +
                       ",\"execution_us\":" + std::to_string(cur_exec_us()) +
                       "}";
              }
              std::vector<std::string> argv_cmd = {"/proc/self/exe", "mount",
                                                   mp};
              if (!opts.empty()) {
                auto opt_toks = split_mount_options(opts, /*decode=*/true);
                if (opt_toks.empty()) {
                  return make_err(EINVAL, "mount", "INVALID_ARG",
                                  "invalid_mount_options", req_id);
                }
                for (const auto &tok : opt_toks) {
                  if (tok.rfind("--", 0) == 0) {
                    argv_cmd.push_back(tok);
                  } else {
                    argv_cmd.push_back("--" + tok);
                  }
                }
              }
              auto sr = OssFileSystem::SubprocessRunner::run(argv_cmd, 15000);
              if (sr.exit_code != 0) {
                return make_err(sr.timed_out ? ETIMEDOUT : EIO, "mount",
                                sr.timed_out ? "TIMEOUT" : "MOUNT_FAILED",
                                sr.output.empty() ? "mount failed" : sr.output,
                                req_id);
              }
              return std::string("{\"ok\":true,\"mountpoint\":\"") +
                     OssFileSystem::MultiMountControlPlane::escape_json_bounded(
                         mp) +
                     "\",\"queue_wait_us\":" + std::to_string(cur_qwait_us()) +
                     ",\"execution_us\":" + std::to_string(cur_exec_us()) + "}";
            }
            if (cmd == "umount") {
              const std::string mp =
                  extract_top_level_json_string(line, "mountpoint");
              const std::string explicit_sock =
                  extract_top_level_json_string(line, "socket");
              if (!is_safe_ctl_path(mp) ||
                  (!explicit_sock.empty() && has_control_chars(explicit_sock))) {
                return make_err(EINVAL, "umount", "INVALID_ARG",
                                "invalid_mountpoint", req_id);
              }
              if (cancelled()) {
                return make_err(ECANCELED, "umount", "CANCELLED", "cancelled",
                                req_id);
              }
              const std::string owner_uds =
                  cw_find_owner_uds(mp, explicit_sock);
              if (!owner_uds.empty() && ::probe_uds_socket_alive(owner_uds) &&
                  is_safe_ctl_token(mp)) {
                std::string pf_resp;
                (void)send_posix_uds_line_cmd_long(
                    owner_uds, "mountpoint preflush " + mp + " 5000", &pf_resp,
                    5000);
              }
              if (::umount2(mp.c_str(), 0) == 0) {
                return std::string("{\"ok\":true,\"mountpoint\":\"") +
                       OssFileSystem::MultiMountControlPlane::escape_json_bounded(
                           mp) +
                       "\",\"queue_wait_us\":" + std::to_string(cur_qwait_us()) +
                       ",\"execution_us\":" + std::to_string(cur_exec_us()) +
                       "}";
              }
              int uerr = errno;
              return make_err(uerr, "umount", "UMOUNT_FAILED", strerror(uerr),
                              req_id);
            }
            if (cmd == "switch_backend") {
              const std::string target_sock =
                  extract_top_level_json_string(line, "socket");
              const std::string slot_id =
                  extract_top_level_json_string(line, "slot_id");
              const std::string backend =
                  extract_top_level_json_string(line, "backend");
              const std::string bucket =
                  extract_top_level_json_string(line, "bucket");
              if (target_sock.empty() || slot_id.empty() || backend.empty()) {
                return make_err(EINVAL, "control", "INVALID_ARG",
                                "missing_fields", req_id);
              }
              if (has_control_chars(target_sock) ||
                  !is_safe_ctl_token(slot_id) || !is_safe_ctl_token(backend) ||
                  (!bucket.empty() && !is_safe_ctl_token(bucket))) {
                return make_err(EINVAL, "control", "INVALID_ARG",
                                "control_char_or_whitespace_rejected", req_id);
              }
              std::string rpc = "cd-switch-backend " + slot_id + " " + backend;
              if (!bucket.empty()) rpc += " " + bucket;
              std::string resp;
              int rrc =
                  send_posix_uds_line_cmd_long(target_sock, rpc, &resp, 10000);
              if (rrc == 0) return resp;
              return make_err(-rrc, "control", "UDS_RPC_FAILED", strerror(-rrc),
                              req_id);
            }
            return make_err(ENOTSUP, "control", "UNSUPPORTED_CMD",
                            "unsupported_cmd", req_id);
          }

          if (has_control_chars(line)) {
            return std::string("ERROR invalid_control_chars");
          }
          std::istringstream iss(line);
          std::vector<std::string> toks;
          std::string tok;
          while (iss >> tok) toks.push_back(std::move(tok));
          if (toks.empty()) return std::string("ERROR empty");
          if (toks[0] == "ping") return std::string("PONG");
          if (toks[0] == "status") {
            auto ts = worker_ptr ? worker_ptr->timing_stats()
                                 : OssFileSystem::ControlWorker::TimingStats{};
            return std::string("OK pid=") + std::to_string(::getpid()) +
                   " version=" +
                   (OssFileSystem::ossfs2_version_id()
                        ? OssFileSystem::ossfs2_version_id()
                        : "unknown") +
                   " queue_wait_us=" + std::to_string(ts.last_queue_wait_us) +
                   " execution_us=" + std::to_string(ts.last_execution_us);
          }
          if (toks[0] == "mount" && toks.size() >= 2) {
            if (!is_safe_ctl_path(toks[1])) {
              return std::string("ERROR mount domain=mount errno=") +
                     std::to_string(EINVAL) + " detail=invalid_mountpoint";
            }
            if (cancelled()) return std::string("ERROR cancelled");
            const std::string opts = (toks.size() >= 3) ? toks[2] : std::string();
            if (opts.find("dry_run=1") != std::string::npos) {
              return std::string("OK mount ") + toks[1] +
                     " queue_wait_us=" + std::to_string(cur_qwait_us()) +
                     " execution_us=" + std::to_string(cur_exec_us());
            }
            std::vector<std::string> argv_cmd = {"/proc/self/exe", "mount",
                                                 toks[1]};
            if (!opts.empty()) {
              auto opt_toks = split_mount_options(opts, /*decode=*/true);
              if (opt_toks.empty()) {
                return std::string("ERROR mount domain=mount errno=") +
                       std::to_string(EINVAL) + " detail=invalid_options";
              }
              for (const auto &ot : opt_toks) {
                if (ot.rfind("--", 0) == 0) {
                  argv_cmd.push_back(ot);
                } else {
                  argv_cmd.push_back("--" + ot);
                }
              }
            }
            auto sr = OssFileSystem::SubprocessRunner::run(argv_cmd, 15000);
            if (sr.exit_code != 0) {
              int merrno = sr.timed_out ? ETIMEDOUT : EIO;
              return std::string("ERROR mount domain=mount errno=") +
                     std::to_string(merrno) +
                     " detail=" + (sr.timed_out ? "TIMEOUT" : "MOUNT_FAILED");
            }
            return std::string("OK mount ") + toks[1] +
                   " queue_wait_us=" + std::to_string(cur_qwait_us()) +
                   " execution_us=" + std::to_string(cur_exec_us());
          }
          if (toks[0] == "umount" && toks.size() >= 2 &&
              is_safe_ctl_path(toks[1])) {
            if (cancelled()) return std::string("ERROR cancelled");
            const std::string explicit_sock =
                (toks.size() >= 3) ? toks[2] : std::string();
            const std::string owner_uds =
                cw_find_owner_uds(toks[1], explicit_sock);
            if (!owner_uds.empty() && ::probe_uds_socket_alive(owner_uds) &&
                is_safe_ctl_token(toks[1])) {
              std::string pf_resp;
              (void)send_posix_uds_line_cmd_long(
                  owner_uds, "mountpoint preflush " + toks[1] + " 5000",
                  &pf_resp, 5000);
            }
            if (::umount2(toks[1].c_str(), 0) == 0) {
              return std::string("OK umount ") + toks[1] +
                     " queue_wait_us=" + std::to_string(cur_qwait_us()) +
                     " execution_us=" + std::to_string(cur_exec_us());
            }
            int uerr = errno;
            return std::string("ERROR umount domain=umount errno=") +
                   std::to_string(uerr) + " detail=UMOUNT_FAILED";
          }
          if (toks[0] == "switch_backend" && toks.size() >= 4) {
            if (cancelled()) return std::string("ERROR cancelled");
            if (!is_safe_ctl_token(toks[2]) || !is_safe_ctl_token(toks[3]) ||
                (toks.size() >= 5 && !is_safe_ctl_token(toks[4]))) {
              return std::string("ERROR switch_backend domain=control errno=") +
                     std::to_string(EINVAL) + " detail=INVALID_ARG";
            }
            std::string rpc = "cd-switch-backend " + toks[2] + " " + toks[3];
            if (toks.size() >= 5) rpc += " " + toks[4];
            std::string resp;
            int rrc = send_posix_uds_line_cmd_long(toks[1], rpc, &resp, 10000);
            return (rrc == 0)
                       ? resp
                       : (std::string("ERROR switch_backend domain=control errno=") +
                          std::to_string(-rrc) + " detail=UDS_RPC_FAILED");
          }
          return std::string("ERROR unsupported_command ") + toks[0];
        });
    worker_ptr = &worker;
    int rc = worker.start();
    if (rc < 0) {
      fprintf(stderr, "ERROR: control-worker failed on %s: %s\n", sock.c_str(),
              strerror(-rc));
      return 1;
    }
    while (!g_cw_stop.load(std::memory_order_acquire)) {
      ::usleep(100 * 1000);
    }
    worker.stop();
    return 0;
  }

  if (argc >= 2 && strcmp(argv[1], "upgrade") == 0) {
    pid_t up_pid = 0;
    std::string up_sock;
    std::string up_bin;
    bool up_downgrade = false;
    bool up_seal_only = false;
    bool up_prepare_rollback = false;
    bool up_thaw = false;
    bool up_probe_version = false;
    uint32_t up_target_ver = 1;
    uint32_t up_target_caps = 0x1f;
    std::vector<std::string> mount_extras;
    for (int i = 2; i < argc; ++i) {
      std::string a(argv[i]);
      if (a == "-h" || a == "--help") {
        printf(
            "Usage: ossfs2 upgrade [--pid <old_pid> | --socket <path>] "
            "[--probe-version] [--downgrade [--seal-only] --target-ver <v> "
            "--target-caps <hex>] [--binary <path>] [--] <MOUNTPOINT> [mount options...]\n");
        return 0;
      }
      if (a == "--") {
        for (int j = i + 1; j < argc; ++j) mount_extras.emplace_back(argv[j]);
        break;
      }
      if (a == "--pid" && i + 1 < argc) {
        up_pid = static_cast<pid_t>(std::strtol(argv[++i], nullptr, 10));
      } else if (a.rfind("--pid=", 0) == 0) {
        up_pid = static_cast<pid_t>(std::strtol(a.c_str() + 6, nullptr, 10));
      } else if (a == "--socket" && i + 1 < argc) {
        up_sock = argv[++i];
      } else if (a.rfind("--socket=", 0) == 0) {
        up_sock = a.substr(9);
      } else if (a == "--binary" && i + 1 < argc) {
        up_bin = argv[++i];
      } else if (a.rfind("--binary=", 0) == 0) {
        up_bin = a.substr(9);
      } else if (a == "--probe-version") {
        up_probe_version = true;
      } else if (a == "--downgrade") {
        up_downgrade = true;
      } else if (a == "--seal-only") {
        up_seal_only = true;
      } else if (a == "--prepare-rollback") {
        up_prepare_rollback = true;
      } else if (a == "--thaw") {
        up_thaw = true;
      } else if (a == "--target-ver" && i + 1 < argc) {
        up_target_ver =
            static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 0));
      } else if (a == "--target-caps" && i + 1 < argc) {
        up_target_caps =
            static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 0));
      } else {
        for (int j = i; j < argc; ++j) mount_extras.emplace_back(argv[j]);
        break;
      }
    }

    if (up_sock.empty()) {
      if (up_pid <= 0) {
        fprintf(stderr,
                "ERROR: specify --pid <old_pid> or --socket <upgrade.sock>\n");
        return 1;
      }
      up_sock = OssFileSystem::default_upgrade_socket_path(up_pid);
    }
    if (up_probe_version || up_prepare_rollback || up_thaw ||
        (up_downgrade && up_seal_only)) {
      int pfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
      if (pfd < 0) return 1;
      DEFER(::close(pfd));
      // P74 (G71-P0-30): Enforce 10s socket send/recv timeouts so stalled
      // daemons never hang rollback/upgrade orchestration indefinitely.
      struct timeval tv {10, 0};
      (void)::setsockopt(pfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      (void)::setsockopt(pfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
      int cr = OssFileSystem::connect_uds_socket_long_path(pfd, up_sock);
      if (cr < 0) {
        fprintf(stderr, "ERROR: connect to %s failed: %s\n", up_sock.c_str(),
                strerror(-cr));
        return (-cr == EAGAIN || -cr == EWOULDBLOCK || -cr == ETIMEDOUT) ? 75
                                                                         : 1;
      }
      // P66 (G63-P0-28) + P74 (G71-P0-30): Send real daemon-side
      // PREPARE_ROLLBACK / SEAL_ROLLBACK / THAW / GETVERSION RPCs.
      std::string cmd;
      if (up_thaw) {
        cmd = "THAW\n";
      } else if (up_prepare_rollback) {
        char buf_cmd[128];
        std::snprintf(buf_cmd, sizeof(buf_cmd),
                      "PREPARE_ROLLBACK %u 0x%x 3000\n", up_target_ver,
                      up_target_caps);
        cmd = buf_cmd;
      } else if (up_downgrade && up_seal_only) {
        char buf_cmd[128];
        std::snprintf(buf_cmd, sizeof(buf_cmd),
                      "SEAL_ROLLBACK %u 0x%x 60000\n", up_target_ver,
                      up_target_caps);
        cmd = buf_cmd;
      } else {
        cmd = "GETVERSION\n";
      }
      const auto rpc_start = std::chrono::steady_clock::now();
      ssize_t wn = ::send(pfd, cmd.data(), cmd.size(), MSG_NOSIGNAL);
      if (wn != static_cast<ssize_t>(cmd.size())) {
        int serr = errno;
        fprintf(stderr, "ERROR: send to %s failed: %s\n", up_sock.c_str(),
                strerror(serr));
        return (serr == EAGAIN || serr == EWOULDBLOCK || serr == ETIMEDOUT) ? 75
                                                                            : 1;
      }
      char buf[512] = {};
      ssize_t rn = ::read(pfd, buf, sizeof(buf) - 1);
      const uint64_t rtt_ms = static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::milliseconds>(
              std::chrono::steady_clock::now() - rpc_start)
              .count());
      if (rn <= 0) {
        int rerr = (rn < 0) ? errno : ECONNRESET;
        fprintf(stderr, "ERROR: read from %s failed: %s\n", up_sock.c_str(),
                strerror(rerr));
        return (rerr == EAGAIN || rerr == EWOULDBLOCK || rerr == ETIMEDOUT) ? 75
                                                                            : 1;
      }
      std::string resp_s(buf, static_cast<size_t>(rn));
      if (up_downgrade && up_seal_only) {
        if (resp_s.rfind("OK SEALED", 0) == 0) {
          if (rtt_ms > 2000ULL) {
            fprintf(stderr,
                    "ERROR: SEAL_ROLLBACK round-trip %" PRIu64
                    " ms exceeded 2000 ms freshness window\n",
                    rtt_ms);
            return 75;
          }
          printf("SEALED target_ver=%u target_caps=0x%x rtt_ms=%" PRIu64
                 " socket=%s\n",
                 up_target_ver, up_target_caps, rtt_ms, up_sock.c_str());
          return 0;
        }
        fprintf(stderr, "ERROR: daemon rejected SEAL_ROLLBACK: %s",
                resp_s.c_str());
        return is_upgrade_tempfail_reply(resp_s) ? 75 : 1;
      }
      printf("%.*s", static_cast<int>(rn), buf);
      if (resp_s.rfind("OK ", 0) == 0) return 0;
      return is_upgrade_tempfail_reply(resp_s) ? 75 : 1;
    }
    if (up_bin.empty()) {
      char exe_buf[PATH_MAX] = {};
      ssize_t el = ::readlink("/proc/self/exe", exe_buf, sizeof(exe_buf) - 1);
      if (el <= 0) {
        fprintf(stderr, "ERROR: failed to resolve /proc/self/exe: %s\n",
                strerror(errno));
        return 1;
      }
      up_bin.assign(exe_buf, static_cast<size_t>(el));
    }
    if (mount_extras.empty()) {
      fprintf(stderr,
              "ERROR: pass target mount arguments, e.g. "
              "ossfs2 upgrade --pid <pid> -- <MOUNTPOINT> [mount options...]\n");
      return 1;
    }

    int sfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sfd < 0) {
      fprintf(stderr, "ERROR: socket failed: %s\n", strerror(errno));
      return 1;
    }
    DEFER(if (sfd >= 0) ::close(sfd));

    int cr = OssFileSystem::connect_uds_socket_long_path(sfd, up_sock);
    if (cr != 0) {
      fprintf(stderr, "ERROR: connect to %s failed: %s\n", up_sock.c_str(),
              strerror(-cr));
      return (-cr == EAGAIN || -cr == EWOULDBLOCK || -cr == ETIMEDOUT) ? 75 : 1;
    }

    std::string state_path =
        "/tmp/ossfs2_upgrade_state_" + std::to_string(::getpid()) + ".json";
    std::string handoff_cmd =
        up_downgrade
            ? ("HANDOFF_DOWNGRADE " + std::to_string(up_target_ver) + " " +
               std::to_string(up_target_caps) + " " + state_path + "\n")
            : ("HANDOFF " + state_path + "\n");
    if (::write(sfd, handoff_cmd.data(), handoff_cmd.size()) !=
        static_cast<ssize_t>(handoff_cmd.size())) {
      int werr = errno;
      fprintf(stderr, "ERROR: failed to send HANDOFF command: %s\n",
              strerror(werr));
      return (werr == EAGAIN || werr == EWOULDBLOCK || werr == ETIMEDOUT) ? 75
                                                                          : 1;
    }

    const int up_timeout_ms = static_cast<int>(
        std::max<uint64_t>(5, FLAGS_upgrade_handoff_timeout_sec) * 1000ULL);
    int fuse_fd = -1;
    std::string resp;
    std::string recv_err;
    if (!OssFileSystem::recv_fd_over_uds(sfd, &fuse_fd, &resp, &recv_err,
                                         up_timeout_ms)) {
      fprintf(stderr, "ERROR: %s\n", recv_err.c_str());
      return is_upgrade_tempfail_reply(recv_err) ? 75 : 1;
    }
    if (resp.rfind("OK", 0) != 0 || fuse_fd < 0) {
      fprintf(stderr, "ERROR: handoff rejected by old process: %s\n",
              resp.c_str());
      if (fuse_fd >= 0) ::close(fuse_fd);
      return is_upgrade_tempfail_reply(resp) ? 75 : 1;
    }
    if (::fcntl(fuse_fd, F_SETFD, 0) != 0) {
      fprintf(stderr, "ERROR: failed to clear FD_CLOEXEC on fuse fd: %s\n",
              strerror(errno));
      ::close(fuse_fd);
      return 1;
    }

    int ready_pipe[2] = {-1, -1};
    if (::pipe(ready_pipe) != 0) {
      fprintf(stderr, "ERROR: pipe failed: %s\n", strerror(errno));
      ::close(fuse_fd);
      return 1;
    }
    (void)::fcntl(ready_pipe[0], F_SETFD, FD_CLOEXEC);

    OssFileSystem::FuseUpgradeState peek_st;
    std::string peek_err;
    const bool old_used_uring =
        OssFileSystem::load_upgrade_state_file(state_path, &peek_st,
                                               &peek_err) &&
        peek_st.io_uring;

    std::vector<std::string> child_args;
    child_args.push_back(up_bin);
    child_args.push_back("mount");
    for (const auto &a : mount_extras) {
      child_args.push_back(a);
    }
    child_args.push_back("--fuse_device_fd=" + std::to_string(fuse_fd));
    child_args.push_back("--upgrade_state_file=" + state_path);
    child_args.push_back("--upgrade_ready_fd=" + std::to_string(ready_pipe[1]));
    if (old_used_uring) {
      child_args.push_back("--fuse_io_uring=on");
      if (peek_st.io_uring_q_depth > 0) {
        child_args.push_back("--fuse_io_uring_q_depth=" +
                             std::to_string(peek_st.io_uring_q_depth));
      }
      // Linux 7.3.5 dev_uring.c rejects re-registering bufpool on an existing
      // fuse_conn (-EEXIST / -EOPNOTSUPP), so always re-attach with per-entry
      // payload buffers (bufpool=off) which succeeds seamlessly even when the
      // old process ran with bufpool=on.
      child_args.push_back("--fuse_io_uring_bufpool=off");
    } else {
      child_args.push_back("--fuse_io_uring=off");
    }

    pid_t child = ::fork();
    if (child < 0) {
      fprintf(stderr, "ERROR: fork failed: %s\n", strerror(errno));
      ::close(fuse_fd);
      ::close(ready_pipe[0]);
      ::close(ready_pipe[1]);
      return 1;
    }
    if (child == 0) {
      ::setsid();
      ::close(ready_pipe[0]);
      int devnull = ::open("/dev/null", O_RDWR);
      if (devnull >= 0) {
        ::dup2(devnull, STDIN_FILENO);
        ::dup2(devnull, STDOUT_FILENO);
        ::dup2(devnull, STDERR_FILENO);
        if (devnull > STDERR_FILENO) ::close(devnull);
      }
      std::vector<char *> argv_exec;
      argv_exec.reserve(child_args.size() + 1);
      for (auto &s : child_args) {
        argv_exec.push_back(const_cast<char *>(s.c_str()));
      }
      argv_exec.push_back(nullptr);
      ::execv(up_bin.c_str(), argv_exec.data());
      fprintf(stderr, "ERROR: execv %s failed: %s\n", up_bin.c_str(),
              strerror(errno));
      _exit(127);
    }

    ::close(fuse_fd);
    ::close(ready_pipe[1]);

    struct pollfd rpfd {};
    rpfd.fd = ready_pipe[0];
    rpfd.events = POLLIN;
    bool new_ready = false;
    pid_t daemon_pid = child;
    int pr = ::poll(&rpfd, 1, up_timeout_ms);
    if (pr > 0) {
      char rbuf[64] = {};
      ssize_t rn = ::read(ready_pipe[0], rbuf, sizeof(rbuf) - 1);
      if (rn > 0 && strncmp(rbuf, "OK", 2) == 0) {
        new_ready = true;
        if (rn > 3) {
          long parsed_pid = std::strtol(rbuf + 3, nullptr, 10);
          if (parsed_pid > 0) daemon_pid = static_cast<pid_t>(parsed_pid);
        }
      }
    }
    ::close(ready_pipe[0]);

    if (!new_ready) {
      fprintf(stderr,
              "ERROR: new ossfs2 process (pid=%d) did not report ready within "
              "30s\n",
              static_cast<int>(child));
      int st_child = 0;
      (void)::waitpid(child, &st_child, WNOHANG);
      return 1;
    }

    const char commit_msg[] = "COMMIT\n";
    if (!write_all_fd(sfd, commit_msg, sizeof(commit_msg) - 1,
                      "smooth_upgrade_commit")) {
      fprintf(stderr,
              "ERROR: failed to send COMMIT to old daemon (errno=%d)\n", errno);
      return 1;
    }
    struct pollfd wpfd {};
    wpfd.fd = sfd;
    wpfd.events = POLLIN;
    (void)::poll(&wpfd, 1, 5000);

    printf("OK smooth upgrade complete: new_pid=%d fuse_fd=%d\n",
           static_cast<int>(daemon_pid), fuse_fd);
    return 0;
  }

  if (is_fstab_args(argc, argv)) {
    printf("Using 'fstab' style options.\n");
    std::string joined_argv;
    for (int i = 0; i < argc; i++) {
      if (i > 0) joined_argv.push_back(' ');
      if (argv[i]) joined_argv.append(argv[i]);
    }
    printf("Command: %s\n",
           redact_mount_options(joined_argv).c_str());
    auto args = parse_fstab(argc, argv);
    if (args.empty()) {
      fprintf(stderr,
              "ERROR: invalid or contradictory fstab mount options (e.g. ro,rw)\n");
      return -1;
    }
    // We need to reverse the args for CLI11 parse std::vector<std::string>.
    std::reverse(args.begin(), args.end());
    CLI11_PARSE(app, args);
  } else {
    CLI11_PARSE(app, argc, argv);
  }

  if (show_version) {
    printf("Version ID: %s \n", OssFileSystem::ossfs2_version_id());
    printf("Commit  ID: %s \n", OssFileSystem::ossfs2_commit_id());
    printf("Build Time: %s \n", OssFileSystem::ossfs2_build_time());
    return 0;
  }

  if (sub_mount->parsed()) {
    if (show_mount_help) {
      do_show_mount_help();
      return 0;
    }

    auto opts = sub_mount->remaining();
    std::vector<char *> cmd_args;
    // M12: Expand -c/--conf lines directly into argv before CLI overrides so
    // gflags::ParseCommandLineFlags() strictly rejects unknown/invalid options
    // instead of gflags's --flagfile silently ignoring undefined flags.
    if (!mount_config.empty()) {
      std::function<bool(const std::string &, int)> load_conf =
          [&](const std::string &cfg_path, int depth) -> bool {
        if (depth > 8) {
          fprintf(stderr, "ERROR: nested config file depth exceeded: %s\n",
                  cfg_path.c_str());
          return false;
        }
        // P49 (P0-A26): Non-blocking bounded regular-file read prevents hangs
        // on FIFOs/pipes and OOM on `/dev/zero` or oversized config files.
        std::string cfg_content;
        int cfg_err = 0;
        if (!read_regular_file_bounded(cfg_path, &cfg_content,
                                       1024ULL * 1024ULL, &cfg_err)) {
          fprintf(stderr, "ERROR: cannot read config file %s: %s\n",
                  cfg_path.c_str(), strerror(cfg_err ? cfg_err : EINVAL));
          return false;
        }
        std::istringstream ifs(cfg_content);
        std::string line;
        size_t lineno = 0;
        while (std::getline(ifs, line)) {
          ++lineno;
          size_t b = 0;
          while (b < line.size() &&
                 (line[b] == ' ' || line[b] == '\t' || line[b] == '\r')) {
            ++b;
          }
          size_t e = line.size();
          while (e > b && (line[e - 1] == ' ' || line[e - 1] == '\t' ||
                           line[e - 1] == '\r')) {
            --e;
          }
          if (b >= e || line[b] == '#') continue;
          std::string tok = line.substr(b, e - b);
          if (tok[0] != '-') {
            fprintf(stderr,
                    "ERROR: invalid option at %s:%zu (expected --flag): %s\n",
                    cfg_path.c_str(), lineno,
                    redact_mount_options(tok).c_str());
            return false;
          }
          if (tok.rfind("--flagfile=", 0) == 0) {
            if (!load_conf(tok.substr(11), depth + 1)) return false;
            continue;
          }
          size_t eq = tok.find('=');
          size_t ws = tok.find_first_of(" \t");
          if (ws != std::string::npos && (eq == std::string::npos || ws < eq)) {
            std::string k = tok.substr(0, ws);
            size_t vb = ws;
            while (vb < tok.size() && (tok[vb] == ' ' || tok[vb] == '\t')) ++vb;
            std::string v = tok.substr(vb);
            if (k == "--flagfile") {
              if (!load_conf(v, depth + 1)) return false;
              continue;
            }
            cmd_args.push_back(strdup(k.c_str()));
            cmd_args.push_back(strdup(v.c_str()));
          } else {
            cmd_args.push_back(strdup(tok.c_str()));
          }
        }
        return true;
      };
      if (!load_conf(mount_config, 0)) {
        for (auto opt : cmd_args) free(opt);
        return -1;
      }
    }
    for (auto opt : opts) {
      cmd_args.push_back(strdup(opt.c_str()));
    }
    DEFER({
      for (auto opt : cmd_args) {
        free(opt);
      }
    });

    int fuse_argc = 2 + cmd_args.size();  // program + mountpath + others
    // fuse_args will be freed in fuse_opt_free_args(&args) below.
    char **fuse_args = (char **)malloc(fuse_argc * sizeof(char *));
    fuse_args[0] = argv[0];
    fuse_args[1] = const_cast<char *>(mountpoint.c_str());
    for (size_t i = 0; i < cmd_args.size(); i++) {
      fuse_args[i + 2] = cmd_args[i];
    }

    gflags::ParseCommandLineFlags(&fuse_argc, &fuse_args, true);
    // P37-15: Scrub sensitive CLI argument values in-place so `/proc/<pid>/cmdline`
    // and `ps` never expose plaintext credentials, tokens, or proxy passwords.
    {
      bool scrub_next = false;
      for (int i = 1; i < argc; ++i) {
        if (!argv[i]) continue;
        std::string_view sv(argv[i]);
        if (scrub_next) {
          if (sv.rfind("--", 0) != 0) {
            std::memset(argv[i], 'x', sv.size());
            scrub_next = false;
            continue;
          }
          scrub_next = false;
        }
        size_t eq = sv.find('=');
        size_t esc_eq = sv.find("\\075");
        if (eq != std::string_view::npos) {
          std::string red = redact_mount_options(sv);
          if (red != sv) {
            std::memset(argv[i] + eq + 1, 'x', sv.size() - eq - 1);
          }
        } else if (esc_eq != std::string_view::npos) {
          // P66 (G63-P0-33): Decode octal-escaped `\075` (`=`) before checking
          // sensitive keys so `-o access_key_secret\075SECRET` is scrubbed too!
          std::string decoded_arg;
          if (!decode_mount_option(sv, &decoded_arg) ||
              redact_mount_options(decoded_arg) != decoded_arg) {
            std::memset(argv[i] + esc_eq + 4, 'x', sv.size() - esc_eq - 4);
          }
        } else if (sv.size() > 1 && sv[0] == '-') {
          std::string_view k = sv;
          while (!k.empty() && k.front() == '-') k.remove_prefix(1);
          std::string probe = std::string(k) + "=dummy";
          if (redact_mount_options(probe) != probe) {
            scrub_next = true;
          }
        }
      }
    }
    trim_mount_options();
    if (FLAGS_profile != "general" && !FLAGS_profile.empty()) {
      auto applied_presets = OssFileSystem::apply_workload_profile(
          FLAGS_profile, is_flag_explicit,
          [](const char *name, const char *val) {
            return !gflags::SetCommandLineOption(name, val).empty();
          });
      if (!applied_presets.empty()) {
        LOG_INFO("Applied workload profile ` (` preset flag(s))", FLAGS_profile,
                 applied_presets.size());
      }
    }
    if (FLAGS_cloud_drive_config.empty() &&
        (FLAGS_oss_endpoint.empty() || FLAGS_oss_bucket.empty())) {
      fprintf(stderr,
              "ERROR: --oss_endpoint and --oss_bucket must not be empty "
              "(unless --cloud_drive_config is specified)\n");
      return -1;
    }
    if (!FLAGS_cloud_drive_config.empty() && !FLAGS_ro &&
        FLAGS_temp_dir.empty()) {
      const uid_t euid = ::geteuid();
      std::string auto_stg = "/tmp/ossfs2_staging_" + std::to_string(euid);
      if (::mkdir(auto_stg.c_str(), 0700) != 0 && errno != EEXIST) {
        fprintf(stderr, "ERROR: cannot create auto temp_dir %s: %s\n",
                auto_stg.c_str(), strerror(errno));
        return -1;
      }
      struct stat st {};
      if (::lstat(auto_stg.c_str(), &st) != 0) {
        fprintf(stderr, "ERROR: cannot lstat auto temp_dir %s: %s\n",
                auto_stg.c_str(), strerror(errno));
        return -1;
      }
      if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
        fprintf(stderr,
                "ERROR: auto temp_dir %s must be a real directory (not a symlink/file)\n",
                auto_stg.c_str());
        return -1;
      }
      if (st.st_uid != euid) {
        fprintf(stderr,
                "ERROR: auto temp_dir %s is owned by uid %u (expected %u)\n",
                auto_stg.c_str(), static_cast<unsigned>(st.st_uid),
                static_cast<unsigned>(euid));
        return -1;
      }
      if ((st.st_mode & 0077) != 0) {
        int dfd = ::open(auto_stg.c_str(),
                         O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dfd < 0 || ::fchmod(dfd, 0700) != 0) {
          if (dfd >= 0) ::close(dfd);
          fprintf(stderr,
                  "ERROR: failed to restrict permissions on auto temp_dir %s to 0700\n",
                  auto_stg.c_str());
          return -1;
        }
        ::close(dfd);
      }
      FLAGS_temp_dir = std::move(auto_stg);
    }
    // Normalize prefix: strip one leading and one trailing slash.
    {
      if (!FLAGS_oss_bucket_prefix.empty() &&
          FLAGS_oss_bucket_prefix_url_encoded) {
        // P24 (P1-11): Strict single-pass %HH URL decoder for bucket prefix
        // (rejecting malformed % escapes and %00 NUL bytes).
        auto hex_val = [](char c) -> int {
          if (c >= '0' && c <= '9') return c - '0';
          if (c >= 'a' && c <= 'f') return c - 'a' + 10;
          if (c >= 'A' && c <= 'F') return c - 'A' + 10;
          return -1;
        };
        std::string decoded;
        decoded.reserve(FLAGS_oss_bucket_prefix.size());
        const std::string &raw = FLAGS_oss_bucket_prefix;
        for (size_t i = 0; i < raw.size(); ++i) {
          if (raw[i] == '%') {
            if (i + 2 >= raw.size()) {
              fprintf(stderr, "ERROR: %s\n",
                      OssFileSystem::format_init_error_json(
                          OssFileSystem::InitErrorCode::kInvalidOption,
                          "truncated %HH escape in --oss_bucket_prefix", EINVAL)
                          .c_str());
              return -1;
            }
            int hi = hex_val(raw[i + 1]);
            int lo = hex_val(raw[i + 2]);
            if (hi < 0 || lo < 0 || (hi == 0 && lo == 0)) {
              fprintf(stderr, "ERROR: %s\n",
                      OssFileSystem::format_init_error_json(
                          OssFileSystem::InitErrorCode::kInvalidOption,
                          "invalid or %00 escape in --oss_bucket_prefix", EINVAL)
                          .c_str());
              return -1;
            }
            decoded.push_back(static_cast<char>((hi << 4) | lo));
            i += 2;
          } else {
            decoded.push_back(raw[i]);
          }
        }
        gflags::SetCommandLineOption("oss_bucket_prefix", decoded.c_str());
      }
      std::string_view pfx = FLAGS_oss_bucket_prefix;
      if (!pfx.empty() && pfx.front() == '/') pfx.remove_prefix(1);
      if (!pfx.empty() && pfx.back() == '/') pfx.remove_suffix(1);
      gflags::SetCommandLineOption("oss_bucket_prefix",
                                   std::string(pfx).c_str());
    }

    g_log_to_syslog = FLAGS_log_dir == LOG_SYSLOG;
    g_log_to_stdout =
        FLAGS_log_dir == DEV_STDOUT ||
        (gflags::GetCommandLineFlagInfoOrDie("log_dir").is_default && FLAGS_f);
    // An empty --log_dir would bypass hardening with a CWD-relative path.
    if (!g_log_to_stdout && !g_log_to_syslog && FLAGS_log_dir.empty()) {
      fprintf(stderr, "ERROR: --log_dir must not be empty\n");
      return -1;
    }
    if (g_log_to_stdout || g_log_to_syslog) FLAGS_log_dir.clear();

    if (FLAGS_fuse_device_fd < 0) {
      int recovered_fd = OssFileSystem::fdstore_recover_fuse_fd();
      if (recovered_fd >= 0) {
        FLAGS_fuse_device_fd = recovered_fd;
        g_recovered_from_fdstore = true;
        g_fdstore_mountpoint = mountpoint;
        while (g_fdstore_mountpoint.size() > 1 &&
               g_fdstore_mountpoint.back() == '/') {
          g_fdstore_mountpoint.pop_back();
        }
        LOG_INFO("Recovered /dev/fuse fd ` from systemd FDSTORE (`) for mp=`",
                 recovered_fd, OssFileSystem::kDefaultFuseFdStoreName,
                 g_fdstore_mountpoint);
      }
    }

    if (!FLAGS_vduse_dev.empty() && !FLAGS_vhost_user_socket.empty()) {
      fprintf(stderr, "ERROR: %s\n",
              OssFileSystem::format_init_error_json(
                  OssFileSystem::InitErrorCode::kConflictingOptions,
                  "--vduse_dev and --vhost_user_socket are mutually exclusive",
                  EINVAL)
                  .c_str());
      return -1;
    }

    const bool vduse_reconnecting =
        !FLAGS_vduse_dev.empty() &&
        (::access(("/dev/vduse/" + FLAGS_vduse_dev).c_str(), F_OK) == 0);
    if (!FLAGS_vhost_user_socket.empty()) {
      // vhost-user-fs exposes a Unix socket to a guest VMM (QEMU / Kata /
      // Cloud-Hypervisor) rather than mounting on a local host directory.
      g_mountpoint.clear();
      if (mountpoint.empty() && fuse_argc >= 2) {
        // Drop the empty placeholder mountpoint arg before fuse_parse_cmdline.
        for (int i = 1; i + 1 < fuse_argc; ++i) {
          fuse_args[i] = fuse_args[i + 1];
        }
        --fuse_argc;
      }
    } else if (FLAGS_fuse_device_fd < 0 && vduse_reconnecting) {
      // VDUSE reconnect after SIGKILL: the virtiofs mountpoint is ALREADY live
      // and any stat()/realpath()/opendir() on it would block waiting for this
      // daemon to reconnect to /dev/vduse/<dev>. Preserve the raw path directly.
      std::string mp = mountpoint;
      while (mp.size() > 1 && mp.back() == '/') mp.pop_back();
      g_mountpoint = mp;
      LOG_INFO(
          "Detected existing /dev/vduse/` -> skipping mountpoint stat for "
          "live VDUSE reconnect on mp=`",
          FLAGS_vduse_dev, g_mountpoint);
    } else if (FLAGS_fuse_device_fd < 0) {
      // mountpoint was mounted by ossfs2 itself, so we can access mountpoint
      // directory.

      g_mountpoint = normalize_path(mountpoint);
      if (g_mountpoint.empty()) {
        fprintf(stderr, "ERROR: cannot normalize MOUNTPOINT: %s\n",
                mountpoint.c_str());
        return -1;
      }

      std::error_code ec;
      if (!std::filesystem::is_directory(
              std::filesystem::symlink_status(mountpoint, ec))) {
        fprintf(stderr, "ERROR: MOUNTPOINT %s: %s\n", mountpoint.c_str(),
                ec ? ec.message().c_str() : "not a directory");
        return -1;
      }

      if (!FLAGS_nonempty) {
        int r = check_dir_empty(mountpoint);
        if (r < 0) {
          fprintf(stderr, "ERROR: failed to open MOUNTPOINT: %s: %s\n",
                  mountpoint.c_str(), strerror(errno));
          return -1;
        }
        if (r > 0) {
          fprintf(stderr, "ERROR: MOUNTPOINT directory %s is not empty.\n",
                  mountpoint.c_str());
          return -1;
        }
      }
    } else {
      // mountpoint was mounted by control program.

      if (!is_valid_fd(FLAGS_fuse_device_fd)) {
        fprintf(stderr, "ERROR: invalid fuse_device_fd %d\n",
                FLAGS_fuse_device_fd);
        return -1;
      }

      // If /dev/fuse was opened and mounted by the control program (e.g.
      // unprivileged launch), pass the pre-opened fd path "/dev/fd/N" as
      // mountpoint to fuse_parse_cmdline. Otherwise realpath() on the
      // original mountpoint would block on FUSE mount, and in this case
      // we can't open /dev/fuse and call sys_fuse_mount.
      mountpoint_param = "/dev/fd/" + std::to_string(FLAGS_fuse_device_fd);
      fuse_args[1] = const_cast<char *>(mountpoint_param.c_str());
      if (!FLAGS_upgrade_state_file.empty() && !mountpoint.empty() &&
          mountpoint.rfind("/dev/fd/", 0) != 0) {
        g_upgrade_mountpoint = mountpoint;
      }
    }

    // Normalize and validate directory parameters, creating them if absent.
    OssFileSystem::MountTracer::global().mark_phase(
        OssFileSystem::MountPhase::kValidateStaging, 0, FLAGS_temp_dir);
    {
      if (!normalize_dir_flag(FLAGS_log_dir)) return -1;
      if (!normalize_dir_flag(FLAGS_disk_data_cache_dir)) return -1;
      if (!normalize_dir_flag(FLAGS_temp_dir)) return -1;

      if (!validate_dir_params(FLAGS_log_dir, FLAGS_disk_data_cache_dir,
                               FLAGS_temp_dir, g_mountpoint))
        return -1;
      // P77 (G71-P1-34): Validate all configured local runtime directories
      // against the binary installation root & protected install prefixes
      // BEFORE creating directories, persisting mount records, or initializing
      // backends!
      auto parent_of = [](const std::string &p) -> std::string {
        size_t sl = p.rfind('/');
        return (sl != std::string::npos && sl > 0) ? p.substr(0, sl)
                                                   : std::string();
      };
      auto check_not_under_install_root = [&](const std::string &dir_p,
                                              const char *label) -> bool {
        if (dir_p.empty()) return true;
        std::string rt_err;
        if (!OssFileSystem::validate_runtime_dir_not_under_install_root(
                dir_p, "", &rt_err)) {
          std::string ejson = OssFileSystem::format_init_error_json(
              OssFileSystem::InitErrorCode::kRuntimeDirInvalid, rt_err, EINVAL);
          fprintf(stderr, "ERROR: %s (%s): %s\n", label, dir_p.c_str(),
                  ejson.c_str());
          LOG_ERROR("Runtime directory install-root guard rejected ` `: `",
                    label, dir_p, ejson);
          return false;
        }
        return true;
      };
      if (!check_not_under_install_root(FLAGS_temp_dir, "temp_dir")) return -1;
      if (!check_not_under_install_root(FLAGS_disk_data_cache_dir,
                                        "disk_data_cache_dir")) {
        return -1;
      }
      if (!FLAGS_node_table_mmap_path.empty()) {
        const std::string nt_dir = parent_of(FLAGS_node_table_mmap_path);
        if (!check_not_under_install_root(
                nt_dir.empty() ? FLAGS_node_table_mmap_path : nt_dir,
                "node_table_mmap_dir")) {
          return -1;
        }
      }
      if (!check_not_under_install_root(FLAGS_upgrade_archive_dir,
                                        "upgrade_archive_dir")) {
        return -1;
      }
      if (!FLAGS_upgrade_socket.empty()) {
        const std::string us_dir = parent_of(FLAGS_upgrade_socket);
        if (!check_not_under_install_root(
                us_dir.empty() ? FLAGS_upgrade_socket : us_dir,
                "upgrade_socket_dir")) {
          return -1;
        }
      }
      if (!check_not_under_install_root(FLAGS_log_dir, "log_dir")) return -1;

      // P17 (P0-3) / P24 (P1-8): Enforce LocalRuntimeDirectory guard on both
      // temp_dir and disk_data_cache_dir (reject symlinks, FUSE mountpoint
      // recursion, FUSE_SUPER_MAGIC, and unbounded TMPFS_MAGIC) with structured
      // InitErrorCode JSON diagnostics + auto-staging quota recommendation.
      auto check_runtime_dir = [&](const std::string &dir_p,
                                   const char *label) -> bool {
        if (dir_p.empty()) return true;
        std::string rt_err;
        if (!OssFileSystem::LocalRuntimeDirectory::validate_and_prepare(
                dir_p, g_mountpoint, &rt_err, {},
                /*reject_unbounded_tmpfs=*/true)) {
          auto code = (rt_err.find("FUSE") != std::string::npos)
                          ? OssFileSystem::InitErrorCode::kRuntimeDirOnFuse
                          : OssFileSystem::InitErrorCode::kRuntimeDirInvalid;
          std::string ejson =
              OssFileSystem::format_init_error_json(code, rt_err, EINVAL);
          fprintf(stderr, "ERROR: %s\n", ejson.c_str());
          LOG_ERROR("Runtime directory guard rejected ` `: `", label, dir_p,
                    ejson);
          return false;
        }
        return true;
      };
      if (!check_runtime_dir(FLAGS_temp_dir, "temp_dir")) return -1;
      if (!check_runtime_dir(FLAGS_disk_data_cache_dir, "disk_data_cache_dir")) {
        return -1;
      }
      // P63 (G63-P0-33): Also guard parent directories of node_table_mmap_path,
      // upgrade_archive_dir, and upgrade_socket before daemonize().
      if (!FLAGS_node_table_mmap_path.empty() &&
          !check_runtime_dir(parent_of(FLAGS_node_table_mmap_path),
                             "node_table_mmap_dir")) {
        return -1;
      }
      if (!FLAGS_upgrade_archive_dir.empty() &&
          !check_runtime_dir(FLAGS_upgrade_archive_dir, "upgrade_archive_dir")) {
        return -1;
      }
      if (!FLAGS_upgrade_socket.empty() &&
          !check_runtime_dir(parent_of(FLAGS_upgrade_socket),
                             "upgrade_socket_dir")) {
        return -1;
      }
      if (!FLAGS_temp_dir.empty()) {
        // P63 (G63-P0-01): DiskQuotaProbeService & SharedLoopRegistry watchdogs
        // spawn OS threads and MUST run post-daemonize() in create_ossfs_and_run_fuse().
        // Only purely synchronous downgrade txn cleanup runs pre-fork here.
        // P35-12: Recover and clean up any interrupted downgrade transaction
        // left behind in FLAGS_temp_dir from an earlier daemon crash.
        OssFileSystem::DowngradeHandoffCoordinator::InterruptedDowngradeRecovery
            dg_rec;
        std::string dg_rec_err;
        if (OssFileSystem::DowngradeHandoffCoordinator::
                recover_interrupted_downgrade_commit(FLAGS_temp_dir, &dg_rec,
                                                     &dg_rec_err)) {
          if (dg_rec.found) {
            LOG_WARN(
                "Recovered interrupted .downgrade_txn in ` (target_ver=` dirty_parts=`); cleaning stale txn marker",
                FLAGS_temp_dir, dg_rec.target_ver, dg_rec.dirty_parts.size());
            ::unlink((FLAGS_temp_dir + "/.downgrade_txn").c_str());
          }
        } else {
          LOG_WARN("Failed inspecting .downgrade_txn in `: `", FLAGS_temp_dir,
                   dg_rec_err);
        }
      }
    }

    // Secure log dirs before daemonize and before the HDFS SDK uses them.
    if (!FLAGS_log_dir.empty()) {
      if (!secure_shared_log_dir(FLAGS_log_dir,
                                 is_default_log_dir_path(FLAGS_log_dir)))
        return -1;
      const std::string log_base = get_log_file_base_dir(FLAGS_log_dir);
      if (!secure_private_log_dir(log_base)) return -1;
    }

    const std::string &dir = FLAGS_disk_data_cache_dir;
    if (!dir.empty()) {
      // Check the cache-data sub dir: the persistent lock file at the cache
      // dir root must not block remount. A missing sub dir is fine, it is
      // created during disk cache init.
      const std::string data_dir =
          join_paths(dir, OssFileSystem::kDiskCacheDataSubDir);
      if (check_dir_empty(data_dir) == 1) {
        fprintf(stderr, "ERROR: disk cache directory %s is not empty\n",
                data_dir.c_str());
        return -1;
      }
    }

    // Parse fuse options.
    struct fuse_cmdline_opts fuse_opts = {0};
    struct fuse_args args = FUSE_ARGS_INIT(fuse_argc, fuse_args);
    if (fuse_parse_cmdline(&args, &fuse_opts) != 0) {
      if (!args.allocated) free(args.argv);
      fuse_opt_free_args(&args);
      return -1;
    }

    if (FLAGS_d) {
      fuse_opt_add_arg(&args, "-odebug");
      FLAGS_f = true;
    }

    if (FLAGS_ro) {
      fuse_opt_add_arg(&args, "-oro");
    }

    if (FLAGS_allow_other) {
      fuse_opt_add_arg(&args, "-oallow_other");
    } else if (FLAGS_allow_root) {
      // P57 (N-P0-17): Wire --allow_root on native /dev/fuse mounts
      // (mutually exclusive with allow_other in libfuse3).
      fuse_opt_add_arg(&args, "-oallow_root");
    }

    g_use_default_permissions = resolve_default_permissions(
        FLAGS_cloud_drive_config.empty() &&
        OssFileSystem::is_hdfs_endpoint(FLAGS_oss_endpoint));
    if (g_use_default_permissions) {
      fuse_opt_add_arg(&args, "-odefault_permissions");
    }
    fuse_opt_add_arg(&args, "-osubtype=ossfs2");
    // fuse_opt_add_arg internally copies the string, so local std::string is
    // safe.
    std::string fsname_opt =
        !FLAGS_cloud_drive_config.empty()
            ? "-ofsname=clouddrive:" + FLAGS_cloud_drive_config
            : "-ofsname=" + build_fsname(FLAGS_oss_bucket, FLAGS_oss_endpoint,
                                         FLAGS_oss_bucket_prefix);
    fuse_opt_add_arg(&args, fsname_opt.c_str());

#ifdef FUSE_CAP_OVER_IO_URING
    if (FLAGS_fuse_io_uring == "on" ||
        (FLAGS_fuse_io_uring == "auto" &&
         OssFileSystem::is_kernel_fuse_uring_enabled())) {
      fuse_opt_add_arg(&args, "-oio_uring");
      std::string qd_opt =
          "-oio_uring_q_depth=" + std::to_string(FLAGS_fuse_io_uring_q_depth);
      fuse_opt_add_arg(&args, qd_opt.c_str());
#ifdef FUSE_CAP_IO_URING_BUFPOOL
      if (FLAGS_fuse_io_uring_bufpool != "off") {
        fuse_opt_add_arg(&args, "-oio_uring_bufpool");
      }
#endif
    }
#else
    if (FLAGS_fuse_io_uring == "on") {
      fprintf(stderr,
              "WARNING: --fuse_io_uring=on requires libfuse >= 3.18 with "
              "liburing (-DOSSFS_LIBFUSE_PREFIX); falling back to /dev/fuse "
              "clone_fd\n");
    }
#endif

    int pipefd[2];
    if (pipe(pipefd)) return -1;
    daemonize(FLAGS_f, pipefd, log_exit_error);

    r = create_ossfs_and_run_fuse(args, fuse_opts, pipefd[1]);
    close(pipefd[0]);
    close(pipefd[1]);
    free(fuse_opts.mountpoint);
    fuse_opt_free_args(&args);

    if (FLAGS_f) log_exit_error(r);
    // P76 (G71-P1-23): On failed daemon mount mode, flush logs and exit via
    // std::quick_exit(EXIT_FAILURE) to avoid static-destructor / Photon
    // teardown hangs while keeping normal return 0 on clean unmount.
    if (r != 0) {
      LOG_FATAL("Daemon mount mode failed (rc=`); flushing logs and exiting",
                r);
      std::fflush(stdout);
      std::fflush(stderr);
      std::quick_exit(EXIT_FAILURE);
    }
  } else if (sub_stats->parsed()) {
    log_output_level = ALOG_FATAL;

    // process Ctrl+c for loop mode
    photon::block_all_signal();
    photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
    DEFER(photon::fini());
    photon::sync_signal(SIGINT, [](int signum) { exit(0); });
    photon::sync_signal(SIGTERM, [](int signum) { exit(0); });

    if (sub_stats_set->parsed()) {
      return OssFileSystem::Admin::stats_set_command_handler(pid,
                                                             metrics_filter);
    } else if (sub_stats_show->parsed()) {
      return OssFileSystem::Admin::stats_show_command_handler(stats_continue,
                                                              pid, interval);
    } else {
      printf("%s", sub_stats->help().c_str());
      return -1;
    }
  } else if (sub_run_task->parsed()) {
    log_output_level = ALOG_FATAL;
    photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
    DEFER(photon::fini());
    if (sub_dump->parsed()) {
      return OssFileSystem::Admin::dump_task_status_command_handler(pid);
    } else if (sub_warmup->parsed()) {
      if (warmup_dir.empty()) {
        fprintf(stderr, "ERROR:  warmup directory is not specified\n");
        return -1;
      }
      return OssFileSystem::Admin::warmup_command_handler(pid, warmup_dir);
    } else {
      fprintf(stderr, "ERROR:  unknown task type.\n");
      return -1;
    }
  } else if (sub_authorize->parsed()) {
    if (auth_opts.client_id.empty() && !auth_pos_cid.empty()) {
      auth_opts.client_id = auth_pos_cid;
    }
    if (auth_opts.client_secret.empty() && !auth_pos_csec.empty()) {
      auth_opts.client_secret = auth_pos_csec;
    }
    if (auth_device_code) {
      auth_opts.flow = OssFileSystem::clouddrive::AuthorizeFlow::kDeviceCode;
    } else if (auth_manual) {
      auth_opts.flow = OssFileSystem::clouddrive::AuthorizeFlow::kManual;
    }
    if (auth_disable_site) {
      auth_opts.disable_site_permission = true;
      auth_opts.disable_site_permission_set = true;
    }
    if (auth_no_tls_verify) {
      auth_opts.tls_verify = false;
    }
    if (!auth_format_str.empty()) {
      if (auth_format_str == "rclone") {
        auth_opts.format =
            OssFileSystem::clouddrive::AuthorizeOutputFormat::kRclone;
      } else if (auth_format_str == "ossfs2") {
        auth_opts.format =
            OssFileSystem::clouddrive::AuthorizeOutputFormat::kOssfs2;
      } else if (auth_format_str == "both") {
        auth_opts.format =
            OssFileSystem::clouddrive::AuthorizeOutputFormat::kBoth;
      } else {
        fprintf(stderr,
                "ERROR: invalid --format \"%s\" (expected both, rclone, or "
                "ossfs2)\n",
                auth_format_str.c_str());
        return -1;
      }
    }
    log_output_level = ALOG_ERROR;
    if (auth_opts.ca_file.empty() && !SSLProbe::setup_ssl_env()) {
      LOG_WARN("Failed to probe system SSL CA bundle");
    }
    photon::block_all_signal();
    photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
    DEFER(photon::fini());
    photon::sync_signal(SIGINT, [](int) { _exit(130); });
    photon::sync_signal(SIGTERM, [](int) { _exit(143); });
    return OssFileSystem::clouddrive::run_authorize_command(auth_opts) == 0 ? 0
                                                                            : 1;
  } else if (sub_link->parsed()) {
    log_output_level = ALOG_ERROR;
    OssFileSystem::clouddrive::CloudDriveConfig cfg;
    std::string err;
    if (OssFileSystem::clouddrive::load_cloud_drive_config(link_config_path,
                                                           &cfg, &err) < 0) {
      fprintf(stderr, "ERROR: %s\n", err.c_str());
      return 1;
    }
    if (!link_scope_opt.empty()) cfg.link_scope = link_scope_opt;
    if (!link_type_opt.empty()) cfg.link_type = link_type_opt;
    if (!link_password_opt.empty()) cfg.link_password = link_password_opt;
    if (!link_expire_opt.empty()) cfg.link_expiration = link_expire_opt;
    if (cfg.finalize(&err) < 0) {
      fprintf(stderr, "ERROR: %s\n", err.c_str());
      return 1;
    }
    cfg.fast_list = false;
    cfg.change_poll_interval_sec = 0;
    cfg.async_writeback = false;
    cfg.read_cache = false;
    cfg.persist_meta_cache = false;
    cfg.admin_socket_path.clear();
    cfg.journal_dir.clear();
    if (cfg.ca_file.empty() && !SSLProbe::setup_ssl_env()) {
      LOG_WARN("Failed to probe system SSL CA bundle");
    }
    photon::block_all_signal();
    photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
    DEFER(photon::fini());
    photon::sync_signal(SIGINT, [](int) { _exit(130); });
    photon::sync_signal(SIGTERM, [](int) { _exit(143); });
    auto shared = OssFileSystem::clouddrive::make_cloud_drive_shared(
        cfg, link_config_path);
    OssFileSystem::ObjStoreOptions opts;
    opts.cloud_drive_shared = shared;
    std::unique_ptr<OssFileSystem::IObjStore> raw_store(
        OssFileSystem::clouddrive::new_cloud_drive_store(opts));
    auto *cd_store =
        static_cast<OssFileSystem::clouddrive::CloudDriveStore *>(
            raw_store.get());

    if (!link_revoke_opt.empty()) {
      int rr = cd_store->revoke_permission(link_remote_path, link_revoke_opt);
      if (rr < 0) {
        fprintf(stderr, "ERROR: revoke_permission failed for %s (%s): %s (%d)\n",
                link_remote_path.c_str(), link_revoke_opt.c_str(),
                strerror(-rr), rr);
        return 1;
      }
      printf("OK revoked permission %s\n", link_revoke_opt.c_str());
      return 0;
    }

    OssFileSystem::clouddrive::ShareLinkOptions lopts;
    lopts.role = !link_role_opt.empty() ? link_role_opt : link_type_opt;
    lopts.scope = link_scope_opt;
    lopts.password = link_password_opt;
    lopts.expiration_iso = link_expire_opt;
    lopts.domain = link_domain_opt;
    lopts.email = link_invite_opt;
    lopts.allow_discovery = link_allow_discovery_opt;
    lopts.send_notification = link_notify_opt;
    lopts.direct_download = link_direct_opt;

    if (!link_invite_opt.empty()) {
      std::string perm_id;
      int ir = cd_store->invite_permission(link_remote_path, lopts, &perm_id);
      if (ir < 0) {
        fprintf(stderr, "ERROR: invite_permission failed for %s: %s (%d)\n",
                link_remote_path.c_str(), strerror(-ir), ir);
        return 1;
      }
      if (!perm_id.empty()) {
        printf("OK invited %s (permission_id=%s)\n", link_invite_opt.c_str(),
               perm_id.c_str());
      } else {
        printf("OK invited %s\n", link_invite_opt.c_str());
      }
      return 0;
    }

    std::string url;
    std::string perm_id;
    int lr =
        cd_store->create_public_link(link_remote_path, lopts, &url, &perm_id);
    if (lr < 0) {
      fprintf(stderr, "ERROR: create_public_link failed for %s: %s (%d)\n",
              link_remote_path.c_str(), strerror(-lr), lr);
      return 1;
    }
    printf("%s\n", url.c_str());
    return 0;
  } else if (sub_cd_admin->parsed()) {
    if (cd_admin_socket.empty()) {
      if (cd_admin_pid > 0) {
        cd_admin_socket =
            OssFileSystem::Admin::generate_uds_path_from_pid(cd_admin_pid);
      } else {
        cd_admin_socket =
            OssFileSystem::Admin::discover_single_daemon_uds_path("/run/ossfs2");
        if (cd_admin_socket.empty()) {
          fprintf(stderr,
                  "ERROR: unable to auto-discover a single running ossfs2 "
                  "socket under /run/ossfs2; specify -s/--socket or -p/--pid\n");
          return 1;
        }
      }
    }
    std::string cmd_line;
    for (size_t i = 0; i < cd_admin_args.size(); i++) {
      if (i > 0) cmd_line += ' ';
      const std::string &arg = cd_admin_args[i];
      bool needs_quote =
          (i > 0) &&
          (arg.find_first_of(" \t\"") != std::string::npos) &&
          !(arg.size() >= 2 &&
            ((arg.front() == '"' && arg.back() == '"') ||
             (arg.front() == '\'' && arg.back() == '\'')));
      if (needs_quote) {
        cmd_line += '"';
        for (char c : arg) {
          if (c == '"' || c == '\\') cmd_line += '\\';
          cmd_line += c;
        }
        cmd_line += '"';
      } else {
        cmd_line += arg;
      }
    }
    std::string resp;
    int ar = OssFileSystem::clouddrive::send_admin_command(cd_admin_socket,
                                                           cmd_line, &resp);
    if (ar < 0) {
      fprintf(stderr, "ERROR: admin socket %s failed: %s (%d)\n",
              cd_admin_socket.c_str(), strerror(-ar), ar);
      return 1;
    }
    printf("%s", resp.c_str());
    // P76 (G71-P1-29): Propagate structured JSON errors & EX_TEMPFAIL (75).
    if (resp.find("\"ex_tempfail\":true") != std::string::npos ||
        resp.find("\"ex_tempfail\": true") != std::string::npos) {
      return 75;
    }
    if (resp.compare(0, 5, "ERROR") == 0 ||
        resp.find("\"ok\":false") != std::string::npos ||
        resp.find("\"ok\": false") != std::string::npos ||
        resp.find("Not supported") != std::string::npos) {
      return 1;
    }
    // Check `"error":` only when the error value is non-empty (so successful
    // replies like `{"ok":true,"error":""}` remain exit 0).
    {
      size_t epos = 0;
      while ((epos = resp.find("\"error\"", epos)) != std::string::npos) {
        size_t p = epos + 7;
        while (p < resp.size() && (resp[p] == ' ' || resp[p] == '\t')) ++p;
        if (p < resp.size() && resp[p] == ':') {
          ++p;
          while (p < resp.size() && (resp[p] == ' ' || resp[p] == '\t')) ++p;
          bool empty_err =
              (p + 1 < resp.size() && resp[p] == '"' && resp[p + 1] == '"') ||
              (resp.compare(p, 4, "null") == 0);
          if (!empty_err) return 1;
        }
        epos += 7;
      }
    }
    return 0;
  } else if (sub_versions->parsed()) {
    log_output_level = ALOG_ERROR;
    OssFileSystem::clouddrive::CloudDriveConfig cfg;
    std::string err;
    if (OssFileSystem::clouddrive::load_cloud_drive_config(ver_config_path,
                                                           &cfg, &err) < 0) {
      fprintf(stderr, "ERROR: %s\n", err.c_str());
      return 1;
    }
    if (cfg.finalize(&err) < 0) {
      fprintf(stderr, "ERROR: %s\n", err.c_str());
      return 1;
    }
    cfg.fast_list = false;
    cfg.change_poll_interval_sec = 0;
    cfg.async_writeback = false;
    cfg.read_cache = false;
    cfg.persist_meta_cache = false;
    cfg.admin_socket_path.clear();
    cfg.journal_dir.clear();
    if (cfg.ca_file.empty() && !SSLProbe::setup_ssl_env()) {
      LOG_WARN("Failed to probe system SSL CA bundle");
    }
    photon::block_all_signal();
    photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
    DEFER(photon::fini());
    photon::sync_signal(SIGINT, [](int) { _exit(130); });
    photon::sync_signal(SIGTERM, [](int) { _exit(143); });
    auto shared = OssFileSystem::clouddrive::make_cloud_drive_shared(
        cfg, ver_config_path);
    OssFileSystem::ObjStoreOptions opts;
    opts.cloud_drive_shared = shared;
    std::unique_ptr<OssFileSystem::IObjStore> raw_store(
        OssFileSystem::clouddrive::new_cloud_drive_store(opts));
    auto *cd_store =
        static_cast<OssFileSystem::clouddrive::CloudDriveStore *>(
            raw_store.get());

    if (!ver_restore_id.empty()) {
      int rr = cd_store->restore_version(ver_remote_path, ver_restore_id);
      if (rr < 0) {
        fprintf(stderr, "ERROR: restore_version failed for %s (%s): %s (%d)\n",
                ver_remote_path.c_str(), ver_restore_id.c_str(), strerror(-rr),
                rr);
        return 1;
      }
      printf("OK restored version %s for %s\n", ver_restore_id.c_str(),
             ver_remote_path.c_str());
      return 0;
    }
    std::vector<OssFileSystem::clouddrive::DriveFileVersion> versions;
    int vr = cd_store->list_versions(ver_remote_path, &versions);
    if (vr < 0) {
      fprintf(stderr, "ERROR: list_versions failed for %s: %s (%d)\n",
              ver_remote_path.c_str(), strerror(-vr), vr);
      return 1;
    }
    if (ver_json_output) {
      std::string out = "{\"path\":\"" +
                        OssFileSystem::clouddrive::json_escape(ver_remote_path) +
                        "\",\"versions\":[";
      for (size_t i = 0; i < versions.size(); i++) {
        if (i > 0) out += ',';
        const auto &v = versions[i];
        out += "{\"id\":\"" + OssFileSystem::clouddrive::json_escape(v.id) +
               "\",\"size\":" + std::to_string(v.size) + ",\"mtime\":\"" +
               (v.mtime.tv_sec > 0
                    ? OssFileSystem::clouddrive::format_rfc3339_utc(
                          v.mtime.tv_sec)
                    : "") +
               "\"}";
      }
      out += "]}\n";
      printf("%s", out.c_str());
    } else {
      for (const auto &v : versions) {
        std::string ts =
            v.mtime.tv_sec > 0
                ? OssFileSystem::clouddrive::format_rfc3339_utc(v.mtime.tv_sec)
                : "-";
        printf("%s\t%" PRIu64 "\t%s\n", v.id.c_str(), v.size, ts.c_str());
      }
    }
    return 0;
  } else if (sub_trash->parsed()) {
    if (!trash_empty_flag && trash_untrash_id.empty()) {
      fprintf(stderr, "ERROR: specify --empty or --untrash <item_id>\n");
      return 1;
    }
    if (trash_empty_flag && !trash_untrash_id.empty()) {
      fprintf(stderr, "ERROR: --empty and --untrash are mutually exclusive\n");
      return 1;
    }
    log_output_level = ALOG_ERROR;
    OssFileSystem::clouddrive::CloudDriveConfig cfg;
    std::string err;
    if (OssFileSystem::clouddrive::load_cloud_drive_config(trash_config_path,
                                                           &cfg, &err) < 0) {
      fprintf(stderr, "ERROR: %s\n", err.c_str());
      return 1;
    }
    if (cfg.finalize(&err) < 0) {
      fprintf(stderr, "ERROR: %s\n", err.c_str());
      return 1;
    }
    cfg.fast_list = false;
    cfg.change_poll_interval_sec = 0;
    cfg.async_writeback = false;
    cfg.read_cache = false;
    cfg.persist_meta_cache = false;
    cfg.admin_socket_path.clear();
    cfg.journal_dir.clear();
    if (cfg.ca_file.empty() && !SSLProbe::setup_ssl_env()) {
      LOG_WARN("Failed to probe system SSL CA bundle");
    }
    photon::block_all_signal();
    photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE);
    DEFER(photon::fini());
    photon::sync_signal(SIGINT, [](int) { _exit(130); });
    photon::sync_signal(SIGTERM, [](int) { _exit(143); });
    auto shared = OssFileSystem::clouddrive::make_cloud_drive_shared(
        cfg, trash_config_path);
    OssFileSystem::ObjStoreOptions opts;
    opts.cloud_drive_shared = shared;
    std::unique_ptr<OssFileSystem::IObjStore> raw_store(
        OssFileSystem::clouddrive::new_cloud_drive_store(opts));
    auto *cd_store =
        static_cast<OssFileSystem::clouddrive::CloudDriveStore *>(
            raw_store.get());

    if (trash_empty_flag) {
      int er = cd_store->empty_trash();
      if (er < 0) {
        fprintf(stderr, "ERROR: empty_trash failed: %s (%d)\n", strerror(-er),
                er);
        return 1;
      }
      printf("OK trash emptied\n");
      return 0;
    }
    OssFileSystem::clouddrive::DriveItem restored;
    int ur = cd_store->untrash_item(trash_untrash_id, &restored);
    if (ur < 0) {
      fprintf(stderr, "ERROR: untrash_item failed for %s: %s (%d)\n",
              trash_untrash_id.c_str(), strerror(-ur), ur);
      return 1;
    }
    if (!restored.name.empty()) {
      printf("OK untrashed %s (name=%s)\n", trash_untrash_id.c_str(),
             restored.name.c_str());
    } else {
      printf("OK untrashed %s\n", trash_untrash_id.c_str());
    }
    return 0;
  } else if (sub_sys_probe->parsed()) {
    auto rep = OssFileSystem::run_fuse_system_probe();
    std::string out = sys_probe_json
                          ? OssFileSystem::format_fuse_system_probe_json(rep)
                          : OssFileSystem::format_fuse_system_probe_text(rep);
    printf("%s", out.c_str());
    return 0;
  } else if (sub_erofs->parsed()) {
    erofs_opts.build_image = !erofs_manifest_only && !erofs_opts.output_image.empty();
    auto res = OssFileSystem::export_erofs_dataset(erofs_opts);
    if (!res.ok) {
      fprintf(stderr, "ERROR: erofs-export failed: %s\n", res.error.c_str());
      return 1;
    }
    printf("manifest=%s\ndirs=%" PRIu64 " files=%" PRIu64 " symlinks=%" PRIu64
           " total_bytes=%" PRIu64 "\nmkfs_erofs_available=%s image_built=%s\n",
           res.manifest_path.c_str(), res.dir_count, res.file_count,
           res.symlink_count, res.total_bytes,
           res.mkfs_erofs_available ? "true" : "false",
           res.image_built ? "true" : "false");
    if (!res.mount_command.empty()) {
      printf("mount_command=%s\n", res.mount_command.c_str());
    }
    if (!res.error.empty()) {
      printf("note=%s\n", res.error.c_str());
    }
    return 0;
  } else if (sub_rdma_peer->parsed()) {
    size_t mr_bytes =
        std::max<size_t>(1, rdma_mr_mb) * 1024u * 1024u;
    if (rdma_mode == "server") {
      std::string rerr;
      int rc = OssFileSystem::rdma::run_rdma_peer_server(
          rdma_dev, rdma_port, mr_bytes, rdma_file, rdma_once, &rerr);
      if (rc < 0) {
        fprintf(stderr, "ERROR: rdma-peer server failed: %s (%d)\n",
                rerr.c_str(), rc);
        return 1;
      }
      return 0;
    } else if (rdma_mode == "client") {
      size_t chunk_bytes = std::max<size_t>(4, rdma_chunk_kb) * 1024u;
      auto res = OssFileSystem::rdma::run_rdma_peer_client_bench(
          rdma_dev, rdma_host, rdma_port, mr_bytes, chunk_bytes, rdma_iters,
          rdma_qd);
      std::string js = OssFileSystem::rdma::format_rdma_bench_json(res);
      printf("%s", js.c_str());
      return res.ok && res.sha256_verified ? 0 : 1;
    }
    fprintf(stderr, "ERROR: unknown rdma-peer MODE '%s' (expected server|client)\n",
            rdma_mode.c_str());
    return 1;
  } else if (sub_rdma_gw->parsed()) {
    static std::atomic<bool> g_gw_stop{false};
    auto sig_fn = [](int) { g_gw_stop.store(true, std::memory_order_release); };
    std::signal(SIGINT, sig_fn);
    std::signal(SIGTERM, sig_fn);
    OssFileSystem::clouddrive::RdmaS3Gateway gw;
    std::string gerr;
    int grc = gw.start(gw_listen, gw_upstream, gw_dev, gw_mr_mb, gw_tos, &gerr);
    if (grc < 0) {
      fprintf(stderr, "ERROR: rdma-s3-gateway start failed: %s (%d)\n",
              gerr.c_str(), grc);
      return 1;
    }
    printf("RDMA_S3_GATEWAY_READY listen=%s upstream=%s hw_rdma=%d\n",
           gw.bound_addr().c_str(), gw_upstream.c_str(),
           gw.stats().hardware_rdma_active ? 1 : 0);
    fflush(stdout);
    while (!g_gw_stop.load(std::memory_order_acquire)) {
      ::usleep(100 * 1000);
    }
    auto gs = gw.stats();
    printf("RDMA_S3_GATEWAY_STOP requests=%" PRIu64 " rdma_in=%" PRIu64
           " rdma_out=%" PRIu64 " inline=%" PRIu64 " errors=%" PRIu64 "\n",
           gs.requests_served, gs.rdma_bytes_in, gs.rdma_bytes_out,
           gs.inline_bytes, gs.upstream_errors);
    gw.stop();
    return 0;
  } else if (sub_p2p_root->parsed()) {
    static std::atomic<bool> g_p2p_root_stop{false};
    static std::atomic<bool> g_p2p_root_drain{false};
    auto sig_fn = [](int sig) {
      if (sig == SIGUSR1) {
        g_p2p_root_drain.store(true, std::memory_order_release);
      }
      g_p2p_root_stop.store(true, std::memory_order_release);
    };
    std::signal(SIGINT, sig_fn);
    std::signal(SIGTERM, sig_fn);
    std::signal(SIGUSR1, sig_fn);

    uint64_t bs =
        parse_bytes_string(p2p_root_block_size).value_or(1024ULL * 1024);
    uint64_t shm_sz =
        parse_bytes_string(p2p_root_shm_size).value_or(256ULL * 1024 * 1024);
    uint64_t ssd_sz = parse_bytes_string(p2p_root_ssd_size)
                          .value_or(2ULL * 1024 * 1024 * 1024);

    std::unique_ptr<photon::Executor> origin_exec;
    std::shared_ptr<OssFileSystem::IObjStore> origin_store;
    std::shared_ptr<OssFileSystem::tiered_cache::ICacheTier> remote_tier;
    if (!p2p_root_cd_config.empty()) {
      OssFileSystem::clouddrive::CloudDriveConfig cfg;
      std::string err;
      if (OssFileSystem::clouddrive::load_cloud_drive_config(
              p2p_root_cd_config, &cfg, &err) < 0) {
        fprintf(stderr, "ERROR: failed to load cloud_drive_config %s: %s\n",
                p2p_root_cd_config.c_str(), err.c_str());
        return 1;
      }
      cfg.read_cache = false;
      cfg.tiered_cache_enabled = false;
      cfg.shm_cache_enabled = false;
      cfg.p2p_enabled = false;
      cfg.admin_socket_path.clear();
      if (cfg.ca_file.empty() && !SSLProbe::setup_ssl_env()) {
        LOG_WARN("Failed to probe system SSL CA bundle");
      }
      auto shared = OssFileSystem::clouddrive::make_cloud_drive_shared(
          cfg, p2p_root_cd_config);
      OssFileSystem::ObjStoreOptions opts;
      opts.cloud_drive_shared = shared;
      origin_exec.reset(new photon::Executor(
          OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE, {}, EXECUTOR_QUEUE_OPTION));
      OssFileSystem::IObjStore *raw = nullptr;
      origin_exec->perform([&]() {
        raw = OssFileSystem::clouddrive::new_cloud_drive_store(opts);
      });
      origin_store.reset(raw, [&origin_exec](OssFileSystem::IObjStore *p) {
        if (p && origin_exec) {
          origin_exec->perform([p]() { delete p; });
        }
      });
      auto *exec_ptr = origin_exec.get();
      auto *store_ptr = origin_store.get();
      remote_tier =
          std::make_shared<OssFileSystem::tiered_cache::CallbackRemoteOriginTier>(
              [exec_ptr, store_ptr](
                  const OssFileSystem::tiered_cache::TierCacheKey &k,
                  uint64_t off, void *dst, size_t len,
                  std::string *ver_out) -> ssize_t {
                ssize_t res = -EIO;
                std::string etag;
                exec_ptr->perform([&]() {
                  struct iovec iov {
                    dst, len
                  };
                  res = store_ptr->get_object_range(
                      k.path, &iov, 1, static_cast<off_t>(off), &etag);
                });
                if (res >= 0 && ver_out) *ver_out = etag;
                return res;
              },
              [exec_ptr, store_ptr](std::string_view /*scope*/,
                                    std::string_view path, uint64_t *sz_out,
                                    std::string *ver_out) -> int {
                int rc = -EIO;
                struct stat sb {};
                std::string etag;
                exec_ptr->perform([&]() { rc = store_ptr->stat(path, &sb, &etag); });
                if (rc == 0) {
                  if (sz_out) *sz_out = static_cast<uint64_t>(sb.st_size);
                  if (ver_out) *ver_out = etag;
                }
                return rc;
              },
              std::string("remote_") +
                  OssFileSystem::clouddrive::provider_name(cfg.provider));
    } else if (!p2p_root_oss_endpoint.empty() && !p2p_root_oss_bucket.empty()) {
      OssFileSystem::ObjStoreOptions opts;
      opts.endpoint = p2p_root_oss_endpoint;
      opts.bucket = p2p_root_oss_bucket;
      opts.region = p2p_root_oss_region;
      opts.oss_shared_state = OssFileSystem::create_oss_store_shared_state(0);
      origin_exec.reset(new photon::Executor(
          OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE, {}, EXECUTOR_QUEUE_OPTION));
      OssFileSystem::IObjStore *raw = nullptr;
      origin_exec->perform([&]() {
        raw = OssFileSystem::new_obj_store(p2p_root_oss_ak.c_str(),
                                           p2p_root_oss_sk.c_str(), opts);
      });
      origin_store.reset(raw, [&origin_exec](OssFileSystem::IObjStore *p) {
        if (p && origin_exec) {
          origin_exec->perform([p]() { delete p; });
        }
      });
      auto *exec_ptr = origin_exec.get();
      auto *store_ptr = origin_store.get();
      remote_tier =
          std::make_shared<OssFileSystem::tiered_cache::CallbackRemoteOriginTier>(
              [exec_ptr, store_ptr](
                  const OssFileSystem::tiered_cache::TierCacheKey &k,
                  uint64_t off, void *dst, size_t len,
                  std::string *ver_out) -> ssize_t {
                ssize_t res = -EIO;
                std::string etag;
                exec_ptr->perform([&]() {
                  struct iovec iov {
                    dst, len
                  };
                  res = store_ptr->get_object_range(
                      k.path, &iov, 1, static_cast<off_t>(off), &etag);
                });
                if (res >= 0 && ver_out) *ver_out = etag;
                return res;
              },
              [exec_ptr, store_ptr](std::string_view /*scope*/,
                                    std::string_view path, uint64_t *sz_out,
                                    std::string *ver_out) -> int {
                int rc = -EIO;
                struct stat sb {};
                std::string etag;
                exec_ptr->perform([&]() { rc = store_ptr->stat(path, &sb, &etag); });
                if (rc == 0) {
                  if (sz_out) *sz_out = static_cast<uint64_t>(sb.st_size);
                  if (ver_out) *ver_out = etag;
                }
                return rc;
              },
              "remote_oss");
    }

    OssFileSystem::tiered_cache::P2pRootServer::Options ropts;
    ropts.listen_addr = p2p_root_listen;
    ropts.auth_secret = p2p_root_secret;
    ropts.auth_require_hmac = p2p_root_auth_require_hmac;
    ropts.tls.enabled = p2p_root_tls_enabled;
    ropts.tls.cert_file = p2p_root_tls_cert;
    ropts.tls.key_file = p2p_root_tls_key;
    ropts.tls.ca_file = p2p_root_tls_ca;
    ropts.tls.require_client_cert = p2p_root_tls_require_client_cert;
    ropts.wire_compress = OssFileSystem::tiered_cache::parse_p2p_wire_compress(
        p2p_root_wire_compress);
    ropts.enable_invalidation_fanout = p2p_root_inval_fanout;
    ropts.block_size = bs;
    ropts.tree_opts.max_direct_children = p2p_root_direct_children;
    ropts.tree_opts.max_agent_children = p2p_root_agent_children;
    ropts.stat_cache_ttl_sec = p2p_root_stat_ttl;
    ropts.stat_negative_ttl_sec = p2p_root_stat_neg_ttl;
    ropts.egress_limit_mbps = p2p_root_egress_mbps;
    ropts.scope_breaker_rules = p2p_root_scope_breaker;
    ropts.enable_shm = p2p_root_enable_shm;
    ropts.shm_opts.backend =
        (p2p_root_shm_backend == "dram")
            ? OssFileSystem::tiered_cache::ShmFileCache::BackendKind::kDramAnon
            : OssFileSystem::tiered_cache::ShmFileCache::BackendKind::kPosixShm;
    ropts.shm_opts.evict_policy =
        (p2p_root_evict_policy == "lru")
            ? OssFileSystem::tiered_cache::ShmFileCache::EvictPolicy::kLRU
        : (p2p_root_evict_policy == "fifo")
            ? OssFileSystem::tiered_cache::ShmFileCache::EvictPolicy::kFIFO
            : OssFileSystem::tiered_cache::ShmFileCache::EvictPolicy::k2Q;
    ropts.shm_opts.shm_dir = p2p_root_shm_dir;
    ropts.shm_opts.instance_name = p2p_root_shm_name;
    ropts.shm_opts.max_bytes = shm_sz;
    ropts.shm_opts.block_size = bs;
    ropts.shm_opts.default_ttl_sec = p2p_root_ttl_sec;
    ropts.shm_opts.default_idle_ttl_sec = p2p_root_idle_ttl_sec;
    ropts.shm_opts.reattach_wait_timeout_ms = p2p_root_reattach_wait_ms;
    ropts.shm_opts.enable_cgroup_auto_shrink = p2p_root_cgroup_auto_shrink;
    ropts.shm_opts.cgroup_high_watermark_pct = p2p_root_cgroup_watermark;
    ropts.enable_ssd = !p2p_root_ssd_dir.empty() ||
                       !p2p_root_ssd_device.empty() ||
                       p2p_root_ssd_io_engine == "memory";
    ropts.ssd_opts.dir = p2p_root_ssd_dir;
    ropts.ssd_opts.max_bytes = ssd_sz;
    ropts.ssd_opts.block_size = bs;
    ropts.ssd_opts.cache_engine =
        OssFileSystem::tiered_cache::engine::parse_disk_cache_engine_kind(
            p2p_root_ssd_engine);
    ropts.ssd_opts.io_engine =
        OssFileSystem::tiered_cache::storage::parse_storage_io_engine_kind(
            p2p_root_ssd_io_engine);
    ropts.ssd_opts.device_path = p2p_root_ssd_device;
    ropts.ssd_opts.io_depth = p2p_root_ssd_io_depth;
    ropts.ssd_opts.io_queues = p2p_root_ssd_io_queues;
    ropts.ssd_opts.io_uring_sqpoll = p2p_root_ssd_io_uring_sqpoll;
    ropts.ssd_opts.io_uring_iopoll = p2p_root_ssd_io_uring_iopoll;
    ropts.ssd_opts.spdk_poll_mode =
        OssFileSystem::tiered_cache::storage::parse_spdk_poll_mode(
            p2p_root_ssd_spdk_poll_mode);
    ropts.ssd_opts.spdk_reactor_threads = p2p_root_ssd_spdk_reactors;
    ropts.ssd_opts.spdk_mem_mb = p2p_root_ssd_spdk_mem_mb;
    ropts.ssd_opts.spdk_io_timeout_ms = p2p_root_ssd_spdk_io_timeout_ms;
    ropts.ssd_opts.spdk_enable_wrr = p2p_root_ssd_spdk_enable_wrr;
    ropts.ssd_opts.admission_policy =
        OssFileSystem::tiered_cache::engine::parse_admission_policy_kind(
            p2p_root_ssd_admission);
    ropts.ssd_opts.seq_cutoff_bytes =
        parse_bytes_string(p2p_root_ssd_seq_cutoff)
            .value_or(4ULL * 1024 * 1024);
    ropts.ssd_opts.crc_verify_mode =
        OssFileSystem::tiered_cache::engine::ChunkBlockCacheEngine::
            parse_crc_verify_mode(p2p_root_ssd_crc_mode);
    ropts.ssd_opts.high_priority_reserve_pct = p2p_root_ssd_hp_reserve_pct;
    ropts.ssd_opts.scope_quotas = p2p_root_ssd_scope_quotas;
    ropts.host_metrics_shm = p2p_root_host_metrics_shm;
    ropts.ssd_opts.watermark_l1_pct = p2p_root_ssd_wm_l1;
    ropts.ssd_opts.watermark_l2_pct = p2p_root_ssd_wm_l2;
    ropts.ssd_opts.qos_fg_read_mbps = p2p_root_ssd_qos_fg_mbps;
    ropts.ssd_opts.qos_bg_write_mbps = p2p_root_ssd_qos_bg_mbps;
    ropts.ssd_opts.enable_discard = p2p_root_ssd_discard;
    ropts.rdma_dev = p2p_root_rdma_dev;
    ropts.rdma_qps = p2p_root_rdma_qps;
    ropts.rdma_gid_idx = p2p_root_rdma_gid_idx;
    ropts.tree_opts.slow_parent_latency_us = p2p_root_slow_parent_ms * 1000ULL;
    ropts.root_stripe_bytes =
        parse_bytes_string(p2p_root_stripe_bytes)
            .value_or(256ULL * 1024 * 1024);
    ropts.idle_agent_prune_sec = p2p_root_idle_prune_sec;

    OssFileSystem::tiered_cache::P2pRootServer root_srv(ropts, remote_tier);
    int rc = root_srv.start();
    if (rc != 0) {
      fprintf(stderr, "ERROR: p2p-root failed to start on %s (%d)\n",
              p2p_root_listen.c_str(), rc);
      return 1;
    }
    printf("P2P_ROOT_READY listen=%s shm=%s ssd=%s direct_children=%u "
           "agent_children=%u\n",
           root_srv.bound_addr().c_str(),
           p2p_root_enable_shm ? p2p_root_shm_size.c_str() : "off",
           p2p_root_ssd_dir.empty() ? "off" : p2p_root_ssd_dir.c_str(),
           p2p_root_direct_children, p2p_root_agent_children);
    fflush(stdout);
    while (!g_p2p_root_stop.load(std::memory_order_acquire)) {
      ::usleep(100 * 1000);
    }
    if (g_p2p_root_drain.load(std::memory_order_acquire)) {
      root_srv.graceful_stop(5000);
    } else {
      root_srv.stop();
    }
    origin_store.reset();
    origin_exec.reset();
    return 0;
  } else if (sub_p2p_agent->parsed()) {
    static std::atomic<bool> g_p2p_agent_stop{false};
    static std::atomic<bool> g_p2p_agent_drain{false};
    static std::atomic<bool> g_p2p_agent_reload{false};
    auto sig_fn = [](int sig) {
      if (sig == SIGHUP) {
        g_p2p_agent_reload.store(true, std::memory_order_release);
        return;
      }
      if (sig == SIGUSR1) {
        g_p2p_agent_drain.store(true, std::memory_order_release);
      }
      g_p2p_agent_stop.store(true, std::memory_order_release);
    };
    std::signal(SIGINT, sig_fn);
    std::signal(SIGTERM, sig_fn);
    std::signal(SIGUSR1, sig_fn);
    std::signal(SIGHUP, sig_fn);

    uint64_t bs =
        parse_bytes_string(p2p_agent_block_size).value_or(1024ULL * 1024);
    uint64_t shm_sz =
        parse_bytes_string(p2p_agent_shm_size).value_or(256ULL * 1024 * 1024);
    uint64_t ssd_sz = parse_bytes_string(p2p_agent_ssd_size)
                          .value_or(2ULL * 1024 * 1024 * 1024);

    auto roots = OssFileSystem::tiered_cache::parse_addr_list(p2p_agent_roots);

    std::unique_ptr<photon::Executor> origin_exec;
    std::shared_ptr<OssFileSystem::IObjStore> origin_store;
    std::shared_ptr<OssFileSystem::tiered_cache::ICacheTier> agent_remote;
    if (!p2p_agent_cd_config.empty()) {
      OssFileSystem::clouddrive::CloudDriveConfig cfg;
      std::string err;
      if (OssFileSystem::clouddrive::load_cloud_drive_config(
              p2p_agent_cd_config, &cfg, &err) == 0) {
        cfg.read_cache = false;
        cfg.tiered_cache_enabled = false;
        cfg.shm_cache_enabled = false;
        cfg.p2p_enabled = false;
        cfg.admin_socket_path.clear();
        auto shared = OssFileSystem::clouddrive::make_cloud_drive_shared(
            cfg, p2p_agent_cd_config);
        OssFileSystem::ObjStoreOptions opts;
        opts.cloud_drive_shared = shared;
        origin_exec.reset(new photon::Executor(
            OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE, {},
            EXECUTOR_QUEUE_OPTION));
        OssFileSystem::IObjStore *raw = nullptr;
        origin_exec->perform([&]() {
          raw = OssFileSystem::clouddrive::new_cloud_drive_store(opts);
        });
        origin_store.reset(raw, [&origin_exec](OssFileSystem::IObjStore *p) {
          if (p && origin_exec) {
            origin_exec->perform([p]() { delete p; });
          }
        });
        auto *exec_ptr = origin_exec.get();
        auto *store_ptr = origin_store.get();
        agent_remote = std::make_shared<
            OssFileSystem::tiered_cache::CallbackRemoteOriginTier>(
            [exec_ptr, store_ptr](
                const OssFileSystem::tiered_cache::TierCacheKey &k,
                uint64_t off, void *dst, size_t len,
                std::string *ver_out) -> ssize_t {
              ssize_t res = -EIO;
              std::string etag;
              exec_ptr->perform([&]() {
                struct iovec iov {
                  dst, len
                };
                res = store_ptr->get_object_range(
                    k.path, &iov, 1, static_cast<off_t>(off), &etag);
              });
              if (res >= 0 && ver_out) *ver_out = etag;
              return res;
            },
            nullptr,
            std::string("remote_") +
                OssFileSystem::clouddrive::provider_name(cfg.provider));
      }
    }

    OssFileSystem::tiered_cache::ChainBuildOptions copts;
    copts.chain_spec = p2p_agent_chain;
    copts.block_size = bs;
    copts.enable_singleflight = true;
    copts.promote_on_hit = true;
    copts.parallel_fetch_concurrency = FLAGS_tiered_cache_parallel_fetch;
    copts.prefetch_blocks_ahead = FLAGS_tiered_cache_prefetch_ahead;
    copts.enable_local_mem = p2p_agent_enable_shm;
    copts.mem_opts.backend =
        (p2p_agent_shm_backend == "dram")
            ? OssFileSystem::tiered_cache::ShmFileCache::BackendKind::kDramAnon
            : OssFileSystem::tiered_cache::ShmFileCache::BackendKind::kPosixShm;
    copts.mem_opts.evict_policy =
        (p2p_agent_evict_policy == "lru")
            ? OssFileSystem::tiered_cache::ShmFileCache::EvictPolicy::kLRU
        : (p2p_agent_evict_policy == "fifo")
            ? OssFileSystem::tiered_cache::ShmFileCache::EvictPolicy::kFIFO
            : OssFileSystem::tiered_cache::ShmFileCache::EvictPolicy::k2Q;
    copts.mem_opts.shm_dir = p2p_agent_shm_dir;
    copts.mem_opts.instance_name = p2p_agent_shm_name;
    copts.mem_opts.max_bytes = shm_sz;
    copts.mem_opts.block_size = bs;
    copts.mem_opts.read_only_attach = p2p_agent_shm_readonly;
    copts.mem_opts.readonly_touch_addr = p2p_agent_shm_readonly_touch_addr;
    copts.mem_opts.readonly_touch_auth_secret = p2p_agent_secret;
    copts.mem_opts.default_ttl_sec = p2p_agent_ttl_sec;
    copts.mem_opts.default_idle_ttl_sec = p2p_agent_idle_ttl_sec;
    copts.mem_opts.reattach_wait_timeout_ms = p2p_agent_reattach_wait_ms;
    copts.mem_opts.enable_cgroup_auto_shrink = p2p_agent_cgroup_auto_shrink;
    copts.mem_opts.cgroup_high_watermark_pct = p2p_agent_cgroup_watermark;

    copts.enable_local_ssd = !p2p_agent_ssd_dir.empty() ||
                             !p2p_agent_ssd_device.empty() ||
                             p2p_agent_ssd_io_engine == "memory";
    copts.ssd_opts.dir = p2p_agent_ssd_dir;
    copts.ssd_opts.max_bytes = ssd_sz;
    copts.ssd_opts.block_size = bs;
    copts.ssd_opts.cache_engine =
        OssFileSystem::tiered_cache::engine::parse_disk_cache_engine_kind(
            p2p_agent_ssd_engine);
    copts.ssd_opts.io_engine =
        OssFileSystem::tiered_cache::storage::parse_storage_io_engine_kind(
            p2p_agent_ssd_io_engine);
    copts.ssd_opts.device_path = p2p_agent_ssd_device;
    copts.ssd_opts.io_depth = p2p_agent_ssd_io_depth;
    copts.ssd_opts.io_queues = p2p_agent_ssd_io_queues;
    copts.ssd_opts.io_uring_sqpoll = p2p_agent_ssd_io_uring_sqpoll;
    copts.ssd_opts.io_uring_iopoll = p2p_agent_ssd_io_uring_iopoll;
    copts.ssd_opts.spdk_poll_mode =
        OssFileSystem::tiered_cache::storage::parse_spdk_poll_mode(
            p2p_agent_ssd_spdk_poll_mode);
    copts.ssd_opts.spdk_reactor_threads = p2p_agent_ssd_spdk_reactors;
    copts.ssd_opts.spdk_mem_mb = p2p_agent_ssd_spdk_mem_mb;
    copts.ssd_opts.spdk_io_timeout_ms = p2p_agent_ssd_spdk_io_timeout_ms;
    copts.ssd_opts.spdk_enable_wrr = p2p_agent_ssd_spdk_enable_wrr;
    copts.ssd_opts.admission_policy =
        OssFileSystem::tiered_cache::engine::parse_admission_policy_kind(
            p2p_agent_ssd_admission);
    copts.ssd_opts.seq_cutoff_bytes =
        parse_bytes_string(p2p_agent_ssd_seq_cutoff)
            .value_or(4ULL * 1024 * 1024);
    copts.ssd_opts.crc_verify_mode =
        OssFileSystem::tiered_cache::engine::ChunkBlockCacheEngine::
            parse_crc_verify_mode(p2p_agent_ssd_crc_mode);
    copts.ssd_opts.high_priority_reserve_pct = p2p_agent_ssd_hp_reserve_pct;
    copts.ssd_opts.scope_quotas = p2p_agent_ssd_scope_quotas;
    copts.ssd_opts.watermark_l1_pct = p2p_agent_ssd_wm_l1;
    copts.ssd_opts.watermark_l2_pct = p2p_agent_ssd_wm_l2;
    copts.ssd_opts.qos_fg_read_mbps = p2p_agent_ssd_qos_fg_mbps;
    copts.ssd_opts.qos_bg_write_mbps = p2p_agent_ssd_qos_bg_mbps;
    copts.ssd_opts.enable_discard = p2p_agent_ssd_discard;

    OssFileSystem::tiered_cache::P2pTlsOptions atls;
    atls.enabled = p2p_agent_tls_enabled;
    atls.cert_file = p2p_agent_tls_cert;
    atls.key_file = p2p_agent_tls_key;
    atls.ca_file = p2p_agent_tls_ca;
    atls.require_client_cert = p2p_agent_tls_require_client_cert;
    atls.insecure_skip_verify = p2p_agent_tls_insecure_skip_verify;
    const auto awire = OssFileSystem::tiered_cache::parse_p2p_wire_compress(
        p2p_agent_wire_compress);
    const bool a_has_roots =
        !roots.empty() || !p2p_agent_root_discovery_dns.empty() ||
        !p2p_agent_root_prefix_groups.empty() ||
        !p2p_agent_root_backup_file.empty();

    const uint64_t agent_stripe_bytes =
        parse_bytes_string(p2p_agent_root_stripe_bytes)
            .value_or(256ULL * 1024 * 1024);
    copts.ssd_admit_min_hits = p2p_agent_ssd_admit_min_hits;
    copts.ssd_backpressure_high_watermark_pct = p2p_agent_ssd_bp_watermark;

    copts.enable_p2p = true;
    copts.p2p_opts.root_addrs = roots;
    copts.p2p_opts.root_discovery_dns = p2p_agent_root_discovery_dns;
    copts.p2p_opts.root_discovery_interval_sec = p2p_agent_root_discovery_sec;
    copts.p2p_opts.root_discovery_backup_file = p2p_agent_root_backup_file;
    copts.p2p_opts.root_prefix_groups = p2p_agent_root_prefix_groups;
    copts.p2p_opts.domain = p2p_agent_domain;
    copts.p2p_opts.egress_limit_mbps = p2p_agent_egress_mbps;
    copts.p2p_opts.scope_breaker_rules = p2p_agent_scope_breaker;
    copts.p2p_opts.enable_primary_self_root = p2p_agent_primary_self_root;
    copts.p2p_opts.listen_addr = p2p_agent_listen;
    copts.p2p_opts.advertise_addr = p2p_agent_advertise;
    copts.p2p_opts.auth_secret = p2p_agent_secret;
    copts.p2p_opts.auth_require_hmac = p2p_agent_auth_require_hmac;
    copts.p2p_opts.tls = atls;
    copts.p2p_opts.wire_compress = awire;
    copts.p2p_opts.rdma_dev = p2p_agent_rdma_dev;
    copts.p2p_opts.rdma_qps = p2p_agent_rdma_qps;
    copts.p2p_opts.rdma_gid_idx = p2p_agent_rdma_gid_idx;
    copts.p2p_opts.timeout_ms = p2p_agent_timeout_ms;
    copts.p2p_opts.peer_soft_timeout_ms = p2p_agent_peer_soft_timeout_ms;
    copts.p2p_opts.peer_hedge_delay_ms = p2p_agent_peer_hedge_delay_ms;
    copts.p2p_opts.peer_slow_consecutive_eject = p2p_agent_peer_slow_eject;
    copts.p2p_opts.root_stripe_bytes = agent_stripe_bytes;
    copts.p2p_opts.heartbeat_interval_sec = p2p_agent_heartbeat_sec;
    copts.p2p_opts.host_metrics_shm = p2p_agent_host_metrics_shm;
    copts.p2p_opts.async_root_invalidate = a_has_roots;
    copts.start_p2p_server = false;

    copts.enable_root_fs = a_has_roots;
    copts.root_opts.root_addrs = roots;
    copts.root_opts.root_discovery_dns = p2p_agent_root_discovery_dns;
    copts.root_opts.root_discovery_interval_sec = p2p_agent_root_discovery_sec;
    copts.root_opts.root_discovery_backup_file = p2p_agent_root_backup_file;
    copts.root_opts.root_prefix_groups = p2p_agent_root_prefix_groups;
    copts.root_opts.auth_secret = p2p_agent_secret;
    copts.root_opts.tls = atls;
    copts.root_opts.tls.require_client_cert = false;
    copts.root_opts.wire_compress = awire;
    copts.root_opts.rdma_dev = p2p_agent_rdma_dev;
    copts.root_opts.rdma_qps = p2p_agent_rdma_qps;
    copts.root_opts.rdma_gid_idx = p2p_agent_rdma_gid_idx;
    copts.root_opts.root_stripe_bytes = agent_stripe_bytes;
    copts.root_opts.timeout_ms = std::max<uint64_t>(p2p_agent_timeout_ms, 5000);

    copts.allow_remote_fallback = (agent_remote != nullptr);
    copts.remote_tier = agent_remote;

    OssFileSystem::tiered_cache::BuiltChain built;
    std::string cerr;
    int brc = OssFileSystem::tiered_cache::build_tiered_cache_chain(
        copts, &built, &cerr);
    if (brc != 0 || !built.p2p_agent) {
      fprintf(stderr, "ERROR: p2p-agent chain build failed (%d): %s\n", brc,
              cerr.c_str());
      return 1;
    }
    int rc = built.p2p_agent->start_server();
    if (rc != 0) {
      fprintf(stderr, "ERROR: p2p-agent failed to start on %s (%d)\n",
              p2p_agent_listen.c_str(), rc);
      return 1;
    }
    printf("P2P_AGENT_READY listen=%s chain=%s roots=%s shm=%s ssd=%s\n",
           built.p2p_agent->bound_addr().c_str(),
           built.chain_description.c_str(), p2p_agent_roots.c_str(),
           p2p_agent_enable_shm ? p2p_agent_shm_size.c_str() : "off",
           p2p_agent_ssd_dir.empty() ? "off" : p2p_agent_ssd_dir.c_str());
    fflush(stdout);
    while (!g_p2p_agent_stop.load(std::memory_order_acquire)) {
      if (g_p2p_agent_reload.exchange(false, std::memory_order_acq_rel)) {
        size_t n = built.p2p_agent->refresh_roots_from_dns();
        LOG_INFO("P2P Agent SIGHUP reloaded ` roots", n);
      }
      ::usleep(100 * 1000);
    }
    if (g_p2p_agent_drain.load(std::memory_order_acquire)) {
      built.p2p_agent->graceful_stop(5000);
    } else {
      built.p2p_agent->stop_server();
    }
    origin_store.reset();
    origin_exec.reset();
    return 0;
  } else if (sub_p2p_cli->parsed()) {
    using namespace OssFileSystem::tiered_cache;
    const uint64_t bs =
        parse_bytes_string(p2p_cli_bs).value_or(1024ULL * 1024);
    if (sub_p2p_query->parsed()) {
      P2pRootSelector sel(parse_addr_list(p2p_cli_roots));
      if (!p2p_cli_prefix_groups.empty()) {
        for (auto &g : parse_p2p_prefix_groups(p2p_cli_prefix_groups)) {
          sel.add_prefix_group(std::move(g.first), std::move(g.second));
        }
      }
      TierCacheKey k;
      k.scope = p2p_cli_scope;
      k.path = p2p_cli_path;
      k.version = p2p_cli_ver;
      k.file_size = p2p_cli_size;
      k.block_size = bs;
      k.block_index = p2p_cli_blk;
      const uint64_t sb =
          parse_bytes_string(p2p_cli_stripe_bytes)
              .value_or(256ULL * 1024 * 1024);
      const std::string rkey =
          make_stripe_routing_key(k, sb, 1024ULL * 1024 * 1024);
      auto ranked = sel.rank_roots(rkey, k.path);
      printf("{\"routing_key\":\"%s\",\"primary\":\"%s\",\"ranked\":[",
             rkey.c_str(), ranked.empty() ? "" : ranked[0].c_str());
      for (size_t i = 0; i < ranked.size(); ++i) {
        if (i > 0) printf(",");
        printf("\"%s\"", ranked[i].c_str());
      }
      printf("]}\n");
      return ranked.empty() ? 1 : 0;
    }

    P2pHttpClient cli(10000);
    if (sub_p2p_hit->parsed()) {
      std::ostringstream os;
      os << "/p2p/v1/hit?scope=" << url_encode(p2p_cli_scope)
         << "&path=" << url_encode(p2p_cli_path)
         << "&ver=" << url_encode(p2p_cli_ver) << "&size=" << p2p_cli_size
         << "&bs=" << bs << "&blk=" << p2p_cli_blk;
      std::string uri = os.str();
      std::vector<std::pair<std::string, std::string>> hdrs;
      sign_p2p_request(p2p_cli_secret, "GET", uri, &hdrs);
      P2pHttpResponse resp;
      int rc = cli.send_request(p2p_cli_addr, "GET", uri, hdrs, {}, &resp);
      if (rc != 0) {
        fprintf(stderr, "ERROR: hit probe failed (%d)\n", rc);
        return 1;
      }
      printf("%s\n", resp.body.c_str());
      return resp.header("x-ossfs2-p2p-hit") == "1" ? 0 : 2;
    }
    if (sub_p2p_prefetch->parsed()) {
      std::ostringstream os;
      os << "/p2p/v1/prefetch?scope=" << url_encode(p2p_cli_scope)
         << "&path=" << url_encode(p2p_cli_path)
         << "&ver=" << url_encode(p2p_cli_ver) << "&size=" << p2p_cli_size
         << "&bs=" << bs << "&start_blk=" << p2p_cli_blk
         << "&count=" << p2p_cli_count;
      std::string uri = os.str();
      std::vector<std::pair<std::string, std::string>> hdrs;
      sign_p2p_request(p2p_cli_secret, "POST", uri, &hdrs);
      P2pHttpResponse resp;
      int rc = cli.send_request(p2p_cli_addr, "POST", uri, hdrs, {}, &resp);
      if (rc != 0 || resp.status != 200) {
        fprintf(stderr, "ERROR: prefetch failed (rc=%d status=%d): %s\n", rc,
                resp.status, resp.body.c_str());
        return 1;
      }
      printf("%s\n", resp.body.c_str());
      return 0;
    }
    if (sub_p2p_put->parsed()) {
      std::ifstream ifs(p2p_cli_file, std::ios::binary | std::ios::ate);
      if (!ifs.is_open()) {
        fprintf(stderr, "ERROR: cannot open %s\n", p2p_cli_file.c_str());
        return 1;
      }
      const uint64_t fsz = static_cast<uint64_t>(ifs.tellg());
      ifs.seekg(0);
      uint64_t blk_idx = 0;
      uint64_t total_sent = 0;
      std::string buf(static_cast<size_t>(bs), '\0');
      while (total_sent < fsz) {
        const size_t want = static_cast<size_t>(
            std::min<uint64_t>(bs, fsz - total_sent));
        ifs.read(buf.data(), static_cast<std::streamsize>(want));
        std::streamsize got = ifs.gcount();
        if (got <= 0) break;
        std::ostringstream os;
        os << "/p2p/v1/block?scope=" << url_encode(p2p_cli_scope)
           << "&path=" << url_encode(p2p_cli_path)
           << "&ver=" << url_encode(p2p_cli_ver) << "&size=" << fsz
           << "&bs=" << bs << "&blk=" << blk_idx
           << (p2p_cli_skip_if_cached ? "&skip_if_cached=1" : "");
        std::string uri = os.str();
        char crc_hex[16];
        std::snprintf(crc_hex, sizeof(crc_hex), "%08x",
                      tiered_crc32c(buf.data(), static_cast<size_t>(got)));
        std::vector<std::pair<std::string, std::string>> hdrs;
        hdrs.emplace_back("X-Ossfs2-P2P-CRC32C", crc_hex);
        sign_p2p_request(p2p_cli_secret, "PUT", uri, &hdrs);
        P2pHttpResponse resp;
        int rc = cli.send_request(
            p2p_cli_addr, "PUT", uri, hdrs,
            std::string_view(buf.data(), static_cast<size_t>(got)), &resp);
        if (rc != 0 || resp.status != 200) {
          fprintf(stderr, "ERROR: put block %" PRIu64 " failed (rc=%d status=%d)\n",
                  blk_idx, rc, resp.status);
          return 1;
        }
        total_sent += static_cast<uint64_t>(got);
        ++blk_idx;
      }
      printf("{\"ok\":true,\"blocks\":%" PRIu64 ",\"bytes\":%" PRIu64 "}\n",
             blk_idx, total_sent);
      return 0;
    }
    if (sub_p2p_cat->parsed()) {
      std::string uri = "/p2p/v1/object?scope=" + url_encode(p2p_cli_scope) +
                        "&path=" + url_encode(p2p_cli_path);
      if (!p2p_cli_ver.empty()) uri += "&ver=" + url_encode(p2p_cli_ver);
      if (p2p_cli_size > 0) uri += "&size=" + std::to_string(p2p_cli_size);
      std::vector<std::pair<std::string, std::string>> hdrs;
      if (!p2p_cli_range.empty()) {
        std::string rh = p2p_cli_range.rfind("bytes=", 0) == 0
                             ? p2p_cli_range
                             : ("bytes=" + p2p_cli_range);
        hdrs.emplace_back("Range", rh);
      }
      sign_p2p_request(p2p_cli_secret, "GET", uri, &hdrs);
      P2pHttpResponse resp;
      int rc = cli.send_request(p2p_cli_addr, "GET", uri, hdrs, {}, &resp);
      if (rc != 0 || (resp.status != 200 && resp.status != 206)) {
        fprintf(stderr, "ERROR: cat failed (rc=%d status=%d)\n", rc,
                resp.status);
        return 1;
      }
      if (!p2p_cli_output.empty()) {
        std::ofstream ofs(p2p_cli_output, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) {
          fprintf(stderr, "ERROR: cannot write %s\n", p2p_cli_output.c_str());
          return 1;
        }
        ofs.write(resp.body.data(), static_cast<std::streamsize>(resp.body.size()));
      } else if (!resp.body.empty()) {
        (void)fwrite(resp.body.data(), 1, resp.body.size(), stdout);
      }
      return 0;
    }
    fprintf(stderr, "Usage: ossfs2 p2p {query|hit|prefetch|put|cat} ...\n");
    return 1;
  } else if (sub_overlaybd->parsed()) {
    OssFileSystem::overlaybd::OverlayBdImageSpec ispec;
    std::string ierr;
    if (!obd_config_json.empty()) {
      std::ifstream ifs(obd_config_json);
      if (!ifs.is_open()) {
        fprintf(stderr, "ERROR: cannot open OverlayBD config %s\n",
                obd_config_json.c_str());
        return 1;
      }
      std::stringstream ss;
      ss << ifs.rdbuf();
      if (OssFileSystem::overlaybd::parse_overlaybd_config_json(
              ss.str(), &ispec, &ierr) != 0) {
        fprintf(stderr, "ERROR: parse OverlayBD config failed: %s\n",
                ierr.c_str());
        return 1;
      }
    } else if (!obd_layers_csv.empty()) {
      size_t pos = 0;
      while (pos <= obd_layers_csv.size()) {
        size_t comma = obd_layers_csv.find(',', pos);
        std::string tok = (comma == std::string::npos)
                              ? obd_layers_csv.substr(pos)
                              : obd_layers_csv.substr(pos, comma - pos);
        if (!tok.empty()) {
          OssFileSystem::overlaybd::OverlayBdLayerSpec ls;
          ls.file = tok;
          ispec.lowers.push_back(std::move(ls));
        }
        if (comma == std::string::npos) break;
        pos = comma + 1;
      }
      if (!ispec.lowers.empty()) {
        ispec.lowers.back().target_file = obd_target_file;
        ispec.lowers.back().gzip_index = obd_gzip_index;
      }
    } else {
      fprintf(stderr, "ERROR: pass either --config or --layers\n");
      return 1;
    }

    if (!obd_extra_devs_csv.empty()) {
      size_t pos = 0;
      while (pos <= obd_extra_devs_csv.size()) {
        size_t comma = obd_extra_devs_csv.find(',', pos);
        std::string tok = (comma == std::string::npos)
                              ? obd_extra_devs_csv.substr(pos)
                              : obd_extra_devs_csv.substr(pos, comma - pos);
        if (!tok.empty()) {
          OssFileSystem::overlaybd::OverlayBdLayerSpec ed;
          ed.file = tok;
          ispec.extra_devices.push_back(std::move(ed));
        }
        if (comma == std::string::npos) break;
        pos = comma + 1;
      }
    }

    // Optional OSSFS2 multi-tier cache (default FIEMAP zero-.meta SSD + SHM +
    // optional P2P Roots) backing remote or cached local OverlayBD blobs.
    OssFileSystem::tiered_cache::BuiltChain built_cache;
    if (!obd_ssd_dir.empty() || !obd_roots.empty()) {
      OssFileSystem::tiered_cache::ChainBuildOptions copts;
      copts.block_size = 1024ULL * 1024;
      copts.enable_local_mem = true;
      copts.mem_opts.backend =
          OssFileSystem::tiered_cache::ShmFileCache::BackendKind::kDramAnon;
      copts.mem_opts.max_bytes =
          parse_bytes_string(obd_shm_size).value_or(128ULL * 1024 * 1024);
      copts.mem_opts.block_size = copts.block_size;
      copts.enable_local_ssd = !obd_ssd_dir.empty();
      if (copts.enable_local_ssd) {
        copts.ssd_opts.dir = obd_ssd_dir;
        copts.ssd_opts.max_bytes =
            parse_bytes_string(obd_ssd_size).value_or(2ULL * 1024 * 1024 * 1024);
        copts.ssd_opts.block_size = copts.block_size;
        copts.ssd_opts.cache_engine =
            OssFileSystem::tiered_cache::engine::parse_disk_cache_engine_kind(
                obd_ssd_engine);
      }
      auto roots = OssFileSystem::tiered_cache::parse_addr_list(obd_roots);
      copts.enable_root_fs = !roots.empty();
      copts.root_opts.root_addrs = roots;
      copts.allow_remote_fallback = true;
      copts.remote_tier = std::make_shared<
          OssFileSystem::tiered_cache::CallbackRemoteOriginTier>(
          [](const OssFileSystem::tiered_cache::TierCacheKey &k, uint64_t off,
             void *dst, size_t len, std::string *) -> ssize_t {
            auto r = OssFileSystem::overlaybd::LocalFileBlockReader::open(k.path);
            if (!r) return -ENOENT;
            return r->pread(dst, len, off);
          },
          [](std::string_view, std::string_view path, uint64_t *sz_out,
             std::string *) -> int {
            struct stat st {};
            if (::stat(std::string(path).c_str(), &st) != 0) return -errno;
            if (sz_out) *sz_out = static_cast<uint64_t>(st.st_size);
            return 0;
          },
          "local_blob_origin");
      std::string cerr;
      if (OssFileSystem::tiered_cache::build_tiered_cache_chain(
              copts, &built_cache, &cerr) == 0 &&
          built_cache.pipeline) {
        ispec.tiered_cache = built_cache.pipeline;
      }
    }

    auto img = OssFileSystem::overlaybd::open_overlaybd_image(ispec, &ierr);
    if (!img) {
      fprintf(stderr, "ERROR: open_overlaybd_image failed: %s\n", ierr.c_str());
      return 1;
    }
    auto obd_fs =
        std::make_shared<OssFileSystem::overlaybd::OverlayBdFuseFs>(img);
    if (obd_inspect_only) {
      printf("%s\n", obd_fs->inspect_summary_json().c_str());
      return 0;
    }
    if (obd_mountpoint.empty()) {
      fprintf(stderr, "ERROR: mountpoint is required (or pass --inspect-only)\n");
      return 1;
    }

    photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE);
    DEFER(photon::fini());
    FuseLLOptions ll_opts;
    ll_opts.readonly = true;
    ll_opts.attr_timeout = 3600;
    ll_opts.entry_timeout = 3600;
    ll_opts.mountpoint = obd_mountpoint;
    ll_opts.io_uring = FuseIoUringMode::kOff;
    ll_opts.passthrough = false;
    set_fuse_ll_options(ll_opts);
    set_fuse_ll_fs(obd_fs.get());
    enable_fuse_ll_cloud_drive_ops();

    std::string fopts = obd_allow_other ? "ro,allow_other,default_permissions"
                                        : "ro,default_permissions";
    const char *fargv[] = {"ossfs2-overlaybd", "-o", fopts.c_str()};
    struct fuse_args fargs = FUSE_ARGS_INIT(3, const_cast<char **>(fargv));
    struct fuse_lowlevel_ops *ops = get_fuse_ll_oper();
    struct fuse_session *se =
        fuse_session_new(&fargs, ops, sizeof(*ops), obd_fs.get());
    fuse_opt_free_args(&fargs);
    if (!se) {
      fprintf(stderr, "ERROR: fuse_session_new failed\n");
      return 1;
    }
    if (fuse_set_signal_handlers(se) != 0 ||
        fuse_session_mount(se, obd_mountpoint.c_str()) != 0) {
      fprintf(stderr, "ERROR: fuse_session_mount(%s) failed: %s\n",
              obd_mountpoint.c_str(), std::strerror(errno));
      fuse_session_destroy(se);
      return 1;
    }
    obd_fs->set_fuse_session(se);
    printf("OVERLAYBD_FUSE_READY fs=%s mountpoint=%s\n",
           obd_fs->fs_type_name().c_str(), obd_mountpoint.c_str());
    if (!obd_overlay_upper.empty() && !obd_overlay_work.empty() &&
        !obd_overlay_merged.empty()) {
      const std::string ov_opts = "lowerdir=" + obd_mountpoint +
                                  ",upperdir=" + obd_overlay_upper +
                                  ",workdir=" + obd_overlay_work;
      printf("OVERLAYFS_HINT %s\n",
             OssFileSystem::overlaybd::OverlayBdFuseFs::
                 format_overlayfs_mount_cmd(obd_mountpoint, obd_overlay_upper,
                                            obd_overlay_work,
                                            obd_overlay_merged)
                     .c_str());
      if (::mount("overlay", obd_overlay_merged.c_str(), "overlay", 0,
                  ov_opts.c_str()) == 0) {
        printf("OVERLAYFS_MOUNTED merged=%s\n", obd_overlay_merged.c_str());
      } else {
        fprintf(stderr,
                "WARN: automatic OverlayFS mount failed (%s); mount manually "
                "using OVERLAYFS_HINT above\n",
                std::strerror(errno));
      }
    }
    fflush(stdout);
    int lrc = fuse_session_loop_mt_with_photon(
        se, std::clamp(obd_threads, 1, 64), true);
    obd_fs->detach_fuse_session();
    fuse_session_unmount(se);
    fuse_remove_signal_handlers(se);
    fuse_session_destroy(se);
    return lrc == 0 ? 0 : 1;
  } else if (sub_archive->parsed()) {
    std::string aerr;
    std::shared_ptr<OssFileSystem::overlaybd::IBlockReader> arc_reader;
    std::shared_ptr<OssFileSystem::overlaybd::IBlockReader> gzidx_reader;
    OssFileSystem::tiered_cache::BuiltChain built_cache;

    if (!arc_ssd_dir.empty() || !arc_roots.empty()) {
      OssFileSystem::tiered_cache::ChainBuildOptions copts;
      copts.block_size = 1024ULL * 1024;
      copts.enable_local_mem = true;
      copts.mem_opts.backend =
          OssFileSystem::tiered_cache::ShmFileCache::BackendKind::kDramAnon;
      copts.mem_opts.max_bytes =
          parse_bytes_string(arc_shm_size).value_or(128ULL * 1024 * 1024);
      copts.mem_opts.block_size = copts.block_size;
      copts.enable_local_ssd = !arc_ssd_dir.empty();
      if (copts.enable_local_ssd) {
        copts.ssd_opts.dir = arc_ssd_dir;
        copts.ssd_opts.max_bytes =
            parse_bytes_string(arc_ssd_size).value_or(2ULL * 1024 * 1024 * 1024);
        copts.ssd_opts.block_size = copts.block_size;
        copts.ssd_opts.cache_engine =
            OssFileSystem::tiered_cache::engine::parse_disk_cache_engine_kind(
                arc_ssd_engine);
      }
      auto roots = OssFileSystem::tiered_cache::parse_addr_list(arc_roots);
      copts.enable_root_fs = !roots.empty();
      copts.root_opts.root_addrs = roots;
      copts.allow_remote_fallback = true;
      copts.remote_tier = std::make_shared<
          OssFileSystem::tiered_cache::CallbackRemoteOriginTier>(
          [](const OssFileSystem::tiered_cache::TierCacheKey &k, uint64_t off,
             void *dst, size_t len, std::string *) -> ssize_t {
            auto r = OssFileSystem::overlaybd::LocalFileBlockReader::open(k.path);
            if (!r) return -ENOENT;
            return r->pread(dst, len, off);
          },
          [](std::string_view, std::string_view path, uint64_t *sz_out,
             std::string *) -> int {
            struct stat st {};
            if (::stat(std::string(path).c_str(), &st) != 0) return -errno;
            if (sz_out) *sz_out = static_cast<uint64_t>(st.st_size);
            return 0;
          },
          "local_archive_origin");
      std::string cerr;
      if (OssFileSystem::tiered_cache::build_tiered_cache_chain(
              copts, &built_cache, &cerr) == 0 &&
          built_cache.pipeline) {
        struct stat ast {};
        if (::stat(arc_file.c_str(), &ast) == 0) {
          arc_reader = std::make_shared<
              OssFileSystem::overlaybd::TieredCacheBlockReader>(
              built_cache.pipeline, "archive", arc_file, "",
              static_cast<uint64_t>(ast.st_size));
        }
      }
    }
    if (!arc_reader) {
      arc_reader = OssFileSystem::overlaybd::LocalFileBlockReader::open(
          arc_file, &aerr);
    }
    if (!arc_reader) {
      fprintf(stderr, "ERROR: cannot open archive %s: %s\n", arc_file.c_str(),
              aerr.c_str());
      return 1;
    }
    if (!arc_gzip_index.empty()) {
      gzidx_reader = OssFileSystem::overlaybd::LocalFileBlockReader::open(
          arc_gzip_index, &aerr);
      if (!gzidx_reader) {
        fprintf(stderr, "ERROR: cannot open gzip index %s: %s\n",
                arc_gzip_index.c_str(), aerr.c_str());
        return 1;
      }
    }

    auto tar_img = OssFileSystem::overlaybd::TarArchiveImageFs::open(
        arc_reader, gzidx_reader, &aerr);
    if (!tar_img) {
      fprintf(stderr, "ERROR: open archive failed: %s\n", aerr.c_str());
      return 1;
    }
    auto arc_fs =
        std::make_shared<OssFileSystem::overlaybd::OverlayBdFuseFs>(tar_img);
    if (arc_inspect_only) {
      printf("%s\n", arc_fs->inspect_summary_json().c_str());
      return 0;
    }
    if (arc_mountpoint.empty()) {
      fprintf(stderr,
              "ERROR: mountpoint is required (or pass --inspect-only)\n");
      return 1;
    }

    photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE);
    DEFER(photon::fini());
    FuseLLOptions ll_opts;
    ll_opts.readonly = true;
    ll_opts.attr_timeout = 3600;
    ll_opts.entry_timeout = 3600;
    ll_opts.mountpoint = arc_mountpoint;
    ll_opts.io_uring = FuseIoUringMode::kOff;
    ll_opts.passthrough = false;
    set_fuse_ll_options(ll_opts);
    set_fuse_ll_fs(arc_fs.get());
    enable_fuse_ll_cloud_drive_ops();

    std::string fopts = arc_allow_other ? "ro,allow_other,default_permissions"
                                        : "ro,default_permissions";
    const char *fargv[] = {"ossfs2-archive", "-o", fopts.c_str()};
    struct fuse_args fargs = FUSE_ARGS_INIT(3, const_cast<char **>(fargv));
    struct fuse_lowlevel_ops *ops = get_fuse_ll_oper();
    struct fuse_session *se =
        fuse_session_new(&fargs, ops, sizeof(*ops), arc_fs.get());
    fuse_opt_free_args(&fargs);
    if (!se) {
      fprintf(stderr, "ERROR: fuse_session_new failed\n");
      return 1;
    }
    if (fuse_set_signal_handlers(se) != 0 ||
        fuse_session_mount(se, arc_mountpoint.c_str()) != 0) {
      fprintf(stderr, "ERROR: fuse_session_mount(%s) failed: %s\n",
              arc_mountpoint.c_str(), std::strerror(errno));
      fuse_session_destroy(se);
      return 1;
    }
    arc_fs->set_fuse_session(se);
    printf("ARCHIVE_FUSE_READY fs=%s mountpoint=%s\n",
           arc_fs->fs_type_name().c_str(), arc_mountpoint.c_str());
    fflush(stdout);
    int lrc = fuse_session_loop_mt_with_photon(
        se, std::clamp(arc_threads, 1, 64), true);
    arc_fs->detach_fuse_session();
    fuse_session_unmount(se);
    fuse_remove_signal_handlers(se);
    fuse_session_destroy(se);
    return lrc == 0 ? 0 : 1;
  } else if (sub_ebpf->parsed()) {
    OssFileSystem::NativeEbpfFuseCollector collector;
    std::string eerr;
    if (collector.start("", &eerr) < 0) {
      fprintf(stderr, "ERROR: ebpf-trace start failed: %s\n", eerr.c_str());
      return 1;
    }
    uint32_t dur = std::clamp<uint32_t>(ebpf_duration_sec, 1, 86400);
    for (uint32_t i = 0; i < dur; ++i) {
      ::sleep(1);
      if (ebpf_flush_interval_sec > 0 && !ebpf_prom_textfile.empty() &&
          ((i + 1) % ebpf_flush_interval_sec == 0)) {
        (void)collector.write_prometheus_textfile(ebpf_prom_textfile);
      }
    }
    if (!ebpf_prom_textfile.empty()) {
      if (!collector.write_prometheus_textfile(ebpf_prom_textfile)) {
        fprintf(stderr, "ERROR: failed to write Prometheus textfile: %s\n",
                ebpf_prom_textfile.c_str());
        collector.stop();
        return 1;
      }
    }
    if (ebpf_format == "prometheus" || ebpf_format == "prom") {
      printf("%s", collector.format_prometheus().c_str());
    } else {
      printf("%s", collector.format_json().c_str());
    }
    collector.stop();
    return 0;
  } else {
    (void)sub_upgrade;
    printf("%s", app.help().c_str());
    return -1;
  }
  return r;
}

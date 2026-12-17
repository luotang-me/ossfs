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

#include "cd_store.h"
#include "cd_zerocopy_net.h"
#include "common/io_priority.h"
#include "common/numa_affinity.h"

#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <photon/common/iovector.h>
#include <photon/photon.h>
#include <photon/thread/thread11.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <queue>
#include <unordered_set>
#include <vector>

#include "common/logger.h"
#include "common/macros.h"
#include "metric/metrics.h"
#include "metric/metrics_server.h"

namespace OssFileSystem {
namespace clouddrive {

namespace {

constexpr mode_t kCloudDirMode = (S_IFDIR | 0755);
constexpr mode_t kCloudFileMode = (S_IFREG | 0755);
constexpr mode_t kCloudReadOnlyDirMode = (S_IFDIR | 0555);
constexpr mode_t kCloudReadOnlyFileMode = (S_IFREG | 0444);
constexpr size_t kMaxShortcutHops = 8;
constexpr uint64_t kMaxReadCacheFillBytes = 64ULL * 1024 * 1024;
constexpr const char kOneDriveDefaultUserAgent[] =
    "NONISV|AlibabaCloud|ossfs2/2.0";

std::string resolve_relative_mount_path(std::string_view base_dir,
                                        std::string_view target) {
  std::vector<std::string_view> parts;
  auto push_components = [&](std::string_view p) {
    size_t i = 0;
    while (i < p.size()) {
      while (i < p.size() && p[i] == '/') i++;
      if (i >= p.size()) break;
      size_t s = p.find('/', i);
      if (s == std::string_view::npos) s = p.size();
      std::string_view comp = p.substr(i, s - i);
      if (comp == ".") {
      } else if (comp == "..") {
        if (!parts.empty()) parts.pop_back();
      } else if (!comp.empty()) {
        parts.push_back(comp);
      }
      i = s + 1;
    }
  };
  if (target.empty() || target.front() != '/') {
    push_components(base_dir);
  }
  push_components(target);
  if (parts.empty()) return "/";
  std::string out;
  for (auto c : parts) {
    out.push_back('/');
    out.append(c);
  }
  return out;
}

void fill_stat_from_item(const DriveItem &item, const CloudDriveConfig &cfg,
                         struct stat *buf) {
  if (!buf) return;
  if (item.is_dir) {
    buf->st_mode = item.read_only ? kCloudReadOnlyDirMode : kCloudDirMode;
  } else {
    bool is_ro = item.read_only ||
                 (cfg.large_file_read_only > 0 &&
                  item.size > cfg.large_file_read_only);
    buf->st_mode = is_ro ? kCloudReadOnlyFileMode : kCloudFileMode;
  }
  buf->st_size = item.is_dir ? 0 : static_cast<off_t>(item.size);
  buf->st_mtim = item.mtime;
  buf->st_atim = item.mtime;
  buf->st_ctim = item.mtime;
}

bool is_network_error(int err) {
  return err == -ETIMEDOUT || err == -ECONNREFUSED || err == -ECONNRESET ||
         err == -EHOSTUNREACH || err == -ENETUNREACH || err == -ENETDOWN ||
         err == -EHOSTDOWN || err == -ECONNABORTED || err == -ENOTCONN ||
         err == -EPIPE;
}

std::vector<std::string> parse_ignore_patterns(std::string_view raw) {
  std::vector<std::string> out;
  size_t pos = 0;
  while (pos < raw.size()) {
    size_t comma = raw.find(',', pos);
    if (comma == std::string_view::npos) comma = raw.size();
    std::string_view tok = raw.substr(pos, comma - pos);
    while (!tok.empty() && (tok.front() == ' ' || tok.front() == '\t')) {
      tok.remove_prefix(1);
    }
    while (!tok.empty() && (tok.back() == ' ' || tok.back() == '\t')) {
      tok.remove_suffix(1);
    }
    if (!tok.empty()) out.emplace_back(tok);
    pos = comma + 1;
  }
  return out;
}

std::vector<std::string> split_ws_tokens(std::string_view s) {
  std::vector<std::string> toks;
  size_t i = 0;
  while (i < s.size()) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' ||
                            s[i] == '\n')) {
      i++;
    }
    if (i >= s.size()) break;
    size_t j = i;
    while (j < s.size() && s[j] != ' ' && s[j] != '\t' && s[j] != '\r' &&
           s[j] != '\n') {
      j++;
    }
    toks.emplace_back(s.substr(i, j - i));
    i = j;
  }
  return toks;
}

bool parse_bool_xattr(std::string_view v, bool *out) {
  if (v == "1" || ascii_equals_ignore_case(v, "true") ||
      ascii_equals_ignore_case(v, "yes")) {
    *out = true;
    return true;
  }
  if (v == "0" || ascii_equals_ignore_case(v, "false") ||
      ascii_equals_ignore_case(v, "no")) {
    *out = false;
    return true;
  }
  return false;
}

void fill_stat_from_pending(const UploadJournalEntry &pending,
                            struct stat *buf) {
  if (!buf) return;
  buf->st_mode = kCloudFileMode;
  buf->st_size = static_cast<off_t>(pending.file_size);
  struct timespec mt {
    pending.updated_at, 0
  };
  buf->st_mtim = mt;
  buf->st_atim = mt;
  buf->st_ctim = mt;
}

void report_journal_backlog_metrics(UploadJournal *journal) {
  if (!journal) return;
  auto st = journal->stats();
  uint64_t active = st.pending_count + st.uploading_count;
  if (active > 0 || st.pending_bytes > 0) {
    DECLARE_METRIC_VALUE(cd_journal_pending, Metric::kInternalMetrics, active,
                         st.pending_bytes, 1);
  }
  if (st.conflict_count > 0) {
    DECLARE_METRIC_VALUE(cd_journal_conflicts, Metric::kInternalMetrics,
                         st.conflict_count, 0, 1);
  }
  if (st.failed_count > 0) {
    DECLARE_METRIC_VALUE(cd_journal_failed_backlog, Metric::kInternalMetrics,
                         st.failed_count, 0, 1);
  }
}

int check_onedrive_path_limit(const CloudDriveConfig &cfg,
                              std::string_view norm_path,
                              size_t root_prefix_utf16 = 0) {
  if (cfg.provider != Provider::kOneDrive || cfg.sharepoint_max_path_len == 0) {
    return 0;
  }
  size_t len = root_prefix_utf16 +
               onedrive_effective_path_len(norm_path, cfg.encode_filenames);
  if (len <= cfg.sharepoint_max_path_len) return 0;
  const bool enforce = cfg.strict_sharepoint_path_check || !cfg.site_id.empty();
  if (enforce) {
    LOG_ERROR(
        "onedrive/sharepoint path length ` exceeds SharePoint limit ` for `",
        len, cfg.sharepoint_max_path_len, norm_path);
    return -ENAMETOOLONG;
  }
  LOG_WARN(
      "onedrive path length ` exceeds SharePoint 400-char limit (`) for ` (set strict_sharepoint_path_check=true to reject upfront)",
      len, cfg.sharepoint_max_path_len, norm_path);
  return 0;
}

PhotonTransportOptions build_transport_options(
    const CloudDriveConfig &cfg, const ObjStoreOptions &opts,
    const std::shared_ptr<SharedEndpointResolver> &resolver) {
  PhotonTransportOptions topts;
  if (opts.request_timeout_us > 0) topts.timeout_us = opts.request_timeout_us;
  topts.connection_idle_expiration_us = opts.connection_idle_expiration_us;
  topts.user_agent = opts.user_agent;
  if (topts.user_agent.empty() && cfg.provider == Provider::kOneDrive) {
    topts.user_agent = kOneDriveDefaultUserAgent;
  }
  topts.proxy = opts.proxy;
  topts.verify_peer = cfg.tls_verify;
  topts.ca_file = cfg.ca_file;
  topts.enable_ipv4 = opts.ip_version != ObjIPVersion::kIPv6Only;
  topts.enable_ipv6 = opts.ip_version != ObjIPVersion::kIPv4Only;
  topts.max_send_speed = cfg.bwlimit_up;
  topts.max_recv_speed = cfg.bwlimit_down;
  topts.read_stall_timeout_sec = cfg.read_stall_timeout_sec;
  topts.enable_http3 = cfg.enable_http3;
  if (cfg.http_io_buffer_size > 0) {
    topts.io_buffer_size = static_cast<size_t>(cfg.http_io_buffer_size);
  }
  if (cfg.http_max_host_connections > 0) {
    topts.max_host_connections = cfg.http_max_host_connections;
  }
  if (cfg.http_max_cached_connections > 0) {
    topts.max_cached_connections = cfg.http_max_cached_connections;
  }
  if (cfg.curl_multi_shards > 0) {
    topts.curl_multi_shards = cfg.curl_multi_shards;
  }
  topts.tcp_nodelay = cfg.http_tcp_nodelay;
  topts.sock_rcvbuf = cfg.http_sock_rcvbuf;
  topts.sock_sndbuf = cfg.http_sock_sndbuf;
  const std::string &bind_csv =
      !cfg.bind_ips.empty() ? cfg.bind_ips : opts.bind_ips;
  if (!bind_csv.empty()) {
    topts.bind_ips = parse_bind_ips_csv(bind_csv);
  }
  topts.bulk_use_http1 = cfg.http_bulk_use_http1;
  topts.enable_ktls = cfg.enable_ktls;
  topts.enable_zero_copy = cfg.enable_zero_copy;
  topts.enable_net_zerocopy_tx = cfg.enable_net_zerocopy_tx;
  topts.tls_session_cache = cfg.tls_session_cache;
  topts.happy_eyeballs = cfg.happy_eyeballs;
  topts.http3_early_data = cfg.http3_early_data;
  topts.shared_resolver = resolver;
  return topts;
}

std::unique_ptr<IHttpTransport> create_http_transport(
    const CloudDriveConfig &cfg, const PhotonTransportOptions &topts) {
  if (!cfg.http_transport.empty() && cfg.http_transport != "photon" &&
      cfg.http_transport != "curl") {
    if (auto custom = create_custom_http_transport(cfg.http_transport, topts)) {
      LOG_INFO("CloudDrive using registered custom HTTP transport '`'",
               cfg.http_transport);
      return custom;
    }
    LOG_WARN("custom http_transport='`' requested but factory not registered; falling back to PhotonHttpTransport",
             cfg.http_transport);
  }
  if (cfg.http_transport == "curl" || cfg.enable_http2 || cfg.enable_http3) {
    auto curl_t = new_curl_http_transport(topts, cfg.enable_http2);
    if (curl_t) {
      LOG_INFO(
          "CloudDrive using CurlHttpTransport (profile=`, http2=`, http3=`, "
          "shards=`, max_host_conn=`, io_buf=`, bulk_h1=`, ktls=`, bind_ips=`)",
          cfg.network_profile, cfg.enable_http2 ? 1 : 0,
          cfg.enable_http3 ? 1 : 0, topts.curl_multi_shards,
          topts.max_host_connections, topts.io_buffer_size,
          topts.bulk_use_http1 ? 1 : 0, topts.enable_ktls ? 1 : 0,
          topts.bind_ips.size());
      return curl_t;
    }
    LOG_WARN("http_transport=curl requested but binary was built without libcurl; falling back to PhotonHttpTransport");
  }
  return std::make_unique<PhotonHttpTransport>(topts);
}

std::unique_ptr<CloudDriveStore> create_worker_store(
    CloudDriveShared *raw_shared, const ObjStoreOptions &opts) {
  // Non-owning aliasing shared_ptr: CloudDriveShared::~CloudDriveShared joins
  // all async worker threads before any member is destroyed.
  std::shared_ptr<CloudDriveShared> non_owning(raw_shared,
                                               [](CloudDriveShared *) {});
  PhotonTransportOptions topts = build_transport_options(
      raw_shared->config, opts, raw_shared->shared_resolver);

  auto transport = create_http_transport(raw_shared->config, topts);
  std::unique_ptr<ICloudDriveApi> api;
  if (raw_shared->config.provider == Provider::kGoogleDrive) {
    api = new_google_drive_api(raw_shared->config, raw_shared->tokens,
                               std::move(transport),
                               raw_shared->provider_shared);
  } else if (raw_shared->config.provider == Provider::kBaidu) {
    api = new_baidu_drive_api(raw_shared->config, raw_shared->tokens,
                              std::move(transport), raw_shared->download_urls,
                              raw_shared->provider_shared);
  } else {
    api = new_onedrive_api(raw_shared->config, raw_shared->tokens,
                           std::move(transport), raw_shared->download_urls,
                           raw_shared->provider_shared);
  }
  if (raw_shared->crypt && raw_shared->crypt->valid()) {
    api = new_crypt_cloud_drive_api(std::move(api), raw_shared->crypt);
  }
  return std::make_unique<CloudDriveStore>(std::move(non_owning),
                                           std::move(api), opts);
}

ssize_t read_pending_to_iov(const std::string &dpath, uint64_t expected_size,
                            off_t offset, const struct iovec *iov, int iovcnt) {
  int fd = ::open(dpath.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return errno == ENOENT ? -EAGAIN : -errno;
  DEFER(::close(fd));

  struct stat st {};
  if (::fstat(fd, &st) != 0 ||
      static_cast<uint64_t>(st.st_size) != expected_size) {
    return -EAGAIN;
  }
  if (static_cast<uint64_t>(offset) >= expected_size) return 0;

  uint64_t rem = expected_size - static_cast<uint64_t>(offset);
  uint64_t pos = static_cast<uint64_t>(offset);
  ssize_t total = 0;
  for (int i = 0; i < iovcnt && rem > 0; i++) {
    char *dst = static_cast<char *>(iov[i].iov_base);
    size_t want = std::min<uint64_t>(iov[i].iov_len, rem);
    size_t done = 0;
    while (done < want) {
      ssize_t n = ::pread(fd, dst + done, want - done,
                          static_cast<off_t>(pos + done));
      if (n < 0 && errno == EINTR) continue;
      if (n < 0) return -errno;
      if (n == 0) break;
      done += static_cast<size_t>(n);
    }
    pos += done;
    rem -= done;
    total += static_cast<ssize_t>(done);
    if (done < want) break;
  }
  return total;
}

ssize_t read_pending_to_fd(const std::string &dpath, uint64_t expected_size,
                           int dst_fd, off_t fd_offset, off_t obj_offset,
                           size_t count) {
  int fd = ::open(dpath.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return errno == ENOENT ? -EAGAIN : -errno;
  DEFER(::close(fd));

  struct stat st {};
  if (::fstat(fd, &st) != 0 ||
      static_cast<uint64_t>(st.st_size) != expected_size) {
    return -EAGAIN;
  }
  if (static_cast<uint64_t>(obj_offset) >= expected_size) return 0;

  uint64_t want =
      std::min<uint64_t>(count, expected_size - static_cast<uint64_t>(obj_offset));
  uint64_t done = 0;
#ifdef __linux__
  {
    off_t in_off = obj_offset;
    off_t out_off = fd_offset;
    while (done < want) {
      ssize_t n = ::copy_file_range(fd, &in_off, dst_fd, &out_off,
                                    want - done, 0);
      if (n < 0) {
        if (errno == EINTR) continue;
        if (errno == EXDEV || errno == ENOSYS || errno == EINVAL ||
            errno == EOPNOTSUPP) {
          break;
        }
        return -errno;
      }
      if (n == 0) break;
      done += static_cast<uint64_t>(n);
    }
  }
#endif
  if (done < want) {
    std::vector<char> buf(std::min<size_t>(want - done, 256 * 1024));
    while (done < want) {
      size_t step = std::min<uint64_t>(buf.size(), want - done);
      ssize_t n = ::pread(fd, buf.data(), step,
                          static_cast<off_t>(obj_offset + done));
      if (n < 0 && errno == EINTR) continue;
      if (n < 0) return -errno;
      if (n == 0) break;
      size_t written = 0;
      while (written < static_cast<size_t>(n)) {
        ssize_t w = ::pwrite(dst_fd, buf.data() + written,
                             static_cast<size_t>(n) - written,
                             static_cast<off_t>(fd_offset + done + written));
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return w < 0 ? -errno : -EIO;
        written += static_cast<size_t>(w);
      }
      done += static_cast<uint64_t>(n);
    }
  }
  return static_cast<ssize_t>(done);
}

}  // namespace

CloudDriveShared::~CloudDriveShared() {
  shutting_down.store(true, std::memory_order_release);
  if (metrics_provider_id != 0) {
    Metric::unregister_extra_metrics_provider(metrics_provider_id);
    metrics_provider_id = 0;
  }
  stop_socketio();
  if (shm_ring_server) {
    shm_ring_server->stop();
    shm_ring_server.reset();
  }
  if (peer_cache) {
    peer_cache->stop();
    peer_cache.reset();
  }
  if (admin_server) {
    admin_server->stop();
    admin_server.reset();
  }
  stop_warmup_worker();
  stop_async_workers(0);
}

void CloudDriveShared::stop_warmup_worker() {
  std::thread to_join;
  {
    std::lock_guard<std::mutex> lk(warmup.mu);
    if (warmup.cancel) {
      warmup.cancel->cancel();
      warmup.cancelled = true;
    }
    if (warmup.worker.joinable()) {
      to_join = std::move(warmup.worker);
    }
  }
  if (to_join.joinable()) {
    to_join.join();
  }
}

void CloudDriveShared::record_op_timing(const char *op, std::string_view path,
                                        uint64_t total_us, uint64_t meta_us,
                                        uint64_t cache_us, uint64_t net_us,
                                        ssize_t res) {
  size_t b = 5;
  if (total_us < 10000ULL) {
    b = 0;
  } else if (total_us < 50000ULL) {
    b = 1;
  } else if (total_us < 200000ULL) {
    b = 2;
  } else if (total_us < 1000000ULL) {
    b = 3;
  } else if (total_us < 5000000ULL) {
    b = 4;
  }
  op_latency_buckets[b].fetch_add(1, std::memory_order_relaxed);
  if (config.slow_op_threshold_ms > 0 &&
      total_us >= config.slow_op_threshold_ms * 1000ULL) {
    slow_ops_total.fetch_add(1, std::memory_order_relaxed);
    LOG_WARN("slow_op breakdown: op=` path=` total_ms=` meta_ms=` cache_ms=` net_ms=` rc=`",
             op, path, total_us / 1000ULL, meta_us / 1000ULL,
             cache_us / 1000ULL, net_us / 1000ULL, res);
  }
}

void CloudDriveShared::record_pending_invalidation(const std::string &path) {
  std::lock_guard<std::mutex> lk(pending_inval_mu);
  if (path.empty() || path == "/") {
    pending_inval_all = true;
    pending_inval_paths.clear();
  } else if (!pending_inval_all) {
    if (pending_inval_paths.size() < 4096) {
      pending_inval_paths.push_back(path);
    } else {
      pending_inval_all = true;
      pending_inval_paths.clear();
    }
  }
}

bool CloudDriveShared::drain_pending_invalidations(
    std::vector<std::string> *paths) {
  check_sighup_forget();
  std::lock_guard<std::mutex> lk(pending_inval_mu);
  if (!pending_inval_all && pending_inval_paths.empty()) return false;
  if (paths) {
    if (pending_inval_all) {
      paths->push_back("/");
    } else {
      paths->insert(paths->end(), pending_inval_paths.begin(),
                    pending_inval_paths.end());
    }
  }
  pending_inval_all = false;
  pending_inval_paths.clear();
  return true;
}

void CloudDriveShared::start_socketio_if_needed() {
  if (!config.use_socketio_changes ||
      config.provider != Provider::kOneDrive || config.shared_with_me ||
      config.region == "cn" ||
      shutting_down.load(std::memory_order_acquire)) {
    return;
  }
  std::lock_guard<std::mutex> lk(socketio_mu);
  if (socketio_client || socketio_stopping) return;
  std::string worker_proxy;
  {
    std::lock_guard<std::mutex> alk(async_mu);
    if (has_async_worker_opts) worker_proxy = async_worker_opts.proxy;
  }
  SocketIoOptions sopts;
  sopts.tls_verify = config.tls_verify;
  sopts.ca_file = config.ca_file;
  sopts.proxy = std::move(worker_proxy);
  sopts.on_auth_rejected = [this]() {
    if (provider_shared) {
      std::lock_guard<std::mutex> plk(provider_shared->od_mu);
      provider_shared->od_socketio_url.clear();
      provider_shared->od_socketio_expire_us = 0;
    }
  };
  auto client = std::make_unique<SocketIoPushClient>(
      [this]() -> std::string {
        if (shutting_down.load(std::memory_order_acquire)) return {};
        std::string url;
        run_admin_store_op([&](CloudDriveStore *store) {
          if (shutting_down.load(std::memory_order_acquire)) return -ECANCELED;
          url = store->api()->fetch_push_notification_url();
          return 0;
        });
        return url;
      },
      [this](std::string_view /*payload*/) {
        force_poll_requested.store(true, std::memory_order_release);
      },
      std::move(sopts));
  if (client->start() == 0) {
    socketio_client = std::move(client);
    if (provider_shared) {
      provider_shared->od_socketio_managed_by_client.store(
          true, std::memory_order_release);
    }
  }
}

void CloudDriveShared::stop_socketio() {
  std::unique_ptr<SocketIoPushClient> cli;
  {
    std::lock_guard<std::mutex> lk(socketio_mu);
    socketio_stopping = true;
    cli = std::move(socketio_client);
  }
  if (cli) cli->stop();
}

void CloudDriveShared::set_async_worker_opts(const ObjStoreOptions &opts) {
  std::lock_guard<std::mutex> lk(async_mu);
  if (!has_async_worker_opts) {
    async_worker_opts = opts;
    async_worker_opts.cloud_drive_shared.reset();  // avoid self-ref cycle!
    has_async_worker_opts = true;
  }
}

void CloudDriveShared::start_async_workers_if_needed() {
  std::lock_guard<std::mutex> lk(async_mu);
  if (async_started || async_stopping || !config.async_writeback || !journal ||
      !has_async_worker_opts) {
    return;
  }
  async_started = true;
  uint64_t n = std::clamp<uint64_t>(config.async_writeback_concurrency, 1, 16);
  ObjStoreOptions worker_opts = async_worker_opts;
  for (uint64_t i = 0; i < n; i++) {
    uint64_t worker_idx = i;
    async_workers.emplace_back([this, worker_opts, n, worker_idx]() {
      NumaAffinityScheduler::instance().pin_current_thread(
          worker_idx, "async_writeback");
      INIT_PHOTON();
      auto store = create_worker_store(this, worker_opts);
      while (true) {
        UploadJournalEntry entry;
        {
          std::unique_lock<std::mutex> ulock(async_mu);
          while (!async_stopping &&
                 !journal->claim_one_due_entry_fair(&entry, n)) {
            async_cv.wait_for(ulock, std::chrono::milliseconds(500));
          }
          if (entry.entry_id.empty() && async_stopping) break;
        }
        if (!entry.entry_id.empty()) {
          OssFileSystem::ScopedBackgroundIo bg_scope;
          store->process_claimed_journal_entry(entry, nullptr);
          async_cv.notify_all();
          async_done_cv.notify_all();
        }
      }
    });
  }
  LOG_INFO("started ` cloud drive async writeback workers", n);
}

void CloudDriveShared::notify_async_workers() {
  async_cv.notify_all();
}

void CloudDriveShared::notify_async_done() {
  async_done_cv.notify_all();
}

void CloudDriveShared::stop_async_workers(uint64_t flush_timeout_sec) {
  std::vector<std::thread> to_join;
  {
    std::unique_lock<std::mutex> lk(async_mu);
    if (!async_started) {
      async_stopping = true;
      return;
    }
    if (flush_timeout_sec > 0 && journal) {
      journal->promote_all_delayed_entries();
      auto deadline = std::chrono::steady_clock::now() +
                      std::chrono::seconds(flush_timeout_sec);
      async_cv.notify_all();
      while (journal->active_count() > 0 &&
             std::chrono::steady_clock::now() < deadline) {
        async_cv.notify_all();
        async_done_cv.wait_for(lk, std::chrono::milliseconds(100));
      }
      size_t rem = journal->active_count();
      if (rem > 0) {
        LOG_WARN("async writeback unmount drain timed out after `s with ` entries still persisted in UploadJournal",
                 flush_timeout_sec, rem);
      }
    }
    async_stopping = true;
    async_cv.notify_all();
    to_join.swap(async_workers);
    async_started = false;
  }
  for (auto &th : to_join) {
    if (th.joinable()) th.join();
  }
}

void CloudDriveShared::save_meta_cache_if_dirty(bool force) {
  if (!config.persist_meta_cache || meta_cache_path.empty() || !id_cache) {
    return;
  }
  std::string tok;
  {
    std::lock_guard<std::mutex> lk(change_mu);
    tok = change_token;
  }
  uint64_t ver = id_cache->mutation_version();
  std::lock_guard<std::mutex> slk(meta_save_mu);
  if (!force && ver == last_saved_cache_version &&
      tok == last_saved_change_token) {
    return;
  }
  if (id_cache->save_snapshot(meta_cache_path, config.provider,
                              meta_cache_scope, tok) == 0) {
    last_saved_cache_version = ver;
    last_saved_change_token = std::move(tok);
  }
}

void CloudDriveShared::forget_all_caches() {
  if (id_cache) id_cache->clear_keeping_root();
  if (download_urls) download_urls->clear();
  {
    std::lock_guard<std::mutex> lk(ra_mu);
    sf_last_dir.clear();
    sf_last_name.clear();
    sf_streak = 0;
    sf_next_trigger_name.clear();
    baidu_dlink_last_dir.clear();
    baidu_dlink_last_name.clear();
    baidu_dlink_prefetch_dirs.clear();
  }
  record_pending_invalidation("/");
  LOG_INFO("cloud drive forgot all cached metadata and download URLs");
}

void CloudDriveShared::check_sighup_forget() {
  uint64_t cur = clouddrive_cache_forget_epoch();
  uint64_t seen = last_sighup_epoch.load(std::memory_order_acquire);
  if (cur != seen &&
      last_sighup_epoch.compare_exchange_strong(seen, cur,
                                                std::memory_order_acq_rel)) {
    LOG_INFO("cloud drive received SIGHUP cache-forget signal (epoch=`)", cur);
    forget_all_caches();
  }
}

bool CloudDriveShared::is_ignored_path(std::string_view norm_path) const {
  if (parsed_ignore_patterns.empty() || norm_path.empty() || norm_path == "/") {
    return false;
  }
  std::string full(norm_path);
  for (const auto &pat : parsed_ignore_patterns) {
    if (pat.find('/') != std::string::npos) {
      if (::fnmatch(pat.c_str(), full.c_str(), 0) == 0) return true;
      if (full.size() > 1 &&
          ::fnmatch(pat.c_str(), full.c_str() + 1, 0) == 0) {
        return true;
      }
    }
  }
  size_t pos = 1;
  while (pos < norm_path.size()) {
    size_t slash = norm_path.find('/', pos);
    if (slash == std::string_view::npos) slash = norm_path.size();
    std::string seg(norm_path.substr(pos, slash - pos));
    for (const auto &pat : parsed_ignore_patterns) {
      if (pat.find('/') == std::string::npos &&
          ::fnmatch(pat.c_str(), seg.c_str(), 0) == 0) {
        return true;
      }
    }
    pos = slash + 1;
  }
  return false;
}

int CloudDriveShared::run_admin_store_op(
    const std::function<int(CloudDriveStore *)> &fn) {
  if (!fn) return -EINVAL;
  std::function<std::unique_ptr<CloudDriveStore>()> factory;
  {
    std::lock_guard<std::mutex> lk(admin_rpc_mu);
    factory = admin_store_factory;
  }
  if (factory) {
    auto store = factory();
    if (!store) return -EIO;
    return fn(store.get());
  }
  ObjStoreOptions worker_opts;
  bool have_opts = false;
  {
    std::lock_guard<std::mutex> lk(async_mu);
    if (has_async_worker_opts) {
      worker_opts = async_worker_opts;
      have_opts = true;
    }
  }
  if (!have_opts) return -ENOTSUP;
  if (photon::CURRENT != nullptr) {
    auto store = create_worker_store(this, worker_opts);
    if (!store) return -EIO;
    return fn(store.get());
  }
  int rc = -EIO;
  std::thread t([this, worker_opts, &fn, &rc]() {
    INIT_PHOTON();
    auto store = create_worker_store(this, worker_opts);
    if (store) rc = fn(store.get());
  });
  t.join();
  return rc;
}

std::string CloudDriveShared::handle_admin_command(std::string_view cmd_line) {
  auto trim_ws = [](std::string_view s) -> std::string_view {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' ||
                          s.front() == '\r' || s.front() == '\n')) {
      s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' ||
                          s.back() == '\r' || s.back() == '\n')) {
      s.remove_suffix(1);
    }
    return s;
  };
  auto unquote_arg = [](std::string_view s) -> std::string {
    if (s.size() >= 2 &&
        ((s.front() == '"' && s.back() == '"') ||
         (s.front() == '\'' && s.back() == '\''))) {
      char q = s.front();
      s = s.substr(1, s.size() - 2);
      if (q == '"') {
        std::string out;
        out.reserve(s.size());
        for (size_t i = 0; i < s.size(); i++) {
          if (s[i] == '\\' && i + 1 < s.size()) {
            out.push_back(s[++i]);
          } else {
            out.push_back(s[i]);
          }
        }
        return out;
      }
      return std::string(s);
    }
    return std::string(s);
  };
  auto split_path_and_last_arg =
      [&](std::string_view rest, std::string *arg1, std::string *arg2) -> bool {
    rest = trim_ws(rest);
    if (rest.empty()) return false;
    if (rest.front() == '"' || rest.front() == '\'') {
      char q = rest.front();
      size_t end_q = std::string_view::npos;
      for (size_t i = 1; i < rest.size(); i++) {
        if (q == '"' && rest[i] == '\\' && i + 1 < rest.size()) {
          i++;
          continue;
        }
        if (rest[i] == q) {
          end_q = i;
          break;
        }
      }
      if (end_q == std::string_view::npos) return false;
      *arg1 = unquote_arg(rest.substr(0, end_q + 1));
      std::string_view tail = trim_ws(rest.substr(end_q + 1));
      if (tail.empty()) return false;
      *arg2 = unquote_arg(tail);
      return !arg1->empty() && !arg2->empty();
    }
    size_t sp = rest.find_last_of(" \t");
    if (sp == std::string_view::npos) return false;
    std::string_view p1 = trim_ws(rest.substr(0, sp));
    std::string_view p2 = trim_ws(rest.substr(sp + 1));
    if (p1.empty() || p2.empty()) return false;
    *arg1 = unquote_arg(p1);
    *arg2 = unquote_arg(p2);
    return !arg1->empty() && !arg2->empty();
  };

  auto split_args_quoted = [&](std::string_view s) -> std::vector<std::string> {
    std::vector<std::string> out;
    size_t i = 0;
    while (i < s.size()) {
      while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
      if (i >= s.size()) break;
      if (s[i] == '"' || s[i] == '\'') {
        char q = s[i++];
        std::string tok;
        while (i < s.size() && s[i] != q) {
          if (q == '"' && s[i] == '\\' && i + 1 < s.size()) {
            tok.push_back(s[++i]);
            i++;
            continue;
          }
          tok.push_back(s[i++]);
        }
        if (i < s.size() && s[i] == q) i++;
        out.push_back(std::move(tok));
      } else {
        size_t start = i;
        while (i < s.size() && s[i] != ' ' && s[i] != '\t') i++;
        out.emplace_back(s.substr(start, i - start));
      }
    }
    return out;
  };

  std::string_view trimmed = trim_ws(cmd_line);
  if (trimmed.empty()) return "ERROR empty command\n";
  size_t first_sp = trimmed.find_first_of(" \t");
  std::string cmd(first_sp == std::string_view::npos
                      ? trimmed
                      : trimmed.substr(0, first_sp));
  std::string_view rest =
      first_sp == std::string_view::npos
          ? std::string_view()
          : trim_ws(trimmed.substr(first_sp + 1));
  auto toks = split_ws_tokens(trimmed);
  if (toks.empty()) return "ERROR empty command\n";

  if (cmd == "help") {
    return "OK commands: cd-status, cd-forget [path], cd-refresh [path], "
           "cd-poll-now, cd-queue, cd-resolve-conflict <entry_id> "
           "<discard|retry>, cd-read-cache-purge, cd-versions <path>, "
           "cd-restore-version <path> <version_id>, cd-delete-version <path> "
           "<version_id>, cd-keep-version <path> <version_id> <true|false>, "
           "cd-modify-label <path> <label_id> [remove], cd-update-perm <path> "
           "<perm_id> <role> [expiration_iso], cd-checkout <path>, "
           "cd-checkin <path> [comment], cd-rapid-upload <path> <md5> "
           "<slice_md5> <size>, cd-cloud-dl <add|list|cancel> [arg1] [arg2], "
           "cd-search <query>, cd-thumbnails <path>, cd-export-pdf <path> "
           "[out_file], cd-transfer-share <share_id> <from_uk> <randsk|-> "
           "<fs_ids_csv> <dst_dir>, cd-streaming-url <path> [transcode_type], "
           "cd-category-list <1-7|video|audio|image|doc|app|other|bt> [limit], "
           "cd-shared-drives, cd-empty-trash, cd-untrash <item_id>, "
           "cd-warmup <path|status|cancel> [max_mb]\n";
  }

  if (cmd == "cd-status") {
    std::string out = "{";
    out += "\"provider\":\"" + std::string(provider_name(config.provider)) +
           "\",";
    out += "\"offline_mode\":" +
           std::string(offline_mode.load(std::memory_order_acquire) ? "true"
                                                                    : "false") +
           ",";
    out += "\"cache_entries\":" +
           std::to_string(id_cache ? id_cache->size() : 0) + ",";
    out += "\"download_url_entries\":" +
           std::to_string(download_urls ? download_urls->size() : 0) + ",";
    if (read_cache) {
      const uint64_t rc_hits = read_cache->hits();
      const uint64_t rc_misses = read_cache->misses();
      const uint64_t rc_total = rc_hits + rc_misses;
      char hr_buf[32];
      const double hit_ratio =
          (rc_total > 0)
              ? (static_cast<double>(rc_hits) / static_cast<double>(rc_total))
              : 0.0;
      std::snprintf(hr_buf, sizeof(hr_buf), "%.4f", hit_ratio);
      out += "\"read_cache_bytes\":" +
             std::to_string(read_cache->total_present_bytes()) + ",";
      out += "\"read_cache_entries\":" +
             std::to_string(read_cache->entry_count()) + ",";
      out += "\"read_cache_hits\":" + std::to_string(rc_hits) + ",";
      out += "\"read_cache_misses\":" + std::to_string(rc_misses) + ",";
      out += "\"userspace_cache_hit_ratio\":" + std::string(hr_buf) + ",";
      if (!read_cache->account_scope().empty()) {
        out += "\"read_cache_account_scope\":\"" +
               read_cache->account_scope() + "\",";
      }
    }
    if (journal) {
      auto st = journal->stats();
      out += "\"journal_pending\":" + std::to_string(st.pending_count) + ",";
      out +=
          "\"journal_uploading\":" + std::to_string(st.uploading_count) + ",";
      out += "\"journal_pending_bytes\":" + std::to_string(st.pending_bytes) +
             ",";
      out += "\"journal_staged_bytes\":" + std::to_string(st.staged_bytes) +
             ",";
      out += "\"journal_uploading_bytes\":" +
             std::to_string(st.uploading_bytes) + ",";
      out += "\"journal_confirmed_uploads\":" +
             std::to_string(st.confirmed_count) + ",";
      out += "\"journal_confirmed_bytes\":" +
             std::to_string(st.confirmed_bytes) + ",";
      out += "\"journal_retries\":" + std::to_string(st.retry_count) + ",";
      out += "\"journal_conflicts\":" + std::to_string(st.conflict_count) + ",";
      out += "\"journal_failed\":" + std::to_string(st.failed_count) + ",";
    }
    if (bw_limiter) {
      out += "\"bwlimit_up\":" + std::to_string(bw_limiter->up_bps()) + ",";
      out += "\"bwlimit_down\":" + std::to_string(bw_limiter->down_bps()) + ",";
      out += "\"bw_total_up\":" +
             std::to_string(bw_limiter->total_up_bytes()) + ",";
      out += "\"bw_total_down\":" +
             std::to_string(bw_limiter->total_down_bytes()) + ",";
    }
    bool has_tok = false;
    {
      std::lock_guard<std::mutex> lk(change_mu);
      has_tok = !change_token.empty();
    }
    out += "\"has_change_token\":" + std::string(has_tok ? "true" : "false") +
           ",";
    out += "\"poll_requested\":" +
           std::string(force_poll_requested.load(std::memory_order_acquire)
                           ? "true"
                           : "false") +
           ",";
    bool sio_conn = false;
    uint64_t sio_notifs = 0;
    {
      std::lock_guard<std::mutex> lk(socketio_mu);
      if (socketio_client) {
        sio_conn = socketio_client->connected();
        sio_notifs = socketio_client->notifications_received();
      }
    }
    out += "\"socketio_connected\":" +
           std::string(sio_conn ? "true" : "false") + ",";
    out += "\"socketio_notifications\":" + std::to_string(sio_notifs) + ",";
    const uint64_t app_rd_b = app_read_bytes.load(std::memory_order_relaxed);
    const uint64_t app_rd_n = app_read_requests.load(std::memory_order_relaxed);
    const uint64_t http_dl_b = pacer ? pacer->http_download_bytes() : 0;
    const uint64_t http_dl_n = pacer ? pacer->http_download_requests() : 0;
    const uint64_t http_meta_n = pacer ? pacer->http_meta_requests() : 0;
    const uint64_t http_redirs = pacer ? pacer->http_redirects() : 0;
    const uint64_t rl_wait_ms = pacer ? (pacer->rate_limit_wait_us() / 1000ULL) : 0;
    const uint64_t rl_retries = pacer ? pacer->rate_limit_retries() : 0;
    char amp_buf[32];
    const double read_amp =
        (app_rd_b > 0)
            ? (static_cast<double>(http_dl_b) / static_cast<double>(app_rd_b))
            : 0.0;
    std::snprintf(amp_buf, sizeof(amp_buf), "%.3f", read_amp);
    out += "\"app_read_bytes\":" + std::to_string(app_rd_b) + ",";
    out += "\"app_read_requests\":" + std::to_string(app_rd_n) + ",";
    out += "\"http_download_bytes\":" + std::to_string(http_dl_b) + ",";
    out += "\"http_download_requests\":" + std::to_string(http_dl_n) + ",";
    out += "\"http_meta_requests\":" + std::to_string(http_meta_n) + ",";
    out += "\"http_redirects\":" + std::to_string(http_redirs) + ",";
    out += "\"read_amplification\":" + std::string(amp_buf) + ",";
    out += "\"read_amplification_scope\":\"userspace_fuse_only\",";
    out += "\"rate_limit_wait_ms\":" + std::to_string(rl_wait_ms) + ",";
    out += "\"rate_limit_retries\":" + std::to_string(rl_retries) + ",";
    out += "\"range_size_drifts\":" +
           std::to_string(pacer ? pacer->range_size_drifts() : 0) + ",";
    out += "\"dlink_meta_ms\":" +
           std::to_string(pacer ? (pacer->dlink_meta_us() / 1000ULL) : 0) + ",";
    out += "\"dlink_redirect_ms\":" +
           std::to_string(pacer ? (pacer->dlink_redirect_us() / 1000ULL) : 0) +
           ",";
    out += "\"http_transfer_ms\":" +
           std::to_string(pacer ? (pacer->http_transfer_us() / 1000ULL) : 0) +
           ",";
    out += "\"err_rate_limit_403\":" +
           std::to_string(pacer ? pacer->err_rate_limit_403() : 0) + ",";
    out += "\"err_download_quota_403\":" +
           std::to_string(pacer ? pacer->err_download_quota_403() : 0) + ",";
    out += "\"err_auth_perm_403\":" +
           std::to_string(pacer ? pacer->err_auth_perm_403() : 0) + ",";
    out += "\"err_native_export\":" +
           std::to_string(pacer ? pacer->err_native_export() : 0) + ",";
    out += "\"err_http_429\":" +
           std::to_string(pacer ? pacer->err_http_429() : 0) + ",";
    out += "\"err_http_5xx\":" +
           std::to_string(pacer ? pacer->err_http_5xx() : 0) + ",";
    {
      std::lock_guard<std::mutex> wlk(warmup.mu);
      out += "\"warmup_running\":" +
             std::string(warmup.running ? "true" : "false") + ",";
      out += "\"warmup_bytes_warmed\":" +
             std::to_string(warmup.bytes_warmed) + ",";
    }
    out += "\"dlink_hits\":" +
           std::to_string(download_urls ? download_urls->hits() : 0) + ",";
    out += "\"dlink_misses\":" +
           std::to_string(download_urls ? download_urls->misses() : 0) + ",";
    out += "\"dlink_refreshes\":" +
           std::to_string(download_urls ? download_urls->refreshes() : 0) + ",";
    out += "\"dlink_invalidations\":" +
           std::to_string(download_urls ? download_urls->invalidations() : 0) +
           ",";
    out += "\"download_verify_pass\":" +
           std::to_string(download_verify_pass.load(std::memory_order_relaxed)) +
           ",";
    out += "\"download_verify_fail\":" +
           std::to_string(download_verify_fail.load(std::memory_order_relaxed)) +
           ",";
    out += "\"download_verify_skipped\":" +
           std::to_string(
               download_verify_skipped.load(std::memory_order_relaxed));
    const auto ft = get_fuse_telemetry_snapshot();
    const bool pt_bypass_active =
        ft.valid && (ft.pt_active_handles > 0 || ft.pt_attach_hits > 0 ||
                     ft.pt_attach_reuses > 0);
    out += ",\"fuse_pt_bypass_active\":" +
           std::string(pt_bypass_active ? "true" : "false");
    if (ft.valid) {
      const uint64_t total_fops = ft.uring_ops + ft.dev_fuse_ops;
      char ur_buf[32];
      const double uring_ratio =
          (total_fops > 0) ? (static_cast<double>(ft.uring_ops) /
                              static_cast<double>(total_fops))
                           : 0.0;
      std::snprintf(ur_buf, sizeof(ur_buf), "%.4f", uring_ratio);
      out += ",\"fuse_uring_negotiated\":" +
             std::string(ft.uring_negotiated ? "true" : "false");
      out += ",\"fuse_uring_bufpool_negotiated\":" +
             std::string(ft.uring_bufpool_negotiated ? "true" : "false");
      out += ",\"fuse_uring_kmbuf_negotiated\":" +
             std::string(ft.uring_kmbuf_negotiated ? "true" : "false");
      out += ",\"fuse_uring_ops\":" + std::to_string(ft.uring_ops);
      out += ",\"fuse_dev_fuse_ops\":" + std::to_string(ft.dev_fuse_ops);
      out += ",\"fuse_uring_ratio\":" + std::string(ur_buf);
      out += ",\"fuse_uring_async_offloaded\":" +
             std::to_string(ft.uring_async_offloaded);
      out += ",\"fuse_uring_async_inline_fallbacks\":" +
             std::to_string(ft.uring_async_inline_fallbacks);
      out += ",\"fuse_uring_async_workers\":" +
             std::to_string(ft.uring_async_workers);
      out += ",\"fuse_pt_attach_hits\":" + std::to_string(ft.pt_attach_hits);
      out += ",\"fuse_pt_attach_reuses\":" +
             std::to_string(ft.pt_attach_reuses);
      out += ",\"fuse_pt_attach_misses\":" +
             std::to_string(ft.pt_attach_misses);
      out += ",\"fuse_pt_active_backing_ids\":" +
             std::to_string(ft.pt_active_backing_ids);
      out += ",\"fuse_pt_pooled_backing_ids\":" +
             std::to_string(ft.pt_pooled_backing_ids);
      out += ",\"fuse_pt_pool_reuses\":" + std::to_string(ft.pt_pool_reuses);
      out += ",\"fuse_pt_pool_evictions\":" +
             std::to_string(ft.pt_pool_evictions);
      out += ",\"fuse_pt_active_handles\":" +
             std::to_string(ft.pt_active_handles);
      out += ",\"fuse_pt_peak_backing_ids\":" +
             std::to_string(ft.pt_peak_active_backing_ids);
      out += ",\"fuse_pt_peak_handles\":" +
             std::to_string(ft.pt_peak_active_handles);
      out += ",\"fuse_notify_store_injected_ops\":" +
             std::to_string(ft.notify_store_injected_ops);
      out += ",\"fuse_notify_store_injected_bytes\":" +
             std::to_string(ft.notify_store_injected_bytes);
      out += ",\"fuse_notify_store_reused_ops\":" +
             std::to_string(ft.notify_store_reused_ops);
      out += ",\"fuse_notify_store_unused_fast_closes\":" +
             std::to_string(ft.notify_store_unused_fast_closes);
      out += ",\"fuse_notify_store_skipped_backoff\":" +
             std::to_string(ft.notify_store_skipped_backoff);
      out += ",\"fuse_notify_store_failed_ops\":" +
             std::to_string(ft.notify_store_failed_ops);
    }
    out += "}\n";
    return out;
  }

  if (cmd == "cd-forget") {
    std::string arg_path = unquote_arg(rest);
    if (arg_path.empty() || arg_path == "/" || arg_path == "*") {
      forget_all_caches();
      return "OK forgot all cached metadata and download URLs\n";
    }
    std::string norm = normalize_path(arg_path);
    if (config.normalize_unicode_nfc) norm = normalize_utf8_nfc_basic(norm);
    if (id_cache) id_cache->erase_subtree(norm);
    if (download_urls) download_urls->clear();
    record_pending_invalidation(norm);
    return "OK forgot " + norm + "\n";
  }

  if (cmd == "cd-refresh") {
    bool is_async = false;
    std::string_view arg_sv = rest;
    // Support trailing "async=true" or "--async" flag while preserving spaces in path.
    size_t last_sp = arg_sv.rfind(' ');
    if (last_sp != std::string_view::npos) {
      std::string_view tail = trim_ws(arg_sv.substr(last_sp + 1));
      if (tail == "async=true" || tail == "--async") {
        is_async = true;
        arg_sv = trim_ws(arg_sv.substr(0, last_sp));
      }
    } else if (arg_sv == "async=true" || arg_sv == "--async") {
      is_async = true;
      arg_sv = {};
    }
    std::string arg_path = unquote_arg(arg_sv);
    std::string norm = "/";
    if (arg_path.empty() || arg_path == "/" || arg_path == "*") {
      forget_all_caches();
      force_poll_requested.store(true, std::memory_order_release);
    } else {
      norm = normalize_path(arg_path);
      if (config.normalize_unicode_nfc) norm = normalize_utf8_nfc_basic(norm);
      if (id_cache) id_cache->erase_subtree(norm);
      if (download_urls) download_urls->clear();
      record_pending_invalidation(norm);
      force_poll_requested.store(true, std::memory_order_release);
    }
    if (is_async) {
      // Spawn bounded detached/best-effort refresh when requested asynchronously.
      std::string target = norm;
      bool can_run = false;
      {
        std::lock_guard<std::mutex> lk(admin_rpc_mu);
        can_run = static_cast<bool>(admin_store_factory);
      }
      if (!can_run) {
        std::lock_guard<std::mutex> lk(async_mu);
        can_run = has_async_worker_opts;
      }
      if (can_run && !shutting_down.load(std::memory_order_acquire)) {
        // Run synchronous in worker via run_admin_store_op if requested, or
        // let caller get immediate acknowledgment while scheduling warm-up.
        int r = run_admin_store_op([&](CloudDriveStore *store) {
          return store->refresh_dir_recursive(target, 256);
        });
        if (r >= 0) {
          return "OK refreshed " + norm + " (dirs=" + std::to_string(r) + ")\n";
        }
      }
      return "OK refresh scheduled for " + norm + "\n";
    }
    // Attempt immediate recursive warm-up when a store factory/worker is ready;
    // fall back to scheduled poll otherwise.
    bool has_worker = false;
    {
      std::lock_guard<std::mutex> lk(admin_rpc_mu);
      has_worker = static_cast<bool>(admin_store_factory);
    }
    if (!has_worker) {
      std::lock_guard<std::mutex> lk(async_mu);
      has_worker = has_async_worker_opts;
    }
    if (has_worker && !shutting_down.load(std::memory_order_acquire)) {
      int dirs = run_admin_store_op([&](CloudDriveStore *store) {
        return store->refresh_dir_recursive(norm, 256);
      });
      if (dirs >= 0) {
        return "OK refreshed " + norm + " (dirs=" + std::to_string(dirs) + ")\n";
      }
    }
    return "OK refresh scheduled for " + norm + "\n";
  }

  if (cmd == "cd-poll-now") {
    force_poll_requested.store(true, std::memory_order_release);
    return "OK poll scheduled\n";
  }

  if (cmd == "cd-queue") {
    if (!journal) return "{\"enabled\":false,\"entries\":[]}\n";
    auto entries = journal->list_entries();
    auto st = journal->stats();
    std::string out = "{\"enabled\":true,\"pending\":" +
                      std::to_string(st.pending_count) + ",\"uploading\":" +
                      std::to_string(st.uploading_count) +
                      ",\"staged_bytes\":" + std::to_string(st.staged_bytes) +
                      ",\"uploading_bytes\":" +
                      std::to_string(st.uploading_bytes) +
                      ",\"confirmed_uploads\":" +
                      std::to_string(st.confirmed_count) +
                      ",\"confirmed_bytes\":" +
                      std::to_string(st.confirmed_bytes) + ",\"retries\":" +
                      std::to_string(st.retry_count) + ",\"conflicts\":" +
                      std::to_string(st.conflict_count) + ",\"failed\":" +
                      std::to_string(st.failed_count) + ",\"entries\":[";
    for (size_t i = 0; i < entries.size(); i++) {
      if (i > 0) out += ',';
      const auto &e = entries[i];
      out += "{\"entry_id\":\"" + json_escape(e.entry_id) + "\",\"path\":\"" +
             json_escape(e.path) + "\",\"state\":\"" +
             std::string(journal_state_name(e.state)) + "\",\"file_size\":" +
             std::to_string(e.file_size) + ",\"attempts\":" +
             std::to_string(e.attempts) + ",\"last_error\":" +
             std::to_string(e.last_error) + "}";
    }
    out += "]}\n";
    return out;
  }

  if (cmd == "cd-resolve-conflict") {
    if (toks.size() < 3) {
      return "ERROR usage: cd-resolve-conflict <entry_id> <discard|retry>\n";
    }
    if (!journal) return "ERROR journal disabled\n";
    bool retry = false;
    if (toks[2] == "retry") {
      retry = true;
    } else if (toks[2] == "discard") {
      retry = false;
    } else {
      return "ERROR action must be discard or retry\n";
    }
    int r = journal->resolve_conflict(toks[1], retry);
    if (r < 0) return "ERROR " + std::to_string(r) + "\n";
    if (retry) {
      start_async_workers_if_needed();
      notify_async_workers();
    }
    return "OK resolved " + toks[1] + " (" + toks[2] + ")\n";
  }

  if (cmd == "cd-read-cache-purge") {
    if (!read_cache) return "OK read_cache disabled\n";
    read_cache->clear();
    return "OK read cache purged\n";
  }

  if (cmd == "cd-warmup") {
    if (toks.size() < 2) {
      return "ERROR usage: cd-warmup <path|status|cancel> [max_mb]\n";
    }
    const std::string sub = unquote_arg(toks[1]);
    if (sub == "status") {
      std::lock_guard<std::mutex> wlk(warmup.mu);
      std::string out = "{";
      out += "\"running\":" + std::string(warmup.running ? "true" : "false") +
             ",";
      out += "\"cancelled\":" +
             std::string(warmup.cancelled ? "true" : "false") + ",";
      out += "\"target_path\":\"" + json_escape(warmup.target_path) + "\",";
      out += "\"max_bytes\":" + std::to_string(warmup.max_bytes) + ",";
      out += "\"files_total\":" + std::to_string(warmup.files_total) + ",";
      out += "\"files_done\":" + std::to_string(warmup.files_done) + ",";
      out += "\"files_skipped\":" + std::to_string(warmup.files_skipped) + ",";
      out += "\"files_failed\":" + std::to_string(warmup.files_failed) + ",";
      out += "\"bytes_warmed\":" + std::to_string(warmup.bytes_warmed) + ",";
      out += "\"started_at_sec\":" + std::to_string(warmup.started_at_sec) +
             ",";
      out += "\"finished_at_sec\":" + std::to_string(warmup.finished_at_sec) +
             ",";
      out += "\"last_error\":\"" + json_escape(warmup.last_error) + "\"";
      out += "}\n";
      return out;
    }
    if (sub == "cancel") {
      std::lock_guard<std::mutex> wlk(warmup.mu);
      if (!warmup.running || !warmup.cancel) {
        return "OK no active warmup job\n";
      }
      warmup.cancelled = true;
      warmup.cancel->cancel();
      return "OK warmup cancel requested\n";
    }
    if (!read_cache) {
      return "ERROR read_cache is disabled\n";
    }
    ObjStoreOptions worker_opts;
    bool have_opts = false;
    {
      std::lock_guard<std::mutex> alk(async_mu);
      if (has_async_worker_opts) {
        worker_opts = async_worker_opts;
        have_opts = true;
      }
    }
    if (!have_opts) {
      return "ERROR background store factory unavailable\n";
    }
    uint64_t default_cap =
        std::min<uint64_t>(512ULL * 1024 * 1024,
                           read_cache->max_bytes() > 0
                               ? std::max<uint64_t>(4ULL * 1024 * 1024,
                                                    read_cache->max_bytes() / 2)
                               : 512ULL * 1024 * 1024);
    uint64_t max_bytes = default_cap;
    if (toks.size() >= 3) {
      errno = 0;
      char *ep = nullptr;
      unsigned long long mb = std::strtoull(toks[2].c_str(), &ep, 10);
      if (errno == 0 && ep && *ep == '\0' && mb > 0) {
        max_bytes = mb * 1024ULL * 1024ULL;
      }
    }
    std::thread prev_worker;
    CancelTokenPtr token = std::make_shared<CancelToken>();
    {
      std::lock_guard<std::mutex> wlk(warmup.mu);
      if (warmup.running) {
        return "ERROR warmup already running for " + warmup.target_path + "\n";
      }
      if (warmup.worker.joinable()) {
        prev_worker = std::move(warmup.worker);
      }
      warmup.running = true;
      warmup.cancelled = false;
      warmup.target_path = normalize_path(sub);
      warmup.max_bytes = max_bytes;
      warmup.files_total = 0;
      warmup.files_done = 0;
      warmup.files_skipped = 0;
      warmup.files_failed = 0;
      warmup.bytes_warmed = 0;
      warmup.started_at_sec = static_cast<uint64_t>(time(nullptr));
      warmup.finished_at_sec = 0;
      warmup.last_error.clear();
      warmup.cancel = token;
    }
    if (prev_worker.joinable()) prev_worker.join();
    std::string target = normalize_path(sub);
    std::thread th([this, worker_opts, target, max_bytes, token]() {
      INIT_PHOTON();
      auto store = create_worker_store(this, worker_opts);
      int wr = -EIO;
      if (store) {
        wr = store->warmup_path(target, max_bytes, token, nullptr, nullptr,
                                nullptr, nullptr, nullptr);
      }
      std::lock_guard<std::mutex> wlk(warmup.mu);
      warmup.running = false;
      warmup.finished_at_sec = static_cast<uint64_t>(time(nullptr));
      if (wr < 0 && wr != -ECANCELED) {
        warmup.last_error = std::string(strerror(-wr));
      }
    });
    {
      std::lock_guard<std::mutex> wlk(warmup.mu);
      warmup.worker = std::move(th);
    }
    return "OK warmup started for " + target +
           " (max_bytes=" + std::to_string(max_bytes) + ")\n";
  }

  if (cmd == "cd-versions") {
    std::string arg_path = unquote_arg(rest);
    if (arg_path.empty()) {
      return "ERROR usage: cd-versions <path>\n";
    }
    std::vector<DriveFileVersion> versions;
    int vr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->list_versions(arg_path, &versions);
    });
    if (vr < 0) {
      return "ERROR " + std::to_string(vr) + " (" +
             std::string(strerror(-vr)) + ")\n";
    }
    std::string out = "{\"path\":\"" + json_escape(arg_path) +
                      "\",\"versions\":[";
    for (size_t i = 0; i < versions.size(); i++) {
      if (i > 0) out += ',';
      const auto &v = versions[i];
      out += "{\"id\":\"" + json_escape(v.id) + "\",\"size\":" +
             std::to_string(v.size) + ",\"mtime\":\"" +
             (v.mtime.tv_sec > 0 ? format_rfc3339_utc(v.mtime.tv_sec) : "") +
             "\"}";
    }
    out += "]}\n";
    return out;
  }

  if (cmd == "cd-restore-version") {
    std::string arg_path;
    std::string arg_ver;
    if (!split_path_and_last_arg(rest, &arg_path, &arg_ver)) {
      return "ERROR usage: cd-restore-version <path> <version_id>\n";
    }
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->restore_version(arg_path, arg_ver);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK restored version " + arg_ver + " for " + arg_path + "\n";
  }

  if (cmd == "cd-empty-trash") {
    int er = run_admin_store_op(
        [](CloudDriveStore *store) { return store->empty_trash(); });
    if (er < 0) {
      return "ERROR " + std::to_string(er) + " (" +
             std::string(strerror(-er)) + ")\n";
    }
    return "OK trash emptied\n";
  }

  if (cmd == "cd-untrash") {
    if (toks.size() < 2) {
      return "ERROR usage: cd-untrash <item_id>\n";
    }
    DriveItem restored;
    int ur = run_admin_store_op([&](CloudDriveStore *store) {
      return store->untrash_item(toks[1], &restored);
    });
    if (ur < 0) {
      return "ERROR " + std::to_string(ur) + " (" +
             std::string(strerror(-ur)) + ")\n";
    }
    if (!restored.name.empty()) {
      return "OK untrashed " + toks[1] + " (name=" + restored.name + ")\n";
    }
    return "OK untrashed " + toks[1] + "\n";
  }

  if (cmd == "cd-delete-version") {
    std::string arg_path, arg_ver;
    if (!split_path_and_last_arg(rest, &arg_path, &arg_ver)) {
      return "ERROR usage: cd-delete-version <path> <version_id>\n";
    }
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->delete_version(arg_path, arg_ver);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK deleted version " + arg_ver + " for " + arg_path + "\n";
  }

  if (cmd == "cd-keep-version") {
    if (toks.size() < 4) {
      return "ERROR usage: cd-keep-version <path> <version_id> <true|false>\n";
    }
    bool kf = (toks[3] == "true" || toks[3] == "1");
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->update_version_keep_forever(unquote_arg(toks[1]), toks[2],
                                                kf);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK updated keepForever=" + std::string(kf ? "true" : "false") +
           " for " + toks[2] + "\n";
  }

  if (cmd == "cd-modify-label") {
    if (toks.size() < 3) {
      return "ERROR usage: cd-modify-label <path> <label_id> [remove]\n";
    }
    bool remove_lbl = (toks.size() >= 4 && toks[3] == "remove");
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->modify_labels(unquote_arg(toks[1]), toks[2], remove_lbl);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK modified label " + toks[2] + "\n";
  }

  if (cmd == "cd-update-perm") {
    if (toks.size() < 4) {
      return "ERROR usage: cd-update-perm <path> <perm_id> <role> [expiration_iso]\n";
    }
    std::string exp = toks.size() >= 5 ? toks[4] : std::string();
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->update_permission(unquote_arg(toks[1]), toks[2], toks[3],
                                      exp);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK updated permission " + toks[2] + "\n";
  }

  if (cmd == "cd-checkout") {
    std::string arg_path = unquote_arg(rest);
    if (arg_path.empty()) return "ERROR usage: cd-checkout <path>\n";
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->checkout_item(arg_path);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK checked out " + arg_path + "\n";
  }

  if (cmd == "cd-checkin") {
    auto args = split_args_quoted(rest);
    if (args.empty()) return "ERROR usage: cd-checkin <path> [comment]\n";
    std::string arg_path = args[0];
    std::string comment;
    if (args.size() >= 2) {
      for (size_t i = 1; i < args.size(); i++) {
        if (i > 1) comment.push_back(' ');
        comment += args[i];
      }
    }
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->checkin_item(arg_path, comment);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK checked in " + arg_path + "\n";
  }

  if (cmd == "cd-rapid-upload") {
    if (toks.size() < 5) {
      return "ERROR usage: cd-rapid-upload <path> <md5> <slice_md5> <size>\n";
    }
    uint64_t sz = std::strtoull(toks[4].c_str(), nullptr, 10);
    DriveItem created;
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->rapid_upload(unquote_arg(toks[1]), toks[2], toks[3], sz,
                                 &created);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK rapid uploaded " + unquote_arg(toks[1]) + "\n";
  }

  if (cmd == "cd-cloud-dl") {
    if (toks.size() < 2) {
      return "ERROR usage: cd-cloud-dl <add|list|cancel> [arg1] [arg2]\n";
    }
    std::string method = toks[1];
    if (method == "add") method = "add_task";
    else if (method == "list") method = "list_task";
    else if (method == "cancel") method = "cancel_task";
    std::string a1 = toks.size() >= 3 ? unquote_arg(toks[2]) : std::string();
    std::string a2 = toks.size() >= 4 ? unquote_arg(toks[3]) : std::string();
    std::string body;
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->cloud_dl_action(method, a1, a2, &body);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK " + body + "\n";
  }

  if (cmd == "cd-search") {
    std::string q = unquote_arg(rest);
    if (q.empty()) return "ERROR usage: cd-search <query>\n";
    std::vector<DriveItem> items;
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->search_items(q, &items);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    std::string out = "{\"count\":" + std::to_string(items.size()) +
                      ",\"items\":[";
    for (size_t i = 0; i < items.size(); i++) {
      if (i > 0) out += ',';
      out += "{\"id\":\"" + json_escape(items[i].id) + "\",\"name\":\"" +
             json_escape(items[i].name) + "\",\"size\":" +
             std::to_string(items[i].size) + "}";
    }
    out += "]}\n";
    return out;
  }

  if (cmd == "cd-thumbnails") {
    std::string arg_path = unquote_arg(rest);
    if (arg_path.empty()) return "ERROR usage: cd-thumbnails <path>\n";
    std::string json_body;
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->get_thumbnails(arg_path, &json_body);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    while (!json_body.empty() &&
           (json_body.back() == '\n' || json_body.back() == '\r')) {
      json_body.pop_back();
    }
    if (json_body.empty()) json_body = "{}";
    return json_body + "\n";
  }

  if (cmd == "cd-export-pdf") {
    auto args = split_args_quoted(rest);
    if (args.empty() || args.size() > 2) {
      return "ERROR usage: cd-export-pdf <path> [out_file]\n";
    }
    const std::string &arg_path = args[0];
    const std::string out_file = args.size() == 2 ? args[1] : std::string();
    std::string pdf_bytes;
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->export_pdf(arg_path, &pdf_bytes);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    if (!out_file.empty()) {
      // Reject relative paths, parent traversals, and sensitive system paths.
      auto is_forbidden_export_path = [](const std::string &p) -> bool {
        if (p.empty() || p[0] != '/') return true;
        if (p.find("/../") != std::string::npos) return true;
        if (p.size() >= 3 && p.compare(p.size() - 3, 3, "/..") == 0) return true;
        if (p.back() == '/') return true;
        static constexpr const char *kForbiddenPrefixes[] = {
            "/etc/", "/usr/", "/bin/",  "/sbin/", "/lib/",
            "/lib64/", "/boot/", "/proc/", "/sys/", "/dev/"};
        for (const char *pfx : kForbiddenPrefixes) {
          if (p.compare(0, std::strlen(pfx), pfx) == 0) return true;
        }
        return false;
      };
      if (is_forbidden_export_path(out_file)) {
        return "ERROR -13 (Permission denied: unsafe export output path)\n";
      }
      // Open with O_NOFOLLOW | O_NONBLOCK (without O_TRUNC yet) so symlinks
      // fail with ELOOP and pre-existing FIFOs/devices cannot block or be
      // clobbered before fstat verifies S_ISREG.
      int fd = ::open(out_file.c_str(),
                      O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                      0600);
      if (fd < 0) {
        int err = -errno;
        return "ERROR " + std::to_string(err) + " (" +
               std::string(strerror(-err)) + ")\n";
      }
      struct stat ost {};
      if (::fstat(fd, &ost) != 0 || !S_ISREG(ost.st_mode)) {
        ::close(fd);
        return "ERROR -22 (Invalid argument: export target is not a regular file)\n";
      }
      int fl = ::fcntl(fd, F_GETFL, 0);
      if (fl >= 0 && (fl & O_NONBLOCK)) {
        ::fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
      }
      if (::fchmod(fd, 0600) != 0 || ::ftruncate(fd, 0) != 0) {
        int err = -errno;
        ::close(fd);
        return "ERROR " + std::to_string(err) + " (" +
               std::string(strerror(-err)) + ")\n";
      }
      size_t written = 0;
      int werr = 0;
      while (written < pdf_bytes.size()) {
        ssize_t n = ::write(fd, pdf_bytes.data() + written,
                            pdf_bytes.size() - written);
        if (n < 0) {
          if (errno == EINTR) continue;
          werr = -errno;
          break;
        }
        written += static_cast<size_t>(n);
      }
      if (::close(fd) != 0 && werr == 0) werr = -errno;
      if (werr < 0) {
        return "ERROR " + std::to_string(werr) + " (" +
               std::string(strerror(-werr)) + ")\n";
      }
      return "OK exported " + std::to_string(pdf_bytes.size()) +
             " bytes to " + out_file + "\n";
    }
    constexpr size_t kMaxInlinePdfBytes = 700 * 1024;
    if (pdf_bytes.size() > kMaxInlinePdfBytes) {
      return "ERROR pdf too large (" + std::to_string(pdf_bytes.size()) +
             " bytes) for inline base64; specify <out_file>\n";
    }
    std::string b64 = base64_encode(
        reinterpret_cast<const uint8_t *>(pdf_bytes.data()), pdf_bytes.size());
    return "{\"path\":\"" + json_escape(arg_path) +
           "\",\"size\":" + std::to_string(pdf_bytes.size()) +
           ",\"base64\":\"" + b64 + "\"}\n";
  }

  if (cmd == "cd-transfer-share") {
    auto args = split_args_quoted(rest);
    if (args.size() < 5) {
      return "ERROR usage: cd-transfer-share <share_id> <from_uk> <randsk|-> "
             "<fs_ids_csv> <dst_dir>\n";
    }
    const std::string &share_id = args[0];
    const std::string &from_uk = args[1];
    std::string randsk = (args[2] == "-") ? std::string() : args[2];
    const std::string &fs_csv = args[3];
    const std::string &dst_dir = args[4];
    std::vector<uint64_t> fs_ids;
    size_t pos = 0;
    while (pos <= fs_csv.size()) {
      size_t comma = fs_csv.find(',', pos);
      std::string_view part =
          (comma == std::string::npos)
              ? std::string_view(fs_csv).substr(pos)
              : std::string_view(fs_csv).substr(pos, comma - pos);
      part = trim_ws(part);
      if (part.empty()) {
        return "ERROR invalid fs_ids_csv: empty element\n";
      }
      uint64_t val = 0;
      for (char ch : part) {
        if (ch < '0' || ch > '9') {
          return "ERROR invalid fs_id: " + std::string(part) + "\n";
        }
        uint64_t digit = static_cast<uint64_t>(ch - '0');
        if (val > (UINT64_MAX - digit) / 10) {
          return "ERROR fs_id overflow: " + std::string(part) + "\n";
        }
        val = val * 10 + digit;
      }
      fs_ids.push_back(val);
      if (comma == std::string::npos) break;
      pos = comma + 1;
    }
    if (fs_ids.empty()) {
      return "ERROR usage: cd-transfer-share <share_id> <from_uk> <randsk|-> "
             "<fs_ids_csv> <dst_dir>\n";
    }
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->transfer_share(share_id, from_uk, randsk, fs_ids, dst_dir);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK transferred " + std::to_string(fs_ids.size()) + " item(s) to " +
           dst_dir + "\n";
  }

  if (cmd == "cd-streaming-url") {
    auto args = split_args_quoted(rest);
    if (args.empty() || args.size() > 2) {
      return "ERROR usage: cd-streaming-url <path> [transcode_type]\n";
    }
    const std::string &arg_path = args[0];
    std::string ttype =
        (args.size() == 2 && !args[1].empty()) ? args[1] : std::string();
    std::string m3u8;
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->get_streaming_url(arg_path, ttype, &m3u8);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "{\"path\":\"" + json_escape(arg_path) + "\",\"type\":\"" +
           json_escape(ttype.empty() ? std::string("M3U8_AUTO_1080") : ttype) +
           "\",\"content\":\"" + json_escape(m3u8) + "\"}\n";
  }

  if (cmd == "cd-category-list") {
    auto args = split_args_quoted(rest);
    if (args.empty() || args.size() > 2) {
      return "ERROR usage: cd-category-list "
             "<1-7|video|audio|image|doc|app|other|bt> [limit]\n";
    }
    std::string cat_s = args[0];
    for (char &ch : cat_s) {
      if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }
    int cat = 0;
    if (cat_s == "1" || cat_s == "video") cat = 1;
    else if (cat_s == "2" || cat_s == "audio") cat = 2;
    else if (cat_s == "3" || cat_s == "image") cat = 3;
    else if (cat_s == "4" || cat_s == "doc" || cat_s == "document") cat = 4;
    else if (cat_s == "5" || cat_s == "app") cat = 5;
    else if (cat_s == "6" || cat_s == "other") cat = 6;
    else if (cat_s == "7" || cat_s == "bt") cat = 7;
    if (cat < 1 || cat > 7) {
      return "ERROR invalid category: " + args[0] + " (expected 1-7 or "
             "video|audio|image|doc|app|other|bt)\n";
    }
    int limit = 100;
    if (args.size() == 2) {
      char *endp = nullptr;
      long parsed = std::strtol(args[1].c_str(), &endp, 10);
      if (!endp || *endp != '\0' || parsed <= 0) {
        return "ERROR invalid limit: " + args[1] + "\n";
      }
      limit = static_cast<int>(std::min<long>(parsed, 1000));
    }
    std::vector<DriveItem> items;
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->list_by_category(cat, &items, limit);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    std::string out = "{\"category\":" + std::to_string(cat) +
                      ",\"count\":" + std::to_string(items.size()) +
                      ",\"items\":[";
    for (size_t i = 0; i < items.size(); i++) {
      if (i > 0) out += ',';
      out += "{\"id\":\"" + json_escape(items[i].id) + "\",\"name\":\"" +
             json_escape(items[i].name) + "\",\"size\":" +
             std::to_string(items[i].size) + ",\"is_dir\":" +
             std::string(items[i].is_dir ? "true" : "false") + "}";
    }
    out += "]}\n";
    return out;
  }

  if (cmd == "cd-shared-drives") {
    std::vector<std::pair<std::string, std::string>> drives;
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->list_shared_drives(&drives);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    std::string out = "{\"count\":" + std::to_string(drives.size()) +
                      ",\"drives\":[";
    for (size_t i = 0; i < drives.size(); i++) {
      if (i > 0) out += ',';
      out += "{\"id\":\"" + json_escape(drives[i].first) + "\",\"name\":\"" +
             json_escape(drives[i].second) + "\"}";
    }
    out += "]}\n";
    return out;
  }

  return "ERROR unknown command: " + cmd + "\n";
}

std::shared_ptr<CloudDriveShared> make_cloud_drive_shared(
    const CloudDriveConfig &config, const std::string &config_path,
    const std::string &base_temp_dir) {
  auto shared = std::make_shared<CloudDriveShared>();
  shared->config = config;
  shared->tokens = std::make_shared<OAuthTokenManager>(config, config_path);
  shared->id_cache = std::make_shared<IdPathCache>(
      config.dir_cache_ttl_sec * 1000000ULL,
      config.file_cache_ttl_sec * 1000000ULL, 1 << 20, config.offline_fallback,
      config.case_insensitive, config.negative_cache_ttl_sec * 1000000ULL,
      config.vfs_block_norm_dupes, config.meta_cache_max_bytes);
  shared->download_urls = std::make_shared<DownloadUrlCache>();
  shared->shared_resolver = std::make_shared<SharedEndpointResolver>();
  shared->provider_shared = std::make_shared<CloudProviderShared>();
  shared->last_sighup_epoch.store(clouddrive_cache_forget_epoch(),
                                  std::memory_order_relaxed);
  shared->parsed_ignore_patterns = parse_ignore_patterns(config.ignore_patterns);
  // Always attach a process-wide TpsPacer so HTTP 429/503/509/Retry-After
  // global throttle cooldown works across all vCPUs even when tps_limit == 0.
  shared->pacer =
      std::make_shared<TpsPacer>(config.tps_limit, config.tps_burst);
  if (config.max_http_inflight > 0 || config.max_host_inflight > 0) {
    shared->concurrency_limiter = std::make_shared<HttpConcurrencyLimiter>(
        config.max_http_inflight, config.max_host_inflight);
  }
  if (config.bwlimit_up > 0 || config.bwlimit_down > 0) {
    shared->bw_limiter = std::make_shared<BandwidthLimiter>(
        config.bwlimit_up, config.bwlimit_down);
  }
  if (config.hedged_read_enabled) {
    shared->hedged_reads = std::make_shared<HedgedReadCoordinator>(
        config.hedged_read_delay_ms, config.hedged_read_max_ratio);
  }
  if (config.adaptive_concurrency) {
    uint32_t ac_max = config.adaptive_concurrency_max;
    if (ac_max == 0) {
      ac_max = std::max<uint32_t>(
          16, static_cast<uint32_t>(config.parallel_download_concurrency) * 2);
    }
    shared->adaptive_conc = std::make_shared<AdaptiveConcurrencyController>(
        config.adaptive_concurrency_min, ac_max);
  }
  if (!config.crypt_password.empty()) {
    auto crypt = std::make_shared<CloudDriveCrypt>(
        config.crypt_password, config.crypt_salt,
        config.crypt_filename_encryption, config.crypt_format);
    if (crypt->valid()) {
      shared->crypt = std::move(crypt);
      LOG_INFO("cloud drive transparent client-side encryption enabled (format=v`, filenames=`)",
               shared->crypt->format_version(),
               config.crypt_filename_encryption);
    }
  }
  std::string jdir = derive_journal_dir(config, base_temp_dir);
  if (!jdir.empty()) {
    auto journal = std::make_shared<UploadJournal>(
        jdir, config.provider, config.journal_min_free_bytes,
        config.journal_max_failed_entries, config.fast_fingerprint);
    if (journal->init() == 0) {
      shared->journal = std::move(journal);
    } else {
      LOG_WARN("cloud drive journal disabled: failed to initialize `", jdir);
    }
  }
  if (config.read_cache) {
    std::string rc_dir = derive_read_cache_dir(config, base_temp_dir);
    if (!rc_dir.empty()) {
      auto rc = std::make_shared<SparseReadCache>(
          rc_dir, config.read_cache_max_bytes, config.read_cache_block_size,
          config.journal_min_free_bytes, config.read_cache_fsync,
          SparseReadCache::parse_compress_mode(config.read_cache_compress),
          derive_read_cache_account_scope(config));
      if (rc->init() == 0) {
        if (config.read_cache_max_age_sec > 0) {
          rc->evict_expired(config.read_cache_max_age_sec);
        }
        shared->read_cache = std::move(rc);
      } else {
        LOG_WARN("cloud drive read cache disabled: failed to initialize `",
                 rc_dir);
      }
    }
  }
  if (config.persist_meta_cache) {
    shared->meta_cache_scope =
        std::string(provider_name(config.provider)) + "|" + config.client_id +
        "|" + config.drive_id + "|" + config.root_folder_id;
    if (!config.team_drive_id.empty()) {
      shared->meta_cache_scope += "|td:" + config.team_drive_id;
    }
    if (!config.site_id.empty()) {
      shared->meta_cache_scope += "|site:" + config.site_id;
    }
    if (!config.user_id.empty()) {
      shared->meta_cache_scope += "|user:" + config.user_id;
    }
    if (config.shared_with_me) shared->meta_cache_scope += "|shared";
    if (config.trashed_only) shared->meta_cache_scope += "|trashed";
    if (shared->crypt && shared->crypt->valid()) {
      // Include a non-secret fingerprint of crypt settings in meta_cache_scope
      // so encrypted and unencrypted mounts (or mounts with different keys,
      // formats, or filename-encryption modes) never cross-load meta_cache.bin.
      std::string crypt_material;
      crypt_material.reserve(64 + config.crypt_password.size() +
                             config.crypt_salt.size() +
                             config.crypt_filename_encryption.size());
      crypt_material.append("ossfs2-meta-crypt-scope");
      crypt_material.push_back('\0');
      crypt_material.append(std::to_string(shared->crypt->format_version()));
      crypt_material.push_back('\0');
      crypt_material.append(config.crypt_filename_encryption);
      crypt_material.push_back('\0');
      crypt_material.append(config.crypt_password);
      crypt_material.push_back('\0');
      crypt_material.append(config.crypt_salt);
      unsigned char digest[EVP_MAX_MD_SIZE];
      unsigned int dlen = 0;
      if (EVP_Digest(crypt_material.data(), crypt_material.size(), digest,
                     &dlen, EVP_sha256(), nullptr) == 1 &&
          dlen >= 8) {
        static constexpr char kHex[] = "0123456789abcdef";
        char fp[16];
        for (size_t i = 0; i < 8; ++i) {
          fp[2 * i] = kHex[digest[i] >> 4];
          fp[2 * i + 1] = kHex[digest[i] & 0x0f];
        }
        shared->meta_cache_scope +=
            "|crypt:v" + std::to_string(shared->crypt->format_version()) + ":" +
            config.crypt_filename_encryption + ":" + std::string(fp, 16);
      } else {
        shared->meta_cache_scope += "|crypt";
      }
      OPENSSL_cleanse(&crypt_material[0], crypt_material.size());
    }
    if (!config.meta_cache_path.empty()) {
      shared->meta_cache_path = config.meta_cache_path;
    } else if (!jdir.empty()) {
      shared->meta_cache_path = jdir + "/meta_cache.bin";
    }
    if (!shared->meta_cache_path.empty()) {
      std::string loaded_token;
      bool baidu_apps_delta =
          (config.provider == Provider::kBaidu &&
           (normalize_path(config.root_folder_id) == "/apps" ||
            normalize_path(config.root_folder_id).compare(0, 6, "/apps/") == 0));
      bool delta_resume =
          config.change_poll_interval_sec > 0 &&
          (config.provider == Provider::kOneDrive ||
           config.provider == Provider::kGoogleDrive || baidu_apps_delta);
      int loaded = shared->id_cache->load_snapshot(
          shared->meta_cache_path, config.provider, shared->meta_cache_scope,
          config.meta_cache_max_age_sec, delta_resume, &loaded_token);
      if (loaded > 0 && !loaded_token.empty()) {
        std::lock_guard<std::mutex> lk(shared->change_mu);
        shared->change_token = std::move(loaded_token);
      }
      shared->last_saved_cache_version = shared->id_cache->mutation_version();
      shared->last_saved_change_token = shared->change_token;
    }
  }
  if (!config.admin_socket_path.empty()) {
    CloudDriveShared *raw = shared.get();
    auto srv = std::make_unique<CloudDriveAdminServer>(
        config.admin_socket_path,
        [raw](std::string_view cmd) { return raw->handle_admin_command(cmd); });
    if (srv->start() == 0) {
      shared->admin_server = std::move(srv);
    } else {
      LOG_WARN("cloud drive admin UDS server failed to start on `",
               config.admin_socket_path);
    }
  }
  if (!config.shm_ring_socket_path.empty()) {
    CloudDriveShared *raw = shared.get();
    auto read_cb = [raw](std::string_view req_path, uint64_t offset, void *dst,
                         size_t len) -> ssize_t {
      if (len == 0) return 0;
      std::string norm = normalize_path(req_path);
      if (raw->is_ignored_path(norm)) return -ENOENT;
      // Fast path: zero-copy read directly from SparseReadCache into memfd arena.
      if (raw->read_cache && raw->id_cache) {
        DriveItem item;
        if (raw->id_cache->get(norm, &item) && !item.is_dir &&
            !item.version.empty()) {
          if (offset >= item.size) return 0;
          size_t clamped = std::min<uint64_t>(len, item.size - offset);
          std::string rc_key = SparseReadCache::make_key(
              raw->config.provider, item.effective_id(), item.version);
          struct iovec iov {
            dst, clamped
          };
          ssize_t hit = raw->read_cache->read_to_iov(rc_key, item.size, offset,
                                                     &iov, 1);
          if (hit >= 0) return hit;
        }
      }
      // Fallback: serve through CloudDriveStore (populates cache or fetches direct).
      ssize_t out_n = -EIO;
      int rr = raw->run_admin_store_op([&](CloudDriveStore *st) -> int {
        struct iovec iov {
          dst, len
        };
        out_n = st->get_object_range(norm, &iov, 1, static_cast<off_t>(offset));
        return out_n < 0 ? static_cast<int>(out_n) : 0;
      });
      return rr < 0 ? static_cast<ssize_t>(rr) : out_n;
    };
    auto stat_cb = [raw](std::string_view req_path) -> int64_t {
      std::string norm = normalize_path(req_path);
      if (raw->is_ignored_path(norm)) return -ENOENT;
      if (raw->id_cache) {
        DriveItem item;
        if (raw->id_cache->get(norm, &item)) {
          return item.is_dir ? -EISDIR : static_cast<int64_t>(item.size);
        }
      }
      struct stat st {};
      int rr = raw->run_admin_store_op(
          [&](CloudDriveStore *store) { return store->stat(norm, &st, nullptr); });
      if (rr < 0) return rr;
      return S_ISDIR(st.st_mode) ? -EISDIR : static_cast<int64_t>(st.st_size);
    };
    auto ring = std::make_unique<ShmRingServer>(
        config.shm_ring_socket_path, std::move(read_cb), std::move(stat_cb),
        static_cast<size_t>(config.shm_ring_arena_bytes));
    if (ring->start() == 0) {
      shared->shm_ring_server = std::move(ring);
    } else {
      LOG_WARN("cloud drive SHM ring server failed to start on `",
               config.shm_ring_socket_path);
    }
  }
  if (shared->read_cache &&
      (!config.peer_cache_listen_addr.empty() || !config.peer_cache_peers.empty())) {
    auto peers = parse_peer_addrs_csv(config.peer_cache_peers);
    auto pc = std::make_unique<PeerCacheCluster>(
        shared->read_cache, config.peer_cache_listen_addr, std::move(peers),
        config.peer_cache_timeout_ms, config.peer_cache_secret);
    if (pc->start() == 0) {
      shared->peer_cache = std::move(pc);
    } else {
      LOG_WARN("cloud drive LAN peer cache failed to start on `",
               config.peer_cache_listen_addr);
    }
  }
  {
    CloudDriveShared *raw = shared.get();
    shared->metrics_provider_id = Metric::register_extra_metrics_provider(
        [raw](std::string &out) {
          auto emit = [&](const char *name, uint64_t v) {
            out += "# HELP ";
            out += name;
            out += "\n# TYPE ";
            out += name;
            out += " gauge\n";
            out += name;
            out += " ";
            out += std::to_string(v);
            out += "\n";
          };
          emit("ossfs2_cd_offline_mode",
               raw->offline_mode.load(std::memory_order_acquire) ? 1 : 0);
          emit("ossfs2_cd_id_cache_entries",
               raw->id_cache ? raw->id_cache->size() : 0);
          emit("ossfs2_cd_id_cache_estimated_bytes",
               raw->id_cache ? raw->id_cache->estimated_bytes() : 0);
          emit("ossfs2_cd_download_url_entries",
               raw->download_urls ? raw->download_urls->size() : 0);
          if (raw->read_cache) {
            emit("ossfs2_cd_read_cache_bytes",
                 raw->read_cache->total_present_bytes());
            emit("ossfs2_cd_read_cache_entries",
                 raw->read_cache->entry_count());
            const uint64_t rc_h = raw->read_cache->hits();
            const uint64_t rc_m = raw->read_cache->misses();
            const uint64_t rc_t = rc_h + rc_m;
            const uint64_t hr_pm =
                (rc_t > 0) ? ((rc_h * 1000ULL + rc_t / 2) / rc_t) : 0;
            emit("ossfs2_cd_read_cache_hits_total", rc_h);
            emit("ossfs2_cd_read_cache_misses_total", rc_m);
            emit("ossfs2_cd_userspace_cache_hit_ratio_permille", hr_pm);
            emit("ossfs2_cd_read_cache_compressed_raw_bytes",
                 raw->read_cache->compressed_raw_bytes());
            emit("ossfs2_cd_read_cache_compressed_disk_bytes",
                 raw->read_cache->compressed_disk_bytes());
            emit("ossfs2_cd_read_cache_compression_skipped_blocks",
                 raw->read_cache->compression_skipped_blocks());
          }
          if (raw->shm_ring_server) {
            emit("ossfs2_cd_shm_ring_ops_total",
                 raw->shm_ring_server->total_ops());
            emit("ossfs2_cd_shm_ring_bytes_total",
                 raw->shm_ring_server->total_bytes());
            emit("ossfs2_cd_shm_ring_sessions",
                 raw->shm_ring_server->active_sessions());
          }
          if (raw->peer_cache) {
            emit("ossfs2_cd_peer_cache_hits_total", raw->peer_cache->hits());
            emit("ossfs2_cd_peer_cache_misses_total",
                 raw->peer_cache->misses());
            emit("ossfs2_cd_peer_cache_served_requests_total",
                 raw->peer_cache->served_requests());
            emit("ossfs2_cd_peer_cache_served_bytes_total",
                 raw->peer_cache->served_bytes());
          }
          emit("ossfs2_cd_range_coalesced_reads_total",
               raw->coalesced_reads_merged.load(std::memory_order_relaxed));
          emit("ossfs2_cd_range_coalesced_rpcs_saved_total",
               raw->coalesced_rpcs_saved.load(std::memory_order_relaxed));
          emit("ossfs2_cd_footer_prefetches_total",
               raw->footer_prefetches.load(std::memory_order_relaxed));
          emit("ossfs2_cd_meta_prefetch_runs_total",
               raw->meta_prefetch_runs.load(std::memory_order_relaxed));
          emit("ossfs2_cd_slow_ops_total",
               raw->slow_ops_total.load(std::memory_order_relaxed));
          emit("ossfs2_cd_op_latency_lt10ms_total",
               raw->op_latency_buckets[0].load(std::memory_order_relaxed));
          emit("ossfs2_cd_op_latency_lt50ms_total",
               raw->op_latency_buckets[1].load(std::memory_order_relaxed));
          emit("ossfs2_cd_op_latency_lt200ms_total",
               raw->op_latency_buckets[2].load(std::memory_order_relaxed));
          emit("ossfs2_cd_op_latency_lt1000ms_total",
               raw->op_latency_buckets[3].load(std::memory_order_relaxed));
          emit("ossfs2_cd_op_latency_lt5000ms_total",
               raw->op_latency_buckets[4].load(std::memory_order_relaxed));
          emit("ossfs2_cd_op_latency_ge5000ms_total",
               raw->op_latency_buckets[5].load(std::memory_order_relaxed));
          const auto &zc_caps = probe_zerocopy_net_capabilities();
          emit("ossfs2_cd_net_zerocopy_tx_supported",
               zc_caps.msg_zerocopy_tx ? 1 : 0);
          emit("ossfs2_cd_net_zcrx_kernel_capable",
               zc_caps.io_uring_zcrx_kernel ? 1 : 0);
          emit("ossfs2_cd_net_nic_hds_detected",
               zc_caps.nic_hds_detected ? 1 : 0);
          emit("ossfs2_cd_net_zerocopy_tx_bytes_total",
               net_zerocopy_tx_bytes_total());
          emit("ossfs2_cd_net_zerocopy_tx_completions_total",
               net_zerocopy_tx_completions_total());
          auto &numa = NumaAffinityScheduler::instance();
          emit("ossfs2_numa_pinning_enabled", numa.enabled() ? 1 : 0);
          emit("ossfs2_numa_nodes_total", numa.topology().nodes.size());
          emit("ossfs2_numa_pinned_threads_total",
               numa.pinned_threads_total());
          if (raw->journal) {
            auto st = raw->journal->stats();
            emit("ossfs2_cd_journal_pending", st.pending_count);
            emit("ossfs2_cd_journal_uploading", st.uploading_count);
            emit("ossfs2_cd_journal_staged_bytes", st.staged_bytes);
            emit("ossfs2_cd_journal_uploading_bytes", st.uploading_bytes);
            emit("ossfs2_cd_journal_confirmed_uploads_total",
                 st.confirmed_count);
            emit("ossfs2_cd_journal_confirmed_bytes_total", st.confirmed_bytes);
            emit("ossfs2_cd_journal_retries_total", st.retry_count);
            emit("ossfs2_cd_journal_conflicts", st.conflict_count);
          }
          bool sio_conn = false;
          uint64_t sio_notifs = 0;
          {
            std::lock_guard<std::mutex> lk(raw->socketio_mu);
            if (raw->socketio_client) {
              sio_conn = raw->socketio_client->connected();
              sio_notifs = raw->socketio_client->notifications_received();
            }
          }
          emit("ossfs2_cd_socketio_connected", sio_conn ? 1 : 0);
          emit("ossfs2_cd_socketio_notifications_total", sio_notifs);
          auto &mpm = MemoryPressureMonitor::instance();
          emit("ossfs2_cd_mem_pressure_level",
               static_cast<uint64_t>(mpm.cached_level()));
          emit("ossfs2_cd_mem_budget_bytes", mpm.budget_bytes());
          emit("ossfs2_cd_mem_usage_bytes", mpm.last_usage_bytes());
          const uint64_t prom_app_rd =
              raw->app_read_bytes.load(std::memory_order_relaxed);
          const uint64_t prom_http_dl =
              raw->pacer ? raw->pacer->http_download_bytes() : 0;
          const uint64_t prom_amp_milli =
              (prom_app_rd > 0)
                  ? static_cast<uint64_t>(
                        (static_cast<double>(prom_http_dl) * 1000.0 /
                         static_cast<double>(prom_app_rd)) +
                        0.5)
                  : 0;
          emit("ossfs2_cd_app_read_bytes_total", prom_app_rd);
          emit("ossfs2_cd_app_read_requests_total",
               raw->app_read_requests.load(std::memory_order_relaxed));
          emit("ossfs2_cd_read_amplification_milli", prom_amp_milli);
          emit("ossfs2_cd_http_download_bytes_total", prom_http_dl);
          emit("ossfs2_cd_http_download_requests_total",
               raw->pacer ? raw->pacer->http_download_requests() : 0);
          emit("ossfs2_cd_http_meta_requests_total",
               raw->pacer ? raw->pacer->http_meta_requests() : 0);
          emit("ossfs2_cd_http_redirects_total",
               raw->pacer ? raw->pacer->http_redirects() : 0);
          emit("ossfs2_cd_rate_limit_wait_ms_total",
               raw->pacer ? (raw->pacer->rate_limit_wait_us() / 1000ULL) : 0);
          emit("ossfs2_cd_rate_limit_retries_total",
               raw->pacer ? raw->pacer->rate_limit_retries() : 0);
          emit("ossfs2_cd_range_size_drifts_total",
               raw->pacer ? raw->pacer->range_size_drifts() : 0);
          emit("ossfs2_cd_dlink_meta_ms_total",
               raw->pacer ? (raw->pacer->dlink_meta_us() / 1000ULL) : 0);
          emit("ossfs2_cd_dlink_redirect_ms_total",
               raw->pacer ? (raw->pacer->dlink_redirect_us() / 1000ULL) : 0);
          emit("ossfs2_cd_http_transfer_ms_total",
               raw->pacer ? (raw->pacer->http_transfer_us() / 1000ULL) : 0);
          emit("ossfs2_cd_err_rate_limit_403_total",
               raw->pacer ? raw->pacer->err_rate_limit_403() : 0);
          emit("ossfs2_cd_err_download_quota_403_total",
               raw->pacer ? raw->pacer->err_download_quota_403() : 0);
          emit("ossfs2_cd_err_auth_perm_403_total",
               raw->pacer ? raw->pacer->err_auth_perm_403() : 0);
          emit("ossfs2_cd_err_native_export_total",
               raw->pacer ? raw->pacer->err_native_export() : 0);
          emit("ossfs2_cd_err_http_429_total",
               raw->pacer ? raw->pacer->err_http_429() : 0);
          emit("ossfs2_cd_err_http_5xx_total",
               raw->pacer ? raw->pacer->err_http_5xx() : 0);
          emit("ossfs2_cd_dlink_hits_total",
               raw->download_urls ? raw->download_urls->hits() : 0);
          emit("ossfs2_cd_dlink_misses_total",
               raw->download_urls ? raw->download_urls->misses() : 0);
          emit("ossfs2_cd_dlink_refreshes_total",
               raw->download_urls ? raw->download_urls->refreshes() : 0);
          emit("ossfs2_cd_dlink_invalidations_total",
               raw->download_urls ? raw->download_urls->invalidations() : 0);
          emit("ossfs2_cd_download_verify_pass_total",
               raw->download_verify_pass.load(std::memory_order_relaxed));
          emit("ossfs2_cd_download_verify_fail_total",
               raw->download_verify_fail.load(std::memory_order_relaxed));
          const auto ft = get_fuse_telemetry_snapshot();
          emit("ossfs2_cd_fuse_pt_bypass_active",
               (ft.valid &&
                (ft.pt_active_handles > 0 || ft.pt_attach_hits > 0 ||
                 ft.pt_attach_reuses > 0))
                   ? 1
                   : 0);
          if (ft.valid) {
            emit("ossfs2_fuse_uring_ops_total", ft.uring_ops);
            emit("ossfs2_fuse_dev_fuse_ops_total", ft.dev_fuse_ops);
            emit("ossfs2_fuse_uring_async_offloaded_total",
                 ft.uring_async_offloaded);
            emit("ossfs2_fuse_uring_async_inline_fallbacks_total",
                 ft.uring_async_inline_fallbacks);
            emit("ossfs2_fuse_pt_attach_hits_total", ft.pt_attach_hits);
            emit("ossfs2_fuse_pt_pool_reuses_total", ft.pt_pool_reuses);
            emit("ossfs2_fuse_pt_pool_evictions_total", ft.pt_pool_evictions);
            emit("ossfs2_fuse_pt_active_backing_ids", ft.pt_active_backing_ids);
            emit("ossfs2_fuse_pt_pooled_backing_ids", ft.pt_pooled_backing_ids);
            emit("ossfs2_fuse_pt_peak_backing_ids",
                 ft.pt_peak_active_backing_ids);
            emit("ossfs2_fuse_pt_peak_handles", ft.pt_peak_active_handles);
            emit("ossfs2_fuse_notify_store_injected_ops_total",
                 ft.notify_store_injected_ops);
            emit("ossfs2_fuse_notify_store_injected_bytes_total",
                 ft.notify_store_injected_bytes);
            emit("ossfs2_fuse_notify_store_reused_ops_total",
                 ft.notify_store_reused_ops);
            emit("ossfs2_fuse_notify_store_unused_fast_closes_total",
                 ft.notify_store_unused_fast_closes);
            emit("ossfs2_fuse_notify_store_skipped_backoff_total",
                 ft.notify_store_skipped_backoff);
          }
          if (raw->hedged_reads) {
            emit("ossfs2_cd_hedged_reads_fired_total",
                 raw->hedged_reads->hedges_fired());
            emit("ossfs2_cd_hedged_reads_won_total",
                 raw->hedged_reads->hedges_won());
          }
          if (raw->adaptive_conc) {
            emit("ossfs2_cd_adaptive_concurrency_limit",
                 raw->adaptive_conc->current_limit());
            emit("ossfs2_cd_adaptive_concurrency_throttles_total",
                 raw->adaptive_conc->throttles());
            emit("ossfs2_cd_adaptive_concurrency_vegas_decreases_total",
                 raw->adaptive_conc->vegas_decreases());
          }
        });
  }
  return shared;
}

int init_cloud_drive_shared(const std::string &config_path,
                            const ObjStoreOptions &opts,
                            std::shared_ptr<CloudDriveShared> *out,
                            std::string *error) {
  CloudDriveConfig cfg;
  int r = load_cloud_drive_config(config_path, &cfg, error);
  if (r < 0) return r;
  if (cfg.ca_file.empty()) {
    const char *env = std::getenv("SSL_CERT_FILE");
    if (env) cfg.ca_file = env;
  }
  auto shared =
      make_cloud_drive_shared(cfg, config_path, opts.cloud_drive_journal_dir);
  if (!cfg.journal_dir.empty() && !shared->journal) {
    *error = "cannot initialize journal_dir " + cfg.journal_dir;
    return -EIO;
  }
  *out = std::move(shared);
  return 0;
}

CloudDriveStore::CloudDriveStore(std::shared_ptr<CloudDriveShared> shared,
                                 std::unique_ptr<ICloudDriveApi> api,
                                 const ObjStoreOptions &opts)
    : shared_(std::move(shared)), api_(std::move(api)), opts_(opts) {
  if (shared_ && shared_->pacer && api_) {
    api_->set_pacer(shared_->pacer);
  }
  if (shared_ && shared_->concurrency_limiter && api_) {
    api_->set_concurrency_limiter(shared_->concurrency_limiter);
  }
  if (shared_ && shared_->bw_limiter && api_) {
    api_->set_bandwidth_limiter(shared_->bw_limiter);
  }
  if (shared_ && shared_->hedged_reads && api_) {
    api_->set_hedged_read_coordinator(shared_->hedged_reads);
  }
  if (shared_ && shared_->adaptive_conc && api_) {
    api_->set_adaptive_concurrency(shared_->adaptive_conc);
  }
}

MemoryPressureMonitor::Level CloudDriveStore::check_memory_pressure() {
  auto lvl = MemoryPressureMonitor::instance().level();
  if (lvl == MemoryPressureMonitor::Level::kHigh && shared_) {
    uint64_t now = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    uint64_t prev = shared_->last_mem_trim_us.load(std::memory_order_acquire);
    if (prev == 0 || (now >= prev && (now - prev) >= 1000000ULL)) {
      if (shared_->last_mem_trim_us.compare_exchange_strong(
              prev, now, std::memory_order_acq_rel)) {
        size_t freed_buf = trim_io_buffer_pool(0);
        size_t evicted_meta =
            shared_->id_cache ? shared_->id_cache->trim_for_memory_pressure(0.25)
                              : 0;
        DECLARE_METRIC_VALUE(cd_mem_pressure_trim, Metric::kInternalMetrics, 0,
                             freed_buf, evicted_meta);
        LOG_WARN(
            "memory pressure high: trimmed IoBufferPool (` B) and IdPathCache (` entries)",
            freed_buf, evicted_meta);
      }
    }
  }
  return lvl;
}

std::string CloudDriveStore::canonicalize_path(
    std::string_view path, bool *had_trailing_slash) const {
  std::string norm = normalize_path(path, had_trailing_slash);
  if (shared_ && shared_->config.normalize_unicode_nfc) {
    norm = normalize_utf8_nfc_basic(norm);
  }
  return norm;
}

void CloudDriveStore::note_network_result(int r) const {
  if (!shared_ || !shared_->config.offline_fallback) return;
  if (r >= 0) {
    if (shared_->offline_mode.exchange(false, std::memory_order_acq_rel)) {
      LOG_INFO("cloud drive recovered from offline fallback mode");
    }
  } else if (is_network_error(r)) {
    if (!shared_->offline_mode.exchange(true, std::memory_order_acq_rel)) {
      LOG_WARN("cloud drive entering offline fallback mode (err=`)", r);
    }
  }
}

int CloudDriveStore::resolve_lost_and_found_child(std::string_view name,
                                                  DriveItem *out) {
  std::vector<DriveItem> orphans;
  int r = api_->list_orphans(&orphans);
  note_network_result(r);
  if (r < 0) return r;
  if (provider_allows_duplicate_names(api_->provider())) {
    disambiguate_duplicate_names(orphans);
  }
  bool found = false;
  for (auto &it : orphans) {
    if (!is_valid_posix_name(it.name)) continue;
    shared_->id_cache->put(join_path("/lost+found", it.name), it);
    if (!found && (it.name == name ||
                   (shared_->config.case_insensitive &&
                    ascii_equals_ignore_case(it.name, name)))) {
      *out = it;
      found = true;
    }
  }
  return found ? 0 : -ENOENT;
}

CloudDriveStore::~CloudDriveStore() {
  shutting_down_.store(true, std::memory_order_release);
  while (active_readaheads_.load(std::memory_order_acquire) > 0) {
    sleep_us(1000);
  }
}

bool CloudDriveStore::maybe_trigger_parallel_download(
    const DriveItem &item, const std::string &rc_key, uint64_t req_offset,
    uint64_t req_len) {
  if (!shared_ || !shared_->read_cache || !shared_->config.parallel_download ||
      shared_->config.parallel_download_concurrency <= 1 ||
      shared_->offline_mode.load(std::memory_order_acquire) ||
      !item.export_mime.empty() ||
      shutting_down_.load(std::memory_order_acquire)) {
    return false;
  }
  const uint64_t max_bytes =
      shared_->read_cache->max_bytes() > 0
          ? std::min(shared_->config.parallel_download_max_bytes,
                     shared_->read_cache->max_bytes())
          : shared_->config.parallel_download_max_bytes;
  if (item.size < shared_->config.parallel_download_threshold ||
      item.size > max_bytes) {
    return false;
  }
  auto mem_lvl = check_memory_pressure();
  if (mem_lvl == MemoryPressureMonitor::Level::kHigh) {
    return false;
  }

  const uint64_t bs = shared_->read_cache->block_size();
  const uint64_t req_end = req_offset + req_len;
  if (req_offset != 0 || req_end >= item.size) return false;

  const uint64_t start_blk = (req_end + bs - 1) / bs;
  const uint64_t start_off = start_blk * bs;
  if (start_off >= item.size) return false;

  auto missing = shared_->read_cache->find_missing_ranges(
      rc_key, item.size, start_off, item.size - start_off);
  if (missing.empty()) return false;

  size_t conc =
      std::clamp<size_t>(shared_->config.parallel_download_concurrency, 2, 16);
  if (shared_->adaptive_conc) {
    conc = std::clamp<size_t>(
        std::min(conc, shared_->adaptive_conc->current_limit()), 1, 16);
  }
  if (api_->provider() == Provider::kOneDrive) {
    uint64_t active =
        shared_->active_fg_downloads.load(std::memory_order_relaxed);
    uint64_t inf = 0;
    if (shared_->adaptive_conc) {
      inf = std::max(inf, shared_->adaptive_conc->in_flight());
    }
    if (shared_->concurrency_limiter) {
      inf = std::max(inf, shared_->concurrency_limiter->in_flight_global());
    }
    if (active >= 3 || inf >= 6) {
      return false;
    }
    if ((active >= 2 || inf >= 3) && conc > 2) {
      conc = 2;
    }
  }
  if (mem_lvl == MemoryPressureMonitor::Level::kElevated && conc > 2) {
    conc = std::max<size_t>(2, conc / 2);
  }
  const int max_active = std::max<int>(4, static_cast<int>(conc) * 2);
  if (active_readaheads_.load(std::memory_order_acquire) >= max_active) {
    return false;
  }

  {
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    if (!shared_->parallel_dl_inflight.insert(rc_key).second) {
      return true;  // Already downloading in parallel for this file version.
    }
  }

  // Split missing ranges into block-aligned work-stealing chunks so each worker
  // claims only its active chunk (never locking untouched distant blocks).
  uint64_t chunk_sz = shared_->config.parallel_download_chunk_size;
  if (chunk_sz < bs) chunk_sz = bs;
  chunk_sz = ((chunk_sz + bs - 1) / bs) * bs;
  if (chunk_sz > kMaxReadCacheFillBytes) {
    chunk_sz = (kMaxReadCacheFillBytes / bs) * bs;
    if (chunk_sz == 0) chunk_sz = bs;
  }
  // Ensure enough chunks to keep all workers busy on files near the threshold.
  uint64_t total_missing = 0;
  for (const auto &[goff, glen] : missing) total_missing += glen;
  uint64_t target_chunk =
      (((total_missing + conc - 1) / conc) + bs - 1) / bs * bs;
  if (target_chunk >= bs && target_chunk < chunk_sz) {
    chunk_sz = target_chunk;
  }

  struct ParallelState {
    std::vector<std::pair<uint64_t, uint64_t>> tasks;
    std::atomic<size_t> next_idx{0};
    std::atomic<int> workers_left{0};
    std::atomic<uint64_t> bytes_committed{0};
  };
  auto st = std::make_shared<ParallelState>();
  for (const auto &[goff, glen] : missing) {
    uint64_t cur = goff;
    uint64_t end = goff + glen;
    while (cur < end) {
      uint64_t step = std::min<uint64_t>(chunk_sz, end - cur);
      st->tasks.emplace_back(cur, step);
      cur += step;
    }
  }
  if (st->tasks.empty()) {
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    shared_->parallel_dl_inflight.erase(rc_key);
    return false;
  }

  const size_t nworkers = std::min(conc, st->tasks.size());
  st->workers_left.store(static_cast<int>(nworkers), std::memory_order_relaxed);
  LOG_DEBUG("starting parallel download for ` (size=`, tasks=`, workers=`)",
            item.name, item.size, st->tasks.size(), nworkers);

  auto make_worker = [this, item, rc_key, bs, st]() {
    DEFER({
      if (st->workers_left.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        {
          std::lock_guard<std::mutex> lk(shared_->ra_mu);
          shared_->parallel_dl_inflight.erase(rc_key);
        }
        uint64_t committed = st->bytes_committed.load(std::memory_order_relaxed);
        if (committed > 0) {
          DECLARE_METRIC_VALUE(cd_read_cache_parallel_download,
                               Metric::kInternalMetrics, 0, committed, 1);
        }
      }
      active_readaheads_.fetch_sub(1, std::memory_order_release);
    });
    OssFileSystem::ScopedBackgroundIo bg_scope;

    while (!shutting_down_.load(std::memory_order_acquire) &&
           !shared_->shutting_down.load(std::memory_order_acquire)) {
      size_t idx = st->next_idx.fetch_add(1, std::memory_order_relaxed);
      if (idx >= st->tasks.size()) break;
      const uint64_t toff = st->tasks[idx].first;
      const uint64_t tlen = st->tasks[idx].second;
      if (tlen == 0 || toff >= item.size) continue;
      const uint64_t sb = toff / bs;
      const uint64_t eb = (toff + tlen - 1) / bs;

      std::vector<uint64_t> claimed;
      for (uint64_t b = sb; b <= eb; ++b) {
        if (shared_->read_cache->try_begin_prefetch(rc_key, item.size, b)) {
          claimed.push_back(b);
        }
      }
      if (claimed.empty()) continue;
      DEFER({
        for (uint64_t b : claimed) {
          shared_->read_cache->end_prefetch(rc_key, b);
        }
      });

      size_t ci = 0;
      while (ci < claimed.size() &&
             !shutting_down_.load(std::memory_order_acquire)) {
        uint64_t run_start_blk = claimed[ci];
        uint64_t run_end_blk = run_start_blk;
        while (ci + 1 < claimed.size() &&
               claimed[ci + 1] == run_end_blk + 1) {
          run_end_blk = claimed[++ci];
        }
        ci++;

        uint64_t run_off = run_start_blk * bs;
        uint64_t run_end =
            std::min<uint64_t>(item.size, (run_end_blk + 1) * bs);
        uint64_t run_len = run_end - run_off;
        SparseReadCache::DirectWriteHandle dwh;
        if (shared_->read_cache->begin_direct_write(
                rc_key, item.effective_id(), item.size, run_off, run_len,
                &dwh) != 0) {
          return;
        }
        FdSink fsink(dwh.fd, static_cast<off_t>(run_off), run_len);
        ssize_t got = api_->download(item, run_off, run_len, &fsink);
        if (got == static_cast<ssize_t>(run_len) &&
            !shutting_down_.load(std::memory_order_acquire)) {
          if (shared_->read_cache->commit_direct_write(
                  &dwh, static_cast<uint64_t>(got)) == 0) {
            st->bytes_committed.fetch_add(run_len, std::memory_order_relaxed);
          }
        } else {
          shared_->read_cache->abort_direct_write(&dwh);
          if (got < 0) return;  // Stop this worker on network/rate error.
        }
      }
    }
  };

  if (photon::CURRENT != nullptr) {
    for (size_t w = 0; w < nworkers; ++w) {
      active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
      photon::thread_create11(make_worker);
    }
  } else {
    std::vector<std::thread> ths;
    ths.reserve(nworkers);
    for (size_t w = 0; w < nworkers; ++w) {
      active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
      ths.emplace_back(make_worker);
    }
    for (auto &t : ths) t.join();
  }
  return true;
}

bool CloudDriveStore::should_hint_small_file_prefetch(std::string_view path) {
  if (!shared_ || !shared_->read_cache ||
      !shared_->config.small_file_prefetch ||
      shared_->config.small_file_prefetch_count == 0 ||
      shared_->offline_mode.load(std::memory_order_acquire) ||
      shutting_down_.load(std::memory_order_acquire)) {
    return false;
  }
  const std::string norm = canonicalize_path(path);
  std::string_view parent_sv, name_sv;
  split_path(norm, &parent_sv, &name_sv);
  if (name_sv.empty()) return false;

  std::lock_guard<std::mutex> lk(shared_->ra_mu);
  if (shared_->sf_streak < 2 || shared_->sf_last_dir != parent_sv ||
      shared_->sf_next_trigger_name.empty()) {
    return false;
  }
  if (name_sv < shared_->sf_next_trigger_name) {
    return false;
  }
  // Claim this trigger window so only one reader dispatches the background
  // prefetch wave.
  shared_->sf_next_trigger_name.clear();
  return true;
}

void CloudDriveStore::hint_small_file_prefetch(std::string_view path) {
  if (!shared_ || !shared_->read_cache ||
      !shared_->config.small_file_prefetch ||
      shared_->offline_mode.load(std::memory_order_acquire) ||
      shutting_down_.load(std::memory_order_acquire)) {
    return;
  }
  const std::string norm = canonicalize_path(path);
  DriveItem item;
  if (shared_->id_cache->lookup(norm, &item) !=
      IdPathCache::LookupStatus::kHit) {
    return;
  }
  if (item.is_dir || item.size == 0) return;
  maybe_trigger_small_file_prefetch(norm, item, 0, /*from_hint=*/true);
}

bool CloudDriveStore::maybe_trigger_small_file_prefetch(
    const std::string &norm_path, const DriveItem &item, uint64_t req_offset,
    bool from_hint) {
  if (!shared_ || !shared_->read_cache ||
      !shared_->config.small_file_prefetch ||
      shared_->config.small_file_prefetch_count == 0 ||
      shared_->offline_mode.load(std::memory_order_acquire) ||
      !item.export_mime.empty() || item.is_dir || item.size == 0 ||
      req_offset != 0 ||
      item.size > shared_->config.small_file_prefetch_max_size ||
      shutting_down_.load(std::memory_order_acquire)) {
    return false;
  }

  std::string_view parent_sv, name_sv;
  split_path(norm_path, &parent_sv, &name_sv);
  if (name_sv.empty()) return false;
  auto mem_lvl = check_memory_pressure();
  if (mem_lvl == MemoryPressureMonitor::Level::kHigh) return false;
  const std::string parent(parent_sv);
  const std::string name(name_sv);

  size_t conc = std::clamp<size_t>(
      shared_->config.small_file_prefetch_concurrency, 1, 16);
  if (shared_->adaptive_conc) {
    conc = std::clamp<size_t>(
        std::min(conc, shared_->adaptive_conc->current_limit()), 1, 16);
  }
  if (mem_lvl == MemoryPressureMonitor::Level::kElevated && conc > 1) {
    conc = std::max<size_t>(1, conc / 2);
  }
  const int max_active = std::max<int>(4, static_cast<int>(conc) * 2);
  const bool run_async = (photon::CURRENT != nullptr);

  {
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    if (!from_hint) {
      if (parent == shared_->sf_last_dir) {
        if (name != shared_->sf_last_name) {
          if (name > shared_->sf_last_name) {
            if (shared_->sf_streak < 1000) shared_->sf_streak++;
          } else {
            shared_->sf_streak = 1;
            shared_->sf_next_trigger_name.clear();
          }
          shared_->sf_last_name = name;
        }
      } else {
        shared_->sf_last_dir = parent;
        shared_->sf_last_name = name;
        shared_->sf_streak = 1;
        shared_->sf_next_trigger_name.clear();
      }
      if (shared_->sf_streak < 2) return false;
      if (!shared_->sf_next_trigger_name.empty() &&
          name < shared_->sf_next_trigger_name) {
        return false;
      }
    } else {
      if (parent != shared_->sf_last_dir || shared_->sf_streak < 2) {
        return false;
      }
      if (name > shared_->sf_last_name) {
        shared_->sf_last_name = name;
      }
    }
    if (active_readaheads_.load(std::memory_order_acquire) >= max_active) {
      return false;
    }
    if (run_async) {
      if (!shared_->sf_discovering_dirs.insert(parent).second) {
        return false;
      }
    }
  }

  if (run_async) {
    // Offload sibling listing/sort/cache-probe and Baidu prefetch_download_urls
    // RPC to a background Photon coroutine so the foreground read path pays
    // only the O(1) streak check above.
    active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
    photon::thread_create11([this, parent, name, conc]() {
      DEFER({
        {
          std::lock_guard<std::mutex> lk(shared_->ra_mu);
          shared_->sf_discovering_dirs.erase(parent);
        }
        active_readaheads_.fetch_sub(1, std::memory_order_release);
      });
      if (shutting_down_.load(std::memory_order_acquire) ||
          shared_->shutting_down.load(std::memory_order_acquire)) {
        return;
      }
      OssFileSystem::ScopedBackgroundIo bg_scope;
      run_small_file_prefetch_discovery(parent, name, conc);
    });
    return true;
  }

  return run_small_file_prefetch_discovery(parent, name, conc);
}

bool CloudDriveStore::run_small_file_prefetch_discovery(
    const std::string &parent, const std::string &name, size_t conc) {
  shared_->sf_discovery_runs.fetch_add(1, std::memory_order_relaxed);

  const uint64_t max_sz = shared_->config.small_file_prefetch_max_size;
  const uint64_t rc_max = shared_->read_cache->max_bytes();
  const size_t want_count =
      std::clamp<size_t>(shared_->config.small_file_prefetch_count, 1, 64);
  const size_t max_probe = want_count * 2;
  const size_t max_raw_steps = std::max<size_t>(max_probe * 8, 256);

  // Seek directly past `name` in O(log N) so directories with >4096 cached
  // children never truncate prefetch discovery or sort thousands of siblings.
  std::vector<DriveItem> siblings;
  siblings.reserve(std::min<size_t>(max_raw_steps, 256));
  shared_->id_cache->list_cached_dir_children_after(parent, name, &siblings,
                                                    max_raw_steps);
  if (siblings.empty()) {
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    if (shared_->sf_last_dir == parent) {
      shared_->sf_next_trigger_name = "\xff";
    }
    return false;
  }

  auto it = siblings.begin();

  struct SiblingTask {
    DriveItem item;
    std::string rc_key;
  };
  auto tasks = std::make_shared<std::vector<SiblingTask>>();
  tasks->reserve(want_count);
  std::vector<std::string> scanned_eligible_names;
  scanned_eligible_names.reserve(max_probe);
  std::string last_raw_name;
  size_t raw_steps = 0;

  const std::string prefix = (parent == "/") ? "/" : (parent + "/");
  for (; it != siblings.end() && tasks->size() < want_count &&
         scanned_eligible_names.size() < max_probe &&
         raw_steps < max_raw_steps;
       ++it, ++raw_steps) {
    const DriveItem &sib = *it;
    last_raw_name = sib.name;
    if (sib.is_dir || sib.size == 0 || sib.size > max_sz ||
        !sib.export_mime.empty()) {
      continue;
    }
    if (rc_max > 0 && sib.size > rc_max / 4) continue;
    scanned_eligible_names.push_back(sib.name);
    if (shared_->journal &&
        shared_->journal->has_active_for_path(prefix + sib.name)) {
      continue;
    }
    std::string s_key = SparseReadCache::make_key(
        api_->provider(), sib.effective_id(), sib.version);
    if (shared_->read_cache->find_missing_ranges(s_key, sib.size, 0, sib.size)
            .empty()) {
      continue;
    }
    bool inserted = false;
    {
      std::lock_guard<std::mutex> lk(shared_->ra_mu);
      inserted = shared_->sf_inflight.insert(s_key).second;
    }
    if (!inserted) continue;
    tasks->push_back(SiblingTask{sib, std::move(s_key)});
  }

  if (tasks->empty()) {
    // Advance sf_next_trigger_name even when all probed siblings are already
    // warm/ineligible so subsequent warm reads skip O(N log N) re-discovery.
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    if (shared_->sf_last_dir == parent) {
      if (it == siblings.end()) {
        shared_->sf_next_trigger_name = "\xff";
      } else if (!scanned_eligible_names.empty()) {
        shared_->sf_next_trigger_name =
            scanned_eligible_names[scanned_eligible_names.size() / 2];
      } else if (!last_raw_name.empty()) {
        shared_->sf_next_trigger_name = last_raw_name;
      }
    }
    return false;
  }

  {
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    if (shared_->sf_last_dir == parent) {
      shared_->sf_next_trigger_name =
          (*tasks)[tasks->size() / 2].item.name;
    }
  }

  // On Baidu official mode, batch-warm download URLs for the prefetch batch
  // upfront before workers fan out.
  if (api_->provider() == Provider::kBaidu &&
      (shared_->config.download_api.empty() ||
       shared_->config.download_api == "official")) {
    std::vector<DriveItem> batch;
    batch.reserve(tasks->size());
    for (const auto &t : *tasks) {
      if (t.item.fs_id > 0 && !api_->has_cached_download_url(t.item)) {
        batch.push_back(t.item);
      }
    }
    if (!batch.empty()) {
      api_->prefetch_download_urls(batch);
    }
  }

  const uint64_t bs = shared_->read_cache->block_size();
  const size_t nworkers = std::min(conc, tasks->size());
  auto next_idx = std::make_shared<std::atomic<size_t>>(0);
  auto workers_left =
      std::make_shared<std::atomic<int>>(static_cast<int>(nworkers));
  auto bytes_committed = std::make_shared<std::atomic<uint64_t>>(0);
  auto files_committed = std::make_shared<std::atomic<uint64_t>>(0);

  LOG_DEBUG("starting small-file sibling prefetch in ` (after `, files=`, workers=`)",
            parent, name, tasks->size(), nworkers);

  auto make_worker = [this, bs, tasks, next_idx, workers_left, bytes_committed,
                      files_committed]() {
    DEFER({
      if (workers_left->fetch_sub(1, std::memory_order_acq_rel) == 1) {
        // Erase any unconsumed tasks if stopped early during shutdown.
        size_t start_rem = next_idx->load(std::memory_order_relaxed);
        if (start_rem < tasks->size()) {
          std::lock_guard<std::mutex> lk(shared_->ra_mu);
          for (size_t i = start_rem; i < tasks->size(); ++i) {
            shared_->sf_inflight.erase((*tasks)[i].rc_key);
          }
        }
        uint64_t committed = bytes_committed->load(std::memory_order_relaxed);
        uint64_t nfiles = files_committed->load(std::memory_order_relaxed);
        if (committed > 0) {
          DECLARE_METRIC_VALUE(cd_read_cache_small_file_prefetch,
                               Metric::kInternalMetrics, 0, committed, nfiles);
        }
      }
      active_readaheads_.fetch_sub(1, std::memory_order_release);
    });
    OssFileSystem::ScopedBackgroundIo bg_scope;

    while (!shutting_down_.load(std::memory_order_acquire) &&
           !shared_->shutting_down.load(std::memory_order_acquire)) {
      size_t idx = next_idx->fetch_add(1, std::memory_order_relaxed);
      if (idx >= tasks->size()) break;
      const auto &task = (*tasks)[idx];
      DEFER({
        std::lock_guard<std::mutex> lk(shared_->ra_mu);
        shared_->sf_inflight.erase(task.rc_key);
      });

      const uint64_t last_blk = (task.item.size - 1) / bs;
      std::vector<uint64_t> claimed;
      claimed.reserve(static_cast<size_t>(last_blk + 1));
      for (uint64_t b = 0; b <= last_blk; ++b) {
        if (shared_->read_cache->try_begin_prefetch(task.rc_key, task.item.size,
                                                    b)) {
          claimed.push_back(b);
        }
      }
      if (claimed.empty()) continue;
      DEFER({
        for (uint64_t b : claimed) {
          shared_->read_cache->end_prefetch(task.rc_key, b);
        }
      });

      if (claimed.size() != last_blk + 1) {
        // Partially claimed by another concurrent reader; skip to avoid
        // redundant range splitting for tiny files.
        continue;
      }

      SparseReadCache::DirectWriteHandle dwh;
      if (shared_->read_cache->begin_direct_write(
              task.rc_key, task.item.effective_id(), task.item.size, 0,
              task.item.size, &dwh) != 0) {
        return;
      }
      FdSink fsink(dwh.fd, 0, task.item.size);
      ssize_t got = api_->download(task.item, 0, task.item.size, &fsink);
      if (got == static_cast<ssize_t>(task.item.size) &&
          !shutting_down_.load(std::memory_order_acquire)) {
        if (shared_->read_cache->commit_direct_write(
                &dwh, static_cast<uint64_t>(got)) == 0) {
          bytes_committed->fetch_add(task.item.size, std::memory_order_relaxed);
          files_committed->fetch_add(1, std::memory_order_relaxed);
        }
      } else {
        shared_->read_cache->abort_direct_write(&dwh);
        if (got < 0) return;
      }
    }
  };

  if (photon::CURRENT != nullptr) {
    for (size_t w = 0; w < nworkers; ++w) {
      active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
      photon::thread_create11(make_worker);
    }
  } else {
    std::vector<std::thread> ths;
    ths.reserve(nworkers);
    for (size_t w = 0; w < nworkers; ++w) {
      active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
      ths.emplace_back(make_worker);
    }
    for (auto &t : ths) t.join();
  }
  return true;
}

void CloudDriveStore::maybe_trigger_read_ahead(const std::string &norm_path,
                                               const DriveItem &item,
                                               const std::string &rc_key,
                                               uint64_t req_offset,
                                               uint64_t req_len) {
  if (!shared_ || !shared_->read_cache ||
      shutting_down_.load(std::memory_order_acquire)) {
    return;
  }
  if (maybe_trigger_parallel_download(item, rc_key, req_offset, req_len)) {
    return;
  }
  maybe_trigger_small_file_prefetch(norm_path, item, req_offset,
                                    /*from_hint=*/false);
  if (shared_->config.read_cache_read_ahead == 0) {
    return;
  }
  auto mem_lvl = check_memory_pressure();
  if (mem_lvl == MemoryPressureMonitor::Level::kHigh) {
    return;
  }
  const uint64_t bs = shared_->read_cache->block_size();
  const uint64_t req_end = req_offset + req_len;
  bool sequential = (req_offset == 0);
  {
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    if (!sequential && shared_->ra_last_key == rc_key &&
        req_offset >= shared_->ra_last_end &&
        req_offset <= shared_->ra_last_end + bs) {
      sequential = true;
    }
    shared_->ra_last_key = rc_key;
    shared_->ra_last_end = req_end;
  }
  if (!sequential || req_end >= item.size) return;
  if (active_readaheads_.load(std::memory_order_acquire) >= 2) return;

  const uint64_t ra_bytes = shared_->config.read_cache_read_ahead;
  const uint64_t next_blk = (req_end + bs - 1) / bs;
  const uint64_t ra_blocks = std::max<uint64_t>(1, (ra_bytes + bs - 1) / bs);
  const uint64_t max_fill = std::min<uint64_t>(
      kMaxReadCacheFillBytes,
      shared_->read_cache->max_bytes() > 0 ? shared_->read_cache->max_bytes()
                                           : kMaxReadCacheFillBytes);

  std::vector<uint64_t> claimed_blks;
  uint64_t span_start = 0;
  uint64_t span_end = 0;
  for (uint64_t b = next_blk; b < next_blk + ra_blocks; b++) {
    uint64_t off = b * bs;
    if (off >= item.size) break;
    uint64_t end = std::min<uint64_t>(item.size, off + bs);
    uint64_t cand_len = claimed_blks.empty() ? (end - off) : (end - span_start);
    if (cand_len > max_fill) break;
    if (!shared_->read_cache->try_begin_prefetch(rc_key, item.size, b)) {
      if (!claimed_blks.empty()) break;
      continue;
    }
    if (claimed_blks.empty()) span_start = off;
    span_end = end;
    claimed_blks.push_back(b);
  }
  if (claimed_blks.empty()) return;

  auto run_prefetch = [this, item, rc_key, span_start, span_end,
                       claimed_blks = std::move(claimed_blks)]() {
    DEFER({
      for (uint64_t b : claimed_blks) {
        shared_->read_cache->end_prefetch(rc_key, b);
      }
      active_readaheads_.fetch_sub(1, std::memory_order_release);
    });
    if (shutting_down_.load(std::memory_order_acquire)) return;
    OssFileSystem::ScopedBackgroundIo bg_scope;
    const uint64_t span_len = span_end - span_start;
    SparseReadCache::DirectWriteHandle dwh;
    if (shared_->read_cache->begin_direct_write(
            rc_key, item.effective_id(), item.size, span_start, span_len,
            &dwh) == 0) {
      FdSink fsink(dwh.fd, static_cast<off_t>(span_start), span_len);
      ssize_t got = api_->download(item, span_start, span_len, &fsink);
      if (got == static_cast<ssize_t>(span_len) &&
          !shutting_down_.load(std::memory_order_acquire)) {
        shared_->read_cache->commit_direct_write(&dwh,
                                                 static_cast<uint64_t>(got));
        DECLARE_METRIC_VALUE(cd_read_cache_readahead, Metric::kInternalMetrics,
                             0, span_len, 1);
      } else {
        shared_->read_cache->abort_direct_write(&dwh);
      }
    }
  };

  active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
  if (photon::CURRENT != nullptr) {
    photon::thread_create11(std::move(run_prefetch));
  } else {
    run_prefetch();
  }
}

void CloudDriveStore::maybe_trigger_footer_prefetch(const DriveItem &item,
                                                    const std::string &rc_key) {
  if (!shared_ || !shared_->read_cache ||
      shared_->config.footer_prefetch_size == 0 || !item.export_mime.empty() ||
      item.size <= shared_->config.footer_prefetch_size ||
      shutting_down_.load(std::memory_order_acquire)) {
    return;
  }
  const uint64_t footer_sz = shared_->config.footer_prefetch_size;
  const uint64_t footer_off = item.size - footer_sz;
  if (shared_->read_cache->has_range(rc_key, item.size, footer_off,
                                     footer_sz)) {
    shared_->read_cache->pin_footer(rc_key);
    return;
  }
  if (check_memory_pressure() == MemoryPressureMonitor::Level::kHigh) {
    return;
  }
  {
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    if (shared_->footer_prefetched.count(rc_key) != 0) return;
    if (shared_->footer_prefetched.size() >= 4096) {
      shared_->footer_prefetched.clear();
    }
    shared_->footer_prefetched.insert(rc_key);
  }

  const uint64_t bs = shared_->read_cache->block_size();
  const uint64_t start_blk = footer_off / bs;
  const uint64_t end_blk = (item.size - 1) / bs;
  std::vector<uint64_t> claimed;
  for (uint64_t b = start_blk; b <= end_blk; ++b) {
    if (shared_->read_cache->try_begin_prefetch(rc_key, item.size, b)) {
      claimed.push_back(b);
    }
  }
  if (claimed.empty()) {
    shared_->read_cache->pin_footer(rc_key);
    return;
  }

  const uint64_t span_off = claimed.front() * bs;
  const uint64_t span_end =
      std::min<uint64_t>(item.size, (claimed.back() + 1) * bs);
  const uint64_t span_len = span_end - span_off;

  auto run_footer = [this, item, rc_key, span_off, span_len,
                     claimed = std::move(claimed)]() {
    DEFER({
      for (uint64_t b : claimed) {
        shared_->read_cache->end_prefetch(rc_key, b);
      }
      active_readaheads_.fetch_sub(1, std::memory_order_release);
    });
    if (shutting_down_.load(std::memory_order_acquire)) return;
    OssFileSystem::ScopedBackgroundIo bg_scope;
    SparseReadCache::DirectWriteHandle dwh;
    if (shared_->read_cache->begin_direct_write(
            rc_key, item.effective_id(), item.size, span_off, span_len,
            &dwh) == 0) {
      FdSink fsink(dwh.fd, static_cast<off_t>(span_off), span_len);
      ssize_t got = api_->download(item, span_off, span_len, &fsink);
      if (got == static_cast<ssize_t>(span_len) &&
          !shutting_down_.load(std::memory_order_acquire)) {
        if (shared_->read_cache->commit_direct_write(
                &dwh, static_cast<uint64_t>(got)) == 0) {
          shared_->read_cache->pin_footer(rc_key);
          shared_->footer_prefetches.fetch_add(1, std::memory_order_relaxed);
        }
      } else {
        shared_->read_cache->abort_direct_write(&dwh);
      }
    }
  };

  active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
  if (photon::CURRENT != nullptr) {
    photon::thread_create11(std::move(run_footer));
  } else {
    run_footer();
  }
}

void CloudDriveStore::maybe_trigger_metadata_prefetch(
    const std::string &parent_norm, const std::vector<DriveItem> &children) {
  if (!shared_ || !shared_->config.metadata_prefetch ||
      shutting_down_.load(std::memory_order_acquire) || is_offline() ||
      check_memory_pressure() == MemoryPressureMonitor::Level::kHigh) {
    return;
  }
  constexpr size_t kMaxSubdirsPerList = 4;
  std::vector<std::pair<std::string, DriveItem>> targets;
  targets.reserve(kMaxSubdirsPerList);
  for (const auto &it : children) {
    if (!it.is_dir || it.is_empty_dir || !is_valid_posix_name(it.name)) {
      continue;
    }
    std::string child_path = join_path(parent_norm, it.name);
    if (shared_->is_ignored_path(child_path)) continue;
    std::vector<DriveItem> existing;
    if (shared_->id_cache->list_complete_dir(child_path, &existing)) {
      continue;
    }
    {
      std::lock_guard<std::mutex> lk(shared_->swr_mu);
      if (shared_->meta_prefetch_inflight.size() >= 32) break;
      if (!shared_->meta_prefetch_inflight.insert(child_path).second) continue;
    }
    targets.emplace_back(std::move(child_path), it);
    if (targets.size() >= kMaxSubdirsPerList) break;
  }
  if (targets.empty()) return;

  auto run_meta_prefetch = [this, targets = std::move(targets)]() {
    DEFER({
      {
        std::lock_guard<std::mutex> lk(shared_->swr_mu);
        for (const auto &kv : targets) {
          shared_->meta_prefetch_inflight.erase(kv.first);
        }
      }
      active_readaheads_.fetch_sub(1, std::memory_order_release);
    });
    OssFileSystem::ScopedBackgroundIo bg_scope;
    for (const auto &[sub_path, sub_dir] : targets) {
      if (shutting_down_.load(std::memory_order_acquire)) break;
      if (!sub_dir.remote_drive_id.empty() || !sub_dir.resource_key.empty()) {
        api_->register_item_context(sub_dir);
      }
      if (provider_allows_duplicate_names(api_->provider())) {
        std::vector<DriveItem> sub_items;
        if (list_all_children_disambiguated(sub_path, sub_dir.effective_id(),
                                            &sub_items) == 0) {
          shared_->meta_prefetch_runs.fetch_add(1, std::memory_order_relaxed);
        }
      } else {
        const uint64_t start_gen = shared_->id_cache->dir_generation(sub_path);
        std::string pt;
        std::vector<DriveItem> all_valid;
        bool incomplete = false;
        int rr = 0;
        do {
          std::vector<DriveItem> page;
          rr = api_->list_children(sub_dir.id, &page, &pt, 0);
          if (rr < 0) break;
          if (api_->last_list_incomplete()) incomplete = true;
          for (auto &c : page) {
            if (is_valid_posix_name(c.name)) {
              all_valid.push_back(std::move(c));
            }
          }
        } while (!pt.empty() && !shutting_down_.load(std::memory_order_acquire));
        if (rr == 0 && !incomplete) {
          shared_->id_cache->sync_dir_children(sub_path, all_valid, start_gen,
                                               /*check_gen=*/true);
          shared_->meta_prefetch_runs.fetch_add(1, std::memory_order_relaxed);
        }
      }
    }
  };

  active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
  if (photon::CURRENT != nullptr) {
    photon::thread_create11(std::move(run_meta_prefetch));
  } else {
    run_meta_prefetch();
  }
}

ssize_t CloudDriveStore::download_range_coalesced(
    const DriveItem &item, const std::string &norm, uint64_t offset,
    size_t count, const struct iovec *iov, int iovcnt, bool *coalesced_out) {
  if (coalesced_out) *coalesced_out = false;
  constexpr size_t kMaxCoalesceReqBytes = 2ULL * 1024 * 1024;
  constexpr uint64_t kMaxCoalesceMergedBytes = 8ULL * 1024 * 1024;
  const uint64_t gap = shared_->config.range_coalesce_gap_bytes;
  if (gap == 0 || count == 0 || count > kMaxCoalesceReqBytes ||
      !item.export_mime.empty()) {
    return -EAGAIN;
  }

  const std::string key = item.effective_id() + "|" + item.version;
  const auto now = std::chrono::steady_clock::now();
  const auto window_dur =
      std::chrono::milliseconds(shared_->config.range_coalesce_window_ms);

  auto my_req = std::make_shared<CloudDriveShared::RangeCoalesceReq>();
  my_req->offset = offset;
  my_req->length = count;

  std::shared_ptr<CloudDriveShared::RangeCoalesceWindow> win;
  bool is_leader = false;
  {
    std::lock_guard<std::mutex> lk(shared_->coalesce_mu);
    auto it = shared_->coalesce_pending.find(key);
    if (it != shared_->coalesce_pending.end()) {
      win = it->second;
      win->reqs.push_back(my_req);
    } else {
      win = std::make_shared<CloudDriveShared::RangeCoalesceWindow>();
      win->key = key;
      win->deadline = now + window_dur;
      win->reqs.push_back(my_req);
      shared_->coalesce_pending[key] = win;
      is_leader = true;
    }
  }

  if (is_leader) {
    while (std::chrono::steady_clock::now() < win->deadline) {
      if (photon::CURRENT != nullptr) {
        photon::thread_usleep(1000);
      } else {
        std::this_thread::sleep_until(win->deadline);
      }
    }
    std::vector<std::shared_ptr<CloudDriveShared::RangeCoalesceReq>> batch_reqs;
    {
      std::lock_guard<std::mutex> lk(shared_->coalesce_mu);
      auto it = shared_->coalesce_pending.find(key);
      if (it != shared_->coalesce_pending.end() && it->second == win) {
        shared_->coalesce_pending.erase(it);
      }
      batch_reqs = std::move(win->reqs);
    }

    // Sort by offset and group consecutive ranges separated by <= gap
    // (arrival-order independent!).
    std::sort(batch_reqs.begin(), batch_reqs.end(),
              [](const auto &a, const auto &b) {
                return a->offset < b->offset;
              });

    size_t idx = 0;
    while (idx < batch_reqs.size()) {
      size_t start_idx = idx;
      uint64_t span_off = batch_reqs[idx]->offset;
      uint64_t span_end = batch_reqs[idx]->offset + batch_reqs[idx]->length;
      idx++;
      while (idx < batch_reqs.size()) {
        uint64_t next_off = batch_reqs[idx]->offset;
        uint64_t next_end = next_off + batch_reqs[idx]->length;
        uint64_t cand_end = std::max(span_end, next_end);
        if (next_off <= span_end + gap &&
            (cand_end - span_off) <= kMaxCoalesceMergedBytes) {
          span_end = cand_end;
          idx++;
        } else {
          break;
        }
      }
      const size_t group_sz = idx - start_idx;
      const uint64_t fetch_len = span_end - span_off;
      std::string buf(static_cast<size_t>(fetch_len), '\0');
      struct iovec biov {
        buf.data(), buf.size()
      };
      IovecSink bsink(&biov, 1);
      ssize_t got = api_->download(item, span_off, fetch_len, &bsink);
      note_network_result(got < 0 ? static_cast<int>(got) : 0);
      if (got >= 0 && group_sz > 1) {
        shared_->coalesced_reads_merged.fetch_add(group_sz,
                                                  std::memory_order_relaxed);
        shared_->coalesced_rpcs_saved.fetch_add(group_sz - 1,
                                                std::memory_order_relaxed);
      }
      for (size_t j = start_idx; j < idx; ++j) {
        auto &r = batch_reqs[j];
        std::lock_guard<std::mutex> rlk(r->mu);
        if (got < 0) {
          r->result = got;
        } else {
          uint64_t rel = r->offset - span_off;
          if (rel >= static_cast<uint64_t>(got)) {
            r->result = 0;
          } else {
            size_t avail = std::min<size_t>(
                r->length, static_cast<size_t>(got) - static_cast<size_t>(rel));
            r->data.assign(buf.data() + rel, avail);
            r->result = static_cast<ssize_t>(avail);
          }
        }
        r->done = true;
        r->cv.notify_all();
      }
    }
  } else {
    if (photon::CURRENT != nullptr) {
      while (true) {
        {
          std::lock_guard<std::mutex> rlk(my_req->mu);
          if (my_req->done) break;
        }
        photon::thread_usleep(500);
      }
    } else {
      std::unique_lock<std::mutex> rlk(my_req->mu);
      my_req->cv.wait(rlk, [&]() { return my_req->done; });
    }
  }

  if (coalesced_out) *coalesced_out = true;
  if (my_req->result < 0) return my_req->result;
  if (static_cast<size_t>(my_req->result) != count) {
    LOG_ERROR("unexpected coalesced range size for `, off `, expected `, got `",
              norm, offset, count, my_req->result);
    return -EINVAL;
  }
  size_t copied = 0;
  for (int i = 0; i < iovcnt && copied < my_req->data.size(); ++i) {
    size_t step = std::min<size_t>(iov[i].iov_len, my_req->data.size() - copied);
    std::memcpy(iov[i].iov_base, my_req->data.data() + copied, step);
    copied += step;
  }
  return static_cast<ssize_t>(copied);
}

void CloudDriveStore::wait_for_preceding_direct_read(const std::string &norm,
                                                     uint64_t offset) {
  if (offset == 0 || shared_->config.read_wait_ms == 0) return;
  auto has_preceding_locked = [&]() -> bool {
    auto it = shared_->inflight_reads.find(norm);
    if (it == shared_->inflight_reads.end()) return false;
    for (const auto &[s, e] : it->second) {
      if (e == offset || (s < offset && e > offset)) return true;
    }
    return false;
  };
  auto deadline = std::chrono::steady_clock::now() +
                  std::chrono::milliseconds(shared_->config.read_wait_ms);
  while (true) {
    {
      std::unique_lock<std::mutex> lk(shared_->inflight_read_mu);
      if (!has_preceding_locked()) return;
      auto now = std::chrono::steady_clock::now();
      if (now >= deadline) return;
      if (photon::CURRENT == nullptr) {
        shared_->inflight_reads_cv.wait_until(lk, deadline);
        continue;
      }
    }
    if (std::chrono::steady_clock::now() >= deadline) return;
    photon::thread_usleep(1000);
  }
}

void CloudDriveStore::maybe_trigger_baidu_sibling_dlink_prefetch(
    const std::string &norm, const DriveItem &item) {
  if (!shared_ || !api_ || api_->provider() != Provider::kBaidu) return;
  if (!shared_->config.download_api.empty() &&
      shared_->config.download_api != "official") {
    return;
  }
  if (item.is_dir || item.fs_id == 0 ||
      shutting_down_.load(std::memory_order_acquire)) {
    return;
  }
  if (api_->has_cached_download_url(item)) return;

  std::string_view parent_sv, name_sv;
  split_path(norm, &parent_sv, &name_sv);
  std::string parent(parent_sv);
  std::string name(name_sv);

  std::vector<DriveItem> siblings;
  shared_->id_cache->list_cached_dir_children(parent, &siblings, 100);
  std::vector<DriveItem> meta_batch;
  std::vector<DriveItem> siblings_only;
  meta_batch.reserve(siblings.size() + 1);
  siblings_only.reserve(siblings.size());
  // Put the requested item first so Phase 1 batch filemetas immediately skips
  // the RPC if items[0] already has a cached raw dlink.
  meta_batch.push_back(item);
  for (const auto &sib : siblings) {
    if (!sib.is_dir && sib.fs_id > 0 && sib.id != item.id &&
        !api_->has_cached_download_url(sib)) {
      meta_batch.push_back(sib);
      siblings_only.push_back(sib);
    }
  }

  // Phase 1 (foreground, 1 single cheap filemetas RPC, 0 sibling 302 redirects):
  // Fetch raw dlinks for [item + up to 99 siblings] at the exact same 1-RTT
  // cost as fetching item alone, preserving filemetas_calls == 1 for directory
  // traversals without stalling single-file cold reads on 12x HEAD->302 hops.
  if (meta_batch.size() > 1) {
    (void)api_->prefetch_download_urls(meta_batch,
                                       /*warmup_cdn_redirects=*/false);
  }

  // Phase 2 (background async, 2-file-streak gated):
  // Do NOT speculatively issue 12x sibling HEAD->302 CDN redirects on the
  // first isolated file opened in a directory. Once a second distinct file in
  // the same directory is read, warm sibling dlink->302 CDN URLs asynchronously
  // in a detached Photon coroutine with zero foreground blocking.
  if (photon::CURRENT == nullptr || siblings_only.empty()) return;

  bool should_warmup = false;
  {
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    if (shared_->baidu_dlink_last_dir != parent) {
      shared_->baidu_dlink_last_dir = parent;
      shared_->baidu_dlink_last_name = name;
    } else if (shared_->baidu_dlink_last_name != name) {
      shared_->baidu_dlink_last_name = name;
      if (shared_->baidu_dlink_prefetch_dirs.count(parent) == 0 &&
          active_readaheads_.load(std::memory_order_acquire) < 4) {
        shared_->baidu_dlink_prefetch_dirs.insert(parent);
        should_warmup = true;
      }
    }
  }
  if (!should_warmup) return;

  active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
  photon::thread_create11(
      [this, parent = std::move(parent),
       siblings_only = std::move(siblings_only)]() {
        DEFER({
          {
            std::lock_guard<std::mutex> lk(shared_->ra_mu);
            shared_->baidu_dlink_prefetch_dirs.erase(parent);
          }
          active_readaheads_.fetch_sub(1, std::memory_order_release);
        });
        if (shutting_down_.load(std::memory_order_acquire)) return;
        OssFileSystem::ScopedBackgroundIo bg_scope;
        (void)api_->prefetch_download_urls(siblings_only,
                                           /*warmup_cdn_redirects=*/true);
      });
}

void CloudDriveStore::maybe_record_discovered_md5(const std::string &norm,
                                                  const DriveItem &item) {
  if (!item.local_content_md5.empty() || item.is_dir) return;
  std::string md5;
  if (api_->lookup_discovered_md5(item, &md5) && !md5.empty()) {
    DriveItem updated = item;
    updated.local_content_md5 = std::move(md5);
    shared_->id_cache->put(norm, updated);
  }
}

int CloudDriveStore::fill_read_cache_for_range(const DriveItem &item,
                                               const std::string &norm,
                                               const std::string &rc_key,
                                               uint64_t offset, uint64_t count,
                                               bool *need_retry_enoent,
                                               bool *fallback_direct) {
  *need_retry_enoent = false;
  *fallback_direct = false;
  const uint64_t bs = shared_->read_cache->block_size();
  const uint64_t first_blk = offset / bs;
  const uint64_t last_blk = (offset + count - 1) / bs;

  // Out-of-order sequential read wait: if the immediately preceding block is
  // currently in flight, briefly wait up to read_wait_ms for sequentiality.
  if (shared_->config.read_wait_ms > 0 && first_blk > 0 &&
      shared_->read_cache->is_block_inflight(rc_key, first_blk - 1)) {
    shared_->read_cache->wait_for_blocks(rc_key, first_blk - 1, first_blk - 1,
                                         shared_->config.read_wait_ms);
  }

  // Unified single-flight wait: if another reader or background read-ahead /
  // parallel-download worker is already fetching any block in [first_blk,
  // last_blk], wait for it first.
  shared_->read_cache->wait_for_blocks(rc_key, first_blk, last_blk, 30000);

  auto missing =
      shared_->read_cache->find_missing_ranges(rc_key, item.size, offset, count);
  if (missing.empty()) return 0;

  // P1-1: Merge disjoint missing spans separated by <= range_coalesce_gap_bytes
  // into a single Range GET to cut WAN round-trips on scattered sparse blocks.
  if (missing.size() > 1 && shared_->config.range_coalesce_gap_bytes > 0) {
    std::vector<std::pair<uint64_t, uint64_t>> merged;
    merged.push_back(missing[0]);
    for (size_t i = 1; i < missing.size(); ++i) {
      auto &prev = merged.back();
      uint64_t prev_end = prev.first + prev.second;
      if (missing[i].first <=
              prev_end + shared_->config.range_coalesce_gap_bytes &&
          (missing[i].first + missing[i].second - prev.first) <=
              kMaxReadCacheFillBytes) {
        prev.second = (missing[i].first + missing[i].second) - prev.first;
      } else {
        merged.push_back(missing[i]);
      }
    }
    missing = std::move(merged);
  }

  const uint64_t cap = std::min<uint64_t>(
      kMaxReadCacheFillBytes,
      shared_->read_cache->max_bytes() > 0 ? shared_->read_cache->max_bytes()
                                           : kMaxReadCacheFillBytes);
  uint64_t total_missing = 0;
  for (const auto &[goff, glen] : missing) total_missing += glen;
  if (total_missing == 0 || total_missing > cap) {
    *fallback_direct = true;
    return 0;
  }

  // P1-5: Try fetching individual claimed blocks from LAN PeerCacheCluster
  // before hitting the cloud origin. Returns remaining uncached blocks.
  auto try_fill_from_peer = [&](const std::vector<uint64_t> &blks)
      -> std::vector<uint64_t> {
    if (!shared_->peer_cache || !item.export_mime.empty()) return blks;
    std::vector<uint64_t> still_missing;
    still_missing.reserve(blks.size());
    for (uint64_t b : blks) {
      uint64_t boff = b * bs;
      uint64_t blen = std::min<uint64_t>(bs, item.size - boff);
      std::string peer_buf;
      if (shared_->peer_cache->try_fetch_block(rc_key, item.size, boff, blen,
                                               &peer_buf) &&
          peer_buf.size() == blen &&
          shared_->read_cache->write_aligned_blocks(
              rc_key, item.effective_id(), item.size, boff, peer_buf.data(),
              peer_buf.size()) == 0) {
        continue;
      }
      still_missing.push_back(b);
    }
    return still_missing;
  };

  auto fetch_span_direct = [&](uint64_t span_off, uint64_t span_len) -> int {
    const uint64_t sb = span_off / bs;
    const uint64_t eb = (span_off + span_len - 1) / bs;
    std::vector<uint64_t> claimed;
    for (uint64_t b = sb; b <= eb; b++) {
      if (shared_->read_cache->try_begin_prefetch(rc_key, item.size, b)) {
        claimed.push_back(b);
      }
    }
    DEFER({
      for (uint64_t b : claimed) {
        shared_->read_cache->end_prefetch(rc_key, b);
      }
    });
    if (claimed.empty()) {
      // Another worker claimed all blocks in this span right after our check.
      shared_->read_cache->wait_for_blocks(rc_key, sb, eb, 30000);
      return 0;
    }

    // Clip to contiguous runs of blocks we actually claimed so we never
    // re-download or overwrite blocks already claimed by a concurrent reader.
    const bool had_unclaimed = (claimed.size() < (eb - sb + 1));
    std::vector<uint64_t> to_fetch = try_fill_from_peer(claimed);
    size_t ci = 0;
    while (ci < to_fetch.size()) {
      uint64_t run_start_blk = to_fetch[ci];
      uint64_t run_end_blk = run_start_blk;
      while (ci + 1 < to_fetch.size() && to_fetch[ci + 1] == run_end_blk + 1) {
        run_end_blk = to_fetch[++ci];
      }
      ci++;

      uint64_t run_off = run_start_blk * bs;
      uint64_t run_end = std::min<uint64_t>(item.size, (run_end_blk + 1) * bs);
      uint64_t run_len = run_end - run_off;

      SparseReadCache::DirectWriteHandle dwh;
      int br = shared_->read_cache->begin_direct_write(
          rc_key, item.effective_id(), item.size, run_off, run_len, &dwh);
      if (br < 0) {
        *fallback_direct = true;
        return 0;
      }
      FdSink fsink(dwh.fd, static_cast<off_t>(run_off), run_len);
      ssize_t got = api_->download(item, run_off, run_len, &fsink);
      if (got == -ENOENT) {
        shared_->read_cache->abort_direct_write(&dwh);
        *need_retry_enoent = true;
        return -ENOENT;
      }
      if (got < 0) {
        shared_->read_cache->abort_direct_write(&dwh);
        return static_cast<int>(got);
      }
      if (got == static_cast<ssize_t>(run_len)) {
        int cr = shared_->read_cache->commit_direct_write(
            &dwh, static_cast<uint64_t>(got));
        if (cr < 0) {
          *fallback_direct = true;
          return 0;
        }
        continue;
      }
      shared_->read_cache->abort_direct_write(&dwh);
      if (!item.export_mime.empty() && got >= 0 &&
          got < static_cast<ssize_t>(run_len)) {
        // Exported Google Docs size shrank dynamically -> fall back to direct read.
        *fallback_direct = true;
        return 0;
      }
      if (got == 0) {
        *fallback_direct = true;
        return 0;
      }
      LOG_ERROR("unexpected cache-fill range size for `, off `, expected `, got `",
                norm, run_off, run_len, got);
      return -EINVAL;
    }
    if (had_unclaimed) {
      shared_->read_cache->wait_for_blocks(rc_key, sb, eb, 30000);
    }
    return 0;
  };

  // Parallel multi-stream chunked download into SparseReadCache when configured
  // (either explicitly via read_cache_download_streams or automatically via
  // gcsfuse-style parallel_download for large files) and multiple blocks miss.
  size_t dl_streams =
      std::clamp<size_t>(shared_->config.read_cache_download_streams, 1, 8);
  if (shared_->config.parallel_download &&
      shared_->config.parallel_download_concurrency > dl_streams &&
      item.size >= shared_->config.parallel_download_threshold &&
      item.size <= shared_->config.parallel_download_max_bytes) {
    dl_streams = std::clamp<size_t>(
        shared_->config.parallel_download_concurrency, 1, 16);
  }
  std::vector<std::pair<uint64_t, uint64_t>> tasks;
  if (dl_streams > 1 && photon::CURRENT != nullptr && item.export_mime.empty()) {
    for (const auto &[goff, glen] : missing) {
      uint64_t cur = goff;
      uint64_t end = goff + glen;
      while (cur < end) {
        uint64_t step = std::min<uint64_t>(bs, end - cur);
        tasks.emplace_back(cur, step);
        cur += step;
      }
    }
  } else {
    tasks = std::move(missing);
  }

  if (tasks.size() <= 1 || dl_streams <= 1 || photon::CURRENT == nullptr) {
    for (const auto &[toff, tlen] : tasks) {
      int fr = fetch_span_direct(toff, tlen);
      if (fr < 0 || *fallback_direct || *need_retry_enoent) return fr;
    }
    return 0;
  }

  const size_t workers = std::min<size_t>(dl_streams, tasks.size());
  size_t next_idx = 0;
  int first_err = 0;
  bool any_enoent = false;
  bool any_fallback = false;
  photon::mutex task_mu;
  photon::semaphore done(0);
  for (size_t w = 0; w < workers; w++) {
    photon::thread_create11([&]() {
      DEFER(done.signal(1));
      while (true) {
        size_t idx = 0;
        {
          SCOPED_LOCK(task_mu);
          if (first_err < 0 || any_enoent || any_fallback ||
              next_idx >= tasks.size()) {
            break;
          }
          idx = next_idx++;
        }
        bool local_enoent = false;
        bool local_fallback = false;
        // Use local copies of output flags inside worker.
        const uint64_t toff = tasks[idx].first;
        const uint64_t tlen = tasks[idx].second;
        const uint64_t sb = toff / bs;
        const uint64_t eb = (toff + tlen - 1) / bs;
        std::vector<uint64_t> claimed;
        for (uint64_t b = sb; b <= eb; b++) {
          if (shared_->read_cache->try_begin_prefetch(rc_key, item.size, b)) {
            claimed.push_back(b);
          }
        }
        DEFER({
          for (uint64_t b : claimed) {
            shared_->read_cache->end_prefetch(rc_key, b);
          }
        });
        int fr = 0;
        if (claimed.empty()) {
          shared_->read_cache->wait_for_blocks(rc_key, sb, eb, 30000);
        } else {
          bool served_by_peer = false;
          if (shared_->peer_cache && item.export_mime.empty() &&
              claimed.size() == 1 && toff == claimed[0] * bs) {
            std::string peer_buf;
            if (shared_->peer_cache->try_fetch_block(rc_key, item.size, toff,
                                                     tlen, &peer_buf) &&
                peer_buf.size() == tlen &&
                shared_->read_cache->write_aligned_blocks(
                    rc_key, item.effective_id(), item.size, toff,
                    peer_buf.data(), peer_buf.size()) == 0) {
              served_by_peer = true;
            }
          }
          if (!served_by_peer) {
            SparseReadCache::DirectWriteHandle dwh;
            int br = shared_->read_cache->begin_direct_write(
                rc_key, item.effective_id(), item.size, toff, tlen, &dwh);
            if (br < 0) {
              local_fallback = true;
            } else {
              FdSink fsink(dwh.fd, static_cast<off_t>(toff), tlen);
              ssize_t got = api_->download(item, toff, tlen, &fsink);
              if (got == -ENOENT) {
                shared_->read_cache->abort_direct_write(&dwh);
                local_enoent = true;
                fr = -ENOENT;
              } else if (got < 0) {
                shared_->read_cache->abort_direct_write(&dwh);
                fr = static_cast<int>(got);
              } else if (got == static_cast<ssize_t>(tlen)) {
                if (shared_->read_cache->commit_direct_write(
                        &dwh, static_cast<uint64_t>(got)) < 0) {
                  local_fallback = true;
                }
              } else {
                shared_->read_cache->abort_direct_write(&dwh);
                local_fallback = true;
              }
            }
          }
        }
        SCOPED_LOCK(task_mu);
        if (local_enoent) any_enoent = true;
        if (local_fallback) any_fallback = true;
        if (fr < 0 && first_err == 0) first_err = fr;
      }
    });
  }
  done.wait(workers);
  *need_retry_enoent = any_enoent;
  *fallback_direct = any_fallback;
  return first_err;
}

int CloudDriveStore::list_all_children_disambiguated(
    const std::string &dir_path, const std::string &dir_id,
    std::vector<DriveItem> *items) {
  items->clear();
  const uint64_t start_gen = shared_->id_cache->dir_generation(dir_path);
  std::string page_token;
  bool incomplete = false;
  do {
    int r = api_->list_children(dir_id, items, &page_token, 0);
    if (r < 0) return r;
    if (api_->last_list_incomplete()) incomplete = true;
  } while (!page_token.empty());

  if (provider_allows_duplicate_names(api_->provider())) {
    disambiguate_duplicate_names(*items);
  } else {
    items->erase(std::remove_if(items->begin(), items->end(),
                                [](const DriveItem &it) {
                                  return !is_valid_posix_name(it.name);
                                }),
                 items->end());
  }

  // Google Drive returns size=0 on shortcut resources; populate target sizes so
  // FUSE readdirplus / ls -l / immediate read() never see a 0-byte file.
  std::unordered_map<std::string, const DriveItem *> by_id;
  for (const auto &it : *items) {
    if (!it.id.empty() && it.shortcut_target_id.empty()) {
      by_id[it.id] = &it;
    }
  }
  for (auto &it : *items) {
    if (it.is_dir || it.size > 0 || it.shortcut_target_id.empty()) continue;
    auto sib = by_id.find(it.shortcut_target_id);
    if (sib != by_id.end() && sib->second->size > 0) {
      it.size = sib->second->size;
      it.mtime = sib->second->mtime;
      it.version = sib->second->version;
      it.content_hash = sib->second->content_hash;
      it.export_mime = sib->second->export_mime;
      continue;
    }
    std::string tpath;
    DriveItem target;
    if (shared_->id_cache->find_path_by_id(it.shortcut_target_id, &tpath) &&
        shared_->id_cache->get(tpath, &target) && target.size > 0) {
      it.size = target.size;
      it.mtime = target.mtime;
      it.version = target.version;
      it.content_hash = target.content_hash;
      it.export_mime = target.export_mime;
      continue;
    }
    api_->resolve_item_size(&it);
  }

  if (!incomplete) {
    shared_->id_cache->sync_dir_children(dir_path, *items, start_gen,
                                         /*check_gen=*/true);
  } else {
    for (const auto &it : *items) {
      if (is_valid_posix_name(it.name)) {
        shared_->id_cache->put_if_gen(join_path(dir_path, it.name), it,
                                      start_gen);
      }
    }
  }
  return 0;
}

int CloudDriveStore::resolve_child(const std::string &parent_path,
                                   const DriveItem &parent_item,
                                   std::string_view name, DriveItem *out,
                                   bool bypass_cache) {
  if (!parent_item.is_dir) return -ENOTDIR;
  if (!is_valid_posix_name(name)) return -ENOENT;

  std::string child_path = join_path(parent_path, name);
  if (shared_->is_ignored_path(child_path)) return -ENOENT;
  if (!bypass_cache) {
    auto st = shared_->id_cache->lookup(child_path, out);
    if (st == IdPathCache::LookupStatus::kHit) return 0;
    if (shared_->config.case_insensitive) {
      std::string matched;
      if (shared_->id_cache->lookup_case_insensitive(parent_path, name,
                                                     &matched, out)) {
        return 0;
      }
    }
    if (st == IdPathCache::LookupStatus::kNegative) return -ENOENT;
  }

  if (api_->provider() == Provider::kBaidu &&
      !shared_->config.baidu_search_lookup) {
    // Baidu xpan has no single-file stat API; resolving one child already
    // fetches a 1000-entry directory listing. Populate IdPathCache with every
    // returned sibling (and mark the directory complete when the listing fits
    // in full) so subsequent sibling lookups and creates take 0 RTTs.
    const uint64_t start_gen = shared_->id_cache->dir_generation(parent_path);
    std::string page_token;
    std::vector<DriveItem> all_valid;
    bool complete = true;
    bool ci_found = false;
    DriveItem ci_item;
    do {
      std::vector<DriveItem> page;
      int r = api_->list_children(parent_item.id, &page, &page_token, 0);
      note_network_result(r);
      if (r < 0) return r;
      bool found = false;
      for (auto &it : page) {
        if (!is_valid_posix_name(it.name)) continue;
        shared_->id_cache->put_if_gen(join_path(parent_path, it.name), it,
                                      start_gen);
        if (it.name == name) {
          *out = it;
          found = true;
        } else if (!ci_found && shared_->config.case_insensitive &&
                   ascii_equals_ignore_case(it.name, name)) {
          ci_item = it;
          ci_found = true;
        }
        all_valid.push_back(std::move(it));
      }
      if (found) {
        if (page_token.empty()) {
          shared_->id_cache->sync_dir_children(parent_path, all_valid,
                                               start_gen, /*check_gen=*/true);
        }
        return 0;
      }
      if (!page_token.empty()) complete = false;
    } while (!page_token.empty());
    if (complete || !all_valid.empty()) {
      shared_->id_cache->sync_dir_children(parent_path, all_valid, start_gen,
                                           /*check_gen=*/true);
    }
    if (ci_found) {
      *out = std::move(ci_item);
      return 0;
    }
    shared_->id_cache->put_negative(child_path, start_gen, /*check_gen=*/true);
    return -ENOENT;
  }

  if (!parent_item.remote_drive_id.empty() || !parent_item.resource_key.empty()) {
    api_->register_item_context(parent_item);
  }
  const uint64_t find_start_gen =
      shared_->id_cache->dir_generation(parent_path);
  std::vector<DriveItem> matches;
  int r = api_->find_children(parent_item.effective_id(), name, &matches);
  note_network_result(r);
  if (r < 0) return r;

  if (matches.size() == 1) {
    shared_->id_cache->put_if_gen(child_path, matches[0], find_start_gen);
    *out = std::move(matches[0]);
    return 0;
  }

  if (matches.size() > 1) {
    // Raw name is ambiguous on Google Drive; only the disambiguated "~id"
    // names exist locally.
    shared_->id_cache->put_negative(child_path, find_start_gen,
                                    /*check_gen=*/true);
    return -ENOENT;
  }

  if ((provider_allows_duplicate_names(api_->provider()) &&
       looks_disambiguated(name)) ||
      shared_->config.case_insensitive) {
    std::vector<DriveItem> all;
    r = list_all_children_disambiguated(parent_path, parent_item.effective_id(),
                                        &all);
    note_network_result(r);
    if (r < 0) return r;
    for (auto &it : all) {
      if (it.name == name) {
        *out = std::move(it);
        return 0;
      }
    }
    if (shared_->config.case_insensitive) {
      for (auto &it : all) {
        if (ascii_equals_ignore_case(it.name, name)) {
          *out = std::move(it);
          return 0;
        }
      }
    }
  }
  shared_->id_cache->put_negative(child_path, find_start_gen,
                                  /*check_gen=*/true);
  return -ENOENT;
}

bool CloudDriveStore::apply_revalidated_item(const std::string &norm_path,
                                             const DriveItem &stale,
                                             const RevalidateResult &res,
                                             DriveItem *out,
                                             bool *needs_rewalk) {
  if (needs_rewalk) *needs_rewalk = false;
  if (res.err == 0) {
    bool same_place = false;
    if (api_->provider() == Provider::kBaidu) {
      same_place = (res.item.id == stale.id && res.item.name == stale.name);
    } else {
      same_place = (res.item.name == stale.name &&
                    (stale.parent_id.empty() ||
                     res.item.parent_id == stale.parent_id));
    }
    if (same_place) {
      DriveItem fresh = res.item;
      if (fresh.version == stale.version && fresh.size == stale.size &&
          !stale.local_content_md5.empty() && fresh.local_content_md5.empty()) {
        fresh.local_content_md5 = stale.local_content_md5;
      }
      if (!stale.version.empty() && fresh.version != stale.version) {
        if (shared_->download_urls) {
          // Only drop cached download URLs if they still belong to the old
          // version; revalidate_batch() may have already pre-warmed fresh's
          // download URL (OneDrive @microsoft.graph.downloadUrl / Baidu dlink).
          shared_->download_urls->erase_if_version(stale.id, stale.version);
          if (api_->provider() == Provider::kBaidu) {
            shared_->download_urls->erase_if_version("raw:" + stale.id,
                                                     stale.version);
            shared_->download_urls->erase_if_version("crack:" + stale.id,
                                                     stale.version);
          }
        }
        if (shared_->read_cache) {
          shared_->read_cache->invalidate_item(stale.effective_id());
        }
      }
      shared_->id_cache->put(norm_path, fresh);
      if (out) *out = std::move(fresh);
      return true;
    }
    // Item moved or renamed remotely: erase stale cache entry so caller
    // falls through to re-resolve from parent.
    shared_->id_cache->erase(norm_path);
    if (needs_rewalk) *needs_rewalk = true;
    return false;
  }
  if (res.err == -ENOENT) {
    shared_->id_cache->erase(norm_path);
    if (shared_->download_urls) {
      shared_->download_urls->erase(stale.id);
      if (api_->provider() == Provider::kBaidu) {
        shared_->download_urls->erase("raw:" + stale.id);
        shared_->download_urls->erase("crack:" + stale.id);
      }
    }
    if (shared_->read_cache) {
      shared_->read_cache->invalidate_item(stale.effective_id());
    }
    if (needs_rewalk) *needs_rewalk = true;
    return false;
  }
  return false;
}

int CloudDriveStore::revalidate_stale_entry(const std::string &norm_path,
                                            const DriveItem &stale,
                                            DriveItem *out,
                                            bool *needs_rewalk) {
  *needs_rewalk = false;
  const size_t provider_max = api_->max_revalidate_batch_size();
  const size_t max_batch =
      std::min<size_t>(provider_max, shared_->config.batch_meta_refresh_max_size);
  if (!shared_->config.batch_meta_refresh || max_batch <= 1) {
    RevalidateResult single;
    single.err = api_->revalidate_item(stale, &single.item);
    if (apply_revalidated_item(norm_path, stale, single, out, needs_rewalk)) {
      return 0;
    }
    return single.err;
  }

  auto slot = std::make_shared<CloudDriveShared::BatchRevalidateSlot>();
  slot->path = norm_path;
  slot->stale = stale;

  bool is_leader = false;
  {
    std::lock_guard<std::mutex> lk(shared_->batch_reval_mu);
    if (!shared_->batch_reval_in_flight) {
      shared_->batch_reval_in_flight = true;
      is_leader = true;
    }
    shared_->batch_reval_queue.push_back(slot);
  }

  if (!is_leader) {
    while (!slot->done.load(std::memory_order_acquire)) {
      // Check if another batch already refreshed our path via sibling piggyback.
      DriveItem hit;
      if (shared_->id_cache->lookup(norm_path, &hit) ==
          IdPathCache::LookupStatus::kHit) {
        slot->done.store(true, std::memory_order_release);
        *out = std::move(hit);
        return 0;
      }
      {
        std::lock_guard<std::mutex> lk(shared_->batch_reval_mu);
        if (!slot->done.load(std::memory_order_acquire) &&
            !shared_->batch_reval_in_flight) {
          shared_->batch_reval_in_flight = true;
          is_leader = true;
          break;
        }
      }
      sleep_us(2000);
    }
    if (!is_leader) {
      *needs_rewalk = slot->needs_rewalk;
      if (slot->result.err == 0 && !slot->needs_rewalk) {
        *out = slot->result.item;
        return 0;
      }
      if (slot->result.err == -EAGAIN) {
        RevalidateResult single;
        single.err = api_->revalidate_item(stale, &single.item);
        if (apply_revalidated_item(norm_path, stale, single, out,
                                   needs_rewalk)) {
          return 0;
        }
        return single.err;
      }
      return slot->result.err;
    }
  }

  // Leader path: never hold batch_reval_mu across sleep_us or network I/O.
  std::vector<std::shared_ptr<CloudDriveShared::BatchRevalidateSlot>> claimed;
  struct LeaderGuard {
    CloudDriveShared *sh;
    std::vector<std::shared_ptr<CloudDriveShared::BatchRevalidateSlot>> *slots;
    ~LeaderGuard() {
      for (auto &w : *slots) {
        w->done.store(true, std::memory_order_release);
      }
      std::lock_guard<std::mutex> lk(sh->batch_reval_mu);
      sh->batch_reval_in_flight = false;
    }
  } guard{shared_.get(), &claimed};

  if (shared_->config.batch_meta_refresh_coalesce_ms > 0) {
    sleep_us(shared_->config.batch_meta_refresh_coalesce_ms * 1000ULL);
  }

  {
    std::lock_guard<std::mutex> lk(shared_->batch_reval_mu);
    std::vector<std::shared_ptr<CloudDriveShared::BatchRevalidateSlot>> remain;
    std::unordered_set<std::string> seen_paths;
    // Always guarantee the leader's own path is included in this batch.
    seen_paths.insert(slot->path);
    size_t unique_budget = 1;
    for (auto &w : shared_->batch_reval_queue) {
      if (w->done.load(std::memory_order_relaxed)) continue;
      if (seen_paths.count(w->path) != 0 || unique_budget < max_batch) {
        if (seen_paths.insert(w->path).second) unique_budget++;
        claimed.push_back(std::move(w));
      } else {
        remain.push_back(std::move(w));
      }
    }
    shared_->batch_reval_queue.swap(remain);
  }

  // Deduplicate claimed waiters and satisfy any already-fresh entries from cache.
  std::vector<std::string> batch_paths;
  std::vector<DriveItem> batch_items;
  std::unordered_map<std::string, size_t> path_to_idx;
  std::vector<std::vector<std::shared_ptr<CloudDriveShared::BatchRevalidateSlot>>>
      waiters_by_idx;

  for (auto &w : claimed) {
    DriveItem hit;
    if (shared_->id_cache->lookup(w->path, &hit) ==
        IdPathCache::LookupStatus::kHit) {
      w->result.err = 0;
      w->result.item = std::move(hit);
      w->needs_rewalk = false;
      continue;
    }
    auto pit = path_to_idx.find(w->path);
    if (pit != path_to_idx.end()) {
      waiters_by_idx[pit->second].push_back(w);
      continue;
    }
    size_t idx = batch_items.size();
    path_to_idx[w->path] = idx;
    batch_paths.push_back(w->path);
    batch_items.push_back(w->stale);
    waiters_by_idx.push_back({w});
  }

  // Piggyback expired sibling entries in the same parent directory up to
  // max_batch so sequential stat loops (ls -l, git status, find) pay 1 RTT
  // instead of N RTTs.
  if (!batch_items.empty() && batch_items.size() < max_batch) {
    std::string_view parent_sv, name_sv;
    split_path(norm_path, &parent_sv, &name_sv);
    std::vector<std::pair<std::string, DriveItem>> stale_siblings;
    shared_->id_cache->list_stale_dir_children(
        std::string(parent_sv), &stale_siblings, max_batch);
    for (auto &sp : stale_siblings) {
      if (batch_items.size() >= max_batch) break;
      if (path_to_idx.count(sp.first) != 0) continue;
      if (api_->provider() == Provider::kBaidu) {
        if (sp.second.fs_id == 0) continue;
      } else if (api_->provider() == Provider::kOneDrive) {
        if (sp.second.etag.empty()) continue;
      } else {
        // Google Drive list_children() omits per-file HTTP ETag headers, so
        // any expired item with an immutable ID is eligible for /batch/drive/v3
        // (which also captures its HTTP ETag for subsequent 304 checks).
        if (sp.second.id.empty()) continue;
      }
      size_t idx = batch_items.size();
      path_to_idx[sp.first] = idx;
      batch_paths.push_back(std::move(sp.first));
      batch_items.push_back(std::move(sp.second));
      waiters_by_idx.emplace_back();
    }
  }

  if (!batch_items.empty()) {
    std::vector<RevalidateResult> results;
    int br = api_->revalidate_batch(batch_items, &results);
    if (br < 0 || results.size() != batch_items.size()) {
      RevalidateResult err_res;
      err_res.err = (br < 0) ? br : -EIO;
      for (size_t i = 0; i < waiters_by_idx.size(); i++) {
        for (auto &w : waiters_by_idx[i]) {
          w->result = err_res;
          w->needs_rewalk = false;
        }
      }
    } else {
      for (size_t i = 0; i < batch_items.size(); i++) {
        DriveItem applied;
        bool rw = false;
        bool ok = apply_revalidated_item(batch_paths[i], batch_items[i],
                                         results[i], &applied, &rw);
        for (auto &w : waiters_by_idx[i]) {
          w->needs_rewalk = rw;
          if (ok) {
            w->result.err = 0;
            w->result.not_modified = results[i].not_modified;
            w->result.item = applied;
          } else {
            w->result.err = results[i].err;
          }
        }
      }
    }
  }

  // Publish our own slot result before guard releases followers.
  *needs_rewalk = slot->needs_rewalk;
  if (slot->result.err == 0 && !slot->needs_rewalk) {
    *out = slot->result.item;
    return 0;
  }
  if (slot->result.err == -EAGAIN) {
    RevalidateResult single;
    single.err = api_->revalidate_item(stale, &single.item);
    if (apply_revalidated_item(norm_path, stale, single, out, needs_rewalk)) {
      return 0;
    }
    return single.err;
  }
  return slot->result.err;
}

int CloudDriveStore::revalidate_paths_batch(
    const std::vector<std::string> &paths) {
  DECLARE_METRIC_LATENCY(cd_batch_revalidate, Metric::kOssMetrics);
  std::vector<std::string> batch_paths;
  std::vector<DriveItem> batch_items;
  std::unordered_set<std::string> seen;
  batch_paths.reserve(paths.size());
  batch_items.reserve(paths.size());
  for (const auto &raw : paths) {
    std::string norm = normalize_path(raw);
    if (norm == "/" || !seen.insert(norm).second) continue;
    DriveItem stale;
    if (!shared_->id_cache->get_stale(norm, &stale)) continue;
    batch_paths.push_back(std::move(norm));
    batch_items.push_back(std::move(stale));
  }
  if (batch_items.empty()) return 0;

  std::vector<RevalidateResult> results;
  int r = api_->revalidate_batch(batch_items, &results);
  if (r < 0) return r;
  if (results.size() != batch_items.size()) return -EIO;

  int refreshed = 0;
  for (size_t i = 0; i < batch_items.size(); i++) {
    DriveItem applied;
    bool rw = false;
    if (apply_revalidated_item(batch_paths[i], batch_items[i], results[i],
                               &applied, &rw)) {
      refreshed++;
    }
  }
  return refreshed;
}

int CloudDriveStore::resolve_path(const std::string &norm_path, DriveItem *out,
                                  bool bypass_cache) {
  if (shared_->is_ignored_path(norm_path)) return -ENOENT;

  if (shared_->config.expose_lost_and_found) {
    if (norm_path == "/lost+found") {
      *out = DriveItem{};
      out->id = "__lost_and_found__";
      out->name = "lost+found";
      out->parent_id = "/";
      out->is_dir = true;
      out->read_only = true;
      out->mtime = timespec{time(nullptr), 0};
      return 0;
    }
    if (norm_path.compare(0, 12, "/lost+found/") == 0) {
      if (!bypass_cache) {
        auto st = shared_->id_cache->lookup(norm_path, out);
        if (st == IdPathCache::LookupStatus::kHit) return 0;
        if (st == IdPathCache::LookupStatus::kNegative) return -ENOENT;
      }
      size_t next_slash = norm_path.find('/', 12);
      std::string_view orphan_name =
          (next_slash == std::string::npos)
              ? std::string_view(norm_path).substr(12)
              : std::string_view(norm_path).substr(12, next_slash - 12);
      DriveItem orphan;
      int orr = resolve_lost_and_found_child(orphan_name, &orphan);
      if (orr < 0) {
        if (shared_->config.offline_fallback && is_network_error(orr) &&
            shared_->id_cache->get_stale_any(norm_path, out)) {
          return 0;
        }
        return orr;
      }
      if (next_slash == std::string::npos) {
        *out = std::move(orphan);
        return 0;
      }
      // Resolve nested components under an orphaned folder.
      DriveItem cur = std::move(orphan);
      std::string cur_path = "/lost+found/" + std::string(orphan_name);
      size_t p = next_slash + 1;
      while (p < norm_path.size()) {
        size_t s = norm_path.find('/', p);
        if (s == std::string::npos) s = norm_path.size();
        std::string_view seg = std::string_view(norm_path).substr(p, s - p);
        DriveItem next;
        int cr = resolve_child(cur_path, cur, seg, &next, bypass_cache);
        if (cr < 0) return cr;
        cur_path = join_path(cur_path, seg);
        cur = std::move(next);
        p = s + 1;
      }
      *out = std::move(cur);
      return 0;
    }
  }

  auto try_offline_stale = [&](int err) -> bool {
    note_network_result(err);
    if (shared_->config.offline_fallback && is_network_error(err) &&
        shared_->id_cache->get_stale_any(norm_path, out)) {
      return true;
    }
    return false;
  };

  if (!bypass_cache) {
    auto st = shared_->id_cache->lookup(norm_path, out);
    if (st == IdPathCache::LookupStatus::kHit) return 0;
    if (st == IdPathCache::LookupStatus::kNegative) return -ENOENT;

    // Fast path: revalidate expired cached entry (piggybacking stale directory
    // siblings and coalescing concurrent waiters into native provider batch
    // requests when batch_meta_refresh is enabled).
    DriveItem stale;
    if (norm_path != "/" && shared_->id_cache->get_stale(norm_path, &stale)) {
      DriveItem fresh;
      bool needs_rewalk = false;
      int rr = revalidate_stale_entry(norm_path, stale, &fresh, &needs_rewalk);
      note_network_result(rr);
      if (rr == 0 && !needs_rewalk) {
        *out = std::move(fresh);
        return 0;
      }
      if (try_offline_stale(rr)) return 0;
      if (rr < 0 && rr != -ENOENT && !needs_rewalk) {
        return rr;
      }
    }
  }

  if (norm_path == "/") {
    int r = api_->get_root(out);
    note_network_result(r);
    if (r == 0) {
      shared_->id_cache->put("/", *out);
      return 0;
    }
    if (try_offline_stale(r)) return 0;
    return r;
  }

  // Split norm_path into components ("/a/b/c" -> {"a", "b", "c"}) and find
  // the deepest cached ancestor.
  std::vector<std::string> prefixes;
  std::vector<std::string_view> names;
  size_t pos = 1;
  while (pos < norm_path.size()) {
    size_t slash = norm_path.find('/', pos);
    if (slash == std::string_view::npos) slash = norm_path.size();
    names.push_back(std::string_view(norm_path).substr(pos, slash - pos));
    prefixes.push_back(norm_path.substr(0, slash));
    pos = slash + 1;
  }

  size_t start_idx = 0;
  DriveItem cur;
  bool have_cur = false;
  if (!bypass_cache) {
    for (size_t i = prefixes.size(); i > 0; i--) {
      if (i < prefixes.size()) {
        auto st = shared_->id_cache->lookup(prefixes[i - 1], &cur);
        if (st == IdPathCache::LookupStatus::kHit) {
          start_idx = i;
          have_cur = true;
          break;
        }
        if (st == IdPathCache::LookupStatus::kNegative) {
          return -ENOENT;
        }
      }
    }
    if (!have_cur && shared_->id_cache->get("/", &cur)) {
      start_idx = 0;
      have_cur = true;
    }
  }

  if (!have_cur) {
    int r = api_->get_root(&cur);
    note_network_result(r);
    if (r < 0) {
      if (try_offline_stale(r)) return 0;
      return r;
    }
    shared_->id_cache->put("/", cur);
    start_idx = 0;
  }

  // Single-RTT multi-segment cold path lookup (e.g. OneDrive
  // GET /items/{base.id}:/{rel_path}:) when >= 2 unresolved segments remain.
  if (names.size() >= start_idx + 2 && cur.is_dir) {
    std::string rel;
    for (size_t k = start_idx; k < names.size(); k++) {
      rel += '/';
      rel.append(names[k]);
    }
    DriveItem direct_item;
    int dr = api_->resolve_path_direct(cur, rel, &direct_item);
    if (dr == 0) {
      shared_->id_cache->put(norm_path, direct_item);
      *out = std::move(direct_item);
      return 0;
    }
    // On -ENOENT or -ENOTSUP, fall back to segment-by-segment resolution so
    // cross-drive remoteItem subtrees and single-segment mocks still resolve.
  }

  // Guard against cyclic Google Drive directory shortcuts and runaway shortcut
  // chains (returning -ELOOP when traversing through a cycle or > 8 hops).
  std::unordered_set<std::string> visited_dir_ids;
  size_t shortcut_hops = 0;
  {
    DriveItem anc;
    if (shared_->id_cache->get("/", &anc) && !anc.effective_id().empty()) {
      visited_dir_ids.insert(anc.effective_id());
    }
    for (size_t k = 0; k < start_idx; k++) {
      if (shared_->id_cache->get(prefixes[k], &anc)) {
        if (!anc.shortcut_target_id.empty()) {
          shortcut_hops++;
          if (shortcut_hops > kMaxShortcutHops) {
            LOG_WARN("cloud drive shortcut hop limit exceeded resolving `",
                     norm_path);
            return -ELOOP;
          }
          if (anc.is_dir && visited_dir_ids.count(anc.effective_id()) != 0) {
            LOG_WARN("cloud drive shortcut cycle detected at ` resolving `",
                     prefixes[k], norm_path);
            return -ELOOP;
          }
        }
        if (anc.is_dir && !anc.effective_id().empty()) {
          visited_dir_ids.insert(anc.effective_id());
        }
      }
    }
    if (cur.is_dir && !cur.effective_id().empty()) {
      visited_dir_ids.insert(cur.effective_id());
    }
  }

  for (size_t i = start_idx; i < names.size(); i++) {
    std::string parent_path = (i == 0) ? "/" : prefixes[i - 1];
    DriveItem next;
    int r = resolve_child(parent_path, cur, names[i], &next, bypass_cache);
    // Only invalidate and retry from root when an *intermediate* directory
    // component misses under a cached non-root ancestor. A missing leaf file
    // (e.g. open(O_CREAT) probing a new path) must NOT evict the parent folder
    // cache or trigger a full root re-walk; stale parent IDs are already healed
    // on list_dir / upload_new / create_folder -ENOENT and bounded by dir TTL.
    if (r == -ENOENT && i == start_idx && i + 1 < names.size() &&
        !bypass_cache && parent_path != "/") {
      shared_->id_cache->erase_subtree(parent_path);
      return resolve_path(norm_path, out, true);
    }
    if (r < 0) {
      if (try_offline_stale(r)) return 0;
      return r;
    }
    if (!next.shortcut_target_id.empty()) {
      shortcut_hops++;
      if (shortcut_hops > kMaxShortcutHops) {
        LOG_WARN("cloud drive shortcut hop limit exceeded resolving `",
                 norm_path);
        return -ELOOP;
      }
      if (next.is_dir && i + 1 < names.size() &&
          visited_dir_ids.count(next.effective_id()) != 0) {
        LOG_WARN("cloud drive shortcut cycle detected at ` resolving `",
                 prefixes[i], norm_path);
        return -ELOOP;
      }
    }
    if (next.is_dir && !next.effective_id().empty()) {
      visited_dir_ids.insert(next.effective_id());
    }
    cur = std::move(next);
  }

  *out = std::move(cur);
  return 0;
}

int CloudDriveStore::check_bucket(bool /*allow_auto_create*/) {
  DriveItem root;
  int r = api_->get_root(&root);
  note_network_result(r);
  if (r < 0 && shared_->config.offline_fallback && is_network_error(r) &&
      shared_->id_cache->get_stale_any("/", &root)) {
    LOG_WARN("cloud drive check_bucket proceeding in offline fallback mode from cached metadata");
    return 0;
  }
  if (r == 0) {
    shared_->id_cache->put("/", root);
    shared_->start_socketio_if_needed();
    if (shared_->config.fast_list) {
      std::vector<DriveItem> existing_root;
      if (!shared_->id_cache->list_complete_dir("/", &existing_root)) {
        auto run_fast_list = [this, root]() {
          DEFER({
            shared_->fast_list_running.store(false, std::memory_order_release);
            active_readaheads_.fetch_sub(1, std::memory_order_release);
          });
          if (shutting_down_.load(std::memory_order_acquire)) return;
          OssFileSystem::ScopedBackgroundIo bg_scope;
          std::string delta_tok;
          int fr =
              api_->fast_list_tree(root, shared_->id_cache.get(), &delta_tok);
          if (fr == 0 && !delta_tok.empty()) {
            std::lock_guard<std::mutex> lk(shared_->change_mu);
            if (shared_->change_token.empty()) {
              shared_->change_token = std::move(delta_tok);
            }
          }
        };
        if (shared_->config.async_fast_list && photon::CURRENT != nullptr) {
          bool expected = false;
          if (shared_->fast_list_running.compare_exchange_strong(
                  expected, true, std::memory_order_acq_rel)) {
            active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
            photon::thread_create11(std::move(run_fast_list));
          }
        } else {
          std::string delta_tok;
          int fr =
              api_->fast_list_tree(root, shared_->id_cache.get(), &delta_tok);
          if (fr == 0 && !delta_tok.empty()) {
            std::lock_guard<std::mutex> lk(shared_->change_mu);
            if (shared_->change_token.empty()) {
              shared_->change_token = std::move(delta_tok);
            }
          }
        }
      }
    }
  }
  return r;
}

int CloudDriveStore::head_object(std::string_view path, ObjHeaderMeta &meta) {
  shared_->check_sighup_forget();
  std::string norm = canonicalize_path(path);
  if (shared_->is_ignored_path(norm)) return -ENOENT;
  if (shared_->journal) {
    UploadJournalEntry pending;
    if (shared_->journal->find_active_for_path(norm, &pending)) {
      meta.size = pending.file_size;
      meta.mtime = pending.updated_at;
      meta.etag = UploadJournal::synthetic_etag_for_sha(pending.content_sha256);
      meta.type = std::string(kOssObjectTypeNormal);
      meta.storage_class = "Standard";
      return 0;
    }
  }
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (item.is_dir) return -EISDIR;
  if (item.size == 0 &&
      (!item.export_mime.empty() || !item.shortcut_target_id.empty())) {
    if (api_->resolve_item_size(&item) == 0) {
      shared_->id_cache->put(norm, item);
    }
  }
  meta.size = item.size;
  meta.mtime = item.mtime.tv_sec;
  meta.etag = item.version;
  meta.type = std::string(kOssObjectTypeNormal);
  meta.storage_class = "Standard";
  return 0;
}

int CloudDriveStore::stat(std::string_view path, struct stat *buf,
                          std::string *etag) {
  DECLARE_METRIC_LATENCY(cd_stat, Metric::kOssMetrics);
  const auto op_t0 = std::chrono::steady_clock::now();
  int final_r = [&]() -> int {
  shared_->check_sighup_forget();
  bool trailing_slash = false;
  std::string norm = canonicalize_path(path, &trailing_slash);
  if (shared_->is_ignored_path(norm)) return -ENOENT;
  if (shared_->journal) {
    UploadJournalEntry pending;
    if (shared_->journal->find_active_for_path(norm, &pending)) {
      if (trailing_slash) return -ENOENT;
      fill_stat_from_pending(pending, buf);
      if (pending.desired_mtime_sec > 0 && buf) {
        buf->st_mtim = timespec{pending.desired_mtime_sec, 0};
      }
      if (etag) {
        *etag = UploadJournal::synthetic_etag_for_sha(pending.content_sha256);
      }
      return 0;
    }
  }
  DriveItem item;
  // Stat always verifies fresh metadata when the file entry expired;
  // IdPathCache already enforces short file_cache_ttl_sec.
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (trailing_slash && !item.is_dir) return -ENOENT;
  if (!item.is_dir && item.size == 0 &&
      (!item.export_mime.empty() || !item.shortcut_target_id.empty())) {
    if (api_->resolve_item_size(&item) == 0) {
      shared_->id_cache->put(norm, item);
    }
  }
  fill_stat_from_item(item, shared_->config, buf);
  if (etag) *etag = item.version;
  return 0;
  }();
  uint64_t total_us = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - op_t0)
          .count());
  shared_->record_op_timing("stat", path, total_us, total_us, 0, 0, final_r);
  return final_r;
}

int CloudDriveStore::list_dir(std::string_view path, ObjectList &results,
                              std::string *context) {
  DECLARE_METRIC_LATENCY(cd_list_dir, Metric::kOssMetrics);
  shared_->check_sighup_forget();
  std::string norm = canonicalize_path(path);
  if (shared_->is_ignored_path(norm)) return -ENOENT;

  if (shared_->config.expose_lost_and_found && norm == "/lost+found") {
    std::vector<DriveItem> orphans;
    int orr = api_->list_orphans(&orphans);
    note_network_result(orr);
    if (orr < 0) {
      if (shared_->config.offline_fallback && is_network_error(orr) &&
          shared_->id_cache->list_cached_dir_any("/lost+found", &orphans)) {
        orr = 0;
      } else {
        return orr;
      }
    } else {
      if (provider_allows_duplicate_names(api_->provider())) {
        disambiguate_duplicate_names(orphans);
      }
      for (const auto &it : orphans) {
        if (is_valid_posix_name(it.name)) {
          shared_->id_cache->put(join_path("/lost+found", it.name), it);
        }
      }
    }
    for (const auto &it : orphans) {
      if (!is_valid_posix_name(it.name) ||
          shared_->is_ignored_path(join_path(norm, it.name))) {
        continue;
      }
      results.emplace_back(it.name, it.is_dir ? 0 : it.size, it.mtime,
                           it.is_dir ? DT_DIR : DT_REG,
                           CompactEtag(it.version));
    }
    if (context) context->clear();
    return 0;
  }

  DriveItem dir;
  int r = resolve_path(norm, &dir);
  if (r < 0) return r;
  if (!dir.is_dir) return -ENOTDIR;

  auto maybe_append_lost_and_found = [&]() {
    if (!shared_->config.expose_lost_and_found || norm != "/") return;
    for (const auto &e : results) {
      if (e.name() == "lost+found") return;
    }
    results.emplace_back("lost+found", 0, timespec{time(nullptr), 0}, DT_DIR,
                         CompactEtag{});
  };

  auto overlay_pending = [&]() {
    if (!shared_->journal) return;
    auto active = shared_->journal->list_active_under_dir(norm);
    if (active.empty()) return;
    for (const auto &p : active) {
      std::string_view parent_sv, name_sv;
      split_path(p.path, &parent_sv, &name_sv);
      std::string fname = p.name.empty() ? std::string(name_sv) : p.name;
      struct timespec mt {
        p.updated_at, 0
      };
      ObjDirent fresh(
          fname, p.file_size, mt, DT_REG,
          CompactEtag(UploadJournal::synthetic_etag_for_sha(p.content_sha256)));
      bool replaced = false;
      for (auto &existing : results) {
        if (existing.name() == fname) {
          existing = fresh;
          replaced = true;
          break;
        }
      }
      if (!replaced) results.push_back(std::move(fresh));
    }
  };

  auto emit_cached_dir = [&](std::vector<DriveItem> &cached) {
    results.reserve(results.size() + cached.size());
    for (auto &it : cached) {
      if (shared_->is_ignored_path(join_path(norm, it.name))) continue;
      if (!it.is_dir && it.size == 0 && !it.shortcut_target_id.empty()) {
        std::string tpath;
        DriveItem target;
        if (shared_->id_cache->find_path_by_id(it.shortcut_target_id, &tpath) &&
            shared_->id_cache->get(tpath, &target) && target.size > 0) {
          it.size = target.size;
          it.version = target.version;
          shared_->id_cache->put(join_path(norm, it.name), it);
        } else if (api_->resolve_item_size(&it) == 0 && it.size > 0) {
          shared_->id_cache->put(join_path(norm, it.name), it);
        }
      }
      results.emplace_back(it.name, it.is_dir ? 0 : it.size, it.mtime,
                           it.is_dir ? DT_DIR : DT_REG,
                           CompactEtag(it.version));
    }
    overlay_pending();
    maybe_append_lost_and_found();
    if (context) context->clear();
  };

  auto try_offline_list = [&](int err) -> bool {
    note_network_result(err);
    if (shared_->config.offline_fallback && is_network_error(err)) {
      std::vector<DriveItem> cached;
      if (shared_->id_cache->list_cached_dir_any(norm, &cached)) {
        emit_cached_dir(cached);
        return true;
      }
    }
    return false;
  };

  if ((!context || context->empty()) &&
      (shared_->config.change_poll_interval_sec > 0 ||
       shared_->config.persist_meta_cache || shared_->config.fast_list ||
       shared_->config.stale_while_revalidate)) {
    std::vector<DriveItem> cached;
    if (shared_->config.stale_while_revalidate) {
      bool is_stale = false;
      if (shared_->id_cache->list_complete_dir_stale(norm, &cached,
                                                     &is_stale)) {
        bool should_refresh = false;
        if (is_stale && !shutting_down_.load(std::memory_order_acquire) &&
            photon::CURRENT != nullptr) {
          std::lock_guard<std::mutex> lk(shared_->swr_mu);
          should_refresh = shared_->swr_refreshing.insert(norm).second;
        }
        if (should_refresh) {
          active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
          photon::thread_create11([this, norm, dir]() {
            DEFER({
              {
                std::lock_guard<std::mutex> lk(shared_->swr_mu);
                shared_->swr_refreshing.erase(norm);
              }
              active_readaheads_.fetch_sub(1, std::memory_order_release);
            });
            if (shutting_down_.load(std::memory_order_acquire)) return;
            OssFileSystem::ScopedBackgroundIo bg_scope;
            if (!dir.remote_drive_id.empty() || !dir.resource_key.empty()) {
              api_->register_item_context(dir);
            }
            if (provider_allows_duplicate_names(api_->provider())) {
              std::vector<DriveItem> fresh;
              list_all_children_disambiguated(norm, dir.effective_id(), &fresh);
            } else {
              const uint64_t swr_gen = shared_->id_cache->dir_generation(norm);
              std::string pt;
              std::vector<DriveItem> all_valid;
              bool incomplete = false;
              do {
                std::vector<DriveItem> page;
                int rr = api_->list_children(dir.id, &page, &pt, 0);
                if (rr < 0) return;
                if (api_->last_list_incomplete()) incomplete = true;
                for (auto &it : page) {
                  if (!is_valid_posix_name(it.name)) continue;
                  all_valid.push_back(std::move(it));
                }
              } while (!pt.empty());
              if (!incomplete) {
                shared_->id_cache->sync_dir_children(norm, all_valid, swr_gen,
                                                     /*check_gen=*/true);
              }
            }
          });
        }
        emit_cached_dir(cached);
        return 0;
      }
    } else if (shared_->id_cache->list_complete_dir(norm, &cached)) {
      emit_cached_dir(cached);
      return 0;
    }
  }

  if (!dir.remote_drive_id.empty() || !dir.resource_key.empty()) {
    api_->register_item_context(dir);
  }

  if (provider_allows_duplicate_names(api_->provider())) {
    std::vector<DriveItem> items;
    r = list_all_children_disambiguated(norm, dir.effective_id(), &items);
    if (r == -ENOENT) {
      shared_->id_cache->erase_subtree(norm);
      r = resolve_path(norm, &dir, true);
      if (r == 0 && dir.is_dir) {
        r = list_all_children_disambiguated(norm, dir.effective_id(), &items);
      }
    }
    if (r < 0) {
      if (try_offline_list(r)) return 0;
      return r;
    }
    note_network_result(0);
    results.reserve(results.size() + items.size());
    for (const auto &it : items) {
      if (shared_->is_ignored_path(join_path(norm, it.name))) continue;
      results.emplace_back(it.name, it.is_dir ? 0 : it.size, it.mtime,
                           it.is_dir ? DT_DIR : DT_REG,
                           CompactEtag(it.version));
    }
    overlay_pending();
    maybe_append_lost_and_found();
    if (context) context->clear();
    maybe_trigger_metadata_prefetch(norm, items);
    return 0;
  }

  // OneDrive: names are unique, so incremental pagination via *context works.
  auto emit_page = [&](std::vector<DriveItem> &page,
                       std::vector<DriveItem> *sync_buf,
                       uint64_t expected_parent_gen) {
    results.reserve(results.size() + page.size());
    for (auto &it : page) {
      if (!is_valid_posix_name(it.name)) continue;
      std::string child_p = join_path(norm, it.name);
      shared_->id_cache->put_if_gen(child_p, it, expected_parent_gen);
      if (!shared_->is_ignored_path(child_p)) {
        results.emplace_back(it.name, it.is_dir ? 0 : it.size, it.mtime,
                             it.is_dir ? DT_DIR : DT_REG,
                             CompactEtag(it.version));
      }
      if (sync_buf) sync_buf->push_back(std::move(it));
    }
  };

  if (context) {
    bool was_empty = context->empty();
    uint64_t page_start_gen = 0;
    if (was_empty) {
      page_start_gen = shared_->id_cache->dir_generation(norm);
    } else {
      std::lock_guard<std::mutex> lk(shared_->pending_sync_mu);
      auto pit = shared_->pending_sync_pages.find(norm);
      page_start_gen = (pit != shared_->pending_sync_pages.end())
                           ? pit->second.start_gen
                           : shared_->id_cache->dir_generation(norm);
    }
    std::vector<DriveItem> page;
    r = api_->list_children(dir.id, &page, context, 0);
    if (r == -ENOENT && was_empty) {
      shared_->id_cache->erase_subtree(norm);
      r = resolve_path(norm, &dir, true);
      if (r == 0 && dir.is_dir) {
        page_start_gen = shared_->id_cache->dir_generation(norm);
        r = api_->list_children(dir.id, &page, context, 0);
      }
    }
    if (r < 0) {
      {
        std::lock_guard<std::mutex> lk(shared_->pending_sync_mu);
        shared_->pending_sync_pages.erase(norm);
      }
      if (was_empty && try_offline_list(r)) return 0;
      return r;
    }
    note_network_result(0);

    std::vector<DriveItem> page_valid;
    emit_page(page, &page_valid, page_start_gen);
    std::vector<DriveItem> finished_items;
    uint64_t finished_start_gen = page_start_gen;
    bool run_sync = false;
    {
      std::lock_guard<std::mutex> lk(shared_->pending_sync_mu);
      if (was_empty) {
        if (shared_->pending_sync_pages.size() >= 64) {
          shared_->pending_sync_pages.clear();
        }
        auto &entry = shared_->pending_sync_pages[norm];
        entry.start_gen = page_start_gen;
        entry.items.clear();
      }
      auto it = shared_->pending_sync_pages.find(norm);
      if (it != shared_->pending_sync_pages.end()) {
        for (auto &item : page_valid) {
          it->second.items.push_back(std::move(item));
        }
        if (context->empty()) {
          finished_start_gen = it->second.start_gen;
          finished_items = std::move(it->second.items);
          shared_->pending_sync_pages.erase(it);
          run_sync = true;
        }
      }
    }
    if (context->empty()) {
      if (run_sync && !api_->last_list_incomplete()) {
        shared_->id_cache->sync_dir_children(norm, finished_items,
                                             finished_start_gen,
                                             /*check_gen=*/true);
      }
      overlay_pending();
      maybe_append_lost_and_found();
      maybe_trigger_metadata_prefetch(norm, finished_items);
    }
    return 0;
  }

  const uint64_t full_start_gen = shared_->id_cache->dir_generation(norm);
  std::string page_token;
  std::vector<DriveItem> all_valid;
  bool incomplete = false;
  do {
    std::vector<DriveItem> page;
    r = api_->list_children(dir.id, &page, &page_token, 0);
    if (r < 0) {
      if (all_valid.empty() && try_offline_list(r)) return 0;
      return r;
    }
    note_network_result(0);
    if (api_->last_list_incomplete()) incomplete = true;
    emit_page(page, &all_valid, full_start_gen);
  } while (!page_token.empty());
  if (!incomplete) {
    shared_->id_cache->sync_dir_children(norm, all_valid, full_start_gen,
                                         /*check_gen=*/true);
  }
  overlay_pending();
  maybe_append_lost_and_found();
  maybe_trigger_metadata_prefetch(norm, all_valid);
  return 0;
}

int CloudDriveStore::is_dir_empty(std::string_view path, bool &is_empty) {
  std::string norm = canonicalize_path(path);
  DriveItem dir;
  int r = resolve_path(norm, &dir);
  if (r == -ENOENT) {
    is_empty = true;
    return 0;
  }
  if (r < 0) return r;
  if (!dir.is_dir) return -ENOTDIR;

  if (shared_->journal && !shared_->journal->list_active_under_dir(norm).empty()) {
    is_empty = false;
    return 0;
  }
  {
    std::vector<DriveItem> cached;
    if (shared_->id_cache->list_complete_dir(norm, &cached)) {
      is_empty = cached.empty();
      return 0;
    }
  }

  if (!dir.remote_drive_id.empty() || !dir.resource_key.empty()) {
    api_->register_item_context(dir);
  }
  std::vector<DriveItem> children;
  std::string tok;
  r = api_->list_children(dir.effective_id(), &children, &tok, 1);
  if (r == -ENOENT) {
    shared_->id_cache->erase_subtree(norm);
    r = resolve_path(norm, &dir, true);
    if (r == -ENOENT) {
      is_empty = true;
      return 0;
    }
    if (r < 0) return r;
    if (!dir.is_dir) return -ENOTDIR;
    children.clear();
    tok.clear();
    r = api_->list_children(dir.effective_id(), &children, &tok, 1);
  }
  if (r < 0) return r;
  is_empty = children.empty();
  return 0;
}

ssize_t CloudDriveStore::get_object_range(std::string_view path,
                                          const struct iovec *iov, int iovcnt,
                                          off_t offset,
                                          std::string *response_etag) {
  auto time_before_req = std::chrono::steady_clock::now();
  uint64_t meta_us = 0;
  uint64_t cache_us = 0;
  uint64_t net_us = 0;
  ssize_t final_ret = [&]() -> ssize_t {
  if (offset < 0) return -EINVAL;
  (void)check_memory_pressure();
  iovector_view view(const_cast<struct iovec *>(iov), iovcnt);
  size_t count = view.sum();
  if (count == 0) return 0;

  std::string norm = canonicalize_path(path);
  if (shared_->is_ignored_path(norm)) return -ENOENT;
  if (shared_->journal) {
    UploadJournalEntry pending;
    if (shared_->journal->find_active_for_path(norm, &pending)) {
      ssize_t got = read_pending_to_iov(
          shared_->journal->data_path(pending.entry_id), pending.file_size,
          offset, iov, iovcnt);
      if (got >= 0) {
        if (response_etag) {
          *response_etag =
              UploadJournal::synthetic_etag_for_sha(pending.content_sha256);
        }
        return got;
      }
      if (got != -EAGAIN) return got;
    }
  }
  for (int pass = 0; pass < 2; pass++) {
    DriveItem item;
    auto meta_t0 = std::chrono::steady_clock::now();
    int r = resolve_path(norm, &item, pass > 0);
    meta_us += static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - meta_t0)
            .count());
    if (r < 0) return r;
    if (item.is_dir) return -EISDIR;

    const bool use_read_cache =
        shared_->read_cache && !item.version.empty() && item.size > 0 &&
        static_cast<uint64_t>(offset) < item.size &&
        count <= item.size - static_cast<uint64_t>(offset);
    std::string rc_key;
    if (use_read_cache) {
      auto cache_t0 = std::chrono::steady_clock::now();
      rc_key = SparseReadCache::make_key(api_->provider(), item.effective_id(),
                                         item.version);
      ssize_t hit = shared_->read_cache->read_to_iov(
          rc_key, item.size, static_cast<uint64_t>(offset), iov, iovcnt);
      cache_us += static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::microseconds>(
              std::chrono::steady_clock::now() - cache_t0)
              .count());
      if (hit >= 0) {
        maybe_trigger_footer_prefetch(item, rc_key);
        maybe_trigger_read_ahead(norm, item, rc_key,
                                 static_cast<uint64_t>(offset), count);
        if (response_etag) *response_etag = item.version;
        return hit;
      }
    }

    maybe_trigger_baidu_sibling_dlink_prefetch(norm, item);

    const bool track_fg_dl = !is_current_background_io();
    if (track_fg_dl) {
      shared_->active_fg_downloads.fetch_add(1, std::memory_order_relaxed);
    }
    DEFER({
      if (track_fg_dl) {
        shared_->active_fg_downloads.fetch_sub(1, std::memory_order_relaxed);
      }
    });

    if (use_read_cache) {
      bool need_retry_enoent = false;
      bool fallback_direct = false;
      auto net_t0 = std::chrono::steady_clock::now();
      int fr = fill_read_cache_for_range(
          item, norm, rc_key, static_cast<uint64_t>(offset), count,
          &need_retry_enoent, &fallback_direct);
      net_us += static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::microseconds>(
              std::chrono::steady_clock::now() - net_t0)
              .count());
      if (need_retry_enoent && pass == 0) {
        shared_->id_cache->erase(norm);
        continue;
      }
      if (fr < 0) return fr;
      if (!fallback_direct) {
        maybe_record_discovered_md5(norm, item);
        if (shared_->read_cache->is_fully_cached(rc_key, item.size)) {
          int vr = verify_full_cache_if_needed(item, rc_key);
          if (vr < 0) return vr;
        }
        auto cache_t1 = std::chrono::steady_clock::now();
        ssize_t hit = shared_->read_cache->read_to_iov(
            rc_key, item.size, static_cast<uint64_t>(offset), iov, iovcnt,
            /*count_hit=*/false);
        cache_us += static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - cache_t1)
                .count());
        if (hit >= 0) {
          maybe_trigger_footer_prefetch(item, rc_key);
          maybe_trigger_read_ahead(norm, item, rc_key,
                                   static_cast<uint64_t>(offset), count);
          if (response_etag) *response_etag = item.version;
          return hit;
        }
      }
    }

    const std::pair<uint64_t, uint64_t> direct_span{
        static_cast<uint64_t>(offset),
        static_cast<uint64_t>(offset) + count};
    if (!use_read_cache && shared_->config.read_wait_ms > 0) {
      {
        std::lock_guard<std::mutex> lk(shared_->inflight_read_mu);
        shared_->inflight_reads[norm].push_back(direct_span);
      }
      wait_for_preceding_direct_read(norm, static_cast<uint64_t>(offset));
    }
    DEFER({
      if (!use_read_cache && shared_->config.read_wait_ms > 0) {
        std::lock_guard<std::mutex> lk(shared_->inflight_read_mu);
        auto it = shared_->inflight_reads.find(norm);
        if (it != shared_->inflight_reads.end()) {
          auto &vec = it->second;
          for (auto vit = vec.begin(); vit != vec.end(); ++vit) {
            if (*vit == direct_span) {
              vec.erase(vit);
              break;
            }
          }
          if (vec.empty()) shared_->inflight_reads.erase(it);
        }
        shared_->inflight_reads_cv.notify_all();
      }
    });

    auto net_t0 = std::chrono::steady_clock::now();
    ssize_t got = 0;
    bool did_coalesce = false;
    if (!use_read_cache && shared_->config.range_coalesce_gap_bytes > 0) {
      got = download_range_coalesced(item, norm, static_cast<uint64_t>(offset),
                                     count, iov, iovcnt, &did_coalesce);
    }
    if (!did_coalesce) {
      IovecSink sink(iov, iovcnt);
      got = api_->download(item, static_cast<uint64_t>(offset), count, &sink);
      note_network_result(got < 0 ? static_cast<int>(got) : 0);
    }
    net_us += static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - net_t0)
            .count());
    if (got == -ENOENT && pass == 0) {
      shared_->id_cache->erase(norm);
      continue;
    }
    if (got < 0) return got;
    if (got > 0 && got != static_cast<ssize_t>(count)) {
      if (!item.export_mime.empty() && got < static_cast<ssize_t>(count)) {
        item.size = static_cast<uint64_t>(offset) + static_cast<uint64_t>(got);
        shared_->id_cache->put(norm, item);
        if (response_etag) *response_etag = item.version;
        return got;
      }
      LOG_ERROR("unexpected range size for `, off `, expected `, got `", norm,
                offset, count, got);
      return -EINVAL;
    }
    maybe_record_discovered_md5(norm, item);
    if (response_etag) *response_etag = item.version;
    return got;
  }
  return -ENOENT;
  }();
  uint64_t total_us = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - time_before_req)
          .count());
  shared_->record_op_timing("read", path, total_us, meta_us, cache_us, net_us,
                            final_ret);
  if (final_ret >= 0) {
    if (final_ret > 0) {
      shared_->app_read_bytes.fetch_add(static_cast<uint64_t>(final_ret),
                                        std::memory_order_relaxed);
    }
    shared_->app_read_requests.fetch_add(1, std::memory_order_relaxed);
    REPORT_ALL_METRIC_SUCCESSFUL(oss_read, Metric::kOssMetrics, time_before_req,
                                 static_cast<uint64_t>(final_ret));
  } else {
    REPORT_ALL_METRIC_FAILED(oss_read, Metric::kOssMetrics, time_before_req);
  }
  return final_ret;
}

ssize_t CloudDriveStore::get_object_range_to_fd(std::string_view path, int fd,
                                                off_t fd_offset,
                                                off_t obj_offset,
                                                size_t count) {
  auto time_before_req = std::chrono::steady_clock::now();
  ssize_t final_ret = [&]() -> ssize_t {
  if (fd_offset < 0 || obj_offset < 0) return -EINVAL;
  if (count == 0) return 0;

  std::string norm = canonicalize_path(path);
  if (shared_->is_ignored_path(norm)) return -ENOENT;
  if (shared_->journal) {
    UploadJournalEntry pending;
    if (shared_->journal->find_active_for_path(norm, &pending)) {
      ssize_t got = read_pending_to_fd(
          shared_->journal->data_path(pending.entry_id), pending.file_size, fd,
          fd_offset, obj_offset, count);
      if (got >= 0) return got;
      if (got != -EAGAIN) return got;
    }
  }
  for (int pass = 0; pass < 2; pass++) {
    DriveItem item;
    int r = resolve_path(norm, &item, pass > 0);
    if (r < 0) return r;
    if (item.is_dir) return -EISDIR;

    const bool use_read_cache =
        shared_->read_cache && !item.version.empty() && item.size > 0 &&
        static_cast<uint64_t>(obj_offset) < item.size &&
        count <= item.size - static_cast<uint64_t>(obj_offset);
    std::string rc_key;
    if (use_read_cache) {
      rc_key = SparseReadCache::make_key(api_->provider(), item.effective_id(),
                                         item.version);
      ssize_t hit = shared_->read_cache->read_to_fd(
          rc_key, item.size, fd, fd_offset, static_cast<uint64_t>(obj_offset),
          count);
      if (hit >= 0) {
        maybe_trigger_read_ahead(norm, item, rc_key,
                                 static_cast<uint64_t>(obj_offset), count);
        return hit;
      }
    }

    maybe_trigger_baidu_sibling_dlink_prefetch(norm, item);

    const bool track_fg_dl = !is_current_background_io();
    if (track_fg_dl) {
      shared_->active_fg_downloads.fetch_add(1, std::memory_order_relaxed);
    }
    DEFER({
      if (track_fg_dl) {
        shared_->active_fg_downloads.fetch_sub(1, std::memory_order_relaxed);
      }
    });

    if (use_read_cache) {
      bool need_retry_enoent = false;
      bool fallback_direct = false;
      int fr = fill_read_cache_for_range(
          item, norm, rc_key, static_cast<uint64_t>(obj_offset), count,
          &need_retry_enoent, &fallback_direct);
      if (need_retry_enoent && pass == 0) {
        shared_->id_cache->erase(norm);
        continue;
      }
      if (fr < 0) return fr;
      if (!fallback_direct) {
        maybe_record_discovered_md5(norm, item);
        if (shared_->read_cache->is_fully_cached(rc_key, item.size)) {
          int vr = verify_full_cache_if_needed(item, rc_key);
          if (vr < 0) return vr;
        }
        ssize_t hit = shared_->read_cache->read_to_fd(
            rc_key, item.size, fd, fd_offset, static_cast<uint64_t>(obj_offset),
            count, /*count_hit=*/false);
        if (hit >= 0) {
          maybe_trigger_read_ahead(norm, item, rc_key,
                                   static_cast<uint64_t>(obj_offset), count);
          return hit;
        }
      }
    }

    const std::pair<uint64_t, uint64_t> direct_span{
        static_cast<uint64_t>(obj_offset),
        static_cast<uint64_t>(obj_offset) + count};
    if (!use_read_cache && shared_->config.read_wait_ms > 0) {
      {
        std::lock_guard<std::mutex> lk(shared_->inflight_read_mu);
        shared_->inflight_reads[norm].push_back(direct_span);
      }
      wait_for_preceding_direct_read(norm, static_cast<uint64_t>(obj_offset));
    }
    DEFER({
      if (!use_read_cache && shared_->config.read_wait_ms > 0) {
        std::lock_guard<std::mutex> lk(shared_->inflight_read_mu);
        auto it = shared_->inflight_reads.find(norm);
        if (it != shared_->inflight_reads.end()) {
          auto &vec = it->second;
          for (auto vit = vec.begin(); vit != vec.end(); ++vit) {
            if (*vit == direct_span) {
              vec.erase(vit);
              break;
            }
          }
          if (vec.empty()) shared_->inflight_reads.erase(it);
        }
        shared_->inflight_reads_cv.notify_all();
      }
    });

    FdSink sink(fd, fd_offset, count);
    ssize_t got = api_->download(item, static_cast<uint64_t>(obj_offset), count,
                                 &sink);
    note_network_result(got < 0 ? static_cast<int>(got) : 0);
    if (got == -ENOENT && pass == 0) {
      shared_->id_cache->erase(norm);
      continue;
    }
    if (got < 0) return got;
    if (got > 0 && got != static_cast<ssize_t>(count)) {
      if (!item.export_mime.empty() && got < static_cast<ssize_t>(count)) {
        item.size =
            static_cast<uint64_t>(obj_offset) + static_cast<uint64_t>(got);
        shared_->id_cache->put(norm, item);
        return got;
      }
      LOG_ERROR("unexpected range size to fd for `, off `, expected `, got `",
                norm, obj_offset, count, got);
      return -EINVAL;
    }
    maybe_record_discovered_md5(norm, item);
    return got;
  }
  return -ENOENT;
  }();
  if (final_ret >= 0) {
    if (final_ret > 0) {
      shared_->app_read_bytes.fetch_add(static_cast<uint64_t>(final_ret),
                                        std::memory_order_relaxed);
    }
    shared_->app_read_requests.fetch_add(1, std::memory_order_relaxed);
    REPORT_ALL_METRIC_SUCCESSFUL(oss_read_to_disk, Metric::kOssMetrics,
                                 time_before_req,
                                 static_cast<uint64_t>(final_ret));
  } else {
    REPORT_ALL_METRIC_FAILED(oss_read_to_disk, Metric::kOssMetrics,
                             time_before_req);
  }
  return final_ret;
}

static bool is_permanent_upload_error(int r) {
  return r == -EINVAL || r == -EISDIR || r == -ENOTDIR || r == -EFBIG ||
         r == -EROFS || r == -ENAMETOOLONG || r == -EACCES || r == -ENOSPC ||
         r == -EDQUOT;
}

static bool upload_matches_remote_hash(Provider p, const DriveItem &remote,
                                       UploadSource *src) {
  if (!src || remote.is_dir || remote.skip_checksum ||
      remote.size != src->size()) {
    return false;
  }
  if (p == Provider::kOneDrive) {
    if (is_quick_xor_hash(remote.content_hash)) {
      std::string local_qxh;
      return compute_quick_xor_hash(src, &local_qxh) == 0 &&
             local_qxh == remote.content_hash;
    }
    if (is_hex_sha256(remote.sha256_hash)) {
      std::string local_sha256;
      return compute_sha256_hex(src, 0, src->size(), &local_sha256) == 0 &&
             ascii_equals_ignore_case(local_sha256, remote.sha256_hash);
    }
    if (is_hex_sha1(remote.sha1_hash)) {
      std::string local_sha1;
      return compute_sha1_hex(src, 0, src->size(), &local_sha1) == 0 &&
             ascii_equals_ignore_case(local_sha1, remote.sha1_hash);
    }
    if (is_hex_crc32(remote.crc32_hash)) {
      std::string local_crc32;
      return compute_crc32_hex(src, 0, src->size(), &local_crc32) == 0 &&
             ascii_equals_ignore_case(local_crc32, remote.crc32_hash);
    }
    return false;
  }
  if (p == Provider::kGoogleDrive) {
    if (is_hex_md5(remote.content_hash)) {
      std::string local_md5;
      return compute_md5_hex(src, 0, src->size(), &local_md5) == 0 &&
             ascii_equals_ignore_case(local_md5, remote.content_hash);
    }
    if (is_hex_sha256(remote.sha256_hash)) {
      std::string local_sha256;
      return compute_sha256_hex(src, 0, src->size(), &local_sha256) == 0 &&
             ascii_equals_ignore_case(local_sha256, remote.sha256_hash);
    }
    if (is_hex_sha1(remote.sha1_hash)) {
      std::string local_sha1;
      return compute_sha1_hex(src, 0, src->size(), &local_sha1) == 0 &&
             ascii_equals_ignore_case(local_sha1, remote.sha1_hash);
    }
    return false;
  }
  if (p == Provider::kBaidu) {
    // Baidu's xpan `md5` field is obfuscated / composite for multi-slice files
    // (> 4 MiB). Prefer locally verified MD5 (`local_content_md5`) first, then
    // only trust `remote.content_hash` for single-slice files (<= 4 MiB).
    constexpr uint64_t kBaiduSingleSliceMax = 4ULL * 1024 * 1024;
    std::string expected;
    if (is_hex_md5(remote.local_content_md5)) {
      expected = remote.local_content_md5;
    } else if (remote.size <= kBaiduSingleSliceMax &&
               is_hex_md5(remote.content_hash)) {
      expected = remote.content_hash;
    }
    if (!is_hex_md5(expected)) return false;
    std::string local_md5;
    return compute_md5_hex(src, 0, src->size(), &local_md5) == 0 &&
           ascii_equals_ignore_case(local_md5, expected);
  }
  return false;
}

ssize_t CloudDriveStore::upload_from_source(std::string_view path,
                                            UploadSource *src,
                                            std::string *etag,
                                            const std::string *expected_etag) {
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string norm = canonicalize_path(path);
  if (norm == "/") return -EISDIR;
  if (shared_->is_ignored_path(norm)) return -EACCES;

  std::string_view parent_sv, name;
  split_path(norm, &parent_sv, &name);
  if (!is_valid_posix_name(name)) return -EINVAL;
  int plr = check_onedrive_path_limit(
      shared_->config, norm,
      shared_->provider_shared
          ? shared_->provider_shared->od_root_prefix_utf16.load(
                std::memory_order_relaxed)
          : 0);
  if (plr < 0) return plr;
  std::string parent_path(parent_sv);

  auto preserve_conflict = [&](const std::string &target_id,
                               const std::string &parent_id,
                               const std::string &exp_ver,
                               const std::string &rem_ver) {
    if (!shared_->journal) return;
    UploadJournalEntry jentry;
    if (shared_->journal->begin_upload(norm, target_id, parent_id,
                                       std::string(name), exp_ver, src,
                                       &jentry) == 0) {
      shared_->journal->mark_conflict(jentry.entry_id, rem_ver, -ESTALE);
    }
  };

  const bool check_conflict = expected_etag && !expected_etag->empty() &&
                              expected_etag->compare(0, 6, "local:") != 0;

  // Opt-in async writeback fast path (comparable to rclone
  // --vfs-cache-mode=writes, backed by durable SHA-256 UploadJournal).
  if (shared_->config.async_writeback && shared_->journal) {
    uint64_t limit = shared_->config.async_writeback_max_pending_bytes;
    if (limit > 0) {
      uint64_t wait_limit = shared_->config.write_wait_ms > 0
                                ? shared_->config.write_wait_ms
                                : 5000;
      for (uint64_t waited_ms = 0;
           waited_ms < wait_limit && shared_->journal->pending_bytes() >= limit;
           waited_ms += 20) {
        shared_->start_async_workers_if_needed();
        shared_->notify_async_workers();
        sleep_us(20 * 1000);
      }
    }
    if (limit == 0 || shared_->journal->pending_bytes() < limit) {
      DriveItem cached_item;
      auto st = shared_->id_cache->lookup(norm, &cached_item);
      if (st == IdPathCache::LookupStatus::kHit && cached_item.is_dir) {
        return -EISDIR;
      }
      if (st == IdPathCache::LookupStatus::kHit &&
          ((!cached_item.export_mime.empty() &&
            !api_->can_import_update(cached_item)) ||
           (shared_->config.large_file_read_only > 0 &&
            cached_item.size > shared_->config.large_file_read_only))) {
        return -EROFS;
      }
      std::string target_id;
      std::string parent_id;
      if (st == IdPathCache::LookupStatus::kHit) {
        if (check_conflict && !cached_item.version.empty() &&
            cached_item.version.compare(0, 6, "local:") != 0 &&
            cached_item.version != *expected_etag) {
          preserve_conflict(cached_item.id, cached_item.parent_id,
                            *expected_etag, cached_item.version);
          return -ESTALE;
        }
        target_id = cached_item.id;
        parent_id = cached_item.parent_id;
      } else {
        UploadJournalEntry prev_pending;
        if (shared_->journal->find_active_for_path(norm, &prev_pending)) {
          target_id = prev_pending.target_id;
          parent_id = prev_pending.parent_id;
        }
      }
      if (parent_id.empty()) {
        DriveItem parent_item;
        if (shared_->id_cache->get(parent_path, &parent_item)) {
          if (!parent_item.is_dir) return -ENOTDIR;
          parent_id = parent_item.effective_id();
        }
      }

      UploadJournalEntry jentry;
      int jr = shared_->journal->enqueue_async_upload(
          norm, target_id, parent_id, std::string(name),
          check_conflict ? *expected_etag : std::string(), src, &jentry,
          shared_->config.async_writeback_delay_sec);
      if (jr < 0) return jr;
      if (shared_->read_cache && !target_id.empty()) {
        shared_->read_cache->invalidate_item(target_id);
      }

      DriveItem synth;
      synth.id = target_id;
      synth.name = std::string(name);
      synth.parent_id = parent_id;
      synth.is_dir = false;
      synth.size = src->size();
      synth.mtime.tv_sec = jentry.updated_at;
      synth.version =
          UploadJournal::synthetic_etag_for_sha(jentry.content_sha256);
      shared_->id_cache->put(norm, synth);
      if (etag) *etag = synth.version;

      shared_->start_async_workers_if_needed();
      shared_->notify_async_workers();
      return static_cast<ssize_t>(src->size());
    }
  }

  DriveItem existing;
  int r = resolve_path(norm, &existing);
  if (r == -ENOENT && check_conflict) {
    // Double-check remotely so a short-lived negative cache entry can never
    // trigger a false conflict when updating an existing file.
    r = resolve_path(norm, &existing, true);
  }
  if (r == 0) {
    if (existing.is_dir) return -EISDIR;
    if (!existing.export_mime.empty() && !api_->can_import_update(existing)) {
      return -EROFS;
    }
    if (shared_->config.large_file_read_only > 0 &&
        existing.size > shared_->config.large_file_read_only) {
      return -EROFS;
    }
    const bool atomic_if_match =
        check_conflict && api_->supports_atomic_if_match();
    if (check_conflict && !atomic_if_match) {
      DriveItem fresh;
      r = api_->get_item(existing.id, &fresh);
      if (r == -ENOENT) {
        shared_->id_cache->erase(norm);
        preserve_conflict(existing.id, existing.parent_id, *expected_etag,
                          "<deleted>");
        return -ESTALE;
      }
      if (r < 0) return r;
      if (!fresh.version.empty() && fresh.version != *expected_etag) {
        LOG_ERROR("remote version conflict on `: expected `, found `", norm,
                  *expected_etag, fresh.version);
        shared_->id_cache->put(norm, fresh);
        preserve_conflict(fresh.id, fresh.parent_id, *expected_etag,
                          fresh.version);
        return -ESTALE;
      }
      // Preserve locally computed true full-file MD5 (e.g. Baidu multi-slice
      // files whose remote md5 is obfuscated) when remote version/size match.
      if (fresh.local_content_md5.empty() &&
          !existing.local_content_md5.empty() &&
          fresh.version == existing.version && fresh.size == existing.size) {
        fresh.local_content_md5 = existing.local_content_md5;
      }
      existing = std::move(fresh);
    } else if (atomic_if_match && !existing.version.empty() &&
               existing.version != *expected_etag) {
      LOG_ERROR("remote version conflict on `: expected `, found `", norm,
                *expected_etag, existing.version);
      preserve_conflict(existing.id, existing.parent_id, *expected_etag,
                        existing.version);
      return -ESTALE;
    }

    if (api_->provider() == Provider::kBaidu &&
        existing.local_content_md5.empty()) {
      std::string discovered_md5;
      if (api_->lookup_discovered_md5(existing, &discovered_md5) &&
          is_hex_md5(discovered_md5)) {
        existing.local_content_md5 = std::move(discovered_md5);
      }
    }
    if (upload_matches_remote_hash(api_->provider(), existing, src)) {
      LOG_INFO("skipping redundant upload for ` (size=` hash unchanged)", norm,
               existing.size);
      if (etag) *etag = existing.version;
      return static_cast<ssize_t>(src->size());
    }

    UploadJournalEntry jentry;
    UploadSessionState state;
    bool journaled = false;
    if (shared_->journal) {
      int jr = shared_->journal->begin_upload(
          norm, existing.id, existing.parent_id, std::string(name),
          check_conflict ? *expected_etag : std::string(), src, &jentry);
      if (jr == 0) {
        journaled = true;
        state.session_url = jentry.session_url;
        state.committed_offset = jentry.committed_offset;
        state.uploaded_parts = jentry.uploaded_parts;
        state.upload_base = jentry.upload_base;
        state.crypt_header = jentry.crypt_header;
        state.cancel_token = std::make_shared<CancelToken>();
        shared_->journal->register_cancel_token(jentry.entry_id,
                                                state.cancel_token);
        state.on_checkpoint = [this, id = jentry.entry_id](
                                  const UploadCheckpoint &cp) {
          shared_->journal->update_checkpoint(id, cp);
        };
      }
    }

    DriveItem updated;
    r = api_->upload_replace(existing, src, &updated,
                             journaled ? &state : nullptr,
                             atomic_if_match ? expected_etag : nullptr);
    if (r == -ESTALE && check_conflict) {
      std::string rem_ver = "<modified>";
      DriveItem fresh;
      if (api_->get_item(existing.id, &fresh) == 0) {
        if (!fresh.version.empty()) rem_ver = fresh.version;
        shared_->id_cache->put(norm, fresh);
      } else {
        shared_->id_cache->erase(norm);
      }
      LOG_ERROR("remote version conflict on `: expected `, found `", norm,
                *expected_etag, rem_ver);
      if (journaled) {
        shared_->journal->mark_conflict(jentry.entry_id, rem_ver, -ESTALE);
      }
      return -ESTALE;
    } else if (r == -ENOENT) {
      shared_->id_cache->erase(norm);
      if (check_conflict) {
        if (journaled) {
          shared_->journal->mark_conflict(jentry.entry_id, "<deleted>",
                                          -ESTALE);
        }
        return -ESTALE;
      }
      if (journaled) shared_->journal->complete(jentry.entry_id);
      // File vanished remotely; fall through to upload_new under parent.
    } else if (r < 0) {
      if (journaled) {
        if (r == -ECANCELED) {
          shared_->journal->complete(jentry.entry_id);
        } else if (is_permanent_upload_error(r)) {
          shared_->journal->mark_failed(jentry.entry_id, r);
        } else {
          shared_->journal->mark_retry_pending(jentry.entry_id, r);
        }
      }
      return r;
    } else {
      if (journaled) shared_->journal->complete(jentry.entry_id);
      if (shared_->read_cache) {
        shared_->read_cache->invalidate_item(existing.effective_id());
      }
      shared_->id_cache->put(norm, updated);
      if (etag) *etag = updated.version;
      return static_cast<ssize_t>(src->size());
    }
  } else if (r != -ENOENT) {
    return r;
  } else if (check_conflict) {
    preserve_conflict("", "", *expected_etag, "<deleted>");
    return -ESTALE;
  }

  DriveItem parent;
  r = resolve_path(parent_path, &parent);
  if (r < 0) return r;
  if (!parent.is_dir) return -ENOTDIR;
  if (!parent.remote_drive_id.empty() || !parent.resource_key.empty()) {
    api_->register_item_context(parent);
  }

  UploadJournalEntry jentry;
  UploadSessionState state;
  bool journaled = false;
  if (shared_->journal) {
    int jr = shared_->journal->begin_upload(
        norm, "", parent.effective_id(), std::string(name), "", src, &jentry);
    if (jr == 0) {
      journaled = true;
      state.session_url = jentry.session_url;
      state.committed_offset = jentry.committed_offset;
      state.uploaded_parts = jentry.uploaded_parts;
      state.upload_base = jentry.upload_base;
      state.crypt_header = jentry.crypt_header;
      state.cancel_token = std::make_shared<CancelToken>();
      shared_->journal->register_cancel_token(jentry.entry_id,
                                              state.cancel_token);
      state.on_checkpoint = [this, id = jentry.entry_id](
                                const UploadCheckpoint &cp) {
        shared_->journal->update_checkpoint(id, cp);
      };
    }
  }

  // If the local name was disambiguated from a duplicate group, upload under
  // that name only if it didn't match an existing item above.
  DriveItem created;
  r = api_->upload_new(parent.effective_id(), name, src, &created,
                       journaled ? &state : nullptr);
  if (r == -ENOENT) {
    shared_->id_cache->erase_subtree(parent_path);
    r = resolve_path(parent_path, &parent, true);
    if (r < 0) {
      if (journaled) shared_->journal->mark_retry_pending(jentry.entry_id, r);
      return r;
    }
    if (!parent.is_dir) {
      if (journaled) shared_->journal->mark_failed(jentry.entry_id, -ENOTDIR);
      return -ENOTDIR;
    }
    r = api_->upload_new(parent.effective_id(), name, src, &created,
                         journaled ? &state : nullptr);
  }
  if (r < 0) {
    if (journaled) {
      if (r == -ECANCELED) {
        shared_->journal->complete(jentry.entry_id);
      } else if (is_permanent_upload_error(r)) {
        shared_->journal->mark_failed(jentry.entry_id, r);
      } else {
        shared_->journal->mark_retry_pending(jentry.entry_id, r);
      }
    }
    return r;
  }
  if (journaled) shared_->journal->complete(jentry.entry_id);
  shared_->id_cache->put(norm, created);
  if (etag) *etag = created.version;
  return static_cast<ssize_t>(src->size());
}

void CloudDriveStore::process_claimed_journal_entry(
    const UploadJournalEntry &entry, RecoveryReport *rep) {
  if (rep) rep->scanned++;
  DEFER(shared_->notify_async_done());

  std::string dpath = shared_->journal->data_path(entry.entry_id);
  int fd = ::open(dpath.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    int e = -errno;
    LOG_ERROR("recovery: cannot open journal data ` for `: errno `", dpath,
              entry.path, -e);
    shared_->journal->mark_failed(entry.entry_id, e);
    if (rep) rep->failed++;
    return;
  }
  DEFER(::close(fd));

  struct stat st;
  if (::fstat(fd, &st) != 0 ||
      static_cast<uint64_t>(st.st_size) != entry.file_size) {
    LOG_ERROR("recovery: size mismatch for journal ` (`)", entry.entry_id,
              entry.path);
    shared_->journal->mark_failed(entry.entry_id, -EIO);
    if (rep) rep->failed++;
    return;
  }
  if (!entry.content_sha256.empty() &&
      entry.content_sha256.rfind("fast:", 0) != 0) {
    std::string actual_sha;
    int hr = compute_fd_sha256(fd, entry.file_size, &actual_sha);
    if (hr < 0 || actual_sha != entry.content_sha256) {
      LOG_ERROR("recovery: checksum mismatch for journal ` (`)", entry.entry_id,
                entry.path);
      shared_->journal->mark_failed(entry.entry_id, -EIO);
      if (rep) rep->failed++;
      return;
    }
  }

  FdUploadSource src(fd, 0, entry.file_size);
  UploadSessionState state;
  state.session_url = entry.session_url;
  state.committed_offset = entry.committed_offset;
  state.uploaded_parts = entry.uploaded_parts;
  state.upload_base = entry.upload_base;
  state.crypt_header = entry.crypt_header;
  state.cancel_token = std::make_shared<CancelToken>();
  shared_->journal->register_cancel_token(entry.entry_id, state.cancel_token);
  state.on_checkpoint = [this, id = entry.entry_id](
                            const UploadCheckpoint &cp) {
    shared_->journal->update_checkpoint(id, cp);
  };

  int r = 0;
  DriveItem result;
  bool replace_done = false;
  if (!entry.target_id.empty()) {
    DriveItem fresh;
    r = api_->get_item(entry.target_id, &fresh);
    if (r == -ENOENT) {
      if (!entry.expected_version.empty()) {
        LOG_ERROR("recovery: remote file ` (id=`) was deleted; preserving local data as conflict",
                  entry.path, entry.target_id);
        shared_->id_cache->erase(entry.path);
        shared_->journal->mark_conflict(entry.entry_id, "<deleted>", -ESTALE);
        if (rep) rep->conflicts++;
        return;
      }
      // Target disappeared with no version precondition: recreate below.
    } else if (r < 0) {
      shared_->journal->mark_retry_pending(entry.entry_id, r);
      if (rep) rep->retry_pending++;
      return;
    } else {
      if (!entry.expected_version.empty() && !fresh.version.empty() &&
          fresh.version != entry.expected_version) {
        LOG_ERROR("recovery: remote version conflict on `: expected `, found `; preserving local data without overwriting",
                  entry.path, entry.expected_version, fresh.version);
        shared_->id_cache->put(entry.path, fresh);
        shared_->journal->mark_conflict(entry.entry_id, fresh.version, -ESTALE);
        if (rep) rep->conflicts++;
        return;
      }
      if (fresh.local_content_md5.empty()) {
        DriveItem cached;
        if (shared_->id_cache->get(entry.path, &cached) &&
            !cached.local_content_md5.empty() &&
            cached.version == fresh.version && cached.size == fresh.size) {
          fresh.local_content_md5 = cached.local_content_md5;
        }
      }
      if (upload_matches_remote_hash(api_->provider(), fresh, &src)) {
        LOG_INFO("recovery: skipping redundant upload for ` (hash unchanged)",
                 entry.path);
        result = fresh;
        r = 0;
        replace_done = true;
      } else {
        const std::string *exp_ver =
            (!entry.expected_version.empty() && api_->supports_atomic_if_match())
                ? &entry.expected_version
                : nullptr;
        r = api_->upload_replace(fresh, &src, &result, &state, exp_ver);
        if (r == -ESTALE && !entry.expected_version.empty()) {
          std::string rem_ver = "<modified>";
          DriveItem latest;
          if (api_->get_item(entry.target_id, &latest) == 0) {
            if (!latest.version.empty()) rem_ver = latest.version;
            shared_->id_cache->put(entry.path, latest);
          }
          shared_->journal->mark_conflict(entry.entry_id, rem_ver, -ESTALE);
          if (rep) rep->conflicts++;
          return;
        }
        replace_done = true;
      }
    }
  }

  if (!replace_done) {
    std::string_view parent_sv, name_sv;
    split_path(entry.path, &parent_sv, &name_sv);
    std::string parent_path(parent_sv);
    std::string fname = entry.name.empty() ? std::string(name_sv) : entry.name;

    std::string parent_id = entry.parent_id;
    if (parent_id.empty()) {
      DriveItem parent;
      r = resolve_path(parent_path, &parent, true);
      if (r < 0) {
        shared_->journal->mark_retry_pending(entry.entry_id, r);
        if (rep) rep->retry_pending++;
        return;
      }
      if (!parent.is_dir) {
        shared_->journal->mark_failed(entry.entry_id, -ENOTDIR);
        if (rep) rep->failed++;
        return;
      }
      parent_id = parent.effective_id();
    }

    // If no resumable session is saved, check whether a file already exists
    // at the target path on duplicate-name drives or retries so we replace
    // in place instead of creating a duplicate.
    bool uploaded = false;
    if (state.session_url.empty() &&
        (provider_allows_duplicate_names(api_->provider()) ||
         entry.attempts > 1)) {
      DriveItem existing;
      int er = resolve_path(entry.path, &existing, true);
      if (er == 0 && !existing.is_dir) {
        r = api_->upload_replace(existing, &src, &result, &state);
        uploaded = true;
      }
    }
    if (!uploaded) {
      r = api_->upload_new(parent_id, fname, &src, &result, &state);
      if (r == -ENOENT) {
        shared_->id_cache->erase_subtree(parent_path);
        DriveItem parent;
        r = resolve_path(parent_path, &parent, true);
        if (r == 0 && parent.is_dir) {
          r = api_->upload_new(parent.effective_id(), fname, &src, &result,
                               &state);
        } else if (r == 0) {
          r = -ENOTDIR;
        }
      }
    }
  }

  if (r == 0) {
    if (shared_->read_cache && !entry.target_id.empty()) {
      shared_->read_cache->invalidate_item(entry.target_id);
    }
    time_t want_mtime = entry.desired_mtime_sec;
    UploadJournalEntry cur_entry;
    if (shared_->journal->find_active_for_path(entry.path, &cur_entry) &&
        cur_entry.entry_id == entry.entry_id &&
        cur_entry.desired_mtime_sec > 0) {
      want_mtime = cur_entry.desired_mtime_sec;
    }
    if (want_mtime > 0 && !shared_->config.no_modtime) {
      DriveItem mt_updated;
      int mr = api_->set_mtime(result, timespec{want_mtime, 0}, &mt_updated);
      if (mr == 0) {
        result = std::move(mt_updated);
      } else if (mr != -ENOSYS && mr != -ENOTSUP) {
        LOG_WARN("deferred journal set_mtime failed for `: err `", entry.path,
                 mr);
      }
    }
    bool is_latest = shared_->journal->is_latest_for_path(entry.entry_id);
    if (is_latest) {
      shared_->id_cache->put(entry.path, result);
    } else {
      // A newer async write superseded this entry while it was uploading;
      // propagate the newly created remote ID so the newer write replaces
      // in place without creating a duplicate.
      shared_->journal->update_target_id_for_path(entry.path, result.id);
    }
    shared_->journal->complete(entry.entry_id);
    if (rep) rep->recovered++;
    LOG_INFO("recovery: committed pending upload for ` (id=`, size=`)",
             entry.path, result.id, result.size);
  } else if (r == -ECANCELED) {
    // Obsolete in-flight upload was explicitly cancelled (e.g. file deleted or
    // superseded before commit). Drop it without retrying or marking failed.
    shared_->journal->complete(entry.entry_id);
  } else if (is_permanent_upload_error(r)) {
    shared_->journal->mark_failed(entry.entry_id, r);
    if (rep) rep->failed++;
  } else {
    shared_->journal->mark_retry_pending(entry.entry_id, r);
    if (rep) rep->retry_pending++;
  }
}

int CloudDriveStore::recover_pending_uploads(RecoveryReport *report) {
  RecoveryReport rep;
  if (!shared_->journal || !shared_->journal->has_due_pending()) {
    if (report) *report = rep;
    return 0;
  }

  auto due = shared_->journal->claim_due_entries();
  for (const auto &entry : due) {
    process_claimed_journal_entry(entry, &rep);
  }

  if (rep.scanned > 0) {
    LOG_INFO("cloud drive recovery summary: scanned=`, recovered=`, conflicts=`, retry_pending=`, failed=`",
             rep.scanned, rep.recovered, rep.conflicts, rep.retry_pending,
             rep.failed);
  }
  report_journal_backlog_metrics(shared_->journal.get());
  if (report) *report = rep;
  return 0;
}

void CloudDriveStore::wait_or_drain_path(const std::string &norm_path) {
  if (!shared_->journal) return;
  for (int pass = 0; pass < 3; pass++) {
    for (int waited_ms = 0;
         waited_ms < 60000 &&
         shared_->journal->has_in_flight_for_path(norm_path);
         waited_ms += 20) {
      sleep_us(20 * 1000);
    }
    UploadJournalEntry pending;
    if (!shared_->journal->claim_entry_for_path(norm_path, &pending)) {
      if (!shared_->journal->has_in_flight_for_path(norm_path)) break;
      continue;
    }
    process_claimed_journal_entry(pending, nullptr);
  }
}

void CloudDriveStore::drain_prefix(const std::string &dir_prefix) {
  if (!shared_->journal) return;
  for (int pass = 0; pass < 4; pass++) {
    // Wait for any in-flight uploads under dir_prefix to settle.
    for (int waited_ms = 0;
         waited_ms < 60000 &&
         shared_->journal->has_in_flight_under_prefix(dir_prefix);
         waited_ms += 20) {
      sleep_us(20 * 1000);
    }
    // Claim ALL kRetryPending entries under dir_prefix, including debounced
    // (async_writeback_delay_sec) or backoff-delayed entries.
    auto pending = shared_->journal->claim_entries_under_prefix(dir_prefix);
    if (pending.empty()) {
      if (!shared_->journal->has_in_flight_under_prefix(dir_prefix)) break;
      continue;
    }
    for (const auto &entry : pending) {
      process_claimed_journal_entry(entry, nullptr);
    }
  }
}

ssize_t CloudDriveStore::put_object(std::string_view path,
                                    const struct iovec *iov, int iovcnt,
                                    uint64_t * /*expected_crc64*/,
                                    mode_t /*mode*/, std::string *etag) {
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  bool trailing_slash = false;
  std::string norm = canonicalize_path(path, &trailing_slash);
  if (shared_->is_ignored_path(norm)) return -EACCES;
  if (trailing_slash) {
    if (norm == "/") return 0;
    if (shared_->config.expose_lost_and_found && norm == "/lost+found") {
      return -EEXIST;
    }
    std::string_view parent_sv, name;
    split_path(norm, &parent_sv, &name);
    if (!is_valid_posix_name(name)) return -EINVAL;
    int plr = check_onedrive_path_limit(
      shared_->config, norm,
      shared_->provider_shared
          ? shared_->provider_shared->od_root_prefix_utf16.load(
                std::memory_order_relaxed)
          : 0);
    if (plr < 0) return plr;
    std::string parent_path(parent_sv);

    DriveItem existing;
    int r = resolve_path(norm, &existing);
    if (r == 0) return -EEXIST;
    if (r != -ENOENT) return r;

    DriveItem parent;
    r = resolve_path(parent_path, &parent);
    if (r < 0) return r;
    if (!parent.is_dir) return -ENOTDIR;
    if (!parent.remote_drive_id.empty() || !parent.resource_key.empty()) {
      api_->register_item_context(parent);
    }

    DriveItem created;
    r = api_->create_folder(parent.effective_id(), name, &created);
    if (r == -ENOENT) {
      shared_->id_cache->erase_subtree(parent_path);
      r = resolve_path(parent_path, &parent, true);
      if (r < 0) return r;
      r = api_->create_folder(parent.effective_id(), name, &created);
    }
    if (r < 0) return r;
    shared_->id_cache->put(norm, created);
    shared_->id_cache->mark_dir_complete(norm);
    return 0;
  }

  IovecUploadSource src(iov, iovcnt);
  auto time_before_req = std::chrono::steady_clock::now();
  ssize_t r = upload_from_source(path, &src, etag);
  if (r >= 0) {
    REPORT_ALL_METRIC_SUCCESSFUL(oss_write, Metric::kOssMetrics,
                                 time_before_req, static_cast<uint64_t>(r));
  } else {
    REPORT_ALL_METRIC_FAILED(oss_write, Metric::kOssMetrics, time_before_req);
  }
  return r;
}

ssize_t CloudDriveStore::put_object_from_fd(
    std::string_view path, int fd, off_t offset, size_t count,
    uint64_t * /*expected_crc64*/, std::string *etag,
    const std::string *expected_etag) {
  FdUploadSource src(fd, offset, count);
  auto time_before_req = std::chrono::steady_clock::now();
  ssize_t r = upload_from_source(path, &src, etag, expected_etag);
  uint64_t total_us = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - time_before_req)
          .count());
  shared_->record_op_timing("put_fd", path, total_us, 0, 0, total_us, r);
  if (r >= 0) {
    REPORT_ALL_METRIC_SUCCESSFUL(oss_write_from_disk, Metric::kOssMetrics,
                                 time_before_req, static_cast<uint64_t>(r));
  } else {
    REPORT_ALL_METRIC_FAILED(oss_write_from_disk, Metric::kOssMetrics,
                             time_before_req);
  }
  return r;
}

namespace {

struct CloudStreamingUploadCtx {
  std::string norm_path;
  std::string old_effective_id;
  std::unique_ptr<StreamingUploadHandle> handle;
};

}  // namespace

bool CloudDriveStore::supports_cloud_streaming_upload(
    uint64_t known_total_size) const {
  if (!shared_->config.streaming_upload || shared_->config.trashed_only) {
    return false;
  }
  if (known_total_size > 1 && shared_->config.streaming_upload_min_size > 0 &&
      known_total_size < shared_->config.streaming_upload_min_size) {
    return false;
  }
  return api_->supports_streaming_upload(known_total_size);
}

uint64_t CloudDriveStore::cloud_streaming_chunk_size() {
  return api_->streaming_chunk_size(
      shared_->config.streaming_upload_chunk_size);
}

int CloudDriveStore::begin_cloud_streaming_upload(std::string_view path,
                                                  uint64_t known_total_size,
                                                  void **stream_ctx) {
  if (!stream_ctx) return -EINVAL;
  *stream_ctx = nullptr;
  if (!shared_->config.streaming_upload) return -EOPNOTSUPP;
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  if (known_total_size > 0 && shared_->config.streaming_upload_min_size > 0 &&
      known_total_size < shared_->config.streaming_upload_min_size) {
    return -EOPNOTSUPP;
  }
  if (!api_->supports_streaming_upload(known_total_size)) return -EOPNOTSUPP;

  std::string norm = canonicalize_path(path);
  if (norm == "/") return -EISDIR;
  if (shared_->is_ignored_path(norm)) return -EACCES;
  std::string_view parent_sv, name;
  split_path(norm, &parent_sv, &name);
  if (!is_valid_posix_name(name)) return -EINVAL;
  int plr = check_onedrive_path_limit(
      shared_->config, norm,
      shared_->provider_shared
          ? shared_->provider_shared->od_root_prefix_utf16.load(
                std::memory_order_relaxed)
          : 0);
  if (plr < 0) return plr;
  std::string parent_path(parent_sv);

  if (shared_->journal) {
    bool in_flight = false;
    shared_->journal->discard_pending_for_path(norm, nullptr, &in_flight);
    if (in_flight) {
      shared_->journal->cancel_in_flight_for_path(norm);
      wait_or_drain_path(norm);
    }
  }

  DriveItem existing;
  bool has_existing = false;
  int r = resolve_path(norm, &existing);
  if (r == 0) {
    if (existing.is_dir) return -EISDIR;
    if (!existing.export_mime.empty()) {
      return api_->can_import_update(existing) ? -EOPNOTSUPP : -EROFS;
    }
    if (shared_->config.large_file_read_only > 0 &&
        existing.size > shared_->config.large_file_read_only) {
      return -EROFS;
    }
    if (existing.read_only) return -EACCES;
    if (!existing.remote_drive_id.empty() || !existing.resource_key.empty()) {
      api_->register_item_context(existing);
    }
    has_existing = true;
  } else if (r != -ENOENT) {
    return r;
  }

  DriveItem parent;
  r = resolve_path(parent_path, &parent);
  if (r < 0) return r;
  if (!parent.is_dir) return -ENOTDIR;
  if (!parent.remote_drive_id.empty() || !parent.resource_key.empty()) {
    api_->register_item_context(parent);
  }

  std::unique_ptr<StreamingUploadHandle> handle;
  r = api_->begin_streaming_upload(
      parent.effective_id(), name, has_existing ? &existing : nullptr,
      known_total_size, shared_->config.streaming_upload_chunk_size, &handle);
  if (r == -ENOENT && !has_existing) {
    shared_->id_cache->erase_subtree(parent_path);
    r = resolve_path(parent_path, &parent, true);
    if (r < 0) return r;
    if (!parent.is_dir) return -ENOTDIR;
    r = api_->begin_streaming_upload(
        parent.effective_id(), name, nullptr, known_total_size,
        shared_->config.streaming_upload_chunk_size, &handle);
  }
  if (r < 0) return r;

  auto ctx = std::make_unique<CloudStreamingUploadCtx>();
  ctx->norm_path = std::move(norm);
  if (has_existing) ctx->old_effective_id = existing.effective_id();
  ctx->handle = std::move(handle);
  *stream_ctx = ctx.release();
  return 0;
}

int CloudDriveStore::write_cloud_streaming_chunk(void *stream_ctx,
                                                 const void *data, size_t len,
                                                 bool is_final,
                                                 std::string *out_etag) {
  auto *ctx = static_cast<CloudStreamingUploadCtx *>(stream_ctx);
  if (!ctx || !ctx->handle) return -EINVAL;

  auto time_before_req = std::chrono::steady_clock::now();
  DriveItem result;
  int r = ctx->handle->write_chunk(data, len, is_final, &result);
  if (r == 0) {
    REPORT_ALL_METRIC_SUCCESSFUL(cd_stream_write, Metric::kOssMetrics,
                                 time_before_req, len);
  } else {
    REPORT_ALL_METRIC_FAILED(cd_stream_write, Metric::kOssMetrics,
                             time_before_req);
  }
  if (!is_final) return r;

  std::unique_ptr<CloudStreamingUploadCtx> guard(ctx);
  if (r < 0) {
    guard->handle->abort();
    return r;
  }

  if (!guard->old_effective_id.empty() && shared_->read_cache) {
    shared_->read_cache->invalidate_item(guard->old_effective_id);
  }
  if (!result.id.empty()) {
    shared_->download_urls->erase(result.id);
    if (shared_->read_cache) {
      shared_->read_cache->invalidate_item(result.effective_id());
    }
  }
  shared_->id_cache->put(guard->norm_path, result);
  if (out_etag) *out_etag = result.version;
  return 0;
}

int CloudDriveStore::abort_cloud_streaming_upload(void *stream_ctx) {
  auto *ctx = static_cast<CloudStreamingUploadCtx *>(stream_ctx);
  if (!ctx) return 0;
  std::unique_ptr<CloudStreamingUploadCtx> guard(ctx);
  if (guard->handle) guard->handle->abort();
  return 0;
}

int CloudDriveStore::rename_object(std::string_view src_path,
                                   std::string_view dst_path,
                                   bool /*set_mime*/, bool /*dst_exists*/) {
  DECLARE_METRIC_LATENCY(cd_rename, Metric::kOssMetrics);
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string src_norm = canonicalize_path(src_path);
  std::string dst_norm = canonicalize_path(dst_path);
  if (src_norm == dst_norm) return 0;
  if (src_norm == "/" || dst_norm == "/") return -EBUSY;
  if (shared_->is_ignored_path(dst_norm)) return -EACCES;
  int plr = check_onedrive_path_limit(
      shared_->config, dst_norm,
      shared_->provider_shared
          ? shared_->provider_shared->od_root_prefix_utf16.load(
                std::memory_order_relaxed)
          : 0);
  if (plr < 0) return plr;

  if (shared_->journal) {
    // Zero-RTT local re-key fast path for editor atomic saves
    // (write `.tmp` -> rename `.tmp` -> `target`) before upload starts.
    UploadJournalEntry src_pending;
    if (shared_->journal->find_active_for_path(src_norm, &src_pending) &&
        src_pending.state == JournalState::kRetryPending &&
        src_pending.target_id.empty() && src_pending.session_url.empty() &&
        !shared_->journal->has_in_flight_for_path(src_norm)) {
      std::string_view dp_sv, dn_sv;
      split_path(dst_norm, &dp_sv, &dn_sv);
      if (!is_valid_posix_name(dn_sv)) return -EINVAL;
      DriveItem dp_item;
      int dpr = resolve_path(std::string(dp_sv), &dp_item);
      if (dpr < 0) return dpr;
      if (!dp_item.is_dir) return -ENOTDIR;

      bool dst_in_flight = false;
      shared_->journal->discard_pending_for_path(dst_norm, nullptr,
                                                 &dst_in_flight);
      if (dst_in_flight) {
        shared_->journal->cancel_in_flight_for_path(dst_norm);
        wait_or_drain_path(dst_norm);
      }

      std::string dst_target_id;
      DriveItem dst_existing;
      int der = resolve_path(dst_norm, &dst_existing);
      if (der == 0) {
        if (dst_existing.is_dir) return -EISDIR;
        if (!dst_existing.export_mime.empty()) return -EROFS;
        dst_target_id = dst_existing.id;
      } else if (der != -ENOENT) {
        return der;
      }

      UploadJournalEntry rekeyed;
      if (shared_->journal->rekey_queued_new_entry(
              src_norm, dst_norm, dp_item.effective_id(), std::string(dn_sv),
              dst_target_id, "", &rekeyed)) {
        if (shared_->read_cache && !dst_target_id.empty()) {
          shared_->read_cache->invalidate_item(dst_target_id);
        }
        shared_->id_cache->erase(src_norm);
        shared_->id_cache->put_negative(src_norm);
        DriveItem synth;
        synth.id = dst_target_id;
        synth.name = std::string(dn_sv);
        synth.parent_id = dp_item.effective_id();
        synth.is_dir = false;
        synth.size = rekeyed.file_size;
        synth.mtime.tv_sec = rekeyed.updated_at;
        synth.version =
            UploadJournal::synthetic_etag_for_sha(rekeyed.content_sha256);
        shared_->id_cache->put(dst_norm, synth);
        return 0;
      }
    }

    wait_or_drain_path(src_norm);
    bool dst_in_flight = false;
    shared_->journal->discard_pending_for_path(dst_norm, nullptr,
                                               &dst_in_flight);
    if (dst_in_flight) {
      shared_->journal->cancel_in_flight_for_path(dst_norm);
      wait_or_drain_path(dst_norm);
    }
  }

  DriveItem src;
  int r = resolve_path(src_norm, &src);
  if (r < 0) return r;
  if (src.is_dir) return -EISDIR;

  std::string_view dst_parent_sv, dst_name;
  split_path(dst_norm, &dst_parent_sv, &dst_name);
  if (!is_valid_posix_name(dst_name)) return -EINVAL;
  std::string dst_parent_path(dst_parent_sv);

  DriveItem dst_parent;
  r = resolve_path(dst_parent_path, &dst_parent);
  if (r < 0) return r;
  if (!dst_parent.is_dir) return -ENOTDIR;
  if (!dst_parent.remote_drive_id.empty() || !dst_parent.resource_key.empty()) {
    api_->register_item_context(dst_parent);
  }

  DriveItem dst_existing;
  bool has_dst_existing = false;
  const bool defer_dst_delete = provider_allows_duplicate_names(api_->provider());
  r = resolve_path(dst_norm, &dst_existing);
  if (r == 0) {
    if (dst_existing.is_dir) return -EISDIR;
    if (dst_existing.id != src.id) {
      has_dst_existing = true;
      // mv_keep_target: preserve dst_existing's File ID, permissions, and
      // revision history by streaming src content into upload_replace(dst),
      // then deleting src.
      if (shared_->config.mv_keep_target && src.export_mime.empty() &&
          dst_existing.export_mime.empty()) {
        std::string tmp_dir =
            shared_->journal ? shared_->journal->dir() : std::string("/tmp");
        std::string tmpl = tmp_dir + "/cd_mvkeep_XXXXXX";
        std::vector<char> tmpl_buf(tmpl.begin(), tmpl.end());
        tmpl_buf.push_back('\0');
        int tmp_fd = ::mkstemp(tmpl_buf.data());
        if (tmp_fd < 0) return -errno;
        ::unlink(tmpl_buf.data());
        DEFER(::close(tmp_fd));
        if (src.size > 0) {
          FdSink fsink(tmp_fd, 0, src.size);
          ssize_t dl = api_->download(src, 0, src.size, &fsink);
          if (dl < 0) return static_cast<int>(dl);
          if (static_cast<uint64_t>(dl) != src.size) return -EIO;
        }
        FdUploadSource usrc(tmp_fd, 0, src.size);
        DriveItem replaced;
        r = api_->upload_replace(dst_existing, &usrc, &replaced);
        if (r < 0) return r;
        int dr = api_->remove(src);
        if (dr < 0 && dr != -ENOENT) {
          LOG_WARN("mv_keep_target: failed to remove source ` after replace: `",
                   src_norm, dr);
        }
        if (shared_->read_cache) {
          shared_->read_cache->invalidate_item(src.effective_id());
          shared_->read_cache->invalidate_item(dst_existing.effective_id());
        }
        if (shared_->journal) {
          shared_->journal->discard_pending_for_path(src_norm);
          shared_->journal->discard_pending_for_path(dst_norm);
        }
        shared_->id_cache->erase(src_norm);
        shared_->id_cache->put(dst_norm, replaced);
        return 0;
      }
      if (!defer_dst_delete) {
        int dr = api_->remove(dst_existing);
        if (dr < 0 && dr != -ENOENT) return dr;
        if (shared_->read_cache) {
          shared_->read_cache->invalidate_item(dst_existing.effective_id());
        }
        shared_->id_cache->erase(dst_norm);
      }
    }
  } else if (r != -ENOENT) {
    return r;
  }

  DriveItem moved;
  r = api_->move(src, dst_parent.effective_id(), dst_name, &moved);
  if (r < 0) return r;
  if (defer_dst_delete && has_dst_existing) {
    // On duplicate-name drives (Google Drive), delete replaced destination
    // AFTER move succeeds so a failed move never loses dst_existing.
    int dr = api_->remove(dst_existing);
    if (dr < 0 && dr != -ENOENT) {
      LOG_WARN("failed to remove replaced destination ` after move: `",
               dst_norm, dr);
    }
    if (shared_->read_cache) {
      shared_->read_cache->invalidate_item(dst_existing.effective_id());
    }
  }
  if (shared_->journal) {
    shared_->journal->discard_pending_for_path(src_norm);
    shared_->journal->discard_pending_for_path(dst_norm);
  }
  shared_->id_cache->erase(src_norm);
  shared_->id_cache->put(dst_norm, moved);
  return 0;
}

int CloudDriveStore::rename_dir(std::string_view src_path,
                                std::string_view dst_path,
                                bool /*dst_exists*/) {
  DECLARE_METRIC_LATENCY(cd_rename, Metric::kOssMetrics);
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string src_norm = canonicalize_path(src_path);
  std::string dst_norm = canonicalize_path(dst_path);
  if (src_norm == dst_norm) return 0;
  if (src_norm == "/" || dst_norm == "/") return -EBUSY;
  if (shared_->config.expose_lost_and_found &&
      (src_norm == "/lost+found" || dst_norm == "/lost+found")) {
    return -EROFS;
  }
  if (shared_->is_ignored_path(dst_norm)) return -EACCES;
  int plr = check_onedrive_path_limit(
      shared_->config, dst_norm,
      shared_->provider_shared
          ? shared_->provider_shared->od_root_prefix_utf16.load(
                std::memory_order_relaxed)
          : 0);
  if (plr < 0) return plr;

  if (shared_->journal) {
    // Drain ALL queued, delayed (debounce/backoff), and in-flight uploads
    // under src_norm before moving the directory so descendants stay consistent.
    if (shared_->journal->has_active_under_prefix(src_norm)) {
      drain_prefix(src_norm);
    }
  }

  DriveItem src;
  int r = resolve_path(src_norm, &src);
  if (r < 0) return r;
  if (!src.is_dir) return -ENOTDIR;

  std::string_view dst_parent_sv, dst_name;
  split_path(dst_norm, &dst_parent_sv, &dst_name);
  if (!is_valid_posix_name(dst_name)) return -EINVAL;
  std::string dst_parent_path(dst_parent_sv);

  DriveItem dst_parent;
  r = resolve_path(dst_parent_path, &dst_parent);
  if (r < 0) return r;
  if (!dst_parent.is_dir) return -ENOTDIR;
  if (!dst_parent.remote_drive_id.empty() || !dst_parent.resource_key.empty()) {
    api_->register_item_context(dst_parent);
  }

  DriveItem dst_existing;
  r = resolve_path(dst_norm, &dst_existing);
  if (r == 0) {
    if (!dst_existing.is_dir) return -ENOTDIR;
    if (dst_existing.id != src.id) {
      bool empty = false;
      r = is_dir_empty(dst_norm, empty);
      if (r < 0) return r;
      if (!empty) return -ENOTEMPTY;
      int dr = api_->remove(dst_existing);
      if (dr < 0 && dr != -ENOENT) return dr;
      shared_->id_cache->erase_subtree(dst_norm);
    }
  } else if (r != -ENOENT) {
    return r;
  }

  DriveItem moved;
  r = api_->move(src, dst_parent.effective_id(), dst_name, &moved);
  if (r < 0) return r;
  if (api_->provider() == Provider::kBaidu) {
    // Baidu DriveItem::id is the remote path, so descendant IDs change on
    // folder rename.
    shared_->id_cache->erase_subtree(src_norm);
    shared_->id_cache->erase_subtree(dst_norm);
  } else {
    shared_->id_cache->move_subtree(src_norm, dst_norm);
  }
  shared_->id_cache->put(dst_norm, moved);
  return 0;
}

int CloudDriveStore::delete_object(std::string_view path) {
  DECLARE_METRIC_LATENCY(cd_delete, Metric::kOssMetrics);
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  bool trailing_slash = false;
  std::string norm = canonicalize_path(path, &trailing_slash);
  if (norm == "/") return -EBUSY;
  if (shared_->config.expose_lost_and_found && norm == "/lost+found") {
    return -EROFS;
  }

  if (shared_->journal) {
    bool removed_unsynced_new = false;
    bool was_in_flight = false;
    shared_->journal->discard_pending_for_path(norm, &removed_unsynced_new,
                                               &was_in_flight);
    if (was_in_flight) {
      shared_->journal->cancel_in_flight_for_path(norm);
      for (int waited_ms = 0;
           waited_ms < 60000 && shared_->journal->has_in_flight_for_path(norm);
           waited_ms += 20) {
        sleep_us(20 * 1000);
      }
      shared_->journal->discard_pending_for_path(norm);
    } else if (removed_unsynced_new) {
      DriveItem cached;
      if (!shared_->id_cache->get(norm, &cached) || cached.id.empty()) {
        shared_->id_cache->erase_subtree(norm);
        shared_->id_cache->put_negative(norm);
        return 0;
      }
    }
  }

  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r == -ENOENT) return 0;
  if (r < 0) return r;
  if (trailing_slash && !item.is_dir) return -ENOTDIR;

  r = api_->remove(item);
  if (r == -ENOENT) r = 0;
  if (r == 0) {
    if (shared_->journal) shared_->journal->discard_pending_for_path(norm);
    if (shared_->read_cache) {
      shared_->read_cache->invalidate_item(item.effective_id());
    }
    shared_->id_cache->erase_subtree(norm);
    shared_->id_cache->put_negative(norm);
  }
  return r;
}

int CloudDriveStore::delete_objects_under_dir(
    std::string_view path, const std::vector<std::string_view> &objects) {
  DECLARE_METRIC_LATENCY(cd_delete, Metric::kOssMetrics);
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  if (objects.empty()) return 0;
  std::string dir_norm = canonicalize_path(path);
  std::vector<std::string> target_paths;
  std::vector<DriveItem> items;
  target_paths.reserve(objects.size());
  items.reserve(objects.size());

  for (std::string_view obj : objects) {
    if (obj.empty()) continue;
    std::string child_norm = normalize_path(join_path(dir_norm, obj));
    if (child_norm == "/") return -EBUSY;

    if (shared_->journal) {
      bool removed_unsynced_new = false;
      bool was_in_flight = false;
      shared_->journal->discard_pending_for_path(
          child_norm, &removed_unsynced_new, &was_in_flight);
      if (was_in_flight) {
        for (int waited_ms = 0;
             waited_ms < 60000 &&
             shared_->journal->has_in_flight_for_path(child_norm);
             waited_ms += 20) {
          sleep_us(20 * 1000);
        }
        shared_->journal->discard_pending_for_path(child_norm);
      } else if (removed_unsynced_new) {
        DriveItem cached;
        if (!shared_->id_cache->get(child_norm, &cached) || cached.id.empty()) {
          shared_->id_cache->erase_subtree(child_norm);
          shared_->id_cache->put_negative(child_norm);
          continue;
        }
      }
    }

    DriveItem item;
    int r = resolve_path(child_norm, &item);
    if (r == -ENOENT) continue;
    if (r < 0) return r;
    target_paths.push_back(std::move(child_norm));
    items.push_back(std::move(item));
  }

  if (items.empty()) return 0;
  int r = api_->remove_batch(items);
  if (r == 0) {
    if (shared_->read_cache) {
      for (const auto &it : items) {
        shared_->read_cache->invalidate_item(it.effective_id());
      }
    }
    for (const auto &p : target_paths) {
      if (shared_->journal) shared_->journal->discard_pending_for_path(p);
      shared_->id_cache->erase_subtree(p);
      shared_->id_cache->put_negative(p);
    }
  }
  return r;
}

static std::string compute_relative_posix_path(const std::string &from_dir,
                                               const std::string &to_path) {
  auto split_parts = [](const std::string &p) {
    std::vector<std::string_view> out;
    size_t i = 1;
    while (i < p.size()) {
      size_t s = p.find('/', i);
      if (s == std::string::npos) s = p.size();
      if (s > i) out.push_back(std::string_view(p).substr(i, s - i));
      i = s + 1;
    }
    return out;
  };
  auto a = split_parts(from_dir);
  auto b = split_parts(to_path);
  size_t common = 0;
  while (common < a.size() && common < b.size() && a[common] == b[common]) {
    common++;
  }
  std::string rel;
  for (size_t i = common; i < a.size(); i++) {
    if (!rel.empty()) rel += '/';
    rel += "..";
  }
  for (size_t i = common; i < b.size(); i++) {
    if (!rel.empty()) rel += '/';
    rel.append(b[i]);
  }
  return rel.empty() ? "." : rel;
}

int CloudDriveStore::get_symlink(std::string_view path, std::string &target) {
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (item.shortcut_target_id.empty()) return -EINVAL;

  std::string resolved_path;
  if (shared_->id_cache->find_path_by_id(item.shortcut_target_id,
                                         &resolved_path)) {
    std::string_view parent_sv, name_sv;
    split_path(norm, &parent_sv, &name_sv);
    target = compute_relative_posix_path(std::string(parent_sv), resolved_path);
    return 0;
  }
  target = "gdrive-id://" + item.shortcut_target_id;
  return 0;
}

ssize_t CloudDriveStore::put_symlink(std::string_view path,
                                     std::string_view target) {
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string norm = canonicalize_path(path);
  if (norm == "/") return -EISDIR;
  if (shared_->is_ignored_path(norm)) return -EACCES;
  if (target.empty()) return -EINVAL;

  std::string_view parent_sv, name;
  split_path(norm, &parent_sv, &name);
  if (!is_valid_posix_name(name)) return -EINVAL;
  std::string parent_path(parent_sv);

  std::string target_id;
  DriveItem resolved_target;
  bool have_resolved_target = false;
  static constexpr std::string_view kGdriveIdScheme = "gdrive-id://";
  if (target.size() > kGdriveIdScheme.size() &&
      target.compare(0, kGdriveIdScheme.size(), kGdriveIdScheme) == 0) {
    target_id = std::string(target.substr(kGdriveIdScheme.size()));
  } else {
    std::string target_norm = resolve_relative_mount_path(parent_path, target);
    int tr = resolve_path(target_norm, &resolved_target);
    if (tr < 0) return tr;
    target_id = resolved_target.effective_id();
    have_resolved_target = true;
  }
  if (target_id.empty()) return -EINVAL;

  DriveItem parent;
  int pr = resolve_path(parent_path, &parent);
  if (pr < 0) return pr;
  if (!parent.is_dir) return -ENOTDIR;

  DriveItem created;
  int cr =
      api_->create_shortcut(parent.effective_id(), name, target_id, &created);
  if (cr < 0) return cr;
  if (!created.is_dir && created.size == 0) {
    if (have_resolved_target && resolved_target.size > 0) {
      created.size = resolved_target.size;
      created.mtime = resolved_target.mtime;
      created.version = resolved_target.version;
      created.content_hash = resolved_target.content_hash;
      created.export_mime = resolved_target.export_mime;
    } else {
      api_->resolve_item_size(&created);
    }
  }
  shared_->id_cache->put(norm, created);
  return static_cast<ssize_t>(target.size());
}

static std::vector<std::pair<std::string, std::string>> build_cloud_xattrs(
    Provider provider, const DriveItem &item,
    UploadJournal *journal, const std::string &norm_path) {
  std::vector<std::pair<std::string, std::string>> attrs;
  attrs.emplace_back("user.clouddrive.provider", provider_name(provider));
  if (!item.id.empty()) {
    attrs.emplace_back("user.clouddrive.id", item.id);
  }
  if (!item.version.empty()) {
    attrs.emplace_back("user.clouddrive.version", item.version);
  }
  if (!item.content_hash.empty()) {
    attrs.emplace_back("user.clouddrive.hash", item.content_hash);
  }
  if (!item.sha1_hash.empty()) {
    attrs.emplace_back("user.clouddrive.sha1", item.sha1_hash);
  }
  if (!item.sha256_hash.empty()) {
    attrs.emplace_back("user.clouddrive.sha256", item.sha256_hash);
  }
  if (!item.crc32_hash.empty()) {
    attrs.emplace_back("user.clouddrive.crc32", item.crc32_hash);
  }
  if (item.has_malware) {
    attrs.emplace_back("user.clouddrive.malware",
                       item.malware_desc.empty() ? "true" : item.malware_desc);
  }
  if (item.btime.tv_sec > 0) {
    attrs.emplace_back("user.clouddrive.btime",
                       format_rfc3339_utc(item.btime.tv_sec));
  }
  if (!item.description.empty()) {
    attrs.emplace_back("user.clouddrive.description", item.description);
  }
  if (item.starred) {
    attrs.emplace_back("user.clouddrive.starred", "true");
  }
  if (!item.folder_color_rgb.empty()) {
    attrs.emplace_back("user.clouddrive.folder_color", item.folder_color_rgb);
  }
  if (item.content_restricted) {
    attrs.emplace_back("user.clouddrive.locked", "true");
    if (!item.content_restriction_reason.empty()) {
      attrs.emplace_back("user.clouddrive.content_restriction_reason",
                         item.content_restriction_reason);
    }
  }
  for (const auto &[pk, pv] : item.properties) {
    attrs.emplace_back("user.clouddrive.prop." + pk, pv);
  }
  for (const auto &[ak, av] : item.app_properties) {
    attrs.emplace_back("user.clouddrive.app_prop." + ak, av);
  }
  if (!item.resource_key.empty()) {
    attrs.emplace_back("user.clouddrive.resource_key", item.resource_key);
  }
  if (item.fs_id > 0) {
    attrs.emplace_back("user.clouddrive.fs_id", std::to_string(item.fs_id));
  }
  if (!item.export_mime.empty()) {
    attrs.emplace_back("user.clouddrive.export_mime", item.export_mime);
  }
  if (!item.shortcut_target_id.empty()) {
    attrs.emplace_back("user.clouddrive.shortcut_target_id",
                       item.shortcut_target_id);
  }
  if (!item.remote_drive_id.empty()) {
    attrs.emplace_back("user.clouddrive.remote_drive_id", item.remote_drive_id);
  }
  if (item.read_only) {
    attrs.emplace_back("user.clouddrive.read_only", "true");
  }
  if (!item.owner.empty()) {
    attrs.emplace_back("user.clouddrive.owner", item.owner);
  }
  if (!item.permissions.empty()) {
    attrs.emplace_back("user.clouddrive.permissions", item.permissions);
  }
  if (!item.labels.empty()) {
    attrs.emplace_back("user.clouddrive.labels", item.labels);
  }
  if (!item.web_url.empty()) {
    attrs.emplace_back("user.clouddrive.web_url", item.web_url);
  }
  std::string jstate = "clean";
  if (journal) {
    UploadJournalEntry entry;
    if (journal->find_active_for_path(norm_path, &entry)) {
      jstate = journal_state_name(entry.state);
    } else {
      for (const auto &e : journal->list_entries()) {
        if (e.path == norm_path) {
          jstate = journal_state_name(e.state);
          break;
        }
      }
    }
  }
  attrs.emplace_back("user.clouddrive.journal_state", std::move(jstate));
  return attrs;
}

int CloudDriveStore::set_xattr(std::string_view path, const char *name,
                               const char *value, size_t size, int /*flags*/) {
  if (!name || name[0] == '\0') return -EINVAL;
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;

  std::string_view nsv(name);
  std::string_view vsv(value ? value : "", size);
  DriveMetadataPatch patch;
  if (nsv == "user.clouddrive.description") {
    patch.has_description = true;
    patch.description = std::string(vsv);
  } else if (nsv == "user.clouddrive.starred") {
    bool b = false;
    if (!parse_bool_xattr(vsv, &b)) return -EINVAL;
    patch.has_starred = true;
    patch.starred = b;
  } else if (nsv == "user.clouddrive.folder_color") {
    patch.has_folder_color = true;
    patch.folder_color_rgb = std::string(vsv);
  } else if (nsv == "user.clouddrive.copy_requires_writer") {
    bool b = false;
    if (!parse_bool_xattr(vsv, &b)) return -EINVAL;
    patch.has_copy_requires_writer = true;
    patch.copy_requires_writer = b;
  } else if (nsv == "user.clouddrive.writers_can_share") {
    bool b = false;
    if (!parse_bool_xattr(vsv, &b)) return -EINVAL;
    patch.has_writers_can_share = true;
    patch.writers_can_share = b;
  } else if (nsv == "user.clouddrive.locked") {
    bool b = false;
    if (!parse_bool_xattr(vsv, &b)) return -EINVAL;
    patch.has_content_restriction = true;
    patch.content_restriction_read_only = b;
    patch.content_restriction_reason = b ? "Locked via ossfs2 xattr" : "";
  } else if (nsv.size() > 21 &&
             nsv.compare(0, 21, "user.clouddrive.prop.") == 0) {
    patch.properties[std::string(nsv.substr(21))] = std::string(vsv);
  } else if (nsv.size() > 25 &&
             nsv.compare(0, 25, "user.clouddrive.app_prop.") == 0) {
    patch.app_properties[std::string(nsv.substr(25))] = std::string(vsv);
  } else {
    return -EOPNOTSUPP;
  }

  DriveItem updated;
  r = api_->update_metadata(item, patch, &updated);
  if (r < 0) return r;
  shared_->id_cache->put(norm, updated);
  return 0;
}

int CloudDriveStore::remove_xattr(std::string_view path, const char *name) {
  if (!name || name[0] == '\0') return -EINVAL;
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;

  std::string_view nsv(name);
  DriveMetadataPatch patch;
  if (nsv == "user.clouddrive.description") {
    patch.has_description = true;
    patch.description.clear();
  } else if (nsv == "user.clouddrive.starred") {
    patch.has_starred = true;
    patch.starred = false;
  } else if (nsv == "user.clouddrive.locked") {
    patch.has_content_restriction = true;
    patch.content_restriction_read_only = false;
  } else if (nsv.size() > 21 &&
             nsv.compare(0, 21, "user.clouddrive.prop.") == 0) {
    patch.delete_properties.emplace_back(nsv.substr(21));
  } else if (nsv.size() > 25 &&
             nsv.compare(0, 25, "user.clouddrive.app_prop.") == 0) {
    patch.delete_app_properties.emplace_back(nsv.substr(25));
  } else {
    return -EOPNOTSUPP;
  }

  DriveItem updated;
  r = api_->update_metadata(item, patch, &updated);
  if (r < 0) return r;
  shared_->id_cache->put(norm, updated);
  return 0;
}

bool CloudDriveStore::drain_pending_invalidations(
    std::vector<std::string> *paths) {
  return shared_ ? shared_->drain_pending_invalidations(paths) : false;
}

int CloudDriveStore::refresh_dir_recursive(std::string_view path,
                                           size_t max_dirs) {
  std::string root = canonicalize_path(path);
  if (root.empty()) root = "/";
  if (max_dirs == 0) max_dirs = 256;

  std::queue<std::string> q;
  q.push(root);
  int visited = 0;
  while (!q.empty() && static_cast<size_t>(visited) < max_dirs) {
    if (shared_->shutting_down.load(std::memory_order_acquire)) break;
    std::string dir = std::move(q.front());
    q.pop();
    DriveItem dir_item;
    int r = resolve_path(dir, &dir_item, /*bypass_cache=*/visited == 0);
    if (r < 0) {
      if (visited == 0) return r;
      continue;
    }
    if (!dir_item.is_dir) {
      if (visited == 0) return -ENOTDIR;
      continue;
    }
    std::vector<DriveItem> children;
    r = list_all_children_disambiguated(dir, dir_item.effective_id(),
                                        &children);
    if (r < 0) {
      if (visited == 0) return r;
      continue;
    }
    visited++;
    for (const auto &ch : children) {
      if (ch.is_dir) {
        q.push(join_path(dir, ch.name));
      }
    }
  }
  return visited;
}

int CloudDriveStore::get_xattr(std::string_view path, const char *name,
                               char *value, size_t size) {
  if (!name || name[0] == '\0') return -EINVAL;
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r == -ENOENT && shared_->journal) {
    UploadJournalEntry pending;
    if (shared_->journal->find_active_for_path(norm, &pending)) {
      item.id = pending.target_id;
      item.name = pending.name;
      item.version =
          UploadJournal::synthetic_etag_for_sha(pending.content_sha256);
      r = 0;
    }
  }
  if (r < 0) return r;

  if (std::string_view(name) == "user.clouddrive.permissions" &&
      item.permissions.empty() && shared_->config.metadata_permissions) {
    std::string perms;
    if (api_->get_item_permissions(item, &perms) == 0 && !perms.empty()) {
      item.permissions = std::move(perms);
      shared_->id_cache->put(norm, item);
    }
  }

  auto attrs = build_cloud_xattrs(api_->provider(), item, shared_->journal.get(),
                                  norm);
  for (const auto &kv : attrs) {
    if (kv.first == name) {
      if (size == 0) return static_cast<int>(kv.second.size());
      if (size < kv.second.size()) return -ERANGE;
      if (!kv.second.empty()) {
        memcpy(value, kv.second.data(), kv.second.size());
      }
      return static_cast<int>(kv.second.size());
    }
  }
  return -ENODATA;
}

int CloudDriveStore::list_xattr(std::string_view path, char *list,
                                size_t size) {
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r == -ENOENT && shared_->journal) {
    UploadJournalEntry pending;
    if (shared_->journal->find_active_for_path(norm, &pending)) {
      item.id = pending.target_id;
      item.name = pending.name;
      item.version =
          UploadJournal::synthetic_etag_for_sha(pending.content_sha256);
      r = 0;
    }
  }
  if (r < 0) return r;

  if (item.permissions.empty() && shared_->config.metadata_permissions &&
      api_->provider() == Provider::kOneDrive) {
    std::string perms;
    if (api_->get_item_permissions(item, &perms) == 0 && !perms.empty()) {
      item.permissions = std::move(perms);
      shared_->id_cache->put(norm, item);
    }
  }

  auto attrs = build_cloud_xattrs(api_->provider(), item, shared_->journal.get(),
                                  norm);
  std::string buf;
  for (const auto &kv : attrs) {
    buf.append(kv.first);
    buf.push_back('\0');
  }
  if (size == 0) return static_cast<int>(buf.size());
  if (size < buf.size()) return -ERANGE;
  if (!buf.empty()) {
    memcpy(list, buf.data(), buf.size());
  }
  return static_cast<int>(buf.size());
}

int CloudDriveStore::create_public_link(std::string_view path,
                                        std::string *url_out) {
  ShareLinkOptions opts;
  return create_public_link(path, opts, url_out, nullptr);
}

int CloudDriveStore::create_public_link(std::string_view path,
                                        const ShareLinkOptions &opts,
                                        std::string *url_out,
                                        std::string *permission_id_out) {
  if (!url_out) return -EINVAL;
  url_out->clear();
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (!item.remote_drive_id.empty() || !item.resource_key.empty()) {
    api_->register_item_context(item);
  }
  return api_->create_public_link(item, opts, url_out, permission_id_out);
}

int CloudDriveStore::revoke_permission(std::string_view path,
                                       const std::string &permission_id) {
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (!item.remote_drive_id.empty() || !item.resource_key.empty()) {
    api_->register_item_context(item);
  }
  return api_->revoke_permission(item, permission_id);
}

int CloudDriveStore::invite_permission(std::string_view path,
                                       const ShareLinkOptions &opts,
                                       std::string *permission_id_out) {
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (!item.remote_drive_id.empty() || !item.resource_key.empty()) {
    api_->register_item_context(item);
  }
  return api_->invite_permission(item, opts.email, opts.role,
                                 opts.send_notification, permission_id_out);
}

int CloudDriveStore::create_folders_batch(
    std::string_view parent_path, const std::vector<std::string> &names) {
  if (names.empty()) return 0;
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string norm_parent = canonicalize_path(parent_path);
  DriveItem parent;
  int r = resolve_path(norm_parent, &parent);
  if (r < 0) return r;
  if (!parent.is_dir) return -ENOTDIR;
  if (!parent.remote_drive_id.empty() || !parent.resource_key.empty()) {
    api_->register_item_context(parent);
  }
  std::vector<DriveItem> created;
  r = api_->create_folder_batch(parent.effective_id(), names, &created);
  note_network_result(r);
  for (size_t i = 0; i < created.size() && i < names.size(); i++) {
    if (!created[i].id.empty()) {
      shared_->id_cache->put(join_path(norm_parent, names[i]), created[i]);
    }
  }
  shared_->save_meta_cache_if_dirty(false);
  return r;
}

int CloudDriveStore::set_times_batch(
    const std::vector<std::pair<std::string, int64_t>> &path_mtime_ms) {
  if (path_mtime_ms.empty()) return 0;
  if (shared_->config.no_modtime) return 0;
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::vector<std::pair<DriveItem, struct timespec>> updates;
  std::vector<std::string> resolved_paths;
  updates.reserve(path_mtime_ms.size());
  resolved_paths.reserve(path_mtime_ms.size());
  for (const auto &[raw_p, mtime_ms] : path_mtime_ms) {
    if (mtime_ms < 0) continue;
    std::string norm = canonicalize_path(raw_p);
    DriveItem item;
    int r = resolve_path(norm, &item);
    if (r < 0) return r;
    struct timespec ts {};
    ts.tv_sec = mtime_ms / 1000;
    ts.tv_nsec = (mtime_ms % 1000) * 1000000L;
    updates.emplace_back(std::move(item), ts);
    resolved_paths.push_back(std::move(norm));
  }
  if (updates.empty()) return 0;
  std::vector<DriveItem> updated;
  int r = api_->set_mtime_batch(updates, &updated);
  note_network_result(r);
  for (size_t i = 0; i < updated.size() && i < resolved_paths.size(); i++) {
    if (!updated[i].id.empty()) {
      shared_->id_cache->put(resolved_paths[i], updated[i]);
    }
  }
  shared_->save_meta_cache_if_dirty(false);
  return r;
}

int CloudDriveStore::prefetch_permissions_batch(
    const std::vector<std::string> &paths) {
  if (paths.empty()) return 0;
  if (!shared_->config.metadata_permissions) return -ENODATA;
  std::vector<DriveItem> items;
  std::vector<std::string> resolved_paths;
  items.reserve(paths.size());
  resolved_paths.reserve(paths.size());
  for (const auto &raw_p : paths) {
    std::string norm = canonicalize_path(raw_p);
    DriveItem item;
    if (resolve_path(norm, &item) == 0 && item.permissions.empty()) {
      items.push_back(std::move(item));
      resolved_paths.push_back(std::move(norm));
    }
  }
  if (items.empty()) return 0;
  std::vector<std::string> perms;
  int r = api_->get_permissions_batch(items, &perms);
  note_network_result(r);
  for (size_t i = 0; i < perms.size() && i < resolved_paths.size(); i++) {
    if (!perms[i].empty()) {
      items[i].permissions = std::move(perms[i]);
      shared_->id_cache->put(resolved_paths[i], items[i]);
    }
  }
  return r;
}

int CloudDriveStore::list_versions(std::string_view path,
                                   std::vector<DriveFileVersion> *out) {
  if (!out) return -EINVAL;
  out->clear();
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (item.is_dir) return -EISDIR;
  if (!item.remote_drive_id.empty() || !item.resource_key.empty()) {
    api_->register_item_context(item);
  }
  r = api_->list_versions(item, out);
  note_network_result(r);
  return r;
}

int CloudDriveStore::restore_version(std::string_view path,
                                     const std::string &version_id) {
  if (version_id.empty()) return -EINVAL;
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string norm = canonicalize_path(path);
  if (shared_->journal) {
    wait_or_drain_path(norm);
  }
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (item.is_dir) return -EISDIR;
  if (!item.remote_drive_id.empty() || !item.resource_key.empty()) {
    api_->register_item_context(item);
  }
  r = api_->restore_version(item, version_id);
  note_network_result(r);
  if (r < 0) return r;

  if (shared_->id_cache) shared_->id_cache->erase(norm);
  if (shared_->download_urls) shared_->download_urls->erase(item.id);
  if (shared_->read_cache && !item.effective_id().empty()) {
    shared_->read_cache->invalidate_item(item.effective_id());
  }
  shared_->save_meta_cache_if_dirty(false);
  return 0;
}

int CloudDriveStore::empty_trash() {
  if (is_offline()) return -EROFS;
  int r = api_->empty_trash();
  note_network_result(r);
  if (r < 0) return r;
  if (shared_->config.trashed_only) {
    shared_->forget_all_caches();
  }
  return 0;
}

int CloudDriveStore::untrash_item(const std::string &item_id, DriveItem *out) {
  if (item_id.empty()) return -EINVAL;
  if (is_offline()) return -EROFS;
  DriveItem restored;
  int r = api_->untrash_item(item_id, &restored);
  note_network_result(r);
  if (r < 0) return r;
  if (shared_->id_cache) {
    std::string old_path;
    if (shared_->id_cache->find_path_by_id(item_id, &old_path)) {
      shared_->id_cache->erase(old_path);
    }
    if (!restored.parent_id.empty() && !restored.name.empty()) {
      std::string ppath;
      if (shared_->id_cache->find_path_by_id(restored.parent_id, &ppath)) {
        shared_->id_cache->put(join_path(ppath, restored.name), restored);
      }
    } else if (shared_->config.trashed_only) {
      shared_->id_cache->clear_keeping_root();
    }
  }
  if (out) *out = std::move(restored);
  shared_->save_meta_cache_if_dirty(false);
  return 0;
}

int CloudDriveStore::delete_version(std::string_view path,
                                    const std::string &version_id) {
  if (version_id.empty()) return -EINVAL;
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (item.is_dir) return -EISDIR;
  r = api_->delete_version(item, version_id);
  note_network_result(r);
  return r;
}

int CloudDriveStore::update_version_keep_forever(std::string_view path,
                                                 const std::string &version_id,
                                                 bool keep_forever) {
  if (version_id.empty()) return -EINVAL;
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (item.is_dir) return -EISDIR;
  r = api_->update_version_keep_forever(item, version_id, keep_forever);
  note_network_result(r);
  return r;
}

int CloudDriveStore::update_permission(std::string_view path,
                                       const std::string &permission_id,
                                       const std::string &role,
                                       const std::string &expiration_iso) {
  if (permission_id.empty()) return -EINVAL;
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  r = api_->update_permission(item, permission_id, role, expiration_iso);
  note_network_result(r);
  return r;
}

int CloudDriveStore::modify_labels(std::string_view path,
                                   const std::string &label_id,
                                   bool remove_label) {
  if (label_id.empty()) return -EINVAL;
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  r = api_->modify_labels(item, label_id, remove_label);
  note_network_result(r);
  if (r == 0 && shared_->id_cache) shared_->id_cache->erase(norm);
  return r;
}

int CloudDriveStore::checkout_item(std::string_view path) {
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  r = api_->checkout_item(item);
  note_network_result(r);
  return r;
}

int CloudDriveStore::checkin_item(std::string_view path,
                                  const std::string &comment) {
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  r = api_->checkin_item(item, comment);
  note_network_result(r);
  if (r == 0 && shared_->id_cache) shared_->id_cache->erase(norm);
  return r;
}

int CloudDriveStore::search_items(const std::string &query,
                                  std::vector<DriveItem> *out) {
  if (query.empty() || !out) return -EINVAL;
  if (is_offline()) return -EHOSTUNREACH;
  int r = api_->search_items(query, out);
  note_network_result(r);
  return r;
}

int CloudDriveStore::rapid_upload(std::string_view path,
                                  const std::string &content_md5,
                                  const std::string &slice_md5, uint64_t size,
                                  DriveItem *out) {
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string norm = canonicalize_path(path);
  if (norm == "/") return -EISDIR;
  std::string_view psv, nsv;
  split_path(norm, &psv, &nsv);
  if (!is_valid_posix_name(nsv)) return -EINVAL;
  DriveItem parent;
  int r = resolve_path(std::string(psv), &parent);
  if (r < 0) return r;
  if (!parent.is_dir) return -ENOTDIR;
  DriveItem created;
  r = api_->rapid_upload(parent.effective_id(), nsv, content_md5, slice_md5,
                         size, &created);
  note_network_result(r);
  if (r < 0) return r;
  if (shared_->id_cache) shared_->id_cache->put(norm, created);
  if (out) *out = std::move(created);
  return 0;
}

int CloudDriveStore::cloud_dl_action(const std::string &method,
                                     const std::string &source_or_task_id,
                                     const std::string &save_path,
                                     std::string *result_out) {
  if (is_offline()) return -EHOSTUNREACH;
  int r = api_->cloud_dl_action(method, source_or_task_id, save_path,
                                result_out);
  note_network_result(r);
  return r;
}

int CloudDriveStore::get_thumbnails(std::string_view path,
                                    std::string *json_out) {
  if (!json_out) return -EINVAL;
  if (is_offline()) return -EHOSTUNREACH;
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  r = api_->get_thumbnails(item, json_out);
  note_network_result(r);
  return r;
}

int CloudDriveStore::export_pdf(std::string_view path, std::string *bytes_out) {
  if (!bytes_out) return -EINVAL;
  if (is_offline()) return -EHOSTUNREACH;
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  r = api_->export_pdf(item, bytes_out);
  note_network_result(r);
  return r;
}

int CloudDriveStore::transfer_share(const std::string &share_id,
                                    const std::string &from_uk,
                                    const std::string &randsk,
                                    const std::vector<uint64_t> &fs_ids,
                                    const std::string &dst_dir) {
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  if (share_id.empty() || from_uk.empty() || fs_ids.empty()) return -EINVAL;
  int r = api_->transfer_share(share_id, from_uk, randsk, fs_ids, dst_dir);
  note_network_result(r);
  if (r == 0) {
    std::string norm =
        dst_dir.empty() ? std::string("/") : canonicalize_path(dst_dir);
    if (shared_->id_cache) shared_->id_cache->erase_subtree(norm);
    shared_->record_pending_invalidation(norm);
  }
  return r;
}

int CloudDriveStore::get_streaming_url(std::string_view path,
                                       const std::string &transcode_type,
                                       std::string *m3u8_out) {
  if (!m3u8_out) return -EINVAL;
  if (is_offline()) return -EHOSTUNREACH;
  std::string norm = canonicalize_path(path);
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  r = api_->get_streaming_url(item, transcode_type, m3u8_out);
  note_network_result(r);
  return r;
}

int CloudDriveStore::list_by_category(int category, std::vector<DriveItem> *out,
                                      int limit) {
  if (!out || category < 1 || category > 7) return -EINVAL;
  if (is_offline()) return -EHOSTUNREACH;
  int r = api_->list_by_category(category, out, limit);
  note_network_result(r);
  return r;
}

int CloudDriveStore::list_shared_drives(
    std::vector<std::pair<std::string, std::string>> *out) {
  if (!out) return -EINVAL;
  if (is_offline()) return -EHOSTUNREACH;
  int r = api_->list_shared_drives(out);
  note_network_result(r);
  return r;
}

ssize_t CloudDriveStore::try_get_cached_read_fd(std::string_view path,
                                                off_t offset, size_t size,
                                                int *fd_out,
                                                off_t *fd_off_out) {
  if (!shared_ || !shared_->read_cache || offset < 0 || size == 0 || !fd_out ||
      !fd_off_out) {
    return -ENOENT;
  }
  std::string norm = canonicalize_path(path);
  if (shared_->journal && shared_->journal->has_active_for_path(norm)) {
    return -ENOENT;
  }
  DriveItem item;
  if (!shared_->id_cache->get(norm, &item) || item.is_dir || item.size == 0 ||
      item.version.empty() || item.effective_id().empty()) {
    return -ENOENT;
  }
  std::string key = SparseReadCache::make_key(
      api_->provider(), item.effective_id(), item.version);
  ssize_t got = shared_->read_cache->open_cached_range_fd(
      key, item.size, static_cast<uint64_t>(offset), size, fd_out, fd_off_out,
      true);
  if (got > 0) {
    shared_->app_read_bytes.fetch_add(static_cast<uint64_t>(got),
                                      std::memory_order_relaxed);
    shared_->app_read_requests.fetch_add(1, std::memory_order_relaxed);
  }
  return got;
}

int CloudDriveStore::try_open_full_read_cache_fd(std::string_view path,
                                                 int *fd_out,
                                                 std::string *version_out) {
  if (!shared_ || !shared_->read_cache || !fd_out || !version_out) {
    return -ENOENT;
  }
  *fd_out = -1;
  version_out->clear();
  std::string norm = canonicalize_path(path);
  if (shared_->journal && shared_->journal->has_active_for_path(norm)) {
    return -ENOENT;
  }
  DriveItem item;
  if (!shared_->id_cache->get(norm, &item) || item.is_dir || item.size == 0 ||
      item.version.empty() || item.effective_id().empty()) {
    return -ENOENT;
  }
  std::string key = SparseReadCache::make_key(
      api_->provider(), item.effective_id(), item.version);
  if (shared_->read_cache->is_fully_cached(key, item.size) &&
      verify_full_cache_if_needed(item, key) < 0) {
    return -ENOENT;
  }
  int r = shared_->read_cache->open_fully_cached_fd(key, item.size, fd_out,
                                                    true);
  if (r == 0) {
    *version_out = item.version;
  }
  return r;
}

int CloudDriveStore::try_get_cached_xattr(std::string_view path,
                                          const char *name, char *value,
                                          size_t size) {
  if (!name || name[0] == '\0') return -EINVAL;
  if (!shared_ || !shared_->id_cache) return -EAGAIN;
  std::string norm = canonicalize_path(path);

  // Hidden read-only bypass xattr (intentionally omitted from listxattr):
  // returns the canonical path of the immutable 100%-cached .sparse backing
  // file for libossfs2_bypass.so on kernels lacking FUSE_PASSTHROUGH.
  if (std::string_view(name) == "user.clouddrive.local_cache_path") {
    if (!shared_->read_cache) return -ENODATA;
    if (shared_->journal && shared_->journal->has_active_for_path(norm)) {
      return -ENODATA;
    }
    DriveItem item;
    if (!shared_->id_cache->get(norm, &item) || item.is_dir || item.size == 0 ||
        item.version.empty() || item.effective_id().empty()) {
      return -ENODATA;
    }
    std::string key = SparseReadCache::make_key(
        api_->provider(), item.effective_id(), item.version);
    if (shared_->read_cache->is_fully_cached(key, item.size) &&
        verify_full_cache_if_needed(item, key) < 0) {
      return -ENODATA;
    }
    std::string local_path;
    if (!shared_->read_cache->get_fully_cached_file_path(
            key, item.size, &local_path, true)) {
      return -ENODATA;
    }
    if (size == 0) return static_cast<int>(local_path.size());
    if (size < local_path.size()) return -ERANGE;
    memcpy(value, local_path.data(), local_path.size());
    return static_cast<int>(local_path.size());
  }

  DriveItem item;
  if (!shared_->id_cache->get(norm, &item)) {
    if (shared_->journal) {
      UploadJournalEntry pending;
      if (shared_->journal->find_active_for_path(norm, &pending)) {
        item.id = pending.target_id;
        item.name = pending.name;
        item.version =
            UploadJournal::synthetic_etag_for_sha(pending.content_sha256);
      } else {
        return -EAGAIN;
      }
    } else {
      return -EAGAIN;
    }
  }
  if (std::string_view(name) == "user.clouddrive.permissions" &&
      item.permissions.empty() && shared_->config.metadata_permissions) {
    return -EAGAIN;
  }
  auto attrs = build_cloud_xattrs(api_->provider(), item, shared_->journal.get(),
                                  norm);
  for (const auto &kv : attrs) {
    if (kv.first == name) {
      if (size == 0) return static_cast<int>(kv.second.size());
      if (size < kv.second.size()) return -ERANGE;
      if (!kv.second.empty()) {
        memcpy(value, kv.second.data(), kv.second.size());
      }
      return static_cast<int>(kv.second.size());
    }
  }
  return -ENODATA;
}

int CloudDriveStore::try_list_cached_xattr(std::string_view path, char *list,
                                           size_t size) {
  if (!shared_ || !shared_->id_cache) return -EAGAIN;
  std::string norm = canonicalize_path(path);
  DriveItem item;
  if (!shared_->id_cache->get(norm, &item)) {
    if (shared_->journal) {
      UploadJournalEntry pending;
      if (shared_->journal->find_active_for_path(norm, &pending)) {
        item.id = pending.target_id;
        item.name = pending.name;
        item.version =
            UploadJournal::synthetic_etag_for_sha(pending.content_sha256);
      } else {
        return -EAGAIN;
      }
    } else {
      return -EAGAIN;
    }
  }
  if (item.permissions.empty() && shared_->config.metadata_permissions &&
      api_->provider() == Provider::kOneDrive) {
    return -EAGAIN;
  }
  auto attrs = build_cloud_xattrs(api_->provider(), item, shared_->journal.get(),
                                  norm);
  std::string buf;
  for (const auto &kv : attrs) {
    buf.append(kv.first);
    buf.push_back('\0');
  }
  if (size == 0) return static_cast<int>(buf.size());
  if (size < buf.size()) return -ERANGE;
  if (!buf.empty()) {
    memcpy(list, buf.data(), buf.size());
  }
  return static_cast<int>(buf.size());
}

bool CloudDriveStore::try_get_cached_btime(std::string_view path,
                                           struct timespec *btime_out) {
  if (!btime_out || !shared_ || !shared_->id_cache) return false;
  std::string norm = canonicalize_path(path);
  DriveItem item;
  if (shared_->id_cache->get(norm, &item) && item.btime.tv_sec > 0) {
    *btime_out = item.btime;
    return true;
  }
  return false;
}

int CloudDriveStore::try_is_cached_present(std::string_view path) {
  if (!shared_ || !shared_->id_cache) return -1;
  std::string norm = canonicalize_path(path);
  if (norm == "/") return 1;
  DriveItem item;
  if (shared_->id_cache->get(norm, &item)) return 1;
  if (shared_->journal && shared_->journal->has_active_for_path(norm)) {
    return 1;
  }
  return 0;
}

int CloudDriveStore::list_dir_descendants(std::string_view path,
                                          std::vector<std::string> &results,
                                          std::function<bool()> checker,
                                          bool *is_dirobj) {
  if (is_dirobj) *is_dirobj = false;
  std::string norm = canonicalize_path(path);
  DriveItem root;
  int r = resolve_path(norm, &root);
  if (r == -ENOENT) return 0;
  if (r < 0) return r;
  if (!root.is_dir) return 0;
  if (is_dirobj) *is_dirobj = true;

  struct QueueNode {
    std::string full_path;
    std::string rel_prefix;
    DriveItem item;
  };
  std::queue<QueueNode> q;
  q.push({norm, "", root});
  std::unordered_set<std::string> visited_ids;
  if (!root.effective_id().empty()) {
    visited_ids.insert(root.effective_id());
  }

  bool stopped = false;
  while (!q.empty() && !stopped) {
    if (checker && !checker()) {
      stopped = true;
      break;
    }
    QueueNode cur = std::move(q.front());
    q.pop();

    std::vector<DriveItem> children;
    bool from_cache = false;
    if (shared_->config.change_poll_interval_sec > 0 ||
        shared_->config.persist_meta_cache || shared_->config.fast_list) {
      from_cache =
          shared_->id_cache->list_complete_dir(cur.full_path, &children);
    }
    if (!from_cache) {
      if (!cur.item.remote_drive_id.empty() ||
          !cur.item.resource_key.empty()) {
        api_->register_item_context(cur.item);
      }
      r = list_all_children_disambiguated(
          cur.full_path, cur.item.effective_id(), &children);
      if (r == -ENOENT) continue;
      if (r < 0) return r;
    }

    for (const auto &ch : children) {
      if (!is_valid_posix_name(ch.name)) continue;
      std::string rel =
          cur.rel_prefix.empty() ? ch.name : (cur.rel_prefix + "/" + ch.name);
      if (ch.is_dir) {
        results.push_back(rel + "/");
        if (checker && !checker()) {
          stopped = true;
          break;
        }
        if (ch.shortcut_target_id.empty()) {
          const std::string &eid = ch.effective_id();
          if (eid.empty() || visited_ids.insert(eid).second) {
            std::string child_full = join_path(cur.full_path, ch.name);
            q.push({std::move(child_full), std::move(rel), ch});
          }
        }
      } else {
        results.push_back(std::move(rel));
        if (checker && !checker()) {
          stopped = true;
          break;
        }
      }
    }
  }

  std::sort(results.begin(), results.end());
  return 0;
}

int CloudDriveStore::truncate_object(std::string_view path, size_t to_size) {
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string norm = canonicalize_path(path);
  if (shared_->is_ignored_path(norm)) return -EACCES;
  if (to_size == 0) {
    if (shared_->config.large_file_read_only > 0) {
      DriveItem existing;
      if (resolve_path(norm, &existing) == 0 && !existing.is_dir &&
          existing.size > shared_->config.large_file_read_only) {
        return -EROFS;
      }
    }
    struct iovec iov {
      nullptr, 0
    };
    ssize_t r = put_object(path, &iov, 1);
    return r < 0 ? static_cast<int>(r) : 0;
  }

  if (norm == "/") return -EISDIR;
  if (shared_->journal) {
    wait_or_drain_path(norm);
  }

  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (item.is_dir) return -EISDIR;
  if (!item.export_mime.empty()) return -EROFS;
  if (shared_->config.large_file_read_only > 0 &&
      item.size > shared_->config.large_file_read_only) {
    return -EROFS;
  }
  if (item.size == to_size) return 0;

  if (shared_->journal) {
    int fsr = shared_->journal->check_free_space(to_size);
    if (fsr < 0) return fsr;
  }
  std::string tmp_dir =
      shared_->journal ? shared_->journal->dir() : std::string("/tmp");
  std::string tmpl = tmp_dir + "/cd_trunc_XXXXXX";
  std::vector<char> tmpl_buf(tmpl.begin(), tmpl.end());
  tmpl_buf.push_back('\0');
  int tmp_fd = ::mkstemp(tmpl_buf.data());
  if (tmp_fd < 0) return -errno;
  ::unlink(tmpl_buf.data());
  DEFER(::close(tmp_fd));

  uint64_t copy_len = std::min<uint64_t>(to_size, item.size);
  if (copy_len > 0) {
    ssize_t got = get_object_range_to_fd(path, tmp_fd, 0, 0, copy_len);
    if (got < 0) return static_cast<int>(got);
    if (static_cast<uint64_t>(got) != copy_len) return -EIO;
  }
  if (::ftruncate(tmp_fd, static_cast<off_t>(to_size)) != 0) {
    return -errno;
  }

  FdUploadSource src(tmp_fd, 0, to_size);
  const std::string *exp_etag =
      (!item.version.empty() && item.version.compare(0, 6, "local:") != 0)
          ? &item.version
          : nullptr;
  ssize_t ur = upload_from_source(path, &src, nullptr, exp_etag);
  return ur < 0 ? static_cast<int>(ur) : 0;
}

int CloudDriveStore::copy_object(std::string_view src_path,
                                 std::string_view dst_path,
                                 bool /*set_mime*/, bool /*dst_exists*/) {
  DECLARE_METRIC_LATENCY(cd_copy, Metric::kOssMetrics);
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string src_norm = canonicalize_path(src_path);
  std::string dst_norm = canonicalize_path(dst_path);
  if (src_norm == "/" || dst_norm == "/") return -EISDIR;
  if (shared_->is_ignored_path(dst_norm)) return -EACCES;
  if (src_norm == dst_norm) return 0;
  int plr = check_onedrive_path_limit(
      shared_->config, dst_norm,
      shared_->provider_shared
          ? shared_->provider_shared->od_root_prefix_utf16.load(
                std::memory_order_relaxed)
          : 0);
  if (plr < 0) return plr;

  if (shared_->journal) {
    wait_or_drain_path(src_norm);
    bool dst_in_flight = false;
    shared_->journal->discard_pending_for_path(dst_norm, nullptr,
                                               &dst_in_flight);
    if (dst_in_flight) {
      shared_->journal->cancel_in_flight_for_path(dst_norm);
      wait_or_drain_path(dst_norm);
    }
  }

  DriveItem src;
  int r = resolve_path(src_norm, &src);
  if (r < 0) return r;
  if (src.is_dir) return -EISDIR;

  std::string_view dst_parent_sv, dst_name;
  split_path(dst_norm, &dst_parent_sv, &dst_name);
  if (!is_valid_posix_name(dst_name)) return -EINVAL;
  std::string dst_parent_path(dst_parent_sv);

  DriveItem dst_parent;
  r = resolve_path(dst_parent_path, &dst_parent);
  if (r < 0) return r;
  if (!dst_parent.is_dir) return -ENOTDIR;
  if (!dst_parent.remote_drive_id.empty() || !dst_parent.resource_key.empty()) {
    api_->register_item_context(dst_parent);
  }

  DriveItem dst_existing;
  bool has_dst_existing = false;
  const bool defer_dst_delete = provider_allows_duplicate_names(api_->provider());
  r = resolve_path(dst_norm, &dst_existing);
  if (r == 0) {
    if (dst_existing.is_dir) return -EISDIR;
    if (dst_existing.id != src.id) {
      has_dst_existing = true;
      // mv_keep_target: preserve dst_existing's File ID, permissions, and
      // revision history by streaming src content into upload_replace(dst),
      // then deleting src.
      if (shared_->config.mv_keep_target && src.export_mime.empty() &&
          dst_existing.export_mime.empty()) {
        std::string tmp_dir =
            shared_->journal ? shared_->journal->dir() : std::string("/tmp");
        std::string tmpl = tmp_dir + "/cd_mvkeep_XXXXXX";
        std::vector<char> tmpl_buf(tmpl.begin(), tmpl.end());
        tmpl_buf.push_back('\0');
        int tmp_fd = ::mkstemp(tmpl_buf.data());
        if (tmp_fd < 0) return -errno;
        ::unlink(tmpl_buf.data());
        DEFER(::close(tmp_fd));
        if (src.size > 0) {
          FdSink fsink(tmp_fd, 0, src.size);
          ssize_t dl = api_->download(src, 0, src.size, &fsink);
          if (dl < 0) return static_cast<int>(dl);
          if (static_cast<uint64_t>(dl) != src.size) return -EIO;
        }
        FdUploadSource usrc(tmp_fd, 0, src.size);
        DriveItem replaced;
        r = api_->upload_replace(dst_existing, &usrc, &replaced);
        if (r < 0) return r;
        int dr = api_->remove(src);
        if (dr < 0 && dr != -ENOENT) {
          LOG_WARN("mv_keep_target: failed to remove source ` after replace: `",
                   src_norm, dr);
        }
        if (shared_->read_cache) {
          shared_->read_cache->invalidate_item(src.effective_id());
          shared_->read_cache->invalidate_item(dst_existing.effective_id());
        }
        if (shared_->journal) {
          shared_->journal->discard_pending_for_path(src_norm);
          shared_->journal->discard_pending_for_path(dst_norm);
        }
        shared_->id_cache->erase(src_norm);
        shared_->id_cache->put(dst_norm, replaced);
        return 0;
      }
      if (!defer_dst_delete) {
        int dr = api_->remove(dst_existing);
        if (dr < 0 && dr != -ENOENT) return dr;
        if (shared_->read_cache) {
          shared_->read_cache->invalidate_item(dst_existing.effective_id());
        }
        shared_->id_cache->erase(dst_norm);
      }
    }
  } else if (r != -ENOENT) {
    return r;
  }

  DriveItem copied;
  r = api_->copy(src, dst_parent.effective_id(), dst_name, &copied);
  if (r < 0) return r;
  if (defer_dst_delete && has_dst_existing) {
    int dr = api_->remove(dst_existing);
    if (dr < 0 && dr != -ENOENT) {
      LOG_WARN("failed to remove replaced destination ` after copy: `",
               dst_norm, dr);
    }
    if (shared_->read_cache) {
      shared_->read_cache->invalidate_item(dst_existing.effective_id());
    }
  }
  shared_->id_cache->put(dst_norm, copied);
  return 0;
}

int CloudDriveStore::set_times(std::string_view path, int64_t mtime_ms,
                               int64_t /*atime_ms*/) {
  if (shared_->config.trashed_only || is_offline()) return -EROFS;
  std::string norm = canonicalize_path(path);
  if (norm == "/") return 0;
  struct timespec mt {};
  mt.tv_sec = static_cast<time_t>(mtime_ms / 1000);
  mt.tv_nsec = static_cast<long>((mtime_ms % 1000) * 1000000);
  if (mt.tv_nsec < 0) {
    mt.tv_sec -= 1;
    mt.tv_nsec += 1000000000L;
  }
  if (shared_->config.no_modtime) {
    DriveItem cached;
    if (shared_->id_cache->get(norm, &cached)) {
      cached.mtime = mt;
      shared_->id_cache->put(norm, cached);
    }
    return 0;
  }
  if (shared_->journal && shared_->journal->has_active_for_path(norm)) {
    if (shared_->journal->set_desired_mtime_for_path(norm, mt.tv_sec)) {
      DriveItem cached;
      if (shared_->id_cache->get(norm, &cached)) {
        cached.mtime = mt;
        shared_->id_cache->put(norm, cached);
      }
      return 0;
    }
  }
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  DriveItem updated;
  r = api_->set_mtime(item, mt, &updated);
  if (r < 0) return r;
  shared_->id_cache->put(norm, updated);
  return 0;
}

int CloudDriveStore::statfs(struct statvfs *stbuf) {
  if (!stbuf) return -EINVAL;
  constexpr uint64_t kQuotaTtlUs = 60ULL * 1000 * 1000;
  uint64_t now = std::chrono::duration_cast<std::chrono::microseconds>(
                     std::chrono::steady_clock::now().time_since_epoch())
                     .count();
  DriveQuota quota;
  bool hit = false;
  {
    std::lock_guard<std::mutex> lk(shared_->quota_mu);
    if (shared_->quota_expire_at_us > now && shared_->cached_quota.has_limit) {
      quota = shared_->cached_quota;
      hit = true;
    }
  }
  if (!hit) {
    int r = api_->get_quota(&quota);
    note_network_result(r);
    if (r < 0 || !quota.has_limit || quota.total_bytes == 0) {
      if (shared_->config.disk_space_total_size > 0) {
        quota.total_bytes = shared_->config.disk_space_total_size;
        quota.used_bytes = 0;
        quota.free_bytes = quota.total_bytes;
        quota.has_limit = true;
      } else if (shared_->config.vfs_used_is_size && shared_->id_cache) {
        quota.used_bytes = shared_->id_cache->total_cached_file_bytes();
        quota.total_bytes =
            std::max<uint64_t>(quota.used_bytes + (1ULL << 40), 1ULL << 40);
        quota.free_bytes = quota.total_bytes - quota.used_bytes;
        quota.has_limit = true;
      } else {
        return r < 0 ? r : -ENOTSUP;
      }
    } else {
      std::lock_guard<std::mutex> lk(shared_->quota_mu);
      shared_->cached_quota = quota;
      shared_->quota_expire_at_us = now + kQuotaTtlUs;
    }
  }
  if (shared_->config.vfs_used_is_size && shared_->id_cache) {
    quota.used_bytes = shared_->id_cache->total_cached_file_bytes();
    quota.free_bytes = quota.total_bytes > quota.used_bytes
                           ? (quota.total_bytes - quota.used_bytes)
                           : 0;
  }

  constexpr uint64_t kBlockSize = 0x2000;
  memset(stbuf, 0, sizeof(struct statvfs));
  stbuf->f_bsize = kBlockSize;
  stbuf->f_frsize = kBlockSize;
  stbuf->f_blocks = quota.total_bytes / kBlockSize;
  stbuf->f_bfree = quota.free_bytes / kBlockSize;
  stbuf->f_bavail = stbuf->f_bfree;
  stbuf->f_files = 100000000ULL;
  stbuf->f_ffree = stbuf->f_files;
  stbuf->f_favail = stbuf->f_ffree;
  stbuf->f_namemax = kOssfsMaxFileNameLength;
  return 0;
}

int CloudDriveStore::sync_remote_changes(
    std::vector<std::string> *invalidated_paths, bool force) {
  if (shared_->force_poll_requested.exchange(false,
                                             std::memory_order_acq_rel)) {
    force = true;
  }
  if (!api_->supports_change_polling()) {
    return 0;
  }
  if (shared_->config.use_socketio_changes) {
    shared_->start_socketio_if_needed();
  }
  if (!force && shared_->config.change_poll_interval_sec == 0) {
    return 0;
  }

  auto steady_now_us = []() -> uint64_t {
    return std::chrono::duration_cast<std::chrono::microseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
  };

  uint64_t now = steady_now_us();
  uint64_t interval_us =
      shared_->config.change_poll_interval_sec * 1000000ULL;
  std::string token;
  {
    std::lock_guard<std::mutex> l(shared_->change_mu);
    if (shared_->change_polling) return 0;
    if (!force && shared_->last_change_poll_us > 0 &&
        now - shared_->last_change_poll_us < interval_us) {
      return 0;
    }
    shared_->change_polling = true;
    token = shared_->change_token;
  }

  bool done_guard = true;
  DEFER({
    if (done_guard) {
      std::lock_guard<std::mutex> l(shared_->change_mu);
      shared_->change_polling = false;
    }
  });

  if (token.empty()) {
    std::string init_tok;
    int r = api_->init_change_token(&init_tok);
    {
      std::lock_guard<std::mutex> l(shared_->change_mu);
      shared_->last_change_poll_us = steady_now_us();
      if (r == 0 && !init_tok.empty()) {
        shared_->change_token = std::move(init_tok);
      }
      shared_->change_polling = false;
      done_guard = false;
    }
    if (r == 0) {
      LOG_INFO("cloud drive initialized remote change token for `",
               provider_name(api_->provider()));
    } else {
      LOG_WARN("cloud drive failed to initialize change token: `", r);
    }
    return r;
  }

  ChangeFeedResult feed;
  OssFileSystem::ScopedBackgroundIo bg_scope;
  int r = api_->poll_changes(token, &feed);
  note_network_result(r);
  if (r < 0) {
    {
      std::lock_guard<std::mutex> l(shared_->change_mu);
      shared_->last_change_poll_us = steady_now_us();
      shared_->change_polling = false;
      done_guard = false;
    }
    LOG_WARN("cloud drive change poll failed: `", r);
    return r;
  }

  if (feed.reset) {
    shared_->id_cache->clear_keeping_root();
    shared_->download_urls->clear();
    if (shared_->read_cache) shared_->read_cache->clear();
    // Re-overlay active UploadJournal entries so delta reset never wipes out
    // local read-your-own-writes views of dirty/uploading files.
    if (shared_->journal) {
      auto active = shared_->journal->list_all_active();
      for (const auto &je : active) {
        DriveItem synth;
        synth.id = je.target_id;
        synth.name = je.name;
        synth.parent_id = je.parent_id;
        synth.is_dir = false;
        synth.size = je.file_size;
        synth.mtime.tv_sec = je.updated_at;
        synth.version = UploadJournal::synthetic_etag_for_sha(je.content_sha256);
        shared_->id_cache->put(je.path, synth);
      }
    }
    if (invalidated_paths) invalidated_paths->push_back("/");
  } else {
    bool allow_dups = provider_allows_duplicate_names(api_->provider());
    std::function<bool(const std::string &)> is_protected;
    if (shared_->journal) {
      is_protected = [j = shared_->journal.get()](const std::string &p) {
        return j->has_active_for_path(p);
      };
    }
    for (const auto &ch : feed.changes) {
      shared_->id_cache->apply_remote_change(ch, allow_dups, invalidated_paths,
                                             is_protected);
      if (!ch.item_id.empty() && (ch.deleted || ch.has_item)) {
        std::string fresh_url;
        bool has_fresh_url =
            (!ch.deleted && !ch.item.version.empty() &&
             api_->provider() != Provider::kBaidu &&
             shared_->download_urls->get(ch.item_id, ch.item.version,
                                         &fresh_url));
        if (!has_fresh_url) {
          shared_->download_urls->erase(ch.item_id);
          if (api_->provider() == Provider::kBaidu) {
            shared_->download_urls->erase("raw:" + ch.item_id);
            shared_->download_urls->erase("crack:" + ch.item_id);
          }
        }
        if (shared_->read_cache) {
          shared_->read_cache->invalidate_item(ch.item_id);
        }
      }
    }
  }

  {
    std::lock_guard<std::mutex> l(shared_->change_mu);
    if (!feed.next_token.empty()) {
      shared_->change_token = std::move(feed.next_token);
    }
    shared_->last_change_poll_us = steady_now_us();
    shared_->change_polling = false;
    done_guard = false;
  }

  if (feed.reset || !feed.changes.empty()) {
    LOG_INFO("cloud drive synced remote changes: reset=`, events=`",
             feed.reset ? 1 : 0, feed.changes.size());
  }
  return 0;
}

int CloudDriveStore::flush_background_work(bool for_unmount) {
  if (for_unmount) {
    shared_->shutting_down.store(true, std::memory_order_release);
    shared_->stop_socketio();
    if (shared_->config.async_writeback && shared_->journal) {
      bool workers_running = false;
      {
        std::lock_guard<std::mutex> lk(shared_->async_mu);
        workers_running = shared_->async_started;
      }
      if (workers_running) {
        shared_->stop_async_workers(
            shared_->config.async_writeback_flush_on_unmount_sec);
      } else if (shared_->config.async_writeback_flush_on_unmount_sec > 0) {
        shared_->journal->promote_all_delayed_entries();
        recover_pending_uploads(nullptr);
      }
    }
    if (shared_->read_cache) {
      shared_->read_cache->flush_dirty_meta();
    }
    shared_->save_meta_cache_if_dirty(true);
  } else {
    shared_->check_sighup_forget();
    // Do NOT consume force_poll_requested here with invalidated_paths==nullptr;
    // OssFs::run_health_check() calls sync_remote_changes(&changed_paths, false)
    // right before flush_background_work(false) so FUSE/inode invalidation is
    // never lost.
    if (shared_->config.async_writeback && shared_->journal &&
        shared_->journal->has_due_pending()) {
      shared_->start_async_workers_if_needed();
      shared_->notify_async_workers();
    }
    if (shared_->read_cache) {
      shared_->read_cache->flush_dirty_meta();
      if (shared_->config.read_cache_max_age_sec > 0) {
        shared_->read_cache->evict_expired(
            shared_->config.read_cache_max_age_sec);
      }
    }
    report_journal_backlog_metrics(shared_->journal.get());
    shared_->save_meta_cache_if_dirty(false);
  }
  return 0;
}

namespace {

std::mutex g_fuse_telemetry_mu;
FuseTelemetryProvider g_fuse_telemetry_provider;

class ReadCacheUploadSource : public UploadSource {
 public:
  ReadCacheUploadSource(SparseReadCache *cache, const std::string &key,
                        uint64_t size)
      : cache_(cache), key_(key), size_(size) {}
  uint64_t size() const override {
    return size_;
  }
  ssize_t pread(void *buf, size_t n, uint64_t offset) override {
    if (!cache_ || offset >= size_) return 0;
    size_t want = std::min<size_t>(n, static_cast<size_t>(size_ - offset));
    struct iovec iov {};
    iov.iov_base = buf;
    iov.iov_len = want;
    return cache_->read_to_iov(key_, size_, offset, &iov, 1,
                               /*count_hit=*/false);
  }

 private:
  SparseReadCache *cache_;
  std::string key_;
  uint64_t size_;
};

bool is_office_filename_for_verify(std::string_view name) {
  auto dot = name.rfind('.');
  if (dot == std::string_view::npos) return false;
  std::string ext = to_lower_ascii(name.substr(dot));
  return ext == ".docx" || ext == ".xlsx" || ext == ".pptx" || ext == ".docm" ||
         ext == ".xlsm" || ext == ".pptm" || ext == ".odt" || ext == ".ods" ||
         ext == ".odp";
}

}  // namespace

void set_fuse_telemetry_provider(FuseTelemetryProvider provider) {
  std::lock_guard<std::mutex> lk(g_fuse_telemetry_mu);
  g_fuse_telemetry_provider = std::move(provider);
}

FuseTelemetrySnapshot get_fuse_telemetry_snapshot() {
  FuseTelemetryProvider fn;
  {
    std::lock_guard<std::mutex> lk(g_fuse_telemetry_mu);
    fn = g_fuse_telemetry_provider;
  }
  return fn ? fn() : FuseTelemetrySnapshot{};
}

int CloudDriveStore::verify_full_cache_if_needed(const DriveItem &item,
                                                 const std::string &rc_key) {
  if (!shared_ || !shared_->read_cache || rc_key.empty() || item.size == 0) {
    return 0;
  }
  if (shared_->read_cache->is_entry_verified(rc_key)) {
    return 0;
  }
  if (shared_->config.skip_hash_check || item.skip_checksum ||
      !item.export_mime.empty() ||
      (shared_->crypt && shared_->crypt->valid()) ||
      (api_->provider() == Provider::kOneDrive &&
       shared_->config.ignore_office_hash &&
       is_office_filename_for_verify(item.name))) {
    shared_->read_cache->mark_entry_verified(rc_key);
    shared_->download_verify_skipped.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }

  const Provider p = api_->provider();
  enum class Algo { kNone, kSha256, kMd5, kQuickXor, kSha1, kCrc32 };
  Algo algo = Algo::kNone;
  std::string expected;
  if (p == Provider::kOneDrive) {
    if (is_quick_xor_hash(item.content_hash)) {
      algo = Algo::kQuickXor;
      expected = item.content_hash;
    } else if (is_hex_sha256(item.sha256_hash)) {
      algo = Algo::kSha256;
      expected = item.sha256_hash;
    } else if (is_hex_sha1(item.sha1_hash)) {
      algo = Algo::kSha1;
      expected = item.sha1_hash;
    } else if (is_hex_crc32(item.crc32_hash)) {
      algo = Algo::kCrc32;
      expected = item.crc32_hash;
    }
  } else if (p == Provider::kGoogleDrive) {
    if (is_hex_sha256(item.sha256_hash)) {
      algo = Algo::kSha256;
      expected = item.sha256_hash;
    } else if (is_hex_md5(item.content_hash)) {
      algo = Algo::kMd5;
      expected = item.content_hash;
    } else if (is_hex_sha1(item.sha1_hash)) {
      algo = Algo::kSha1;
      expected = item.sha1_hash;
    }
  } else if (p == Provider::kBaidu) {
    constexpr uint64_t kBaiduSingleSliceMax = 4ULL * 1024 * 1024;
    if (is_hex_md5(item.local_content_md5)) {
      algo = Algo::kMd5;
      expected = item.local_content_md5;
    } else if (item.size <= kBaiduSingleSliceMax &&
               is_hex_md5(item.content_hash)) {
      algo = Algo::kMd5;
      expected = item.content_hash;
    }
  }

  if (algo == Algo::kNone) {
    shared_->read_cache->mark_entry_verified(rc_key);
    shared_->download_verify_skipped.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }

  ReadCacheUploadSource src(shared_->read_cache.get(), rc_key, item.size);
  std::string actual;
  int hr = 0;
  const char *algo_name = "";
  bool matched = false;
  switch (algo) {
    case Algo::kSha256:
      algo_name = "sha256";
      hr = compute_sha256_hex(&src, 0, item.size, &actual);
      matched = (hr == 0) && ascii_equals_ignore_case(actual, expected);
      break;
    case Algo::kMd5:
      algo_name = "md5";
      hr = compute_md5_hex(&src, 0, item.size, &actual);
      matched = (hr == 0) && ascii_equals_ignore_case(actual, expected);
      break;
    case Algo::kQuickXor:
      algo_name = "quickxor";
      hr = compute_quick_xor_hash(&src, &actual);
      matched = (hr == 0) && (actual == expected);
      break;
    case Algo::kSha1:
      algo_name = "sha1";
      hr = compute_sha1_hex(&src, 0, item.size, &actual);
      matched = (hr == 0) && ascii_equals_ignore_case(actual, expected);
      break;
    case Algo::kCrc32:
      algo_name = "crc32";
      hr = compute_crc32_hex(&src, 0, item.size, &actual);
      matched = (hr == 0) && ascii_equals_ignore_case(actual, expected);
      break;
    case Algo::kNone:
      return 0;
  }
  if (hr < 0) {
    // Entry was concurrently evicted from SparseReadCache while hashing; not a
    // checksum mismatch.
    return 0;
  }
  if (!matched) {
    LOG_WARN(
        "cloud drive download checksum mismatch for ` (id=`, algo=`, expected=`, actual=`); evicting corrupted cache entry",
        item.name, item.effective_id(), algo_name, expected, actual);
    shared_->read_cache->invalidate_key(rc_key);
    shared_->download_verify_fail.fetch_add(1, std::memory_order_relaxed);
    return -EIO;
  }
  shared_->read_cache->mark_entry_verified(rc_key);
  shared_->download_verify_pass.fetch_add(1, std::memory_order_relaxed);
  return 0;
}

int CloudDriveStore::warmup_path(std::string_view path, uint64_t max_bytes,
                                 const CancelTokenPtr &cancel,
                                 uint64_t *files_total_out,
                                 uint64_t *files_done_out,
                                 uint64_t *files_skipped_out,
                                 uint64_t *files_failed_out,
                                 uint64_t *bytes_warmed_out) {
  if (!shared_ || !shared_->read_cache) return -EOPNOTSUPP;
  OssFileSystem::ScopedBackgroundIo bg_scope;

  uint64_t files_total = 0;
  uint64_t files_done = 0;
  uint64_t files_skipped = 0;
  uint64_t files_failed = 0;
  uint64_t bytes_warmed = 0;
  auto sync_progress = [&]() {
    {
      std::lock_guard<std::mutex> wlk(shared_->warmup.mu);
      shared_->warmup.files_total = files_total;
      shared_->warmup.files_done = files_done;
      shared_->warmup.files_skipped = files_skipped;
      shared_->warmup.files_failed = files_failed;
      shared_->warmup.bytes_warmed = bytes_warmed;
    }
    if (files_total_out) *files_total_out = files_total;
    if (files_done_out) *files_done_out = files_done;
    if (files_skipped_out) *files_skipped_out = files_skipped;
    if (files_failed_out) *files_failed_out = files_failed;
    if (bytes_warmed_out) *bytes_warmed_out = bytes_warmed;
  };
  DEFER(sync_progress());

  std::string norm = normalize_path(path);
  DriveItem root_item;
  int r = resolve_path(norm, &root_item, /*force_remote=*/false);
  if (r < 0) return r;

  constexpr size_t kMaxWarmupFiles = 1000;
  std::vector<std::pair<std::string, DriveItem>> files;
  if (!root_item.is_dir) {
    files.emplace_back(norm, root_item);
  } else {
    std::queue<std::string> dirs;
    dirs.push(norm);
    while (!dirs.empty() && files.size() < kMaxWarmupFiles) {
      if ((cancel && cancel->is_cancelled()) ||
          shutting_down_.load(std::memory_order_acquire) ||
          shared_->shutting_down.load(std::memory_order_acquire)) {
        return -ECANCELED;
      }
      std::string d = std::move(dirs.front());
      dirs.pop();
      std::vector<ObjDirent> entries;
      int lr = list_dir(d, entries);
      if (lr < 0) {
        files_failed++;
        continue;
      }
      for (const auto &ent : entries) {
        if (files.size() >= kMaxWarmupFiles) break;
        if (cancel && cancel->is_cancelled()) return -ECANCELED;
        std::string cp = join_path(d, ent.name());
        DriveItem ci;
        if (resolve_path(cp, &ci, /*force_remote=*/false) != 0) {
          files_failed++;
          continue;
        }
        if (ci.is_dir) {
          dirs.push(std::move(cp));
        } else {
          files.emplace_back(std::move(cp), std::move(ci));
        }
      }
    }
  }

  files_total = files.size();
  sync_progress();

  constexpr uint64_t kWarmupSliceBytes = 4ULL * 1024 * 1024;
  for (const auto &[fpath, item] : files) {
    if ((cancel && cancel->is_cancelled()) ||
        shutting_down_.load(std::memory_order_acquire) ||
        shared_->shutting_down.load(std::memory_order_acquire)) {
      return -ECANCELED;
    }
    if (item.size == 0 || !item.export_mime.empty()) {
      files_skipped++;
      sync_progress();
      continue;
    }
    if (max_bytes > 0 && bytes_warmed >= max_bytes) {
      files_skipped++;
      sync_progress();
      continue;
    }
    std::string rc_key = SparseReadCache::make_key(
        api_->provider(), item.effective_id(), item.version);
    if (shared_->read_cache->is_fully_cached(rc_key, item.size)) {
      files_skipped++;
      sync_progress();
      continue;
    }
    uint64_t limit_len = item.size;
    if (max_bytes > 0 && bytes_warmed + limit_len > max_bytes) {
      limit_len = max_bytes - bytes_warmed;
    }
    bool ok = true;
    uint64_t pos = 0;
    while (pos < limit_len) {
      if ((cancel && cancel->is_cancelled()) ||
          shutting_down_.load(std::memory_order_acquire) ||
          shared_->shutting_down.load(std::memory_order_acquire)) {
        return -ECANCELED;
      }
      uint64_t slice = std::min<uint64_t>(kWarmupSliceBytes, limit_len - pos);
      bool need_retry = false;
      bool fallback_direct = false;
      int fr = fill_read_cache_for_range(item, fpath, rc_key, pos, slice,
                                         &need_retry, &fallback_direct);
      if (fr < 0 || fallback_direct) {
        ok = false;
        break;
      }
      pos += slice;
      bytes_warmed += slice;
      sync_progress();
    }
    if (ok) {
      maybe_record_discovered_md5(fpath, item);
      if (shared_->read_cache->is_fully_cached(rc_key, item.size)) {
        if (verify_full_cache_if_needed(item, rc_key) < 0) {
          ok = false;
        }
      }
    }
    if (ok) {
      files_done++;
    } else {
      files_failed++;
    }
    sync_progress();
  }
  return 0;
}

IObjStore *new_cloud_drive_store(const ObjStoreOptions &opts) {
  auto shared = opts.cloud_drive_shared;
  RELEASE_ASSERT(shared != nullptr);
  shared->set_async_worker_opts(opts);

  PhotonTransportOptions topts =
      build_transport_options(shared->config, opts, shared->shared_resolver);

  auto transport = create_http_transport(shared->config, topts);
  std::unique_ptr<ICloudDriveApi> api;
  if (shared->config.provider == Provider::kGoogleDrive) {
    api = new_google_drive_api(shared->config, shared->tokens,
                               std::move(transport), shared->provider_shared);
  } else if (shared->config.provider == Provider::kBaidu) {
    api = new_baidu_drive_api(shared->config, shared->tokens,
                              std::move(transport), shared->download_urls,
                              shared->provider_shared);
  } else {
    api = new_onedrive_api(shared->config, shared->tokens,
                           std::move(transport), shared->download_urls,
                           shared->provider_shared);
  }
  if (shared->crypt && shared->crypt->valid()) {
    api = new_crypt_cloud_drive_api(std::move(api), shared->crypt);
  }
  return new CloudDriveStore(shared, std::move(api), opts);
}

}  // namespace clouddrive
}  // namespace OssFileSystem

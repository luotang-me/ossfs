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
#include "common/bandwidth_governor.h"
#include "common/io_priority.h"
#include "common/numa_affinity.h"
#include "fs/smart_prefetch.h"

#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <malloc.h>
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

#include "cd_rdma_http.h"
#include "cd_readdir_cache.h"
#include "common/ebpf_fuse_tracer.h"
#include "common/failpoint.h"
#include "common/idle_preupload.h"
#include "common/live_config.h"
#include "common/logger.h"
#include "common/macros.h"
#include "common/mount_manager.h"
#include "common/pool_monitor.h"
#include "common/virtiofs_transport.h"
#include "metric/metrics.h"
#include "metric/metrics_server.h"

#include "cd_store_internal.h"

namespace OssFileSystem {
namespace clouddrive {

namespace store_detail {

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
                              size_t root_prefix_utf16) {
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
  // P78 (G71-P2-02): Populate mount_id & server-time slow threshold for logs.
  if (cfg.provider == Provider::kS3 && !cfg.s3_bucket.empty()) {
    topts.mount_id = cfg.s3_prefix.empty()
                         ? cfg.s3_bucket
                         : (cfg.s3_bucket + "/" + cfg.s3_prefix);
  } else {
    topts.mount_id = provider_name(cfg.provider);
  }
  if (cfg.slow_op_threshold_ms > 0) {
    topts.server_slow_warn_us = cfg.slow_op_threshold_ms * 1000ULL;
  }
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
  } else if (raw_shared->config.provider == Provider::kS3) {
    api = new_s3_api(raw_shared->config, raw_shared->tokens,
                     std::move(transport), raw_shared->provider_shared);
  } else {
    api = new_onedrive_api(raw_shared->config, raw_shared->tokens,
                           std::move(transport), raw_shared->download_urls,
                           raw_shared->provider_shared);
  }
  if (raw_shared->crypt && raw_shared->crypt->valid()) {
    api = new_crypt_cloud_drive_api(std::move(api), raw_shared->crypt,
                                    raw_shared->envelope_crypt);
  }
  return std::make_unique<CloudDriveStore>(std::move(non_owning),
                                           std::move(api), opts);
}

}  // namespace store_detail

using namespace store_detail;

namespace {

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

}  // namespace

CloudDriveShared::~CloudDriveShared() {
  // P68 (G63-P1-11): Drain pending MetadataWritebackCache entries BEFORE
  // triggering shutdown_cancel so unmount flushes dirty metadata cleanly!
  if (meta_writeback) {
    meta_writeback->drain_all(5000);
    meta_writeback.reset();
  }
  shutting_down.store(true, std::memory_order_release);
  if (shutdown_cancel) {
    shutdown_cancel->cancel();
  }
  stop_warmup_worker();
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
  if (p2p_agent) {
    p2p_agent->stop_server();
    p2p_agent.reset();
  }
  tiered_cache.reset();
  root_client.reset();
  ssd_tier.reset();
  if (shm_cache) {
    shm_cache->close(/*keep_shm_files=*/config.shm_cache_reattach);
    shm_cache.reset();
  }
  disk_probe.reset();
  if (!quota_mount_id.empty()) {
    MountInstanceManager::global().shared_quota().leave(quota_mount_id);
    quota_mount_id.clear();
  }
  uint64_t pmid = prefetch_mount_id.exchange(0, std::memory_order_acq_rel);
  if (pmid != 0) {
    SharedPrefetchPool::global().clear_mount_spill_callbacks(pmid);
    // P58 (N-P1-03): Clean up per-mount BandwidthGovernor limiter on unmount.
    BandwidthGovernor::global().remove_mount_limiter(pmid);
  }
  if (op_log) {
    op_log->close();
    op_log.reset();
  }
  if (flat_table) {
    flat_table->close();
    flat_table.reset();
  }
  if (persist_table) {
    persist_table->close();
    persist_table.reset();
  }
  if (admin_server) {
    admin_server->stop();
    admin_server.reset();
  }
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
  op_latency_hist.record(total_us);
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
          const uint64_t pressure_threshold =
              (config.async_writeback_max_pending_bytes > 0)
                  ? (config.async_writeback_max_pending_bytes * 4ULL) / 5ULL
                  : 0;
          std::unique_lock<std::mutex> ulock(async_mu);
          while (!async_stopping &&
                 !journal->claim_one_due_entry_fair(&entry, n, 0,
                                                    pressure_threshold)) {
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

void CloudDriveShared::ensure_meta_writeback_started() {
  if (!config.async_meta_writeback) return;
  std::lock_guard<std::mutex> lk(meta_wb_init_mu);
  if (meta_writeback || !has_async_worker_opts) return;
  ObjStoreOptions worker_opts = async_worker_opts;
  CloudDriveShared *raw = this;
  meta_writeback = std::make_unique<MetadataWritebackCache>(
      [raw](const std::string &path, int64_t mtime_ms,
            int64_t /*atime_ms*/) -> int {
        auto *st = raw->meta_wb_worker_store;
        if (!st) return -EIO;
        OssFileSystem::ScopedBackgroundIo bg_scope;
        return st->flush_times_sync(path, mtime_ms);
      },
      /*flush_delay_ms=*/150, /*max_memory_bytes=*/16ULL * 1024 * 1024,
      [raw, worker_opts](std::function<void()> loop_body) {
        INIT_PHOTON();
        auto store = create_worker_store(raw, worker_opts);
        raw->meta_wb_worker_store = store.get();
        DEFER({ raw->meta_wb_worker_store = nullptr; });
        loop_body();
      });
  // P17 (P0-3): Wire full-fidelity metadata flush (times, mode, owner, xattrs,
  // dir markers) into MetadataWritebackCache.
  meta_writeback->set_full_flush_fn(
      [raw](const std::string &path, const FullMetaDelta &delta) -> int {
        auto *st = raw->meta_wb_worker_store;
        if (!st) return -EIO;
        OssFileSystem::ScopedBackgroundIo bg_scope;
        return st->flush_full_meta_sync(path, delta);
      });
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
  // M7: Cancel any remaining in-flight async uploads after the unmount flush
  // deadline so joining workers never blocks unmount indefinitely.
  if (journal) {
    journal->cancel_in_flight_under_prefix("/");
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
  if (tiered_cache) tiered_cache->clear();
  create_baseline.clear();
  single_link_evidence.clear();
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
    // Live hot-reload of tiered_cache_chain & p2p_root_addrs from config_file_path.
    if (tiered_cache && !config_file_path.empty()) {
      CloudDriveConfig fresh_cfg;
      std::string err;
      if (load_cloud_drive_config(config_file_path, &fresh_cfg, &err) == 0) {
        std::string cerr;
        if (tiered_cache->apply_runtime_chain_spec(
                fresh_cfg.tiered_cache_chain, &cerr) == 0) {
          LOG_INFO("SIGHUP hot-reloaded tiered_cache_chain=`",
                   fresh_cfg.tiered_cache_chain);
        }
        auto fresh_roots =
            tiered_cache::parse_addr_list(fresh_cfg.p2p_root_addrs);
        if (!fresh_roots.empty()) {
          (void)tiered_cache->update_p2p_roots(fresh_roots);
          LOG_INFO("SIGHUP hot-reloaded p2p_root_addrs=`",
                   fresh_cfg.p2p_root_addrs);
        }
      }
    }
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


std::shared_ptr<CloudDriveShared> make_cloud_drive_shared(
    const CloudDriveConfig &config, const std::string &config_path,
    const std::string &base_temp_dir) {
  register_rdma_http_transport_factories();
  auto shared = std::make_shared<CloudDriveShared>();
  shared->config = config;
  shared->config_file_path = config_path;
  shared->effective_cpu_info = probe_effective_cpus_cached();
  shared->auto_budget = AutoResourceBudget::from_effective_cpus(
      shared->effective_cpu_info.effective_cpus, false);
  if (shared->config.auto_resource_budget) {
    if (shared->config.http_max_host_connections == 0) {
      shared->config.http_max_host_connections =
          shared->auto_budget.http_max_host_connections;
    }
    shared->config.upload_concurrency = std::max<uint64_t>(
        shared->config.upload_concurrency,
        shared->auto_budget.upload_concurrency);
    shared->config.parallel_download_concurrency = std::max<uint64_t>(
        shared->config.parallel_download_concurrency,
        shared->auto_budget.parallel_download_concurrency);
    LOG_INFO(
        "cloud drive auto_resource_budget enabled (effective_cpus=`, source=`, "
        "host_conns=`, upload_conc=`, dl_conc=`)",
        shared->effective_cpu_info.effective_cpus,
        shared->effective_cpu_info.source,
        shared->config.http_max_host_connections,
        shared->config.upload_concurrency,
        shared->config.parallel_download_concurrency);
  }
  shared->tokens = std::make_shared<OAuthTokenManager>(shared->config, config_path);
  shared->id_cache = std::make_shared<IdPathCache>(
      config.dir_cache_ttl_sec * 1000000ULL,
      config.file_cache_ttl_sec * 1000000ULL, 1 << 20, config.offline_fallback,
      config.case_insensitive, config.negative_cache_ttl_sec * 1000000ULL,
      config.vfs_block_norm_dupes, config.meta_cache_max_bytes);
  shared->id_cache->set_new_dir_complete_ttl_sec(
      config.new_dir_complete_cache_ttl_sec);
  {
    // P5-3: Register range-validated live-tunable config flags (`cd-flags`).
    CloudDriveShared *raw_cfg = shared.get();
    auto &reg = LiveConfigRegistry::global();
    reg.register_int(
        "upload_concurrency", 1, 64,
        [raw_cfg]() {
          return static_cast<int64_t>(raw_cfg->config.upload_concurrency);
        },
        [raw_cfg](int64_t v) {
          raw_cfg->config.upload_concurrency = static_cast<uint64_t>(v);
        });
    reg.register_int(
        "async_meta_writeback", 0, 1,
        [raw_cfg]() { return raw_cfg->config.async_meta_writeback ? 1 : 0; },
        [raw_cfg](int64_t v) {
          raw_cfg->config.async_meta_writeback = (v != 0);
        });
    reg.register_int(
        "s3_complete_dir_cache", 0, 1,
        [raw_cfg]() { return raw_cfg->config.s3_complete_dir_cache ? 1 : 0; },
        [raw_cfg](int64_t v) {
          raw_cfg->config.s3_complete_dir_cache = (v != 0);
        });
    reg.register_int(
        "slow_op_threshold_ms", 0, 300000,
        [raw_cfg]() {
          return static_cast<int64_t>(raw_cfg->config.slow_op_threshold_ms);
        },
        [raw_cfg](int64_t v) {
          raw_cfg->config.slow_op_threshold_ms = static_cast<uint64_t>(v);
        });
  }
  if (!config.persist_node_state_path.empty()) {
    auto pt = std::make_unique<MmapPersistSlotTable>();
    if (pt->open_or_create(config.persist_node_state_path) == 0) {
      for (const auto &rec : pt->recovered_records()) {
        DriveItem it;
        it.id = rec.path;
        it.is_dir = rec.is_dir;
        it.size = rec.size;
        it.mtime.tv_sec = static_cast<time_t>(rec.mtime_sec);
        it.mtime.tv_nsec = static_cast<long>(rec.mtime_nsec);
        it.version = rec.etag;
        it.etag = rec.etag.empty() ? std::string{} : ("\"" + rec.etag + "\"");
        size_t sl = rec.path.rfind('/');
        it.name = (sl == std::string::npos) ? rec.path : rec.path.substr(sl + 1);
        shared->id_cache->put(rec.path, it, /*bump_dir_gen=*/false);
      }
      shared->persist_table = std::move(pt);
    } else {
      LOG_WARN("persist_slot_table failed to open `",
               config.persist_node_state_path);
    }
    // P9-3: Open growable fixed-VA MmapFlatTable + CrashSafeOpLog WAL alongside
    // persist_node_state_path and recover any uncommitted multi-op mutations.
    auto ftbl = std::make_unique<MmapFlatTable>();
    if (ftbl->open_or_create(config.persist_node_state_path + ".flat", 256) ==
        0) {
      shared->flat_table = std::move(ftbl);
    }
    auto wal = std::make_unique<CrashSafeOpLog>();
    if (wal->open(config.persist_node_state_path + ".oplog") == 0) {
      shared->recovered_uncommitted_ops = wal->recover_uncommitted();
      if (!shared->recovered_uncommitted_ops.empty()) {
        LOG_WARN("CrashSafeOpLog recovered ` uncommitted op(s) from `",
                 shared->recovered_uncommitted_ops.size(),
                 config.persist_node_state_path + ".oplog");
        (void)wal->compact();
      }
      shared->op_log = std::move(wal);
    }
  }
  // OneDrive pre-authenticated downloadUrl tokens remain valid for ~60 minutes
  // (with automatic 401/403 invalidation & retry in OneDriveApi::download); use
  // a 30-minute TTL to avoid recurring ~1s 302 redirects during long video
  // playback/seeking while keeping the conservative 5-minute TTL for others.
  const uint64_t dlink_ttl_us =
      (config.provider == Provider::kOneDrive)
          ? (30ULL * 60 * 1000 * 1000)
          : (5ULL * 60 * 1000 * 1000);
  shared->download_urls = std::make_shared<DownloadUrlCache>(dlink_ttl_us);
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
      // P76 (G71-P1-28): Wire EnvelopeCryptManager per-file encryption state
      // fence whenever client-side encryption is enabled.
      auto env_mgr = std::make_shared<EnvelopeCryptManager>(
          config.crypt_envelope_cleanup_only);
      std::string root_key_id =
          "crypt-v" + std::to_string(shared->crypt->format_version()) + ":" +
          config.crypt_filename_encryption;
      (void)env_mgr->init_root_xattr_atomic(std::move(root_key_id));
      shared->envelope_crypt = std::move(env_mgr);
      LOG_INFO("cloud drive transparent client-side encryption enabled (format=v`, filenames=`, cleanup_only=`)",
               shared->crypt->format_version(),
               config.crypt_filename_encryption,
               config.crypt_envelope_cleanup_only ? 1 : 0);
    }
  } else if (config.crypt_envelope_cleanup_only) {
    // Cleanup-only recovery mode when master/KMS key is absent.
    shared->envelope_crypt = std::make_shared<EnvelopeCryptManager>(true);
  }
  // P76 (G71-P1-28): Wire AccessPointAuth policy when any access-point option
  // is configured (CIDR allowlist, root_squash, all_squash, or readonly).
  {
    const bool has_ap_policy = !config.access_point_allowed_cidrs.empty() ||
                               config.access_point_root_squash ||
                               config.access_point_all_squash ||
                               config.access_point_readonly;
    auto ap = std::make_shared<AccessPointAuth>();
    if (has_ap_policy) {
      AccessPointAuth::Policy pol;
      pol.allowed_cidrs =
          parse_ignore_patterns(config.access_point_allowed_cidrs);
      pol.root_squash = config.access_point_root_squash;
      pol.all_squash = config.access_point_all_squash;
      pol.anon_uid = config.access_point_anon_uid;
      pol.anon_gid = config.access_point_anon_gid;
      pol.readonly = config.access_point_readonly;
      ap->reload_policy(std::move(pol));
    }
    shared->access_point_auth = std::move(ap);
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
  // P49 (P0-A18, TosFuse prefetch.cc:872): Never persist decrypted SSE-C
  // plaintext onto unencrypted local disk cache.
  const bool ssec_active =
      (config.provider == Provider::kS3 && config.s3_sse_mode == "sse-c");
  if (config.read_cache && ssec_active) {
    LOG_INFO("cloud drive local read cache bypassed: SSE-C encryption is active");
  }
  if (config.read_cache && !ssec_active) {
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
        if (config.prefetch_otmpfile_spill) {
          rc->enable_otmpfile_spill();
          // P29 (P0-18): Spill callbacks are registered strictly per-mount in
          // CloudDriveStore::set_prefetch_mount_id() instead of overwriting the
          // process-wide default callback slot!
        }
        // P9-4: Register read_cache CLEAN eviction hook with SharedStagingQuota
        // via weak_ptr so destruction never leaks or creates cycles.
        std::weak_ptr<SparseReadCache> weak_rc = rc;
        static std::atomic<uint64_t> qid_seq{1};
        std::string qid =
            "cd-" + std::to_string(::getpid()) + "-" +
            std::to_string(qid_seq.fetch_add(1, std::memory_order_relaxed));
        if (MountInstanceManager::global().shared_quota().join(
                qid, [weak_rc](SharedStagingQuota::EvictPhase phase,
                               uint64_t target_bytes) -> uint64_t {
                  if (phase != SharedStagingQuota::EvictPhase::kClean) return 0;
                  auto locked = weak_rc.lock();
                  return locked ? locked->evict_bytes_for_quota(target_bytes) : 0;
                })) {
          shared->quota_mount_id = std::move(qid);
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
    if (!config.api_base_url.empty()) {
      shared->meta_cache_scope += "|api:" + config.api_base_url;
    }
    if (!config.region.empty()) {
      shared->meta_cache_scope += "|reg:" + config.region;
    }
    if (!config.team_drive_id.empty()) {
      shared->meta_cache_scope += "|td:" + config.team_drive_id;
    }
    if (!config.site_id.empty()) {
      shared->meta_cache_scope += "|site:" + config.site_id;
    }
    if (!config.user_id.empty()) {
      shared->meta_cache_scope += "|user:" + config.user_id;
    }
    if (config.provider == Provider::kBaidu && config.user_id.empty() &&
        !config.cookie_bduss.empty()) {
      std::string bduss_mat = "ossfs2-meta-bduss|" + config.cookie_bduss;
      unsigned char bdig[EVP_MAX_MD_SIZE];
      unsigned int blen = 0;
      if (EVP_Digest(bduss_mat.data(), bduss_mat.size(), bdig, &blen,
                     EVP_sha256(), nullptr) == 1 &&
          blen >= 6) {
        static constexpr char kHex[] = "0123456789abcdef";
        char bfp[12];
        for (size_t i = 0; i < 6; ++i) {
          bfp[2 * i] = kHex[bdig[i] >> 4];
          bfp[2 * i + 1] = kHex[bdig[i] & 0x0f];
        }
        shared->meta_cache_scope += "|bduss:" + std::string(bfp, 12);
      }
      OPENSSL_cleanse(&bduss_mat[0], bduss_mat.size());
    }
    if (config.provider == Provider::kS3) {
      shared->meta_cache_scope += "|s3ep:" + config.s3_endpoint +
                                  "|bkt:" + config.s3_bucket +
                                  "|pfx:" + config.s3_prefix;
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
    // Share a single thread_local store per ShmRingServer session worker
    // thread (reusing Photon vCPU & HTTP pool across misses, reset cleanly
    // before photon::fini()) (H19).
    auto run_shm_store_op =
        [raw](const std::function<int(CloudDriveStore *)> *op,
              bool cleanup_only) -> int {
      thread_local CloudDriveShared *tls_owner = nullptr;
      thread_local std::unique_ptr<CloudDriveStore> tls_store;
      if (cleanup_only) {
        if (tls_owner == raw) {
          tls_store.reset();
          tls_owner = nullptr;
        }
        return 0;
      }
      if (!op || !*op) return -EINVAL;
      if (tls_owner != raw || !tls_store) {
        tls_store.reset();
        tls_owner = raw;
        std::function<std::unique_ptr<CloudDriveStore>()> factory;
        {
          std::lock_guard<std::mutex> lk(raw->admin_rpc_mu);
          factory = raw->admin_store_factory;
        }
        if (factory) {
          tls_store = factory();
        } else {
          ObjStoreOptions wopts;
          bool have_opts = false;
          {
            std::lock_guard<std::mutex> lk(raw->async_mu);
            if (raw->has_async_worker_opts) {
              wopts = raw->async_worker_opts;
              have_opts = true;
            }
          }
          if (have_opts) {
            tls_store = create_worker_store(raw, wopts);
          }
        }
      }
      if (!tls_store) return -ENOTSUP;
      return (*op)(tls_store.get());
    };
    auto read_cb = [raw, run_shm_store_op](std::string_view req_path,
                                           uint64_t offset, void *dst,
                                           size_t len) -> ssize_t {
      if (len == 0) return 0;
      std::string norm = normalize_path(req_path);
      if (raw->is_ignored_path(norm)) return -ENOENT;
      // Fast path 1: serve hot blocks directly from Unified TieredCache
      // (L1 SHM Mem -> L2 Local SSD) into the USRBIO memfd arena.
      if (raw->tiered_cache && raw->id_cache) {
        DriveItem item;
        if (raw->id_cache->get(norm, &item) && !item.is_dir &&
            !item.version.empty() && item.export_mime.empty()) {
          if (offset >= item.size) return 0;
          size_t clamped = std::min<uint64_t>(len, item.size - offset);
          tiered_cache::TierReadContext tctx;
          tctx.bypass_p2p = true;
          tctx.bypass_root = true;
          ssize_t thit = raw->tiered_cache->read_range(
              raw->tiered_cache_scope, norm, item.version, item.size, offset,
              dst, clamped, &tctx, nullptr);
          if (thit >= 0) return thit;
        }
      }
      // Fast path 2: zero-copy read directly from SparseReadCache into memfd arena.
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
      // Fallback: serve through session-reused CloudDriveStore.
      ssize_t out_n = -EIO;
      std::function<int(CloudDriveStore *)> op = [&](CloudDriveStore *st) -> int {
        struct iovec iov {
          dst, len
        };
        out_n = st->get_object_range(norm, &iov, 1, static_cast<off_t>(offset));
        return out_n < 0 ? static_cast<int>(out_n) : 0;
      };
      int rr = run_shm_store_op(&op, false);
      return rr < 0 ? static_cast<ssize_t>(rr) : out_n;
    };
    auto stat_cb = [raw, run_shm_store_op](std::string_view req_path) -> int64_t {
      std::string norm = normalize_path(req_path);
      if (raw->is_ignored_path(norm)) return -ENOENT;
      if (raw->id_cache) {
        DriveItem item;
        if (raw->id_cache->get(norm, &item)) {
          return item.is_dir ? -EISDIR : static_cast<int64_t>(item.size);
        }
      }
      struct stat st {};
      std::function<int(CloudDriveStore *)> op = [&](CloudDriveStore *store) {
        return store->stat(norm, &st, nullptr);
      };
      int rr = run_shm_store_op(&op, false);
      if (rr < 0) return rr;
      return S_ISDIR(st.st_mode) ? -EISDIR : static_cast<int64_t>(st.st_size);
    };
    auto ring = std::make_unique<ShmRingServer>(
        config.shm_ring_socket_path, std::move(read_cb), std::move(stat_cb),
        static_cast<size_t>(config.shm_ring_arena_bytes));
    ring->set_session_cleanup([run_shm_store_op]() {
      (void)run_shm_store_op(nullptr, true);
    });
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
        config.peer_cache_timeout_ms, config.peer_cache_secret,
        config.peer_cache_bypass_slow_ms, config.peer_cache_rdma_dev,
        config.peer_cache_rdma_mr_mb, config.peer_cache_rdma_qps,
        config.peer_cache_rdma_tos);
    if (pc->start() == 0) {
      shared->peer_cache = std::move(pc);
    } else {
      LOG_WARN("cloud drive LAN peer cache failed to start on `",
               config.peer_cache_listen_addr);
    }
  }
  // Unified Composable Multi-Tier File Cache Pipeline:
  //   Local FS (independently toggleable SHM mem & SSD/file)
  //   -> P2P FS (Agent) -> Root FS (Root mem & ssd/file) -> Remote FS.
  // Supports arbitrary topologies via `config.tiered_cache_chain`, e.g.
  //   "local(mem,ssd)->p2p->root->remote", "local(mem,ssd)->remote",
  //   "local(ssd)->remote", "local->root->remote", "p2p->root->remote".
  const auto ssd_eng_kind =
      tiered_cache::engine::parse_disk_cache_engine_kind(
          config.ssd_cache_engine);
  const auto ssd_io_kind =
      tiered_cache::storage::parse_storage_io_engine_kind(
          config.ssd_io_engine);
  const bool use_custom_ssd_engine =
      (ssd_eng_kind == tiered_cache::engine::DiskCacheEngineKind::kChunkBlock) ||
      (ssd_io_kind !=
       tiered_cache::storage::StorageIoEngineKind::kPosixBuffered) ||
      !config.ssd_device_path.empty();
  const bool explicit_chain =
      (!config.tiered_cache_chain.empty() &&
       config.tiered_cache_chain != "auto");
  const bool want_tiered =
      config.tiered_cache_enabled || explicit_chain ||
      config.shm_cache_enabled || config.p2p_enabled ||
      config.root_fs_enabled || !config.p2p_root_addrs.empty() ||
      !config.p2p_listen_addr.empty() || use_custom_ssd_engine;
  if (want_tiered) {
    shared->tiered_cache_scope =
        std::string(provider_name(config.provider)) + ":" +
        derive_read_cache_account_scope(config);
    const uint64_t tc_bs =
        shared->read_cache ? shared->read_cache->block_size()
                           : config.tiered_cache_block_size;
    auto root_addrs = tiered_cache::parse_addr_list(config.p2p_root_addrs);

    tiered_cache::ChainBuildOptions copts;
    copts.chain_spec = config.tiered_cache_chain;
    copts.block_size = tc_bs;
    copts.enable_singleflight = true;
    copts.promote_on_hit = true;
    copts.demote_mem_to_ssd_on_evict = config.shm_cache_demote_to_ssd;
    copts.async_ssd_writeback = config.ssd_async_writeback;
    copts.parallel_fetch_concurrency = config.tiered_cache_parallel_fetch;
    copts.prefetch_blocks_ahead = config.tiered_cache_prefetch_ahead;
    copts.adaptive_batch_prefetch = config.tiered_cache_adaptive_batch_prefetch;

    const bool ssd_avail =
        !ssec_active &&
        (shared->read_cache != nullptr ||
         (use_custom_ssd_engine &&
          (!config.ssd_device_path.empty() || !config.read_cache_dir.empty() ||
           ssd_io_kind ==
               tiered_cache::storage::StorageIoEngineKind::kMemory)));
    copts.enable_local_mem =
        config.shm_cache_enabled ||
        (config.tiered_cache_enabled && !ssd_avail && !config.p2p_enabled &&
         !config.root_fs_enabled && root_addrs.empty() && !explicit_chain);
    copts.enable_local_ssd = ssd_avail;

    copts.mem_opts.backend =
        (config.shm_cache_backend == "dram")
            ? tiered_cache::ShmFileCache::BackendKind::kDramAnon
            : tiered_cache::ShmFileCache::BackendKind::kPosixShm;
    copts.mem_opts.evict_policy =
        (config.shm_cache_evict_policy == "lru")
            ? tiered_cache::ShmFileCache::EvictPolicy::kLRU
        : (config.shm_cache_evict_policy == "fifo")
            ? tiered_cache::ShmFileCache::EvictPolicy::kFIFO
            : tiered_cache::ShmFileCache::EvictPolicy::k2Q;
    copts.mem_opts.shm_dir = config.shm_cache_dir;
    copts.mem_opts.instance_name =
        config.shm_cache_name.empty()
            ? ("cd_" + derive_read_cache_account_scope(config))
            : config.shm_cache_name;
    copts.mem_opts.max_bytes = config.shm_cache_max_bytes;
    copts.mem_opts.segment_bytes = config.shm_cache_segment_bytes;
    copts.mem_opts.slab_bytes = config.shm_cache_slab_bytes;
    copts.mem_opts.block_size = tc_bs;
    copts.mem_opts.num_shards = config.shm_cache_shards;
    copts.mem_opts.reattach_if_exists = config.shm_cache_reattach;
    copts.mem_opts.read_only_attach = config.shm_cache_read_only;
    copts.mem_opts.reattach_wait_timeout_ms = config.shm_cache_reattach_wait_ms;
    copts.mem_opts.enable_crc32c = config.shm_cache_crc32c;
    copts.mem_opts.enable_hugepages = config.shm_cache_hugepages;
    copts.mem_opts.enable_mlock = config.shm_cache_mlock;
    copts.mem_opts.async_mlock = config.shm_cache_async_mlock;
    copts.mem_opts.async_page_scanner = config.shm_cache_async_page_scanner;
    copts.mem_opts.default_ttl_sec = config.shm_cache_ttl_sec;
    copts.mem_opts.default_idle_ttl_sec = config.shm_cache_idle_ttl_sec;
    copts.mem_opts.default_scope_quota_bytes =
        config.shm_cache_scope_quota_bytes;
    copts.mem_opts.min_free_shm_bytes = config.shm_cache_min_free_bytes;
    copts.mem_opts.enable_cgroup_auto_shrink = config.shm_cgroup_auto_shrink;
    copts.mem_opts.cgroup_high_watermark_pct =
        config.shm_cgroup_high_watermark_pct;

    if (ssd_avail) {
      const auto adm = tiered_cache::engine::parse_admission_policy_kind(
          config.ssd_admission_policy);
      if (use_custom_ssd_engine) {
        copts.ssd_opts.dir = !config.read_cache_dir.empty()
                                 ? config.read_cache_dir
                                 : (shared->read_cache
                                        ? shared->read_cache->dir()
                                        : std::string{});
        copts.ssd_opts.max_bytes = config.read_cache_max_bytes;
        copts.ssd_opts.block_size = tc_bs;
        copts.ssd_opts.verify_crc32c = config.ssd_cache_crc32c;
        copts.ssd_opts.cache_engine =
            tiered_cache::engine::DiskCacheEngineKind::kChunkBlock;
        copts.ssd_opts.io_engine = ssd_io_kind;
        copts.ssd_opts.device_path = config.ssd_device_path;
        copts.ssd_opts.io_depth = config.ssd_io_depth;
        copts.ssd_opts.io_queues = config.ssd_io_queues;
        copts.ssd_opts.io_uring_sqpoll = config.ssd_io_uring_sqpoll;
        copts.ssd_opts.io_uring_iopoll = config.ssd_io_uring_iopoll;
        copts.ssd_opts.spdk_poll_mode =
            tiered_cache::storage::parse_spdk_poll_mode(
                config.ssd_spdk_poll_mode);
        copts.ssd_opts.spdk_reactor_threads = config.ssd_spdk_reactors;
        copts.ssd_opts.spdk_mem_mb = config.ssd_spdk_mem_mb;
        copts.ssd_opts.spdk_io_timeout_ms = config.ssd_spdk_io_timeout_ms;
        copts.ssd_opts.spdk_enable_wrr = config.ssd_spdk_enable_wrr;
        copts.ssd_opts.admission_policy = adm;
        copts.ssd_opts.watermark_l1_pct = config.ssd_watermark_l1_pct;
        copts.ssd_opts.watermark_l2_pct = config.ssd_watermark_l2_pct;
        copts.ssd_opts.qos_fg_read_mbps = config.ssd_qos_fg_read_mbps;
        copts.ssd_opts.qos_bg_write_mbps = config.ssd_qos_bg_write_mbps;
        copts.ssd_opts.enable_discard = config.ssd_enable_discard;
      } else {
        copts.existing_ssd = std::make_shared<tiered_cache::LocalSsdTier>(
            shared->read_cache, config.ssd_cache_crc32c, 131072, 250, adm);
      }
    }

    tiered_cache::P2pTlsOptions tls_opts;
    tls_opts.enabled = config.p2p_tls_enabled;
    tls_opts.cert_file = config.p2p_tls_cert;
    tls_opts.key_file = config.p2p_tls_key;
    tls_opts.ca_file = config.p2p_tls_ca;
    tls_opts.require_client_cert = config.p2p_tls_require_client_cert;
    tls_opts.insecure_skip_verify = config.p2p_tls_insecure_skip_verify;
    const auto wire_comp =
        tiered_cache::parse_p2p_wire_compress(config.p2p_wire_compress);

    const bool has_roots_cfg =
        !root_addrs.empty() || !config.p2p_root_discovery_dns.empty() ||
        !config.p2p_root_prefix_groups.empty() ||
        !config.p2p_root_backup_file.empty();
    copts.enable_p2p = config.p2p_enabled || !config.p2p_listen_addr.empty() ||
                       (has_roots_cfg && !config.root_fs_enabled);
    copts.p2p_opts.root_addrs = root_addrs;
    copts.p2p_opts.root_discovery_dns = config.p2p_root_discovery_dns;
    copts.p2p_opts.root_discovery_interval_sec =
        config.p2p_root_discovery_interval_sec;
    copts.p2p_opts.root_discovery_backup_file = config.p2p_root_backup_file;
    copts.p2p_opts.root_prefix_groups = config.p2p_root_prefix_groups;
    copts.p2p_opts.domain = config.p2p_domain;
    copts.p2p_opts.listen_addr = config.p2p_listen_addr;
    copts.p2p_opts.advertise_addr = config.p2p_advertise_addr;
    copts.p2p_opts.auth_secret = config.p2p_auth_secret;
    copts.p2p_opts.auth_require_hmac = config.p2p_auth_require_hmac;
    copts.p2p_opts.tls = tls_opts;
    copts.p2p_opts.wire_compress = wire_comp;
    copts.p2p_opts.timeout_ms = config.p2p_timeout_ms;
    copts.p2p_opts.peer_soft_timeout_ms = config.p2p_peer_soft_timeout_ms;
    copts.p2p_opts.peer_hedge_delay_ms = config.p2p_peer_hedge_delay_ms;
    copts.p2p_opts.peer_slow_consecutive_eject =
        config.p2p_peer_slow_consecutive_eject;
    copts.p2p_opts.root_stripe_bytes = config.p2p_root_stripe_bytes;
    copts.p2p_opts.default_ttl = config.p2p_ttl;
    copts.p2p_opts.max_redirects = config.p2p_max_redirects;
    copts.p2p_opts.blacklist_ttl_sec = config.p2p_blacklist_ttl_sec;
    copts.p2p_opts.bypass_slow_ms = config.p2p_bypass_slow_ms;
    copts.p2p_opts.max_downstream_children = config.p2p_agent_max_children;
    copts.p2p_opts.rdma_dev = config.p2p_rdma_dev;
    copts.p2p_opts.rdma_mr_mb = config.p2p_rdma_mr_mb;
    copts.p2p_opts.rdma_tos = config.p2p_rdma_tos;
    copts.p2p_opts.rdma_qps = config.p2p_rdma_qps;
    copts.p2p_opts.rdma_gid_idx = config.p2p_rdma_gid_idx;
    copts.p2p_opts.heartbeat_interval_sec = config.p2p_heartbeat_interval_sec;
    copts.p2p_opts.async_root_invalidate =
        config.p2p_async_root_invalidate && has_roots_cfg;
    copts.ssd_admit_min_hits = config.ssd_admit_min_hits;
    copts.ssd_backpressure_high_watermark_pct =
        config.ssd_backpressure_high_watermark_pct;

    copts.enable_root_fs = config.root_fs_enabled || has_roots_cfg;
    copts.root_opts.root_addrs = root_addrs;
    copts.root_opts.root_discovery_dns = config.p2p_root_discovery_dns;
    copts.root_opts.root_discovery_interval_sec =
        config.p2p_root_discovery_interval_sec;
    copts.root_opts.root_discovery_backup_file = config.p2p_root_backup_file;
    copts.root_opts.root_prefix_groups = config.p2p_root_prefix_groups;
    copts.root_opts.auth_secret = config.p2p_auth_secret;
    copts.root_opts.tls = tls_opts;
    copts.root_opts.tls.require_client_cert = false;
    copts.root_opts.wire_compress = wire_comp;
    copts.root_opts.rdma_dev = config.p2p_rdma_dev;
    copts.root_opts.rdma_mr_mb = config.p2p_rdma_mr_mb;
    copts.root_opts.rdma_tos = config.p2p_rdma_tos;
    copts.root_opts.rdma_qps = config.p2p_rdma_qps;
    copts.root_opts.rdma_gid_idx = config.p2p_rdma_gid_idx;
    copts.root_opts.root_stripe_bytes = config.p2p_root_stripe_bytes;
    copts.root_opts.timeout_ms = std::max<uint64_t>(config.p2p_timeout_ms, 1000);
    copts.root_opts.blacklist_ttl_sec = config.p2p_blacklist_ttl_sec;
    copts.root_opts.bypass_slow_ms = config.p2p_bypass_slow_ms * 2;
    copts.allow_remote_fallback = config.p2p_fallback_to_remote;

    tiered_cache::BuiltChain built;
    std::string build_err;
    if (tiered_cache::build_tiered_cache_chain(copts, &built, &build_err) ==
        0) {
      shared->local_fs = std::move(built.local_fs);
      shared->shm_cache = std::move(built.shm_cache);
      shared->ssd_tier = std::move(built.ssd_tier);
      shared->p2p_agent = std::move(built.p2p_agent);
      shared->root_client = std::move(built.root_client);
      shared->tiered_cache = std::move(built.pipeline);
      shared->tiered_cache_chain_desc = std::move(built.chain_description);
      LOG_INFO("cloud drive tiered cache chain active: `",
               shared->tiered_cache_chain_desc);
    } else {
      LOG_WARN("cloud drive tiered cache chain build failed (`): `",
               config.tiered_cache_chain, build_err);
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
            emit("ossfs2_cd_read_cache_max_bytes",
                 raw->read_cache->max_bytes());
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
            emit("ossfs2_cd_otmpfile_spill_active",
                 raw->read_cache->otmpfile_spill_active() ? 1 : 0);
            emit("ossfs2_cd_otmpfile_spill_writes_total",
                 raw->read_cache->otmpfile_spill_writes());
            emit("ossfs2_cd_otmpfile_spill_hits_total",
                 raw->read_cache->otmpfile_spill_hits());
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
            emit("ossfs2_cd_peer_cache_bypass_state",
                 static_cast<uint64_t>(raw->peer_cache->bypass_state()));
            emit("ossfs2_cd_peer_cache_bypass_skips_total",
                 raw->peer_cache->bypass_skips());
            emit("ossfs2_cd_peer_cache_bypass_transitions_total",
                 raw->peer_cache->bypass_transitions());
            emit("ossfs2_cd_peer_cache_rdma_hits_total",
                 raw->peer_cache->rdma_hits());
            emit("ossfs2_cd_peer_cache_rdma_bytes_total",
                 raw->peer_cache->rdma_bytes());
            emit("ossfs2_cd_peer_cache_rdma_fallbacks_total",
                 raw->peer_cache->rdma_fallbacks());
            emit("ossfs2_cd_peer_cache_rdma_served_requests_total",
                 raw->peer_cache->rdma_served_requests());
            emit("ossfs2_cd_peer_cache_rdma_served_bytes_total",
                 raw->peer_cache->rdma_served_bytes());
          }
          emit("ossfs2_cd_remote_overwrite_refreshes_total",
               raw->remote_overwrite_refreshes.load(std::memory_order_relaxed));
          emit("ossfs2_cd_new_dir_complete_dirs",
               raw->id_cache ? raw->id_cache->new_dir_complete_count() : 0);
          emit("ossfs2_cd_new_dir_negative_hits_total",
               raw->id_cache ? raw->id_cache->new_dir_negative_hits() : 0);
          emit("ossfs2_cd_readdir_reserve_admissions_total",
               raw->id_cache ? raw->id_cache->readdir_reserve_admissions() : 0);
          if (raw->provider_shared) {
            emit("ossfs2_cd_s3_ambiguous_complete_verified_total",
                 raw->provider_shared->s3_ambiguous_complete_verified.load(
                     std::memory_order_relaxed));
            emit("ossfs2_cd_s3_conditional_read_stale_total",
                 raw->provider_shared->s3_conditional_read_stale.load(
                     std::memory_order_relaxed));
            emit("ossfs2_cd_s3_deferred_single_puts_total",
                 raw->provider_shared->s3_deferred_single_puts.load(
                     std::memory_order_relaxed));
            emit("ossfs2_cd_s3_multipart_part_copies_total",
                 raw->provider_shared->s3_multipart_part_copies.load(
                     std::memory_order_relaxed));
            emit("ossfs2_cd_s3_rename_cap_skipped_total",
                 raw->provider_shared->s3_rename_cap.skipped_probes());
            if (raw->provider_shared->s3_creds) {
              emit("ossfs2_cd_s3_cred_version",
                   raw->provider_shared->s3_creds->current_version());
              emit("ossfs2_cd_s3_cred_reloads_ok_total",
                   raw->provider_shared->s3_creds->reloads_ok());
              emit("ossfs2_cd_s3_cred_reloads_failed_total",
                   raw->provider_shared->s3_creds->reloads_failed());
            }
          }
          if (raw->meta_writeback) {
            auto mws = raw->meta_writeback->stats();
            emit("ossfs2_cd_meta_wb_enqueued_total", mws.enqueued);
            emit("ossfs2_cd_meta_wb_coalesced_total", mws.coalesced);
            emit("ossfs2_cd_meta_wb_flushed_total", mws.flushed);
            emit("ossfs2_cd_meta_wb_pending_entries", mws.pending_entries);
          }
          {
            // P28 (P2-1): Use snapshot_interval() so Jain fairness, submit/
            // consume balance, and max_no_progress stall indicators are
            // actually computed and exported on every /metrics scrape.
            auto ps = PoolHealthMonitor::global().snapshot_interval();
            auto as = OpAmplificationRecorder::global().snapshot();
            emit("ossfs2_pool_jain_fairness_milli",
                 static_cast<uint64_t>(ps.jain_fairness * 1000.0));
            emit("ossfs2_pool_submit_jain_fairness_milli",
                 static_cast<uint64_t>(ps.submit_jain_fairness * 1000.0));
            emit("ossfs2_pool_consume_jain_fairness_milli",
                 static_cast<uint64_t>(ps.consume_jain_fairness * 1000.0));
            emit("ossfs2_pool_max_no_progress_ms", ps.max_no_progress_ms);
            emit("ossfs2_pool_max_pending_no_progress_us",
                 ps.max_pending_no_progress_us);
            emit("ossfs2_pool_stalled_lanes", ps.stalled_lanes);
            emit("ossfs2_cd_amp_list_calls_total", as.list_calls);
            emit("ossfs2_cd_amp_list_entries_total", as.list_entries);
            emit("ossfs2_cd_amp_rename_calls_total", as.rename_calls);
            emit("ossfs2_cd_hardlinks_created_total",
                 raw->hardlinks.total_links_created());
            emit("ossfs2_cd_hardlinks_restored_total",
                 raw->hardlinks.restored_groups());
            emit("ossfs2_cd_hardlink_peer_syncs_total",
                 raw->hardlinks.peer_syncs());
            auto ipu = IdlePreuploadScheduler::global().snapshot();
            emit("ossfs2_cd_idle_preupload_completed_total", ipu.completed);
            emit("ossfs2_cd_idle_preupload_stale_discards_total",
                 ipu.stale_discards);
            emit("ossfs2_cd_idle_preupload_paused_by_fg_total",
                 ipu.paused_by_foreground);
            auto &rdl = ReadDirSessionLimiter::global();
            emit("ossfs2_cd_readdir_sessions_active", rdl.active_sessions());
            emit("ossfs2_cd_readdir_sessions_degraded_total",
                 rdl.degraded_total());
            auto ft = get_fuse_telemetry_snapshot();
            if (ft.valid) {
              emit("ossfs2_fuse_xattr_empty_fastpath_hits_total",
                   ft.xattr_empty_fastpath_hits);
            }
            emit("ossfs2_active_mounts",
                 MountInstanceManager::global().active_mount_count());
            auto kprobe = KernelFuseTracer::probe_kernel();
            emit("ossfs2_kernel_tracefs_available",
                 kprobe.tracefs_available ? 1 : 0);
            emit("ossfs2_kernel_fuse_connections",
                 kprobe.active_fuse_connections);
            emit("ossfs2_kernel_fuse_waiting_reqs",
                 kprobe.total_kernel_waiting_reqs);
            auto rstats = get_rdma_transport_global_stats();
            emit("ossfs2_rdma_requests_total", rstats.requests_total);
            emit("ossfs2_rdma_tcp_fallback_total", rstats.tcp_fallback_total);
            emit("ossfs2_rdma_mr_pool_bytes", rstats.mr_pool_bytes);
            emit("ossfs2_virtiofs_requests_total",
                 virtiofs::global_virtiofs_requests_total().load(
                     std::memory_order_relaxed));
          }
          emit("ossfs2_cd_effective_cpus_milli",
               static_cast<uint64_t>(raw->effective_cpu_info.effective_cpus *
                                     1000.0));
          emit("ossfs2_fuse_inflight_ops",
               InflightOpTracker::global().active_count());
          emit("ossfs2_fuse_request_hangs_total",
               InflightOpTracker::global().total_hang_alerts());
          emit("ossfs2_cd_disk_probe_abnormal_total",
               DiskQuotaProbeService::global().abnormal_count());
          {
            auto hsnap = raw->op_latency_hist.snapshot();
            emit("ossfs2_cd_op_latency_p50_us", hsnap.p50_us());
            emit("ossfs2_cd_op_latency_p99_us", hsnap.p99_us());
          }
          emit("ossfs2_fuse_access_log_active",
               FuseAccessLog::global().is_active() ? 1 : 0);
          emit("ossfs2_fuse_access_log_records_total",
               FuseAccessLog::global().total_recorded());
          {
            auto &qos = MountpointQosController::global();
            emit("ossfs2_qos_enabled", qos.any_enabled() ? 1 : 0);
            emit("ossfs2_qos_throttled_ops_total", qos.throttled_ops());
            emit("ossfs2_qos_throttle_wait_ms_total",
                 qos.throttle_wait_us() / 1000ULL);
            emit("ossfs2_qos_oversized_bypasses_total",
                 qos.oversized_bypasses());
          }
          if (raw->persist_table && raw->persist_table->is_open()) {
            emit("ossfs2_cd_persist_table_active_slots",
                 raw->persist_table->active_slot_count());
            emit("ossfs2_cd_persist_table_recovered_slots",
                 raw->persist_table->recovered_slot_count());
            emit("ossfs2_cd_persist_table_nodeid_watermark",
                 raw->persist_table->nodeid_watermark());
          }
          if (raw->flat_table && raw->flat_table->is_open()) {
            emit("ossfs2_cd_flat_table_active_slots",
                 raw->flat_table->active_slots());
            emit("ossfs2_cd_flat_table_capacity",
                 raw->flat_table->slot_capacity());
            emit("ossfs2_cd_flat_table_grows_total",
                 raw->flat_table->grow_count());
          }
          if (raw->op_log) {
            emit("ossfs2_cd_oplog_uncommitted_recovered",
                 raw->recovered_uncommitted_ops.size());
            emit("ossfs2_cd_oplog_committed_total",
                 raw->oplog_committed_total.load(std::memory_order_relaxed));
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
            emit("ossfs2_cd_journal_pending_bytes", st.pending_bytes);
            emit("ossfs2_cd_journal_staged_bytes", st.staged_bytes);
            emit("ossfs2_cd_journal_uploading_bytes", st.uploading_bytes);
            emit("ossfs2_cd_journal_confirmed_uploads_total",
                 st.confirmed_count);
            emit("ossfs2_cd_journal_confirmed_bytes_total", st.confirmed_bytes);
            emit("ossfs2_cd_journal_retries_total", st.retry_count);
            emit("ossfs2_cd_journal_conflicts", st.conflict_count);
            emit("ossfs2_cd_journal_failed", st.failed_count);
          }
          {
            bool has_tok = false;
            {
              std::lock_guard<std::mutex> lk(raw->change_mu);
              has_tok = !raw->change_token.empty();
            }
            emit("ossfs2_cd_has_change_token", has_tok ? 1 : 0);
          }
          if (raw->tokens) {
            const auto tst = raw->tokens->token_status();
            const time_t now_ts = std::time(nullptr);
            const uint64_t rem_sec =
                (tst.has_expiry && tst.expires_at > now_ts)
                    ? static_cast<uint64_t>(tst.expires_at - now_ts)
                    : 0;
            const uint64_t err_abs =
                (tst.last_error < 0) ? static_cast<uint64_t>(-tst.last_error)
                                     : static_cast<uint64_t>(tst.last_error);
            emit("ossfs2_cd_oauth_token_has_expiry", tst.has_expiry ? 1 : 0);
            emit("ossfs2_cd_oauth_token_expires_in_seconds", rem_sec);
            emit("ossfs2_cd_oauth_last_error", err_abs);
          }
          emit("ossfs2_cd_active_fg_downloads",
               raw->active_fg_downloads.load(std::memory_order_relaxed));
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
            emit("ossfs2_fuse_uring_negotiated", ft.uring_negotiated ? 1 : 0);
            emit("ossfs2_fuse_uring_ops_total", ft.uring_ops);
            emit("ossfs2_fuse_dev_fuse_ops_total", ft.dev_fuse_ops);
            emit("ossfs2_fuse_uring_async_offloaded_total",
                 ft.uring_async_offloaded);
            emit("ossfs2_fuse_uring_async_inline_fallbacks_total",
                 ft.uring_async_inline_fallbacks);
            emit("ossfs2_fuse_pt_attach_hits_total", ft.pt_attach_hits);
            emit("ossfs2_fuse_pt_pool_reuses_total", ft.pt_pool_reuses);
            emit("ossfs2_fuse_pt_pool_evictions_total", ft.pt_pool_evictions);
            emit("ossfs2_fuse_pt_active_handles", ft.pt_active_handles);
            emit("ossfs2_fuse_pt_active_backing_ids", ft.pt_active_backing_ids);
            emit("ossfs2_fuse_pt_pooled_backing_ids", ft.pt_pooled_backing_ids);
            emit("ossfs2_fuse_pt_peak_backing_ids",
                 ft.pt_peak_active_backing_ids);
            emit("ossfs2_fuse_pt_peak_handles", ft.pt_peak_active_handles);
            emit("ossfs2_fuse_pt_fdstore_reuses_total", ft.pt_fdstore_reuses);
            emit("ossfs2_fuse_pt_conflict_ebusy_total", ft.pt_conflict_ebusy);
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
            emit("ossfs2_fuse_notify_store_failed_ops_total",
                 ft.notify_store_failed_ops);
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
          if (raw->tiered_cache) {
            raw->tiered_cache->append_prometheus_metrics(out);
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
  } else if (shared->config.provider == Provider::kS3) {
    api = new_s3_api(shared->config, shared->tokens, std::move(transport),
                     shared->provider_shared);
  } else {
    api = new_onedrive_api(shared->config, shared->tokens,
                           std::move(transport), shared->download_urls,
                           shared->provider_shared);
  }
  if (shared->crypt && shared->crypt->valid()) {
    api = new_crypt_cloud_drive_api(std::move(api), shared->crypt,
                                    shared->envelope_crypt);
  }
  return new CloudDriveStore(shared, std::move(api), opts);
}

}  // namespace clouddrive
}  // namespace OssFileSystem

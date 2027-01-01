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
#include <condition_variable>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "cd_admin.h"
#include "cd_api.h"
#include "cd_crypt.h"
#include "cd_hardlink.h"
#include "cd_id_cache.h"
#include "cd_journal.h"
#include "cd_meta_writeback.h"
#include "cd_oauth.h"
#include "cd_peer_cache.h"
#include "cd_read_cache.h"
#include "cd_shm_ring.h"
#include "cd_socketio.h"
#include "common/access_log.h"
#include "common/cgroup_mem.h"
#include "common/cpu_budget.h"
#include "common/disk_probe.h"
#include "common/mountpoint_qos.h"
#include "common/op_hang_monitor.h"
#include "common/mmap_flat_table.h"
#include "common/persist_slot_table.h"
#include "common/s3_zero_head.h"
#include "common/sharded_histogram.h"
#include "fs/tiered_cache/chain_builder.h"
#include "fs/tiered_cache/local_fs_tier.h"
#include "fs/tiered_cache/local_ssd_tier.h"
#include "fs/tiered_cache/p2p_agent_tier.h"
#include "fs/tiered_cache/p2p_root_fs.h"
#include "fs/tiered_cache/shm_file_cache.h"
#include "fs/tiered_cache/tiered_cache_pipeline.h"
#include "oss/obj_store.h"

namespace OssFileSystem {
namespace clouddrive {

// Process-wide state shared across all per-vCPU CloudDriveStore instances.
class CloudDriveStore;
class SharedEndpointResolver;

struct CloudDriveShared {
  ~CloudDriveShared();

  CloudDriveConfig config;
  std::string config_file_path;
  std::shared_ptr<OAuthTokenManager> tokens;
  std::shared_ptr<IdPathCache> id_cache;
  std::shared_ptr<DownloadUrlCache> download_urls;
  std::shared_ptr<UploadJournal> journal;
  std::shared_ptr<TpsPacer> pacer;
  std::shared_ptr<HttpConcurrencyLimiter> concurrency_limiter;
  std::shared_ptr<BandwidthLimiter> bw_limiter;
  std::shared_ptr<HedgedReadCoordinator> hedged_reads;
  std::shared_ptr<AdaptiveConcurrencyController> adaptive_conc;
  std::atomic<uint64_t> last_mem_trim_us{0};
  std::shared_ptr<SharedEndpointResolver> shared_resolver;
  std::shared_ptr<SparseReadCache> read_cache;
  std::shared_ptr<CloudProviderShared> provider_shared;
  std::shared_ptr<CloudDriveCrypt> crypt;
  // P76 (G71-P1-28): Per-file envelope encryption fence & logical AccessPoint
  // CIDR / UID-GID squash / readonly policy shared across per-vCPU stores.
  std::shared_ptr<EnvelopeCryptManager> envelope_crypt;
  std::shared_ptr<AccessPointAuth> access_point_auth;
  std::atomic<bool> fast_list_running{false};
  std::atomic<bool> offline_mode{false};
  std::atomic<bool> force_poll_requested{false};
  std::atomic<uint64_t> last_sighup_epoch{0};
  std::vector<std::string> parsed_ignore_patterns;
  std::unique_ptr<CloudDriveAdminServer> admin_server;
  std::unique_ptr<ShmRingServer> shm_ring_server;
  std::unique_ptr<PeerCacheCluster> peer_cache;
  // Unified composable file cache pipeline:
  //   Local FS (mem [SHM] & ssd/file) -> P2P FS (Agent)
  //   -> Root FS (Root mem & ssd/file) -> Remote FS (S3/OneDrive/GDrive/Baidu).
  std::shared_ptr<tiered_cache::LocalFsTier> local_fs;
  std::shared_ptr<tiered_cache::ShmFileCache> shm_cache;
  std::shared_ptr<tiered_cache::LocalSsdTier> ssd_tier;
  std::shared_ptr<tiered_cache::P2pAgentTier> p2p_agent;
  std::shared_ptr<tiered_cache::RootFsClientTier> root_client;
  std::shared_ptr<tiered_cache::TieredCachePipeline> tiered_cache;
  std::string tiered_cache_scope;
  std::string tiered_cache_chain_desc;
  std::mutex swr_mu;
  std::unordered_set<std::string> swr_refreshing;
  std::unordered_set<std::string> meta_prefetch_inflight;
  std::atomic<uint64_t> meta_prefetch_runs{0};

  // P1-1: Nearby small-range coalescer (collects concurrent small direct Range
  // GETs on the same file within range_coalesce_window_ms, sorts by offset at
  // deadline, and merges clusters separated by <= range_coalesce_gap_bytes into
  // single upstream HTTP Range GETs regardless of thread arrival order).
  struct RangeCoalesceReq {
    uint64_t offset = 0;
    uint64_t length = 0;
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    ssize_t result = 0;
    std::string data;
  };
  struct RangeCoalesceWindow {
    std::string key;
    std::chrono::steady_clock::time_point deadline;
    std::vector<std::shared_ptr<RangeCoalesceReq>> reqs;
  };
  std::mutex coalesce_mu;
  std::unordered_map<std::string, std::shared_ptr<RangeCoalesceWindow>>
      coalesce_pending;
  std::atomic<uint64_t> coalesced_reads_merged{0};
  std::atomic<uint64_t> coalesced_rpcs_saved{0};
  std::atomic<uint64_t> footer_prefetches{0};

  // P1-3: Slow-Op Breakdown logging & latency histogram buckets
  // (<10ms, <50ms, <200ms, <1000ms, <5000ms, >=5000ms).
  std::atomic<uint64_t> slow_ops_total{0};
  std::atomic<uint64_t> op_latency_buckets[6]{{0}, {0}, {0}, {0}, {0}, {0}};
  ShardedLatencyHistogram op_latency_hist;
  void record_op_timing(const char *op, std::string_view path,
                        uint64_t total_us, uint64_t meta_us,
                        uint64_t cache_us, uint64_t net_us, ssize_t res);

  // Ch 20 observability: app-served read bytes vs remote HTTP downloaded bytes
  // (read amplification) and post-download cache integrity verification stats.
  std::atomic<uint64_t> app_read_bytes{0};
  std::atomic<uint64_t> app_read_requests{0};
  std::atomic<uint64_t> active_fg_downloads{0};
  std::atomic<uint64_t> download_verify_pass{0};
  std::atomic<uint64_t> download_verify_fail{0};
  std::atomic<uint64_t> download_verify_skipped{0};
  std::atomic<uint64_t> remote_overwrite_refreshes{0};
  EffectiveCpuInfo effective_cpu_info;
  AutoResourceBudget auto_budget;
  std::unique_ptr<DiskQuotaProbeService> disk_probe;
  std::unique_ptr<MmapPersistSlotTable> persist_table;
  // P9-3: Growable fixed-VA MmapFlatTable + transactional CrashSafeOpLog WAL.
  std::unique_ptr<MmapFlatTable> flat_table;
  std::unique_ptr<CrashSafeOpLog> op_log;
  std::vector<CrashSafeOpLog::PendingOp> recovered_uncommitted_ops;
  std::atomic<uint64_t> oplog_committed_total{0};
  std::atomic<uint64_t> flat_table_reclaimed_bytes{0};
  // P9-4: SharedStagingQuota registration ID for read-cache CLEAN eviction.
  std::string quota_mount_id;
  // P29 (P0-18): Per-mount SharedPrefetchPool spill callback registration ID.
  std::atomic<uint64_t> prefetch_mount_id{0};
  // P4-4: Async coalescing metadata writeback cache for set_times/utimens.
  std::mutex meta_wb_init_mu;
  std::unique_ptr<MetadataWritebackCache> meta_writeback;
  CloudDriveStore *meta_wb_worker_store = nullptr;
  void ensure_meta_writeback_started();
  // P5-4: POSIX hardlink Anchor/Alias group registry.
  HardlinkRegistry hardlinks;

  // Explicit on-demand background data warmup job (cd-warmup, Fluid/GooseFS
  // DataLoad style) with cooperative cancellation and foreground yield.
  struct WarmupState {
    std::mutex mu;
    bool running = false;
    bool cancelled = false;
    std::string target_path;
    uint64_t max_bytes = 0;
    uint64_t files_total = 0;
    uint64_t files_done = 0;
    uint64_t files_skipped = 0;
    uint64_t files_failed = 0;
    uint64_t bytes_warmed = 0;
    uint64_t started_at_sec = 0;
    uint64_t finished_at_sec = 0;
    std::string last_error;
    CancelTokenPtr cancel;
    std::thread worker;
  } warmup;
  void stop_warmup_worker();

  // Incremental remote change polling state (single-flight across vCPUs;
  // change_mu is never held across network I/O).
  std::mutex change_mu;
  std::string change_token;
  uint64_t last_change_poll_us = 0;
  bool change_polling = false;

  // Persistent local metadata index snapshot state.
  std::string meta_cache_path;
  std::string meta_cache_scope;
  std::mutex meta_save_mu;
  uint64_t last_saved_cache_version = 0;
  std::string last_saved_change_token;

  // Cached cloud quota for statfs / df (60s TTL; never held across network I/O).
  std::mutex quota_mu;
  DriveQuota cached_quota;
  uint64_t quota_expire_at_us = 0;
  bool quota_cached_no_limit = false;

  // Leader-follower batch metadata revalidation queue (shared across vCPUs;
  // batch_reval_mu is never held across network I/O or sleep_us).
  struct BatchRevalidateSlot {
    std::string path;
    DriveItem stale;
    std::atomic<bool> done{false};
    bool needs_rewalk = false;
    RevalidateResult result;
  };
  std::mutex batch_reval_mu;
  bool batch_reval_in_flight = false;
  std::vector<std::shared_ptr<BatchRevalidateSlot>> batch_reval_queue;
  std::unordered_set<std::string> async_sibling_reval_dirs;

  void save_meta_cache_if_dirty(bool force);
  void forget_all_caches();
  void check_sighup_forget();
  bool is_ignored_path(std::string_view norm_path) const;
  std::string handle_admin_command(std::string_view cmd_line);

  // Background async-writeback worker pool (only started when
  // config.async_writeback is true and a Photon store factory is available).
  std::mutex async_mu;
  std::condition_variable async_cv;
  std::condition_variable async_done_cv;
  bool async_started = false;
  bool async_stopping = false;
  bool has_async_worker_opts = false;
  ObjStoreOptions async_worker_opts;
  std::vector<std::thread> async_workers;

  void set_async_worker_opts(const ObjStoreOptions &opts);
  void start_async_workers_if_needed();
  void notify_async_workers();
  void notify_async_done();
  void stop_async_workers(uint64_t flush_timeout_sec);

  // Optional store factory override used by live admin RPC commands
  // (cd-versions, cd-restore-version, cd-empty-trash, cd-untrash). When unset,
  // falls back to creating a short-lived worker store from async_worker_opts.
  std::mutex admin_rpc_mu;
  std::function<std::unique_ptr<class CloudDriveStore>()> admin_store_factory;
  int run_admin_store_op(const std::function<int(class CloudDriveStore *)> &fn);

  // Optional real-time Socket.IO WebSocket push client (OneDrive
  // /root/subscriptions/socketIo). Started once when use_socketio_changes=true.
  std::mutex socketio_mu;
  bool socketio_stopping = false;
  std::unique_ptr<SocketIoPushClient> socketio_client;
  std::atomic<bool> shutting_down{false};
  CancelTokenPtr shutdown_cancel = std::make_shared<CancelToken>();
  // Single-flight coordinator for full-file read-cache checksum verification (M6).
  std::mutex verify_mu;
  std::unordered_set<std::string> verify_inflight;
  void start_socketio_if_needed();
  void stop_socketio();

  // Cross-vCPU sequential read-ahead, parallel-download & sibling small-file
  // prefetch tracking (shared across all per-vCPU CloudDriveStore instances).
  std::mutex ra_mu;
  std::string ra_last_key;
  uint64_t ra_last_end = 0;
  std::unordered_set<std::string> parallel_dl_inflight;
  std::string sf_last_dir;
  std::string sf_last_name;
  uint32_t sf_streak = 0;
  std::string sf_next_trigger_name;
  std::unordered_set<std::string> sf_inflight;
  std::unordered_set<std::string> sf_discovering_dirs;
  std::unordered_set<std::string> footer_prefetched;
  std::string baidu_dlink_last_dir;
  std::string baidu_dlink_last_name;
  std::unordered_set<std::string> baidu_dlink_prefetch_dirs;
  std::atomic<uint64_t> sf_discovery_runs{0};

  // Cross-vCPU multi-page list_dir accumulator keyed by per-enumeration session
  // ID (encoded into *context) so concurrent readdir loops on the same
  // directory never overwrite each other's intermediate pages (H15).
  struct PendingSyncPage {
    std::string dir_path;
    uint64_t start_gen = 0;
    uint64_t updated_us = 0;
    bool any_incomplete = false;
    std::vector<DriveItem> items;
  };
  std::atomic<uint64_t> pending_sync_seq{1};
  std::mutex pending_sync_mu;
  std::unordered_map<uint64_t, PendingSyncPage> pending_sync_pages;

  // Pending control-plane invalidation paths (SIGHUP, cd-forget, cd-refresh)
  // drained by OssFs::run_health_check() to flush inode & FUSE kernel caches.
  std::mutex pending_inval_mu;
  std::vector<std::string> pending_inval_paths;
  bool pending_inval_all = false;
  uint64_t metrics_provider_id = 0;

  // Per-path in-flight direct read ranges for non-read_cache read_wait_ms
  // out-of-order sequential coordination (never held across network I/O).
  std::mutex inflight_read_mu;
  std::condition_variable inflight_reads_cv;
  std::unordered_map<std::string, std::vector<std::pair<uint64_t, uint64_t>>>
      inflight_reads;

  // P16-B1: Zero-HEAD Create->Open receipt baseline & single-link evidence.
  ImmediateCreateBaseline create_baseline;
  SingleLinkEvidenceCache single_link_evidence;
  // P17 (P0-3): Always-on lazy directory st_nlink tracker & Copy+Delete rename
  // ETag handoff map shared across per-vCPU CloudDriveStore instances.
  DirectoryNlinkTracker dir_nlink_tracker;
  // P18 (P1-9): 30s parent-directory metadata mutation coalescer.
  ParentDirMetaCoalescer parent_dir_coalescer;
  std::mutex rename_etag_mu;
  std::unordered_map<std::string, std::string> rename_etags;

  void record_pending_invalidation(const std::string &path);
  bool drain_pending_invalidations(std::vector<std::string> *paths);
};

// Loads config from config_path (merging proxy/timeout/user_agent overrides
// from opts when unset in config) and creates the shared state. Returns 0 on
// success or a negative errno with *error populated.
int init_cloud_drive_shared(const std::string &config_path,
                            const ObjStoreOptions &opts,
                            std::shared_ptr<CloudDriveShared> *out,
                            std::string *error);

// Creates shared state directly from an already-populated config (for tests).
std::shared_ptr<CloudDriveShared> make_cloud_drive_shared(
    const CloudDriveConfig &config, const std::string &config_path = {},
    const std::string &base_temp_dir = {});

class CloudDriveStore : public IObjStore {
 public:
  CloudDriveStore(std::shared_ptr<CloudDriveShared> shared,
                  std::unique_ptr<ICloudDriveApi> api,
                  const ObjStoreOptions &opts);
  ~CloudDriveStore() override;

  StorageBackend get_backend_type() const override {
    return StorageBackend::kCloudDrive;
  }

  size_t preferred_small_file_prefetch_streams() const override {
    // OneDrive CDN Range GETs are per-stream throttled (~1.5 MB/s) and do not
    // consume Graph API quota, so 4 parallel streams cut TTFB and multiply
    // single-file throughput. Under multi-file foreground load, dynamically
    // converge 4 -> 2 -> 1 streams/file so concurrent files don't spawn 4x4=16
    // streams and starve foreground open/stat latency. Google Drive counts
    // alt=media against per-minute API quota, so keep 2 streams. Baidu SVIP
    // CDN serves ~50+ MB/s on a single stream while dlink resolution costs
    // ~2s/call, so keep 1 stream to avoid cold-read stampedes.
    switch (api_->provider()) {
      case Provider::kOneDrive: {
        uint64_t active = 0;
        if (shared_) {
          active = shared_->active_fg_downloads.load(std::memory_order_relaxed);
          uint64_t inf = 0;
          if (shared_->adaptive_conc) {
            inf = std::max(inf, shared_->adaptive_conc->in_flight());
          }
          if (shared_->concurrency_limiter) {
            inf = std::max(inf, shared_->concurrency_limiter->in_flight_global());
          }
          if (inf >= 6) {
            active = std::max<uint64_t>(active, 3);
          } else if (inf >= 3) {
            active = std::max<uint64_t>(active, 2);
          }
        }
        if (active >= 3) return 1;
        if (active >= 2) return 2;
        return 4;
      }
      case Provider::kGoogleDrive:
        return 2;
      case Provider::kS3:
      case Provider::kBaidu:
      default:
        return 1;
    }
  }

  AdaptivePrefetchOptions adaptive_prefetch_options() const override {
    if (!shared_ || !shared_->config.adaptive_prefetch) return {};
    double scale = MemoryPressureMonitor::instance().prefetch_scale();
    if (scale <= 0.0) return {};
    size_t init_sz = static_cast<size_t>(
        static_cast<double>(shared_->config.adaptive_prefetch_initial_size) *
        scale);
    size_t max_sz = static_cast<size_t>(
        static_cast<double>(shared_->config.adaptive_prefetch_max_size) *
        scale);
    if (init_sz < 256 * 1024) init_sz = 256 * 1024;
    if (max_sz < init_sz) max_sz = init_sz;
    return {true, init_sz, max_sz};
  }

  size_t preferred_random_refill_unit() const override {
    if (!shared_) return 0;
    if (shared_->config.random_refill_unit > 0) {
      return static_cast<size_t>(std::clamp<uint64_t>(
          shared_->config.random_refill_unit, 64ULL * 1024, 1024ULL * 1024));
    }
    uint64_t bs = shared_->read_cache ? shared_->read_cache->block_size()
                                      : shared_->config.read_cache_block_size;
    if (bs == 0) bs = 256ULL * 1024;
    if (bs < 64ULL * 1024) bs = 64ULL * 1024;
    if (bs > 1024ULL * 1024) bs = 1024ULL * 1024;
    return static_cast<size_t>(bs);
  }

  void set_credentials(ObjCredentials &&creds, const CredsMeta &) override {
    if (shared_ && shared_->provider_shared &&
        shared_->provider_shared->s3_creds && !creds.accessKeyId.empty() &&
        !creds.accessKeySecret.empty()) {
      shared_->provider_shared->s3_creds->publish(
          std::move(creds.accessKeyId), std::move(creds.accessKeySecret),
          std::move(creds.securityToken));
    }
  }

  const ObjStoreOptions &get_options() const override {
    return opts_;
  }
  void set_prefetch_mount_id(uint64_t mount_id) override;
  bool is_ssec_encrypted() const override {
    return shared_ && shared_->config.provider == Provider::kS3 &&
           shared_->config.s3_sse_mode == "sse-c";
  }

  int head_object(std::string_view path, ObjHeaderMeta &meta) override;

  ssize_t get_object_range(std::string_view path, const struct iovec *iov,
                           int iovcnt, off_t offset,
                           std::string *response_etag = nullptr) override;

  ssize_t get_object_range_to_fd(
      std::string_view path, int fd, off_t fd_offset, off_t obj_offset,
      size_t count, const std::string *expected_etag = nullptr) override;

  ssize_t put_object(std::string_view path, const struct iovec *iov, int iovcnt,
                     uint64_t *expected_crc64 = nullptr, mode_t mode = 0755,
                     std::string *etag = nullptr) override;
  ssize_t put_object_excl(std::string_view path, const struct iovec *iov,
                          int iovcnt, uint64_t *expected_crc64 = nullptr,
                          mode_t mode = 0755,
                          std::string *etag = nullptr) override;

  bool supports_atomic_excl_create() const override {
    return !shared_->config.async_writeback ||
           api_->provider() == Provider::kS3;
  }

  ssize_t put_object_from_fd(std::string_view path, int fd, off_t offset,
                             size_t count, uint64_t *expected_crc64 = nullptr,
                             std::string *etag = nullptr,
                             const std::string *expected_etag = nullptr)
      override;

  int open_object(std::string_view, int, mode_t, RawObjHandle **) override {
    return -ENOTSUP;
  }

  int copy_object(std::string_view src_path, std::string_view dst_path,
                  bool set_mime = false, bool dst_exists = false) override;

  int rename_object(std::string_view src_path, std::string_view dst_path,
                    bool set_mime = false, bool dst_exists = false) override;

  int rename_dir(std::string_view src_path, std::string_view dst_path,
                 bool dst_exists = false) override;

  int delete_object(std::string_view path) override;

  int stat(std::string_view path, struct stat *buf, std::string *etag) override;

  int list_dir(std::string_view path, ObjectList &results,
               std::string *context = nullptr) override;

  int check_bucket(bool allow_auto_create = true) override;

  int recover_pending_uploads() override {
    if (!shared_->config.recover_on_mount) return 0;
    return recover_pending_uploads(nullptr);
  }
  int recover_pending_uploads(RecoveryReport *report);

  int sync_remote_changes(
      std::vector<std::string> *invalidated_paths = nullptr,
      bool force = false) override;

  int flush_background_work(bool for_unmount = false) override;

  // Processes a single already-claimed journal entry (used by startup/periodic
  // recovery and by concurrent async writeback workers).
  void process_claimed_journal_entry(const UploadJournalEntry &entry,
                                     RecoveryReport *rep);

  uint64_t recommended_health_check_interval_us() const override {
    if (!api_->supports_change_polling()) return 0;
    if (shared_->config.use_socketio_changes &&
        shared_->config.provider == Provider::kOneDrive &&
        !shared_->config.shared_with_me && shared_->config.region != "cn") {
      return 1000000ULL;
    }
    if (shared_->config.change_poll_interval_sec > 0) {
      uint64_t sec = std::max<uint64_t>(1, shared_->config.change_poll_interval_sec);
      return std::min<uint64_t>(30ULL * 1000000ULL, sec * 1000000ULL);
    }
    return 0;
  }

  std::shared_ptr<UploadJournal> journal() const {
    return shared_->journal;
  }

  std::shared_ptr<SparseReadCache> read_cache() const {
    return shared_->read_cache;
  }

  ICloudDriveApi *api() const {
    return api_.get();
  }

  // Explicitly batch-revalidates a set of expired cached paths in minimal
  // provider batch RPCs. Returns the number of refreshed entries or <0 on error.
  int revalidate_paths_batch(const std::vector<std::string> &paths);

  // Batch folder creation, mtime update, and permission warm-up using provider
  // native batch endpoints (OneDrive /$batch, Google Drive /batch/drive/v3).
  int create_folders_batch(std::string_view parent_path,
                           const std::vector<std::string> &names);
  int set_times_batch(
      const std::vector<std::pair<std::string, int64_t>> &path_mtime_ms);
  int prefetch_permissions_batch(const std::vector<std::string> &paths);

  // Creates (or returns) a public share link URL for path.
  int create_public_link(std::string_view path, std::string *url_out);
  int create_public_link(std::string_view path, const ShareLinkOptions &opts,
                         std::string *url_out,
                         std::string *permission_id_out = nullptr);
  int revoke_permission(std::string_view path, const std::string &permission_id);
  int invite_permission(std::string_view path, const ShareLinkOptions &opts,
                        std::string *permission_id_out = nullptr);

  // Lists remote file versions (e.g. OneDrive /versions) and restores a
  // previous version by ID (invalidating metadata/URL/read caches).
  int list_versions(std::string_view path,
                    std::vector<DriveFileVersion> *out);
  int restore_version(std::string_view path, const std::string &version_id);
  int delete_version(std::string_view path, const std::string &version_id);
  int update_version_keep_forever(std::string_view path,
                                  const std::string &version_id,
                                  bool keep_forever);
  int update_permission(std::string_view path, const std::string &permission_id,
                        const std::string &role,
                        const std::string &expiration_iso = {});
  int modify_labels(std::string_view path, const std::string &label_id,
                    bool remove_label = false);
  int checkout_item(std::string_view path);
  int checkin_item(std::string_view path, const std::string &comment = {});
  int search_items(const std::string &query, std::vector<DriveItem> *out);
  int rapid_upload(std::string_view path, const std::string &content_md5,
                   const std::string &slice_md5, uint64_t size,
                   DriveItem *out = nullptr);
  int cloud_dl_action(const std::string &method,
                      const std::string &source_or_task_id,
                      const std::string &save_path, std::string *result_out);
  int get_thumbnails(std::string_view path, std::string *json_out);
  int export_pdf(std::string_view path, std::string *bytes_out);
  int transfer_share(const std::string &share_id, const std::string &from_uk,
                     const std::string &randsk,
                     const std::vector<uint64_t> &fs_ids,
                     const std::string &dst_dir);
  int get_streaming_url(std::string_view path,
                        const std::string &transcode_type,
                        std::string *m3u8_out);
  int list_by_category(int category, std::vector<DriveItem> *out,
                       int limit = 100);
  int list_shared_drives(
      std::vector<std::pair<std::string, std::string>> *out);

  // Remote trash management (e.g. Google Drive emptyTrash / untrash).
  int empty_trash();

  std::string handle_tiered_cache_admin(std::string_view action,
                                        std::string_view param) override {
    if (shared_ && shared_->tiered_cache) {
      return shared_->tiered_cache->handle_admin_command(action, param);
    }
    return {};
  }
  int untrash_item(const std::string &item_id, DriveItem *out = nullptr);

  int is_dir_empty(std::string_view path, bool &is_empty) override;

  int get_symlink(std::string_view path, std::string &target) override;
  ssize_t put_symlink(std::string_view path, std::string_view target) override;
  int mknod_object(std::string_view path, mode_t mode, dev_t rdev, uid_t uid,
                   gid_t gid) override;
  int create_hardlink(std::string_view src_path, std::string_view dst_path,
                      uint32_t *nlink_out = nullptr) override;

  ssize_t append_object(std::string_view path, const struct iovec *iov,
                        int iovcnt, off_t position,
                        uint64_t *expected_crc64 = nullptr,
                        std::string *etag = nullptr) override;

  bool supports_multipart_upload_copy() const override {
    return shared_ && shared_->config.provider == Provider::kS3;
  }
  bool has_bucket_prefix() const override {
    return shared_ && shared_->config.provider == Provider::kS3 &&
           !shared_->config.s3_prefix.empty();
  }
  int init_multipart_upload(std::string_view path, void **context) override;
  ssize_t upload_part(void *context, const struct iovec *iov, int iovcnt,
                      int part_number, uint64_t *expected_crc64 = nullptr) override;
  ssize_t upload_part_from_fd(void *context, int fd, off_t offset,
                              size_t count, int part_number,
                              uint64_t *expected_crc64 = nullptr) override;
  int upload_part_copy(void *context, off_t offset, size_t count,
                       int part_number, uint64_t *crc64_out = nullptr) override;
  void set_mpu_copy_source_etag(void *context,
                                std::string expected_etag) override;
  void bump_multipart_part_generation(void *context, int part_number) override;
  uint64_t get_multipart_part_generation(void *context,
                                         int part_number) const override;
  int drain_metadata_writeback(std::string_view path) override;
  int complete_multipart_upload(void *context, uint64_t *expected_crc64,
                                std::string *etag = nullptr) override;
  int abort_multipart_upload(void *context) override;

  bool supports_cloud_streaming_upload(
      uint64_t known_total_size = 0) const override;
  uint64_t cloud_streaming_chunk_size() override;
  uint64_t cloud_write_wait_ms() const override {
    return shared_ ? shared_->config.write_wait_ms : 0;
  }
  int begin_cloud_streaming_upload(std::string_view path,
                                   uint64_t known_total_size,
                                   void **stream_ctx) override;
  int write_cloud_streaming_chunk(void *stream_ctx, const void *data,
                                  size_t len, bool is_final,
                                  std::string *out_etag = nullptr) override;
  int abort_cloud_streaming_upload(void *stream_ctx) override;

  int delete_objects_under_dir(
      std::string_view path,
      const std::vector<std::string_view> &objects) override;

  int list_dir_descendants(std::string_view path,
                           std::vector<std::string> &results,
                           std::function<bool()> checker = nullptr,
                           bool *is_dirobj = nullptr) override;

  // Explicit on-demand background warmup for a single file or directory subtree
  // into SparseReadCache (yields to foreground I/O via ScopedBackgroundIo).
  int warmup_path(std::string_view path, uint64_t max_bytes,
                  const CancelTokenPtr &cancel, uint64_t *files_total_out,
                  uint64_t *files_done_out, uint64_t *files_skipped_out,
                  uint64_t *files_failed_out, uint64_t *bytes_warmed_out);

  int truncate_object(std::string_view path, size_t to_size) override;

  int set_times(std::string_view path, int64_t mtime_ms,
                int64_t atime_ms) override;
  int batch_set_meta(std::string_view path,
                     const BatchMetaUpdate &upd) override;
  int set_permission(std::string_view path, mode_t mode) override;
  int set_owner(std::string_view path, uid_t uid, gid_t gid,
                int to_set) override;
  // Synchronous metadata timestamp / full-delta flush invoked by
  // MetadataWritebackCache worker thread (P4-4 / P17 P0-3).
  int flush_times_sync(const std::string &norm, int64_t mtime_ms);
  int flush_full_meta_sync(const std::string &norm, const FullMetaDelta &delta);

  int statfs(struct statvfs *stbuf) override;

  int set_xattr(std::string_view path, const char *name, const char *value,
                size_t size, int flags) override;
  int get_xattr(std::string_view path, const char *name, char *value,
                size_t size) override;
  int list_xattr(std::string_view path, char *list, size_t size) override;
  int remove_xattr(std::string_view path, const char *name) override;

  void invalidate_cached_meta(std::string_view path) override {
    if (!shared_) return;
    std::string norm(path);
    if (norm.empty() || norm.front() != '/') norm.insert(norm.begin(), '/');
    while (norm.size() > 1 && norm.back() == '/') norm.pop_back();
    shared_->create_baseline.invalidate(norm);
    shared_->single_link_evidence.invalidate(norm);
    if (shared_->id_cache) shared_->id_cache->erase(norm);
  }

  bool drain_pending_invalidations(std::vector<std::string> *paths) override;
  int refresh_dir_recursive(std::string_view path,
                            size_t max_dirs = 256) override;
  ssize_t try_get_cached_read_fd(std::string_view path, off_t offset,
                                 size_t size, int *fd_out,
                                 off_t *fd_off_out) override;
  int try_open_full_read_cache_fd(std::string_view path, int *fd_out,
                                  std::string *version_out) override;
  bool should_hint_small_file_prefetch(std::string_view path) override;
  void hint_small_file_prefetch(std::string_view path) override;
  int try_get_cached_xattr(std::string_view path, const char *name, char *value,
                           size_t size) override;
  int try_list_cached_xattr(std::string_view path, char *list,
                            size_t size) override;
  bool try_get_cached_btime(std::string_view path,
                            struct timespec *btime_out) override;
  int try_is_cached_present(std::string_view path) override;
  int stat_for_open(std::string_view path, struct stat *buf, std::string *etag,
                    bool *has_posix_mode = nullptr,
                    bool *has_posix_owner = nullptr) override;
  bool consume_last_rename_etag(std::string_view dst_path,
                                std::string *etag_out) override;
  bool get_multipart_part_etag(void *context, int part_number,
                               std::string *etag_out) override;

  // P76 (G71-P1-28): Accessors & policy hooks for EnvelopeCryptManager and
  // AccessPointAuth.
  std::shared_ptr<EnvelopeCryptManager> envelope_crypt_manager() const {
    return shared_ ? shared_->envelope_crypt : nullptr;
  }
  std::shared_ptr<AccessPointAuth> access_point_auth() const {
    return shared_ ? shared_->access_point_auth : nullptr;
  }
  void configure_access_point_policy(AccessPointAuth::Policy policy) {
    if (!shared_) return;
    if (!shared_->access_point_auth) {
      shared_->access_point_auth = std::make_shared<AccessPointAuth>();
    }
    shared_->access_point_auth->reload_policy(std::move(policy));
  }
  AccessPointAuth::EffectiveIdentity authorize_access_point(
      std::string_view client_ip, uint32_t uid, uint32_t gid) const {
    if (shared_ && shared_->access_point_auth) {
      return shared_->access_point_auth->authorize(client_ip, uid, gid);
    }
    AccessPointAuth::EffectiveIdentity d;
    d.uid = uid;
    d.gid = gid;
    d.allowed = true;
    d.readonly = false;
    return d;
  }

 private:
  std::string canonicalize_path(std::string_view path,
                                bool *had_trailing_slash = nullptr) const;
  bool is_offline() const {
    return shared_->config.offline_fallback &&
           shared_->offline_mode.load(std::memory_order_acquire);
  }
  bool is_policy_readonly() const {
    return shared_ && shared_->access_point_auth &&
           shared_->access_point_auth->is_readonly_policy();
  }
  void note_network_result(int r) const;
  int resolve_lost_and_found_child(std::string_view name, DriveItem *out);
  int revalidate_stale_entry(const std::string &norm_path,
                             const DriveItem &stale, DriveItem *out,
                             bool *needs_rewalk);
  bool apply_revalidated_item(const std::string &norm_path,
                              const DriveItem &stale,
                              const RevalidateResult &res, DriveItem *out,
                              bool *needs_rewalk);
  int resolve_path(const std::string &norm_path, DriveItem *out,
                   bool bypass_cache = false);
  int resolve_child(const std::string &parent_path,
                    const DriveItem &parent_item, std::string_view name,
                    DriveItem *out, bool bypass_cache = false);
  int list_all_children_disambiguated(const std::string &dir_path,
                                      const std::string &dir_id,
                                      std::vector<DriveItem> *items);
  ssize_t upload_from_source(std::string_view path, UploadSource *src,
                             std::string *etag,
                             const std::string *expected_etag = nullptr);
  void seed_read_cache_from_source(const DriveItem &item, UploadSource *src);
  void wait_or_drain_path(const std::string &norm_path);
  void drain_prefix(const std::string &dir_prefix);
  void maybe_trigger_read_ahead(const std::string &norm_path,
                                const DriveItem &item,
                                const std::string &rc_key, uint64_t req_offset,
                                uint64_t req_len);
  void maybe_trigger_footer_prefetch(const DriveItem &item,
                                     const std::string &rc_key);
  void maybe_trigger_metadata_prefetch(const std::string &parent_norm,
                                       const std::vector<DriveItem> &children);
  void maybe_trigger_baidu_sibling_dlink_prefetch(const std::string &norm,
                                                  const DriveItem &item);
  ssize_t download_range_coalesced(const DriveItem &item,
                                   const std::string &norm, uint64_t offset,
                                   size_t count, const struct iovec *iov,
                                   int iovcnt, bool *coalesced_out);
  bool maybe_trigger_parallel_download(const DriveItem &item,
                                       const std::string &rc_key,
                                       uint64_t req_offset, uint64_t req_len);
  bool maybe_trigger_small_file_prefetch(const std::string &norm_path,
                                         const DriveItem &item,
                                         uint64_t req_offset,
                                         bool from_hint = false);
  bool run_small_file_prefetch_discovery(const std::string &parent,
                                         const std::string &name, size_t conc);
  int fill_read_cache_for_range(const DriveItem &item, const std::string &norm,
                                const std::string &rc_key, uint64_t offset,
                                uint64_t count, bool *need_retry_enoent,
                                bool *fallback_direct);
  void wait_for_preceding_direct_read(const std::string &norm, uint64_t offset);
  void maybe_record_discovered_md5(const std::string &norm,
                                   const DriveItem &item);
  // P6-2 / P17 (P0-9): Lazily restores hardlink group state from remote HEAD
  // headers, normalizes S3 anchor keys to canonical POSIX paths, redirects
  // alias metadata operations to the data-bearing anchor under GroupLockManager,
  // and propagates updated metadata caches across all hardlink peers.
  std::string anchor_key_to_norm_path(std::string_view anchor_key) const;
  int resolve_hardlink_meta_target(const std::string &norm,
                                   DriveItem *orig_item,
                                   std::string *target_norm_out,
                                   DriveItem *target_item_out,
                                   std::string *group_id_out);
  void propagate_hardlink_meta_cache(const std::string &target_norm,
                                     const std::string &orig_norm,
                                     const DriveItem &updated);
  void maybe_restore_hardlink_meta(const std::string &norm,
                                   const DriveItem &item);
  void sync_hardlink_peers_after_write(const std::string &written_norm,
                                       const DriveItem &written_item);
  bool refresh_hardlink_group_metadata(const std::string &group_id,
                                       const std::vector<std::string> &peers);
  // Verifies a 100%-cached SparseReadCache entry against the remote file hash
  // (ModelScope Hub verify-before-publish pattern) before exposing it via
  // FUSE_PASSTHROUGH / bypass or continuing to serve it. Returns 0 if valid or
  // no verifiable hash exists; evicts the corrupted cache entry and returns
  // -EIO on checksum mismatch.
  int verify_full_cache_if_needed(const DriveItem &item,
                                  const std::string &rc_key);
  MemoryPressureMonitor::Level check_memory_pressure();

  std::shared_ptr<CloudDriveShared> shared_;
  std::unique_ptr<ICloudDriveApi> api_;
  ObjStoreOptions opts_;
  // Coroutine drain state for SparseReadCache read-ahead tasks on this store.
  std::atomic<bool> shutting_down_{false};
  std::atomic<int> active_readaheads_{0};
};

// Decoupled FUSE runtime telemetry snapshot (registered by main.cpp /
// fuse_adapter_ll.cpp so libossfs2_common stays link-independent of fuse_ll).
struct FuseTelemetrySnapshot {
  bool valid = false;
  uint64_t uring_ops = 0;
  uint64_t dev_fuse_ops = 0;
  uint64_t uring_async_offloaded = 0;
  uint64_t uring_async_inline_fallbacks = 0;
  uint32_t uring_async_workers = 0;
  uint32_t uring_async_in_flight = 0;
  bool uring_negotiated = false;
  bool uring_bufpool_negotiated = false;
  bool uring_kmbuf_negotiated = false;
  uint64_t pt_attach_hits = 0;
  uint64_t pt_attach_reuses = 0;
  uint64_t pt_attach_misses = 0;
  uint64_t pt_active_backing_ids = 0;
  uint64_t pt_pooled_backing_ids = 0;
  uint64_t pt_pool_reuses = 0;
  uint64_t pt_pool_evictions = 0;
  uint64_t pt_active_handles = 0;
  uint64_t pt_peak_active_backing_ids = 0;
  uint64_t pt_peak_active_handles = 0;
  uint64_t pt_fdstore_reuses = 0;
  uint64_t pt_conflict_ebusy = 0;
  bool pt_disabled = false;
  uint64_t notify_store_injected_ops = 0;
  uint64_t notify_store_injected_bytes = 0;
  uint64_t notify_store_reused_ops = 0;
  uint64_t notify_store_unused_fast_closes = 0;
  uint64_t notify_store_skipped_backoff = 0;
  uint64_t notify_store_failed_ops = 0;
  uint64_t xattr_empty_fastpath_hits = 0;
};

using FuseTelemetryProvider = std::function<FuseTelemetrySnapshot()>;
void set_fuse_telemetry_provider(FuseTelemetryProvider provider);
FuseTelemetrySnapshot get_fuse_telemetry_snapshot();

// Creates a CloudDriveStore bound to the current photon vCPU.
IObjStore *new_cloud_drive_store(const ObjStoreOptions &opts);

}  // namespace clouddrive
}  // namespace OssFileSystem

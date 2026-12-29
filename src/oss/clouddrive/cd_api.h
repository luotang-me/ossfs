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
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "cd_http.h"
#include "cd_journal.h"
#include "cd_oauth.h"
#include "cd_part_update.h"
#include "cd_rename_cap.h"
#include "common/hazard_cred.h"
#include "common/remote_fast_fail.h"
#include "common/s3_sse.h"
#include "cd_util.h"

namespace OssFileSystem {
namespace clouddrive {

class IdPathCache;

// Optional resumable upload state passed into upload_new / upload_replace.
// If session_url is non-empty on entry, the provider probes and resumes that
// remote session before creating a new one. on_checkpoint is invoked whenever
// session_url, committed_offset, or uploaded_parts changes so callers can
// persist progress across crashes / restarts.
struct UploadSessionState {
  std::string session_url;
  uint64_t committed_offset = 0;
  std::vector<uint64_t> uploaded_parts;
  std::string upload_base;
  std::string crypt_header;
  // Optional desired modification time (epoch seconds, 0 = unset) to embed
  // directly in the provider's upload metadata request (avoiding a separate
  // post-upload set_mtime RPC). Providers that persist and observe the exact
  // timestamp in the upload response set applied_mtime_sec = desired_mtime_sec.
  time_t desired_mtime_sec = 0;
  time_t applied_mtime_sec = 0;
  CancelTokenPtr cancel_token;
  std::function<void(const UploadCheckpoint &)> on_checkpoint;

  void emit_checkpoint() const {
    if (on_checkpoint) {
      on_checkpoint(UploadCheckpoint{session_url, committed_offset,
                                     uploaded_parts, upload_base,
                                     crypt_header});
    }
  }
};

// Thread-safe cache of pre-authenticated download URLs shared across per-vCPU
// API instances (e.g. OneDrive @microsoft.graph.downloadUrl / 302 Location,
// Baidu CDN redirect). The mutex is never held across network I/O.
class DownloadUrlCache {
 public:
  explicit DownloadUrlCache(uint64_t ttl_us = 5ULL * 60 * 1000 * 1000,
                            size_t max_entries = 65536);

  bool get(const std::string &id, const std::string &version, std::string *url);
  void put(const std::string &id, const std::string &version, std::string url,
           uint64_t custom_ttl_us = 0);
  void erase(const std::string &id);
  void erase_prefix(const std::string &prefix);
  void erase_if_version(const std::string &id, const std::string &version);
  // Single-flight coordination across per-vCPU API instances so concurrent
  // cold reads on the same item do not stampede metadata/redirect endpoints.
  bool try_begin_resolve(const std::string &id);
  void end_resolve(const std::string &id);
  void clear();
  size_t size();

  uint64_t hits() const {
    return hits_.load(std::memory_order_relaxed);
  }
  uint64_t misses() const {
    return misses_.load(std::memory_order_relaxed);
  }
  uint64_t refreshes() const {
    return refreshes_.load(std::memory_order_relaxed);
  }
  uint64_t invalidations() const {
    return invalidations_.load(std::memory_order_relaxed);
  }

 private:
  struct Entry {
    std::string url;
    std::string version;
    uint64_t expire_at_us;
  };

  static uint64_t now_us();

  const uint64_t ttl_us_;
  const size_t max_entries_;
  std::mutex mu_;
  std::unordered_map<std::string, Entry> map_;
  std::unordered_set<std::string> resolving_;
  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> misses_{0};
  std::atomic<uint64_t> refreshes_{0};
  std::atomic<uint64_t> invalidations_{0};
};

// Process-wide client-side token-bucket TPS pacer + global throttle cooldown
// coordinator (never holds mu_ across sleep_us so Photon cooperative
// coroutines are never blocked).
class TpsPacer {
 public:
  explicit TpsPacer(uint64_t rate_per_sec, uint64_t burst = 0);

  // Acquires `cost` pacing tokens (default 1; >1 for batch RPCs whose inner
  // sub-requests count against provider QPS). When is_background is true,
  // yields to waiting foreground operations so read-ahead/sync never starves
  // foreground FUSE I/O. Returns false if cancelled before acquiring.
  bool acquire(const CancelTokenPtr &cancel = nullptr,
               bool is_background = false, uint32_t cost = 1);
  // Broadcasts a process-wide throttle cooldown (e.g. HTTP 429/503/509 or
  // Retry-After) across all vCPUs/coroutines even when rate_per_sec == 0.
  void notify_throttle(uint64_t cooldown_us);
  bool in_cooldown() const;

  uint64_t rate() const {
    return rate_per_sec_;
  }
  uint64_t burst() const {
    return burst_;
  }
  uint64_t cooldown_events() const {
    return cooldown_events_.load(std::memory_order_relaxed);
  }

  // Per-mount HTTP read-amplification, redirect, and throttle wait telemetry
  // shared across all per-vCPU CloudApiBase instances.
  void record_http_download(uint64_t bytes) {
    http_download_requests_.fetch_add(1, std::memory_order_relaxed);
    http_download_bytes_.fetch_add(bytes, std::memory_order_relaxed);
  }
  void record_http_meta_request() {
    http_meta_requests_.fetch_add(1, std::memory_order_relaxed);
  }
  void record_redirects(uint64_t count) {
    if (count > 0) http_redirects_.fetch_add(count, std::memory_order_relaxed);
  }
  void record_rate_limit_wait_us(uint64_t wait_us) {
    if (wait_us > 0) {
      rate_limit_wait_us_.fetch_add(wait_us, std::memory_order_relaxed);
    }
  }
  void record_rate_limit_retry() {
    rate_limit_retries_.fetch_add(1, std::memory_order_relaxed);
  }
  void record_range_size_drift() {
    range_size_drifts_.fetch_add(1, std::memory_order_relaxed);
  }
  void record_dlink_meta_us(uint64_t us) {
    if (us > 0) dlink_meta_us_.fetch_add(us, std::memory_order_relaxed);
  }
  void record_dlink_redirect_us(uint64_t us) {
    if (us > 0) dlink_redirect_us_.fetch_add(us, std::memory_order_relaxed);
  }
  void record_http_transfer_us(uint64_t us) {
    if (us > 0) http_transfer_us_.fetch_add(us, std::memory_order_relaxed);
  }
  void record_err_rate_limit_403() {
    err_rate_limit_403_.fetch_add(1, std::memory_order_relaxed);
  }
  void record_err_download_quota_403() {
    err_download_quota_403_.fetch_add(1, std::memory_order_relaxed);
  }
  void record_err_auth_perm_403() {
    err_auth_perm_403_.fetch_add(1, std::memory_order_relaxed);
  }
  void record_err_native_export() {
    err_native_export_.fetch_add(1, std::memory_order_relaxed);
  }
  void record_err_http_429() {
    err_http_429_.fetch_add(1, std::memory_order_relaxed);
  }
  void record_err_http_5xx() {
    err_http_5xx_.fetch_add(1, std::memory_order_relaxed);
  }

  uint64_t http_download_requests() const {
    return http_download_requests_.load(std::memory_order_relaxed);
  }
  uint64_t http_download_bytes() const {
    return http_download_bytes_.load(std::memory_order_relaxed);
  }
  uint64_t http_meta_requests() const {
    return http_meta_requests_.load(std::memory_order_relaxed);
  }
  uint64_t http_redirects() const {
    return http_redirects_.load(std::memory_order_relaxed);
  }
  uint64_t rate_limit_wait_us() const {
    return rate_limit_wait_us_.load(std::memory_order_relaxed);
  }
  uint64_t rate_limit_retries() const {
    return rate_limit_retries_.load(std::memory_order_relaxed);
  }
  uint64_t range_size_drifts() const {
    return range_size_drifts_.load(std::memory_order_relaxed);
  }
  uint64_t dlink_meta_us() const {
    return dlink_meta_us_.load(std::memory_order_relaxed);
  }
  uint64_t dlink_redirect_us() const {
    return dlink_redirect_us_.load(std::memory_order_relaxed);
  }
  uint64_t http_transfer_us() const {
    return http_transfer_us_.load(std::memory_order_relaxed);
  }
  uint64_t err_rate_limit_403() const {
    return err_rate_limit_403_.load(std::memory_order_relaxed);
  }
  uint64_t err_download_quota_403() const {
    return err_download_quota_403_.load(std::memory_order_relaxed);
  }
  uint64_t err_auth_perm_403() const {
    return err_auth_perm_403_.load(std::memory_order_relaxed);
  }
  uint64_t err_native_export() const {
    return err_native_export_.load(std::memory_order_relaxed);
  }
  uint64_t err_http_429() const {
    return err_http_429_.load(std::memory_order_relaxed);
  }
  uint64_t err_http_5xx() const {
    return err_http_5xx_.load(std::memory_order_relaxed);
  }

 private:
  const uint64_t rate_per_sec_;
  const uint64_t burst_;
  std::mutex mu_;
  double tokens_ = 0.0;
  uint64_t last_us_ = 0;
  std::atomic<uint64_t> cooldown_until_us_{0};
  std::atomic<uint64_t> cooldown_ramp_until_us_{0};
  std::atomic<uint64_t> cooldown_events_{0};
  std::atomic<uint32_t> fg_waiters_{0};
  std::atomic<uint32_t> stagger_seq_{0};
  std::atomic<uint64_t> http_download_requests_{0};
  std::atomic<uint64_t> http_download_bytes_{0};
  std::atomic<uint64_t> http_meta_requests_{0};
  std::atomic<uint64_t> http_redirects_{0};
  std::atomic<uint64_t> rate_limit_wait_us_{0};
  std::atomic<uint64_t> rate_limit_retries_{0};
  std::atomic<uint64_t> range_size_drifts_{0};
  std::atomic<uint64_t> dlink_meta_us_{0};
  std::atomic<uint64_t> dlink_redirect_us_{0};
  std::atomic<uint64_t> http_transfer_us_{0};
  std::atomic<uint64_t> err_rate_limit_403_{0};
  std::atomic<uint64_t> err_download_quota_403_{0};
  std::atomic<uint64_t> err_auth_perm_403_{0};
  std::atomic<uint64_t> err_native_export_{0};
  std::atomic<uint64_t> err_http_429_{0};
  std::atomic<uint64_t> err_http_5xx_{0};
};

// Process-wide global + per-host in-flight HTTP concurrency limiter.
// Uses Photon-cooperative sleeps so saturated slots never block a vCPU thread.
class HttpConcurrencyLimiter {
 public:
  HttpConcurrencyLimiter(uint64_t max_global, uint64_t max_per_host)
      : max_global_(max_global), max_per_host_(max_per_host) {}

  class Guard {
   public:
    Guard() = default;
    Guard(HttpConcurrencyLimiter *lim, std::string host)
        : lim_(lim), host_(std::move(host)) {}
    ~Guard() {
      release();
    }
    Guard(const Guard &) = delete;
    Guard &operator=(const Guard &) = delete;
    Guard(Guard &&o) noexcept : lim_(o.lim_), host_(std::move(o.host_)) {
      o.lim_ = nullptr;
    }
    Guard &operator=(Guard &&o) noexcept {
      if (this != &o) {
        release();
        lim_ = o.lim_;
        host_ = std::move(o.host_);
        o.lim_ = nullptr;
      }
      return *this;
    }
    void release() {
      if (lim_) {
        lim_->release(host_);
        lim_ = nullptr;
      }
    }

   private:
    HttpConcurrencyLimiter *lim_ = nullptr;
    std::string host_;
  };

  bool acquire(const std::string &host, const CancelTokenPtr &cancel,
               Guard *guard_out, bool is_background = false,
               bool is_meta = false);
  void release(const std::string &host);

  uint64_t in_flight_global() {
    std::lock_guard<std::mutex> lk(mu_);
    return cur_global_;
  }
  uint64_t peak_global() const {
    return peak_global_.load(std::memory_order_relaxed);
  }

 private:
  const uint64_t max_global_;
  const uint64_t max_per_host_;
  std::mutex mu_;
  std::condition_variable cv_;
  uint64_t cur_global_ = 0;
  std::unordered_map<std::string, uint64_t> cur_per_host_;
  std::atomic<uint32_t> fg_waiters_{0};
  std::atomic<uint64_t> peak_global_{0};
};

// Process-wide GCRA byte-rate bandwidth limiter shared across all per-vCPU
// stores (supports independent upload and download byte/sec limits).
class BandwidthLimiter {
 public:
  BandwidthLimiter(uint64_t up_bps, uint64_t down_bps)
      : up_bps_(up_bps), down_bps_(down_bps) {}

  bool consume_up(uint64_t bytes, const CancelTokenPtr &cancel = nullptr);
  bool consume_down(uint64_t bytes, const CancelTokenPtr &cancel = nullptr);

  uint64_t up_bps() const {
    return up_bps_;
  }
  uint64_t down_bps() const {
    return down_bps_;
  }
  uint64_t total_up_bytes() const {
    return total_up_.load(std::memory_order_relaxed);
  }
  uint64_t total_down_bytes() const {
    return total_down_.load(std::memory_order_relaxed);
  }

 private:
  bool consume_bucket(std::mutex &mu, uint64_t &next_allowed_us, uint64_t bps,
                      uint64_t bytes, std::atomic<uint64_t> &counter,
                      const CancelTokenPtr &cancel);
  const uint64_t up_bps_;
  const uint64_t down_bps_;
  std::mutex up_mu_;
  uint64_t up_next_us_ = 0;
  std::mutex down_mu_;
  uint64_t down_next_us_ = 0;
  std::atomic<uint64_t> total_up_{0};
  std::atomic<uint64_t> total_down_{0};
};

// Tail-latency Hedged/Speculative GET coordinator (P0-2).
// Tracks per-host latency P90 to choose dynamic hedge trigger delays and
// enforces a token-bucket overhead cap (max_ratio) while suspending hedges
// during active TpsPacer 429/503 throttle cooldowns.
class HedgedReadCoordinator {
 public:
  HedgedReadCoordinator(uint64_t delay_ms, double max_ratio);

  uint64_t hedge_delay_us(const std::string &host);
  void record_latency(const std::string &host, uint64_t rtt_us);
  void record_eligible();
  bool try_acquire_hedge_slot(const TpsPacer *pacer);
  void record_hedge_won() {
    hedges_won_.fetch_add(1, std::memory_order_relaxed);
  }

  uint64_t delay_ms() const {
    return delay_ms_;
  }
  double max_ratio() const {
    return max_ratio_;
  }
  uint64_t total_eligible() const {
    return total_eligible_.load(std::memory_order_relaxed);
  }
  uint64_t hedges_fired() const {
    return hedges_fired_.load(std::memory_order_relaxed);
  }
  uint64_t hedges_won() const {
    return hedges_won_.load(std::memory_order_relaxed);
  }

 private:
  static constexpr size_t kWindowSize = 64;
  static constexpr size_t kMaxHosts = 256;
  struct HostWindow {
    std::vector<uint64_t> samples;
    size_t cursor = 0;
    uint64_t last_seen_us = 0;
  };
  const uint64_t delay_ms_;
  const double max_ratio_;
  const double max_burst_;
  std::mutex mu_;
  double tokens_ = 0.0;
  std::unordered_map<std::string, HostWindow> hosts_;
  std::atomic<uint64_t> total_eligible_{0};
  std::atomic<uint64_t> hedges_fired_{0};
  std::atomic<uint64_t> hedges_won_{0};
};

// AIMD / Vegas Adaptive Concurrency Controller (P0-2).
// Dynamically adjusts in-flight concurrency between [min_limit, max_limit]:
//   - Healthy RTT: additive increase (+1 per window)
//   - Vegas queueing delay (rtt > 2.5*min_rtt & ewma > 2.0*min_rtt): 0.85x
//   - 429/503/509 throttle: multiplicative decrease 0.5x (500ms debounced)
//   - Transport error/timeout: 0.75x (500ms debounced)
class AdaptiveConcurrencyController {
 public:
  AdaptiveConcurrencyController(size_t min_limit, size_t max_limit,
                                size_t initial_limit = 0);

  class Guard {
   public:
    Guard() = default;
    explicit Guard(AdaptiveConcurrencyController *ctrl) : ctrl_(ctrl) {}
    ~Guard() {
      release();
    }
    Guard(const Guard &) = delete;
    Guard &operator=(const Guard &) = delete;
    Guard(Guard &&o) noexcept : ctrl_(o.ctrl_) {
      o.ctrl_ = nullptr;
    }
    Guard &operator=(Guard &&o) noexcept {
      if (this != &o) {
        release();
        ctrl_ = o.ctrl_;
        o.ctrl_ = nullptr;
      }
      return *this;
    }
    void release() {
      if (ctrl_) {
        ctrl_->release();
        ctrl_ = nullptr;
      }
    }

   private:
    AdaptiveConcurrencyController *ctrl_ = nullptr;
  };

  bool acquire(const CancelTokenPtr &cancel, Guard *guard_out,
               bool is_background = false, bool is_meta = false);
  void release();

  // Records a successful request. When sample_vegas_rtt is true (small
  // metadata RPCs), updates Vegas min/EWMA RTT queueing telemetry; bulk data
  // transfers pass sample_vegas_rtt=false so multi-second chunk downloads do
  // not falsely collapse cwnd against 30ms metadata min_rtt (H9).
  void on_success(uint64_t rtt_us, bool sample_vegas_rtt = true);
  void on_throttle();
  void on_error();

  size_t current_limit() const;
  size_t min_limit() const {
    return min_limit_;
  }
  size_t max_limit() const {
    return max_limit_;
  }
  uint64_t successes() const {
    return successes_.load(std::memory_order_relaxed);
  }
  uint64_t throttles() const {
    return throttles_.load(std::memory_order_relaxed);
  }
  uint64_t vegas_decreases() const {
    return vegas_decreases_.load(std::memory_order_relaxed);
  }
  uint64_t in_flight() {
    std::lock_guard<std::mutex> lk(mu_);
    return in_flight_;
  }
  // Test helper: override debounce interval (default 500ms).
  void set_decrease_debounce_us_for_test(uint64_t us) {
    std::lock_guard<std::mutex> lk(mu_);
    decrease_debounce_us_ = us;
  }

 private:
  const size_t min_limit_;
  const size_t max_limit_;
  mutable std::mutex mu_;
  std::condition_variable cv_;
  size_t in_flight_ = 0;
  double cwnd_ = 4.0;
  double min_rtt_us_ = 0.0;
  double ewma_rtt_us_ = 0.0;
  uint64_t rtt_samples_ = 0;
  uint64_t last_decrease_us_ = 0;
  uint64_t decrease_debounce_us_ = 500ULL * 1000;
  std::atomic<size_t> cached_limit_{4};
  std::atomic<uint32_t> fg_waiters_{0};
  std::atomic<uint64_t> successes_{0};
  std::atomic<uint64_t> throttles_{0};
  std::atomic<uint64_t> vegas_decreases_{0};
};

struct ShareLinkOptions {
  std::string role;            // "reader"/"view", "writer"/"edit", "commenter", "embed"
  std::string scope;           // "anonymous"/"anyone", "organization"/"domain", "users"
  std::string expiration_iso;  // RFC 3339 expirationDateTime (OneDrive)
  std::string password;        // Optional sharing password (OneDrive)
  std::string domain;          // Optional Workspace domain (Google Drive)
  std::string email;           // Optional recipient email (Google Drive / invite)
  bool allow_discovery = false;
  bool send_notification = false;
  bool enforce_expansive_access = false;
  bool direct_download = false;  // Convert OneDrive link to direct download URL
};

struct DriveFileVersion {
  std::string id;
  uint64_t size = 0;
  struct timespec mtime = {};
  bool keep_forever = false;
  std::string mime_type;
  std::string content_hash;
};

struct DriveMetadataPatch {
  bool has_description = false;
  std::string description;
  bool has_starred = false;
  bool starred = false;
  bool has_folder_color = false;
  std::string folder_color_rgb;
  bool has_copy_requires_writer = false;
  bool copy_requires_writer = false;
  bool has_writers_can_share = false;
  bool writers_can_share = true;
  std::map<std::string, std::string> properties;
  std::map<std::string, std::string> app_properties;
  std::vector<std::string> delete_properties;
  std::vector<std::string> delete_app_properties;
  bool has_content_restriction = false;
  bool content_restriction_read_only = false;
  std::string content_restriction_reason;
  // P16-D: Arbitrary writable `user.*` xattrs (S3/RustFS).
  std::map<std::string, std::string> set_user_xattrs;
  std::vector<std::string> remove_user_xattrs;
  // P17: Optional full-fidelity POSIX metadata writeback fields (S3/RustFS).
  bool has_posix_mode = false;
  uint32_t posix_mode = 0;
  bool has_posix_owner = false;
  uint32_t posix_uid = 0;
  uint32_t posix_gid = 0;
  bool has_mtime = false;
  struct timespec mtime = {};
  // P18 (P1-1): Optional atime, special-file rdev, and POSIX.1e ACLs (S3/RustFS).
  bool has_atime = false;
  struct timespec atime = {};
  bool has_posix_rdev = false;
  uint64_t posix_rdev = 0;
  bool has_posix_acl_access = false;
  std::string posix_acl_access;  // raw binary ACL v2; empty => remove
  bool has_posix_acl_default = false;
  std::string posix_acl_default;  // raw binary ACL v2; empty => remove
  // P37-2: For coalesced deferred/writeback metadata flushes (batch_set_meta /
  // flush_full_meta_sync), removing an xattr that does not exist remotely (e.g.
  // set-then-remove on a pending_create file before first flush) is a benign
  // no-op instead of failing fsync/close with -ENODATA.
  bool ignore_missing_xattr_removes = false;
};

// A single remote change event returned by provider delta / changes APIs
// (OneDrive /root/delta, Google Drive changes.list).
struct DriveChange {
  std::string item_id;
  std::string parent_id;
  bool deleted = false;
  bool has_item = false;
  DriveItem item;
};

struct ChangeFeedResult {
  std::string next_token;
  bool reset = false;  // Token expired (e.g. HTTP 410 resyncRequired).
  std::vector<DriveChange> changes;
};

struct DriveQuota {
  uint64_t total_bytes = 0;
  uint64_t used_bytes = 0;
  uint64_t free_bytes = 0;
  bool has_limit = false;
};

struct RevalidateResult {
  int err = 0;  // 0 = valid, -ENOENT = deleted/404, other <0 = error
  bool not_modified = false;
  DriveItem item;
};

// P46-7: Structured evidence recorded by S3 copy/move paths documenting
// source/destination ETags, single-PUT vs multipart copy, conditional guard,
// and partial-publish state (e.g. copy committed before source delete error).
struct RenameCopyEvidence {
  enum class Outcome : uint8_t {
    kNotStarted = 0,
    kNativeRename = 1,
    kTargetExistsBeforeCopy = 2,
    kCopyFailed = 3,
    kPublishedAndDeleted = 4,
    kPublishedBeforeDeleteError = 5,
    kConditionalPublishDenied = 6,
  };
  Outcome outcome = Outcome::kNotStarted;
  std::string src_key;
  std::string dst_key;
  std::string src_etag;
  std::string dst_etag;
  bool used_multipart = false;
  bool conditional_guard = false;
  int copy_err = 0;
  int delete_err = 0;
};

// Incremental MD5 hasher for streaming uploads (avoids buffering the whole
// file locally to verify post-upload content hashes).
class StreamingMd5Hasher {
 public:
  StreamingMd5Hasher();
  ~StreamingMd5Hasher();
  StreamingMd5Hasher(const StreamingMd5Hasher &) = delete;
  StreamingMd5Hasher &operator=(const StreamingMd5Hasher &) = delete;

  bool ok() const {
    return ctx_ != nullptr;
  }
  bool update(const void *data, size_t len);
  std::string final_hex();

 private:
  void *ctx_ = nullptr;  // EVP_MD_CTX*
  bool finalized_ = false;
};

// Provider-native streaming upload handle bound to a single vCPU API instance.
// Callers write strictly sequential chunks without local temp-file staging and
// pass is_final=true on the last chunk to commit the remote object.
class StreamingUploadHandle {
 public:
  virtual ~StreamingUploadHandle() = default;
  virtual uint64_t chunk_size() const = 0;
  virtual uint64_t uploaded_bytes() const = 0;
  // Uploads [uploaded_bytes(), uploaded_bytes() + len). When is_final is true,
  // commits the object and fills *out (len may be 0 to finalize after prior
  // chunks). Returns 0 on success or a negative errno.
  virtual int write_chunk(const void *data, size_t len, bool is_final,
                          DriveItem *out) = 0;
  // Best-effort cancellation of an uncommitted remote upload session.
  virtual void abort() = 0;
};

// Cloud drive operations addressed by immutable item IDs. Paths are the
// store's business (see CloudDriveStore). All methods return 0 (or a byte
// count) on success and a negative errno on failure; a missing item is
// -ENOENT.
//
// An instance is bound to one photon vCPU, like the transport it owns.
class ICloudDriveApi {
 public:
  virtual ~ICloudDriveApi() = default;

  virtual Provider provider() const = 0;

  // The mount root: root_folder_id when configured, else the drive root.
  virtual int get_root(DriveItem *out) = 0;

  virtual int get_item(const std::string &id, DriveItem *out) = 0;

  // Revalidates an expired cached item by ID using conditional GET
  // (HTTP If-None-Match -> 304 Not Modified) when supported.
  virtual int revalidate_item(const DriveItem &cached, DriveItem *out) {
    return get_item(cached.id, out);
  }

  // Batch-revalidates multiple expired cached items by ID in minimal RPCs
  // (OneDrive POST /$batch up to 20, Google Drive POST /batch/drive/v3 up to
  // 100, Baidu xpan/multimedia?method=filemetas up to 100 fs_ids).
  // Always populates out->size() == items.size() on success (return 0).
  virtual int revalidate_batch(const std::vector<DriveItem> &items,
                               std::vector<RevalidateResult> *out);

  // Maximum number of items supported in a single native revalidate_batch RPC.
  virtual size_t max_revalidate_batch_size() const {
    return 1;
  }

  // Optional client-side TPS pacer attached by CloudDriveStore.
  virtual void set_pacer(std::shared_ptr<TpsPacer> pacer) {
    (void)pacer;
  }

  // Optional global/per-host HTTP concurrency limiter attached by CloudDriveStore.
  virtual void set_concurrency_limiter(
      std::shared_ptr<HttpConcurrencyLimiter> limiter) {
    (void)limiter;
  }

  // Optional process-wide byte-rate bandwidth limiter attached by CloudDriveStore.
  virtual void set_bandwidth_limiter(std::shared_ptr<BandwidthLimiter> limiter) {
    (void)limiter;
  }

  // Optional tail-latency hedged read coordinator attached by CloudDriveStore.
  virtual void set_hedged_read_coordinator(
      std::shared_ptr<HedgedReadCoordinator> hedged) {
    (void)hedged;
  }

  // Optional AIMD/Vegas adaptive concurrency controller attached by CloudDriveStore.
  virtual void set_adaptive_concurrency(
      std::shared_ptr<AdaptiveConcurrencyController> ctrl) {
    (void)ctrl;
  }

  // Optional single-RTT multi-segment path resolution relative to base folder
  // (e.g. OneDrive GET /items/{base.id}:/{rel_path}:). Returns -ENOTSUP when
  // unavailable so caller falls back to segment-by-segment resolution.
  virtual int resolve_path_direct(const DriveItem &base,
                                  std::string_view rel_path, DriveItem *out) {
    (void)base;
    (void)rel_path;
    (void)out;
    return -ENOTSUP;
  }

  // Optional batch mtime update (OneDrive /$batch up to 20 items, Google Drive
  // /batch/drive/v3 up to 100 items).
  virtual int set_mtime_batch(
      const std::vector<std::pair<DriveItem, struct timespec>> &updates,
      std::vector<DriveItem> *out);

  // Optional batch folder creation under the same parent (OneDrive /$batch up
  // to 20 items, Google Drive /batch/drive/v3 up to 100 items).
  virtual int create_folder_batch(const std::string &parent_id,
                                  const std::vector<std::string> &names,
                                  std::vector<DriveItem> *out);

  // Optional batch permission fetch (OneDrive /$batch up to 20 items, Google
  // Drive /batch/drive/v3 up to 100 items).
  virtual int get_permissions_batch(const std::vector<DriveItem> &items,
                                    std::vector<std::string> *out);

  // Returns true if an exported cloud-native document (e.g. Google Docs) can
  // be updated in-place via import_formats instead of being read-only.
  virtual bool can_import_update(const DriveItem &item) const {
    (void)item;
    return false;
  }

  // Returns any passively discovered full-file MD5 (e.g. Baidu CDN Content-MD5).
  virtual bool lookup_discovered_md5(const DriveItem &item,
                                     std::string *md5_out) const {
    (void)item;
    (void)md5_out;
    return false;
  }

  // Optional per-item routing context hook (used by OneDrive cross-drive
  // remoteItem access so any vCPU knows which drive_id owns an item ID).
  virtual void register_item_context(const DriveItem &item) {
    (void)item;
  }

  // Children of parent_id named exactly name. Google Drive may return
  // several; an empty result is not an error.
  virtual int find_children(const std::string &parent_id, std::string_view name,
                            std::vector<DriveItem> *out) = 0;

  // Appends one page of children to out. *page_token is "" for the first
  // page and is set to "" after the last one. page_size 0 means default.
  virtual int list_children(const std::string &parent_id,
                            std::vector<DriveItem> *out,
                            std::string *page_token, int page_size = 0) = 0;

  // Returns true if the most recent list_children() call was flagged as
  // truncated/incomplete by the provider (e.g. Google Drive incompleteSearch).
  virtual bool last_list_incomplete() const {
    return false;
  }

  // Downloads [offset, offset + size) into sink. Returns bytes written.
  virtual ssize_t download(const DriveItem &item, uint64_t offset,
                           uint64_t size, ResponseSink *sink) = 0;

  // Optional batch warm-up for providers whose download links require an extra
  // metadata RPC (e.g. Baidu filemetas up to 100 fs_ids/call).
  // When warmup_cdn_redirects is false, only the batch metadata RPC (e.g.
  // Baidu filemetas -> raw dlink) is performed without issuing per-sibling
  // HEAD/GET 302 CDN redirect warm-ups on the foreground path.
  virtual bool has_cached_download_url(const DriveItem &item) const {
    (void)item;
    return true;
  }
  virtual int prefetch_download_urls(const std::vector<DriveItem> &items,
                                     bool warmup_cdn_redirects = true) {
    (void)items;
    (void)warmup_cdn_redirects;
    return 0;
  }

  virtual int create_folder(const std::string &parent_id,
                            std::string_view name, DriveItem *out) = 0;

  // Creates a native shortcut/symlink (Google Drive shortcut). Returns
  // -EOPNOTSUPP on providers without native shortcut objects.
  virtual int create_shortcut(const std::string &parent_id,
                              std::string_view name,
                              const std::string &target_id, DriveItem *out) {
    (void)parent_id;
    (void)name;
    (void)target_id;
    (void)out;
    return -EOPNOTSUPP;
  }

  // P18 (P1-1): Creates a POSIX symlink object (S3 compat/native mode) and
  // special files (FIFO/socket/char/block with st_rdev), plus directory marker
  // metadata fetch and bucket versioning guard (P1-9).
  virtual int create_symlink(const std::string &parent_id,
                             std::string_view name, std::string_view target,
                             DriveItem *out) {
    (void)parent_id;
    (void)name;
    (void)target;
    (void)out;
    return -EOPNOTSUPP;
  }
  virtual int create_special_file(const std::string &parent_id,
                                  std::string_view name, mode_t mode,
                                  dev_t rdev, uid_t uid, gid_t gid,
                                  DriveItem *out) {
    (void)parent_id;
    (void)name;
    (void)mode;
    (void)rdev;
    (void)uid;
    (void)gid;
    (void)out;
    return -EOPNOTSUPP;
  }
  virtual int get_dir_metadata(const std::string &dir_id, DriveItem *out) {
    (void)dir_id;
    (void)out;
    return -EOPNOTSUPP;
  }
  virtual int check_bucket_versioning(std::string *status_out) {
    (void)status_out;
    return -EOPNOTSUPP;
  }
  // P67 (G63-P0-19 / G63-P1-02): Native TOS/S3 AppendObject, native ?symlink
  // target query, HNS bucket detection, atomic recursive DeleteDirectory, and
  // GetFileStatus (?stat).
  virtual ssize_t append_object(const std::string &id, uint64_t position,
                                UploadSource *src,
                                uint64_t *next_position_out = nullptr,
                                uint64_t *crc64_out = nullptr,
                                std::string *etag_out = nullptr) {
    (void)id;
    (void)position;
    (void)src;
    (void)next_position_out;
    (void)crc64_out;
    (void)etag_out;
    return -ENOTSUP;
  }
  virtual int get_symlink_target_native(const std::string &id,
                                        std::string *target_out) {
    (void)id;
    (void)target_out;
    return -EOPNOTSUPP;
  }
  virtual bool is_hns_bucket() const { return false; }
  virtual int delete_directory_native(const std::string &dir_id,
                                      bool recursive) {
    (void)dir_id;
    (void)recursive;
    return -EOPNOTSUPP;
  }
  virtual int get_file_status_native(const std::string &id, DriveItem *out) {
    (void)id;
    (void)out;
    return -EOPNOTSUPP;
  }
  // P72 (G71-P0-13): Virtual TOS FNS in-place PartUpdateProtocol hooks.
  virtual int modify_object_tail(
      const PartUpdateSpec &spec, const void *data, size_t len,
      PartUpdateResponse *resp_out = nullptr,
      PartUpdateFailureClass *fail_class_out = nullptr) {
    (void)spec;
    (void)data;
    (void)len;
    (void)resp_out;
    (void)fail_class_out;
    return -EOPNOTSUPP;
  }
  virtual int complete_multipart_conditional(
      const std::string &key, const std::string &upload_id,
      const std::vector<ConditionalCompletePart> &parts,
      std::string_view expected_if_match_etag,
      const CancelTokenPtr &cancel_token = nullptr,
      std::string *final_etag_out = nullptr) {
    (void)key;
    (void)upload_id;
    (void)parts;
    (void)expected_if_match_etag;
    (void)cancel_token;
    (void)final_etag_out;
    return -EOPNOTSUPP;
  }

  // Uploads a new file named name under parent_id.
  virtual int upload_new(const std::string &parent_id, std::string_view name,
                         UploadSource *src, DriveItem *out,
                         UploadSessionState *state = nullptr) = 0;

  // Whether upload_replace() enforces expected_version atomically on the
  // server (e.g. OneDrive HTTP If-Match -> 412 Precondition Failed mapped to
  // -ESTALE), allowing the store to skip an extra pre-upload get_item() RTT.
  virtual bool supports_atomic_if_match() const {
    return false;
  }

  // Replaces the content of an existing file, keeping its ID. When
  // expected_version is non-null/non-empty and supports_atomic_if_match() is
  // true, the provider enforces optimistic concurrency server-side and returns
  // -ESTALE on version mismatch.
  virtual int upload_replace(const DriveItem &item, UploadSource *src,
                             DriveItem *out,
                             UploadSessionState *state = nullptr,
                             const std::string *expected_version = nullptr) = 0;

  // Renames and/or moves an item. An empty new_parent_id keeps the parent.
  virtual int move(const DriveItem &item, const std::string &new_parent_id,
                   std::string_view new_name, DriveItem *out) = 0;

  // P46-7: Extended move returning structured RenameCopyEvidence and optional
  // conditional no-replace guard (`If-None-Match: *`).
  virtual int move_with_evidence(const DriveItem &item,
                                 const std::string &new_parent_id,
                                 std::string_view new_name, DriveItem *out,
                                 RenameCopyEvidence *evidence_out,
                                 bool no_replace = false) {
    (void)evidence_out;
    (void)no_replace;
    return move(item, new_parent_id, new_name, out);
  }

  // P46-7: Retrieves the most recent RenameCopyEvidence recorded by move/copy.
  virtual bool last_rename_copy_evidence(RenameCopyEvidence *out) const {
    (void)out;
    return false;
  }

  // Deletes an item (to the trash / recycle bin where the provider has one).
  virtual int remove(const DriveItem &item) = 0;

  // Batch-deletes multiple items (used by delete_objects_under_dir).
  // Providers override with native batch APIs (Baidu filemanager, OneDrive
  // /$batch, Google Drive /batch/drive/v3); default loops over remove().
  virtual int remove_batch(const std::vector<DriveItem> &items);

  // Lazily resolves unknown file sizes for virtual/exported/shortcut items
  // (e.g. Google Docs export or Google Drive shortcut targets).
  virtual int resolve_item_size(DriveItem *item) {
    (void)item;
    return 0;
  }

  // Queries remote storage quota (used by statfs / df).
  virtual int get_quota(DriveQuota *out) {
    (void)out;
    return -ENOTSUP;
  }

  // Updates an item's modification timestamp remotely (utimensat / cp -p).
  virtual int set_mtime(const DriveItem &item, struct timespec mtime,
                        DriveItem *out) {
    (void)item;
    (void)mtime;
    (void)out;
    return -ENOTSUP;
  }

  // Server-side zero-traffic copy within the same drive.
  virtual int copy(const DriveItem &src, const std::string &dst_parent_id,
                   std::string_view dst_name, DriveItem *out) {
    (void)src;
    (void)dst_parent_id;
    (void)dst_name;
    (void)out;
    return -ENOTSUP;
  }

  // Creates (or returns) a public share link URL for an item.
  virtual int create_public_link(const DriveItem &item, std::string *url_out) {
    ShareLinkOptions opts;
    return create_public_link(item, opts, url_out, nullptr);
  }
  virtual int create_public_link(const DriveItem &item,
                                 const ShareLinkOptions &opts,
                                 std::string *url_out,
                                 std::string *perm_id_out = nullptr) {
    (void)item;
    (void)opts;
    (void)url_out;
    (void)perm_id_out;
    return -EOPNOTSUPP;
  }
  virtual int revoke_permission(const DriveItem &item,
                                const std::string &permission_id) {
    (void)item;
    (void)permission_id;
    return -EOPNOTSUPP;
  }
  virtual int invite_permission(const DriveItem &item,
                                const std::string &recipient_email,
                                const std::string &role, bool send_email,
                                std::string *perm_id_out = nullptr) {
    (void)item;
    (void)recipient_email;
    (void)role;
    (void)send_email;
    (void)perm_id_out;
    return -EOPNOTSUPP;
  }
  virtual int list_versions(const DriveItem &item,
                            std::vector<DriveFileVersion> *out) {
    (void)item;
    (void)out;
    return -EOPNOTSUPP;
  }
  virtual int restore_version(const DriveItem &item,
                              const std::string &version_id) {
    (void)item;
    (void)version_id;
    return -EOPNOTSUPP;
  }
  virtual int delete_version(const DriveItem &item,
                             const std::string &version_id) {
    (void)item;
    (void)version_id;
    return -EOPNOTSUPP;
  }
  virtual int update_version_keep_forever(const DriveItem &item,
                                          const std::string &version_id,
                                          bool keep_forever) {
    (void)item;
    (void)version_id;
    (void)keep_forever;
    return -EOPNOTSUPP;
  }
  virtual int update_permission(const DriveItem &item,
                                const std::string &permission_id,
                                const std::string &role,
                                const std::string &expiration_iso = {}) {
    (void)item;
    (void)permission_id;
    (void)role;
    (void)expiration_iso;
    return -EOPNOTSUPP;
  }
  virtual int modify_labels(const DriveItem &item, const std::string &label_id,
                            bool remove_label = false) {
    (void)item;
    (void)label_id;
    (void)remove_label;
    return -EOPNOTSUPP;
  }
  virtual int checkout_item(const DriveItem &item) {
    (void)item;
    return -EOPNOTSUPP;
  }
  virtual int checkin_item(const DriveItem &item,
                           const std::string &comment = {}) {
    (void)item;
    (void)comment;
    return -EOPNOTSUPP;
  }
  virtual int search_items(const std::string &query,
                           std::vector<DriveItem> *out) {
    (void)query;
    (void)out;
    return -EOPNOTSUPP;
  }
  virtual int get_thumbnails(const DriveItem &item, std::string *json_out) {
    (void)item;
    (void)json_out;
    return -EOPNOTSUPP;
  }
  virtual int export_pdf(const DriveItem &item, std::string *bytes_out) {
    (void)item;
    (void)bytes_out;
    return -EOPNOTSUPP;
  }
  virtual int rapid_upload(const std::string &parent_id, std::string_view name,
                           const std::string &content_md5,
                           const std::string &slice_md5, uint64_t size,
                           DriveItem *out) {
    (void)parent_id;
    (void)name;
    (void)content_md5;
    (void)slice_md5;
    (void)size;
    (void)out;
    return -EOPNOTSUPP;
  }
  virtual int transfer_share(const std::string &share_id,
                             const std::string &from_uk,
                             const std::string &randsk,
                             const std::vector<uint64_t> &fs_ids,
                             const std::string &dst_dir) {
    (void)share_id;
    (void)from_uk;
    (void)randsk;
    (void)fs_ids;
    (void)dst_dir;
    return -EOPNOTSUPP;
  }
  virtual int cloud_dl_action(const std::string &method,
                              const std::string &source_or_task_id,
                              const std::string &save_path,
                              std::string *result_out) {
    (void)method;
    (void)source_or_task_id;
    (void)save_path;
    (void)result_out;
    return -EOPNOTSUPP;
  }
  virtual int get_streaming_url(const DriveItem &item,
                                const std::string &transcode_type,
                                std::string *m3u8_out) {
    (void)item;
    (void)transcode_type;
    (void)m3u8_out;
    return -EOPNOTSUPP;
  }
  virtual int list_by_category(int category, std::vector<DriveItem> *out,
                               int limit = 100) {
    (void)category;
    (void)out;
    (void)limit;
    return -EOPNOTSUPP;
  }
  virtual int update_metadata(const DriveItem &item,
                              const DriveMetadataPatch &patch,
                              DriveItem *out = nullptr) {
    (void)item;
    (void)patch;
    (void)out;
    return -EOPNOTSUPP;
  }
  virtual int empty_trash() {
    return -EOPNOTSUPP;
  }
  virtual int untrash_item(const std::string &item_id,
                           DriveItem *out = nullptr) {
    (void)item_id;
    (void)out;
    return -EOPNOTSUPP;
  }
  virtual int list_orphans(std::vector<DriveItem> *out) {
    (void)out;
    return -EOPNOTSUPP;
  }
  virtual int list_shared_drives(
      std::vector<std::pair<std::string, std::string>> *out) {
    (void)out;
    return -EOPNOTSUPP;
  }

  // Lazily fetches formatted permissions metadata when metadata_permissions is
  // enabled (used by OneDrive GET /items/{id}/permissions; Google Drive
  // populates item.permissions directly).
  virtual int get_item_permissions(const DriveItem &item,
                                   std::string *permissions_out) {
    if (!item.permissions.empty()) {
      *permissions_out = item.permissions;
      return 0;
    }
    return -ENODATA;
  }

  // Incremental change-feed support (OneDrive /delta, Google Drive changes).
  virtual bool supports_change_polling() const {
    return false;
  }
  virtual int init_change_token(std::string *token) {
    (void)token;
    return -ENOTSUP;
  }
  virtual int poll_changes(const std::string &token, ChangeFeedResult *out) {
    (void)token;
    (void)out;
    return -ENOTSUP;
  }
  // Returns a real-time push notification URL (e.g. OneDrive
  // /root/subscriptions/socketIo) if enabled and supported, else empty.
  virtual std::string fetch_push_notification_url() {
    return {};
  }

  // Optional cold-mount bulk tree hydration (fast_list = true).
  // Populates id_cache with the directory tree under root in minimal RPCs and
  // optionally writes a fresh change token into *change_token_out.
  virtual int fast_list_tree(const DriveItem &root, IdPathCache *id_cache,
                             std::string *change_token_out) {
    (void)root;
    (void)id_cache;
    (void)change_token_out;
    return -ENOTSUP;
  }

  // Sequential streaming chunked upload support.
  // known_total_size == 0 queries unknown-length streaming support (true on
  // Google Drive and Baidu Netdisk); known_total_size > 0 also enables
  // OneDrive streaming when file size is pre-allocated (e.g. ftruncate).
  virtual bool supports_streaming_upload(uint64_t known_total_size = 0) const {
    (void)known_total_size;
    return false;
  }
  // Recommended chunk size aligned to provider rules (may probe VIP tier).
  virtual uint64_t streaming_chunk_size(uint64_t configured = 0) {
    (void)configured;
    return 0;
  }
  virtual int begin_streaming_upload(
      const std::string &parent_id, std::string_view name,
      const DriveItem *replace_item, uint64_t known_total_size,
      uint64_t chunk_size_hint,
      std::unique_ptr<StreamingUploadHandle> *handle_out) {
    (void)parent_id;
    (void)name;
    (void)replace_item;
    (void)known_total_size;
    (void)chunk_size_hint;
    (void)handle_out;
    return -EOPNOTSUPP;
  }

  // Optional low-level S3 Multipart Upload + server-side ranged UploadPartCopy
  // hooks (P3-3). Unlocks OssRandomWriter server-side partial rewrites & >5 GiB
  // server-side copies on S3 / RustFS without downloading untouched parts.
  virtual bool supports_multipart_copy() const {
    return false;
  }
  virtual int s3_init_multipart(const std::string & /*path*/,
                                std::string * /*upload_id_out*/,
                                std::string * /*key_out*/,
                                std::string * /*upload_token_out*/) {
    return -ENOTSUP;
  }
  virtual int s3_upload_part_source(const std::string & /*key*/,
                                    const std::string & /*upload_id*/,
                                    uint32_t /*part_num*/,
                                    UploadSource * /*src*/, uint64_t /*offset*/,
                                    uint64_t /*len*/,
                                    std::string * /*etag_out*/) {
    return -ENOTSUP;
  }
  virtual int s3_upload_part_copy(
      const std::string & /*src_key*/, const std::string & /*dst_key*/,
      const std::string & /*upload_id*/, uint32_t /*part_num*/,
      uint64_t /*range_start*/, uint64_t /*range_end_inclusive*/,
      std::string * /*etag_out*/,
      const std::string & /*copy_source_if_match*/ = {}) {
    return -ENOTSUP;
  }
  virtual int s3_complete_multipart(const std::string & /*key*/,
                                    const std::string & /*upload_id*/,
                                    const std::string & /*upload_token*/,
                                    uint64_t /*total_size*/,
                                    const std::vector<std::string> & /*etags*/,
                                    std::string * /*final_etag_out*/) {
    return -ENOTSUP;
  }
  virtual int s3_abort_multipart(const std::string & /*key*/,
                                 const std::string & /*upload_id*/) {
    return -ENOTSUP;
  }
  virtual int create_hardlink(const DriveItem & /*src*/,
                              const std::string & /*dst_parent_id*/,
                              std::string_view /*dst_name*/,
                              const std::string & /*group_id*/,
                              const std::vector<std::string> & /*refs*/,
                              DriveItem * /*out*/,
                              bool /*fail_if_exists*/ = false) {
    return -ENOSYS;
  }

  virtual HttpTransportStats transport_stats() const {
    return {};
  }
};

// Parsed RFC 9110 Content-Range header: "bytes <start>-<end>/<total|*>".
struct ContentRangeSpec {
  uint64_t start = 0;
  uint64_t end = 0;
  uint64_t total = 0;
  bool has_total = false;
};

bool parse_content_range(std::string_view hdr, ContentRangeSpec *out);

// Strict HTTP Range download response validator shared across OneDrive,
// Google Drive, and Baidu Netdisk:
// - Rejects HTTP 200 on offset > 0 (server ignored Range).
// - Rejects HTTP 200 on offset == 0 when requesting a partial slice
//   (size < expected_item_size) if Content-Length or sink_bytes exceeds size.
// - On HTTP 206 with Content-Range present, enforces start == offset,
//   end >= start, span <= size, and end < total (when total is known).
// - Sets *size_drift_total_out (non-zero) when 206 Content-Range total differs
//   from expected_item_size so callers can log & record version/size drift.
int validate_range_response(const HttpResponse &resp, uint64_t offset,
                            uint64_t size, uint64_t expected_item_size,
                            uint64_t *size_drift_total_out = nullptr,
                            std::string *reason_out = nullptr,
                            bool require_content_range_on_206 = true);

// Shared request policy: bearer token, one forced refresh on 401, and retry
// with backoff (honouring Retry-After) for throttling and 5xx.
class CloudApiBase : public ICloudDriveApi {
 public:
  CloudApiBase(const CloudDriveConfig &cfg,
               std::shared_ptr<OAuthTokenManager> tokens,
               std::unique_ptr<IHttpTransport> transport);

  // Test hook: shrink backoff delays.
  void set_retry_policy(const RetryPolicy &p) {
    retry_ = p;
  }

  void set_pacer(std::shared_ptr<TpsPacer> pacer) override {
    pacer_ = std::move(pacer);
  }

  void set_concurrency_limiter(
      std::shared_ptr<HttpConcurrencyLimiter> limiter) override {
    concurrency_limiter_ = std::move(limiter);
  }

  void set_bandwidth_limiter(
      std::shared_ptr<BandwidthLimiter> limiter) override {
    bw_limiter_ = std::move(limiter);
  }

  void set_hedged_read_coordinator(
      std::shared_ptr<HedgedReadCoordinator> hedged) override {
    hedged_reads_ = std::move(hedged);
  }

  void set_adaptive_concurrency(
      std::shared_ptr<AdaptiveConcurrencyController> ctrl) override {
    adaptive_conc_ = std::move(ctrl);
  }

  HttpTransportStats transport_stats() const override {
    return transport_ ? transport_->transport_stats() : HttpTransportStats{};
  }

 protected:
  // Sends req and returns 0 once a final response is in resp (inspect
  // resp.status), or a negative errno. When allow_retry is false only the
  // 401 refresh is automatic; the caller handles everything else (used for
  // resumable upload chunks, which must resume from the server's offset).
  int execute(HttpRequest &req, HttpResponse &resp, bool allow_retry = true);

  // Attaches credentials to req (default: Authorization: Bearer header).
  virtual void apply_auth(HttpRequest &req, const std::string &token) const;

  // Whether resp indicates an expired/rejected access token that merits a
  // single forced token refresh (default: HTTP 401).
  virtual bool is_auth_error(const HttpResponse &resp) const;

  // Provider specific: whether a non-2xx response is transient.
  virtual bool is_retryable(const HttpResponse &resp) const;

  // Provider specific: whether resp signals rate limiting / quota throttling,
  // which receives an extended retry budget via RetryPolicy.
  virtual bool is_rate_limited(const HttpResponse &resp) const;

  // Provider specific: return true to immediately abort retries for a request
  // (e.g. Google Drive stop_on_upload_limit on 750 GiB/day upload quota).
  virtual bool should_abort_retry(const HttpRequest &req,
                                  const HttpResponse &resp) const {
    (void)req;
    (void)resp;
    return false;
  }

  // Optional hook: return true if CloudApiBase should rotate to the next
  // Service Account in OAuthTokenManager's pool and immediately retry.
  virtual bool should_rotate_service_account(const HttpRequest &req,
                                             const HttpResponse &resp) const {
    (void)req;
    (void)resp;
    return false;
  }

  // Optional hook invoked on every received HTTP response (e.g. OneDrive
  // proactive RateLimit-* 2xx throttling).
  virtual void on_response(const HttpRequest &req, const HttpResponse &resp) {
    (void)req;
    (void)resp;
  }

  // Maps a non-2xx response to a negative errno and logs it.
  virtual int error_from_response(const HttpRequest &req,
                                  const HttpResponse &resp) const = 0;

  // Strips the query string so pre-authenticated URLs never reach logs.
  static std::string redact_url(std::string_view url);

  const CloudDriveConfig cfg_;
  std::shared_ptr<OAuthTokenManager> tokens_;
  std::shared_ptr<IHttpTransport> transport_;
  std::shared_ptr<TpsPacer> pacer_;
  std::shared_ptr<HttpConcurrencyLimiter> concurrency_limiter_;
  std::shared_ptr<BandwidthLimiter> bw_limiter_;
  std::shared_ptr<HedgedReadCoordinator> hedged_reads_;
  std::shared_ptr<AdaptiveConcurrencyController> adaptive_conc_;
  RetryPolicy retry_;
};

// Process-wide provider auxiliary caches shared across per-vCPU API instances
// (never holds any mutex across network I/O).
struct CloudProviderShared {
  // OneDrive: bounded remoteItem drive_id map + recent mkdir grace state +
  // optional Socket.IO notification subscription cache.
  std::mutex od_mu;
  std::unordered_map<std::string, std::string> od_remote_drives;
  // Maps local wrapper item ID -> remoteItem.id so /delta delete events for
  // OneDrive shortcuts can evict the cached item indexed by remoteItem.id.
  std::unordered_map<std::string, std::string> od_shortcut_local_to_remote;
  std::string od_last_created_folder_id;
  uint64_t od_last_created_folder_us = 0;
  std::string od_drive_type;  // "personal", "business", "documentLibrary"
  std::atomic<size_t> od_root_prefix_utf16{0};
  std::string od_socketio_url;
  uint64_t od_socketio_expire_us = 0;
  std::atomic<bool> od_socketio_managed_by_client{false};

  // Google Drive: shared resource_keys, TTL-bounded shortcut target probe
  // cache, and process-wide export_cache.
  struct ShortcutProbe {
    bool ok = false;
    uint64_t expire_at_us = 0;
  };
  struct ExportCacheEntry {
    std::string version;
    std::shared_ptr<const std::string> bytes;
    uint64_t expire_at_us = 0;
  };
  std::mutex gd_mu;
  std::unordered_map<std::string, std::string> gd_resource_keys;
  std::unordered_map<std::string, ShortcutProbe> gd_shortcut_ok;
  std::unordered_map<std::string, ExportCacheEntry> gd_export_cache;
  std::vector<DriveItem> gd_orphans_cache;
  uint64_t gd_orphans_expire_us = 0;
  std::deque<std::string> gd_generated_ids;

  // Baidu Netdisk: process-wide uinfo/VIP tier probe cache with retry TTL,
  // passive full-file MD5 discovery cache from CDN response headers, and
  // multi-CDN node pool with EWMA throughput/error health scoring.
  struct DiscoveredMd5 {
    std::string version;
    std::string md5;
    uint64_t last_seen_us = 0;
  };
  struct BaiduCdnPoolEntry {
    std::string version;
    std::vector<std::string> urls;
    uint64_t expire_at_us = 0;
  };
  struct BaiduCdnHostHealth {
    double ewma_bps = 0.0;
    uint32_t consecutive_errors = 0;
    uint64_t demote_until_us = 0;
    uint64_t last_updated_us = 0;
  };
  std::mutex bd_mu;
  bool bd_vip_probing = false;
  int64_t bd_vip_type = -1;
  uint64_t bd_detected_slice_size = 0;
  uint64_t bd_vip_expire_at_us = 0;
  std::unordered_map<std::string, DiscoveredMd5> bd_discovered_md5;
  std::unordered_map<std::string, BaiduCdnPoolEntry> bd_cdn_pool;
  std::unordered_map<std::string, BaiduCdnHostHealth> bd_cdn_host_health;

  // S3 / RustFS: process-wide round-robin cursor across comma-separated
  // active-active endpoints so all per-vCPU API instances balance traffic evenly.
  std::atomic<uint64_t> s3_endpoint_cursor{0};
  // P0-1 / P0-2 / P0-3 S3 shared counters & capability cache.
  std::atomic<uint64_t> s3_upload_token_seq{1};
  std::atomic<uint64_t> s3_ambiguous_complete_verified{0};
  std::atomic<uint64_t> s3_conditional_read_stale{0};
  std::atomic<uint64_t> s3_deferred_single_puts{0};
  std::atomic<uint64_t> s3_multipart_part_copies{0};
  RenameCapabilityCache s3_rename_cap;
  // P4-3: Shared lock-free 128-slot Hazard-Pointer S3/STS credential store.
  std::mutex s3_creds_init_mu;
  std::shared_ptr<HazardCredentialStore> s3_creds;
  // P46-6: Single mount-wide S3 dynamic credential refresh coordinator +
  // cancelable background refresher shared across all per-vCPU S3Api instances
  // (eliminating N_vcpu duplicate OS threads hammering STS/IMDS).
  struct S3DynamicCredState {
    std::mutex refresh_mu;
    std::condition_variable refresh_cv;
    bool refresh_in_flight = false;
    uint64_t refresh_gen = 0;
    bool refresh_last_ok = false;
    std::string refresh_last_err;
    std::atomic<time_t> next_refresh_at{0};

    std::mutex bg_mu;
    std::condition_variable bg_cv;
    bool bg_stop = false;
    size_t active_apis = 0;
    CancelTokenPtr bg_cancel;
    std::thread bg_th;
    std::atomic<uint64_t> bg_thread_starts{0};

    ~S3DynamicCredState() { stop(); }

    void stop() {
      std::thread th;
      CancelTokenPtr tok;
      {
        std::lock_guard<std::mutex> lk(bg_mu);
        bg_stop = true;
        tok = bg_cancel;
        bg_cv.notify_all();
        th = std::move(bg_th);
      }
      if (tok) tok->cancel();
      if (th.joinable() && th.get_id() != std::this_thread::get_id()) {
        th.join();
      }
    }
  };
  std::shared_ptr<S3DynamicCredState> s3_dyn_cred_state;
  // P37-13: Shared SSE-C/KMS manager across all per-vCPU S3Api instances so
  // `cd-reload-ssec` and automatic key-file recovery apply mount-wide.
  std::mutex s3_sse_init_mu;
  std::shared_ptr<S3SseManager> s3_sse_mgr;
  // P37-12: Process-shared S3 server clock skew (seconds, server - local)
  // calibrated automatically on RequestTimeTooSkewed / RequestExpired.
  std::atomic<int64_t> s3_clock_skew_sec{0};
  // P18 (P1-10): Shared 60s RemoteFastFail circuit breaker + request-id tracker.
  RemoteFastFail s3_fast_fail;
};

std::unique_ptr<ICloudDriveApi> new_google_drive_api(
    const CloudDriveConfig &cfg, std::shared_ptr<OAuthTokenManager> tokens,
    std::unique_ptr<IHttpTransport> transport,
    std::shared_ptr<CloudProviderShared> provider_shared = nullptr);

std::unique_ptr<ICloudDriveApi> new_onedrive_api(
    const CloudDriveConfig &cfg, std::shared_ptr<OAuthTokenManager> tokens,
    std::unique_ptr<IHttpTransport> transport,
    std::shared_ptr<DownloadUrlCache> download_urls = nullptr,
    std::shared_ptr<CloudProviderShared> provider_shared = nullptr);

std::unique_ptr<ICloudDriveApi> new_baidu_drive_api(
    const CloudDriveConfig &cfg, std::shared_ptr<OAuthTokenManager> tokens,
    std::unique_ptr<IHttpTransport> transport,
    std::shared_ptr<DownloadUrlCache> download_urls = nullptr,
    std::shared_ptr<CloudProviderShared> provider_shared = nullptr);

std::unique_ptr<ICloudDriveApi> new_s3_api(
    const CloudDriveConfig &cfg, std::shared_ptr<OAuthTokenManager> tokens,
    std::unique_ptr<IHttpTransport> transport,
    std::shared_ptr<CloudProviderShared> provider_shared = nullptr);

// Parses "bytes=0-1234" (Google 308 Range header). Returns the next offset
// to send (1235), or 0 when the header is absent or malformed.
uint64_t parse_committed_range(std::string_view range_header);

// Parses a OneDrive nextExpectedRanges entry ("26214400-" or "0-1234").
// Sets *start; when end is non-null, sets *end to the inclusive upper bound or
// UINT64_MAX if open-ended. Returns false when malformed.
bool parse_next_expected_range(std::string_view range, uint64_t *start,
                               uint64_t *end = nullptr);

// Computes lowercase hex MD5 / SHA-1 / SHA-256 over [offset, offset + len) of src.
int compute_md5_hex(UploadSource *src, uint64_t offset, uint64_t len,
                    std::string *out);
int compute_sha1_hex(UploadSource *src, uint64_t offset, uint64_t len,
                     std::string *out);
int compute_sha256_hex(UploadSource *src, uint64_t offset, uint64_t len,
                       std::string *out);
// Computes lowercase 8-char hex IEEE CRC32 over [offset, offset + len) of src.
int compute_crc32_hex(UploadSource *src, uint64_t offset, uint64_t len,
                      std::string *out);
// Computes standard Base64 QuickXorHash over the full src.
int compute_quick_xor_hash(UploadSource *src, std::string *out);

}  // namespace clouddrive
}  // namespace OssFileSystem

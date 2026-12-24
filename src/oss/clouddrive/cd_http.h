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

#include <sys/types.h>
#include <sys/uio.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace photon {
namespace net {
class TLSContext;
namespace http {
class Client;
}
}  // namespace net
}  // namespace photon

namespace OssFileSystem {
namespace clouddrive {

enum class HttpMethod { kGet, kHead, kPost, kPut, kPatch, kDelete };

const char *http_method_name(HttpMethod m);

// Sleeps without blocking other photon threads when called on a photon
// thread; falls back to a plain OS sleep otherwise.
void sleep_us(uint64_t us);
bool is_on_photon_thread();

// Cooperative cancellation token shared between caller (e.g. UploadJournal /
// CloudDriveStore) and in-flight HTTP requests / retry backoffs.
struct CancelToken {
  std::atomic<bool> cancelled{false};
  void cancel() {
    cancelled.store(true, std::memory_order_release);
  }
  bool is_cancelled() const {
    return cancelled.load(std::memory_order_acquire);
  }
};
using CancelTokenPtr = std::shared_ptr<CancelToken>;

// Sleeps for up to us microseconds in short slices while polling cancel.
// Returns true if the full duration elapsed, or false if cancelled early.
bool sleep_us_cancelable(uint64_t us, const CancelTokenPtr &cancel);

// Coroutine- and thread-aware RAII scope binding a default CancelTokenPtr to
// CloudApiBase::execute() for background prefetch/warmup RPCs (M7).
class ScopedCancelToken {
 public:
  explicit ScopedCancelToken(CancelTokenPtr token);
  ~ScopedCancelToken();
  ScopedCancelToken(const ScopedCancelToken &) = delete;
  ScopedCancelToken &operator=(const ScopedCancelToken &) = delete;

 private:
  const void *coro_ = nullptr;
  CancelTokenPtr prev_;
  bool active_ = false;
};
CancelTokenPtr current_scoped_cancel_token();

// Best-effort fsync on a directory (or parent directory of a file path) so
// atomic renames survive power loss.
void fsync_dir(const std::string &dir);
void fsync_parent_dir(const std::string &path);

// Random-access request body. Implementations must be safe to read more
// than once because a request may be retried.
class UploadSource {
 public:
  virtual ~UploadSource() = default;
  virtual uint64_t size() const = 0;
  // Reads exactly n bytes at offset. Returns n or a negative errno.
  virtual ssize_t pread(void *buf, size_t n, uint64_t offset) = 0;
  // Optional underlying file descriptor and base offset for zero-copy local
  // handoff (FICLONE / copy_file_range) in UploadJournal. Returns -1 when not
  // backed by a local file descriptor.
  virtual int raw_fd() const {
    return -1;
  }
  virtual off_t raw_offset() const {
    return 0;
  }
  // Optional underlying contiguous/scatter memory view for zero-extra-copy
  // streaming uploads (writev). Returns nullptr when not memory-backed.
  virtual const struct iovec *raw_iov(int *iovcnt) const {
    if (iovcnt) *iovcnt = 0;
    return nullptr;
  }
};

// Body backed by caller-owned memory.
class IovecUploadSource : public UploadSource {
 public:
  IovecUploadSource(const struct iovec *iov, int iovcnt);
  uint64_t size() const override {
    return size_;
  }
  ssize_t pread(void *buf, size_t n, uint64_t offset) override;
  const struct iovec *raw_iov(int *iovcnt) const override {
    if (iovcnt) *iovcnt = static_cast<int>(iov_.size());
    return iov_.empty() ? nullptr : iov_.data();
  }

 private:
  std::vector<struct iovec> iov_;
  uint64_t size_ = 0;
};

// Body backed by a slice of a local file.
class FdUploadSource : public UploadSource {
 public:
  FdUploadSource(int fd, off_t offset, uint64_t size)
      : fd_(fd), offset_(offset), size_(size) {}
  uint64_t size() const override {
    return size_;
  }
  ssize_t pread(void *buf, size_t n, uint64_t offset) override;
  int raw_fd() const override {
    return fd_;
  }
  off_t raw_offset() const override {
    return offset_;
  }

 private:
  int fd_;
  off_t offset_;
  uint64_t size_;
};

// Destination for a successful (2xx) download body.
class ResponseSink {
 public:
  virtual ~ResponseSink() = default;
  // Discards data written by a previous attempt.
  virtual void reset() = 0;
  // Returns the number of bytes accepted or a negative errno.
  virtual ssize_t write(const void *buf, size_t n) = 0;
  // Optional zero-extra-copy direct write span (e.g. IovecSink). When this
  // returns true, transports may read directly into (*buf, *len) and commit
  // the actual bytes written via advance_written(n) without a staging copy.
  virtual bool next_writable_span(void ** /*buf*/, size_t * /*len*/) {
    return false;
  }
  virtual void advance_written(size_t /*n*/) {}
  // Optional underlying local file descriptor for kernel splice() zero-copy
  // downloads into SparseReadCache. Returns -1 when not fd-backed.
  virtual int raw_fd() const {
    return -1;
  }
  virtual off_t raw_write_offset() const {
    return 0;
  }
  virtual uint64_t remaining_capacity() const {
    return 0;
  }
};

class IovecSink : public ResponseSink {
 public:
  IovecSink(const struct iovec *iov, int iovcnt) : iov_(iov), iovcnt_(iovcnt) {}
  void reset() override {
    written_ = 0;
    cur_idx_ = 0;
    cur_off_ = 0;
  }
  ssize_t write(const void *buf, size_t n) override;
  bool next_writable_span(void **buf, size_t *len) override;
  void advance_written(size_t n) override;
  uint64_t written() const {
    return written_;
  }

 private:
  void skip_empty();
  const struct iovec *iov_;
  int iovcnt_;
  uint64_t written_ = 0;
  int cur_idx_ = 0;
  size_t cur_off_ = 0;
};

class FdSink : public ResponseSink {
 public:
  FdSink(int fd, off_t offset, uint64_t capacity)
      : fd_(fd), offset_(offset), capacity_(capacity) {}
  void reset() override {
    written_ = 0;
  }
  ssize_t write(const void *buf, size_t n) override;
  int raw_fd() const override {
    return fd_;
  }
  off_t raw_write_offset() const override {
    return offset_ + static_cast<off_t>(written_);
  }
  uint64_t remaining_capacity() const override {
    return capacity_ > written_ ? (capacity_ - written_) : 0;
  }
  void advance_written(size_t n) override {
    written_ += n;
  }
  uint64_t written() const {
    return written_;
  }

 private:
  int fd_;
  off_t offset_;
  uint64_t capacity_;
  uint64_t written_ = 0;
};

// P21 (P1-2, TosFuse 2c2a3ba0f): OOM-safe char buffer allocation and direct
// zero-intermediate-buffer sink (256 KiB streaming chunk transfer unit).
inline constexpr size_t kDirectTransferChunkBytes = 256ULL * 1024;

inline bool try_allocate_char_buffer(size_t n, std::string *out) noexcept {
  if (!out) return false;
  try {
    out->clear();
    out->resize(n);
    return true;
  } catch (const std::bad_alloc &) {
    out->clear();
    out->shrink_to_fit();
    return false;
  } catch (...) {
    out->clear();
    return false;
  }
}

class DirectBufferSink : public ResponseSink {
 public:
  DirectBufferSink(char *buf, size_t capacity)
      : buf_(buf), capacity_(capacity) {}
  void reset() override { written_ = 0; }
  ssize_t write(const void *src, size_t n) override {
    if (!buf_ && n > 0) return -EINVAL;
    size_t avail = (written_ < capacity_) ? (capacity_ - written_) : 0;
    if (n > avail) {
      if (avail > 0) {
        std::memcpy(buf_ + written_, src, avail);
        written_ += avail;
      }
      // P26 (P0-13): Return non-retryable -EMSGSIZE on buffer overflow so HTTP
      // layers never waste retry attempts & backoff on deterministic overflow.
      return -EMSGSIZE;
    }
    if (n > 0) {
      std::memcpy(buf_ + written_, src, n);
      written_ += n;
    }
    return static_cast<ssize_t>(n);
  }
  bool next_writable_span(void **buf, size_t *len) override {
    if (!buf_ || written_ >= capacity_) return false;
    *buf = buf_ + written_;
    *len = capacity_ - written_;
    return true;
  }
  void advance_written(size_t n) override {
    written_ = std::min(capacity_, written_ + n);
  }
  bool supports_direct_buffer() const { return buf_ != nullptr; }
  size_t written() const { return written_; }
  size_t capacity() const { return capacity_; }

 private:
  char *buf_ = nullptr;
  size_t capacity_ = 0;
  size_t written_ = 0;
};

struct HttpHeader {
  std::string name;
  std::string value;
};

struct HttpRequest {
  HttpMethod method = HttpMethod::kGet;
  std::string url;
  std::vector<HttpHeader> headers;

  // Request body: an inline string, or a slice of an UploadSource. When
  // neither is set no body is sent unless send_empty_body is true, which
  // sends "Content-Length: 0" (required for e.g. empty PUT uploads).
  std::string body;
  UploadSource *body_source = nullptr;
  uint64_t body_offset = 0;
  uint64_t body_size = 0;
  bool send_empty_body = false;

  bool follow_redirects = true;
  // Attach the OAuth bearer token. Pre-authenticated URLs (OneDrive upload
  // sessions, download redirects) must not receive it.
  bool authenticated = true;
  // Whether auth-error responses should trigger forced OAuth token refresh.
  // Disabled on best-effort Cookie/non-xpan probe endpoints so expected auth
  // rejections do not burn rotating refresh tokens.
  bool allow_auth_refresh = true;
  // Whether multi-SA quota errors may rotate the active Google Service Account.
  // Disabled on resumable upload session_url PUTs, which are sticky to the SA
  // that initiated the session.
  bool allow_sa_rotation = true;
  // Opt-in gzip compression for buffered JSON metadata responses (sends
  // "Accept-Encoding: gzip" and transparently inflates gzip bodies). Ignored
  // when streaming raw bytes into a ResponseSink.
  bool accept_gzip = false;
  // Optional per-request timeout override in microseconds (0 inherits the
  // transport default timeout).
  uint64_t timeout_us = 0;
  // Optional per-request connect timeout override in microseconds (0 uses
  // min(timeout_ms, 30000)).
  uint64_t connect_timeout_us = 0;
  // Optional low-speed stall abort thresholds (bytes/sec and seconds).
  // When 0, large/streaming transfers inherit PhotonTransportOptions defaults.
  uint64_t low_speed_limit_bps = 0;
  uint64_t low_speed_time_sec = 0;
  // Optional cooperative cancellation token checked during connect/I/O/backoff.
  CancelTokenPtr cancel_token;
  // Priority hint: background prefetch/read-ahead/sync yields to foreground
  // FUSE operations in TpsPacer when paced.
  bool is_background = false;
  // Marks an explicitly idempotent POST (e.g., pre-generated Google Drive ID,
  // read-only search/batch queries) where transport-level / network-error
  // retry is safe even after the body may have been transmitted (H20).
  bool idempotent_post = false;
  // P41-7: Disables ALL inner retries inside CloudApiBase::execute() (including
  // pre_send_safe and HTTP 429) for callers like S3Api::send_s3() that own the
  // outer retry loop and must re-sign SigV4 timestamps on every retry.
  bool disable_inner_retries = false;
  // Number of TpsPacer quota tokens consumed by this request (>1 for Google
  // Drive /batch/drive/v3 requests whose sub-requests count individually).
  uint32_t batch_cost = 1;

  // Successful (2xx) bodies are streamed here when set; otherwise they are
  // buffered in HttpResponse::body.
  ResponseSink *sink = nullptr;

  void add_header(std::string name, std::string value) {
    headers.push_back({std::move(name), std::move(value)});
  }
};

struct HttpResponse {
  int status = 0;
  std::vector<HttpHeader> headers;
  std::string body;
  // Bytes streamed into HttpRequest::sink.
  uint64_t sink_bytes = 0;
  // Number of HTTP 3xx redirect hops automatically followed by the transport.
  uint32_t redirects_followed = 0;
  // Set by transports when a negative-errno failure unambiguously occurred on
  // a stale/draining pooled connection before the remote server could have
  // committed the request, making retry safe even on non-idempotent POSTs.
  bool transport_pre_send_error = false;

  // Case-insensitive header lookup. Returns an empty view when absent.
  std::string_view header(std::string_view name) const;
  // P33-18 (TosFuse Singleton()): Returns false if >1 header with `name`
  // exists (rejecting ambiguous duplicate ETag/Content-Length/Content-Range).
  // Sets `*out` to empty view when absent (returns true).
  bool singleton_header(std::string_view name, std::string_view *out) const;
  bool ok() const {
    return status >= 200 && status < 300;
  }
  void clear() {
    status = 0;
    headers.clear();
    body.clear();
    sink_bytes = 0;
    redirects_followed = 0;
    transport_pre_send_error = false;
  }
};

struct HttpTransportStats {
  uint64_t total_requests = 0;
  uint64_t http3_requests = 0;
  uint64_t http2_requests = 0;
  uint64_t http1_requests = 0;
  uint64_t direct_iov_reads = 0;
  uint64_t direct_iov_bytes = 0;
  uint64_t pool_buf_hits = 0;
  uint64_t pool_buf_misses = 0;
  uint64_t zero_copy_sendfile_bytes = 0;
  uint64_t zero_copy_splice_bytes = 0;
  uint64_t zero_copy_msg_tx_bytes = 0;
  uint64_t ktls_connections = 0;
  uint64_t curl_shards = 0;
  uint64_t early_data_requests = 0;
  uint64_t slow_warn_requests = 0;   // >= 500ms
  uint64_t slow_error_requests = 0;  // >= 2000ms
  uint64_t stale_conn_retries = 0;   // immediate fresh-connect retries
};

// Snapshot of a failed HTTP transport attempt used to decide whether a
// connection-reset error came from a stale/draining pooled connection and
// whether retrying on a fresh connection is guaranteed duplicate-free.
struct TransportErrorDisposition {
  bool connection_reused = false;         // CURLINFO_NUM_CONNECTS == 0
  bool is_connection_reset_like = false;  // SEND/RECV/GOT_NOTHING/HTTP2/HTTP3
  bool is_send_phase_error = false;       // CURLE_SEND_ERROR
  int http_status = 0;                    // CURLINFO_RESPONSE_CODE
  uint64_t expected_body_bytes = 0;       // req.body.size() or req.body_size
  uint64_t request_bytes_sent = 0;        // CURLINFO_REQUEST_SIZE
  uint64_t upload_bytes_sent = 0;         // max(CURLINFO_SIZE_UPLOAD_T, read_pos)
  uint64_t download_bytes_recv = 0;       // CURLINFO_SIZE_DOWNLOAD_T
  std::string_view error_detail;          // transport errbuf
};

inline bool is_quic_draining_send_error(const TransportErrorDisposition &d) {
  if (!d.is_send_phase_error || d.http_status != 0 ||
      d.download_bytes_recv != 0) {
    return false;
  }
  if (d.error_detail.find("ngtcp2_conn_writev_stream") ==
      std::string_view::npos) {
    return false;
  }
  return d.error_detail.find("ERR_DRAINING") != std::string_view::npos ||
         d.error_detail.find("ERR_CLOSING") != std::string_view::npos ||
         d.error_detail.find("ERR_IDLE_CLOSE") != std::string_view::npos;
}

// Strict duplicate-free predicate for non-idempotent requests (e.g. POST
// without pre-generated IDs): true ONLY when a reused pooled connection failed
// with zero response bytes AND either zero request/body bytes were sent OR
// ngtcp2 rejected stream transmission locally due to QUIC draining/closing
// before the full request body could have been sent.
inline bool is_unambiguous_pre_send_stale_conn_error(
    const TransportErrorDisposition &d) {
  if (!d.connection_reused || !d.is_connection_reset_like ||
      d.http_status != 0 || d.download_bytes_recv != 0) {
    return false;
  }
  if (d.request_bytes_sent == 0 && d.upload_bytes_sent == 0) {
    return true;
  }
  if (is_quic_draining_send_error(d) &&
      (d.upload_bytes_sent == 0 ||
       (d.expected_body_bytes > 0 &&
        d.upload_bytes_sent < d.expected_body_bytes))) {
    return true;
  }
  return false;
}

// Predicate for idempotent requests (GET/HEAD/PUT/PATCH/DELETE or POST with
// idempotent_post=true): true whenever a reused pooled connection reset or
// drained before any HTTP response arrived.
inline bool is_retryable_stale_reused_conn_error(
    const TransportErrorDisposition &d) {
  return d.connection_reused && d.is_connection_reset_like &&
         d.http_status == 0 && d.download_bytes_recv == 0;
}

// P30 (P1): Tiered HTTP slow-request thresholds & DeleteObject deadline clamp.
inline constexpr uint64_t kHttpSlowWarnUs = 500ULL * 1000;
inline constexpr uint64_t kHttpSlowErrorUs = 2000ULL * 1000;
// P42-3: Bulk-transfer and TTFB slow-request thresholds so healthy 32-64 MiB
// uploads/downloads never trigger false LOG_ERROR storms.
inline constexpr uint64_t kHttpBulkSlowWarnUs = 10ULL * 1000 * 1000;
inline constexpr uint64_t kHttpBulkSlowErrorUs = 60ULL * 1000 * 1000;
inline constexpr uint64_t kHttpTtfbSlowWarnUs = 2ULL * 1000 * 1000;
inline constexpr uint64_t kHttpTtfbSlowErrorUs = 10ULL * 1000 * 1000;
inline constexpr uint64_t kDefaultDeleteDeadlineCapUs = 10ULL * 1000 * 1000;

inline uint64_t clamp_delete_deadline_us(uint64_t requested_timeout_us,
                                         uint64_t remaining_budget_us) {
  uint64_t eff = (requested_timeout_us > 0) ? requested_timeout_us
                                            : kDefaultDeleteDeadlineCapUs;
  if (remaining_budget_us > 0 && remaining_budget_us < eff) {
    eff = remaining_budget_us;
  }
  return std::max<uint64_t>(eff, 100000ULL);  // floor 100ms
}

// P30 (P1): Cross-mount SharedCurlPool keyed strictly by
// `(proto, host, port, tls_verify, dns_policy)` (inspired by TosFuse
// ids-shared-pool.md) so distinct hosts sharing an IP or distinct TLS/DNS
// policies NEVER share TLS session/connection pools, with ConnectionPoolStats.
struct SharedCurlPoolKey {
  std::string proto;       // "http" or "https"
  std::string host;        // lowercase hostname (SNI identity)
  uint16_t port = 0;
  bool tls_verify = true;
  std::string dns_policy;    // "ipv4", "ipv6", "dual", or custom resolver tag
  std::string ca_file_hash;  // P41-9: Partition pools across custom CA bundles
  std::string proxy;         // P41-9: Partition pools across HTTP/SOCKS proxies

  std::string canonical_key() const {
    std::string out = proto + "|" + host + "|" + std::to_string(port) + "|" +
                      (tls_verify ? "verify1" : "verify0") + "|" + dns_policy;
    if (!ca_file_hash.empty() || !proxy.empty()) {
      out += "|" + ca_file_hash + "|" + proxy;
    }
    return out;
  }

  static SharedCurlPoolKey from_url(std::string_view url, bool tls_verify,
                                    std::string_view dns_policy = "dual",
                                    std::string_view ca_file_hash = {},
                                    std::string_view proxy = {}) {
    SharedCurlPoolKey k;
    k.tls_verify = tls_verify;
    k.dns_policy = std::string(dns_policy.empty() ? "dual" : dns_policy);
    k.ca_file_hash = std::string(ca_file_hash);
    k.proxy = std::string(proxy);
    size_t sp = url.find("://");
    std::string_view rest = url;
    if (sp != std::string_view::npos) {
      k.proto.assign(url.data(), sp);
      for (char &c : k.proto) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
      }
      rest = url.substr(sp + 3);
    } else {
      k.proto = "https";
    }
    size_t auth_end = rest.find_first_of("/?#");
    std::string_view auth =
        (auth_end == std::string_view::npos) ? rest : rest.substr(0, auth_end);
    size_t at = auth.rfind('@');
    if (at != std::string_view::npos) auth = auth.substr(at + 1);
    uint16_t def_port = (k.proto == "http") ? 80u : 443u;
    k.port = def_port;
    if (!auth.empty() && auth.front() == '[') {
      size_t cb = auth.find(']');
      if (cb != std::string_view::npos) {
        k.host.assign(auth.data(), cb + 1);
        if (cb + 1 < auth.size() && auth[cb + 1] == ':') {
          unsigned long p = std::strtoul(
              std::string(auth.substr(cb + 2)).c_str(), nullptr, 10);
          if (p > 0 && p <= 65535) k.port = static_cast<uint16_t>(p);
        }
      }
    } else {
      size_t colon = auth.rfind(':');
      if (colon != std::string_view::npos) {
        k.host.assign(auth.data(), colon);
        unsigned long p = std::strtoul(
            std::string(auth.substr(colon + 1)).c_str(), nullptr, 10);
        if (p > 0 && p <= 65535) k.port = static_cast<uint16_t>(p);
      } else {
        k.host.assign(auth.data(), auth.size());
      }
    }
    for (char &c : k.host) {
      if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return k;
  }
};

struct ConnectionPoolStats {
  uint64_t active_leases = 0;
  uint64_t idle_handles = 0;
  uint64_t reuse_hits = 0;
  uint64_t new_creations = 0;
  uint64_t saturation_events = 0;
  uint64_t wait_events = 0;
  uint64_t wait_total_us = 0;
  size_t partition_count = 0;
};

class SharedCurlPool {
 public:
  static SharedCurlPool &global() {
    static SharedCurlPool inst;
    return inst;
  }

  explicit SharedCurlPool(size_t max_per_partition = 64)
      : max_per_partition_(std::max<size_t>(1, max_per_partition)) {}

  // Acquires an opaque pooled handle token (`handle_id`) strictly isolated to
  // `key` = `(proto, host, port, tls_verify, dns_policy)`. Returns true on
  // acquisition; sets `*reused_out` when reusing an idle handle from the same
  // partition; sets `*saturated_out` and returns false when partition cap hit.
  bool acquire_slot(const SharedCurlPoolKey &key, uint64_t *handle_id_out,
                    bool *reused_out = nullptr,
                    uint64_t wait_us_recorded = 0) {
    if (reused_out) *reused_out = false;
    const std::string pkey = key.canonical_key();
    std::lock_guard<std::mutex> lk(mu_);
    if (wait_us_recorded > 0) {
      wait_events_++;
      wait_total_us_ += wait_us_recorded;
    }
    auto &part = partitions_[pkey];
    if (!part.idle_ids.empty()) {
      uint64_t id = part.idle_ids.back();
      part.idle_ids.pop_back();
      part.active++;
      active_leases_++;
      idle_handles_--;
      reuse_hits_++;
      if (handle_id_out) *handle_id_out = id;
      if (reused_out) *reused_out = true;
      return true;
    }
    if (part.active >= max_per_partition_) {
      saturation_events_++;
      return false;
    }
    uint64_t id = next_handle_id_++;
    part.active++;
    active_leases_++;
    new_creations_++;
    if (handle_id_out) *handle_id_out = id;
    return true;
  }

  // P38-5: Blocking partition-aware acquisition with bounded timeout; waits on
  // `cv_` until a slot frees up and records real wait_events / wait_total_us.
  bool acquire_slot_blocking(const SharedCurlPoolKey &key, uint64_t timeout_ms,
                             uint64_t *handle_id_out,
                             bool *reused_out = nullptr) {
    if (reused_out) *reused_out = false;
    const std::string pkey = key.canonical_key();
    std::unique_lock<std::mutex> lk(mu_);
    auto try_take_locked = [&]() -> bool {
      auto &part = partitions_[pkey];
      if (!part.idle_ids.empty()) {
        uint64_t id = part.idle_ids.back();
        part.idle_ids.pop_back();
        part.active++;
        active_leases_++;
        idle_handles_--;
        reuse_hits_++;
        if (handle_id_out) *handle_id_out = id;
        if (reused_out) *reused_out = true;
        return true;
      }
      if (part.active < max_per_partition_) {
        uint64_t id = next_handle_id_++;
        part.active++;
        active_leases_++;
        new_creations_++;
        if (handle_id_out) *handle_id_out = id;
        return true;
      }
      return false;
    };
    if (try_take_locked()) return true;
    if (timeout_ms == 0) {
      saturation_events_++;
      return false;
    }
    const auto t0 = std::chrono::steady_clock::now();
    const auto deadline = t0 + std::chrono::milliseconds(timeout_ms);
    bool got = false;
    if (is_on_photon_thread()) {
      // P42-1: Never park a Photon vCPU on std::condition_variable::wait_until.
      while (true) {
        lk.unlock();
        sleep_us(1000);
        lk.lock();
        if (try_take_locked()) {
          got = true;
          break;
        }
        if (std::chrono::steady_clock::now() >= deadline) break;
      }
    } else {
      got = cv_.wait_until(lk, deadline, [&]() { return try_take_locked(); });
    }
    const uint64_t waited_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - t0)
            .count());
    wait_events_++;
    wait_total_us_ += waited_us;
    if (!got) {
      saturation_events_++;
    }
    return got;
  }

  void release_slot(const SharedCurlPoolKey &key, uint64_t handle_id,
                    bool keep_reusable = true) {
    const std::string pkey = key.canonical_key();
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = partitions_.find(pkey);
      if (it == partitions_.end()) return;
      if (it->second.active > 0) {
        it->second.active--;
        if (active_leases_ > 0) active_leases_--;
      }
      if (keep_reusable && handle_id != 0 &&
          it->second.idle_ids.size() < max_per_partition_) {
        it->second.idle_ids.push_back(handle_id);
        idle_handles_++;
      }
    }
    cv_.notify_all();
  }

  ConnectionPoolStats stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    return ConnectionPoolStats{active_leases_,     idle_handles_,
                               reuse_hits_,        new_creations_,
                               saturation_events_, wait_events_,
                               wait_total_us_,     partitions_.size()};
  }

  void clear_for_test() {
    std::lock_guard<std::mutex> lk(mu_);
    partitions_.clear();
    active_leases_ = 0;
    idle_handles_ = 0;
    reuse_hits_ = 0;
    new_creations_ = 0;
    saturation_events_ = 0;
    wait_events_ = 0;
    wait_total_us_ = 0;
  }

 private:
  struct Partition {
    size_t active = 0;
    std::vector<uint64_t> idle_ids;
  };
  size_t max_per_partition_;
  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::unordered_map<std::string, Partition> partitions_;
  uint64_t next_handle_id_ = 1;
  uint64_t active_leases_ = 0;
  uint64_t idle_handles_ = 0;
  uint64_t reuse_hits_ = 0;
  uint64_t new_creations_ = 0;
  uint64_t saturation_events_ = 0;
  uint64_t wait_events_ = 0;
  uint64_t wait_total_us_ = 0;
};

// Sends one HTTP request. Implementations do not retry on HTTP status codes;
// that is the caller's policy. Returns 0 when any HTTP response arrived and a
// negative errno when the request could not be completed.
class IHttpTransport {
 public:
  virtual ~IHttpTransport() = default;
  virtual int send(HttpRequest &req, HttpResponse &resp) = 0;
  virtual HttpTransportStats transport_stats() const {
    return {};
  }
  // True if send() may safely be invoked concurrently from multiple OS threads
  // (e.g., CurlHttpTransport / mocks). PhotonHttpTransport is bound to one
  // Photon vCPU and only supports cooperative Photon-coroutine hedging (H21).
  virtual bool is_thread_safe_for_hedging() const {
    return true;
  }
};

// Redacts sensitive components from an HTTP(S) URL before logging: strips
// query string and fragment (e.g. Baidu access_token, signed CDN params) and
// masks embedded userinfo credentials (user:pass@).
std::string redact_http_url(std::string_view url);

// Extracts normalized lowercase origin ("scheme://host" or
// "scheme://host:non-default-port") for cross-origin redirect checks.
std::string extract_http_origin(std::string_view url);

// Resolves a redirect Location header against base_url. Rejects non-HTTP(S)
// target schemes (returns empty string).
std::string resolve_http_redirect_url(std::string_view base_url,
                                      std::string_view location);

// Strips credential-bearing headers (Authorization, Proxy-Authorization,
// Cookie) when following a redirect across origins or scheme downgrades.
void strip_cross_origin_auth_headers(std::vector<HttpHeader> *headers);

// Resolves a usable CA bundle file path: configured -> $SSL_CERT_FILE ->
// common Linux/macOS system CA bundle locations. Returns "" if none readable.
std::string detect_ca_bundle(const std::string &configured_ca);

// Inflates a gzip-compressed HTTP payload into *out with a strict output cap
// to guard against decompression bombs. Returns 0, -EFBIG, or -EPROTO.
int gzip_decompress(std::string_view compressed, size_t max_output_bytes,
                    std::string *out);

class SharedEndpointResolver;

struct PhotonTransportOptions {
  uint64_t timeout_us = 60ULL * 1000 * 1000;
  // Stall detection thresholds applied to large/streaming transfers (>= 1 MiB
  // upload bodies or ResponseSink downloads) when HttpRequest::timeout_us == 0,
  // so healthy long transfers are not killed by a fixed 60s wall-clock ceiling.
  uint64_t low_speed_limit_bps = 1024;
  uint64_t low_speed_time_sec = 60;
  // Optional GCSFuse-style dynamic read-stall timeout in seconds for bulk GET
  // streams (0 = disabled; when > 0, aborts stalled downloads with -ETIMEDOUT
  // so CloudApiBase retries on a fresh connection).
  uint64_t read_stall_timeout_sec = 0;
  uint64_t connection_idle_expiration_us = 0;
  std::string user_agent;
  std::string proxy;
  // Verify the server certificate chain against ca_file (defaults to
  // $SSL_CERT_FILE). Disable only for local testing.
  bool verify_peer = true;
  std::string ca_file;
  // Allowed IP address families. When both are enabled, IPv4 is tried before
  // IPv6 (with automatic fallback on connect failure) so dual-stack cloud APIs
  // do not stall on hosts whose IPv6 route is blackholed.
  bool enable_ipv4 = true;
  bool enable_ipv6 = true;
  // Error bodies larger than this are truncated.
  size_t max_buffered_body = 16 * 1024 * 1024;
  // Optional per-request socket speed ceilings in bytes/sec (0 = unlimited).
  uint64_t max_send_speed = 0;
  uint64_t max_recv_speed = 0;
  // Opt-in HTTP/3 (QUIC) on libcurl transport with graceful HTTP/2 fallback.
  bool enable_http3 = false;
  // P1-3: Happy Eyeballs v2 (RFC 8305) 250ms staggered dual-stack racing and
  // HTTP/3 0-RTT Early Data (CURLSSLOPT_EARLYDATA) on idempotent GET/HEAD.
  bool happy_eyeballs = false;
  bool http3_early_data = false;
  // High-speed network tuning (P0/P1/P2):
  // Reusable I/O buffer size in bytes (default 256 KiB; range 64 KiB..4 MiB).
  size_t io_buffer_size = 256 * 1024;
  // Per-host and total cached connection limits (used by libcurl multi).
  uint32_t max_host_connections = 16;
  uint32_t max_cached_connections = 64;
  // Number of native-epoll CURLM shard threads per CurlHttpTransport (1..16).
  uint32_t curl_multi_shards = 1;
  // Set TCP_NODELAY on sockets (true by default).
  bool tcp_nodelay = true;
  // Optional SO_RCVBUF / SO_SNDBUF overrides in bytes (0 = OS auto-tune).
  uint32_t sock_rcvbuf = 0;
  uint32_t sock_sndbuf = 0;
  // Optional comma-separated local source IPs for multi-NIC striping.
  std::vector<std::string> bind_ips;
  // When true (e.g. intranet high-bandwidth profile), large bulk transfers use
  // parallel HTTP/1.1 TCP flows instead of multiplexing onto one HTTP/2 socket
  // so traffic spreads across NIC RSS queues and TCP congestion windows.
  bool bulk_use_http1 = false;
  // Opt-in Linux kernel TLS (kTLS) offload when supported by kernel + TLS lib.
  bool enable_ktls = false;
  // Enable kernel zero-copy sendfile() (upload) & splice() (FdSink download)
  // on plaintext HTTP transfers >= 256 KiB without speed caps or proxy.
  bool enable_zero_copy = true;
  // P2-1: Enable SO_ZEROCOPY / MSG_ZEROCOPY on bulk plaintext HTTP memory
  // uploads (>= 256 KiB) with MSG_ERRQUEUE completion draining.
  bool enable_net_zerocopy_tx = false;
  // Enable client-side TLS session ticket resumption in PhotonHttpTransport.
  bool tls_session_cache = true;
  // Optional process-wide DNS cache + EWMA RTT EndpointSelector shared across
  // all per-vCPU PhotonHttpTransport instances.
  std::shared_ptr<SharedEndpointResolver> shared_resolver;
  // P39-1: Configurable DNS cache TTL in seconds (passed to libcurl
  // CURLOPT_DNS_CACHE_TIMEOUT; default 60s).
  uint64_t dns_cache_timeout_sec = 60;
};

// Parses a comma/whitespace-separated list of local IPv4/IPv6 source addresses.
std::vector<std::string> parse_bind_ips_csv(std::string_view csv);

// Probes whether the running Linux kernel supports TCP_ULP "tls" (kTLS).
bool kernel_tls_supported();

// Returns true when this binary was compiled against an OpenSSL build with
// SSL_OP_ENABLE_KTLS (e.g. OpenSSL 3.x with -DOSSFS_USE_SYSTEM_OPENSSL=ON).
bool photon_ktls_compiled_in();

// Releases idle slabs from the shared HTTP IoBufferPool down to target_bytes
// (default 0 = release all idle slabs) under memory pressure. Returns bytes freed.
size_t trim_io_buffer_pool(size_t target_bytes = 0);
size_t io_buffer_pool_bytes();

// P1-3 Happy Eyeballs v2 (RFC 8305) helpers:
// Interleaves IPv6 and IPv4 address strings (preferring IPv6 first by default)
// and races non-blocking TCP connects staggered by stagger_ms (default 250ms),
// returning the first connected socket fd (with O_CLOEXEC) or negative errno.
std::vector<std::string> interleave_happy_eyeballs_ips(
    const std::vector<std::string> &ips, bool prefer_ipv6 = true);
int happy_eyeballs_connect_tcp(const std::vector<std::string> &ordered_ips,
                               uint16_t port, uint64_t timeout_us,
                               uint64_t stagger_ms = 250,
                               std::string *connected_ip_out = nullptr);

// Latency- and failure-aware endpoint selector for multi-IP DNS records
// (e.g. Baidu d.pcs.baidu.com / nd7.baidupcs.com, Graph/Google CDNs).
// Tracks EWMA request RTT and temporary failure cooldowns per endpoint key so
// requests route to the fastest healthy IP instead of blind round-robin.
class EndpointSelector {
 public:
  explicit EndpointSelector(uint64_t fail_cooldown_us = 30ULL * 1000 * 1000)
      : fail_cooldown_us_(fail_cooldown_us) {}

  // Returns an index in [0, keys.size()) passing allow (when set), or
  // keys.size() if none match. Explores unmeasured healthy endpoints once, then
  // chooses the lowest-EWMA healthy endpoint (re-probing periodically).
  size_t select(const std::vector<std::string> &keys, uint64_t now_us,
                const std::function<bool(size_t)> &allow = nullptr);
  void report_success(const std::string &key, uint64_t rtt_us);
  void report_failure(const std::string &key, uint64_t now_us);
  void clear();

 private:
  static constexpr size_t kMaxEntries = 1024;
  struct Stats {
    double ewma_rtt_us = 0.0;
    uint64_t samples = 0;
    uint64_t fail_until_us = 0;
    uint64_t last_used_us = 0;
  };
  void prune_if_needed();
  uint64_t fail_cooldown_us_;
  uint64_t pick_count_ = 0;
  std::unordered_map<std::string, Stats> stats_;
};

// Process-wide thread-safe DNS cache and latency-aware EndpointSelector shared
// across all per-vCPU PhotonHttpTransport instances. Never holds mu_ across
// blocking DNS lookups so Photon cooperative coroutines are never stalled.
class SharedEndpointResolver {
 public:
  explicit SharedEndpointResolver(
      uint64_t dns_ttl_us = 300ULL * 1000 * 1000,
      uint64_t fail_cooldown_us = 30ULL * 1000 * 1000);
  ~SharedEndpointResolver();

  uint64_t dns_fetch_count() const {
    return dns_fetches_.load(std::memory_order_relaxed);
  }
  uint64_t event_wakeups() const {
    return event_wakeups_.load(std::memory_order_relaxed);
  }
  // P6-3: Non-blocking lookup of a cached healthy IP string (IPv4 or IPv6)
  // suitable for feeding libcurl CURLOPT_RESOLVE without blocking getaddrinfo.
  bool lookup_cached_ip(std::string_view host, bool allow_ipv4,
                        bool allow_ipv6, std::string *ip_out);
  // Seeds cached IPs directly for pre-warming or deterministic unit tests.
  void seed_host_ips(const std::string &host,
                     const std::vector<std::string> &ips,
                     uint64_t custom_ttl_us = 0);
  // P39-1: Records an observed resolved IP + RTT from Curl-only transfers so
  // SharedEndpointResolver stays warm and populated even without Photon HTTP.
  void observe_resolved_ip(const std::string &host, const std::string &ip,
                           bool ok, uint64_t rtt_us = 0,
                           uint64_t custom_ttl_us = 0);
  // Event-driven single-flight async resolve (zero 5ms polling sleep).
  bool resolve_host_async(const std::string &host, bool allow_ipv4,
                          bool allow_ipv6, std::string *ip_out,
                          uint64_t timeout_us = 10ULL * 1000 * 1000);
  size_t cache_size();
  void clear();

 private:
  friend class CloudDriveResolver;
  struct Impl;
  std::unique_ptr<Impl> impl_;
  std::atomic<uint64_t> dns_fetches_{0};
  std::atomic<uint64_t> event_wakeups_{0};
};

class CloudDriveResolver;

// IHttpTransport over the photon HTTP client. Must be created, used and
// destroyed on one photon vCPU (photon shares connection pools per vCPU).
class PhotonHttpTransport : public IHttpTransport {
 public:
  explicit PhotonHttpTransport(const PhotonTransportOptions &opts);
  ~PhotonHttpTransport() override;

  int send(HttpRequest &req, HttpResponse &resp) override;
  HttpTransportStats transport_stats() const override;
  bool is_thread_safe_for_hedging() const override {
    return false;
  }

 private:
  int send_once(HttpRequest &req, HttpResponse &resp, bool allow_zero_copy);
  int send_zero_copy_http(HttpRequest &req, HttpResponse &resp,
                          bool can_sendfile, bool can_splice,
                          bool *handled);
  PhotonTransportOptions opts_;
  // Non-owning cached TLSContext shared with Photon's thread_local PooledDialer
  // so destroying a PhotonHttpTransport never leaves dangling pointers in the
  // pooled TLS socket cache.
  photon::net::TLSContext *tls_ = nullptr;
  photon::net::http::Client *client_ = nullptr;
  CloudDriveResolver *resolver_ = nullptr;  // owned by client_
  std::atomic<uint64_t> total_requests_{0};
  std::atomic<uint64_t> http1_requests_{0};
  std::atomic<uint64_t> direct_iov_reads_{0};
  std::atomic<uint64_t> direct_iov_bytes_{0};
  std::atomic<uint64_t> pool_buf_hits_{0};
  std::atomic<uint64_t> pool_buf_misses_{0};
  std::atomic<uint64_t> zero_copy_sendfile_bytes_{0};
  std::atomic<uint64_t> zero_copy_splice_bytes_{0};
  std::atomic<uint64_t> zero_copy_msg_tx_bytes_{0};
  std::atomic<uint64_t> ktls_connections_{0};
  std::atomic<uint64_t> slow_warn_requests_{0};
  std::atomic<uint64_t> slow_error_requests_{0};
};

// Returns true when this binary was built with libcurl HTTP/2 transport support.
bool curl_http_transport_supported();

// P6-3: Returns true when libcurl was compiled with async DNS (CURL_VERSION_ASYNCHDNS,
// e.g. c-ares or threaded resolver) and optionally fills *ares_version_out.
bool curl_async_dns_supported(std::string *ares_version_out = nullptr);

// P21 (P1-5): Strict runtime c-ares check (returns true ONLY when libcurl was
// built with genuine c-ares, rejecting the threaded libc resolver vulnerable
// to curl#4852).
bool curl_cares_dns_supported(std::string *ares_version_out = nullptr);

// Creates a libcurl multi-handle IHttpTransport bridged non-blockingly onto
// Photon's CascadingEventEngine (with HTTP/2 ALPN multiplexing when enabled).
// Returns nullptr if libcurl support was not compiled in.
std::unique_ptr<IHttpTransport> new_curl_http_transport(
    const PhotonTransportOptions &opts, bool enable_http2 = true);

// P2-3: Pluggable custom IHttpTransport factory registry (enables enterprise
// RDMA / GPUDirect Storage / custom proxy gateways to register a transport
// selected via CloudDriveConfig::http_transport without modifying core code).
using CustomHttpTransportFactory = std::function<std::unique_ptr<IHttpTransport>(
    const PhotonTransportOptions &)>;
void register_custom_http_transport_factory(const std::string &name,
                                            CustomHttpTransportFactory factory);
void unregister_custom_http_transport_factory(const std::string &name);
bool has_custom_http_transport_factory(const std::string &name);
std::unique_ptr<IHttpTransport> create_custom_http_transport(
    const std::string &name, const PhotonTransportOptions &opts);

}  // namespace clouddrive
}  // namespace OssFileSystem

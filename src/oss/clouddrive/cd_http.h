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
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "cd_cancel_token.h"

namespace OssFileSystem {
namespace clouddrive {

enum class HttpMethod { kGet, kHead, kPost, kPut, kPatch, kDelete };

const char *http_method_name(HttpMethod m);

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
  // Optional total byte capacity limit (0 = unbounded). Transports may abort
  // upfront on HTTP 2xx Content-Length > capacity_limit() with -EMSGSIZE before
  // copying any response body bytes into the target buffer.
  virtual size_t capacity_limit() const {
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
      // P26 (P0-13) + P78 (G71-P2-01): Return non-retryable -EMSGSIZE on buffer
      // overflow WITHOUT partially copying overflowing bytes into buf_.
      return -EMSGSIZE;
    }
    if (n > 0) {
      std::memcpy(buf_ + written_, src, n);
      written_ += n;
    }
    return static_cast<ssize_t>(n);
  }
  size_t capacity_limit() const override { return capacity_; }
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
  // P46-7: When true, enforces an exact cumulative wall-clock deadline across
  // connection-pool wait, connect, and transfer (no +10s safety tail padding
  // and no transport-level retry).
  bool strict_deadline = false;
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
  // P51 (W11 / P1-14): Underlying libcurl CURLcode (0 == CURLE_OK) propagated
  // for exact InitErrorCode classification on startup failures.
  int curl_code = 0;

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
    curl_code = 0;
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

// P30 (P1) + P55 (P1-35): Runtime-configurable tiered HTTP slow-request
// thresholds & DeleteObject deadline clamp.
inline constexpr uint64_t kHttpSlowWarnUs = 500ULL * 1000;
inline constexpr uint64_t kHttpSlowErrorUs = 2000ULL * 1000;
inline constexpr uint64_t kHttpBulkSlowWarnUs = 10ULL * 1000 * 1000;
inline constexpr uint64_t kHttpBulkSlowErrorUs = 60ULL * 1000 * 1000;
inline constexpr uint64_t kHttpTtfbSlowWarnUs = 2ULL * 1000 * 1000;
inline constexpr uint64_t kHttpTtfbSlowErrorUs = 10ULL * 1000 * 1000;
inline constexpr uint64_t kDefaultDeleteDeadlineCapUs = 10ULL * 1000 * 1000;

struct HttpSlowThresholds {
  std::atomic<uint64_t> slow_warn_us{kHttpSlowWarnUs};
  std::atomic<uint64_t> slow_error_us{kHttpSlowErrorUs};
  std::atomic<uint64_t> bulk_slow_warn_us{kHttpBulkSlowWarnUs};
  std::atomic<uint64_t> bulk_slow_error_us{kHttpBulkSlowErrorUs};
  std::atomic<uint64_t> ttfb_slow_warn_us{kHttpTtfbSlowWarnUs};
  std::atomic<uint64_t> ttfb_slow_error_us{kHttpTtfbSlowErrorUs};

  static HttpSlowThresholds &global() {
    static HttpSlowThresholds inst;
    return inst;
  }
};

inline uint64_t clamp_delete_deadline_us(uint64_t requested_timeout_us,
                                         uint64_t remaining_budget_us) {
  uint64_t eff = (requested_timeout_us > 0) ? requested_timeout_us
                                            : kDefaultDeleteDeadlineCapUs;
  if (remaining_budget_us > 0 && remaining_budget_us < eff) {
    eff = remaining_budget_us;
  }
  return std::max<uint64_t>(eff, 100000ULL);  // floor 100ms
}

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

}  // namespace clouddrive
}  // namespace OssFileSystem

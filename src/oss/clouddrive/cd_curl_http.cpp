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

#include "cd_curl_pool.h"
#include "cd_photon_http.h"
#include "common/diagnostic_log.h"
#include "common/numa_affinity.h"

#ifdef OSSFS_HAVE_LIBCURL

#include <curl/curl.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <photon/io/fd-events.h>
#include <photon/thread/thread.h>
#include <strings.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include "cd_util.h"
#include "common/intrusive_mpsc.h"
#include "common/logger.h"
#include "metric/metrics.h"

namespace OssFileSystem {
namespace clouddrive {

namespace {

constexpr int kMaxRedirects = 8;
constexpr uint64_t kWakeEpollTag = 0xFFFFFFFFFFFFFFFFULL;

uint64_t steady_now_us() {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

// Best-effort GnuTLS kTLS pre-init setup: GnuTLS reads ktls=true from
// GNUTLS_SYSTEM_PRIORITY_FILE during gnutls_global_init() (inside
// curl_global_init()). Must be called before first curl_global_init().
void maybe_prepare_gnutls_ktls_env(bool enable_ktls) {
  if (!enable_ktls || !kernel_tls_supported()) return;
  if (std::getenv("GNUTLS_SYSTEM_PRIORITY_FILE") != nullptr) return;
  static std::once_flag once;
  std::call_once(once, []() {
    char path[] = "/tmp/ossfs2_gnutls_ktls_XXXXXX";
    int fd = ::mkstemp(path);
    if (fd < 0) return;
    (void)::fchmod(fd, 0600);
    static constexpr char kCfg[] = "[global]\nktls = true\n";
    ssize_t w = ::write(fd, kCfg, sizeof(kCfg) - 1);
    ::close(fd);
    if (w == static_cast<ssize_t>(sizeof(kCfg) - 1)) {
      ::setenv("GNUTLS_SYSTEM_PRIORITY_FILE", path, 0);
      // Keep the tiny 22-byte file until process exit so GnuTLS can re-read it.
      static std::string kept_path(path);
      std::atexit([]() {
        if (!kept_path.empty()) ::unlink(kept_path.c_str());
      });
    } else {
      ::unlink(path);
    }
  });
}

void ensure_curl_global_init(bool enable_ktls = false) {
  maybe_prepare_gnutls_ktls_env(enable_ktls);
  static std::once_flag once;
  std::call_once(once, []() { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

bool libcurl_ssl_is_openssl3() {
  static const bool is_ossl3 = []() {
    ensure_curl_global_init();
    const curl_version_info_data *vi = curl_version_info(CURLVERSION_NOW);
    if (!vi || !vi->ssl_version) return false;
    return std::strstr(vi->ssl_version, "OpenSSL/3") != nullptr;
  }();
  return is_ossl3;
}

bool libcurl_ssl_is_gnutls() {
  static const bool is_gtls = []() {
    ensure_curl_global_init();
    const curl_version_info_data *vi = curl_version_info(CURLVERSION_NOW);
    if (!vi || !vi->ssl_version) return false;
    return std::strstr(vi->ssl_version, "GnuTLS/") != nullptr;
  }();
  return is_gtls;
}

// Enables OpenSSL 3.x SSL_OP_ENABLE_KTLS (0x08) on libcurl's SSL_CTX even when
// ossfs2 itself compiled against OpenSSL 1.1.1 headers while system libcurl
// links libssl.so.3 dynamically.
CURLcode curl_openssl3_ktls_ctx_cb(CURL *, void *ssl_ctx, void *userptr) {
  auto *ktls_counter = static_cast<std::atomic<uint64_t> *>(userptr);
  using SetOptionsFn = uint64_t (*)(void *, uint64_t);
  static SetOptionsFn fn =
      reinterpret_cast<SetOptionsFn>(::dlsym(RTLD_DEFAULT, "SSL_CTX_set_options"));
  if (fn && ssl_ctx) {
    constexpr uint64_t kSslOpEnableKtls = 0x08ULL;
    fn(ssl_ctx, kSslOpEnableKtls);
    if (ktls_counter) ktls_counter->fetch_add(1, std::memory_order_relaxed);
  }
  return CURLE_OK;
}

struct CurlSockOptCfg {
  bool tcp_nodelay = true;
  uint32_t rcvbuf = 0;
  uint32_t sndbuf = 0;
};

int curl_sockopt_cb(void *clientp, curl_socket_t curlfd, curlsocktype purpose) {
  if (purpose != CURLSOCKTYPE_IPCXN || curlfd == CURL_SOCKET_BAD) {
    return CURL_SOCKOPT_OK;
  }
  auto *cfg = static_cast<const CurlSockOptCfg *>(clientp);
  if (!cfg) return CURL_SOCKOPT_OK;
  int nodelay = cfg->tcp_nodelay ? 1 : 0;
  (void)::setsockopt(curlfd, IPPROTO_TCP, TCP_NODELAY, &nodelay,
                     sizeof(nodelay));
  if (cfg->rcvbuf > 0) {
    int v = static_cast<int>(cfg->rcvbuf);
    (void)::setsockopt(curlfd, SOL_SOCKET, SO_RCVBUF, &v, sizeof(v));
  }
  if (cfg->sndbuf > 0) {
    int v = static_cast<int>(cfg->sndbuf);
    (void)::setsockopt(curlfd, SOL_SOCKET, SO_SNDBUF, &v, sizeof(v));
  }
  return CURL_SOCKOPT_OK;
}

// P41-9: Partition CURLSH by TLS verification policy + CA bundle content hash
// so insecure (`verify_peer=false`) or custom-CA mounts NEVER share TLS session
// tickets with strict `verify_peer=true` mounts!
class SharedCurlCache {
 public:
  static CURLSH *handle_for_fingerprint(bool verify_peer,
                                        std::string_view ca_fp) {
    static SharedCurlCache inst;
    return inst.get_or_create_by_fingerprint(verify_peer, ca_fp);
  }

  static CURLSH *handle_for(bool verify_peer, std::string_view ca_file) {
    return handle_for_fingerprint(verify_peer, compute_ca_fingerprint(ca_file));
  }

  static CURLSH *handle() { return handle_for_fingerprint(true, {}); }
  static std::string ca_fingerprint(std::string_view ca_file) {
    return compute_ca_fingerprint(ca_file);
  }

 private:
  struct Partition {
    CURLSH *sh = nullptr;
    std::mutex locks[16];
    Partition() = default;
    ~Partition() {
      if (sh) curl_share_cleanup(sh);
    }
  };

  static std::string compute_ca_fingerprint(std::string_view ca_file) {
    if (ca_file.empty()) return {};
    std::string p(ca_file);
    int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "path:" + p;
    unsigned char digest[SHA256_DIGEST_LENGTH] = {};
    unsigned int digest_len = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
      ::close(fd);
      return "path:" + p;
    }
    EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    char buf[4096];
    for (;;) {
      ssize_t rn = ::read(fd, buf, sizeof(buf));
      if (rn < 0 && errno == EINTR) continue;
      if (rn <= 0) break;
      EVP_DigestUpdate(ctx, buf, static_cast<size_t>(rn));
    }
    ::close(fd);
    EVP_DigestFinal_ex(ctx, digest, &digest_len);
    EVP_MD_CTX_free(ctx);
    static const char kHex[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(p.size() + 1 + SHA256_DIGEST_LENGTH * 2);
    hex += p;
    hex.push_back(':');
    for (unsigned char b : digest) {
      hex.push_back(kHex[(b >> 4) & 0x0f]);
      hex.push_back(kHex[b & 0x0f]);
    }
    return hex;
  }

  CURLSH *get_or_create_by_fingerprint(bool verify_peer,
                                       std::string_view ca_fp) {
    std::string key =
        std::string(verify_peer ? "v1|" : "v0|") + std::string(ca_fp);
    std::lock_guard<std::mutex> lk(mu_);
    auto it = parts_.find(key);
    if (it != parts_.end()) return it->second->sh;
    ensure_curl_global_init();
    auto part = std::make_unique<Partition>();
    part->sh = curl_share_init();
    if (!part->sh) return nullptr;
    curl_share_setopt(part->sh, CURLSHOPT_USERDATA, part.get());
    curl_share_setopt(part->sh, CURLSHOPT_LOCKFUNC, &lock_cb);
    curl_share_setopt(part->sh, CURLSHOPT_UNLOCKFUNC, &unlock_cb);
    curl_share_setopt(part->sh, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS);
    if (verify_peer) {
      curl_share_setopt(part->sh, CURLSHOPT_SHARE, CURL_LOCK_DATA_SSL_SESSION);
    }
    CURLSH *ret = part->sh;
    parts_.emplace(std::move(key), std::move(part));
    return ret;
  }

  static void lock_cb(CURL *, curl_lock_data data, curl_lock_access,
                      void *userptr) {
    auto *part = static_cast<Partition *>(userptr);
    part->locks[static_cast<size_t>(data) % 16].lock();
  }
  static void unlock_cb(CURL *, curl_lock_data data, void *userptr) {
    auto *part = static_cast<Partition *>(userptr);
    part->locks[static_cast<size_t>(data) % 16].unlock();
  }

  std::mutex mu_;
  std::unordered_map<std::string, std::unique_ptr<Partition>> parts_;
};

#ifdef CURL_VERSION_HTTP3
bool libcurl_supports_http3() {
  static const bool supported = []() {
    ensure_curl_global_init();
    const curl_version_info_data *vi = curl_version_info(CURLVERSION_NOW);
    return vi != nullptr && (vi->features & CURL_VERSION_HTTP3) != 0;
  }();
  return supported;
}
#else
[[maybe_unused]] bool libcurl_supports_http3() {
  return false;
}
#endif

bool header_name_eq(std::string_view a, std::string_view b) {
  return a.size() == b.size() &&
         strncasecmp(a.data(), b.data(), a.size()) == 0;
}

int curl_code_to_errno(CURLcode code) {
  switch (code) {
    case CURLE_OK:
      return 0;
    case CURLE_OPERATION_TIMEDOUT:
      return -ETIMEDOUT;
    case CURLE_COULDNT_CONNECT:
      return -ECONNREFUSED;
    case CURLE_COULDNT_RESOLVE_HOST:
    case CURLE_COULDNT_RESOLVE_PROXY:
      return -EHOSTUNREACH;
    case CURLE_SSL_CONNECT_ERROR:
    case CURLE_PEER_FAILED_VERIFICATION:
    case CURLE_SSL_CACERT_BADFILE:
    case CURLE_SSL_CERTPROBLEM:
    case CURLE_SSL_CIPHER:
    case CURLE_SSL_ISSUER_ERROR:
      return -EPROTO;
    case CURLE_GOT_NOTHING:
    case CURLE_RECV_ERROR:
    case CURLE_SEND_ERROR:
    case CURLE_SEND_FAIL_REWIND:
    case CURLE_PARTIAL_FILE:
    case CURLE_HTTP2:
    case CURLE_HTTP2_STREAM:
#if LIBCURL_VERSION_NUM >= 0x074400
    case CURLE_HTTP3:
#endif
      return -ECONNRESET;
    case CURLE_OUT_OF_MEMORY:
      return -ENOMEM;
    case CURLE_ABORTED_BY_CALLBACK:
      return -ECANCELED;
    default:
      return -EIO;
  }
}

struct RequestJob {
  CURL *easy = nullptr;
  const HttpRequest *req = nullptr;
  HttpResponse *resp = nullptr;
  size_t max_buffered_body = 16 * 1024 * 1024;
  bool accept_gzip_active = false;
  uint64_t body_read_pos = 0;
  bool sink_reset_done = false;
  bool status_checked = false;
  long cached_status = 0;
  int body_err = 0;
  CURLcode result = CURLE_OK;
  CURLMcode multi_err = CURLM_OK;
  long http_version = 0;
  long num_connects = 0;
  long request_size = 0;
  curl_off_t size_upload = 0;
  curl_off_t size_download = 0;
  std::string primary_ip;
  curl_off_t total_time_us = 0;
  curl_off_t starttransfer_time_us = 0;
  bool early_data_sent = false;
  bool in_multi = false;
  std::atomic<bool> cancel_requested{false};
  std::atomic<bool> finished{false};
  char errbuf[CURL_ERROR_SIZE] = {};
  std::atomic<uint64_t> last_progress_us{0};
  uint64_t read_stall_timeout_us = 0;
  curl_off_t last_xfer_bytes = 0;
  bool is_photon_waiter = false;
  photon::semaphore done_sem{0};
  std::mutex done_mu;
  std::condition_variable done_cv;

  void notify_done() {
    if (!finished.exchange(true, std::memory_order_acq_rel)) {
      if (is_photon_waiter) {
        done_sem.signal(1);
      } else {
        std::lock_guard<std::mutex> lk(done_mu);
        done_cv.notify_one();
      }
    }
  }
};

bool is_curl_connection_reset_like(CURLcode code) {
  switch (code) {
    case CURLE_GOT_NOTHING:
    case CURLE_RECV_ERROR:
    case CURLE_SEND_ERROR:
    case CURLE_HTTP2:
    case CURLE_HTTP2_STREAM:
#if LIBCURL_VERSION_NUM >= 0x074400
    case CURLE_HTTP3:
#endif
      return true;
    default:
      return false;
  }
}

TransportErrorDisposition build_error_disposition(const HttpRequest &req,
                                                  const HttpResponse &resp,
                                                  const RequestJob &job,
                                                  std::string_view err_detail) {
  TransportErrorDisposition d;
  d.connection_reused = (job.num_connects == 0);
  d.is_connection_reset_like = is_curl_connection_reset_like(job.result);
  d.is_send_phase_error = (job.result == CURLE_SEND_ERROR);
  d.http_status = resp.status;
  d.expected_body_bytes = !req.body.empty()
                              ? req.body.size()
                              : (req.body_source ? req.body_size : 0);
  d.request_bytes_sent =
      job.request_size > 0 ? static_cast<uint64_t>(job.request_size) : 0;
  uint64_t curl_ul =
      job.size_upload > 0 ? static_cast<uint64_t>(job.size_upload) : 0;
  d.upload_bytes_sent = std::max<uint64_t>(curl_ul, job.body_read_pos);
  d.download_bytes_recv =
      job.size_download > 0 ? static_cast<uint64_t>(job.size_download) : 0;
  d.error_detail = err_detail;
  return d;
}

int curl_xferinfo_cb(void *clientp, curl_off_t /*dltotal*/, curl_off_t dlnow,
                     curl_off_t /*ultotal*/, curl_off_t ulnow) {
  auto *job = static_cast<RequestJob *>(clientp);
  if (job->req->cancel_token && job->req->cancel_token->is_cancelled()) {
    job->body_err = -ECANCELED;
    return 1;
  }
  uint64_t now = steady_now_us();
  curl_off_t total = dlnow + ulnow;
  if (total > job->last_xfer_bytes) {
    job->last_xfer_bytes = total;
    job->last_progress_us.store(now, std::memory_order_relaxed);
  } else if (job->read_stall_timeout_us > 0) {
    uint64_t last = job->last_progress_us.load(std::memory_order_relaxed);
    if (last > 0 && now > last && (now - last) >= job->read_stall_timeout_us) {
      job->body_err = -ETIMEDOUT;
      return 1;
    }
  }
  return 0;
}

size_t curl_header_cb(char *buffer, size_t size, size_t nitems, void *userp) {
  size_t total = size * nitems;
  auto *job = static_cast<RequestJob *>(userp);
  std::string_view line(buffer, total);
  while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
    line.remove_suffix(1);
  }
  if (line.empty()) return total;
  if (line.size() >= 5 && strncasecmp(line.data(), "HTTP/", 5) == 0) {
    // New response block (e.g. after 100 Continue or proxy CONNECT).
    job->resp->headers.clear();
    job->status_checked = false;
    job->cached_status = 0;
    size_t sp = line.find(' ');
    if (sp != std::string_view::npos) {
      while (sp < line.size() && line[sp] == ' ') ++sp;
      long code = 0;
      size_t digits = 0;
      while (sp + digits < line.size() && line[sp + digits] >= '0' &&
             line[sp + digits] <= '9' && digits < 3) {
        code = code * 10 + (line[sp + digits] - '0');
        ++digits;
      }
      if (digits == 3) {
        job->cached_status = code;
        job->status_checked = true;
      }
    }
    return total;
  }
  size_t colon = line.find(':');
  if (colon != std::string_view::npos && colon > 0) {
    std::string_view name = line.substr(0, colon);
    std::string_view val = line.substr(colon + 1);
    while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
      val.remove_prefix(1);
    }
    while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) {
      val.remove_suffix(1);
    }
    job->resp->headers.push_back({std::string(name), std::string(val)});
    // P78 (G71-P2-01): Abort upfront on HTTP 2xx Content-Length exceeding
    // ResponseSink::capacity_limit() before any body bytes touch caller buffer.
    if (name.size() == 14 && strncasecmp(name.data(), "Content-Length", 14) == 0 &&
        job->req && job->req->sink != nullptr && job->status_checked &&
        job->cached_status >= 200 && job->cached_status < 300) {
      const size_t cap = job->req->sink->capacity_limit();
      if (cap > 0 && !val.empty()) {
        uint64_t cl = 0;
        bool valid_cl = true;
        for (char c : val) {
          if (c < '0' || c > '9') {
            valid_cl = false;
            break;
          }
          uint64_t d = static_cast<uint64_t>(c - '0');
          if (cl > (UINT64_MAX - d) / 10ULL) {
            cl = UINT64_MAX;
            break;
          }
          cl = cl * 10ULL + d;
        }
        if (valid_cl && cl > static_cast<uint64_t>(cap)) {
          job->body_err = -EMSGSIZE;
          return 0;
        }
      }
    }
  }
  return total;
}

size_t curl_write_cb(char *ptr, size_t size, size_t nmemb, void *userp) {
  size_t total = size * nmemb;
  if (total == 0) return 0;
  auto *job = static_cast<RequestJob *>(userp);
  if (job->req->cancel_token && job->req->cancel_token->is_cancelled()) {
    job->body_err = -ECANCELED;
    return 0;
  }
  job->last_progress_us.store(steady_now_us(), std::memory_order_relaxed);
  if (!job->status_checked) {
    curl_easy_getinfo(job->easy, CURLINFO_RESPONSE_CODE, &job->cached_status);
    job->status_checked = true;
  }
  bool ok = job->cached_status >= 200 && job->cached_status < 300;
  if (job->req->sink != nullptr && ok) {
    if (!job->sink_reset_done) {
      job->req->sink->reset();
      job->sink_reset_done = true;
    }
    ssize_t w = job->req->sink->write(ptr, total);
    if (w != static_cast<ssize_t>(total)) {
      job->body_err = (w < 0) ? static_cast<int>(w) : -EMSGSIZE;
      return 0;
    }
    job->resp->sink_bytes += total;
    return total;
  }

  // P49 (P0-A24, ByteFuse http_client.cc:370-386): Never silently truncate
  // HTTP 2xx response bodies (gzip OR non-gzip) exceeding max_buffered_body!
  // Only HTTP >= 400 error bodies are capped with silent truncation.
  if (ok && job->resp->body.size() + total > job->max_buffered_body) {
    job->body_err = -EFBIG;
    return 0;
  }
  if (job->resp->body.size() < job->max_buffered_body) {
    size_t room = job->max_buffered_body - job->resp->body.size();
    job->resp->body.append(ptr, std::min(total, room));
  }
  return total;
}

size_t curl_read_cb(char *buffer, size_t size, size_t nitems, void *userp) {
  auto *job = static_cast<RequestJob *>(userp);
  if (job->req->cancel_token && job->req->cancel_token->is_cancelled()) {
    job->body_err = -ECANCELED;
    return CURL_READFUNC_ABORT;
  }
  if (!job->req->body_source || job->body_read_pos >= job->req->body_size) {
    return 0;
  }
  job->last_progress_us.store(steady_now_us(), std::memory_order_relaxed);
  size_t max_bytes = size * nitems;
  uint64_t rem = job->req->body_size - job->body_read_pos;
  size_t take = static_cast<size_t>(std::min<uint64_t>(max_bytes, rem));
  ssize_t r = job->req->body_source->pread(
      buffer, take, job->req->body_offset + job->body_read_pos);
  if (r != static_cast<ssize_t>(take)) {
    job->body_err = (r < 0) ? static_cast<int>(r) : -EIO;
    return CURL_READFUNC_ABORT;
  }
  job->body_read_pos += take;
  return take;
}

int curl_seek_cb(void *userp, curl_off_t offset, int origin) {
  auto *job = static_cast<RequestJob *>(userp);
  if (origin != SEEK_SET || offset < 0 ||
      static_cast<uint64_t>(offset) > job->req->body_size) {
    return CURL_SEEKFUNC_CANTSEEK;
  }
  if (job->req->method == HttpMethod::kPost && !job->req->idempotent_post &&
      job->body_read_pos > 0) {
    // Refuse libcurl internal rewind on a non-idempotent POST after body bytes
    // have been consumed so libcurl cannot silently duplicate a committed POST.
    return CURL_SEEKFUNC_CANTSEEK;
  }
  job->body_read_pos = static_cast<uint64_t>(offset);
  return CURL_SEEKFUNC_OK;
}

class CurlHttpTransport final : public IHttpTransport {
 public:
  CurlHttpTransport(const PhotonTransportOptions &opts, bool enable_http2)
      : opts_(opts), enable_http2_(enable_http2) {
    ensure_curl_global_init(opts_.enable_ktls);
    sockopt_cfg_.tcp_nodelay = opts_.tcp_nodelay;
    sockopt_cfg_.rcvbuf = opts_.sock_rcvbuf;
    sockopt_cfg_.sndbuf = opts_.sock_sndbuf;
    shard_count_.store(std::clamp<uint32_t>(opts_.curl_multi_shards, 1U, 16U),
                       std::memory_order_relaxed);
    if (opts_.enable_ktls) {
      bool kern = kernel_tls_supported();
      const curl_version_info_data *vi = curl_version_info(CURLVERSION_NOW);
      const char *ssl_ver = (vi && vi->ssl_version) ? vi->ssl_version : "unknown";
      LOG_INFO("CurlHttpTransport kTLS requested: kernel_tls=`, ssl_backend=`",
               kern ? 1 : 0, ssl_ver);
    }
    if (opts_.verify_peer) {
      ca_path_ = detect_ca_bundle(opts_.ca_file);
      if (ca_path_.empty()) {
        LOG_ERROR("CurlHttpTransport: no CA bundle found for TLS verification, set SSL_CERT_FILE or ca_file in the cloud drive config");
      } else {
        ca_file_hash_ = SharedCurlCache::ca_fingerprint(ca_path_);
      }
    } else {
      LOG_WARN("cloud drive TLS certificate verification is disabled (curl)");
    }
    // P46-1: Cache CURLSH once in constructor keyed on (verify_peer, ca_path_)
    // so hot-path requests never re-open or SHA-256 hash the CA bundle file.
    if (!opts_.verify_peer || !ca_path_.empty()) {
      share_handle_ = SharedCurlCache::handle_for_fingerprint(opts_.verify_peer,
                                                              ca_file_hash_);
    }
    // P58 (N-P1-02): Register this CurlHttpTransport client with process-wide
    // SharedCurlPool so refcounted teardown cleanly drains pooled CURL*/CURLM*.
    SharedCurlPool::global().register_client();
  }

  ~CurlHttpTransport() override {
    shutdown_shards();
    {
      std::lock_guard<std::mutex> lk(fallback_mu_);
      fallback_pool_.clear();
    }
    {
      std::lock_guard<std::mutex> lk(easy_pool_mu_);
      for (auto &kv : easy_pools_) {
        for (CURL *e : kv.second) {
          if (e) curl_easy_cleanup(e);
        }
      }
      easy_pools_.clear();
      easy_pool_total_ = 0;
    }
    SharedCurlPool::global().unregister_client();
    if (SharedCurlPool::global().stats().client_count == 0) {
      SharedCurlPool::global().drain_shared_easy(
          [](void *p) { curl_easy_cleanup(static_cast<CURL *>(p)); });
      SharedCurlPool::global().drain_shared_multi(
          [](void *p) { curl_multi_cleanup(static_cast<CURLM *>(p)); });
    }
  }

  int send(HttpRequest &req, HttpResponse &resp) override {
    resp.clear();
    if (opts_.verify_peer && ca_path_.empty()) {
      // Fail closed when strict TLS verification is requested with no CA file.
      return -EPROTO;
    }

    // Zero-copy fast path for non-redirect requests (all S3 / RustFS RPCs).
    if (!req.follow_redirects) {
      return send_once(req, resp);
    }

    HttpRequest cur = req;
    cur.follow_redirects = false;
    std::string cur_origin = extract_http_origin(cur.url);

    for (int hop = 0; hop <= kMaxRedirects; hop++) {
      resp.clear();
      int r = send_once(cur, resp);
      if (r < 0) return r;

      if (!req.follow_redirects || hop == kMaxRedirects) return 0;
      if (resp.status != 301 && resp.status != 302 && resp.status != 303 &&
          resp.status != 307 && resp.status != 308) {
        return 0;
      }
      std::string_view loc = resp.header("Location");
      if (loc.empty()) return 0;

      std::string next_url = resolve_http_redirect_url(cur.url, loc);
      if (next_url.empty()) return -EPROTO;
      std::string next_origin = extract_http_origin(next_url);
      if (next_origin.empty() || next_origin != cur_origin) {
        // Never leak Authorization, Proxy-Authorization, or Cookie headers
        // across hosts, ports, or scheme downgrades (https -> http).
        strip_cross_origin_auth_headers(&cur.headers);
      }
      if (resp.status == 303 ||
          ((resp.status == 301 || resp.status == 302) &&
           cur.method == HttpMethod::kPost)) {
        cur.method = HttpMethod::kGet;
        cur.body.clear();
        cur.body_source = nullptr;
        cur.body_offset = 0;
        cur.body_size = 0;
        cur.send_empty_body = false;
      }
      cur.url = std::move(next_url);
      cur_origin = std::move(next_origin);
    }
    return 0;
  }

  HttpTransportStats transport_stats() const override {
    HttpTransportStats st;
    st.total_requests = total_requests_.load(std::memory_order_relaxed);
    st.http3_requests = http3_requests_.load(std::memory_order_relaxed);
    st.http2_requests = http2_requests_.load(std::memory_order_relaxed);
    st.http1_requests = http1_requests_.load(std::memory_order_relaxed);
    st.ktls_connections = ktls_connections_.load(std::memory_order_relaxed);
    st.curl_shards = shard_count_.load(std::memory_order_acquire);
    st.early_data_requests =
        early_data_requests_.load(std::memory_order_relaxed);
    st.slow_warn_requests =
        slow_warn_requests_.load(std::memory_order_relaxed);
    st.slow_error_requests =
        slow_error_requests_.load(std::memory_order_relaxed);
    st.stale_conn_retries =
        stale_conn_retries_.load(std::memory_order_relaxed);
    return st;
  }

 private:
  struct EpollMultiState {
    int epoll_fd = -1;
    std::unordered_map<curl_socket_t, uint32_t> epoll_mask;
    uint64_t next_deadline_us = std::numeric_limits<uint64_t>::max();

    void update_epoll(curl_socket_t fd, uint32_t want) {
      if (epoll_fd < 0 || fd == CURL_SOCKET_BAD) return;
      auto it = epoll_mask.find(fd);
      if (want == 0) {
        if (it != epoll_mask.end()) {
          (void)::epoll_ctl(epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
          epoll_mask.erase(it);
        }
        return;
      }
      struct epoll_event ev {};
      ev.events = want | EPOLLERR | EPOLLHUP;
      ev.data.u64 = static_cast<uint64_t>(fd);
      if (it == epoll_mask.end()) {
        if (::epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &ev) == 0 ||
            (errno == EEXIST &&
             ::epoll_ctl(epoll_fd, EPOLL_CTL_MOD, fd, &ev) == 0)) {
          epoll_mask[fd] = want;
        }
      } else if (it->second != want) {
        if (::epoll_ctl(epoll_fd, EPOLL_CTL_MOD, fd, &ev) == 0) {
          it->second = want;
        } else if (errno == ENOENT) {
          // Socket fd was closed & reused by kernel before epoll_mask cleared.
          if (::epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &ev) == 0) {
            it->second = want;
          } else {
            epoll_mask.erase(it);
          }
        }
      }
    }

    static int closesocket_cb(void *clientp, curl_socket_t fd) {
      auto *self = static_cast<EpollMultiState *>(clientp);
      if (self && fd != CURL_SOCKET_BAD) {
        self->update_epoll(fd, 0);
      }
      if (fd != CURL_SOCKET_BAD) ::close(fd);
      return 0;
    }

    static int sock_cb(CURL *, curl_socket_t fd, int what, void *userp,
                       void *) {
      auto *self = static_cast<EpollMultiState *>(userp);
      if (fd == CURL_SOCKET_BAD || self->epoll_fd < 0) return 0;
      // Guard against libcurl 7.88.x ngtcp2 HTTP/3 -> HTTP/2 Happy Eyeballs
      // fallback passing bogus fd=0 (stdin / /dev/null) into sock_cb.
      if (what != CURL_POLL_REMOVE && fd <= 2) {
        struct stat st {};
        if (::fstat(fd, &st) != 0 || !S_ISSOCK(st.st_mode)) {
          return 0;
        }
      }
      uint32_t want = 0;
      if (what != CURL_POLL_REMOVE) {
        if (what & CURL_POLL_IN) want |= EPOLLIN;
        if (what & CURL_POLL_OUT) want |= EPOLLOUT;
      }
      self->update_epoll(fd, want);
      return 0;
    }

    static int timer_cb(CURLM *, long timeout_ms, void *userp) {
      auto *self = static_cast<EpollMultiState *>(userp);
      if (timeout_ms < 0) {
        self->next_deadline_us = std::numeric_limits<uint64_t>::max();
      } else if (timeout_ms == 0) {
        self->next_deadline_us = 0;
      } else {
        self->next_deadline_us =
            steady_now_us() + static_cast<uint64_t>(timeout_ms) * 1000ULL;
      }
      return 0;
    }
  };

  // Pooled per-caller CURLM + epoll runner used when a single Photon-inline
  // shard cannot service callers from another Photon vCPU or plain OS thread.
  // Waits via photon::wait_for_fd_readable() on Photon vCPUs so it never
  // blocks the vCPU with OS curl_multi_poll().
  struct FallbackMulti {
    EpollMultiState ep;
    CURLM *multi = nullptr;

    ~FallbackMulti() {
      if (multi) {
        curl_multi_cleanup(multi);
        multi = nullptr;
      }
      ep.epoll_mask.clear();
      if (ep.epoll_fd >= 0) {
        ::close(ep.epoll_fd);
        ep.epoll_fd = -1;
      }
    }
  };

  // Native level-triggered epoll CURLM shard runner:
  //  - Level-triggered epoll (zero ONE_SHOT re-arm epoll_ctl syscalls/packet)
  //  - Zero per-tick heap allocations (stack epoll_event[64])
  //  - When shard_count_ == 1 on a Photon vCPU, runs inline as a Photon
  //    coroutine waiting via photon::wait_for_fd_readable(epoll_fd) so every
  //    request avoids 2 cross-OS-thread context switches!
  //  - When shard_count_ > 1 (intranet multi-core), spawns N OS threads so
  //    TLS/HTTP framing scales horizontally across CPU cores.
  struct ShardRunner {
    CURLM *multi = nullptr;
    EpollMultiState ep;
    int wake_fd = -1;
    bool run_on_photon = false;
    photon::vcpu_base *owner_vcpu = nullptr;
    std::atomic<bool> pump_exited{false};
    std::mutex exit_mu;
    std::condition_variable exit_cv;
    std::thread pump_thread;
    size_t active_count = 0;

    ~ShardRunner() {
      JobNode *leftover = pending_add_mpsc.steal_all_fifo();
      while (leftover) {
        JobNode *nxt = leftover->mpsc_next;
        delete leftover;
        leftover = nxt;
      }
      if (wake_fd >= 0) {
        ::close(wake_fd);
        wake_fd = -1;
      }
      if (ep.epoll_fd >= 0) {
        ::close(ep.epoll_fd);
        ep.epoll_fd = -1;
      }
    }

    struct JobNode {
      JobNode *mpsc_next = nullptr;
      std::shared_ptr<RequestJob> job;
    };

    IntrusiveMpscQueue<JobNode> pending_add_mpsc;
    PairedMpscSignal wake_signal;
    std::mutex queue_mu;
    std::vector<std::shared_ptr<RequestJob>> pending_cancel;
    std::unordered_map<CURL *, std::shared_ptr<RequestJob>> active_jobs;
    std::string multi_pool_key;
    bool stopping = false;

    void wake() {
      // P42-10 + P45-6: Use PairedMpscSignal to avoid redundant eventfd write
      // syscalls when the shard pump is already awake, writing wake_fd INSIDE
      // the paired notification window so cancel_sleep() synchronizes-after
      // ::write() before returning or tearing down wake_fd.
      (void)wake_signal.signal_if_sleeping_with([this]() {
        if (wake_fd >= 0) {
          uint64_t one = 1;
          ssize_t ignored = ::write(wake_fd, &one, sizeof(one));
          (void)ignored;
        }
      });
    }

    void wake_force() {
      bool wrote = wake_signal.signal_if_sleeping_with([this]() {
        if (wake_fd >= 0) {
          uint64_t one = 1;
          ssize_t ignored = ::write(wake_fd, &one, sizeof(one));
          (void)ignored;
        }
      });
      if (!wrote && wake_fd >= 0) {
        uint64_t one = 1;
        ssize_t ignored = ::write(wake_fd, &one, sizeof(one));
        (void)ignored;
      }
    }

    bool drain_completed() {
      bool any_completed = false;
      int msgs_left = 0;
      CURLMsg *msg = nullptr;
      while ((msg = curl_multi_info_read(multi, &msgs_left)) != nullptr) {
        if (msg->msg != CURLMSG_DONE) continue;
        CURL *easy = msg->easy_handle;
        std::shared_ptr<RequestJob> job;
        auto jit = active_jobs.find(easy);
        if (jit != active_jobs.end()) {
          job = std::move(jit->second);
          active_jobs.erase(jit);
        }
        CURLcode res = msg->data.result;
        if (job) {
          long code = 0;
          long http_ver = 0;
          long redir_cnt = 0;
          long num_conns = 0;
          long req_sz = 0;
          curl_off_t ul_bytes = 0;
          curl_off_t dl_bytes = 0;
          curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &code);
          curl_easy_getinfo(easy, CURLINFO_HTTP_VERSION, &http_ver);
          curl_easy_getinfo(easy, CURLINFO_REDIRECT_COUNT, &redir_cnt);
          curl_easy_getinfo(easy, CURLINFO_NUM_CONNECTS, &num_conns);
          curl_easy_getinfo(easy, CURLINFO_REQUEST_SIZE, &req_sz);
#ifdef CURLINFO_SIZE_UPLOAD_T
          curl_easy_getinfo(easy, CURLINFO_SIZE_UPLOAD_T, &ul_bytes);
#endif
#ifdef CURLINFO_SIZE_DOWNLOAD_T
          curl_easy_getinfo(easy, CURLINFO_SIZE_DOWNLOAD_T, &dl_bytes);
#endif
#ifdef CURLINFO_EARLYDATA_SENT_T
          curl_off_t ed_sent = 0;
          if (curl_easy_getinfo(easy, CURLINFO_EARLYDATA_SENT_T, &ed_sent) ==
                  CURLE_OK &&
              ed_sent > 0) {
            job->early_data_sent = true;
          }
#endif
          // P42-1 & P42-3: Extract peer IP, total RTT, and TTFB before
          // removing the handle so resolver feedback and slow-log tiers work
          // on both success and failure.
          char *pip = nullptr;
          if (curl_easy_getinfo(easy, CURLINFO_PRIMARY_IP, &pip) == CURLE_OK &&
              pip && pip[0] != '\0') {
            job->primary_ip.assign(pip);
          }
#ifdef CURLINFO_TOTAL_TIME_T
          curl_off_t tot_us = 0;
          if (curl_easy_getinfo(easy, CURLINFO_TOTAL_TIME_T, &tot_us) ==
              CURLE_OK) {
            job->total_time_us = tot_us;
          }
#endif
#ifdef CURLINFO_STARTTRANSFER_TIME_T
          curl_off_t ttfb_us = 0;
          if (curl_easy_getinfo(easy, CURLINFO_STARTTRANSFER_TIME_T, &ttfb_us) ==
              CURLE_OK) {
            job->starttransfer_time_us = ttfb_us;
          }
#endif
          job->resp->status = static_cast<int>(code);
          job->resp->curl_code = static_cast<int>(res);
          if (redir_cnt > 0) {
            job->resp->redirects_followed = static_cast<uint32_t>(redir_cnt);
          }
          job->http_version = http_ver;
          job->num_connects = num_conns;
          job->request_size = req_sz;
          job->size_upload = ul_bytes;
          job->size_download = dl_bytes;
          job->result = res;
        }
        curl_multi_remove_handle(multi, easy);
        if (active_count > 0) active_count--;
        if (job) {
          job->in_multi = false;
          job->notify_done();
          any_completed = true;
        }
      }
      return any_completed;
    }

    void run_loop() {
      struct epoll_event evs[64];
      std::vector<std::shared_ptr<RequestJob>> to_add;
      std::vector<std::shared_ptr<RequestJob>> to_cancel;
      to_add.reserve(32);
      to_cancel.reserve(8);
      static constexpr uint32_t kMaxBusyTicksBeforeYield = 4;
      uint32_t busy_ticks = 0;
      while (true) {
        bool completed_any = false;
        to_add.clear();
        to_cancel.clear();
        if (JobNode *batch = pending_add_mpsc.steal_all_fifo()) {
          while (batch) {
            JobNode *nxt = batch->mpsc_next;
            to_add.push_back(std::move(batch->job));
            delete batch;
            batch = nxt;
          }
        }
        bool stop = false;
        {
          std::lock_guard<std::mutex> lk(queue_mu);
          to_cancel.swap(pending_cancel);
          stop = stopping;
        }

        bool added_any = false;
        for (auto &job : to_add) {
          if (!job) continue;
          if (job->cancel_requested.load(std::memory_order_acquire)) {
            job->result = CURLE_ABORTED_BY_CALLBACK;
            job->notify_done();
            completed_any = true;
            continue;
          }
          CURLMcode mc = curl_multi_add_handle(multi, job->easy);
          if (mc != CURLM_OK) {
            job->multi_err = mc;
            job->notify_done();
            completed_any = true;
          } else {
            job->in_multi = true;
            active_jobs[job->easy] = job;
            active_count++;
            added_any = true;
          }
        }

        for (auto &job : to_cancel) {
          if (!job) continue;
          if (job->in_multi) {
            char *pip = nullptr;
            if (curl_easy_getinfo(job->easy, CURLINFO_PRIMARY_IP, &pip) ==
                    CURLE_OK &&
                pip && pip[0] != '\0') {
              job->primary_ip.assign(pip);
            }
            curl_multi_remove_handle(multi, job->easy);
            active_jobs.erase(job->easy);
            job->in_multi = false;
            if (active_count > 0) active_count--;
            job->result = CURLE_OPERATION_TIMEDOUT;
            job->notify_done();
            completed_any = true;
          }
        }

        if (added_any) {
          int running = 0;
          curl_multi_socket_action(multi, CURL_SOCKET_TIMEOUT, 0, &running);
          completed_any |= drain_completed();
        }

        if (stop && active_count == 0) break;

        uint64_t now = steady_now_us();
        if (ep.next_deadline_us <= now) {
          ep.next_deadline_us = std::numeric_limits<uint64_t>::max();
          int running = 0;
          curl_multi_socket_action(multi, CURL_SOCKET_TIMEOUT, 0, &running);
          completed_any |= drain_completed();
          // Do not skip epoll_wait when libcurl/ngtcp2 re-arms timeout_ms=0 so
          // ready socket reads are always serviced without livelock.
        }

        if (!pending_add_mpsc.empty()) {
          if (run_on_photon &&
              (completed_any || ++busy_ticks >= kMaxBusyTicksBeforeYield)) {
            busy_ticks = 0;
            photon::thread_yield();
          }
          continue;
        }
        {
          std::lock_guard<std::mutex> lk(queue_mu);
          if (!pending_cancel.empty() || (stopping && active_count == 0)) {
            if (run_on_photon &&
                (completed_any || ++busy_ticks >= kMaxBusyTicksBeforeYield)) {
              busy_ticks = 0;
              photon::thread_yield();
            }
            continue;
          }
        }

        if (run_on_photon && completed_any) {
          // Immediately yield to waiters woken via done_sem on this vCPU so
          // completions are never delayed behind continuous level-triggered I/O.
          busy_ticks = 0;
          photon::thread_yield();
        }

        int wait_ms = 200;
        if (ep.next_deadline_us != std::numeric_limits<uint64_t>::max()) {
          now = steady_now_us();
          if (ep.next_deadline_us <= now) {
            wait_ms = 1;
          } else {
            uint64_t diff_ms = (ep.next_deadline_us - now + 999ULL) / 1000ULL;
            wait_ms = static_cast<int>(std::clamp<uint64_t>(diff_ms, 1ULL, 200ULL));
          }
        }

        int n = 0;
        // P42-10: Arm PairedMpscSignal before epoll wait and re-check MPSC +
        // cancel/stop queues after seq_cst store so zero wakeups are ever lost.
        wake_signal.prepare_sleep();
        bool early_work = !pending_add_mpsc.empty();
        if (!early_work) {
          std::lock_guard<std::mutex> lk(queue_mu);
          early_work = !pending_cancel.empty() || (stopping && active_count == 0);
        }
        if (early_work) {
          if (wake_signal.cancel_sleep() && wake_fd >= 0) {
            uint64_t cnt = 0;
            while (::read(wake_fd, &cnt, sizeof(cnt)) > 0) {
            }
          }
          continue;
        }
        if (run_on_photon) {
          // Non-blocking drain first; yield into Photon master epoll when
          // idle, and cooperatively yield after bounded busy ticks so ready
          // level-triggered EPOLLOUT sockets never starve sibling coroutines.
          n = ::epoll_wait(ep.epoll_fd, evs, 64, 0);
          if (n == 0) {
            busy_ticks = 0;
            (void)photon::wait_for_fd_readable(
                ep.epoll_fd,
                photon::Timeout(static_cast<uint64_t>(wait_ms) * 1000ULL));
            n = ::epoll_wait(ep.epoll_fd, evs, 64, 0);
          }
        } else {
          n = ::epoll_wait(ep.epoll_fd, evs, 64, wait_ms);
        }
        if (wake_signal.cancel_sleep() && wake_fd >= 0) {
          uint64_t cnt = 0;
          while (::read(wake_fd, &cnt, sizeof(cnt)) > 0) {
          }
        }
        bool ev_completed = false;
        if (n > 0) {
          for (int i = 0; i < n; i++) {
            if (evs[i].data.u64 == kWakeEpollTag) {
              uint64_t cnt = 0;
              while (::read(wake_fd, &cnt, sizeof(cnt)) > 0) {
              }
              continue;
            }
            curl_socket_t fd = static_cast<curl_socket_t>(evs[i].data.u64);
            if (ep.epoll_mask.find(fd) == ep.epoll_mask.end()) continue;
            int ev_bits = 0;
            if (evs[i].events & EPOLLIN) ev_bits |= CURL_CSELECT_IN;
            if (evs[i].events & EPOLLOUT) ev_bits |= CURL_CSELECT_OUT;
            if (evs[i].events & (EPOLLERR | EPOLLHUP)) {
              ev_bits |= CURL_CSELECT_ERR;
            }
            int running = 0;
            curl_multi_socket_action(multi, fd, ev_bits, &running);
            ev_completed |= drain_completed();
          }
          if (run_on_photon &&
              (ev_completed || ++busy_ticks >= kMaxBusyTicksBeforeYield)) {
            busy_ticks = 0;
            photon::thread_yield();
          }
        }
      }

      if (multi) {
        // P58 (N-P1-02): Return clean CURLM* connection cache to SharedCurlPool
        // when other mounts/clients remain active so warm TCP/H2 sockets are
        // reused across mount churn!
        curl_multi_setopt(multi, CURLMOPT_SOCKETFUNCTION, nullptr);
        curl_multi_setopt(multi, CURLMOPT_SOCKETDATA, nullptr);
        curl_multi_setopt(multi, CURLMOPT_TIMERFUNCTION, nullptr);
        curl_multi_setopt(multi, CURLMOPT_TIMERDATA, nullptr);
        if (!multi_pool_key.empty() &&
            SharedCurlPool::global().stats().client_count > 1 &&
            SharedCurlPool::global().release_shared_multi(multi_pool_key,
                                                          multi)) {
          multi = nullptr;
        } else {
          curl_multi_cleanup(multi);
          multi = nullptr;
        }
      }
      ep.epoll_mask.clear();
      if (ep.epoll_fd >= 0) {
        ::close(ep.epoll_fd);
        ep.epoll_fd = -1;
      }
      // Keep wake_fd open until ~ShardRunner() so concurrent wake() calls from
      // shutdown_shards() never write to a closed/reused fd.
      {
        std::lock_guard<std::mutex> elk(exit_mu);
        pump_exited.store(true, std::memory_order_release);
      }
      exit_cv.notify_all();
    }

    static void *photon_pump_entry(void *arg) {
      auto *holder = static_cast<std::shared_ptr<ShardRunner> *>(arg);
      std::shared_ptr<ShardRunner> self = std::move(*holder);
      delete holder;
      self->run_loop();
      return nullptr;
    }
  };

  void configure_multi(CURLM *m) {
    curl_multi_setopt(
        m, CURLMOPT_PIPELINING,
        enable_http2_ ? static_cast<long>(CURLPIPE_MULTIPLEX)
                      : static_cast<long>(CURLPIPE_NOTHING));
    long max_host = std::clamp<long>(opts_.max_host_connections, 1L, 512L);
    long max_cached =
        std::clamp<long>(opts_.max_cached_connections, max_host, 1024L);
    // P49 (P0-A20): Grow global SharedCurlPool high-water mark so configured
    // high-concurrency mounts (>64 connections) are never silently capped.
    SharedCurlPool::global().ensure_min_per_partition(
        static_cast<size_t>(max_host));
    curl_multi_setopt(m, CURLMOPT_MAX_HOST_CONNECTIONS, max_host);
    curl_multi_setopt(m, CURLMOPT_MAXCONNECTS, max_cached);
#ifdef CURLMOPT_MAX_CONCURRENT_STREAMS
    if (enable_http2_) {
      curl_multi_setopt(m, CURLMOPT_MAX_CONCURRENT_STREAMS, 100L);
    }
#endif
  }

  bool ensure_shards() {
    if (shards_ready_.load(std::memory_order_acquire)) return true;
    std::lock_guard<std::mutex> lk(shards_mu_);
    if (shards_ready_.load(std::memory_order_relaxed)) return true;
    std::vector<std::shared_ptr<ShardRunner>> created;
    const uint32_t target_shards = shard_count_.load(std::memory_order_relaxed);
    created.reserve(target_shards);
    for (uint32_t i = 0; i < target_shards; i++) {
      auto r = std::make_shared<ShardRunner>();
      r->ep.epoll_fd = ::epoll_create1(EPOLL_CLOEXEC);
      if (r->ep.epoll_fd < 0) {
        LOG_ERROR("CurlHttpTransport: epoll_create1() failed: errno `", errno);
        break;
      }
      r->wake_fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
      if (r->wake_fd < 0) {
        LOG_ERROR("CurlHttpTransport: eventfd() failed: errno `", errno);
        ::close(r->ep.epoll_fd);
        r->ep.epoll_fd = -1;
        break;
      }
      struct epoll_event wev {};
      wev.events = EPOLLIN;
      wev.data.u64 = kWakeEpollTag;
      if (::epoll_ctl(r->ep.epoll_fd, EPOLL_CTL_ADD, r->wake_fd, &wev) != 0) {
        LOG_ERROR("CurlHttpTransport: epoll_ctl(wake_fd) failed: errno `",
                  errno);
        ::close(r->wake_fd);
        ::close(r->ep.epoll_fd);
        r->wake_fd = -1;
        r->ep.epoll_fd = -1;
        break;
      }
      r->multi_pool_key =
          std::string(enable_http2_ ? "h2|" : "h1|") +
          (opts_.verify_peer ? "v1|" : "v0|") + ca_file_hash_;
      if (void *pooled_m =
              SharedCurlPool::global().acquire_shared_multi(r->multi_pool_key)) {
        r->multi = static_cast<CURLM *>(pooled_m);
      } else {
        r->multi = curl_multi_init();
      }
      if (!r->multi) {
        SharedCurlPool::global().record_acquire_unavailable();
        LOG_ERROR("CurlHttpTransport: curl_multi_init() failed");
        ::close(r->wake_fd);
        ::close(r->ep.epoll_fd);
        r->wake_fd = -1;
        r->ep.epoll_fd = -1;
        break;
      }
      configure_multi(r->multi);
      curl_multi_setopt(r->multi, CURLMOPT_SOCKETFUNCTION,
                        &EpollMultiState::sock_cb);
      curl_multi_setopt(r->multi, CURLMOPT_SOCKETDATA, &r->ep);
      curl_multi_setopt(r->multi, CURLMOPT_TIMERFUNCTION,
                        &EpollMultiState::timer_cb);
      curl_multi_setopt(r->multi, CURLMOPT_TIMERDATA, &r->ep);
      if (target_shards == 1 && photon::CURRENT != nullptr) {
        r->run_on_photon = true;
        r->owner_vcpu = photon::get_vcpu();
        auto *holder = new std::shared_ptr<ShardRunner>(r);
        // Detached Photon coroutine: Photon auto-reclaims its stack upon exit
        // even when shutdown_shards() is invoked from a non-owner OS thread.
        photon::thread_create(&ShardRunner::photon_pump_entry, holder);
      } else {
        uint32_t shard_idx = i;
        r->pump_thread = std::thread([r, shard_idx]() {
          NumaAffinityScheduler::instance().pin_current_thread(
              shard_idx, "curl_shard");
          r->run_loop();
        });
      }
      created.push_back(std::move(r));
    }
    if (created.empty()) return false;
    shards_ = std::move(created);
    shard_count_.store(static_cast<uint32_t>(shards_.size()),
                       std::memory_order_release);
    shards_ready_.store(true, std::memory_order_release);
    return true;
  }

  void shutdown_shards() {
    std::vector<std::shared_ptr<ShardRunner>> to_stop;
    {
      std::lock_guard<std::mutex> lk(shards_mu_);
      to_stop.swap(shards_);
      shards_ready_.store(false, std::memory_order_release);
    }
    for (auto &r : to_stop) {
      if (!r) continue;
      {
        std::lock_guard<std::mutex> lk(r->queue_mu);
        r->stopping = true;
      }
      r->wake_force();
    }
    for (auto &r : to_stop) {
      if (!r) continue;
      if (r->run_on_photon) {
        if (photon::CURRENT != nullptr &&
            photon::get_vcpu() == r->owner_vcpu) {
          for (int i = 0;
               i < 5000 && !r->pump_exited.load(std::memory_order_acquire);
               i++) {
            r->wake_force();
            photon::thread_usleep(1000);
          }
        } else {
          std::unique_lock<std::mutex> elk(r->exit_mu);
          for (int i = 0;
               i < 100 && !r->pump_exited.load(std::memory_order_acquire);
               i++) {
            r->wake_force();
            r->exit_cv.wait_for(elk, std::chrono::milliseconds(50), [&]() {
              return r->pump_exited.load(std::memory_order_acquire);
            });
          }
        }
      } else if (r->pump_thread.joinable()) {
        r->pump_thread.join();
      }
    }
  }

  std::shared_ptr<ShardRunner> pick_shard() {
    if (__builtin_expect(shards_ready_.load(std::memory_order_acquire), 1)) {
      if (shards_.empty()) return nullptr;
      size_t idx =
          shard_rr_.fetch_add(1, std::memory_order_relaxed) % shards_.size();
      return shards_[idx];
    }
    std::lock_guard<std::mutex> lk(shards_mu_);
    if (shards_.empty()) return nullptr;
    size_t idx =
        shard_rr_.fetch_add(1, std::memory_order_relaxed) % shards_.size();
    return shards_[idx];
  }

  CURL *acquire_easy(const std::string &partition_key) {
    // P53 (P1-13): Try process-wide cross-mount SharedCurlPool easy handles first
    // so multi-mount daemons reuse live TLS/TCP connections across mounts.
    if (void *shared_e = SharedCurlPool::global().acquire_shared_easy(
            partition_key)) {
      CURL *e = static_cast<CURL *>(shared_e);
      curl_easy_reset(e);
      return e;
    }
    {
      std::lock_guard<std::mutex> lk(easy_pool_mu_);
      auto it = easy_pools_.find(partition_key);
      if (it != easy_pools_.end() && !it->second.empty()) {
        CURL *e = it->second.back();
        it->second.pop_back();
        if (easy_pool_total_ > 0) easy_pool_total_--;
        if (it->second.empty()) easy_pools_.erase(it);
        curl_easy_reset(e);
        return e;
      }
    }
    CURL *e = curl_easy_init();
    if (!e) {
      SharedCurlPool::global().record_acquire_unavailable();
    }
    return e;
  }

  void release_easy(const std::string &partition_key, CURL *easy) {
    if (!easy) return;
    if (SharedCurlPool::global().release_shared_easy(partition_key, easy)) {
      return;
    }
    {
      std::lock_guard<std::mutex> lk(easy_pool_mu_);
      auto &vec = easy_pools_[partition_key];
      if (vec.size() < 32 && easy_pool_total_ < 128) {
        vec.push_back(easy);
        easy_pool_total_++;
        return;
      }
    }
    curl_easy_cleanup(easy);
  }

  // P6-3: Fast zero-alloc host & port extractor for feeding CURLOPT_RESOLVE
  // from SharedEndpointResolver without triggering blocking getaddrinfo().
  static bool extract_host_port(std::string_view url, std::string *host_out,
                                uint16_t *port_out) {
    size_t scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos) return false;
    std::string_view scheme = url.substr(0, scheme_end);
    uint16_t def_port = (scheme == "https" || scheme == "HTTPS") ? 443 : 80;
    size_t start = scheme_end + 3;
    size_t end = url.find_first_of("/?#", start);
    std::string_view auth = (end == std::string_view::npos)
                                ? url.substr(start)
                                : url.substr(start, end - start);
    size_t at = auth.rfind('@');
    if (at != std::string_view::npos) auth.remove_prefix(at + 1);
    if (auth.empty()) return false;
    std::string_view host;
    uint16_t port = def_port;
    if (auth.front() == '[') {
      size_t close = auth.find(']');
      if (close == std::string_view::npos) return false;
      // IPv6 literal — already an IP address, no DNS resolve needed.
      return false;
    } else {
      size_t colon = auth.rfind(':');
      if (colon != std::string_view::npos) {
        host = auth.substr(0, colon);
        std::string_view psv = auth.substr(colon + 1);
        uint32_t pv = 0;
        for (char c : psv) {
          if (c < '0' || c > '9') return false;
          pv = pv * 10 + static_cast<uint32_t>(c - '0');
          if (pv > 65535) return false;
        }
        if (pv > 0) port = static_cast<uint16_t>(pv);
      } else {
        host = auth;
      }
    }
    if (host.empty()) return false;
    // Skip IPv4 literals (digits & dots only).
    bool all_v4_chars = true;
    for (char c : host) {
      if ((c < '0' || c > '9') && c != '.') {
        all_v4_chars = false;
        break;
      }
    }
    if (all_v4_chars) return false;
    *host_out = std::string(host);
    *port_out = port;
    return true;
  }

  CURL *build_easy(const HttpRequest &req, const std::string &partition_key,
                   RequestJob *job, EpollMultiState *ep_state,
                   struct curl_slist **headers_out,
                   struct curl_slist **resolve_out,
                   bool force_fresh_connect,
                   uint64_t remaining_timeout_us,
                   bool has_strict_deadline) {
    CURL *easy = acquire_easy(partition_key);
    if (!easy) return nullptr;
    if (resolve_out) *resolve_out = nullptr;

    curl_easy_setopt(easy, CURLOPT_URL, req.url.c_str());
    curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);
    // P53 (P1-16): Never read ambient ~/.netrc credentials!
    curl_easy_setopt(easy, CURLOPT_NETRC, static_cast<long>(CURL_NETRC_IGNORED));
    const long dns_ttl_s =
        opts_.dns_cache_timeout_sec > 0
            ? static_cast<long>(opts_.dns_cache_timeout_sec)
            : 60L;
    curl_easy_setopt(easy, CURLOPT_DNS_CACHE_TIMEOUT, dns_ttl_s);
    curl_easy_setopt(easy, CURLOPT_ERRORBUFFER, job->errbuf);
    curl_easy_setopt(easy, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(easy, CURLOPT_PRIVATE, job);
    // P6-3: Feed pre-resolved healthy IP from SharedEndpointResolver via
    // CURLOPT_RESOLVE so libcurl bypasses synchronous getaddrinfo() on misses.
    if (opts_.shared_resolver && opts_.proxy.empty() && resolve_out) {
      std::string host;
      uint16_t port = 0;
      std::string cached_ip;
      if (extract_host_port(req.url, &host, &port) &&
          opts_.shared_resolver->lookup_cached_ip(host, opts_.enable_ipv4,
                                                  opts_.enable_ipv6,
                                                  &cached_ip) &&
          !cached_ip.empty()) {
        std::string entry = host + ":" + std::to_string(port) + ":";
        if (cached_ip.find(':') != std::string::npos) {
          entry += "[" + cached_ip + "]";
        } else {
          entry += cached_ip;
        }
        struct curl_slist *rlist = curl_slist_append(nullptr, entry.c_str());
        if (rlist) {
          curl_easy_setopt(easy, CURLOPT_RESOLVE, rlist);
          *resolve_out = rlist;
          dns_resolve_feed_hits_.fetch_add(1, std::memory_order_relaxed);
        }
      }
    }
    // Tunable I/O buffers (up to libcurl 512 KiB read / 2 MiB upload caps).
    long read_buf = std::clamp<long>(
        static_cast<long>(opts_.io_buffer_size), 64L * 1024L, 512L * 1024L);
    curl_easy_setopt(easy, CURLOPT_BUFFERSIZE, read_buf);
#ifdef CURLOPT_UPLOAD_BUFFERSIZE
    long up_buf = std::clamp<long>(
        static_cast<long>(opts_.io_buffer_size), 64L * 1024L,
        2L * 1024L * 1024L);
    curl_easy_setopt(easy, CURLOPT_UPLOAD_BUFFERSIZE, up_buf);
#endif
    // Socket latency & high-BDP buffer tuning.
    curl_easy_setopt(easy, CURLOPT_TCP_NODELAY, opts_.tcp_nodelay ? 1L : 0L);
    if (opts_.sock_rcvbuf > 0 || opts_.sock_sndbuf > 0 || !opts_.tcp_nodelay) {
      curl_easy_setopt(easy, CURLOPT_SOCKOPTFUNCTION, &curl_sockopt_cb);
      curl_easy_setopt(easy, CURLOPT_SOCKOPTDATA, &sockopt_cfg_);
    }
    // Multi-NIC / multi-source-IP striping (--bind_ips / config bind_ips).
    // Use bind_rr_ directly without adding shard_idx; correlating two
    // synchronized counters caused (shard_idx + bind_rr) % N to stick on IP 0
    // whenever shards == bind_ips.size() == 2.
    if (!opts_.bind_ips.empty()) {
      size_t bi =
          bind_rr_.fetch_add(1, std::memory_order_relaxed) %
          opts_.bind_ips.size();
      std::string iface = "host!" + opts_.bind_ips[bi];
      curl_easy_setopt(easy, CURLOPT_INTERFACE, iface.c_str());
    }
  // P67 (G63-P1-05): Always bypass proxies for IMDS/loopback metadata endpoints
  // plus any user-configured `opts_.no_proxy` entries via CURLOPT_NOPROXY.
  {
    std::string noproxy = "169.254.169.254,localhost,127.0.0.1";
    if (!opts_.no_proxy.empty()) {
      noproxy += ",";
      noproxy += opts_.no_proxy;
    }
    curl_easy_setopt(easy, CURLOPT_NOPROXY, noproxy.c_str());
  }
    // TCP keepalive detects half-open idle CDN/API sockets proactively.
    curl_easy_setopt(easy, CURLOPT_TCP_KEEPALIVE, 1L);
    curl_easy_setopt(easy, CURLOPT_TCP_KEEPIDLE,
                     opts_.tcp_keepidle_sec > 0 ? opts_.tcp_keepidle_sec : 30L);
    curl_easy_setopt(easy, CURLOPT_TCP_KEEPINTVL,
                     opts_.tcp_keepintvl_sec > 0 ? opts_.tcp_keepintvl_sec : 15L);
    if (share_handle_) {
      curl_easy_setopt(easy, CURLOPT_SHARE, share_handle_);
    }
    if (ep_state) {
      curl_easy_setopt(easy, CURLOPT_CLOSESOCKETFUNCTION,
                       &EpollMultiState::closesocket_cb);
      curl_easy_setopt(easy, CURLOPT_CLOSESOCKETDATA, ep_state);
    }
    // Opt-in Linux kTLS offload on OpenSSL 3.x libcurl builds.
    if (opts_.enable_ktls && kernel_tls_supported()) {
      if (libcurl_ssl_is_openssl3()) {
        curl_easy_setopt(easy, CURLOPT_SSL_CTX_FUNCTION,
                         &curl_openssl3_ktls_ctx_cb);
        curl_easy_setopt(easy, CURLOPT_SSL_CTX_DATA, &ktls_connections_);
      } else if (libcurl_ssl_is_gnutls()) {
        ktls_connections_.fetch_add(1, std::memory_order_relaxed);
      }
    }
    curl_easy_setopt(easy, CURLOPT_HEADERFUNCTION, &curl_header_cb);
    curl_easy_setopt(easy, CURLOPT_HEADERDATA, job);
    curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, &curl_write_cb);
    curl_easy_setopt(easy, CURLOPT_WRITEDATA, job);

    const bool is_bulk =
        (req.sink != nullptr || req.body_size >= 1024ULL * 1024);

    // HTTP/3 (QUIC) when opted-in and supported by the loaded libcurl,
    // gracefully falling back to HTTP/2 over TLS (and HTTP/1.1).
    bool negotiated_h3 = false;
#if LIBCURL_VERSION_NUM >= 0x074200
    if (opts_.enable_http3 && libcurl_supports_http3()) {
      if (curl_easy_setopt(easy, CURLOPT_HTTP_VERSION,
                           static_cast<long>(CURL_HTTP_VERSION_3)) ==
          CURLE_OK) {
        negotiated_h3 = true;
      }
    }
#endif
    if (!negotiated_h3) {
      // On high-bandwidth intranet links, bulk streams avoid HTTP/2 single-TCP
      // congestion/RSS bottlenecks by fanning out across HTTP/1.1 TCP flows,
      // while small metadata keeps HTTP/2 multiplexing.
      const bool use_h2 = enable_http2_ && !(opts_.bulk_use_http1 && is_bulk);
      curl_easy_setopt(
          easy, CURLOPT_HTTP_VERSION,
          static_cast<long>(use_h2 ? CURL_HTTP_VERSION_2TLS
                                   : CURL_HTTP_VERSION_1_1));
    }
    if (enable_http2_ || negotiated_h3) {
      // Coalesce concurrent small metadata requests onto one HTTP/2 TLS
      // connection while allowing large bulk data streams to open fresh lanes.
      const bool is_metadata_req = !is_bulk;
      curl_easy_setopt(easy, CURLOPT_PIPEWAIT, is_metadata_req ? 1L : 0L);
    }
    // Honor idle connection expiration and proactively rotate HTTP/3 (QUIC)
    // connections before remote edge idle (~30s) or max-lifetime (~240s)
    // CONNECTION_CLOSE sweeps trigger ngtcp2 ERR_DRAINING resets.
    long max_age_sec = 0;
    if (opts_.connection_idle_expiration_us > 0) {
      max_age_sec = std::max<long>(
          1L,
          static_cast<long>(opts_.connection_idle_expiration_us / 1000000ULL));
    }
    if (negotiated_h3) {
      constexpr long kHttp3MaxIdleAgeSec = 25L;
      max_age_sec = (max_age_sec > 0)
                        ? std::min<long>(max_age_sec, kHttp3MaxIdleAgeSec)
                        : kHttp3MaxIdleAgeSec;
#ifdef CURLOPT_MAXLIFETIME_CONN
      constexpr long kHttp3MaxLifetimeSec = 180L;
      curl_easy_setopt(easy, CURLOPT_MAXLIFETIME_CONN, kHttp3MaxLifetimeSec);
#endif
    } else {
      // P53 (P1-16): Rotate active H1/H2 connections periodically (aligned with
      // DNS TTL floor) so long-lived keepalive sockets do not stay pinned on
      // draining/imbalanced VIPs.
#ifdef CURLOPT_MAXLIFETIME_CONN
      const long h12_max_lifetime_sec = std::clamp<long>(dns_ttl_s * 5L, 120L, 600L);
      curl_easy_setopt(easy, CURLOPT_MAXLIFETIME_CONN, h12_max_lifetime_sec);
#endif
    }
#ifdef CURLOPT_MAXAGE_CONN
    if (max_age_sec > 0) {
      curl_easy_setopt(easy, CURLOPT_MAXAGE_CONN, max_age_sec);
    }
#endif
    if (force_fresh_connect) {
      curl_easy_setopt(easy, CURLOPT_FRESH_CONNECT, 1L);
    }
    const long min_timeout_ms = has_strict_deadline ? 1L : 1000L;
    const long timeout_ms = std::max<long>(
        min_timeout_ms, static_cast<long>(remaining_timeout_us / 1000ULL));

    uint64_t low_speed_bps =
        req.low_speed_limit_bps > 0
            ? req.low_speed_limit_bps
            : ((is_bulk || opts_.apply_low_speed_to_metadata)
                   ? opts_.low_speed_limit_bps
                   : 0);
    uint64_t low_speed_sec =
        req.low_speed_time_sec > 0
            ? req.low_speed_time_sec
            : (is_bulk ? opts_.low_speed_time_sec : 0);
    const bool use_low_speed_only =
        (!has_strict_deadline && req.timeout_us == 0 && is_bulk &&
         low_speed_bps > 0 && low_speed_sec > 0);
    if (use_low_speed_only) {
      // Allow healthy large chunked uploads/downloads to run longer than 60s
      // while aborting stalled sockets within low_speed_sec.
      curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, 0L);
    } else {
      curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, timeout_ms);
    }
    if (low_speed_bps > 0 && low_speed_sec > 0) {
      curl_easy_setopt(easy, CURLOPT_LOW_SPEED_LIMIT,
                       static_cast<long>(low_speed_bps));
      curl_easy_setopt(easy, CURLOPT_LOW_SPEED_TIME,
                       static_cast<long>(low_speed_sec));
    }
    if (opts_.max_send_speed > 0) {
      curl_easy_setopt(easy, CURLOPT_MAX_SEND_SPEED_LARGE,
                       static_cast<curl_off_t>(opts_.max_send_speed));
    }
    if (opts_.max_recv_speed > 0) {
      curl_easy_setopt(easy, CURLOPT_MAX_RECV_SPEED_LARGE,
                       static_cast<curl_off_t>(opts_.max_recv_speed));
    }
    long connect_timeout_ms =
        (req.connect_timeout_us > 0)
            ? std::max<long>(
                  1L, static_cast<long>(req.connect_timeout_us / 1000ULL))
            : std::min<long>(timeout_ms, 30000L);
    if (!use_low_speed_only) {
      // P46-7: Always clamp connect timeout to remaining deadline budget.
      connect_timeout_ms = std::min<long>(connect_timeout_ms, timeout_ms);
    }
    curl_easy_setopt(easy, CURLOPT_CONNECTTIMEOUT_MS, connect_timeout_ms);
    if (opts_.read_stall_timeout_sec > 0 && req.sink != nullptr &&
        req.method == HttpMethod::kGet) {
      job->read_stall_timeout_us = opts_.read_stall_timeout_sec * 1000000ULL;
    }
    if (req.cancel_token != nullptr || is_bulk ||
        job->read_stall_timeout_us > 0) {
      curl_easy_setopt(easy, CURLOPT_NOPROGRESS, 0L);
      curl_easy_setopt(easy, CURLOPT_XFERINFOFUNCTION, &curl_xferinfo_cb);
      curl_easy_setopt(easy, CURLOPT_XFERINFODATA, job);
    }

    if (opts_.enable_ipv4 && !opts_.enable_ipv6) {
      curl_easy_setopt(easy, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4);
    } else if (!opts_.enable_ipv4 && opts_.enable_ipv6) {
      curl_easy_setopt(easy, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V6);
    } else {
      curl_easy_setopt(easy, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_WHATEVER);
#ifdef CURLOPT_HAPPY_EYEBALLS_TIMEOUT_MS
      curl_easy_setopt(easy, CURLOPT_HAPPY_EYEBALLS_TIMEOUT_MS,
                       opts_.happy_eyeballs ? 250L : 100L);
#endif
    }

#ifdef CURLSSLOPT_EARLYDATA
    // P1-3: Opt-in HTTP/3 0-RTT Early Data ONLY on idempotent GET/HEAD
    // requests so mutating POST/PUT/PATCH/DELETE are never replay-vulnerable.
    if (opts_.http3_early_data && opts_.enable_http3 &&
        (req.method == HttpMethod::kGet || req.method == HttpMethod::kHead)) {
      curl_easy_setopt(easy, CURLOPT_SSL_OPTIONS,
                       static_cast<long>(CURLSSLOPT_EARLYDATA));
    }
#endif

    if (opts_.verify_peer) {
      curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER, 1L);
      curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST, 2L);
      curl_easy_setopt(easy, CURLOPT_CAINFO, ca_path_.c_str());
    } else {
      curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER, 0L);
      curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST, 0L);
    }

    if (!opts_.user_agent.empty()) {
      curl_easy_setopt(easy, CURLOPT_USERAGENT, opts_.user_agent.c_str());
    }
    if (!opts_.proxy.empty()) {
      curl_easy_setopt(easy, CURLOPT_PROXY, opts_.proxy.c_str());
    }

    struct curl_slist *hdrs = nullptr;
    // Disable Expect: 100-continue to avoid 1-second stalls on PUT/POST.
    hdrs = curl_slist_append(hdrs, "Expect:");
    bool has_accept_encoding = false;
    bool has_content_type = false;
    for (const auto &h : req.headers) {
      if (header_name_eq(h.name, "Content-Length")) {
        // libcurl sets exact Content-Length from POSTFIELDSIZE/INFILESIZE;
        // duplicate Content-Length headers are illegal in HTTP/2.
        continue;
      }
      if (header_name_eq(h.name, "Accept-Encoding")) {
        has_accept_encoding = true;
      }
      if (header_name_eq(h.name, "Content-Type")) {
        has_content_type = true;
      }
      std::string line = h.name + ": " + h.value;
      hdrs = curl_slist_append(hdrs, line.c_str());
    }
    if (req.accept_gzip && req.sink == nullptr && !has_accept_encoding) {
      curl_easy_setopt(easy, CURLOPT_ACCEPT_ENCODING, "gzip");
      job->accept_gzip_active = true;
    }

    bool may_have_body = req.method == HttpMethod::kPost ||
                         req.method == HttpMethod::kPut ||
                         req.method == HttpMethod::kPatch;
    if (!req.body.empty()) {
      if (!has_content_type) {
        hdrs = curl_slist_append(hdrs, "Content-Type:");
      }
      curl_easy_setopt(easy, CURLOPT_POSTFIELDS, req.body.data());
      curl_easy_setopt(easy, CURLOPT_POSTFIELDSIZE_LARGE,
                       static_cast<curl_off_t>(req.body.size()));
      if (req.method != HttpMethod::kPost) {
        curl_easy_setopt(easy, CURLOPT_CUSTOMREQUEST,
                         http_method_name(req.method));
      }
    } else if (req.body_source && req.body_size > 0) {
      if (!has_content_type) {
        hdrs = curl_slist_append(hdrs, "Content-Type:");
      }
      curl_easy_setopt(easy, CURLOPT_READFUNCTION, &curl_read_cb);
      curl_easy_setopt(easy, CURLOPT_READDATA, job);
      curl_easy_setopt(easy, CURLOPT_SEEKFUNCTION, &curl_seek_cb);
      curl_easy_setopt(easy, CURLOPT_SEEKDATA, job);
      if (req.method == HttpMethod::kPost) {
        curl_easy_setopt(easy, CURLOPT_POST, 1L);
        curl_easy_setopt(easy, CURLOPT_POSTFIELDSIZE_LARGE,
                         static_cast<curl_off_t>(req.body_size));
      } else {
        curl_easy_setopt(easy, CURLOPT_UPLOAD, 1L);
        curl_easy_setopt(easy, CURLOPT_INFILESIZE_LARGE,
                         static_cast<curl_off_t>(req.body_size));
        if (req.method != HttpMethod::kPut) {
          curl_easy_setopt(easy, CURLOPT_CUSTOMREQUEST,
                           http_method_name(req.method));
        }
      }
    } else if (req.send_empty_body || may_have_body) {
      if (!has_content_type) {
        hdrs = curl_slist_append(hdrs, "Content-Type:");
      }
      curl_easy_setopt(easy, CURLOPT_POSTFIELDS, "");
      curl_easy_setopt(easy, CURLOPT_POSTFIELDSIZE_LARGE,
                       static_cast<curl_off_t>(0));
      if (req.method != HttpMethod::kPost) {
        curl_easy_setopt(easy, CURLOPT_CUSTOMREQUEST,
                         http_method_name(req.method));
      }
    } else if (req.method == HttpMethod::kHead) {
      curl_easy_setopt(easy, CURLOPT_NOBODY, 1L);
    } else if (req.method == HttpMethod::kDelete) {
      curl_easy_setopt(easy, CURLOPT_CUSTOMREQUEST, "DELETE");
    } else {
      curl_easy_setopt(easy, CURLOPT_HTTPGET, 1L);
    }

    curl_easy_setopt(easy, CURLOPT_HTTPHEADER, hdrs);
    *headers_out = hdrs;
    return easy;
  }

  void record_stats(long http_version, bool early_data_sent = false) {
    total_requests_.fetch_add(1, std::memory_order_relaxed);
    if (early_data_sent) {
      early_data_requests_.fetch_add(1, std::memory_order_relaxed);
      DECLARE_METRIC_VALUE(cd_http3_early_data, Metric::kInternalMetrics, 0, 0,
                           1);
    }
#if LIBCURL_VERSION_NUM >= 0x074200
    if (http_version == CURL_HTTP_VERSION_3
#if LIBCURL_VERSION_NUM >= 0x075800
        || http_version == CURL_HTTP_VERSION_3ONLY
#endif
    ) {
      uint64_t prev = http3_requests_.fetch_add(1, std::memory_order_relaxed);
      {
        DECLARE_METRIC_VALUE(cd_http3_request, Metric::kInternalMetrics, 0, 0,
                             1);
      }
      if (prev == 0) {
        LOG_INFO("CurlHttpTransport negotiated HTTP/3 (QUIC active)");
      }
      return;
    }
#endif
    if (http_version == CURL_HTTP_VERSION_2_0 ||
        http_version == CURL_HTTP_VERSION_2TLS ||
        http_version == CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE) {
      uint64_t prev = http2_requests_.fetch_add(1, std::memory_order_relaxed);
      {
        DECLARE_METRIC_VALUE(cd_http2_request, Metric::kInternalMetrics, 0, 0,
                             1);
      }
      if (prev == 0) {
        LOG_INFO("CurlHttpTransport negotiated HTTP/2 (multiplexing active)");
      }
    } else if (http_version == CURL_HTTP_VERSION_1_0 ||
               http_version == CURL_HTTP_VERSION_1_1) {
      http1_requests_.fetch_add(1, std::memory_order_relaxed);
      {
        DECLARE_METRIC_VALUE(cd_http1_request, Metric::kInternalMetrics, 0, 0,
                             1);
      }
    }
  }

  void record_ip_feedback_and_slow_log(const HttpRequest &req,
                                       const HttpResponse &resp,
                                       const RequestJob &job, bool is_bulk,
                                       uint64_t start_us) {
    const uint64_t total_lat_us = steady_now_us() - start_us;
    // P42-1 + P46-1: Feed observed peer IP + RTT back into
    // SharedEndpointResolver on BOTH success and failure (for both shard and
    // FallbackMulti paths) so unhealthy backend IPs enter cooldown.
    if (opts_.shared_resolver && opts_.proxy.empty() &&
        !job.primary_ip.empty()) {
      std::string h;
      uint16_t p = 0;
      if (extract_host_port(req.url, &h, &p)) {
        const bool ok_ip = (job.multi_err == CURLM_OK &&
                            job.result == CURLE_OK && job.body_err >= 0 &&
                            resp.status > 0 && resp.status < 500);
        const uint64_t rtt_us =
            job.total_time_us > 0
                ? static_cast<uint64_t>(job.total_time_us)
                : total_lat_us;
        opts_.shared_resolver->observe_resolved_ip(
            h, job.primary_ip, ok_ip, rtt_us,
            opts_.dns_cache_timeout_sec * 1000000ULL);
      }
    }
    // P42-3 + P46-1 + P55 (P1-35): Runtime-configurable slow thresholds +
    // throttled slow logging with mount_id context.
    auto &thr = HttpSlowThresholds::global();
    const uint64_t warn_us =
        is_bulk ? thr.bulk_slow_warn_us.load(std::memory_order_relaxed)
                : thr.slow_warn_us.load(std::memory_order_relaxed);
    const uint64_t err_us =
        is_bulk ? thr.bulk_slow_error_us.load(std::memory_order_relaxed)
                : thr.slow_error_us.load(std::memory_order_relaxed);
    const uint64_t ttfb_warn_us =
        thr.ttfb_slow_warn_us.load(std::memory_order_relaxed);
    const uint64_t ttfb_err_us =
        thr.ttfb_slow_error_us.load(std::memory_order_relaxed);
    const uint64_t ttfb_us =
        job.starttransfer_time_us > 0
            ? static_cast<uint64_t>(job.starttransfer_time_us)
            : 0ULL;
    // P78 (G71-P2-02): Parse x-tos-server-time / x-oss-server-time (ms) and
    // include mount_id context in slow-request diagnostics.
    uint64_t server_time_ms = 0;
    {
      std::string_view st_sv = resp.header("x-tos-server-time");
      if (st_sv.empty()) st_sv = resp.header("x-oss-server-time");
      if (!st_sv.empty()) {
        uint64_t parsed_ms = 0;
        bool ok_ms = true;
        for (char c : st_sv) {
          if (c < '0' || c > '9') {
            ok_ms = false;
            break;
          }
          uint64_t d = static_cast<uint64_t>(c - '0');
          if (parsed_ms > (UINT64_MAX - d) / 10ULL) {
            ok_ms = false;
            break;
          }
          parsed_ms = parsed_ms * 10ULL + d;
        }
        if (ok_ms) server_time_ms = parsed_ms;
      }
    }
    const uint64_t server_time_us =
        (server_time_ms <= UINT64_MAX / 1000ULL) ? (server_time_ms * 1000ULL)
                                                 : UINT64_MAX;
    const bool server_slow =
        (opts_.server_slow_warn_us > 0 &&
         server_time_us >= opts_.server_slow_warn_us);
    const std::string_view mount_tag =
        opts_.mount_id.empty() ? std::string_view("-")
                               : std::string_view(opts_.mount_id);
    static diagnostic_log::ThrottledErrorGate s_slow_err_gate(5000, 64);
    static diagnostic_log::ThrottledErrorGate s_slow_warn_gate(5000, 128);
    if (total_lat_us >= err_us || (is_bulk && ttfb_us >= ttfb_err_us)) {
      slow_error_requests_.fetch_add(1, std::memory_order_relaxed);
      uint64_t occ = 0;
      if (s_slow_err_gate.should_log(&occ)) {
        LOG_ERROR("curl HTTP slow error (mount_id=`, `ms, ttfb=`ms, server_ms=`, bulk=`, occ=`): ` ` status=`",
                  mount_tag, total_lat_us / 1000ULL, ttfb_us / 1000ULL,
                  server_time_ms, is_bulk ? 1 : 0, occ,
                  http_method_name(req.method), redact_http_url(req.url),
                  resp.status);
      }
    } else if (total_lat_us >= warn_us ||
               (is_bulk && ttfb_us >= ttfb_warn_us) || server_slow) {
      slow_warn_requests_.fetch_add(1, std::memory_order_relaxed);
      uint64_t occ = 0;
      if (s_slow_warn_gate.should_log(&occ)) {
        LOG_WARN("curl HTTP slow warn (mount_id=`, `ms, ttfb=`ms, server_ms=`, bulk=`, occ=`): ` ` status=`",
                 mount_tag, total_lat_us / 1000ULL, ttfb_us / 1000ULL,
                 server_time_ms, is_bulk ? 1 : 0, occ,
                 http_method_name(req.method), redact_http_url(req.url),
                 resp.status);
      }
    }
  }

  int send_once(const HttpRequest &req, HttpResponse &resp) {
    for (int conn_attempt = 0; conn_attempt < 2; conn_attempt++) {
      const bool force_fresh = (conn_attempt > 0);
      if (force_fresh) {
        resp.clear();
        if (req.sink) req.sink->reset();
      }
      TransportErrorDisposition disp;
      std::string errbuf_str;
      CURLcode curl_res = CURLE_OK;
      int r = send_once_attempt(req, resp, force_fresh, &disp, &errbuf_str,
                                &curl_res);
      if (r == 0) return 0;
      disp.error_detail = errbuf_str;
      const bool pre_send = is_unambiguous_pre_send_stale_conn_error(disp);
      if (conn_attempt == 0 && !req.strict_deadline &&
          !(req.cancel_token && req.cancel_token->is_cancelled())) {
        const bool idempotent_req =
            (req.method != HttpMethod::kPost || req.idempotent_post);
        const bool can_retry_fresh =
            pre_send ||
            (idempotent_req && is_retryable_stale_reused_conn_error(disp));
        if (can_retry_fresh) {
          stale_conn_retries_.fetch_add(1, std::memory_order_relaxed);
          {
            DECLARE_METRIC_VALUE(cd_http_stale_conn_retry,
                                 Metric::kInternalMetrics, 0, 0, 1);
          }
          std::string safe_err =
              errbuf_str.empty()
                  ? std::string(curl_easy_strerror(curl_res))
                  : diagnostic_log::sanitize(errbuf_str);
          LOG_INFO("curl http ` ` hit stale/draining pooled connection (`); retrying immediately with fresh connection",
                   http_method_name(req.method), redact_http_url(req.url),
                   safe_err);
          continue;
        }
      }
      if (curl_res != CURLE_OK) {
        resp.curl_code = static_cast<int>(curl_res);
        std::string safe_err = diagnostic_log::sanitize(errbuf_str);
        LOG_WARN("curl http ` ` failed: ` (`) (errno `)",
                 http_method_name(req.method), redact_http_url(req.url),
                 curl_easy_strerror(curl_res), safe_err, -r);
      }
      if (pre_send) {
        resp.transport_pre_send_error = true;
      }
      return r;
    }
    return -EIO;
  }

  int send_once_attempt(const HttpRequest &req, HttpResponse &resp,
                        bool force_fresh_connect,
                        TransportErrorDisposition *disp_out,
                        std::string *errbuf_out, CURLcode *curl_res_out) {
    if (disp_out) *disp_out = TransportErrorDisposition{};
    if (errbuf_out) errbuf_out->clear();
    if (curl_res_out) *curl_res_out = CURLE_OK;
    if (req.cancel_token && req.cancel_token->is_cancelled()) {
      return -ECANCELED;
    }
    auto job = std::make_shared<RequestJob>();
    job->req = &req;
    job->resp = &resp;
    job->max_buffered_body = opts_.max_buffered_body;
    job->last_progress_us.store(steady_now_us(), std::memory_order_relaxed);

    if (!ensure_shards()) return -EIO;
    auto shard = pick_shard();
    // When a single shard runs inline as a Photon coroutine on owner_vcpu,
    // non-Photon OS threads or other Photon vCPUs must NOT submit to it: if
    // owner_vcpu is blocked waiting on those callers (e.g. std::thread::join),
    // the Photon pump coroutine would be starved and deadlock. Fall back to
    // the thread-safe pooled epoll-backed CURLM path in that case; multi-shard
    // OS threads (run_on_photon == false) are always safe from any thread.
    const bool can_use_shard =
        shard && (!shard->run_on_photon ||
                  (photon::CURRENT != nullptr &&
                   photon::get_vcpu() == shard->owner_vcpu));
    job->is_photon_waiter = (photon::CURRENT != nullptr);

    std::unique_ptr<FallbackMulti> fallback;
    if (!can_use_shard) {
      {
        std::lock_guard<std::mutex> lk(fallback_mu_);
        if (!fallback_pool_.empty()) {
          fallback = std::move(fallback_pool_.back());
          fallback_pool_.pop_back();
        }
      }
      if (!fallback) {
        auto fm = std::make_unique<FallbackMulti>();
        fm->ep.epoll_fd = ::epoll_create1(EPOLL_CLOEXEC);
        if (fm->ep.epoll_fd < 0) return -errno;
        fm->multi = curl_multi_init();
        if (!fm->multi) return -ENOMEM;
        configure_multi(fm->multi);
        curl_multi_setopt(fm->multi, CURLMOPT_SOCKETFUNCTION,
                          &EpollMultiState::sock_cb);
        curl_multi_setopt(fm->multi, CURLMOPT_SOCKETDATA, &fm->ep);
        curl_multi_setopt(fm->multi, CURLMOPT_TIMERFUNCTION,
                          &EpollMultiState::timer_cb);
        curl_multi_setopt(fm->multi, CURLMOPT_TIMERDATA, &fm->ep);
        fallback = std::move(fm);
      }
    }

    struct FallbackPoolGuard {
      CurlHttpTransport *self;
      std::unique_ptr<FallbackMulti> *fm;
      ~FallbackPoolGuard() {
        if (!fm || !(*fm)) return;
        std::lock_guard<std::mutex> lk(self->fallback_mu_);
        if (self->fallback_pool_.size() < 16) {
          self->fallback_pool_.push_back(std::move(*fm));
        } else {
          fm->reset();
        }
      }
    } fm_guard{this, &fallback};

    const uint64_t start_us = steady_now_us();
    const bool is_bulk =
        (req.sink != nullptr || req.body_size >= 1024ULL * 1024);
    const bool has_strict_deadline =
        req.strict_deadline || (req.method == HttpMethod::kDelete) ||
        (req.timeout_us > 0);
    uint64_t total_budget_us =
        req.timeout_us > 0 ? req.timeout_us : opts_.timeout_us;
    if (req.method == HttpMethod::kDelete) {
      if (req.strict_deadline && req.timeout_us > 0) {
        total_budget_us = std::max<uint64_t>(req.timeout_us, 1000ULL);
      } else {
        total_budget_us =
            clamp_delete_deadline_us(total_budget_us, req.timeout_us);
      }
    }
    uint64_t low_speed_bps =
        req.low_speed_limit_bps > 0
            ? req.low_speed_limit_bps
            : ((is_bulk || opts_.apply_low_speed_to_metadata)
                   ? opts_.low_speed_limit_bps
                   : 0);
    uint64_t low_speed_sec =
        req.low_speed_time_sec > 0
            ? req.low_speed_time_sec
            : (is_bulk ? opts_.low_speed_time_sec : 0);
    const bool use_low_speed_only =
        (!has_strict_deadline && req.timeout_us == 0 && is_bulk &&
         low_speed_bps > 0 && low_speed_sec > 0);

    // P46-1: Include BOTH ca_file_hash_ and opts_.proxy in easy_partition_key
    // and enforce SharedCurlPool acquisition (with CancelToken + fail-closed
    // timeout/cancel return) BEFORE allocating/configuring CURL* on both the
    // main shard path and FallbackMulti path.
    const char *dns_policy =
        (opts_.enable_ipv4 && opts_.enable_ipv6)
            ? "dual"
            : (opts_.enable_ipv6 ? "ipv6" : "ipv4");
    const SharedCurlPoolKey pool_key = SharedCurlPoolKey::from_url(
        req.url, opts_.verify_peer, dns_policy, ca_file_hash_, opts_.proxy);
    const std::string easy_partition_key = pool_key.canonical_key();

    uint64_t pool_handle_id = 0;
    bool pool_cancelled = false;
    uint64_t pool_waited_us = 0;
    const uint64_t pool_wait_ms =
        has_strict_deadline
            ? std::min<uint64_t>(
                  std::max<uint64_t>(total_budget_us / 1000ULL, 1ULL), 5000ULL)
            : std::min<uint64_t>(
                  std::max<uint64_t>(total_budget_us / 1000ULL, 100ULL),
                  5000ULL);
    const bool pool_leased = SharedCurlPool::global().acquire_slot_blocking(
        pool_key, pool_wait_ms, &pool_handle_id, nullptr,
        req.cancel_token.get(), &pool_cancelled, &pool_waited_us);
    if (!pool_leased) {
      return pool_cancelled ? -ECANCELED : -ETIMEDOUT;
    }
    bool pool_released = false;
    bool pool_ok = false;
    DEFER({
      if (!pool_released) {
        SharedCurlPool::global().release_slot(pool_key, pool_handle_id,
                                              pool_ok);
      }
    });

    // P46-7: Subtract connection-pool wait time from remaining deadline before
    // configuring curl connect/request timeouts.
    uint64_t rem_timeout_us = total_budget_us;
    if (has_strict_deadline) {
      const uint64_t elapsed_pool_us =
          std::max<uint64_t>(pool_waited_us, steady_now_us() - start_us);
      if (elapsed_pool_us >= total_budget_us) {
        return -ETIMEDOUT;
      }
      rem_timeout_us = total_budget_us - elapsed_pool_us;
    }
    // P46-7: No spurious +10s tail padding on strict deadline requests.
    const uint64_t fixed_safety_us =
        has_strict_deadline ? total_budget_us
                            : (total_budget_us + 10ULL * 1000 * 1000);
    const uint64_t stall_safety_us =
        std::max<uint64_t>(low_speed_sec * 1000000ULL, opts_.timeout_us) +
        30ULL * 1000 * 1000;

    struct curl_slist *hdrs = nullptr;
    struct curl_slist *resolve_list = nullptr;
    job->easy = build_easy(req, easy_partition_key, job.get(),
                           can_use_shard ? &shard->ep : &fallback->ep, &hdrs,
                           &resolve_list, force_fresh_connect, rem_timeout_us,
                           has_strict_deadline);
    if (!job->easy) return -ENOMEM;

    struct EasyGuard {
      CurlHttpTransport *self;
      std::string partition_key;
      CURL *easy;
      struct curl_slist *hdrs;
      struct curl_slist *resolve_list;
      ~EasyGuard() {
        if (easy) {
          if (resolve_list) curl_easy_setopt(easy, CURLOPT_RESOLVE, nullptr);
          if (hdrs) curl_easy_setopt(easy, CURLOPT_HTTPHEADER, nullptr);
          self->release_easy(partition_key, easy);
        }
        if (hdrs) curl_slist_free_all(hdrs);
        if (resolve_list) curl_slist_free_all(resolve_list);
      }
    } guard{this, easy_partition_key, job->easy, hdrs, resolve_list};

    if (!can_use_shard) {
      CURLM *local_multi = fallback->multi;
      CURLMcode mc = curl_multi_add_handle(local_multi, job->easy);
      if (mc != CURLM_OK) return -EIO;

      auto extract_fallback_timing_and_ip = [&]() {
        char *pip = nullptr;
        if (curl_easy_getinfo(job->easy, CURLINFO_PRIMARY_IP, &pip) ==
                CURLE_OK &&
            pip && pip[0] != '\0') {
          job->primary_ip.assign(pip);
        }
#ifdef CURLINFO_TOTAL_TIME_T
        curl_off_t tot_us = 0;
        if (curl_easy_getinfo(job->easy, CURLINFO_TOTAL_TIME_T, &tot_us) ==
            CURLE_OK) {
          job->total_time_us = tot_us;
        }
#endif
#ifdef CURLINFO_STARTTRANSFER_TIME_T
        curl_off_t ttfb_us = 0;
        if (curl_easy_getinfo(job->easy, CURLINFO_STARTTRANSFER_TIME_T,
                              &ttfb_us) == CURLE_OK) {
          job->starttransfer_time_us = ttfb_us;
        }
#endif
      };

      auto drain_fallback = [&](bool *done_out) {
        int msgs_left = 0;
        CURLMsg *msg = nullptr;
        while ((msg = curl_multi_info_read(local_multi, &msgs_left)) !=
               nullptr) {
          if (msg->msg == CURLMSG_DONE && msg->easy_handle == job->easy) {
            long code = 0;
            long http_ver = 0;
            long redir_cnt = 0;
            long num_conns = 0;
            long req_sz = 0;
            curl_off_t ul_bytes = 0;
            curl_off_t dl_bytes = 0;
            curl_easy_getinfo(job->easy, CURLINFO_RESPONSE_CODE, &code);
            curl_easy_getinfo(job->easy, CURLINFO_HTTP_VERSION, &http_ver);
            curl_easy_getinfo(job->easy, CURLINFO_REDIRECT_COUNT, &redir_cnt);
            curl_easy_getinfo(job->easy, CURLINFO_NUM_CONNECTS, &num_conns);
            curl_easy_getinfo(job->easy, CURLINFO_REQUEST_SIZE, &req_sz);
#ifdef CURLINFO_SIZE_UPLOAD_T
            curl_easy_getinfo(job->easy, CURLINFO_SIZE_UPLOAD_T, &ul_bytes);
#endif
#ifdef CURLINFO_SIZE_DOWNLOAD_T
            curl_easy_getinfo(job->easy, CURLINFO_SIZE_DOWNLOAD_T, &dl_bytes);
#endif
#ifdef CURLINFO_EARLYDATA_SENT_T
            curl_off_t ed_sent = 0;
            if (curl_easy_getinfo(job->easy, CURLINFO_EARLYDATA_SENT_T,
                                  &ed_sent) == CURLE_OK &&
                ed_sent > 0) {
              job->early_data_sent = true;
            }
#endif
            extract_fallback_timing_and_ip();
            resp.status = static_cast<int>(code);
            if (redir_cnt > 0) {
              resp.redirects_followed = static_cast<uint32_t>(redir_cnt);
            }
            job->http_version = http_ver;
            job->num_connects = num_conns;
            job->request_size = req_sz;
            job->size_upload = ul_bytes;
            job->size_download = dl_bytes;
            job->result = msg->data.result;
            *done_out = true;
          }
        }
      };

      bool done = false;
      bool cancelled = false;
      bool timed_out = false;
      int running = 0;
      curl_multi_socket_action(local_multi, CURL_SOCKET_TIMEOUT, 0, &running);
      drain_fallback(&done);

      struct epoll_event evs[32];
      uint32_t busy_ticks = 0;
      while (!done) {
        if (req.cancel_token && req.cancel_token->is_cancelled()) {
          cancelled = true;
          break;
        }
        uint64_t now = steady_now_us();
        if (!use_low_speed_only) {
          if (now >= start_us && (now - start_us) >= fixed_safety_us) {
            timed_out = true;
            break;
          }
        } else {
          uint64_t last_prog =
              job->last_progress_us.load(std::memory_order_relaxed);
          if (now >= last_prog && (now - last_prog) >= stall_safety_us) {
            timed_out = true;
            break;
          }
        }
        if (fallback->ep.next_deadline_us <= now) {
          fallback->ep.next_deadline_us = std::numeric_limits<uint64_t>::max();
          curl_multi_socket_action(local_multi, CURL_SOCKET_TIMEOUT, 0,
                                   &running);
          drain_fallback(&done);
          if (done) break;
        }
        int wait_ms = 50;
        if (fallback->ep.next_deadline_us !=
            std::numeric_limits<uint64_t>::max()) {
          now = steady_now_us();
          if (fallback->ep.next_deadline_us <= now) {
            wait_ms = 1;
          } else {
            uint64_t diff_ms =
                (fallback->ep.next_deadline_us - now + 999ULL) / 1000ULL;
            wait_ms =
                static_cast<int>(std::clamp<uint64_t>(diff_ms, 1ULL, 50ULL));
          }
        }
        if (!use_low_speed_only) {
          now = steady_now_us();
          uint64_t elapsed = (now >= start_us) ? (now - start_us) : 0ULL;
          if (elapsed >= fixed_safety_us) {
            timed_out = true;
            break;
          }
          uint64_t rem_ms =
              (fixed_safety_us - elapsed + 999ULL) / 1000ULL;
          wait_ms = static_cast<int>(
              std::min<uint64_t>(static_cast<uint64_t>(wait_ms),
                                 std::max<uint64_t>(1ULL, rem_ms)));
        }
        int n = 0;
        if (photon::CURRENT != nullptr) {
          n = ::epoll_wait(fallback->ep.epoll_fd, evs, 32, 0);
          if (n == 0) {
            busy_ticks = 0;
            (void)photon::wait_for_fd_readable(
                fallback->ep.epoll_fd,
                photon::Timeout(static_cast<uint64_t>(wait_ms) * 1000ULL));
            n = ::epoll_wait(fallback->ep.epoll_fd, evs, 32, 0);
          }
        } else {
          n = ::epoll_wait(fallback->ep.epoll_fd, evs, 32, wait_ms);
        }
        if (n > 0) {
          for (int i = 0; i < n && !done; i++) {
            curl_socket_t fd = static_cast<curl_socket_t>(evs[i].data.u64);
            if (fallback->ep.epoll_mask.find(fd) ==
                fallback->ep.epoll_mask.end()) {
              continue;
            }
            int ev_bits = 0;
            if (evs[i].events & EPOLLIN) ev_bits |= CURL_CSELECT_IN;
            if (evs[i].events & EPOLLOUT) ev_bits |= CURL_CSELECT_OUT;
            if (evs[i].events & (EPOLLERR | EPOLLHUP)) {
              ev_bits |= CURL_CSELECT_ERR;
            }
            curl_multi_socket_action(local_multi, fd, ev_bits, &running);
            drain_fallback(&done);
          }
          if (!done && photon::CURRENT != nullptr && ++busy_ticks >= 4) {
            busy_ticks = 0;
            photon::thread_yield();
          }
        }
      }
      if (!done && timed_out) {
        extract_fallback_timing_and_ip();
        job->result = CURLE_OPERATION_TIMEDOUT;
      }
      curl_multi_remove_handle(local_multi, job->easy);
      pool_ok = (!cancelled && !timed_out && job->body_err >= 0 &&
                 job->result == CURLE_OK);
      SharedCurlPool::global().release_slot(pool_key, pool_handle_id, pool_ok);
      pool_released = true;
      if (cancelled) return -ECANCELED;
      // P46-1: Report IP positive/negative feedback and slow-request logging
      // on FallbackMulti matching the main shard path!
      record_ip_feedback_and_slow_log(req, resp, *job, is_bulk, start_us);
      if (timed_out) return -ETIMEDOUT;
      if (job->body_err < 0) return job->body_err;
      if (job->result != CURLE_OK) {
        int e = curl_code_to_errno(job->result);
        if (errbuf_out) *errbuf_out = job->errbuf;
        if (curl_res_out) *curl_res_out = job->result;
        if (disp_out) {
          *disp_out = build_error_disposition(
              req, resp, *job,
              errbuf_out ? std::string_view(*errbuf_out) : std::string_view());
        }
        return e;
      }
      record_stats(job->http_version, job->early_data_sent);
      return 0;
    }

    shard->pending_add_mpsc.push(new ShardRunner::JobNode{nullptr, job});
    shard->wake();

    auto wait_done = [&](uint64_t wait_us) -> bool {
      if (job->is_photon_waiter) {
        return job->done_sem.wait(1, wait_us) == 0;
      }
      std::unique_lock<std::mutex> lk(job->done_mu);
      return job->done_cv.wait_for(
          lk, std::chrono::microseconds(wait_us),
          [&]() { return job->finished.load(std::memory_order_acquire); });
    };
    auto wait_done_forever = [&]() {
      if (job->is_photon_waiter) {
        job->done_sem.wait(1);
        return;
      }
      std::unique_lock<std::mutex> lk(job->done_mu);
      job->done_cv.wait(
          lk, [&]() { return job->finished.load(std::memory_order_acquire); });
    };

    // Safety ceiling respects per-request timeout_us and tracks streaming
    // progress on low-speed bulk transfers while polling cancellation.
    const uint64_t poll_slice_us =
        req.cancel_token ? (50ULL * 1000) : (500ULL * 1000);
    auto cancel_and_wait = [&]() {
      job->cancel_requested.store(true, std::memory_order_release);
      {
        std::lock_guard<std::mutex> lk(shard->queue_mu);
        shard->pending_cancel.push_back(job);
      }
      shard->wake();
      wait_done_forever();
    };
    while (true) {
      uint64_t now = steady_now_us();
      if (req.cancel_token && req.cancel_token->is_cancelled()) {
        cancel_and_wait();
        return -ECANCELED;
      }
      uint64_t wait_us = poll_slice_us;
      if (!use_low_speed_only) {
        uint64_t elapsed = now - start_us;
        if (elapsed >= fixed_safety_us) {
          cancel_and_wait();
          record_ip_feedback_and_slow_log(req, resp, *job, is_bulk, start_us);
          return -ETIMEDOUT;
        }
        wait_us = std::min<uint64_t>(wait_us, fixed_safety_us - elapsed);
      } else {
        uint64_t last_prog =
            job->last_progress_us.load(std::memory_order_relaxed);
        if (now >= last_prog && (now - last_prog) >= stall_safety_us) {
          cancel_and_wait();
          record_ip_feedback_and_slow_log(req, resp, *job, is_bulk, start_us);
          return -ETIMEDOUT;
        }
      }
      if (wait_done(wait_us)) break;
    }
    pool_ok = (job->multi_err == CURLM_OK && job->result == CURLE_OK);
    SharedCurlPool::global().release_slot(pool_key, pool_handle_id, pool_ok);
    pool_released = true;
    record_ip_feedback_and_slow_log(req, resp, *job, is_bulk, start_us);
    if (job->multi_err != CURLM_OK) return -EIO;
    if (job->body_err < 0) return job->body_err;
    if (job->result != CURLE_OK) {
      int e = curl_code_to_errno(job->result);
      if (errbuf_out) *errbuf_out = job->errbuf;
      if (curl_res_out) *curl_res_out = job->result;
      if (disp_out) {
        *disp_out = build_error_disposition(
            req, resp, *job,
            errbuf_out ? std::string_view(*errbuf_out) : std::string_view());
      }
      return e;
    }
    record_stats(job->http_version, job->early_data_sent);
    return 0;
  }

  PhotonTransportOptions opts_;
  CurlSockOptCfg sockopt_cfg_;
  bool enable_http2_ = true;
  std::string ca_path_;
  std::string ca_file_hash_;
  CURLSH *share_handle_ = nullptr;
  std::atomic<uint32_t> shard_count_{1};
  std::mutex shards_mu_;
  std::atomic<bool> shards_ready_{false};
  std::vector<std::shared_ptr<ShardRunner>> shards_;
  std::atomic<size_t> shard_rr_{0};
  std::atomic<size_t> bind_rr_{0};

  std::mutex fallback_mu_;
  std::vector<std::unique_ptr<FallbackMulti>> fallback_pool_;

  std::mutex easy_pool_mu_;
  std::unordered_map<std::string, std::vector<CURL *>> easy_pools_;
  size_t easy_pool_total_ = 0;

  std::atomic<uint64_t> total_requests_{0};
  std::atomic<uint64_t> http3_requests_{0};
  std::atomic<uint64_t> http2_requests_{0};
  std::atomic<uint64_t> http1_requests_{0};
  std::atomic<uint64_t> ktls_connections_{0};
  std::atomic<uint64_t> early_data_requests_{0};
  std::atomic<uint64_t> dns_resolve_feed_hits_{0};
  std::atomic<uint64_t> slow_warn_requests_{0};
  std::atomic<uint64_t> slow_error_requests_{0};
  std::atomic<uint64_t> stale_conn_retries_{0};
};

}  // namespace

bool curl_http_transport_supported() {
  return true;
}

bool curl_async_dns_supported(std::string *ares_version_out) {
  const curl_version_info_data *vi = curl_version_info(CURLVERSION_NOW);
  if (!vi) return false;
  if (ares_version_out) {
    if (vi->ares && vi->ares[0] != '\0') {
      *ares_version_out = vi->ares;
    } else if (vi->features & CURL_VERSION_ASYNCHDNS) {
      *ares_version_out = "threaded-resolver";
    } else {
      ares_version_out->clear();
    }
  }
  return (vi->features & CURL_VERSION_ASYNCHDNS) != 0;
}

bool curl_cares_dns_supported(std::string *ares_version_out) {
  const curl_version_info_data *vi = curl_version_info(CURLVERSION_NOW);
  if (!vi || !vi->ares || vi->ares[0] == '\0') {
    if (ares_version_out) ares_version_out->clear();
    return false;
  }
  if (ares_version_out) *ares_version_out = vi->ares;
  return true;
}

std::unique_ptr<IHttpTransport> new_curl_http_transport(
    const PhotonTransportOptions &opts, bool enable_http2) {
  return std::make_unique<CurlHttpTransport>(opts, enable_http2);
}

}  // namespace clouddrive
}  // namespace OssFileSystem

#else  // !OSSFS_HAVE_LIBCURL

namespace OssFileSystem {
namespace clouddrive {

bool curl_http_transport_supported() {
  return false;
}

bool curl_async_dns_supported(std::string *ares_version_out) {
  if (ares_version_out) ares_version_out->clear();
  return false;
}

bool curl_cares_dns_supported(std::string *ares_version_out) {
  if (ares_version_out) ares_version_out->clear();
  return false;
}

std::unique_ptr<IHttpTransport> new_curl_http_transport(
    const PhotonTransportOptions & /*opts*/, bool /*enable_http2*/) {
  return nullptr;
}

}  // namespace clouddrive
}  // namespace OssFileSystem

#endif  // OSSFS_HAVE_LIBCURL

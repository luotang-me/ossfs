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

#include "cd_http.h"

#ifdef OSSFS_HAVE_LIBCURL

#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <photon/io/fd-events.h>
#include <photon/thread/thread.h>
#include <strings.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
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
#include "common/logger.h"
#include "metric/metrics.h"

namespace OssFileSystem {
namespace clouddrive {

namespace {

constexpr int kMaxRedirects = 8;
constexpr long kMaxHostConnections = 16;
constexpr long kMaxCachedConnections = 64;
constexpr uintptr_t kWakeEventTag = 1;

uint64_t steady_now_us() {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

void ensure_curl_global_init() {
  static std::once_flag once;
  std::call_once(once, []() { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

// Process-wide CURLSH sharing DNS cache and TLS session tickets across all
// per-vCPU CurlHttpTransport instances and fallback threads.
class SharedCurlCache {
 public:
  static CURLSH *handle() {
    static SharedCurlCache inst;
    return inst.sh_;
  }

 private:
  SharedCurlCache() {
    ensure_curl_global_init();
    sh_ = curl_share_init();
    if (!sh_) return;
    curl_share_setopt(sh_, CURLSHOPT_USERDATA, this);
    curl_share_setopt(sh_, CURLSHOPT_LOCKFUNC, &lock_cb);
    curl_share_setopt(sh_, CURLSHOPT_UNLOCKFUNC, &unlock_cb);
    curl_share_setopt(sh_, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS);
    curl_share_setopt(sh_, CURLSHOPT_SHARE, CURL_LOCK_DATA_SSL_SESSION);
  }
  ~SharedCurlCache() {
    if (sh_) curl_share_cleanup(sh_);
  }

  static void lock_cb(CURL *, curl_lock_data data, curl_lock_access,
                      void *userptr) {
    auto *self = static_cast<SharedCurlCache *>(userptr);
    size_t idx = static_cast<size_t>(data) % kNumLocks;
    self->locks_[idx].lock();
  }
  static void unlock_cb(CURL *, curl_lock_data data, void *userptr) {
    auto *self = static_cast<SharedCurlCache *>(userptr);
    size_t idx = static_cast<size_t>(data) % kNumLocks;
    self->locks_[idx].unlock();
  }

  static constexpr size_t kNumLocks = 16;
  std::mutex locks_[kNumLocks];
  CURLSH *sh_ = nullptr;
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
bool libcurl_supports_http3() {
  return false;
}
#endif

void *fd_read_tag(curl_socket_t fd) {
  return reinterpret_cast<void *>((static_cast<uintptr_t>(fd) << 3) | 2ULL);
}

void *fd_write_tag(curl_socket_t fd) {
  return reinterpret_cast<void *>((static_cast<uintptr_t>(fd) << 3) | 4ULL);
}

bool header_name_eq(std::string_view a, std::string_view b) {
  return a.size() == b.size() &&
         strncasecmp(a.data(), b.data(), a.size()) == 0;
}

std::string extract_origin(std::string_view url) {
  size_t scheme = url.find("://");
  if (scheme == std::string_view::npos) return {};
  size_t auth_start = scheme + 3;
  size_t path = url.find('/', auth_start);
  std::string_view origin =
      (path == std::string_view::npos) ? url : url.substr(0, path);
  return to_lower_ascii(origin);
}

std::string resolve_redirect_url(std::string_view base_url,
                                 std::string_view location) {
  if (location.empty()) return {};
  if (location.find("://") != std::string_view::npos) {
    return std::string(location);
  }
  size_t scheme = base_url.find("://");
  if (scheme == std::string_view::npos) return std::string(location);
  if (location.size() >= 2 && location[0] == '/' && location[1] == '/') {
    return std::string(base_url.substr(0, scheme + 1)) + std::string(location);
  }
  size_t path_pos = base_url.find('/', scheme + 3);
  std::string_view origin =
      (path_pos == std::string_view::npos) ? base_url : base_url.substr(0, path_pos);
  if (location[0] == '/') {
    return std::string(origin) + std::string(location);
  }
  if (path_pos == std::string_view::npos) {
    return std::string(origin) + "/" + std::string(location);
  }
  std::string_view base_path = base_url.substr(path_pos);
  size_t q = base_path.find('?');
  if (q != std::string_view::npos) base_path = base_path.substr(0, q);
  size_t slash = base_path.rfind('/');
  std::string_view dir =
      (slash == std::string_view::npos) ? "/" : base_path.substr(0, slash + 1);
  return std::string(origin) + std::string(dir) + std::string(location);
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
  bool in_multi = false;
  std::atomic<bool> cancel_requested{false};
  std::atomic<bool> finished{false};
  char errbuf[CURL_ERROR_SIZE] = {};
  std::atomic<uint64_t> last_progress_us{0};
  uint64_t read_stall_timeout_us = 0;
  curl_off_t last_xfer_bytes = 0;
  photon::semaphore done_sem{0};
};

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
    return total;
  }
  size_t colon = line.find(':');
  if (colon != std::string_view::npos && colon > 0) {
    std::string_view name = line.substr(0, colon);
    std::string_view val = line.substr(colon + 1);
    while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
      val.remove_prefix(1);
    }
    job->resp->headers.push_back({std::string(name), std::string(val)});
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
      job->body_err = (w < 0) ? static_cast<int>(w) : -EIO;
      return 0;
    }
    job->resp->sink_bytes += total;
    return total;
  }

  if (ok && job->accept_gzip_active &&
      job->resp->body.size() + total > job->max_buffered_body) {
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
  job->body_read_pos = static_cast<uint64_t>(offset);
  return CURL_SEEKFUNC_OK;
}

class CurlHttpTransport final : public IHttpTransport {
 public:
  CurlHttpTransport(const PhotonTransportOptions &opts, bool enable_http2)
      : opts_(opts), enable_http2_(enable_http2) {
    ensure_curl_global_init();
    if (opts_.verify_peer) {
      ca_path_ = detect_ca_bundle(opts_.ca_file);
      if (ca_path_.empty()) {
        LOG_ERROR("CurlHttpTransport: no CA bundle found for TLS verification, set SSL_CERT_FILE or ca_file in the cloud drive config");
      }
    } else {
      LOG_WARN("cloud drive TLS certificate verification is disabled (curl)");
    }
  }

  ~CurlHttpTransport() override {
    shutdown_photon_runner();
    std::lock_guard<std::mutex> lk(fallback_mu_);
    for (CURLM *m : fallback_pool_) {
      if (m) curl_multi_cleanup(m);
    }
    fallback_pool_.clear();
  }

  int send(HttpRequest &req, HttpResponse &resp) override {
    resp.clear();
    if (opts_.verify_peer && ca_path_.empty()) {
      // Fail closed when strict TLS verification is requested with no CA file.
      return -EPROTO;
    }

    HttpRequest cur = req;
    cur.follow_redirects = false;
    std::string cur_origin = extract_origin(cur.url);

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

      std::string next_url = resolve_redirect_url(cur.url, loc);
      if (next_url.empty()) return 0;
      std::string next_origin = extract_origin(next_url);
      if (next_origin != cur_origin) {
        // Never leak Authorization headers across hosts or schemes.
        cur.headers.erase(
            std::remove_if(cur.headers.begin(), cur.headers.end(),
                           [](const HttpHeader &h) {
                             return header_name_eq(h.name, "Authorization");
                           }),
            cur.headers.end());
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
    return st;
  }

 private:
  struct PhotonRunner {
    CurlHttpTransport *owner = nullptr;
    CURLM *multi = nullptr;
    photon::CascadingEventEngine *poller = nullptr;
    int wake_fd = -1;
    photon::vcpu_base *owner_vcpu = nullptr;
    photon::join_handle *pump_jh = nullptr;
    std::unordered_map<curl_socket_t, uint32_t> watched_fds;
    std::unordered_map<curl_socket_t, uint32_t> armed_fds;
    uint64_t next_deadline_us = std::numeric_limits<uint64_t>::max();
    size_t active_count = 0;

    std::mutex queue_mu;
    std::vector<std::shared_ptr<RequestJob>> pending_add;
    std::vector<std::shared_ptr<RequestJob>> pending_cancel;
    std::unordered_map<CURL *, std::shared_ptr<RequestJob>> active_jobs;
    bool stopping = false;

    void wake() {
      if (wake_fd >= 0) {
        uint64_t one = 1;
        ssize_t ignored = ::write(wake_fd, &one, sizeof(one));
        (void)ignored;
      }
    }

    static bool fd_is_open(curl_socket_t fd) {
      return fd >= 0 && ::fcntl(fd, F_GETFD) >= 0;
    }

    void sync_fd_interest(curl_socket_t fd, uint32_t want) {
      if (!poller || fd == CURL_SOCKET_BAD) return;
      uint32_t armed = 0;
      auto ait = armed_fds.find(fd);
      if (ait != armed_fds.end()) armed = ait->second;

      const bool open = fd_is_open(fd);
      if (want == 0) {
        if (armed != 0) {
          if (open) {
            // Include ONE_SHOT so Photon's EventEngineEPoll clears entry.interests
            // to 0 and executes EPOLL_CTL_DEL instead of leaving ONE_SHOT stale.
            poller->rm_interest({.fd = fd,
                                 .interests = photon::EVENT_RWE |
                                              photon::ONE_SHOT,
                                 .data = nullptr});
          }
          armed_fds.erase(fd);
        }
        return;
      }
      if ((armed & photon::EVENT_READ) && !(want & photon::EVENT_READ)) {
        if (open) {
          poller->rm_interest({.fd = fd,
                               .interests = photon::EVENT_READ,
                               .data = fd_read_tag(fd)});
        }
        armed &= ~photon::EVENT_READ;
      }
      if ((armed & photon::EVENT_WRITE) && !(want & photon::EVENT_WRITE)) {
        if (open) {
          poller->rm_interest({.fd = fd,
                               .interests = photon::EVENT_WRITE,
                               .data = fd_write_tag(fd)});
        }
        armed &= ~photon::EVENT_WRITE;
      }
      if (open && !(armed & photon::EVENT_READ) && (want & photon::EVENT_READ)) {
        if (poller->add_interest(
                {.fd = fd,
                 .interests = photon::EVENT_READ | photon::ONE_SHOT,
                 .data = fd_read_tag(fd)}) == 0) {
          armed |= photon::EVENT_READ;
        }
      }
      if (open && !(armed & photon::EVENT_WRITE) &&
          (want & photon::EVENT_WRITE)) {
        if (poller->add_interest(
                {.fd = fd,
                 .interests = photon::EVENT_WRITE | photon::ONE_SHOT,
                 .data = fd_write_tag(fd)}) == 0) {
          armed |= photon::EVENT_WRITE;
        }
      }

      if (armed == 0) {
        armed_fds.erase(fd);
      } else {
        armed_fds[fd] = armed;
      }
    }

    static int closesocket_cb(void *clientp, curl_socket_t fd) {
      auto *self = static_cast<PhotonRunner *>(clientp);
      if (self && fd != CURL_SOCKET_BAD) {
        self->sync_fd_interest(fd, 0);
        self->watched_fds.erase(fd);
      }
      if (fd != CURL_SOCKET_BAD) ::close(fd);
      return 0;
    }

    static int sock_cb(CURL *, curl_socket_t fd, int what, void *userp,
                       void *) {
      auto *self = static_cast<PhotonRunner *>(userp);
      if (fd == CURL_SOCKET_BAD || !self->poller) return 0;
      // Guard against libcurl 7.88.x ngtcp2 HTTP/3 -> HTTP/2 Happy Eyeballs
      // fallback passing bogus fd=0 (stdin / /dev/null) into sock_cb, which
      // would otherwise trigger an infinite EPOLLIN spin loop.
      if (what != CURL_POLL_REMOVE && fd <= 2) {
        struct stat st {};
        if (::fstat(fd, &st) != 0 || !S_ISSOCK(st.st_mode)) {
          return 0;
        }
      }

      uint32_t want = 0;
      if (what != CURL_POLL_REMOVE) {
        if (what & CURL_POLL_IN) want |= photon::EVENT_READ;
        if (what & CURL_POLL_OUT) want |= photon::EVENT_WRITE;
      }
      if (want == 0) {
        self->watched_fds.erase(fd);
      } else {
        self->watched_fds[fd] = want;
      }
      self->sync_fd_interest(fd, want);
      return 0;
    }

    static int timer_cb(CURLM *, long timeout_ms, void *userp) {
      auto *self = static_cast<PhotonRunner *>(userp);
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

    void drain_completed() {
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
          curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &code);
          curl_easy_getinfo(easy, CURLINFO_HTTP_VERSION, &http_ver);
          job->resp->status = static_cast<int>(code);
          job->http_version = http_ver;
          job->result = res;
        }
        curl_multi_remove_handle(multi, easy);
        if (active_count > 0) active_count--;
        if (job) {
          job->in_multi = false;
          if (!job->finished.exchange(true, std::memory_order_acq_rel)) {
            job->done_sem.signal(1);
          }
        }
      }
    }

    void run_loop() {
      void *events[32];
      while (true) {
        std::vector<std::shared_ptr<RequestJob>> to_add;
        std::vector<std::shared_ptr<RequestJob>> to_cancel;
        bool stop = false;
        {
          std::lock_guard<std::mutex> lk(queue_mu);
          to_add.swap(pending_add);
          to_cancel.swap(pending_cancel);
          stop = stopping;
        }

        bool added_any = false;
        for (auto &job : to_add) {
          if (!job) continue;
          if (job->cancel_requested.load(std::memory_order_acquire)) {
            if (!job->finished.exchange(true, std::memory_order_acq_rel)) {
              job->result = CURLE_ABORTED_BY_CALLBACK;
              job->done_sem.signal(1);
            }
            continue;
          }
          CURLMcode mc = curl_multi_add_handle(multi, job->easy);
          if (mc != CURLM_OK) {
            job->multi_err = mc;
            if (!job->finished.exchange(true, std::memory_order_acq_rel)) {
              job->done_sem.signal(1);
            }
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
            curl_multi_remove_handle(multi, job->easy);
            active_jobs.erase(job->easy);
            job->in_multi = false;
            if (active_count > 0) active_count--;
            if (!job->finished.exchange(true, std::memory_order_acq_rel)) {
              job->result = CURLE_OPERATION_TIMEDOUT;
              job->done_sem.signal(1);
            }
          }
        }

        if (added_any) {
          int running = 0;
          curl_multi_socket_action(multi, CURL_SOCKET_TIMEOUT, 0, &running);
          drain_completed();
        }

        if (stop && active_count == 0) break;

        uint64_t now = steady_now_us();
        if (next_deadline_us <= now) {
          next_deadline_us = std::numeric_limits<uint64_t>::max();
          int running = 0;
          curl_multi_socket_action(multi, CURL_SOCKET_TIMEOUT, 0, &running);
          drain_completed();
          // Do NOT skip poller->wait_for_events() when libcurl/ngtcp2 re-arms
          // timeout_ms=0 (e.g. QUIC pacing waiting for incoming UDP ACKs/data);
          // skipping wait_for_events() would starve socket reads in a 100% CPU
          // livelock while unread QUIC packets pile up in the kernel Recv-Q.
        }

        {
          std::lock_guard<std::mutex> lk(queue_mu);
          if (!pending_add.empty() || !pending_cancel.empty() ||
              (stopping && active_count == 0)) {
            continue;
          }
        }

        uint64_t wait_us = 200ULL * 1000;
        if (next_deadline_us != std::numeric_limits<uint64_t>::max()) {
          now = steady_now_us();
          if (next_deadline_us <= now) {
            // Photon's CascadingEventEngine::wait_for_events() calls
            // wait_for_fd_readable(_engine_fd, timeout), where timeout=0
            // returns ETIMEDOUT immediately without polling master epoll.
            // A 1 ms floor wakes in microseconds if any socket is ready while
            // capping idle timer spin to <=1 kHz.
            wait_us = 1000ULL;
          } else {
            wait_us = std::clamp<uint64_t>(next_deadline_us - now, 1000ULL,
                                           200ULL * 1000);
          }
        }

        ssize_t n = poller->wait_for_events(events, 32, wait_us);
        if (n > 0) {
          // Coalesce multiple events for the same socket fd within one batch.
          std::vector<std::pair<curl_socket_t, int>> ready;
          ready.reserve(static_cast<size_t>(n));
          for (ssize_t i = 0; i < n; i++) {
            uintptr_t tag = reinterpret_cast<uintptr_t>(events[i]);
            if (tag == kWakeEventTag) {
              uint64_t cnt = 0;
              while (::read(wake_fd, &cnt, sizeof(cnt)) > 0) {
              }
              continue;
            }
            curl_socket_t fd = static_cast<curl_socket_t>(tag >> 3);
            int ev = (tag & 4ULL) ? CURL_CSELECT_OUT : CURL_CSELECT_IN;
            bool merged = false;
            for (auto &p : ready) {
              if (p.first == fd) {
                p.second |= ev;
                merged = true;
                break;
              }
            }
            if (!merged) ready.push_back({fd, ev});
          }

          for (const auto &p : ready) {
            // Photon ONE_SHOT automatically disarmed the fired event bit(s).
            auto ait = armed_fds.find(p.first);
            if (ait != armed_fds.end()) {
              if (p.second & CURL_CSELECT_IN) ait->second &= ~photon::EVENT_READ;
              if (p.second & CURL_CSELECT_OUT) ait->second &= ~photon::EVENT_WRITE;
              if (ait->second == 0) armed_fds.erase(ait);
            }
            if (watched_fds.find(p.first) == watched_fds.end()) continue;
            int running = 0;
            curl_multi_socket_action(multi, p.first, p.second, &running);
            drain_completed();
            // Re-arm any remaining interests libcurl still wants on this fd.
            auto wit = watched_fds.find(p.first);
            if (wit != watched_fds.end()) {
              sync_fd_interest(p.first, wit->second);
            }
          }
        }
      }

      // Clean up all curl sockets before exiting the pump coroutine.
      if (multi) {
        curl_multi_cleanup(multi);
        multi = nullptr;
      }
      if (poller && wake_fd >= 0) {
        poller->rm_interest({.fd = wake_fd,
                             .interests = photon::EVENT_READ,
                             .data = reinterpret_cast<void *>(kWakeEventTag)});
      }
      delete poller;
      poller = nullptr;
      if (wake_fd >= 0) {
        ::close(wake_fd);
        wake_fd = -1;
      }
      pump_exited_.store(true, std::memory_order_release);
    }

    static void *pump_entry(void *arg) {
      auto *holder = static_cast<std::shared_ptr<PhotonRunner> *>(arg);
      std::shared_ptr<PhotonRunner> self = std::move(*holder);
      delete holder;
      self->run_loop();
      return nullptr;
    }

    std::atomic<bool> pump_exited_{false};
  };

  void configure_multi(CURLM *m) {
    curl_multi_setopt(
        m, CURLMOPT_PIPELINING,
        enable_http2_ ? static_cast<long>(CURLPIPE_MULTIPLEX)
                      : static_cast<long>(CURLPIPE_NOTHING));
    curl_multi_setopt(m, CURLMOPT_MAX_HOST_CONNECTIONS, kMaxHostConnections);
    curl_multi_setopt(m, CURLMOPT_MAXCONNECTS, kMaxCachedConnections);
#ifdef CURLMOPT_MAX_CONCURRENT_STREAMS
    if (enable_http2_) {
      curl_multi_setopt(m, CURLMOPT_MAX_CONCURRENT_STREAMS, 100L);
    }
#endif
  }

  bool ensure_photon_runner() {
    if (runner_) return true;
    auto r = std::make_shared<PhotonRunner>();
    r->owner = this;
    r->owner_vcpu = photon::get_vcpu();
    r->wake_fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (r->wake_fd < 0) {
      LOG_ERROR("CurlHttpTransport: eventfd() failed: errno `", errno);
      return false;
    }
    r->poller = photon::new_default_cascading_engine();
    if (!r->poller) {
      LOG_ERROR("CurlHttpTransport: failed to create Photon cascading engine");
      ::close(r->wake_fd);
      r->wake_fd = -1;
      return false;
    }
    if (r->poller->add_interest(
            {.fd = r->wake_fd,
             .interests = photon::EVENT_READ,
             .data = reinterpret_cast<void *>(kWakeEventTag)}) < 0) {
      LOG_ERROR("CurlHttpTransport: failed to watch eventfd");
      delete r->poller;
      r->poller = nullptr;
      ::close(r->wake_fd);
      r->wake_fd = -1;
      return false;
    }
    r->multi = curl_multi_init();
    if (!r->multi) {
      LOG_ERROR("CurlHttpTransport: curl_multi_init() failed");
      delete r->poller;
      r->poller = nullptr;
      ::close(r->wake_fd);
      r->wake_fd = -1;
      return false;
    }
    configure_multi(r->multi);
    curl_multi_setopt(r->multi, CURLMOPT_SOCKETFUNCTION, &PhotonRunner::sock_cb);
    curl_multi_setopt(r->multi, CURLMOPT_SOCKETDATA, r.get());
    curl_multi_setopt(r->multi, CURLMOPT_TIMERFUNCTION, &PhotonRunner::timer_cb);
    curl_multi_setopt(r->multi, CURLMOPT_TIMERDATA, r.get());

    auto *holder = new std::shared_ptr<PhotonRunner>(r);
    photon::thread *th =
        photon::thread_create(&PhotonRunner::pump_entry, holder);
    r->pump_jh = photon::thread_enable_join(th);
    runner_ = std::move(r);
    return true;
  }

  void shutdown_photon_runner() {
    if (!runner_) return;
    {
      std::lock_guard<std::mutex> lk(runner_->queue_mu);
      runner_->stopping = true;
    }
    runner_->wake();
    if (photon::CURRENT != nullptr &&
        photon::get_vcpu() == runner_->owner_vcpu) {
      photon::thread_join(runner_->pump_jh);
      runner_->pump_jh = nullptr;
    } else {
      for (int i = 0; i < 5000 && !runner_->pump_exited_.load(
                                      std::memory_order_acquire);
           i++) {
        runner_->wake();
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
      }
      // Even if the owner vCPU has not yet exited, the pump coroutine holds
      // its own shared_ptr<PhotonRunner>, preventing use-after-free.
    }
    runner_.reset();
  }

  CURL *build_easy(const HttpRequest &req, RequestJob *job,
                   bool attach_photon_closesocket,
                   struct curl_slist **headers_out) {
    CURL *easy = curl_easy_init();
    if (!easy) return nullptr;

    curl_easy_setopt(easy, CURLOPT_URL, req.url.c_str());
    curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(easy, CURLOPT_ERRORBUFFER, job->errbuf);
    curl_easy_setopt(easy, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(easy, CURLOPT_PRIVATE, job);
    // Larger I/O buffers reduce curl_write_cb / curl_read_cb invocation rate
    // ~16x on multi-MB downloads/uploads.
    curl_easy_setopt(easy, CURLOPT_BUFFERSIZE, 256L * 1024L);
#ifdef CURLOPT_UPLOAD_BUFFERSIZE
    curl_easy_setopt(easy, CURLOPT_UPLOAD_BUFFERSIZE, 256L * 1024L);
#endif
    // TCP keepalive detects half-open idle CDN/API sockets proactively.
    curl_easy_setopt(easy, CURLOPT_TCP_KEEPALIVE, 1L);
    curl_easy_setopt(easy, CURLOPT_TCP_KEEPIDLE, 30L);
    curl_easy_setopt(easy, CURLOPT_TCP_KEEPINTVL, 15L);
    if (CURLSH *sh = SharedCurlCache::handle()) {
      curl_easy_setopt(easy, CURLOPT_SHARE, sh);
    }
    if (attach_photon_closesocket && runner_) {
      curl_easy_setopt(easy, CURLOPT_CLOSESOCKETFUNCTION,
                       &PhotonRunner::closesocket_cb);
      curl_easy_setopt(easy, CURLOPT_CLOSESOCKETDATA, runner_.get());
    }
    curl_easy_setopt(easy, CURLOPT_HEADERFUNCTION, &curl_header_cb);
    curl_easy_setopt(easy, CURLOPT_HEADERDATA, job);
    curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, &curl_write_cb);
    curl_easy_setopt(easy, CURLOPT_WRITEDATA, job);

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
      curl_easy_setopt(
          easy, CURLOPT_HTTP_VERSION,
          static_cast<long>(enable_http2_ ? CURL_HTTP_VERSION_2TLS
                                          : CURL_HTTP_VERSION_1_1));
    }
    if (enable_http2_ || negotiated_h3) {
      // Coalesce concurrent small metadata requests onto one HTTP/2 TLS
      // connection while allowing large bulk data streams to open fresh lanes.
      const bool is_metadata_req =
          (req.sink == nullptr && req.body_size < 1024ULL * 1024);
      curl_easy_setopt(easy, CURLOPT_PIPEWAIT, is_metadata_req ? 1L : 0L);
    }

    const bool is_bulk =
        (req.sink != nullptr || req.body_size >= 1024ULL * 1024);
    uint64_t eff_timeout_us =
        req.timeout_us > 0 ? req.timeout_us : opts_.timeout_us;
    long min_timeout_ms = req.timeout_us > 0 ? 10L : 1000L;
    long timeout_ms = std::max<long>(
        min_timeout_ms, static_cast<long>(eff_timeout_us / 1000ULL));

    uint64_t low_speed_bps =
        req.low_speed_limit_bps > 0
            ? req.low_speed_limit_bps
            : (is_bulk ? opts_.low_speed_limit_bps : 0);
    uint64_t low_speed_sec =
        req.low_speed_time_sec > 0
            ? req.low_speed_time_sec
            : (is_bulk ? opts_.low_speed_time_sec : 0);
    const bool use_low_speed_only =
        (req.timeout_us == 0 && is_bulk && low_speed_bps > 0 &&
         low_speed_sec > 0);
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
    curl_easy_setopt(easy, CURLOPT_CONNECTTIMEOUT_MS,
                     std::min<long>(timeout_ms, 30000L));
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
      curl_easy_setopt(easy, CURLOPT_HAPPY_EYEBALLS_TIMEOUT_MS, 100L);
#endif
    }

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

  void record_stats(long http_version) {
    total_requests_.fetch_add(1, std::memory_order_relaxed);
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

  int send_once(const HttpRequest &req, HttpResponse &resp) {
    if (req.cancel_token && req.cancel_token->is_cancelled()) {
      return -ECANCELED;
    }
    auto job = std::make_shared<RequestJob>();
    job->req = &req;
    job->resp = &resp;
    job->max_buffered_body = opts_.max_buffered_body;
    job->last_progress_us.store(steady_now_us(), std::memory_order_relaxed);

    if (photon::CURRENT != nullptr) {
      if (!ensure_photon_runner()) return -EIO;
    }

    const bool use_photon_runner =
        (photon::CURRENT != nullptr && runner_ &&
         photon::get_vcpu() == runner_->owner_vcpu);

    struct curl_slist *hdrs = nullptr;
    job->easy = build_easy(req, job.get(), use_photon_runner, &hdrs);
    if (!job->easy) return -ENOMEM;

    struct EasyGuard {
      CURL *easy;
      struct curl_slist *hdrs;
      ~EasyGuard() {
        if (easy) curl_easy_cleanup(easy);
        if (hdrs) curl_slist_free_all(hdrs);
      }
    } guard{job->easy, hdrs};

    const bool is_bulk =
        (req.sink != nullptr || req.body_size >= 1024ULL * 1024);
    uint64_t eff_timeout_us =
        req.timeout_us > 0 ? req.timeout_us : opts_.timeout_us;
    uint64_t low_speed_bps =
        req.low_speed_limit_bps > 0
            ? req.low_speed_limit_bps
            : (is_bulk ? opts_.low_speed_limit_bps : 0);
    uint64_t low_speed_sec =
        req.low_speed_time_sec > 0
            ? req.low_speed_time_sec
            : (is_bulk ? opts_.low_speed_time_sec : 0);
    const bool use_low_speed_only =
        (req.timeout_us == 0 && is_bulk && low_speed_bps > 0 &&
         low_speed_sec > 0);
    const uint64_t start_us = steady_now_us();

    if (use_photon_runner) {
      {
        std::lock_guard<std::mutex> lk(runner_->queue_mu);
        runner_->pending_add.push_back(job);
      }
      runner_->wake();

      // Safety ceiling respects per-request timeout_us and tracks streaming
      // progress on low-speed bulk transfers while polling cancellation.
      const uint64_t poll_slice_us =
          req.cancel_token ? (50ULL * 1000) : (500ULL * 1000);
      const uint64_t fixed_safety_us = eff_timeout_us + 10ULL * 1000 * 1000;
      const uint64_t stall_safety_us =
          std::max<uint64_t>(low_speed_sec * 1000000ULL, opts_.timeout_us) +
          30ULL * 1000 * 1000;
      auto cancel_and_wait = [&]() {
        job->cancel_requested.store(true, std::memory_order_release);
        {
          std::lock_guard<std::mutex> lk(runner_->queue_mu);
          runner_->pending_cancel.push_back(job);
        }
        runner_->wake();
        job->done_sem.wait(1);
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
            return -ETIMEDOUT;
          }
          wait_us = std::min<uint64_t>(wait_us, fixed_safety_us - elapsed);
        } else {
          uint64_t last_prog =
              job->last_progress_us.load(std::memory_order_relaxed);
          if (now >= last_prog && (now - last_prog) >= stall_safety_us) {
            cancel_and_wait();
            return -ETIMEDOUT;
          }
        }
        int w = job->done_sem.wait(1, wait_us);
        if (w == 0) break;
      }
      if (job->multi_err != CURLM_OK) return -EIO;
      if (job->body_err < 0) return job->body_err;
      if (job->result != CURLE_OK) {
        int e = curl_code_to_errno(job->result);
        std::string_view safe_url(req.url);
        size_t qpos = safe_url.find('?');
        if (qpos != std::string_view::npos) safe_url = safe_url.substr(0, qpos);
        LOG_WARN("curl http ` ` failed: ` (`) (errno `)",
                 http_method_name(req.method), safe_url,
                 curl_easy_strerror(job->result), job->errbuf, -e);
        return e;
      }
      record_stats(job->http_version);
      return 0;
    }

    // Fallback path for non-Photon threads or non-owner vCPUs: borrow an idle
    // CURLM handle from the pool so concurrent threads never serialize under
    // fallback_mu_ during curl_multi_poll.
    CURLM *local_multi = nullptr;
    {
      std::lock_guard<std::mutex> lk(fallback_mu_);
      if (!fallback_pool_.empty()) {
        local_multi = fallback_pool_.back();
        fallback_pool_.pop_back();
      }
    }
    if (!local_multi) {
      local_multi = curl_multi_init();
      if (!local_multi) return -ENOMEM;
      configure_multi(local_multi);
    }
    struct MultiPoolGuard {
      CurlHttpTransport *self;
      CURLM *m;
      ~MultiPoolGuard() {
        if (!m) return;
        std::lock_guard<std::mutex> lk(self->fallback_mu_);
        if (self->fallback_pool_.size() < 16) {
          self->fallback_pool_.push_back(m);
        } else {
          curl_multi_cleanup(m);
        }
      }
    } mguard{this, local_multi};

    CURLMcode mc = curl_multi_add_handle(local_multi, job->easy);
    if (mc != CURLM_OK) return -EIO;

    bool done = false;
    bool cancelled = false;
    while (!done) {
      if (req.cancel_token && req.cancel_token->is_cancelled()) {
        cancelled = true;
        break;
      }
      int running = 0;
      mc = curl_multi_perform(local_multi, &running);
      if (mc != CURLM_OK) {
        curl_multi_remove_handle(local_multi, job->easy);
        return -EIO;
      }
      int msgs_left = 0;
      CURLMsg *msg = nullptr;
      while ((msg = curl_multi_info_read(local_multi, &msgs_left)) != nullptr) {
        if (msg->msg == CURLMSG_DONE && msg->easy_handle == job->easy) {
          long code = 0;
          long http_ver = 0;
          curl_easy_getinfo(job->easy, CURLINFO_RESPONSE_CODE, &code);
          curl_easy_getinfo(job->easy, CURLINFO_HTTP_VERSION, &http_ver);
          resp.status = static_cast<int>(code);
          job->http_version = http_ver;
          job->result = msg->data.result;
          done = true;
        }
      }
      if (!done) {
        curl_multi_poll(local_multi, nullptr, 0, 50, nullptr);
      }
    }
    curl_multi_remove_handle(local_multi, job->easy);
    if (cancelled) return -ECANCELED;

    if (job->body_err < 0) return job->body_err;
    if (job->result != CURLE_OK) {
      return curl_code_to_errno(job->result);
    }
    record_stats(job->http_version);
    return 0;
  }

  PhotonTransportOptions opts_;
  bool enable_http2_ = true;
  std::string ca_path_;
  std::shared_ptr<PhotonRunner> runner_;

  std::mutex fallback_mu_;
  std::vector<CURLM *> fallback_pool_;

  std::atomic<uint64_t> total_requests_{0};
  std::atomic<uint64_t> http3_requests_{0};
  std::atomic<uint64_t> http2_requests_{0};
  std::atomic<uint64_t> http1_requests_{0};
};

}  // namespace

bool curl_http_transport_supported() {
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

std::unique_ptr<IHttpTransport> new_curl_http_transport(
    const PhotonTransportOptions & /*opts*/, bool /*enable_http2*/) {
  return nullptr;
}

}  // namespace clouddrive
}  // namespace OssFileSystem

#endif  // OSSFS_HAVE_LIBCURL

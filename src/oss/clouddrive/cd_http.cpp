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

#include "cd_photon_http.h"
#include "cd_zerocopy_net.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <photon/common/timeout.h>
#include <photon/io/fd-events.h>
#include <photon/net/http/client.h>
#include <photon/net/security-context/tls-stream.h>
#include <photon/net/socket.h>
#include <photon/net/utils.h>
#include <photon/thread/thread.h>
#include <photon/thread/timer.h>
#include <poll.h>
#include <strings.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>
#ifdef OSSFS_HAVE_CARES
#include <ares.h>
#include <netdb.h>
#endif

#include <algorithm>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <limits>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>

#include "common/logger.h"

namespace photon {
namespace net {
// Extended kTLS helpers provided by patched net/security-context/tls-stream.cpp.
bool tls_ktls_compiled_in();
bool tls_context_enable_ktls(TLSContext *ctx);
bool tls_stream_try_enable_ktls(ISocketStream *stream);
bool tls_stream_is_ktls_send(ISocketStream *stream);
bool tls_stream_is_ktls_recv(ISocketStream *stream);
bool tls_stream_has_ssl_pending(ISocketStream *stream);
ssize_t tls_stream_ktls_sendfile_once(ISocketStream *stream, int in_fd,
                                      off_t offset, size_t count,
                                      uint64_t wait_us);
}  // namespace net
}  // namespace photon

namespace OssFileSystem {
namespace clouddrive {

using photon::net::http::Verb;

const char *http_method_name(HttpMethod m) {
  switch (m) {
    case HttpMethod::kGet:
      return "GET";
    case HttpMethod::kHead:
      return "HEAD";
    case HttpMethod::kPost:
      return "POST";
    case HttpMethod::kPut:
      return "PUT";
    case HttpMethod::kPatch:
      return "PATCH";
    case HttpMethod::kDelete:
      return "DELETE";
  }
  return "GET";
}

void sleep_us(uint64_t us) {
  if (us == 0) return;
  if (photon::CURRENT) {
    photon::thread_usleep(us);
  } else {
    std::this_thread::sleep_for(std::chrono::microseconds(us));
  }
}

bool is_on_photon_thread() { return photon::CURRENT != nullptr; }

bool sleep_us_cancelable(uint64_t us, const CancelTokenPtr &cancel) {
  if (!cancel) {
    sleep_us(us);
    return true;
  }
  if (cancel->is_cancelled()) return false;
  constexpr uint64_t kSliceUs = 50ULL * 1000;
  uint64_t rem = us;
  while (rem > 0) {
    if (cancel->is_cancelled()) return false;
    uint64_t step = std::min<uint64_t>(rem, kSliceUs);
    sleep_us(step);
    rem -= step;
  }
  return !cancel->is_cancelled();
}

namespace {
std::mutex &scoped_cancel_mu() {
  static std::mutex mu;
  return mu;
}
std::unordered_map<const void *, CancelTokenPtr> &scoped_cancel_coros() {
  static std::unordered_map<const void *, CancelTokenPtr> m;
  return m;
}
thread_local CancelTokenPtr g_tl_scoped_cancel;
}  // namespace

ScopedCancelToken::ScopedCancelToken(CancelTokenPtr token) {
  if (!token) return;
  active_ = true;
  coro_ = static_cast<const void *>(photon::CURRENT);
  if (coro_ != nullptr) {
    std::lock_guard<std::mutex> lk(scoped_cancel_mu());
    auto &map = scoped_cancel_coros();
    auto it = map.find(coro_);
    if (it != map.end()) prev_ = std::move(it->second);
    map[coro_] = std::move(token);
  } else {
    prev_ = std::move(g_tl_scoped_cancel);
    g_tl_scoped_cancel = std::move(token);
  }
}

ScopedCancelToken::~ScopedCancelToken() {
  if (!active_) return;
  if (coro_ != nullptr) {
    std::lock_guard<std::mutex> lk(scoped_cancel_mu());
    auto &map = scoped_cancel_coros();
    if (prev_) {
      map[coro_] = std::move(prev_);
    } else {
      map.erase(coro_);
    }
  } else {
    g_tl_scoped_cancel = std::move(prev_);
  }
}

CancelTokenPtr current_scoped_cancel_token() {
  const void *coro = static_cast<const void *>(photon::CURRENT);
  if (coro != nullptr) {
    std::lock_guard<std::mutex> lk(scoped_cancel_mu());
    auto &map = scoped_cancel_coros();
    auto it = map.find(coro);
    return (it != map.end()) ? it->second : CancelTokenPtr{};
  }
  return g_tl_scoped_cancel;
}

void fsync_dir(const std::string &dir) {
  if (dir.empty()) return;
  int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd >= 0) {
    (void)::fsync(fd);
    ::close(fd);
  }
}

void fsync_parent_dir(const std::string &path) {
  size_t slash = path.rfind('/');
  if (slash == std::string::npos) {
    fsync_dir(".");
  } else if (slash == 0) {
    fsync_dir("/");
  } else {
    fsync_dir(path.substr(0, slash));
  }
}

static Verb to_verb(HttpMethod m) {
  switch (m) {
    case HttpMethod::kGet:
      return Verb::GET;
    case HttpMethod::kHead:
      return Verb::HEAD;
    case HttpMethod::kPost:
      return Verb::POST;
    case HttpMethod::kPut:
      return Verb::PUT;
    case HttpMethod::kPatch:
      return Verb::PATCH;
    case HttpMethod::kDelete:
      return Verb::DELETE;
  }
  return Verb::GET;
}

IovecUploadSource::IovecUploadSource(const struct iovec *iov, int iovcnt) {
  for (int i = 0; i < iovcnt; i++) {
    if (iov[i].iov_len == 0) continue;
    iov_.push_back(iov[i]);
    size_ += iov[i].iov_len;
  }
}

ssize_t IovecUploadSource::pread(void *buf, size_t n, uint64_t offset) {
  if (offset + n > size_) return -EINVAL;
  char *dst = static_cast<char *>(buf);
  size_t copied = 0;
  uint64_t pos = 0;
  for (const auto &v : iov_) {
    if (copied == n) break;
    uint64_t seg_end = pos + v.iov_len;
    if (offset + copied < seg_end) {
      uint64_t in_seg = offset + copied - pos;
      size_t len = std::min<uint64_t>(v.iov_len - in_seg, n - copied);
      memcpy(dst + copied, static_cast<const char *>(v.iov_base) + in_seg, len);
      copied += len;
    }
    pos = seg_end;
  }
  return copied == n ? static_cast<ssize_t>(n) : -EIO;
}

ssize_t FdUploadSource::pread(void *buf, size_t n, uint64_t offset) {
  if (offset + n > size_) return -EINVAL;
  size_t done = 0;
  while (done < n) {
    ssize_t r = ::pread(fd_, static_cast<char *>(buf) + done, n - done,
                        offset_ + offset + done);
    if (r < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    if (r == 0) return -EIO;  // the staging file is shorter than expected
    done += r;
  }
  return static_cast<ssize_t>(n);
}

void IovecSink::skip_empty() {
  while (cur_idx_ < iovcnt_ && cur_off_ >= iov_[cur_idx_].iov_len) {
    cur_idx_++;
    cur_off_ = 0;
  }
}

bool IovecSink::next_writable_span(void **buf, size_t *len) {
  skip_empty();
  if (cur_idx_ >= iovcnt_) {
    if (buf) *buf = nullptr;
    if (len) *len = 0;
    return false;
  }
  *buf = static_cast<char *>(iov_[cur_idx_].iov_base) + cur_off_;
  *len = iov_[cur_idx_].iov_len - cur_off_;
  return true;
}

void IovecSink::advance_written(size_t n) {
  written_ += n;
  while (n > 0 && cur_idx_ < iovcnt_) {
    skip_empty();
    if (cur_idx_ >= iovcnt_) break;
    size_t avail = iov_[cur_idx_].iov_len - cur_off_;
    size_t step = std::min(avail, n);
    cur_off_ += step;
    n -= step;
    if (cur_off_ >= iov_[cur_idx_].iov_len) {
      cur_idx_++;
      cur_off_ = 0;
    }
  }
}

ssize_t IovecSink::write(const void *buf, size_t n) {
  const char *src = static_cast<const char *>(buf);
  size_t copied = 0;
  while (copied < n) {
    void *dst = nullptr;
    size_t avail = 0;
    if (!next_writable_span(&dst, &avail)) break;
    size_t len = std::min(avail, n - copied);
    memcpy(dst, src + copied, len);
    advance_written(len);
    copied += len;
  }
  // P33-18 (TosFuse external-get-response): Return non-retryable -EMSGSIZE
  // (NOT retryable -EIO) when server body overflows caller sink capacity.
  if (copied != n) return -EMSGSIZE;
  return static_cast<ssize_t>(n);
}

ssize_t FdSink::write(const void *buf, size_t n) {
  if (written_ + n > capacity_) return -EMSGSIZE;
  size_t done = 0;
  while (done < n) {
    ssize_t r = ::pwrite(fd_, static_cast<const char *>(buf) + done, n - done,
                         offset_ + written_ + done);
    if (r < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    done += r;
  }
  written_ += n;
  return static_cast<ssize_t>(n);
}

std::string_view HttpResponse::header(std::string_view name) const {
  if (name.empty()) return "";
  for (const auto &h : headers) {
    if (h.name.size() == name.size() &&
        strncasecmp(h.name.data(), name.data(), name.size()) == 0) {
      return h.value;
    }
  }
  return "";
}

bool HttpResponse::singleton_header(std::string_view name,
                                    std::string_view *out) const {
  if (out) *out = "";
  if (name.empty()) return true;
  bool found = false;
  for (const auto &h : headers) {
    if (h.name.size() == name.size() &&
        strncasecmp(h.name.data(), name.data(), name.size()) == 0) {
      if (found) return false;
      found = true;
      if (out) *out = h.value;
    }
  }
  return true;
}

namespace {

constexpr size_t kDefaultIoBufSize = 256 * 1024;
constexpr size_t kZeroCopyMinBytes = 256 * 1024;
constexpr size_t kMinPooledClassBytes = 64 * 1024;
constexpr size_t kMaxPooledClassBytes = 4 * 1024 * 1024;
constexpr size_t kNumIoBufBuckets = 7;  // 64K, 128K, 256K, 512K, 1M, 2M, 4M
constexpr size_t kMaxSlabsPerBucket = 16;
constexpr size_t kMaxTotalPooledBytes = 32ULL * 1024 * 1024;
constexpr uint64_t kDnsResolveTimeoutUs = 15ULL * 1000 * 1000;

// Coroutine- and thread-safe size-class slab pool (64 KiB .. 4 MiB power-of-2
// buckets). Avoids per-request >=128 KiB heap allocations that hit glibc's
// M_MMAP_THRESHOLD while eliminating exact-size fragmentation misses and O(N)
// linear scans.
class IoBufferPool {
 public:
  static IoBufferPool &instance() {
    static IoBufferPool pool;
    return pool;
  }

  static size_t bucket_for_size(size_t sz, size_t *class_bytes_out) {
    size_t c = kMinPooledClassBytes;
    for (size_t i = 0; i < kNumIoBufBuckets; ++i) {
      if (sz <= c) {
        if (class_bytes_out) *class_bytes_out = c;
        return i;
      }
      c <<= 1;
    }
    if (class_bytes_out) *class_bytes_out = sz;
    return kNumIoBufBuckets;
  }

  std::unique_ptr<char[]> acquire(size_t sz, size_t *cap_out, bool *hit) {
    size_t alloc_sz = 0;
    size_t b = bucket_for_size(sz, &alloc_sz);
    if (cap_out) *cap_out = alloc_sz;
    if (b < kNumIoBufBuckets) {
      std::lock_guard<std::mutex> lk(mu_);
      auto &vec = buckets_[b];
      if (!vec.empty()) {
        auto ptr = std::move(vec.back());
        vec.pop_back();
        total_bytes_ = (total_bytes_ >= alloc_sz) ? (total_bytes_ - alloc_sz) : 0;
        if (hit) *hit = true;
        return ptr;
      }
    }
    if (hit) *hit = false;
    return std::unique_ptr<char[]>(new char[alloc_sz]);
  }

  void release(std::unique_ptr<char[]> buf, size_t cap) {
    if (!buf || cap < kMinPooledClassBytes || cap > kMaxPooledClassBytes) {
      return;
    }
    size_t class_sz = 0;
    size_t b = bucket_for_size(cap, &class_sz);
    if (b >= kNumIoBufBuckets || class_sz != cap) return;
    std::lock_guard<std::mutex> lk(mu_);
    auto &vec = buckets_[b];
    if (vec.size() >= kMaxSlabsPerBucket) return;
    if (total_bytes_ + cap > kMaxTotalPooledBytes) return;
    vec.push_back(std::move(buf));
    total_bytes_ += cap;
  }

  size_t trim(size_t target_bytes) {
    std::lock_guard<std::mutex> lk(mu_);
    size_t freed = 0;
    // Evict largest buckets first to reclaim memory fastest under pressure.
    for (int b = static_cast<int>(kNumIoBufBuckets) - 1;
         b >= 0 && total_bytes_ > target_bytes; --b) {
      size_t class_sz = kMinPooledClassBytes << b;
      auto &vec = buckets_[b];
      while (!vec.empty() && total_bytes_ > target_bytes) {
        vec.pop_back();
        total_bytes_ = (total_bytes_ >= class_sz) ? (total_bytes_ - class_sz) : 0;
        freed += class_sz;
      }
    }
    return freed;
  }

  size_t cached_bytes() {
    std::lock_guard<std::mutex> lk(mu_);
    return total_bytes_;
  }

 private:
  std::mutex mu_;
  size_t total_bytes_ = 0;
  std::vector<std::unique_ptr<char[]>> buckets_[kNumIoBufBuckets];
};

class PooledIoBuf {
 public:
  PooledIoBuf(size_t sz, std::atomic<uint64_t> *hits,
              std::atomic<uint64_t> *misses)
      : size_(sz) {
    bool hit = false;
    buf_ = IoBufferPool::instance().acquire(sz, &cap_, &hit);
    if (hit) {
      if (hits) hits->fetch_add(1, std::memory_order_relaxed);
    } else {
      if (misses) misses->fetch_add(1, std::memory_order_relaxed);
    }
  }
  ~PooledIoBuf() {
    IoBufferPool::instance().release(std::move(buf_), cap_);
  }
  PooledIoBuf(const PooledIoBuf &) = delete;
  PooledIoBuf &operator=(const PooledIoBuf &) = delete;
  char *data() const {
    return buf_.get();
  }
  size_t size() const {
    return size_;
  }

 private:
  size_t size_;
  size_t cap_ = 0;
  std::unique_ptr<char[]> buf_;
};

// Best-effort extraction of the underlying Linux TCP socket fd from a Photon
// ISocketStream (including PooledTCPSocketStream -> ForwardSocketStream ->
// KernelSocketStream). Validates the returned integer is an actual socket fd.
int extract_socket_fd(photon::net::ISocketStream *sock) {
  if (!sock) return -1;
  void *raw = sock->get_underlay_object(-1);
  intptr_t v = reinterpret_cast<intptr_t>(raw);
  if (v < 0 || v > 10000000) return -1;
  int fd = static_cast<int>(v);
  int sock_type = 0;
  socklen_t len = sizeof(sock_type);
  if (::getsockopt(fd, SOL_SOCKET, SO_TYPE, &sock_type, &len) != 0 ||
      sock_type != SOCK_STREAM) {
    return -1;
  }
  return fd;
}

class PipePool {
 public:
  static PipePool &instance() {
    static PipePool pool;
    return pool;
  }

  bool acquire(int out[2]) {
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!free_.empty()) {
        out[0] = free_.back().first;
        out[1] = free_.back().second;
        free_.pop_back();
        return true;
      }
    }
    if (::pipe2(out, O_NONBLOCK | O_CLOEXEC) != 0) return false;
    (void)::fcntl(out[1], F_SETPIPE_SZ, 1024 * 1024);
    return true;
  }

  void release(int fds[2], bool reusable) {
    if (fds[0] < 0 || fds[1] < 0) {
      if (fds[0] >= 0) ::close(fds[0]);
      if (fds[1] >= 0) ::close(fds[1]);
      return;
    }
    if (reusable) {
      std::lock_guard<std::mutex> lk(mu_);
      if (free_.size() < 32) {
        free_.emplace_back(fds[0], fds[1]);
        return;
      }
    }
    ::close(fds[0]);
    ::close(fds[1]);
  }

  ~PipePool() {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto &p : free_) {
      ::close(p.first);
      ::close(p.second);
    }
    free_.clear();
  }

 private:
  std::mutex mu_;
  std::vector<std::pair<int, int>> free_;
};

void apply_socket_tuning(int fd, const PhotonTransportOptions &opts) {
  if (fd < 0) return;
  int nodelay = opts.tcp_nodelay ? 1 : 0;
  (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
#ifdef TCP_QUICKACK
  int quickack = 1;
  (void)::setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, &quickack, sizeof(quickack));
#endif
  if (opts.sock_rcvbuf > 0) {
    int v = static_cast<int>(opts.sock_rcvbuf);
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &v, sizeof(v));
  }
  if (opts.sock_sndbuf > 0) {
    int v = static_cast<int>(opts.sock_sndbuf);
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &v, sizeof(v));
  }
}

struct ParsedHttpUrl {
  bool is_https = false;
  std::string host;       // unbracketed host/IP for connect
  std::string host_hdr;   // formatted Host header (bracketed for IPv6 + :port)
  uint16_t port = 80;
  std::string target;     // path + optional ?query
};

bool parse_http_or_https_url(std::string_view url, ParsedHttpUrl *out) {
  size_t prefix_len = 0;
  uint16_t default_port = 80;
  if (url.size() >= 8 && strncasecmp(url.data(), "http://", 7) == 0) {
    out->is_https = false;
    prefix_len = 7;
    default_port = 80;
  } else if (url.size() >= 9 && strncasecmp(url.data(), "https://", 8) == 0) {
    out->is_https = true;
    prefix_len = 8;
    default_port = 443;
  } else {
    return false;
  }
  std::string_view rest = url.substr(prefix_len);
  size_t slash = rest.find_first_of("/?#");
  std::string_view authority =
      (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
  std::string_view tail =
      (slash == std::string_view::npos) ? std::string_view("/")
                                        : rest.substr(slash);
  size_t frag = tail.find('#');
  if (frag != std::string_view::npos) tail = tail.substr(0, frag);
  if (tail.empty() || tail.front() != '/') {
    out->target = "/" + std::string(tail);
  } else {
    out->target = std::string(tail);
  }
  // Reject userinfo in authority on fast path so normal client handles auth.
  if (authority.find('@') != std::string_view::npos) return false;
  if (authority.empty()) return false;
  if (authority.front() == '[') {
    size_t close = authority.find(']');
    if (close == std::string_view::npos || close <= 1) return false;
    out->host = std::string(authority.substr(1, close - 1));
    std::string_view after = authority.substr(close + 1);
    if (!after.empty()) {
      if (after.front() != ':' || after.size() < 2) return false;
      unsigned long p = std::strtoul(std::string(after.substr(1)).c_str(),
                                     nullptr, 10);
      if (p == 0 || p > 65535) return false;
      out->port = static_cast<uint16_t>(p);
    } else {
      out->port = default_port;
    }
    out->host_hdr = "[" + out->host + "]";
    if (out->port != default_port) {
      out->host_hdr += ":" + std::to_string(out->port);
    }
    return true;
  }
  size_t colon = authority.rfind(':');
  if (colon != std::string_view::npos) {
    out->host = std::string(authority.substr(0, colon));
    std::string_view pstr = authority.substr(colon + 1);
    if (pstr.empty()) return false;
    unsigned long p = std::strtoul(std::string(pstr).c_str(), nullptr, 10);
    if (p == 0 || p > 65535) return false;
    out->port = static_cast<uint16_t>(p);
  } else {
    out->host = std::string(authority);
    out->port = default_port;
  }
  if (out->host.empty()) return false;
  out->host_hdr = out->host;
  if (out->port != default_port) {
    out->host_hdr += ":" + std::to_string(out->port);
  }
  return true;
}

// Returns 0 if ready, -ETIMEDOUT on timeout, or negative errno on error.
int wait_socket_io(int fd, bool for_write, uint64_t timeout_us) {
  if (photon::CURRENT != nullptr) {
    int r = for_write
                ? photon::wait_for_fd_writable(fd, photon::Timeout(timeout_us))
                : photon::wait_for_fd_readable(fd, photon::Timeout(timeout_us));
    if (r == 0) return 0;
    return -(errno ? errno : ETIMEDOUT);
  }
  struct pollfd pfd {};
  pfd.fd = fd;
  pfd.events = for_write ? POLLOUT : POLLIN;
  int timeout_ms =
      timeout_us == 0
          ? 0
          : static_cast<int>(std::min<uint64_t>(
                (timeout_us + 999ULL) / 1000ULL,
                static_cast<uint64_t>(std::numeric_limits<int>::max())));
  int r = ::poll(&pfd, 1, timeout_ms);
  if (r > 0) return 0;
  if (r == 0) return -ETIMEDOUT;
  return -(errno ? errno : EIO);
}

int wait_socket_readable(int fd, uint64_t timeout_us) {
  return wait_socket_io(fd, false, timeout_us);
}

int wait_socket_writable(int fd, uint64_t timeout_us) {
  return wait_socket_io(fd, true, timeout_us);
}

uint64_t steady_now_us() {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::string ip_to_key(const photon::net::IPAddr &ip) {
  char buf[INET6_ADDRSTRLEN] = {};
  if (ip.is_ipv4()) {
    struct in_addr v4 {};
    memcpy(&v4, &ip.a, 4);
    if (inet_ntop(AF_INET, &v4, buf, sizeof(buf))) return std::string(buf);
  } else {
    if (inet_ntop(AF_INET6, &ip.addr, buf, sizeof(buf))) {
      return std::string(buf);
    }
  }
  return std::string(reinterpret_cast<const char *>(&ip.addr), sizeof(ip.addr));
}

std::string extract_url_host(std::string_view url) {
  size_t scheme = url.find("://");
  size_t start = (scheme == std::string_view::npos) ? 0 : scheme + 3;
  size_t end = url.find_first_of("/?#", start);
  std::string_view auth =
      (end == std::string_view::npos) ? url.substr(start)
                                      : url.substr(start, end - start);
  size_t at = auth.rfind('@');
  if (at != std::string_view::npos) auth.remove_prefix(at + 1);
  if (!auth.empty() && auth.front() == '[') {
    size_t close = auth.find(']');
    if (close != std::string_view::npos) {
      return std::string(auth.substr(1, close - 1));
    }
  }
  size_t colon = auth.rfind(':');
  if (colon != std::string_view::npos) auth = auth.substr(0, colon);
  return std::string(auth);
}

bool contains_token_ci(std::string_view haystack, std::string_view needle) {
  if (needle.empty() || haystack.size() < needle.size()) return false;
  for (size_t i = 0; i + needle.size() <= haystack.size(); i++) {
    bool match = true;
    for (size_t j = 0; j < needle.size(); j++) {
      if (std::tolower(static_cast<unsigned char>(haystack[i + j])) !=
          std::tolower(static_cast<unsigned char>(needle[j]))) {
        match = false;
        break;
      }
    }
    if (match) return true;
  }
  return false;
}

}  // namespace

int gzip_decompress(std::string_view compressed, size_t max_output_bytes,
                    std::string *out) {
  if (!out) return -EINVAL;
  out->clear();
  if (compressed.empty()) return 0;

  z_stream zs {};
  if (inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK) {
    return -ENOMEM;
  }

  constexpr size_t kChunk = 64 * 1024;
  std::unique_ptr<char[]> buf(new char[kChunk]);
  zs.next_in =
      reinterpret_cast<Bytef *>(const_cast<char *>(compressed.data()));
  zs.avail_in = static_cast<uInt>(compressed.size());

  int zret = Z_OK;
  while (zret != Z_STREAM_END) {
    zs.next_out = reinterpret_cast<Bytef *>(buf.get());
    zs.avail_out = static_cast<uInt>(kChunk);
    zret = inflate(&zs, Z_NO_FLUSH);
    if (zret != Z_OK && zret != Z_STREAM_END) {
      inflateEnd(&zs);
      out->clear();
      return -EPROTO;
    }
    size_t produced = kChunk - zs.avail_out;
    if (produced > 0) {
      if (out->size() + produced > max_output_bytes) {
        inflateEnd(&zs);
        out->clear();
        return -EFBIG;
      }
      out->append(buf.get(), produced);
    }
    if (zret == Z_OK && zs.avail_in == 0 && produced == 0) {
      inflateEnd(&zs);
      out->clear();
      return -EPROTO;
    }
  }
  inflateEnd(&zs);
  return 0;
}

size_t EndpointSelector::select(const std::vector<std::string> &keys,
                                uint64_t now_us,
                                const std::function<bool(size_t)> &allow) {
  if (keys.empty()) return 0;
  std::vector<size_t> allowed;
  allowed.reserve(keys.size());
  for (size_t i = 0; i < keys.size(); i++) {
    if (!allow || allow(i)) allowed.push_back(i);
  }
  if (allowed.empty()) return keys.size();
  if (allowed.size() == 1) return allowed[0];

  pick_count_++;
  std::vector<size_t> healthy;
  healthy.reserve(allowed.size());
  for (size_t idx : allowed) {
    auto it = stats_.find(keys[idx]);
    if (it == stats_.end() || it->second.fail_until_us <= now_us) {
      healthy.push_back(idx);
    }
  }
  const auto &pool = healthy.empty() ? allowed : healthy;

  // Explore any unmeasured healthy endpoint once so all candidates get an RTT
  // baseline quickly (e.g. fast 10ms vs slow 146ms IP on Baidu PCS).
  for (size_t idx : pool) {
    auto it = stats_.find(keys[idx]);
    if (it == stats_.end() || it->second.samples == 0) {
      return idx;
    }
  }

  // Periodically (1 in 16 picks) probe another healthy endpoint so recovered
  // peers can re-enter rotation.
  if (pool.size() > 1 && (pick_count_ % 16) == 0) {
    return pool[(pick_count_ / 16) % pool.size()];
  }

  size_t best = pool[0];
  double best_rtt = stats_[keys[best]].ewma_rtt_us;
  for (size_t i = 1; i < pool.size(); i++) {
    size_t idx = pool[i];
    double rtt = stats_[keys[idx]].ewma_rtt_us;
    if (rtt < best_rtt) {
      best_rtt = rtt;
      best = idx;
    }
  }
  return best;
}

void EndpointSelector::prune_if_needed() {
  if (stats_.size() < kMaxEntries) return;
  std::vector<std::pair<uint64_t, std::string>> order;
  order.reserve(stats_.size());
  for (const auto &[k, st] : stats_) {
    order.emplace_back(st.last_used_us, k);
  }
  size_t to_evict = stats_.size() / 2;
  std::nth_element(
      order.begin(), order.begin() + static_cast<ptrdiff_t>(to_evict),
      order.end(),
      [](const auto &a, const auto &b) { return a.first < b.first; });
  for (size_t i = 0; i < to_evict; i++) {
    stats_.erase(order[i].second);
  }
}

void EndpointSelector::report_success(const std::string &key, uint64_t rtt_us) {
  if (key.empty()) return;
  if (stats_.find(key) == stats_.end()) prune_if_needed();
  auto &st = stats_[key];
  double sample = static_cast<double>(std::max<uint64_t>(rtt_us, 1));
  if (st.samples == 0) {
    st.ewma_rtt_us = sample;
  } else {
    st.ewma_rtt_us = 0.7 * st.ewma_rtt_us + 0.3 * sample;
  }
  st.samples++;
  st.fail_until_us = 0;
  st.last_used_us = steady_now_us();
}

void EndpointSelector::report_failure(const std::string &key, uint64_t now_us) {
  if (key.empty()) return;
  if (stats_.find(key) == stats_.end()) prune_if_needed();
  auto &st = stats_[key];
  st.fail_until_us = now_us + fail_cooldown_us_;
  st.last_used_us = now_us;
}

void EndpointSelector::clear() {
  stats_.clear();
  pick_count_ = 0;
}

struct SharedEndpointResolver::Impl {
  static constexpr size_t kMaxCacheHosts = 2048;
  static constexpr size_t kMaxDnsWorkers = 4;

  struct CacheEntry {
    std::vector<photon::net::IPAddr> ipv4;
    std::vector<photon::net::IPAddr> ipv6;
    size_t next_v4 = 0;
    size_t next_v6 = 0;
    bool prefer_v6 = false;
    uint64_t expire_at_us = 0;
  };

  struct InflightResolve {
    std::string host;
    std::mutex mu;
    std::condition_variable cv;
    std::vector<photon::semaphore *> photon_waiters;
    bool done = false;
    bool ok = false;
    CacheEntry entry;

    void notify_all_locked(std::vector<photon::semaphore *> *sems_out) {
      cv.notify_all();
      if (sems_out) {
        *sems_out = std::move(photon_waiters);
      }
      photon_waiters.clear();
    }

    // Event-driven wait (zero 5ms polling sleep): uses photon::semaphore on
    // Photon coroutines and std::condition_variable on OS threads.
    bool wait_until(uint64_t deadline_us,
                    std::atomic<uint64_t> *wakeup_counter) {
      if (photon::CURRENT != nullptr) {
        photon::semaphore sem(0);
        {
          std::lock_guard<std::mutex> rlk(mu);
          if (done) return ok;
          photon_waiters.push_back(&sem);
        }
        uint64_t now = steady_now_us();
        uint64_t rem = (deadline_us > now) ? (deadline_us - now) : 0;
        if (rem > 0) {
          (void)sem.wait(1, rem);
        }
        std::lock_guard<std::mutex> rlk(mu);
        auto it = std::find(photon_waiters.begin(), photon_waiters.end(), &sem);
        if (it != photon_waiters.end()) photon_waiters.erase(it);
        if (done && wakeup_counter) {
          wakeup_counter->fetch_add(1, std::memory_order_relaxed);
        }
        return done && ok;
      }
      std::unique_lock<std::mutex> rlk(mu);
      if (done) return ok;
      uint64_t now = steady_now_us();
      uint64_t rem = (deadline_us > now) ? (deadline_us - now) : 0;
      if (rem > 0) {
        cv.wait_for(rlk, std::chrono::microseconds(rem),
                    [&]() { return done; });
      }
      if (done && wakeup_counter) {
        wakeup_counter->fetch_add(1, std::memory_order_relaxed);
      }
      return done && ok;
    }
  };

  Impl(uint64_t ttl_us, uint64_t cooldown_us,
       std::atomic<uint64_t> *fetches_counter)
      : dns_ttl_us(ttl_us),
        fetches(fetches_counter),
        selector(cooldown_us) {}

  ~Impl() {
    {
      std::lock_guard<std::mutex> lk(pool_mu);
      stopping = true;
    }
    pool_cv.notify_all();
    for (auto &t : workers) {
      if (t.joinable()) t.join();
    }
  }

  void enqueue_resolve(std::shared_ptr<InflightResolve> req) {
    std::vector<photon::semaphore *> to_signal;
    {
      std::lock_guard<std::mutex> lk(pool_mu);
      if (stopping) {
        {
          std::lock_guard<std::mutex> rlk(req->mu);
          req->done = true;
          req->ok = false;
          req->notify_all_locked(&to_signal);
        }
      } else {
        queue.push_back(std::move(req));
        if (workers.size() < kMaxDnsWorkers && workers.size() < queue.size()) {
          workers.emplace_back([this]() { worker_loop(); });
        }
        pool_cv.notify_one();
        return;
      }
    }
    for (auto *sem : to_signal) sem->signal(1);
  }

  void worker_loop() {
    while (true) {
      std::shared_ptr<InflightResolve> req;
      {
        std::unique_lock<std::mutex> lk(pool_mu);
        pool_cv.wait(lk, [&]() { return stopping || !queue.empty(); });
        if (stopping && queue.empty()) return;
        req = std::move(queue.front());
        queue.pop_front();
      }
      if (fetches) fetches->fetch_add(1, std::memory_order_relaxed);
      std::vector<photon::net::IPAddr> all;
#ifdef OSSFS_HAVE_CARES
      // P39-1: Use non-blocking c-ares `ares_getaddrinfo` when compiled with
      // c-ares (avoiding libc blocking getaddrinfo/gethostbyname stalls).
      {
        // P39-1 + P41-9: Non-blocking c-ares DNS resolution using ares_getsock()
        // + ::poll() (never ::select(), which overflows FD_SETSIZE=1024 in
        // high-NOFILE FUSE daemons!) and never falling back to blocking
        // gethostbyname() after a real c-ares timeout/NXDOMAIN.
        static std::once_flag cares_init_once;
        std::call_once(cares_init_once, []() {
          (void)ares_library_init(ARES_LIB_INIT_ALL);
        });
        struct CaresCtx {
          std::vector<photon::net::IPAddr> *addrs = nullptr;
          bool done = false;
        } cctx{&all, false};
        ares_channel ch = nullptr;
        struct ares_options aopts {};
        aopts.timeout = 2000;
        aopts.tries = 2;
        bool cares_started = false;
        if (ares_init_options(&ch, &aopts,
                              ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES) == ARES_SUCCESS) {
          cares_started = true;
          struct ares_addrinfo_hints hints {};
          hints.ai_family = AF_UNSPEC;
          hints.ai_socktype = SOCK_STREAM;
          auto cb = [](void *arg, int status, int /*timeouts*/,
                       struct ares_addrinfo *result) {
            auto *ctx = static_cast<CaresCtx *>(arg);
            if (status == ARES_SUCCESS && result != nullptr) {
              for (auto *n = result->nodes; n != nullptr; n = n->ai_next) {
                char ipbuf[INET6_ADDRSTRLEN] = {};
                if (n->ai_family == AF_INET && n->ai_addr) {
                  auto *sin = reinterpret_cast<struct sockaddr_in *>(n->ai_addr);
                  if (::inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf))) {
                    photon::net::IPAddr a(ipbuf);
                    if (!a.undefined()) ctx->addrs->push_back(a);
                  }
                } else if (n->ai_family == AF_INET6 && n->ai_addr) {
                  auto *sin6 = reinterpret_cast<struct sockaddr_in6 *>(n->ai_addr);
                  if (::inet_ntop(AF_INET6, &sin6->sin6_addr, ipbuf, sizeof(ipbuf))) {
                    photon::net::IPAddr a(ipbuf);
                    if (!a.undefined()) ctx->addrs->push_back(a);
                  }
                }
              }
            }
            if (result) ares_freeaddrinfo(result);
            ctx->done = true;
          };
          ares_getaddrinfo(ch, req->host.c_str(), nullptr, &hints, cb, &cctx);
          const uint64_t deadline = steady_now_us() + 5000000ULL;
          while (!cctx.done && steady_now_us() < deadline) {
            ares_socket_t socks[ARES_GETSOCK_MAXNUM];
            int bitmask = ares_getsock(ch, socks, ARES_GETSOCK_MAXNUM);
            struct pollfd pfds[ARES_GETSOCK_MAXNUM];
            nfds_t nfds = 0;
            for (int i = 0; i < ARES_GETSOCK_MAXNUM; ++i) {
              short ev = 0;
              if (ARES_GETSOCK_READABLE(bitmask, i)) ev |= POLLIN;
              if (ARES_GETSOCK_WRITABLE(bitmask, i)) ev |= POLLOUT;
              if (ev != 0) {
                pfds[nfds].fd = socks[i];
                pfds[nfds].events = ev;
                pfds[nfds].revents = 0;
                ++nfds;
              }
            }
            if (nfds == 0) break;
            struct timeval max_tv { 0, 200000 };
            struct timeval tv {};
            struct timeval *tvp = ares_timeout(ch, &max_tv, &tv);
            int timeout_ms = 200;
            if (tvp) {
              timeout_ms = static_cast<int>(tvp->tv_sec * 1000 +
                                            (tvp->tv_usec + 999) / 1000);
              if (timeout_ms < 1) timeout_ms = 1;
              if (timeout_ms > 200) timeout_ms = 200;
            }
            int pr = ::poll(pfds, nfds, timeout_ms);
            if (pr > 0) {
              for (nfds_t i = 0; i < nfds; ++i) {
                ares_socket_t rfd =
                    (pfds[i].revents & (POLLIN | POLLERR | POLLHUP))
                        ? pfds[i].fd
                        : ARES_SOCKET_BAD;
                ares_socket_t wfd =
                    (pfds[i].revents & (POLLOUT | POLLERR | POLLHUP))
                        ? pfds[i].fd
                        : ARES_SOCKET_BAD;
                if (rfd != ARES_SOCKET_BAD || wfd != ARES_SOCKET_BAD) {
                  ares_process_fd(ch, rfd, wfd);
                }
              }
            } else if (pr == 0) {
              ares_process_fd(ch, ARES_SOCKET_BAD, ARES_SOCKET_BAD);
            }
          }
          ares_destroy(ch);
        }
        if (!cares_started && all.empty()) {
          photon::net::gethostbyname(req->host, all);
        }
      }
#else
      photon::net::gethostbyname(req->host, all);
#endif

      CacheEntry fresh;
      auto append_unique = [](std::vector<photon::net::IPAddr> &dst,
                              photon::net::IPAddr addr) {
        if (std::find(dst.begin(), dst.end(), addr) == dst.end()) {
          dst.push_back(addr);
        }
      };
      for (const auto &addr : all) {
        if (addr.is_ipv4()) {
          append_unique(fresh.ipv4, addr);
        } else if (addr.is_ipv6()) {
          append_unique(fresh.ipv6, addr);
        }
      }
      fresh.next_v4 = 0;
      fresh.next_v6 = 0;
      fresh.prefer_v6 = fresh.ipv4.empty() && !fresh.ipv6.empty();
      fresh.expire_at_us = steady_now_us() + dns_ttl_us;
      bool ok = !fresh.ipv4.empty() || !fresh.ipv6.empty();

      {
        std::lock_guard<std::mutex> lk(mu);
        auto iit = inflight.find(req->host);
        if (iit != inflight.end() && iit->second.get() == req.get()) {
          inflight.erase(iit);
        }
        if (ok) {
          if (cache.size() >= kMaxCacheHosts &&
              cache.find(req->host) == cache.end()) {
            cache.clear();
          }
          cache[req->host] = fresh;
        }
      }
      std::vector<photon::semaphore *> to_signal;
      {
        std::lock_guard<std::mutex> rlk(req->mu);
        req->entry = std::move(fresh);
        req->ok = ok;
        req->done = true;
        req->notify_all_locked(&to_signal);
      }
      for (auto *sem : to_signal) sem->signal(1);
    }
  }

  const uint64_t dns_ttl_us;
  std::atomic<uint64_t> *fetches = nullptr;
  std::mutex mu;
  std::unordered_map<std::string, CacheEntry> cache;
  std::unordered_map<std::string, std::shared_ptr<InflightResolve>> inflight;
  EndpointSelector selector;

  std::mutex pool_mu;
  std::condition_variable pool_cv;
  std::deque<std::shared_ptr<InflightResolve>> queue;
  std::vector<std::thread> workers;
  bool stopping = false;
};

SharedEndpointResolver::SharedEndpointResolver(uint64_t dns_ttl_us,
                                               uint64_t fail_cooldown_us)
    : impl_(std::make_unique<Impl>(dns_ttl_us, fail_cooldown_us,
                                   &dns_fetches_)) {}

SharedEndpointResolver::~SharedEndpointResolver() = default;

size_t SharedEndpointResolver::cache_size() {
  std::lock_guard<std::mutex> lk(impl_->mu);
  return impl_->cache.size();
}

void SharedEndpointResolver::clear() {
  std::lock_guard<std::mutex> lk(impl_->mu);
  impl_->cache.clear();
  impl_->inflight.clear();
  impl_->selector.clear();
}

void SharedEndpointResolver::seed_host_ips(const std::string &host,
                                           const std::vector<std::string> &ips,
                                           uint64_t custom_ttl_us) {
  if (host.empty() || ips.empty()) return;
  Impl::CacheEntry entry;
  for (const auto &ip_s : ips) {
    photon::net::IPAddr addr(ip_s.c_str());
    if (addr.undefined()) continue;
    if (addr.is_ipv4()) {
      if (std::find(entry.ipv4.begin(), entry.ipv4.end(), addr) ==
          entry.ipv4.end()) {
        entry.ipv4.push_back(addr);
      }
    } else if (addr.is_ipv6()) {
      if (std::find(entry.ipv6.begin(), entry.ipv6.end(), addr) ==
          entry.ipv6.end()) {
        entry.ipv6.push_back(addr);
      }
    }
  }
  if (entry.ipv4.empty() && entry.ipv6.empty()) return;
  entry.prefer_v6 = entry.ipv4.empty() && !entry.ipv6.empty();
  uint64_t ttl = custom_ttl_us > 0 ? custom_ttl_us : impl_->dns_ttl_us;
  entry.expire_at_us = steady_now_us() + ttl;
  std::lock_guard<std::mutex> lk(impl_->mu);
  impl_->cache[host] = std::move(entry);
}

void SharedEndpointResolver::observe_resolved_ip(const std::string &host,
                                                 const std::string &ip,
                                                 bool ok, uint64_t rtt_us,
                                                 uint64_t custom_ttl_us) {
  if (!impl_ || host.empty() || ip.empty()) return;
  photon::net::IPAddr addr(ip.c_str());
  if (addr.undefined()) return;
  const uint64_t now = steady_now_us();
  const uint64_t ttl = custom_ttl_us > 0 ? custom_ttl_us : impl_->dns_ttl_us;
  std::lock_guard<std::mutex> lk(impl_->mu);
  auto &ent = impl_->cache[host];
  auto &vec = addr.is_ipv4() ? ent.ipv4 : ent.ipv6;
  if (std::find(vec.begin(), vec.end(), addr) == vec.end()) {
    vec.push_back(addr);
  }
  ent.prefer_v6 = ent.ipv4.empty() && !ent.ipv6.empty();
  ent.expire_at_us = now + ttl;
  if (ok) {
    impl_->selector.report_success(ip, rtt_us > 0 ? rtt_us : 1000ULL);
  } else {
    impl_->selector.report_failure(ip, now);
  }
}

bool SharedEndpointResolver::lookup_cached_ip(std::string_view host,
                                              bool allow_ipv4, bool allow_ipv6,
                                              std::string *ip_out) {
  if (host.empty() || (!allow_ipv4 && !allow_ipv6)) return false;
  std::string key(host);
  uint64_t now = steady_now_us();
  std::lock_guard<std::mutex> lk(impl_->mu);
  auto it = impl_->cache.find(key);
  if (it == impl_->cache.end() || it->second.expire_at_us <= now) return false;
  auto pick_vec = [&](const std::vector<photon::net::IPAddr> &vec,
                      size_t &idx) -> photon::net::IPAddr {
    if (vec.empty()) return photon::net::IPAddr();
    std::vector<std::string> keys;
    keys.reserve(vec.size());
    for (const auto &a : vec) keys.push_back(ip_to_key(a));
    size_t chosen = impl_->selector.select(keys, now);
    if (chosen >= vec.size()) return photon::net::IPAddr();
    idx = (chosen + 1) % vec.size();
    return vec[chosen];
  };
  auto &entry = it->second;
  photon::net::IPAddr ip;
  if (entry.prefer_v6) {
    if (allow_ipv6) ip = pick_vec(entry.ipv6, entry.next_v6);
    if (ip.undefined() && allow_ipv4) ip = pick_vec(entry.ipv4, entry.next_v4);
  } else {
    if (allow_ipv4) ip = pick_vec(entry.ipv4, entry.next_v4);
    if (ip.undefined() && allow_ipv6) ip = pick_vec(entry.ipv6, entry.next_v6);
  }
  if (ip.undefined()) return false;
  if (ip_out) *ip_out = ip_to_key(ip);
  return true;
}

bool SharedEndpointResolver::resolve_host_async(const std::string &host,
                                                bool allow_ipv4,
                                                bool allow_ipv6,
                                                std::string *ip_out,
                                                uint64_t timeout_us) {
  if (host.empty() || (!allow_ipv4 && !allow_ipv6)) return false;
  if (lookup_cached_ip(host, allow_ipv4, allow_ipv6, ip_out)) return true;

  std::shared_ptr<Impl::InflightResolve> inflight;
  bool enqueue = false;
  {
    std::lock_guard<std::mutex> lk(impl_->mu);
    auto iit = impl_->inflight.find(host);
    if (iit != impl_->inflight.end()) {
      inflight = iit->second;
    } else {
      inflight = std::make_shared<Impl::InflightResolve>();
      inflight->host = host;
      impl_->inflight[host] = inflight;
      enqueue = true;
    }
  }
  if (enqueue) {
    impl_->enqueue_resolve(inflight);
  }
  uint64_t deadline = steady_now_us() + timeout_us;
  if (!inflight->wait_until(deadline, &event_wakeups_)) {
    return false;
  }
  return lookup_cached_ip(host, allow_ipv4, allow_ipv6, ip_out);
}

// Per-client DNS resolver delegating cached addresses & EWMA RTT stats to a
// process-wide SharedEndpointResolver while tracking per-vCPU last_resolved_ip
// for accurate RTT attribution.
class CloudDriveResolver : public photon::net::Resolver {
 public:
  CloudDriveResolver(bool allow_ipv4, bool allow_ipv6,
                     std::shared_ptr<SharedEndpointResolver> shared)
      : allow_ipv4_(allow_ipv4),
        allow_ipv6_(allow_ipv6),
        shared_(shared ? std::move(shared)
                       : std::make_shared<SharedEndpointResolver>()) {}

  photon::net::IPAddr resolve(std::string_view host) override {
    return resolve_impl(host, {});
  }

  photon::net::IPAddr resolve_filter(
      std::string_view host,
      Delegate<bool, photon::net::IPAddr> filter) override {
    return resolve_impl(host, filter);
  }

  void discard_cache(std::string_view host, photon::net::IPAddr ip) override {
    std::string key(host);
    uint64_t now = steady_now_us();
    auto &imp = *shared_->impl_;
    std::lock_guard<std::mutex> lk(imp.mu);
    if (!ip.undefined()) {
      imp.selector.report_failure(ip_to_key(ip), now);
    }
    auto it = imp.cache.find(key);
    if (it == imp.cache.end()) return;
    if (ip.undefined()) {
      imp.cache.erase(it);
      return;
    }
    auto &entry = it->second;
    auto erase_ip = [&](std::vector<photon::net::IPAddr> &vec, size_t &idx) {
      for (size_t i = 0; i < vec.size(); i++) {
        if (vec[i] == ip) {
          vec.erase(vec.begin() + static_cast<ptrdiff_t>(i));
          if (idx > i) idx--;
          if (idx >= vec.size()) idx = 0;
          return true;
        }
      }
      return false;
    };
    if (ip.is_ipv4()) {
      erase_ip(entry.ipv4, entry.next_v4);
      if (!entry.ipv6.empty()) entry.prefer_v6 = true;
    } else if (ip.is_ipv6()) {
      erase_ip(entry.ipv6, entry.next_v6);
      if (!entry.ipv4.empty()) entry.prefer_v6 = false;
    }
    if (entry.ipv4.empty() && entry.ipv6.empty()) {
      imp.cache.erase(it);
    }
  }

  uint64_t resolve_seq(const std::string &host) {
    SCOPED_LOCK(local_mu_);
    auto it = last_resolved_.find(host);
    return it == last_resolved_.end() ? 0 : it->second.seq;
  }

  photon::net::IPAddr last_resolved_ip(const std::string &host) {
    SCOPED_LOCK(local_mu_);
    auto it = last_resolved_.find(host);
    return it == last_resolved_.end() ? photon::net::IPAddr() : it->second.ip;
  }

  void report_result(const photon::net::IPAddr &ip, uint64_t rtt_us, bool ok) {
    if (ip.undefined()) return;
    std::string k = ip_to_key(ip);
    uint64_t now = steady_now_us();
    auto &imp = *shared_->impl_;
    std::lock_guard<std::mutex> lk(imp.mu);
    if (ok) {
      imp.selector.report_success(k, rtt_us);
    } else {
      imp.selector.report_failure(k, now);
    }
  }

  // P42-1: Returns interleaved dual-stack candidate IPs for RFC 8305
  // Happy Eyeballs connect probing when multiple endpoints exist.
  std::vector<std::string> candidate_ips(const std::string &host) {
    std::vector<std::string> raw;
    auto &imp = *shared_->impl_;
    bool pref_v6 = false;
    {
      std::lock_guard<std::mutex> lk(imp.mu);
      auto it = imp.cache.find(host);
      if (it != imp.cache.end()) {
        pref_v6 = it->second.prefer_v6;
        if (allow_ipv4_) {
          for (const auto &a : it->second.ipv4) raw.push_back(ip_to_key(a));
        }
        if (allow_ipv6_) {
          for (const auto &a : it->second.ipv6) raw.push_back(ip_to_key(a));
        }
      }
    }
    return interleave_happy_eyeballs_ips(raw, pref_v6);
  }

 private:
  using CacheEntry = SharedEndpointResolver::Impl::CacheEntry;

  using InflightResolve = SharedEndpointResolver::Impl::InflightResolve;

  struct LastPicked {
    photon::net::IPAddr ip;
    uint64_t seq = 0;
  };

  photon::net::IPAddr pick_from_locked(
      const std::vector<photon::net::IPAddr> &vec, size_t &idx,
      Delegate<bool, photon::net::IPAddr> filter, uint64_t now) {
    if (vec.empty()) return photon::net::IPAddr();
    std::vector<std::string> keys;
    keys.reserve(vec.size());
    for (const auto &a : vec) keys.push_back(ip_to_key(a));
    size_t chosen = shared_->impl_->selector.select(
        keys, now, [&](size_t i) { return !filter || filter.fire(vec[i]); });
    if (chosen >= vec.size()) return photon::net::IPAddr();
    idx = (chosen + 1) % vec.size();
    return vec[chosen];
  }

  photon::net::IPAddr pick_entry_locked(
      CacheEntry &entry, Delegate<bool, photon::net::IPAddr> filter,
      uint64_t now) {
    if (entry.prefer_v6) {
      if (allow_ipv6_) {
        auto a = pick_from_locked(entry.ipv6, entry.next_v6, filter, now);
        if (!a.undefined()) return a;
      }
      if (allow_ipv4_) {
        return pick_from_locked(entry.ipv4, entry.next_v4, filter, now);
      }
      return photon::net::IPAddr();
    }
    if (allow_ipv4_) {
      auto a = pick_from_locked(entry.ipv4, entry.next_v4, filter, now);
      if (!a.undefined()) return a;
    }
    if (allow_ipv6_) {
      return pick_from_locked(entry.ipv6, entry.next_v6, filter, now);
    }
    return photon::net::IPAddr();
  }

  bool entry_has_allowed_family(const CacheEntry &entry) const {
    return (allow_ipv4_ && !entry.ipv4.empty()) ||
           (allow_ipv6_ && !entry.ipv6.empty());
  }

  void record_last_picked(const std::string &key, const photon::net::IPAddr &ip) {
    if (ip.undefined()) return;
    SCOPED_LOCK(local_mu_);
    auto &lp = last_resolved_[key];
    lp.ip = ip;
    lp.seq++;
  }

  photon::net::IPAddr resolve_impl(
      std::string_view host, Delegate<bool, photon::net::IPAddr> filter) {
    std::string key(host);
    auto &imp = *shared_->impl_;
    std::shared_ptr<InflightResolve> inflight;
    bool enqueue = false;

    {
      uint64_t now = steady_now_us();
      std::lock_guard<std::mutex> lk(imp.mu);
      auto it = imp.cache.find(key);
      if (it != imp.cache.end() && it->second.expire_at_us > now &&
          entry_has_allowed_family(it->second)) {
        auto ip = pick_entry_locked(it->second, filter, now);
        record_last_picked(key, ip);
        return ip;
      }
      auto iit = imp.inflight.find(key);
      if (iit != imp.inflight.end()) {
        inflight = iit->second;
      } else {
        inflight = std::make_shared<InflightResolve>();
        inflight->host = key;
        imp.inflight[key] = inflight;
        enqueue = true;
      }
    }

    if (enqueue) {
      imp.enqueue_resolve(inflight);
    }

    // P6-3: Event-driven wait (photon::semaphore on Photon vCPU, condvar on OS
    // threads) — zero 5ms polling jitter when async DNS completes.
    uint64_t deadline = steady_now_us() + kDnsResolveTimeoutUs;
    bool ok = inflight->wait_until(deadline, &shared_->event_wakeups_);

    if (!ok) {
      LOG_ERROR("cloud drive DNS resolution for '`' failed", host);
      return photon::net::IPAddr();
    }

    photon::net::IPAddr ip;
    {
      uint64_t now = steady_now_us();
      std::lock_guard<std::mutex> lk(imp.mu);
      auto it = imp.cache.find(key);
      if (it != imp.cache.end() && entry_has_allowed_family(it->second)) {
        ip = pick_entry_locked(it->second, filter, now);
      } else {
        std::lock_guard<std::mutex> rlk(inflight->mu);
        if (entry_has_allowed_family(inflight->entry)) {
          ip = pick_entry_locked(inflight->entry, filter, now);
        }
      }
    }
    record_last_picked(key, ip);
    return ip;
  }

  bool allow_ipv4_;
  bool allow_ipv6_;
  std::shared_ptr<SharedEndpointResolver> shared_;
  photon::mutex local_mu_;
  std::unordered_map<std::string, LastPicked> last_resolved_;
};

namespace {

struct BodyWriterCtx {
  UploadSource *src;
  uint64_t offset;
  uint64_t size;
  size_t io_buf_size = kDefaultIoBufSize;
  const CancelToken *cancel = nullptr;
  std::atomic<uint64_t> *pool_hits = nullptr;
  std::atomic<uint64_t> *pool_misses = nullptr;
  bool cancelled = false;
  std::atomic<uint64_t> *last_progress_us = nullptr;
};

// Streams the request body. photon re-invokes this on a connection-level
// retry, so it always restarts from the slice beginning.
ssize_t body_writer_cb(void *ctx_ptr, photon::net::http::Request *req) {
  auto *ctx = static_cast<BodyWriterCtx *>(ctx_ptr);
  // Zero-extra-copy path for memory-backed UploadSource (IovecUploadSource).
  int iovcnt = 0;
  const struct iovec *raw = ctx->src->raw_iov(&iovcnt);
  if (raw && iovcnt > 0) {
    uint64_t pos = 0;
    uint64_t want_start = ctx->offset;
    uint64_t want_end = ctx->offset + ctx->size;
    std::vector<struct iovec> slice;
    slice.reserve(static_cast<size_t>(iovcnt));
    for (int i = 0; i < iovcnt && pos < want_end; i++) {
      uint64_t seg_end = pos + raw[i].iov_len;
      if (seg_end > want_start) {
        uint64_t s = std::max(pos, want_start);
        uint64_t e = std::min(seg_end, want_end);
        slice.push_back(
            {static_cast<char *>(raw[i].iov_base) + (s - pos), e - s});
      }
      pos = seg_end;
    }
    if (ctx->cancel && ctx->cancel->is_cancelled()) {
      ctx->cancelled = true;
      errno = ECANCELED;
      return -1;
    }
    if (!slice.empty()) {
      ssize_t w = req->writev(slice.data(), static_cast<int>(slice.size()));
      if (w != static_cast<ssize_t>(ctx->size)) return -1;
      if (ctx->last_progress_us) {
        ctx->last_progress_us->store(steady_now_us(), std::memory_order_release);
      }
    }
    return static_cast<ssize_t>(ctx->size);
  }

  size_t bsz = std::max<size_t>(64 * 1024, ctx->io_buf_size);
  PooledIoBuf buf(bsz, ctx->pool_hits, ctx->pool_misses);
  uint64_t done = 0;
  while (done < ctx->size) {
    if (ctx->cancel && ctx->cancel->is_cancelled()) {
      ctx->cancelled = true;
      errno = ECANCELED;
      return -1;
    }
    size_t n = std::min<uint64_t>(buf.size(), ctx->size - done);
    ssize_t r = ctx->src->pread(buf.data(), n, ctx->offset + done);
    if (r != static_cast<ssize_t>(n)) return -1;
    if (req->write(buf.data(), n) != static_cast<ssize_t>(n)) return -1;
    if (ctx->last_progress_us) {
      ctx->last_progress_us->store(steady_now_us(), std::memory_order_release);
    }
    done += n;
  }
  return static_cast<ssize_t>(done);
}

}  // namespace

std::vector<std::string> parse_bind_ips_csv(std::string_view csv) {
  std::vector<std::string> out;
  size_t i = 0;
  while (i < csv.size()) {
    while (i < csv.size() &&
           (csv[i] == ',' || csv[i] == ';' || csv[i] == ' ' || csv[i] == '\t')) {
      i++;
    }
    size_t start = i;
    while (i < csv.size() && csv[i] != ',' && csv[i] != ';' &&
           csv[i] != ' ' && csv[i] != '\t') {
      i++;
    }
    if (i > start) {
      std::string tok(csv.substr(start, i - start));
      // Strip optional surrounding brackets on IPv6 literals.
      if (tok.size() >= 2 && tok.front() == '[' && tok.back() == ']') {
        tok = tok.substr(1, tok.size() - 2);
      }
      struct in_addr v4 {};
      struct in6_addr v6 {};
      if (inet_pton(AF_INET, tok.c_str(), &v4) == 1 ||
          inet_pton(AF_INET6, tok.c_str(), &v6) == 1) {
        out.push_back(std::move(tok));
      } else {
        LOG_WARN("ignoring invalid bind_ips entry '`'", tok);
      }
    }
  }
  return out;
}

bool kernel_tls_supported() {
  static const bool supported = []() {
    // Check /proc/sys/net/ipv4/tcp_available_ulp first (non-intrusive).
    int fd = ::open("/proc/sys/net/ipv4/tcp_available_ulp",
                    O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
      char buf[256] = {};
      ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
      ::close(fd);
      if (n > 0) {
        std::string_view sv(buf, static_cast<size_t>(n));
        size_t pos = 0;
        while (pos < sv.size()) {
          while (pos < sv.size() && std::isspace(static_cast<unsigned char>(sv[pos]))) {
            pos++;
          }
          size_t end = pos;
          while (end < sv.size() && !std::isspace(static_cast<unsigned char>(sv[end]))) {
            end++;
          }
          if (sv.substr(pos, end - pos) == "tls") return true;
          pos = end;
        }
      }
    }
#ifdef TCP_ULP
    // Fallback probe: test setsockopt(TCP_ULP, "tls") on an unconnected socket.
    // On kernels with CONFIG_TLS=y/m (loaded), setsockopt on unconnected TCP
    // fails with ENOTCONN (not ENOENT/ENOPROTOOPT).
    int s = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s >= 0) {
      int r = ::setsockopt(s, IPPROTO_TCP, TCP_ULP, "tls", sizeof("tls"));
      int e = errno;
      ::close(s);
      return (r == 0 || e == ENOTCONN);
    }
#endif
    return false;
  }();
  return supported;
}

std::string redact_http_url(std::string_view url) {
  size_t cut = url.find_first_of("?#");
  std::string_view base =
      (cut == std::string_view::npos) ? url : url.substr(0, cut);
  size_t scheme = base.find("://");
  if (scheme == std::string_view::npos) return std::string(base);
  size_t auth_start = scheme + 3;
  size_t path_pos = base.find('/', auth_start);
  std::string_view authority = (path_pos == std::string_view::npos)
                                   ? base.substr(auth_start)
                                   : base.substr(auth_start, path_pos - auth_start);
  size_t at = authority.rfind('@');
  if (at == std::string_view::npos) return std::string(base);
  std::string out;
  out.reserve(base.size());
  out.append(base.substr(0, auth_start));
  out.append("***@");
  out.append(authority.substr(at + 1));
  if (path_pos != std::string_view::npos) {
    out.append(base.substr(path_pos));
  }
  return out;
}

std::string extract_http_origin(std::string_view url) {
  size_t scheme_pos = url.find("://");
  if (scheme_pos == std::string_view::npos) return {};
  std::string scheme;
  scheme.reserve(scheme_pos);
  for (size_t i = 0; i < scheme_pos; i++) {
    scheme.push_back(
        static_cast<char>(std::tolower(static_cast<unsigned char>(url[i]))));
  }
  if (scheme != "http" && scheme != "https") return {};
  size_t auth_start = scheme_pos + 3;
  size_t auth_end = url.find_first_of("/?#", auth_start);
  std::string_view authority = (auth_end == std::string_view::npos)
                                   ? url.substr(auth_start)
                                   : url.substr(auth_start, auth_end - auth_start);
  size_t at = authority.rfind('@');
  if (at != std::string_view::npos) {
    authority = authority.substr(at + 1);
  }
  if (authority.empty()) return {};

  std::string host;
  std::string port;
  if (authority.front() == '[') {
    size_t close = authority.find(']');
    if (close == std::string_view::npos) return {};
    host.assign(authority.substr(0, close + 1));
    if (close + 1 < authority.size()) {
      if (authority[close + 1] != ':') return {};
      port.assign(authority.substr(close + 2));
    }
  } else {
    size_t colon = authority.rfind(':');
    if (colon != std::string_view::npos) {
      host.assign(authority.substr(0, colon));
      port.assign(authority.substr(colon + 1));
    } else {
      host.assign(authority);
    }
  }
  if (host.empty()) return {};
  for (char &c : host) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  if ((scheme == "http" && port == "80") ||
      (scheme == "https" && port == "443")) {
    port.clear();
  }
  std::string out = scheme + "://" + host;
  if (!port.empty()) {
    out.push_back(':');
    out.append(port);
  }
  return out;
}

std::string resolve_http_redirect_url(std::string_view base_url,
                                      std::string_view location) {
  while (!location.empty() &&
         (location.front() == ' ' || location.front() == '\t' ||
          location.front() == '\r' || location.front() == '\n')) {
    location.remove_prefix(1);
  }
  while (!location.empty() &&
         (location.back() == ' ' || location.back() == '\t' ||
          location.back() == '\r' || location.back() == '\n')) {
    location.remove_suffix(1);
  }
  if (location.empty()) return {};

  std::string resolved;
  size_t loc_scheme = location.find("://");
  if (loc_scheme != std::string_view::npos) {
    resolved.assign(location);
  } else {
    // Reject non-hierarchical schemes like "javascript:..." or "data:...".
    size_t colon = location.find(':');
    size_t slash = location.find('/');
    size_t qmark = location.find('?');
    size_t hash = location.find('#');
    size_t delim = std::min({slash, qmark, hash});
    if (colon != std::string_view::npos && colon < delim) {
      return {};
    }
    size_t base_scheme = base_url.find("://");
    if (base_scheme == std::string_view::npos) return {};
    if (location.size() >= 2 && location[0] == '/' && location[1] == '/') {
      resolved = std::string(base_url.substr(0, base_scheme + 1)) +
                 std::string(location);
    } else {
      size_t auth_end = base_url.find_first_of("/?#", base_scheme + 3);
      std::string_view base_origin = (auth_end == std::string_view::npos)
                                         ? base_url
                                         : base_url.substr(0, auth_end);
      if (location[0] == '/') {
        resolved = std::string(base_origin) + std::string(location);
      } else if (auth_end == std::string_view::npos ||
                 base_url[auth_end] != '/') {
        resolved = std::string(base_origin) + "/" + std::string(location);
      } else {
        std::string_view base_path = base_url.substr(auth_end);
        size_t cut = base_path.find_first_of("?#");
        if (cut != std::string_view::npos) base_path = base_path.substr(0, cut);
        size_t last_slash = base_path.rfind('/');
        std::string_view dir = (last_slash == std::string_view::npos)
                                   ? "/"
                                   : base_path.substr(0, last_slash + 1);
        resolved =
            std::string(base_origin) + std::string(dir) + std::string(location);
      }
    }
  }
  if (extract_http_origin(resolved).empty()) return {};
  return resolved;
}

void strip_cross_origin_auth_headers(std::vector<HttpHeader> *headers) {
  if (!headers) return;
  auto is_sensitive = [](std::string_view name) {
    return (name.size() == 13 &&
            strncasecmp(name.data(), "Authorization", 13) == 0) ||
           (name.size() == 19 &&
            strncasecmp(name.data(), "Proxy-Authorization", 19) == 0) ||
           (name.size() == 6 && strncasecmp(name.data(), "Cookie", 6) == 0);
  };
  headers->erase(
      std::remove_if(headers->begin(), headers->end(),
                     [&](const HttpHeader &h) { return is_sensitive(h.name); }),
      headers->end());
}

std::string detect_ca_bundle(const std::string &configured_ca) {
  if (!configured_ca.empty()) return configured_ca;
  const char *env = std::getenv("SSL_CERT_FILE");
  if (env && env[0] != '\0') return std::string(env);
  // P30 (P1): Unified 9-path multi-distro CA bundle probe (aligned with ssl_probe.h).
  static constexpr const char *kDefaultCaPaths[] = {
      "/etc/ssl/certs/ca-certificates.crt",
      "/etc/pki/tls/certs/ca-bundle.crt",
      "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
      "/etc/ssl/ca-bundle.pem",
      "/etc/pki/tls/cacert.pem",
      "/etc/ssl/cert.pem",
      "/var/lib/ca-certificates/ca-bundle.pem",
      "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
      "/usr/share/ca-certificates/cacert.pem",
  };
  for (const char *path : kDefaultCaPaths) {
    if (::access(path, R_OK) == 0) {
      return std::string(path);
    }
  }
  return {};
}

namespace {

// Process-wide TLSContext cache shared with Photon's thread_local PooledDialer.
// Photon's PooledDialer stores the raw TLSContext* inside its per-vCPU socket
// pool until photon::fini(), so freeing a TLSContext in ~PhotonHttpTransport()
// causes heap-use-after-free on subsequent requests or late NewSessionTickets.
// Entries live until process exit (after photon::fini()), avoiding both UAF
// and LSan leaks.
class SharedTlsContextCache {
 public:
  static photon::net::TLSContext *get_verified(const std::string &ca_path,
                                               bool enable_ktls = false) {
    static SharedTlsContextCache instance;
    std::string key = ca_path;
    if (!ca_path.empty()) {
      int fd = ::open(ca_path.c_str(), O_RDONLY | O_CLOEXEC);
      if (fd >= 0) {
        uint64_t h = 14695981039346656037ULL;
        uint64_t total = 0;
        char buf[4096];
        ssize_t n = 0;
        while ((n = ::read(fd, buf, sizeof(buf))) > 0) {
          total += static_cast<uint64_t>(n);
          for (ssize_t i = 0; i < n; i++) {
            h ^= static_cast<unsigned char>(buf[i]);
            h *= 1099511628211ULL;
          }
        }
        ::close(fd);
        key += "|" + std::to_string(total) + ":" + std::to_string(h);
      }
    }
    key += enable_ktls ? "|ktls=1" : "|ktls=0";
    std::lock_guard<std::mutex> lk(instance.mu_);
    auto it = instance.contexts_.find(key);
    if (it != instance.contexts_.end()) return it->second.get();

    // Use TLSVersion::SSL23 (TLS_method with TLS 1.2 min enforced in patched
    // tls-stream.cpp) so Photon negotiates TLS 1.3 + client session resumption.
    std::unique_ptr<photon::net::TLSContext> ctx(
        photon::net::new_tls_context(nullptr, nullptr, nullptr,
                                     photon::net::TLSVersion::SSL23));
    if (!ctx) {
      LOG_ERROR("failed to create TLS context");
      return nullptr;
    }
    if (enable_ktls) {
      (void)photon::net::tls_context_enable_ktls(ctx.get());
    }
    ctx->set_verify_mode(photon::net::VerifyMode::PEER);
    if (ca_path.empty()) {
      LOG_ERROR("no CA bundle found for TLS verification, set SSL_CERT_FILE or ca_file in the cloud drive config");
    } else if (ctx->set_ca_file(ca_path.c_str()) != 0) {
      LOG_ERROR("failed to load CA bundle `", ca_path);
    }
    auto *raw = ctx.get();
    instance.contexts_.emplace(std::move(key), std::move(ctx));
    return raw;
  }

  static photon::net::TLSContext *get_unverified(bool enable_ktls = false) {
    static SharedTlsContextCache instance;
    std::string key = enable_ktls ? "__unverified__|ktls=1" : "__unverified__|ktls=0";
    std::lock_guard<std::mutex> lk(instance.mu_);
    auto it = instance.contexts_.find(key);
    if (it != instance.contexts_.end()) return it->second.get();
    std::unique_ptr<photon::net::TLSContext> ctx(
        photon::net::new_tls_context(nullptr, nullptr, nullptr,
                                     photon::net::TLSVersion::SSL23));
    if (!ctx) return nullptr;
    if (enable_ktls) {
      (void)photon::net::tls_context_enable_ktls(ctx.get());
    }
    ctx->set_verify_mode(photon::net::VerifyMode::NONE);
    ctx->set_verify_hostname(false);
    auto *raw = ctx.get();
    instance.contexts_.emplace(std::move(key), std::move(ctx));
    return raw;
  }

 private:
  std::mutex mu_;
  std::unordered_map<std::string, std::unique_ptr<photon::net::TLSContext>>
      contexts_;
};

}  // namespace

bool photon_ktls_compiled_in() {
  return photon::net::tls_ktls_compiled_in();
}

size_t trim_io_buffer_pool(size_t target_bytes) {
  return IoBufferPool::instance().trim(target_bytes);
}

size_t io_buffer_pool_bytes() {
  return IoBufferPool::instance().cached_bytes();
}

std::vector<std::string> interleave_happy_eyeballs_ips(
    const std::vector<std::string> &ips, bool prefer_ipv6) {
  std::vector<std::string> v4;
  std::vector<std::string> v6;
  std::unordered_set<std::string> seen;
  for (const auto &ip : ips) {
    if (ip.empty() || !seen.insert(ip).second) continue;
    struct in_addr a4 {};
    struct in6_addr a6 {};
    if (::inet_pton(AF_INET6, ip.c_str(), &a6) == 1) {
      v6.push_back(ip);
    } else if (::inet_pton(AF_INET, ip.c_str(), &a4) == 1) {
      v4.push_back(ip);
    }
  }
  const auto &primary = prefer_ipv6 ? v6 : v4;
  const auto &secondary = prefer_ipv6 ? v4 : v6;
  std::vector<std::string> out;
  out.reserve(primary.size() + secondary.size());
  size_t i = 0;
  size_t j = 0;
  while (i < primary.size() || j < secondary.size()) {
    if (i < primary.size()) out.push_back(primary[i++]);
    if (j < secondary.size()) out.push_back(secondary[j++]);
  }
  return out;
}

int happy_eyeballs_connect_tcp(const std::vector<std::string> &ordered_ips,
                               uint16_t port, uint64_t timeout_us,
                               uint64_t stagger_ms,
                               std::string *connected_ip_out) {
  if (ordered_ips.empty() || port == 0) return -EINVAL;
  const uint64_t start_us = steady_now_us();
  const uint64_t deadline_us =
      start_us + (timeout_us > 0 ? timeout_us : 10ULL * 1000 * 1000);
  const uint64_t stagger_us = stagger_ms * 1000ULL;

  struct Pending {
    int fd = -1;
    std::string ip;
  };
  std::vector<Pending> pending;
  size_t next_idx = 0;
  uint64_t next_launch_us = start_us;
  int last_err = ECONNREFUSED;

  auto close_all = [&]() {
    for (auto &p : pending) {
      if (p.fd >= 0) ::close(p.fd);
    }
    pending.clear();
  };

  auto launch_one = [&]() -> int {
    while (next_idx < ordered_ips.size()) {
      const std::string &ip = ordered_ips[next_idx++];
      struct sockaddr_storage ss {};
      socklen_t slen = 0;
      int family = AF_UNSPEC;
      struct in6_addr a6 {};
      struct in_addr a4 {};
      if (::inet_pton(AF_INET6, ip.c_str(), &a6) == 1) {
        auto *sin6 = reinterpret_cast<struct sockaddr_in6 *>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = a6;
        sin6->sin6_port = htons(port);
        slen = sizeof(struct sockaddr_in6);
        family = AF_INET6;
      } else if (::inet_pton(AF_INET, ip.c_str(), &a4) == 1) {
        auto *sin4 = reinterpret_cast<struct sockaddr_in *>(&ss);
        sin4->sin_family = AF_INET;
        sin4->sin_addr = a4;
        sin4->sin_port = htons(port);
        slen = sizeof(struct sockaddr_in);
        family = AF_INET;
      } else {
        continue;
      }
      int fd = ::socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
      if (fd < 0) {
        last_err = errno ? errno : EIO;
        continue;
      }
      int r = ::connect(fd, reinterpret_cast<struct sockaddr *>(&ss), slen);
      if (r == 0) {
        if (connected_ip_out) *connected_ip_out = ip;
        return fd;
      }
      if (errno == EINPROGRESS) {
        pending.push_back({fd, ip});
        next_launch_us = steady_now_us() + stagger_us;
        return -EAGAIN;
      }
      last_err = errno ? errno : ECONNREFUSED;
      ::close(fd);
    }
    return -ENOENT;
  };

  while (true) {
    uint64_t now = steady_now_us();
    if (now >= deadline_us) {
      close_all();
      return -ETIMEDOUT;
    }
    if (next_idx < ordered_ips.size() &&
        (pending.empty() || now >= next_launch_us)) {
      int lr = launch_one();
      if (lr >= 0) {
        close_all();
        return lr;
      }
    }
    if (pending.empty()) {
      if (next_idx >= ordered_ips.size()) {
        return -(last_err ? last_err : ECONNREFUSED);
      }
      continue;
    }

    uint64_t wait_until = deadline_us;
    if (next_idx < ordered_ips.size() && next_launch_us < wait_until) {
      wait_until = next_launch_us;
    }
    now = steady_now_us();
    uint64_t wait_us = (wait_until > now) ? (wait_until - now) : 0;
    int poll_ms = static_cast<int>(
        std::min<uint64_t>((wait_us + 999ULL) / 1000ULL, 50ULL));
    if (photon::CURRENT != nullptr && poll_ms > 5) poll_ms = 5;

    std::vector<struct pollfd> pfds(pending.size());
    for (size_t i = 0; i < pending.size(); ++i) {
      pfds[i].fd = pending[i].fd;
      pfds[i].events = POLLOUT;
      pfds[i].revents = 0;
    }
    int pr = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()),
                    photon::CURRENT != nullptr ? 0 : poll_ms);
    if (pr == 0 && photon::CURRENT != nullptr && wait_us > 0) {
      sleep_us(std::min<uint64_t>(wait_us, 2000ULL));
      continue;
    }
    if (pr > 0) {
      for (size_t i = 0; i < pending.size();) {
        if (pfds[i].revents == 0) {
          ++i;
          continue;
        }
        int so_err = 0;
        socklen_t elen = sizeof(so_err);
        if (::getsockopt(pending[i].fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) ==
                0 &&
            so_err == 0) {
          int win_fd = pending[i].fd;
          std::string win_ip = pending[i].ip;
          pending[i].fd = -1;
          close_all();
          if (connected_ip_out) *connected_ip_out = std::move(win_ip);
          return win_fd;
        }
        last_err = so_err ? so_err : ECONNREFUSED;
        ::close(pending[i].fd);
        pending.erase(pending.begin() + static_cast<ptrdiff_t>(i));
        pfds.erase(pfds.begin() + static_cast<ptrdiff_t>(i));
      }
    }
  }
}

PhotonHttpTransport::PhotonHttpTransport(const PhotonTransportOptions &opts)
    : opts_(opts) {
  if (opts_.io_buffer_size < 64 * 1024) {
    opts_.io_buffer_size = kDefaultIoBufSize;
  }
  const bool want_ktls =
      opts_.enable_ktls && kernel_tls_supported() && photon_ktls_compiled_in();
  if (opts_.verify_peer) {
    std::string ca = detect_ca_bundle(opts_.ca_file);
    tls_ = SharedTlsContextCache::get_verified(ca, want_ktls);
  } else {
    LOG_WARN("cloud drive TLS certificate verification is disabled");
    tls_ = SharedTlsContextCache::get_unverified(want_ktls);
  }

  client_ = photon::net::http::new_http_client(nullptr, tls_);
  if (!opts_.bind_ips.empty()) {
    std::vector<photon::net::IPAddr> ips;
    ips.reserve(opts_.bind_ips.size());
    for (const auto &ip_s : opts_.bind_ips) {
      photon::net::IPAddr addr(ip_s.c_str());
      if (!addr.undefined()) {
        ips.push_back(addr);
      }
    }
    if (!ips.empty()) {
      client_->set_bind_ips(ips);
      LOG_INFO("PhotonHttpTransport bound to ` local source IP(s)", ips.size());
    }
  }
  resolver_ = new CloudDriveResolver(opts_.enable_ipv4, opts_.enable_ipv6,
                                     opts_.shared_resolver);
  client_->set_resolver(resolver_, true);
  // Leave Photon Client's global m_timeout unlimited so per-operation
  // op->timeout (up to 600s for bulk transfers) is never clamped by Photon's
  // std::min(op->timeout, m_timeout) (H20).
  client_->timeout(UINT64_MAX);
  if (opts_.connection_idle_expiration_us > 0) {
    client_->set_connection_idle_expiration(
        opts_.connection_idle_expiration_us);
  }
  if (!opts_.user_agent.empty()) client_->set_user_agent(opts_.user_agent);
  if (!opts_.proxy.empty()) client_->set_proxy(opts_.proxy);
}

PhotonHttpTransport::~PhotonHttpTransport() {
  delete client_;
}

HttpTransportStats PhotonHttpTransport::transport_stats() const {
  HttpTransportStats st;
  st.total_requests = total_requests_.load(std::memory_order_relaxed);
  st.http1_requests = http1_requests_.load(std::memory_order_relaxed);
  st.direct_iov_reads = direct_iov_reads_.load(std::memory_order_relaxed);
  st.direct_iov_bytes = direct_iov_bytes_.load(std::memory_order_relaxed);
  st.pool_buf_hits = pool_buf_hits_.load(std::memory_order_relaxed);
  st.pool_buf_misses = pool_buf_misses_.load(std::memory_order_relaxed);
  st.zero_copy_sendfile_bytes =
      zero_copy_sendfile_bytes_.load(std::memory_order_relaxed);
  st.zero_copy_splice_bytes =
      zero_copy_splice_bytes_.load(std::memory_order_relaxed);
  st.zero_copy_msg_tx_bytes =
      zero_copy_msg_tx_bytes_.load(std::memory_order_relaxed);
  st.ktls_connections = ktls_connections_.load(std::memory_order_relaxed);
  st.slow_warn_requests = slow_warn_requests_.load(std::memory_order_relaxed);
  st.slow_error_requests = slow_error_requests_.load(std::memory_order_relaxed);
  return st;
}

int PhotonHttpTransport::send_zero_copy_http(HttpRequest &req,
                                             HttpResponse &resp,
                                             bool can_sendfile,
                                             bool can_splice, bool *handled) {
  *handled = false;
  ParsedHttpUrl parsed;
  if (!parse_http_or_https_url(req.url, &parsed)) return 0;
  if (parsed.is_https &&
      !(opts_.enable_ktls && kernel_tls_supported() &&
        photon_ktls_compiled_in())) {
    return 0;
  }

  const uint64_t eff_timeout_us =
      req.timeout_us > 0
          ? req.timeout_us
          : std::max<uint64_t>(opts_.timeout_us,
                               opts_.low_speed_time_sec > 0
                                   ? (600ULL * 1000 * 1000)
                                   : 0);
  // P42-2: Per-progress stall watchdog window + low-speed rate enforcement so
  // blackholed zero-copy connections abort promptly instead of hanging 600s!
  const uint64_t req_stall_sec =
      req.low_speed_time_sec > 0 ? req.low_speed_time_sec
                                 : opts_.low_speed_time_sec;
  const uint64_t eff_ls_bps =
      req.low_speed_limit_bps > 0 ? req.low_speed_limit_bps
                                  : opts_.low_speed_limit_bps;
  const uint64_t stall_window_us =
      (req_stall_sec > 0)
          ? std::min<uint64_t>(eff_timeout_us,
                               std::max<uint64_t>(req_stall_sec * 1000000ULL,
                                                  1000000ULL))
          : eff_timeout_us;

  // Build HTTP/1.1 request headers once so connection retries reuse them.
  std::string hdr;
  hdr.reserve(1024);
  hdr += http_method_name(req.method);
  hdr += ' ';
  hdr += parsed.target;
  hdr += " HTTP/1.1\r\nHost: ";
  hdr += parsed.host_hdr;
  hdr += "\r\nConnection: keep-alive\r\n";
  bool has_ua = false;
  bool has_cl = false;
  for (const auto &h : req.headers) {
    if (h.name.size() == 10 && strncasecmp(h.name.data(), "User-Agent", 10) == 0) {
      has_ua = true;
    } else if (h.name.size() == 14 &&
               strncasecmp(h.name.data(), "Content-Length", 14) == 0) {
      has_cl = true;
    } else if (h.name.size() == 4 &&
               strncasecmp(h.name.data(), "Host", 4) == 0) {
      continue;
    } else if (h.name.size() == 10 &&
               strncasecmp(h.name.data(), "Connection", 10) == 0) {
      continue;
    }
    hdr += h.name;
    hdr += ": ";
    hdr += h.value;
    hdr += "\r\n";
  }
  if (!has_ua && !opts_.user_agent.empty()) {
    hdr += "User-Agent: ";
    hdr += opts_.user_agent;
    hdr += "\r\n";
  }
  if (!has_cl) {
    if (!req.body.empty()) {
      hdr += "Content-Length: " + std::to_string(req.body.size()) + "\r\n";
    } else if (req.body_source && req.body_size > 0) {
      hdr += "Content-Length: " + std::to_string(req.body_size) + "\r\n";
    } else if (req.send_empty_body || req.method == HttpMethod::kPost ||
               req.method == HttpMethod::kPut ||
               req.method == HttpMethod::kPatch) {
      hdr += "Content-Length: 0\r\n";
    }
  }
  hdr += "\r\n";

  // Allow 1 transparent retry on a stale pooled keep-alive connection.
  for (int attempt = 0; attempt < 2; attempt++) {
    if (req.cancel_token && req.cancel_token->is_cancelled()) {
      *handled = true;
      return -ECANCELED;
    }
    uint64_t start_us = steady_now_us();
    photon::net::ISocketStream *sock = nullptr;
    bool allow_pool_reuse = true;
    if (parsed.is_https && !opts_.verify_peer && tls_) {
      // Unverified HTTPS (e.g. local loopback self-signed server): dial raw TCP
      // and wrap with our unverified kTLS TLSContext so we never depend on
      // another transport's thread_local PooledDialer verification mode.
      photon::net::ISocketStream *raw_tcp =
          client_->native_connect(parsed.host, parsed.port, false, eff_timeout_us);
      if (raw_tcp) {
        sock = photon::net::new_tls_stream(
            tls_, raw_tcp, photon::net::SecurityRole::Client, true);
        if (!sock) {
          raw_tcp->close();
          delete raw_tcp;
        } else {
          photon::net::tls_stream_set_hostname(sock, parsed.host.c_str());
          (void)photon::net::tls_stream_try_enable_ktls(sock);
          allow_pool_reuse = false;
        }
      }
    } else {
      sock = client_->native_connect(parsed.host, parsed.port, parsed.is_https,
                                     eff_timeout_us);
      if (sock && parsed.is_https) {
        (void)photon::net::tls_stream_try_enable_ktls(sock);
      }
    }
    if (!sock) {
      int e = errno ? errno : EIO;
      if (resolver_) {
        auto ip = resolver_->last_resolved_ip(parsed.host);
        if (!ip.undefined()) {
          resolver_->report_result(ip, steady_now_us() - start_us, false);
        }
        // P42-1: On connect failure with multi-IP/dual-stack host, run an RFC
        // 8305 Happy Eyeballs probe to identify a healthy winning IP and update
        // SharedEndpointResolver preference before retrying!
        if (attempt == 0 && opts_.proxy.empty()) {
          auto cand = resolver_->candidate_ips(parsed.host);
          if (cand.size() > 1) {
            std::string win_ip;
            const uint64_t he_to =
                std::min<uint64_t>(eff_timeout_us, 3ULL * 1000 * 1000);
            int pfd = happy_eyeballs_connect_tcp(cand, parsed.port, he_to, 250,
                                                 &win_ip);
            if (pfd >= 0) {
              ::close(pfd);
              if (opts_.shared_resolver && !win_ip.empty()) {
                opts_.shared_resolver->observe_resolved_ip(
                    parsed.host, win_ip, /*ok=*/true,
                    steady_now_us() - start_us,
                    opts_.dns_cache_timeout_sec * 1000000ULL);
              }
              continue;
            }
          }
        }
      }
      *handled = true;
      return -e;
    }
    const uint64_t sock_io_timeout_us =
        std::min<uint64_t>(eff_timeout_us, stall_window_us);
    sock->timeout(sock_io_timeout_us);
    uint64_t last_progress_us = steady_now_us();
    uint64_t rate_win_start_us = last_progress_us;
    uint64_t rate_win_bytes = 0;
    const uint64_t overall_deadline_us = last_progress_us + eff_timeout_us;
    auto check_stall = [&](uint64_t now) -> int {
      if (now >= overall_deadline_us) return -ETIMEDOUT;
      if (now >= last_progress_us &&
          (now - last_progress_us) >= stall_window_us) {
        return -ETIMEDOUT;
      }
      if (eff_ls_bps > 0 && req_stall_sec > 0 && now > rate_win_start_us &&
          (now - rate_win_start_us) >= stall_window_us) {
        uint64_t elapsed_us = now - rate_win_start_us;
        uint64_t min_bytes =
            (eff_ls_bps * (elapsed_us / 1000ULL)) / 1000ULL;
        if (rate_win_bytes < min_bytes) {
          LOG_WARN("zero-copy HTTP stalled below low_speed (` B/s): `",
                   eff_ls_bps, redact_http_url(req.url));
          return -ETIMEDOUT;
        }
        rate_win_start_us = now;
        rate_win_bytes = 0;
      }
      return 0;
    };
    auto note_progress = [&](uint64_t bytes) {
      uint64_t now = steady_now_us();
      last_progress_us = now;
      rate_win_bytes += bytes;
      if (eff_ls_bps > 0 && req_stall_sec > 0 && now > rate_win_start_us &&
          (now - rate_win_start_us) >= stall_window_us) {
        rate_win_start_us = now;
        rate_win_bytes = bytes;
      }
    };
    int sock_fd = extract_socket_fd(sock);
    apply_socket_tuning(sock_fd, opts_);
    bool drop_sock = true;
    struct SockGuard {
      photon::net::ISocketStream *s;
      bool *drop;
      ~SockGuard() {
        if (!s) return;
        if (*drop) s->close();
        delete s;
      }
    } sg{sock, &drop_sock};

    // 1. Send request headers (also drives TLS 1.2/1.3 handshake for HTTPS).
    if (sock->write(hdr.data(), hdr.size()) != static_cast<ssize_t>(hdr.size())) {
      int e = errno ? errno : EIO;
      if (attempt == 0 && (e == EPIPE || e == ECONNRESET || e == EIO)) {
        continue;
      }
      *handled = true;
      return -e;
    }
    const bool ktls_tx =
        parsed.is_https && photon::net::tls_stream_is_ktls_send(sock);
    const bool ktls_rx =
        parsed.is_https && photon::net::tls_stream_is_ktls_recv(sock);
    if (ktls_tx || ktls_rx) {
      ktls_connections_.fetch_add(1, std::memory_order_relaxed);
    }

    // 2. Send request body (kernel zero-copy sendfile / kTLS SSL_sendfile for
    // FdUploadSource).
    if (can_sendfile && req.body_source && req.body_size > 0) {
      int src_fd = req.body_source->raw_fd();
      off_t base_off =
          req.body_source->raw_offset() + static_cast<off_t>(req.body_offset);
      uint64_t sent = 0;
      bool io_err = false;
      int saved_err = EIO;
      int sock_flags = (sock_fd >= 0) ? ::fcntl(sock_fd, F_GETFL, 0) : -1;
      const bool nonblock_sendfile =
          (!parsed.is_https && sock_fd >= 0 && sock_flags >= 0 &&
           (sock_flags & O_NONBLOCK) != 0);
      const uint64_t send_deadline_us = steady_now_us() + eff_timeout_us;
      if (parsed.is_https && !ktls_tx) {
        // HTTPS kTLS TX not negotiated on this cipher/peer: stream cleanly via
        // pooled userspace buffer over Photon TLS.
        PooledIoBuf tmp(opts_.io_buffer_size, &pool_buf_hits_,
                        &pool_buf_misses_);
        while (sent < req.body_size) {
          if (req.cancel_token && req.cancel_token->is_cancelled()) {
            *handled = true;
            return -ECANCELED;
          }
          size_t chunk = std::min<uint64_t>(tmp.size(), req.body_size - sent);
          ssize_t rd = req.body_source->pread(tmp.data(), chunk,
                                              req.body_offset + sent);
          if (rd <= 0) {
            saved_err = rd < 0 ? static_cast<int>(-rd) : EIO;
            io_err = true;
            break;
          }
          if (sock->write(tmp.data(), static_cast<size_t>(rd)) != rd) {
            saved_err = errno ? errno : EIO;
            io_err = true;
            break;
          }
          sent += static_cast<uint64_t>(rd);
        }
      } else {
        while (sent < req.body_size) {
          if (req.cancel_token && req.cancel_token->is_cancelled()) {
            *handled = true;
            return -ECANCELED;
          }
          uint64_t now = steady_now_us();
          if (now >= send_deadline_us || check_stall(now) < 0) {
            saved_err = ETIMEDOUT;
            io_err = true;
            break;
          }
          size_t chunk =
              std::min<uint64_t>(4ULL * 1024 * 1024, req.body_size - sent);
          if (parsed.is_https && ktls_tx) {
            // Cap each SSL_sendfile() call to 64 KiB (4 x 16 KiB TLS records)
            // so Linux kTLS tls_sw never stalls on mid-record MSG_MORE /
            // Delayed-ACK interaction with large non-blocking chunks.
            const size_t ktls_chunk =
                std::min<uint64_t>(64ULL * 1024, req.body_size - sent);
            uint64_t rem_us = std::min<uint64_t>(
                send_deadline_us - now,
                (last_progress_us + stall_window_us > now)
                    ? (last_progress_us + stall_window_us - now)
                    : 0ULL);
            uint64_t slice_us = req.cancel_token
                                    ? std::min<uint64_t>(rem_us, 50000ULL)
                                    : std::min<uint64_t>(rem_us, 500000ULL);
            ssize_t w = photon::net::tls_stream_ktls_sendfile_once(
                sock, src_fd, base_off + static_cast<off_t>(sent), ktls_chunk,
                slice_us);
            if (w > 0) {
              sent += static_cast<uint64_t>(w);
              note_progress(static_cast<uint64_t>(w));
              zero_copy_sendfile_bytes_.fetch_add(static_cast<uint64_t>(w),
                                                  std::memory_order_relaxed);
              continue;
            }
            if (w == 0) continue;
            saved_err = errno ? errno : EIO;
            io_err = true;
            break;
          }
          if (nonblock_sendfile) {
            off_t cur_off = base_off + static_cast<off_t>(sent);
            ssize_t w = ::sendfile(sock_fd, src_fd, &cur_off, chunk);
            if (w > 0) {
              sent += static_cast<uint64_t>(w);
              note_progress(static_cast<uint64_t>(w));
              zero_copy_sendfile_bytes_.fetch_add(static_cast<uint64_t>(w),
                                                  std::memory_order_relaxed);
              continue;
            }
            if (w == 0) {
              saved_err = EIO;
              io_err = true;
              break;
            }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
              uint64_t rem_us = std::min<uint64_t>(
                  send_deadline_us - now,
                  (last_progress_us + stall_window_us > now)
                      ? (last_progress_us + stall_window_us - now)
                      : 0ULL);
              uint64_t slice_us = req.cancel_token
                                      ? std::min<uint64_t>(rem_us, 50000ULL)
                                      : std::min<uint64_t>(rem_us, 500000ULL);
              int wr = wait_socket_writable(sock_fd, slice_us);
              if (wr < 0 && wr != -ETIMEDOUT) {
                saved_err = -wr;
                io_err = true;
                break;
              }
              continue;
            }
            saved_err = errno ? errno : EIO;
            io_err = true;
            break;
          }
          ssize_t w =
              sock->sendfile(src_fd, base_off + static_cast<off_t>(sent), chunk);
          if (w <= 0) {
            saved_err = errno ? errno : EIO;
            io_err = true;
            break;
          }
          sent += static_cast<uint64_t>(w);
          note_progress(static_cast<uint64_t>(w));
          zero_copy_sendfile_bytes_.fetch_add(static_cast<uint64_t>(w),
                                              std::memory_order_relaxed);
        }
      }
      if (io_err) {
        if (attempt == 0 && sent == 0 &&
            (saved_err == EPIPE || saved_err == ECONNRESET)) {
          continue;
        }
        *handled = true;
        return -saved_err;
      }
    } else if (req.body_source && req.body_size > 0) {
      // P58 (N-P1-01): True zero-copy MSG_ZEROCOPY TX directly from
      // UploadSource::raw_iov() slices without allocating or copying inline_buf!
      int raw_iovcnt = 0;
      const struct iovec *raw_iov = req.body_source->raw_iov(&raw_iovcnt);
      if (opts_.enable_net_zerocopy_tx && !parsed.is_https && sock_fd >= 0 &&
          raw_iov != nullptr && raw_iovcnt > 0 &&
          req.body_size >= kZeroCopyMinBytes) {
        uint64_t skip = req.body_offset;
        uint64_t rem = req.body_size;
        for (int idx = 0; idx < raw_iovcnt && rem > 0; ++idx) {
          const uint64_t seg_len = static_cast<uint64_t>(raw_iov[idx].iov_len);
          if (skip >= seg_len) {
            skip -= seg_len;
            continue;
          }
          const char *seg_ptr =
              static_cast<const char *>(raw_iov[idx].iov_base) + skip;
          const size_t send_n =
              static_cast<size_t>(std::min<uint64_t>(seg_len - skip, rem));
          skip = 0;
          uint64_t zc_bytes = 0;
          uint64_t zc_comps = 0;
          ssize_t sent_zc = send_buffer_msg_zerocopy(
              sock_fd, seg_ptr, send_n, eff_timeout_us, &zc_bytes, &zc_comps);
          if (sent_zc != static_cast<ssize_t>(send_n)) {
            *handled = true;
            return sent_zc < 0 ? static_cast<int>(sent_zc) : -EIO;
          }
          if (zc_bytes > 0) {
            zero_copy_msg_tx_bytes_.fetch_add(zc_bytes,
                                              std::memory_order_relaxed);
          }
          rem -= static_cast<uint64_t>(send_n);
        }
        if (rem != 0) {
          *handled = true;
          return -EIO;
        }
      } else {
        PooledIoBuf tmp(opts_.io_buffer_size, &pool_buf_hits_,
                        &pool_buf_misses_);
        uint64_t sent = 0;
        while (sent < req.body_size) {
          size_t chunk = std::min<uint64_t>(tmp.size(), req.body_size - sent);
          ssize_t rd =
              req.body_source->pread(tmp.data(), chunk, req.body_offset + sent);
          if (rd <= 0) {
            *handled = true;
            return rd < 0 ? static_cast<int>(rd) : -EIO;
          }
          if (sock->write(tmp.data(), static_cast<size_t>(rd)) != rd) {
            *handled = true;
            return -(errno ? errno : EIO);
          }
          sent += static_cast<uint64_t>(rd);
        }
      }
    } else if (!req.body.empty()) {
      if (opts_.enable_net_zerocopy_tx && !parsed.is_https && sock_fd >= 0 &&
          req.body.size() >= kZeroCopyMinBytes) {
        uint64_t zc_bytes = 0;
        uint64_t zc_comps = 0;
        ssize_t sent_zc = send_buffer_msg_zerocopy(
            sock_fd, req.body.data(), req.body.size(), eff_timeout_us,
            &zc_bytes, &zc_comps);
        if (sent_zc != static_cast<ssize_t>(req.body.size())) {
          *handled = true;
          return sent_zc < 0 ? static_cast<int>(sent_zc) : -EIO;
        }
        if (zc_bytes > 0) {
          zero_copy_msg_tx_bytes_.fetch_add(zc_bytes,
                                            std::memory_order_relaxed);
        }
      } else if (sock->write(req.body.data(), req.body.size()) !=
                 static_cast<ssize_t>(req.body.size())) {
        *handled = true;
        return -(errno ? errno : EIO);
      }
    }

    // 3. Receive HTTP response headers.
    std::string raw_hdr;
    raw_hdr.reserve(4096);
    char hbuf[4096];
    size_t hdr_end = std::string::npos;
    bool retry_stale = false;
    while (hdr_end == std::string::npos) {
      if (req.cancel_token && req.cancel_token->is_cancelled()) {
        *handled = true;
        return -ECANCELED;
      }
      ssize_t r = sock->recv(hbuf, sizeof(hbuf));
      if (r <= 0) {
        int e = (r < 0 && errno) ? errno : ECONNRESET;
        if (attempt == 0 && raw_hdr.empty() &&
            (!can_sendfile || req.method == HttpMethod::kGet) &&
            (req.method != HttpMethod::kPost || req.idempotent_post)) {
          retry_stale = true;
          break;
        }
        *handled = true;
        return -e;
      }
      raw_hdr.append(hbuf, static_cast<size_t>(r));
      hdr_end = raw_hdr.find("\r\n\r\n");
      if (raw_hdr.size() > 64 * 1024 && hdr_end == std::string::npos) {
        *handled = true;
        return -EPROTO;
      }
    }
    if (retry_stale) continue;

    if (resolver_) {
      auto ip = resolver_->last_resolved_ip(parsed.host);
      if (!ip.undefined()) {
        resolver_->report_result(ip, steady_now_us() - start_us, true);
      }
    }

    // Parse status line and headers, skipping any 1xx interim responses
    // (e.g., 100 Continue / 103 Early Hints) until the final header block (H20).
    bool has_cl_resp = false;
    uint64_t content_length = 0;
    bool is_chunked = false;
    bool keep_alive = true;
    std::string_view location;

    while (true) {
      resp.clear();
      has_cl_resp = false;
      content_length = 0;
      is_chunked = false;
      location = {};

      std::string_view hdr_view(raw_hdr.data(), hdr_end);
      size_t line_end = hdr_view.find("\r\n");
      std::string_view status_line = (line_end == std::string_view::npos)
                                         ? hdr_view
                                         : hdr_view.substr(0, line_end);
      size_t sp1 = status_line.find(' ');
      if (sp1 == std::string_view::npos) {
        *handled = true;
        return -EPROTO;
      }
      bool http10 = (status_line.size() >= 8 &&
                     strncasecmp(status_line.data(), "HTTP/1.0", 8) == 0);
      keep_alive = !http10;
      resp.status = std::atoi(std::string(status_line.substr(sp1 + 1)).c_str());

      size_t pos = (line_end == std::string_view::npos) ? hdr_view.size()
                                                        : line_end + 2;
      while (pos < hdr_view.size()) {
        size_t nl = hdr_view.find("\r\n", pos);
        std::string_view line = (nl == std::string_view::npos)
                                    ? hdr_view.substr(pos)
                                    : hdr_view.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? hdr_view.size() : nl + 2;
        size_t col = line.find(':');
        if (col == std::string_view::npos) continue;
        std::string_view k = line.substr(0, col);
        std::string_view v = line.substr(col + 1);
        while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) {
          v.remove_prefix(1);
        }
        while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) {
          v.remove_suffix(1);
        }
        resp.headers.push_back({std::string(k), std::string(v)});
        if (k.size() == 14 && strncasecmp(k.data(), "Content-Length", 14) == 0) {
          std::string cl_str(v);
          char *endp = nullptr;
          errno = 0;
          unsigned long long parsed_cl =
              std::strtoull(cl_str.c_str(), &endp, 10);
          if (cl_str.empty() || !std::isdigit(static_cast<unsigned char>(cl_str[0])) ||
              !endp || *endp != '\0' || errno == ERANGE) {
            *handled = true;
            return -EPROTO;
          }
          if (has_cl_resp && content_length != static_cast<uint64_t>(parsed_cl)) {
            *handled = true;
            return -EPROTO;
          }
          has_cl_resp = true;
          content_length = static_cast<uint64_t>(parsed_cl);
        } else if (k.size() == 17 &&
                   strncasecmp(k.data(), "Transfer-Encoding", 17) == 0) {
          if (contains_token_ci(v, "chunked")) is_chunked = true;
        } else if (k.size() == 10 &&
                   strncasecmp(k.data(), "Connection", 10) == 0) {
          if (contains_token_ci(v, "close")) keep_alive = false;
          if (contains_token_ci(v, "keep-alive")) keep_alive = true;
        } else if (k.size() == 8 && strncasecmp(k.data(), "Location", 8) == 0) {
          location = v;
        }
      }

      if (resp.status >= 100 && resp.status < 200 && resp.status != 101) {
        raw_hdr.erase(0, hdr_end + 4);
        hdr_end = raw_hdr.find("\r\n\r\n");
        while (hdr_end == std::string::npos) {
          if (req.cancel_token && req.cancel_token->is_cancelled()) {
            *handled = true;
            return -ECANCELED;
          }
          ssize_t r = sock->recv(hbuf, sizeof(hbuf));
          if (r <= 0) {
            *handled = true;
            return -(r < 0 && errno ? errno : ECONNRESET);
          }
          raw_hdr.append(hbuf, static_cast<size_t>(r));
          hdr_end = raw_hdr.find("\r\n\r\n");
          if (raw_hdr.size() > 64 * 1024 && hdr_end == std::string::npos) {
            *handled = true;
            return -EPROTO;
          }
        }
        continue;
      }
      break;
    }

    // Redirects on idempotent GETs fall back cleanly to Photon's redirect loop
    // (which also handles http -> https redirects).
    if (req.follow_redirects && !location.empty() &&
        (resp.status == 301 || resp.status == 302 || resp.status == 303 ||
         resp.status == 307 || resp.status == 308) &&
        req.method == HttpMethod::kGet) {
      resp.clear();
      *handled = false;
      return 0;
    }

    const char *partial_ptr = raw_hdr.data() + hdr_end + 4;
    size_t partial_len = raw_hdr.size() - (hdr_end + 4);
    bool to_sink = req.sink != nullptr && resp.ok();
    if (to_sink) req.sink->reset();

    auto consume_bytes = [&](const char *data, size_t n) -> int {
      if (n == 0) return 0;
      if (to_sink) {
        ssize_t w = req.sink->write(data, n);
        if (w != static_cast<ssize_t>(n)) {
          return w < 0 ? static_cast<int>(w) : -EMSGSIZE;
        }
        resp.sink_bytes += n;
      } else if (resp.body.size() + n > opts_.max_buffered_body) {
        if (resp.ok()) {
          // P67 (G63-P1-05): Never silently truncate 2xx responses!
          return -EFBIG;
        }
        if (resp.body.size() < opts_.max_buffered_body) {
          size_t room = opts_.max_buffered_body - resp.body.size();
          resp.body.append(data, std::min<size_t>(n, room));
        }
      } else {
        resp.body.append(data, n);
      }
      return 0;
    };

    if (req.method == HttpMethod::kHead || resp.status == 204 ||
        resp.status == 304) {
      // No response body.
    } else if (is_chunked) {
      // Decode chunked response body (common for small JSON upload replies).
      std::string cbuf(partial_ptr, partial_len);
      PooledIoBuf tmp(opts_.io_buffer_size, &pool_buf_hits_, &pool_buf_misses_);
      auto fill_more = [&]() -> int {
        ssize_t r = sock->recv(tmp.data(), tmp.size());
        if (r <= 0) return -(r < 0 && errno ? errno : EIO);
        cbuf.append(tmp.data(), static_cast<size_t>(r));
        return 0;
      };
      while (true) {
        size_t crlf = cbuf.find("\r\n");
        while (crlf == std::string::npos) {
          if (cbuf.size() > 16 * 1024) {
            *handled = true;
            return -EPROTO;
          }
          int fr = fill_more();
          if (fr < 0) {
            *handled = true;
            return fr;
          }
          crlf = cbuf.find("\r\n");
        }
        std::string size_line = cbuf.substr(0, crlf);
        size_t semi = size_line.find(';');
        if (semi != std::string::npos) size_line.resize(semi);
        while (!size_line.empty() &&
               (size_line.back() == ' ' || size_line.back() == '\t')) {
          size_line.pop_back();
        }
        char *endp = nullptr;
        errno = 0;
        unsigned long long parsed_csz =
            std::strtoull(size_line.c_str(), &endp, 16);
        if (size_line.empty() ||
            !std::isxdigit(static_cast<unsigned char>(size_line[0])) ||
            !endp || *endp != '\0' || errno == ERANGE) {
          *handled = true;
          return -EPROTO;
        }
        size_t csz = static_cast<size_t>(parsed_csz);
        cbuf.erase(0, crlf + 2);
        if (csz == 0) {
          // Consume optional Chunked Trailer headers through terminating CRLF
          // so keep-alive connections are never left with unconsumed trailer
          // bytes (H20).
          while (true) {
            if (cbuf.size() >= 2 && cbuf[0] == '\r' && cbuf[1] == '\n') {
              cbuf.erase(0, 2);
              break;
            }
            size_t tend = cbuf.find("\r\n\r\n");
            if (tend != std::string::npos) {
              cbuf.erase(0, tend + 4);
              break;
            }
            if (cbuf.size() > 16 * 1024) {
              *handled = true;
              return -EPROTO;
            }
            int fr = fill_more();
            if (fr < 0) {
              *handled = true;
              return fr;
            }
          }
          break;
        }
        uint64_t rem = csz;
        while (rem > 0) {
          if (!cbuf.empty()) {
            size_t take = std::min<uint64_t>(cbuf.size(), rem);
            int cr = consume_bytes(cbuf.data(), take);
            if (cr < 0) {
              *handled = true;
              return cr;
            }
            cbuf.erase(0, take);
            rem -= take;
          } else {
            ssize_t r = sock->recv(tmp.data(),
                                   std::min<uint64_t>(tmp.size(), rem));
            if (r <= 0) {
              *handled = true;
              return -(r < 0 && errno ? errno : EIO);
            }
            int cr = consume_bytes(tmp.data(), static_cast<size_t>(r));
            if (cr < 0) {
              *handled = true;
              return cr;
            }
            rem -= static_cast<uint64_t>(r);
          }
        }
        while (cbuf.size() < 2) {
          int fr = fill_more();
          if (fr < 0) {
            *handled = true;
            return fr;
          }
        }
        if (cbuf[0] != '\r' || cbuf[1] != '\n') {
          *handled = true;
          return -EPROTO;
        }
        cbuf.erase(0, 2);
      }
    } else if (has_cl_resp) {
      size_t take_partial = std::min<uint64_t>(partial_len, content_length);
      int cr = consume_bytes(partial_ptr, take_partial);
      if (cr < 0) {
        *handled = true;
        return cr;
      }
      uint64_t rem = content_length - take_partial;

      // Kernel zero-copy splice(sock_fd -> pooled 1 MiB pipe -> FdSink fd)!
      // On HTTPS, splice is safe only when OpenSSL negotiated kTLS RX AND no
      // buffered plaintext remains inside SSL_pending(ssl).
      if (parsed.is_https && ktls_rx && to_sink && can_splice && rem > 0) {
        PooledIoBuf pend_buf(64 * 1024, &pool_buf_hits_, &pool_buf_misses_);
        while (rem > 0 && photon::net::tls_stream_has_ssl_pending(sock)) {
          ssize_t r = sock->recv(pend_buf.data(),
                                 std::min<uint64_t>(pend_buf.size(), rem));
          if (r <= 0) {
            *handled = true;
            return -(r < 0 && errno ? errno : EIO);
          }
          int wr = consume_bytes(pend_buf.data(), static_cast<size_t>(r));
          if (wr < 0) {
            *handled = true;
            return wr;
          }
          rem -= static_cast<uint64_t>(r);
        }
      }
      const bool can_splice_sock =
          (!parsed.is_https ||
           (ktls_rx && !photon::net::tls_stream_has_ssl_pending(sock)));
      if (rem >= kZeroCopyMinBytes && to_sink && can_splice && can_splice_sock &&
          sock_fd >= 0 && req.sink->raw_fd() >= 0 &&
          req.sink->remaining_capacity() >= rem) {
        int pfd[2] = {-1, -1};
        if (PipePool::instance().acquire(pfd)) {
          bool pipe_clean = true;
          struct PipeGuard {
            int fds[2];
            bool *clean;
            ~PipeGuard() {
              PipePool::instance().release(fds, *clean);
            }
          } pg{{pfd[0], pfd[1]}, &pipe_clean};

          int out_fd = req.sink->raw_fd();
          bool splice_to_file_ok = true;
          const uint64_t recv_deadline_us = steady_now_us() + eff_timeout_us;
          while (rem > 0 && splice_to_file_ok) {
            if (req.cancel_token && req.cancel_token->is_cancelled()) {
              *handled = true;
              return -ECANCELED;
            }
            uint64_t now = steady_now_us();
            if (now >= recv_deadline_us || check_stall(now) < 0) {
              *handled = true;
              return -ETIMEDOUT;
            }
            size_t step = std::min<uint64_t>(rem, 1024ULL * 1024);
            ssize_t in_pipe = ::splice(sock_fd, nullptr, pfd[1], nullptr, step,
                                       SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
            if (in_pipe < 0) {
              if (errno == EINTR) continue;
              if (errno == EAGAIN || errno == EWOULDBLOCK) {
                uint64_t rem_us = std::min<uint64_t>(
                    recv_deadline_us - now,
                    (last_progress_us + stall_window_us > now)
                        ? (last_progress_us + stall_window_us - now)
                        : 0ULL);
                uint64_t slice_us = req.cancel_token
                                        ? std::min<uint64_t>(rem_us, 50000ULL)
                                        : std::min<uint64_t>(rem_us, 500000ULL);
                int rr = wait_socket_readable(sock_fd, slice_us);
                if (rr < 0 && rr != -ETIMEDOUT) {
                  *handled = true;
                  return rr;
                }
                continue;
              }
              // Unsupported socket splice: break out to buffered read.
              break;
            }
            if (in_pipe == 0) {
              *handled = true;
              return -EIO;
            }
            note_progress(static_cast<uint64_t>(in_pipe));
            size_t pipe_rem = static_cast<size_t>(in_pipe);
            while (pipe_rem > 0) {
              off_t out_off = req.sink->raw_write_offset();
              ssize_t out_w = ::splice(pfd[0], nullptr, out_fd, &out_off,
                                       pipe_rem, SPLICE_F_MOVE);
              if (out_w < 0) {
                if (errno == EINTR) continue;
                if (errno == EINVAL) {
                  // Target filesystem does not support splice; drain pipe via
                  // userspace buffer and continue remaining bytes buffered.
                  splice_to_file_ok = false;
                  PooledIoBuf drain_buf(std::min<size_t>(pipe_rem, 256 * 1024),
                                        &pool_buf_hits_, &pool_buf_misses_);
                  while (pipe_rem > 0) {
                    ssize_t dr = ::read(pfd[0], drain_buf.data(),
                                        std::min(pipe_rem, drain_buf.size()));
                    if (dr <= 0) {
                      pipe_clean = false;
                      *handled = true;
                      return -EIO;
                    }
                    int wr = consume_bytes(drain_buf.data(),
                                           static_cast<size_t>(dr));
                    if (wr < 0) {
                      pipe_clean = false;
                      *handled = true;
                      return wr;
                    }
                    pipe_rem -= static_cast<size_t>(dr);
                    rem -= static_cast<uint64_t>(dr);
                  }
                  break;
                }
                pipe_clean = false;
                *handled = true;
                return -errno;
              }
              req.sink->advance_written(static_cast<size_t>(out_w));
              resp.sink_bytes += static_cast<uint64_t>(out_w);
              zero_copy_splice_bytes_.fetch_add(static_cast<uint64_t>(out_w),
                                                std::memory_order_relaxed);
              pipe_rem -= static_cast<size_t>(out_w);
              rem -= static_cast<uint64_t>(out_w);
            }
          }
        }
      }

      // Buffered drain for any remaining fixed-length bytes (e.g. upload JSON
      // reply or splice fallback).
      if (rem > 0) {
        PooledIoBuf tmp(opts_.io_buffer_size, &pool_buf_hits_,
                        &pool_buf_misses_);
        while (rem > 0) {
          if (req.cancel_token && req.cancel_token->is_cancelled()) {
            *handled = true;
            return -ECANCELED;
          }
          if (check_stall(steady_now_us()) < 0) {
            *handled = true;
            return -ETIMEDOUT;
          }
          ssize_t r =
              sock->recv(tmp.data(), std::min<uint64_t>(tmp.size(), rem));
          if (r <= 0) {
            *handled = true;
            return -(r < 0 && errno ? errno : EIO);
          }
          note_progress(static_cast<uint64_t>(r));
          int wr = consume_bytes(tmp.data(), static_cast<size_t>(r));
          if (wr < 0) {
            *handled = true;
            return wr;
          }
          rem -= static_cast<uint64_t>(r);
        }
      }
    } else {
      // Close-delimited response body.
      keep_alive = false;
      int cr = consume_bytes(partial_ptr, partial_len);
      if (cr < 0) {
        *handled = true;
        return cr;
      }
      PooledIoBuf tmp(opts_.io_buffer_size, &pool_buf_hits_, &pool_buf_misses_);
      while (true) {
        ssize_t r = sock->recv(tmp.data(), tmp.size());
        if (r < 0) {
          *handled = true;
          return -(errno ? errno : EIO);
        }
        if (r == 0) break;
        int wr = consume_bytes(tmp.data(), static_cast<size_t>(r));
        if (wr < 0) {
          *handled = true;
          return wr;
        }
      }
    }

    if (!to_sink && !resp.body.empty()) {
      std::string_view ce = resp.header("Content-Encoding");
      if (contains_token_ci(ce, "gzip")) {
        std::string decoded;
        int zr = gzip_decompress(resp.body, opts_.max_buffered_body, &decoded);
        if (zr < 0) {
          *handled = true;
          return zr;
        }
        resp.body = std::move(decoded);
      }
    }

    // Return healthy keep-alive socket back to Photon's TCPSocketPool.
    drop_sock = !keep_alive || !allow_pool_reuse;
    total_requests_.fetch_add(1, std::memory_order_relaxed);
    http1_requests_.fetch_add(1, std::memory_order_relaxed);
    *handled = true;
    return 0;
  }
  *handled = true;
  return -ECONNRESET;
}

int PhotonHttpTransport::send(HttpRequest &req, HttpResponse &resp) {
  static constexpr int kMaxRedirects = 8;
  resp.clear();
  if (req.cancel_token && req.cancel_token->is_cancelled()) {
    return -ECANCELED;
  }

  // Zero-copy fast path for non-redirect requests (e.g. all S3 / RustFS RPCs):
  // avoids deep-copying req.body (up to 64 MiB), req.headers, and req.url.
  if (!req.follow_redirects) {
    return send_once(req, resp, /*allow_zero_copy=*/true);
  }

  HttpRequest cur = req;
  cur.follow_redirects = false;
  std::string cur_origin = extract_http_origin(cur.url);

  uint32_t redirects = 0;
  for (int hop = 0; hop <= kMaxRedirects; hop++) {
    resp.clear();
    int r = send_once(cur, resp, /*allow_zero_copy=*/true);
    if (r < 0) return r;
    resp.redirects_followed = redirects;

    if (!req.follow_redirects || hop == kMaxRedirects) return 0;
    if (resp.status != 301 && resp.status != 302 && resp.status != 303 &&
        resp.status != 307 && resp.status != 308) {
      return 0;
    }
    std::string_view loc = resp.header("Location");
    if (loc.empty()) return 0;
    redirects++;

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

int PhotonHttpTransport::send_once(HttpRequest &req, HttpResponse &resp,
                                   bool allow_zero_copy) {
  resp.clear();
  if (req.cancel_token && req.cancel_token->is_cancelled()) {
    return -ECANCELED;
  }

  // Kernel Zero-Copy fast path for plaintext HTTP and HTTPS kTLS large uploads
  // (sendfile / SSL_sendfile) and FdSink downloads into SparseReadCache (splice).
  const bool is_plain_http =
      (req.url.size() >= 8 && strncasecmp(req.url.data(), "http://", 7) == 0);
  const bool is_https_ktls =
      (opts_.enable_ktls && kernel_tls_supported() &&
       photon_ktls_compiled_in() && req.url.size() >= 9 &&
       strncasecmp(req.url.data(), "https://", 8) == 0);
  if (allow_zero_copy && opts_.enable_zero_copy && opts_.proxy.empty() &&
      opts_.max_send_speed == 0 && opts_.max_recv_speed == 0 &&
      (is_plain_http || is_https_ktls)) {
    const bool can_sendfile =
        (req.body_source != nullptr && req.body_source->raw_fd() >= 0 &&
         req.body_size >= kZeroCopyMinBytes);
    const bool has_zc_body =
        (!req.body.empty() && req.body.size() >= kZeroCopyMinBytes) ||
        (req.body_source != nullptr && req.body_source->raw_fd() < 0 &&
         req.body_source->raw_iov(nullptr) != nullptr &&
         req.body_size >= kZeroCopyMinBytes);
    const bool can_msg_zc =
        (is_plain_http && opts_.enable_net_zerocopy_tx && has_zc_body);
    const bool can_splice =
        (req.method == HttpMethod::kGet && req.sink != nullptr &&
         req.sink->raw_fd() >= 0 &&
         req.sink->remaining_capacity() >= kZeroCopyMinBytes);
    if (can_sendfile || can_msg_zc || can_splice) {
      bool handled = false;
      int zr =
          send_zero_copy_http(req, resp, can_sendfile, can_splice, &handled);
      if (handled) return zr;
    }
  }

  // Pass an 8-byte aligned buffer size (< UINT16_MAX) so Photon's
  // HeadersBase::kv_end() = (KV*)(m_buf + m_buf_capacity) stays strictly
  // aligned under UBSan (-fno-sanitize-recover=all).
  constexpr uint16_t kAlignedPhotonHttpBufSize = 65528;
  auto *op = client_->new_operation(to_verb(req.method), req.url,
                                    kAlignedPhotonHttpBufSize);
  if (!op) return -ENOMEM;
  std::unique_ptr<photon::net::http::Client::Operation, void (*)(
                                                            photon::net::http::Client::Operation *)>
      op_guard(op, [](photon::net::http::Client::Operation *o) {
        o->destroy();
      });

  // Redirects are handled explicitly in send() so cross-origin / downgrade
  // redirects always strip Authorization, Proxy-Authorization, and Cookie.
  op->follow = 0;
  // Status-level retries are done by the caller. Allow one connection-level
  // retry for stale pooled connections ONLY on idempotent requests (never
  // replay a non-idempotent POST whose body may already have been sent) (H20).
  op->retry = (req.method != HttpMethod::kPost || req.idempotent_post) ? 1 : 0;
  const bool is_bulk =
      (req.sink != nullptr || req.body_size >= 1024ULL * 1024);
  uint64_t eff_timeout_us =
      req.timeout_us > 0 ? req.timeout_us : opts_.timeout_us;
  if (req.method == HttpMethod::kDelete) {
    eff_timeout_us = clamp_delete_deadline_us(eff_timeout_us, req.timeout_us);
  }
  if (req.timeout_us == 0 && is_bulk && opts_.low_speed_time_sec > 0) {
    eff_timeout_us =
        std::max<uint64_t>(eff_timeout_us, 600ULL * 1000 * 1000);
  }
  op->timeout = photon::Timeout(eff_timeout_us);

  bool has_accept_encoding = false;
  for (const auto &h : req.headers) {
    if (h.name.size() == 15 &&
        strncasecmp(h.name.data(), "Accept-Encoding", 15) == 0) {
      has_accept_encoding = true;
    }
    if (op->req.headers.insert(h.name, h.value) < 0) {
      LOG_ERROR("request header buffer overflow for `",
                redact_http_url(req.url));
      return -ENOBUFS;
    }
  }
  if (req.accept_gzip && req.sink == nullptr && !has_accept_encoding) {
    op->req.headers.insert("Accept-Encoding", "gzip");
  }

  BodyWriterCtx body_ctx{req.body_source,
                         req.body_offset,
                         req.body_size,
                         opts_.io_buffer_size,
                         req.cancel_token.get(),
                         &pool_buf_hits_,
                         &pool_buf_misses_,
                         false};
  bool may_have_body = req.method == HttpMethod::kPost ||
                       req.method == HttpMethod::kPut ||
                       req.method == HttpMethod::kPatch;
  if (!req.body.empty()) {
    op->set_body(req.body);
  } else if (req.body_source && req.body_size > 0) {
    op->req.headers.content_length(req.body_size);
    op->body_writer = {&body_ctx, &body_writer_cb};
  } else if (req.send_empty_body || may_have_body) {
    // Some servers reply 411 to body-less POST/PUT without Content-Length.
    op->req.headers.content_length(0);
  }

  std::string host = extract_url_host(req.url);
  uint64_t start_us = steady_now_us();
  // P37-16: Enforce zero-byte stall timeout via lightweight Photon watchdog
  // timer so a half-open server that stalls with 0 bytes aborts in
  // read_stall_timeout_sec instead of hanging for 600s!
  const uint64_t eff_ls_bps = req.low_speed_limit_bps > 0
                                  ? req.low_speed_limit_bps
                                  : opts_.low_speed_limit_bps;
  const uint64_t eff_ls_sec = req.low_speed_time_sec > 0
                                  ? req.low_speed_time_sec
                                  : opts_.low_speed_time_sec;
  const uint64_t stall_window_us =
      opts_.read_stall_timeout_sec > 0
          ? (opts_.read_stall_timeout_sec * 1000000ULL)
          : ((is_bulk && eff_ls_sec > 0) ? (eff_ls_sec * 1000000ULL) : 0ULL);
  std::atomic<uint64_t> last_io_progress_us{start_us};
  std::atomic<bool> stall_tripped{false};
  body_ctx.last_progress_us = &last_io_progress_us;

  photon::thread *caller_th = photon::CURRENT;
  struct StallWatchdogCtx {
    photon::thread *target = nullptr;
    std::atomic<uint64_t> *last_progress_us = nullptr;
    std::atomic<bool> *tripped = nullptr;
    uint64_t window_us = 0;
  } wd_ctx{caller_th, &last_io_progress_us, &stall_tripped, stall_window_us};
  auto wd_tick = [](void *arg) -> uint64_t {
    auto *c = static_cast<StallWatchdogCtx *>(arg);
    const uint64_t now = steady_now_us();
    const uint64_t prev = c->last_progress_us->load(std::memory_order_acquire);
    if (now >= prev && (now - prev) >= c->window_us) {
      if (!c->tripped->exchange(true, std::memory_order_acq_rel) && c->target) {
        photon::thread_interrupt(c->target, ETIMEDOUT);
      }
      return 0;
    }
    const uint64_t rem = (prev + c->window_us > now) ? (prev + c->window_us - now)
                                                     : 100000ULL;
    return std::max<uint64_t>(rem, 50000ULL);
  };
  std::unique_ptr<photon::Timer> stall_timer;
  if (stall_window_us > 0 && caller_th != nullptr) {
    const uint64_t tick_us = std::min<uint64_t>(stall_window_us, 500000ULL);
    stall_timer = std::make_unique<photon::Timer>(
        std::max<uint64_t>(tick_us, 50000ULL),
        photon::Timer::Entry{&wd_ctx, wd_tick}, /*repeating=*/true);
  }
  DEFER({ stall_timer.reset(); });

  int r = op->call();
  uint64_t rtt_us = steady_now_us() - start_us;
  if (stall_tripped.load(std::memory_order_acquire)) {
    LOG_WARN("HTTP ` ` stalled during header/send (> ` us)",
             http_method_name(req.method), redact_http_url(req.url),
             stall_window_us);
    return -ETIMEDOUT;
  }
  if (body_ctx.cancelled ||
      (req.cancel_token && req.cancel_token->is_cancelled())) {
    return -ECANCELED;
  }
  if (resolver_ && !host.empty()) {
    auto ip = resolver_->last_resolved_ip(host);
    if (!ip.undefined()) {
      resolver_->report_result(ip, rtt_us, r == 0);
    }
  }
  if (r < 0) {
    int e = errno ? errno : EIO;
    LOG_DEBUG("http ` ` failed: errno `", http_method_name(req.method),
              redact_http_url(req.url), e);
    return -e;
  }

  resp.status = op->resp.status_code();
  for (auto it = op->resp.headers.begin(); it != op->resp.headers.end();
       ++it) {
    resp.headers.push_back(
        {std::string(it.first()), std::string(it.second())});
  }

  bool to_sink = req.sink != nullptr && resp.ok();
  if (to_sink) req.sink->reset();
  uint64_t ls_window_start_us = steady_now_us();
  last_io_progress_us.store(ls_window_start_us, std::memory_order_release);
  uint64_t ls_window_bytes = 0;
  auto check_stall_or_low_speed = [&](uint64_t got_bytes) -> bool {
    if (stall_window_us == 0) return true;
    uint64_t now = steady_now_us();
    if (got_bytes > 0) {
      last_io_progress_us.store(now, std::memory_order_release);
    }
    ls_window_bytes += got_bytes;
    if (now <= ls_window_start_us) return true;
    uint64_t dt_us = now - ls_window_start_us;
    if (dt_us < stall_window_us) return true;
    if (opts_.read_stall_timeout_sec > 0 && ls_window_bytes == 0) {
      return false;
    }
    if (eff_ls_bps > 0 &&
        ls_window_bytes * 1000000ULL < eff_ls_bps * dt_us) {
      return false;
    }
    ls_window_start_us = now;
    ls_window_bytes = 0;
    return true;
  };
  if (req.method != HttpMethod::kHead) {
    // P0 Zero-Extra-Copy direct read path: when sink exposes caller memory
    // spans (IovecSink), read directly from HTTP body stream into caller
    // buffers with zero intermediate allocation or memcpy.
    void *direct_buf = nullptr;
    size_t direct_len = 0;
    if (to_sink && req.sink->next_writable_span(&direct_buf, &direct_len)) {
      bool counted = false;
      while (true) {
        if (req.cancel_token && req.cancel_token->is_cancelled()) {
          return -ECANCELED;
        }
        if (!req.sink->next_writable_span(&direct_buf, &direct_len)) {
          // Verify stream is at EOF; extra trailing byte means deterministic
          // sink overflow (-EMSGSIZE, non-retryable).
          char extra = 0;
          ssize_t probe = op->resp.read(&extra, 1);
          if (stall_tripped.load(std::memory_order_acquire)) {
            op->resp.keep_alive(false);
            return -ETIMEDOUT;
          }
          if (probe < 0) {
            int e = errno ? errno : EIO;
            return -e;
          }
          if (probe > 0) return -EMSGSIZE;
          break;
        }
        ssize_t n = op->resp.read(direct_buf, direct_len);
        if (stall_tripped.load(std::memory_order_acquire)) {
          op->resp.keep_alive(false);
          LOG_WARN("HTTP download zero-byte stalled (> ` us): `",
                   stall_window_us, redact_http_url(req.url));
          return -ETIMEDOUT;
        }
        if (n < 0) {
          int e = errno ? errno : EIO;
          return -e;
        }
        if (n == 0) break;
        if (!check_stall_or_low_speed(static_cast<uint64_t>(n))) {
          op->resp.keep_alive(false);
          LOG_WARN("HTTP download stalled/below low_speed (` B/s): `",
                   eff_ls_bps, redact_http_url(req.url));
          return -ETIMEDOUT;
        }
        req.sink->advance_written(static_cast<size_t>(n));
        resp.sink_bytes += static_cast<uint64_t>(n);
        direct_iov_bytes_.fetch_add(static_cast<uint64_t>(n),
                                    std::memory_order_relaxed);
        if (!counted) {
          direct_iov_reads_.fetch_add(1, std::memory_order_relaxed);
          counted = true;
        }
      }
    } else {
      PooledIoBuf buf(opts_.io_buffer_size, &pool_buf_hits_, &pool_buf_misses_);
      while (true) {
        if (req.cancel_token && req.cancel_token->is_cancelled()) {
          return -ECANCELED;
        }
        ssize_t n = op->resp.read(buf.data(), buf.size());
        if (stall_tripped.load(std::memory_order_acquire)) {
          op->resp.keep_alive(false);
          LOG_WARN("HTTP response zero-byte stalled (> ` us): `",
                   stall_window_us, redact_http_url(req.url));
          return -ETIMEDOUT;
        }
        if (n < 0) {
          int e = errno ? errno : EIO;
          return -e;
        }
        if (n == 0) break;
        if (!check_stall_or_low_speed(static_cast<uint64_t>(n))) {
          op->resp.keep_alive(false);
          LOG_WARN("HTTP response stalled/below low_speed (` B/s): `",
                   eff_ls_bps, redact_http_url(req.url));
          return -ETIMEDOUT;
        }
        if (to_sink) {
          ssize_t w = req.sink->write(buf.data(), static_cast<size_t>(n));
          if (w != n) return w < 0 ? static_cast<int>(w) : -EMSGSIZE;
          resp.sink_bytes += static_cast<uint64_t>(n);
        } else if (resp.body.size() + static_cast<size_t>(n) >
                   opts_.max_buffered_body) {
          if (resp.ok()) {
            // P67 (G63-P1-05): Fail closed with -EFBIG instead of silently
            // truncating oversized 2xx buffered bodies.
            op->resp.keep_alive(false);
            return -EFBIG;
          }
          if (resp.body.size() < opts_.max_buffered_body) {
            size_t room = opts_.max_buffered_body - resp.body.size();
            resp.body.append(buf.data(),
                             std::min<size_t>(static_cast<size_t>(n), room));
          }
        } else {
          resp.body.append(buf.data(), static_cast<size_t>(n));
        }
      }
    }
  }
  total_requests_.fetch_add(1, std::memory_order_relaxed);
  http1_requests_.fetch_add(1, std::memory_order_relaxed);
  const uint64_t total_lat_us = steady_now_us() - start_us;
  const bool is_bulk_req =
      is_bulk || (req.sink != nullptr || req.body_size >= 1024ULL * 1024 ||
                  resp.sink_bytes >= 1024ULL * 1024);
  const uint64_t slow_err_us =
      is_bulk_req ? kHttpBulkSlowErrorUs : kHttpSlowErrorUs;
  const uint64_t slow_warn_us =
      is_bulk_req ? kHttpBulkSlowWarnUs : kHttpSlowWarnUs;
  if (total_lat_us >= slow_err_us) {
    slow_error_requests_.fetch_add(1, std::memory_order_relaxed);
    LOG_ERROR("HTTP slow error (`ms, bulk=`): ` ` status=`",
              total_lat_us / 1000ULL, is_bulk_req ? 1 : 0,
              http_method_name(req.method), redact_http_url(req.url),
              resp.status);
  } else if (total_lat_us >= slow_warn_us) {
    slow_warn_requests_.fetch_add(1, std::memory_order_relaxed);
    LOG_WARN("HTTP slow warn (`ms, bulk=`): ` ` status=`",
             total_lat_us / 1000ULL, is_bulk_req ? 1 : 0,
             http_method_name(req.method), redact_http_url(req.url),
             resp.status);
  }
  if (!to_sink && !resp.body.empty()) {
    std::string_view ce = resp.header("Content-Encoding");
    if (contains_token_ci(ce, "gzip")) {
      std::string decoded;
      int zr = gzip_decompress(resp.body, opts_.max_buffered_body, &decoded);
      if (zr < 0) {
        LOG_ERROR("failed to gunzip HTTP response from `: err `",
                  redact_http_url(req.url), zr);
        return zr;
      }
      resp.body = std::move(decoded);
    }
  }
  return 0;
}

namespace {

std::mutex g_custom_transport_mu;
std::unordered_map<std::string, CustomHttpTransportFactory>
    g_custom_transport_factories;

std::string lower_transport_name(std::string_view s) {
  std::string out(s);
  for (char &c : out) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

}  // namespace

void register_custom_http_transport_factory(
    const std::string &name, CustomHttpTransportFactory factory) {
  std::string key = lower_transport_name(name);
  if (key.empty() || !factory) return;
  std::lock_guard<std::mutex> lk(g_custom_transport_mu);
  g_custom_transport_factories[std::move(key)] = std::move(factory);
}

void unregister_custom_http_transport_factory(const std::string &name) {
  std::string key = lower_transport_name(name);
  std::lock_guard<std::mutex> lk(g_custom_transport_mu);
  g_custom_transport_factories.erase(key);
}

bool has_custom_http_transport_factory(const std::string &name) {
  std::string key = lower_transport_name(name);
  std::lock_guard<std::mutex> lk(g_custom_transport_mu);
  return g_custom_transport_factories.find(key) !=
         g_custom_transport_factories.end();
}

std::unique_ptr<IHttpTransport> create_custom_http_transport(
    const std::string &name, const PhotonTransportOptions &opts) {
  std::string key = lower_transport_name(name);
  CustomHttpTransportFactory fn;
  {
    std::lock_guard<std::mutex> lk(g_custom_transport_mu);
    auto it = g_custom_transport_factories.find(key);
    if (it == g_custom_transport_factories.end()) return nullptr;
    fn = it->second;
  }
  return fn ? fn(opts) : nullptr;
}

}  // namespace clouddrive
}  // namespace OssFileSystem

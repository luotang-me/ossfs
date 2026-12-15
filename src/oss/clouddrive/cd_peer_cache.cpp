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

#include "cd_peer_cache.h"

#include <arpa/inet.h>
#include <city.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <strings.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>

#include "common/logger.h"
#include "metric/metrics.h"

namespace OssFileSystem {
namespace clouddrive {

namespace {

constexpr uint64_t kPeerCooldownUs = 10ULL * 1000 * 1000;  // 10s circuit breaker
constexpr uint64_t kMaxPeerBlockBytes = 16ULL * 1024 * 1024;

uint64_t peer_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

bool parse_host_port(std::string_view hp, std::string *host, uint16_t *port) {
  if (hp.empty()) return false;
  if (hp.front() == '[') {
    size_t close = hp.find(']');
    if (close == std::string_view::npos || close + 2 > hp.size() ||
        hp[close + 1] != ':') {
      return false;
    }
    *host = std::string(hp.substr(1, close - 1));
    unsigned long p =
        std::strtoul(std::string(hp.substr(close + 2)).c_str(), nullptr, 10);
    if (p > 65535) return false;
    *port = static_cast<uint16_t>(p);
    return !host->empty();
  }
  size_t col = hp.rfind(':');
  if (col == std::string_view::npos || col == 0 || col + 1 >= hp.size()) {
    return false;
  }
  *host = std::string(hp.substr(0, col));
  unsigned long p =
      std::strtoul(std::string(hp.substr(col + 1)).c_str(), nullptr, 10);
  if (p > 65535) return false;
  *port = static_cast<uint16_t>(p);
  return true;
}

bool write_all_timeout(int fd, const void *buf, size_t len, uint64_t deadline_us) {
  const char *p = static_cast<const char *>(buf);
  size_t done = 0;
  while (done < len) {
    uint64_t now = peer_now_us();
    if (now >= deadline_us) return false;
    int wait_ms = static_cast<int>(
        std::min<uint64_t>((deadline_us - now + 999ULL) / 1000ULL, 1000ULL));
    struct pollfd pfd {fd, POLLOUT, 0};
    int pr = ::poll(&pfd, 1, wait_ms);
    if (pr <= 0) {
      if (pr < 0 && errno == EINTR) continue;
      return false;
    }
    ssize_t w = ::send(fd, p + done, len - done, MSG_NOSIGNAL);
    if (w < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
      return false;
    }
    if (w == 0) return false;
    done += static_cast<size_t>(w);
  }
  return true;
}

std::string get_query_param(std::string_view query, std::string_view key) {
  size_t pos = 0;
  while (pos < query.size()) {
    size_t amp = query.find('&', pos);
    std::string_view pair = (amp == std::string_view::npos)
                                ? query.substr(pos)
                                : query.substr(pos, amp - pos);
    size_t eq = pair.find('=');
    if (eq != std::string_view::npos && pair.substr(0, eq) == key) {
      return std::string(pair.substr(eq + 1));
    }
    if (amp == std::string_view::npos) break;
    pos = amp + 1;
  }
  return {};
}

bool is_safe_cache_key(std::string_view k) {
  if (k.empty() || k.size() > 64) return false;
  for (char c : k) {
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
          (c >= 'A' && c <= 'F'))) {
      return false;
    }
  }
  return true;
}

}  // namespace

std::vector<std::string> parse_peer_addrs_csv(std::string_view csv) {
  std::vector<std::string> out;
  size_t pos = 0;
  while (pos < csv.size()) {
    while (pos < csv.size() &&
           (csv[pos] == ',' || csv[pos] == ' ' || csv[pos] == '\t' ||
            csv[pos] == ';')) {
      pos++;
    }
    if (pos >= csv.size()) break;
    size_t end = csv.find_first_of(", \t;", pos);
    std::string_view tok =
        (end == std::string_view::npos) ? csv.substr(pos) : csv.substr(pos, end - pos);
    std::string host;
    uint16_t port = 0;
    if (parse_host_port(tok, &host, &port) && port > 0) {
      out.emplace_back(tok);
    }
    if (end == std::string_view::npos) break;
    pos = end + 1;
  }
  return out;
}

PeerCacheCluster::PeerCacheCluster(std::shared_ptr<SparseReadCache> read_cache,
                                   std::string listen_addr,
                                   std::vector<std::string> peers,
                                   uint64_t timeout_ms,
                                   std::string auth_secret)
    : read_cache_(std::move(read_cache)),
      listen_addr_(std::move(listen_addr)),
      peers_(std::move(peers)),
      timeout_ms_(std::clamp<uint64_t>(timeout_ms, 20, 5000)),
      auth_secret_(std::move(auth_secret)) {}

PeerCacheCluster::~PeerCacheCluster() {
  stop();
}

int PeerCacheCluster::start() {
  if (running_.load(std::memory_order_acquire)) return 0;
  if (listen_addr_.empty()) return 0;

  std::string host;
  uint16_t port = 0;
  if (!parse_host_port(listen_addr_, &host, &port)) return -EINVAL;

  if (::pipe2(stop_pipe_, O_NONBLOCK | O_CLOEXEC) != 0) return -errno;

  int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    int e = -errno;
    ::close(stop_pipe_[0]);
    ::close(stop_pipe_[1]);
    stop_pipe_[0] = stop_pipe_[1] = -1;
    return e;
  }
  int one = 1;
  (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (host == "0.0.0.0" || host == "*") {
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
  } else if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
    ::close(fd);
    ::close(stop_pipe_[0]);
    ::close(stop_pipe_[1]);
    stop_pipe_[0] = stop_pipe_[1] = -1;
    return -EINVAL;
  }

  if (::bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) !=
          0 ||
      ::listen(fd, 64) != 0) {
    int e = -errno;
    ::close(fd);
    ::close(stop_pipe_[0]);
    ::close(stop_pipe_[1]);
    stop_pipe_[0] = stop_pipe_[1] = -1;
    return e;
  }

  socklen_t alen = sizeof(addr);
  if (::getsockname(fd, reinterpret_cast<struct sockaddr *>(&addr), &alen) ==
      0) {
    char ipbuf[INET_ADDRSTRLEN] = {};
    ::inet_ntop(AF_INET, &addr.sin_addr, ipbuf, sizeof(ipbuf));
    std::lock_guard<std::mutex> lk(mu_);
    bound_addr_ =
        std::string(ipbuf) + ":" + std::to_string(ntohs(addr.sin_port));
  }

  listen_fd_ = fd;
  stopping_.store(false, std::memory_order_release);
  running_.store(true, std::memory_order_release);
  accept_thread_ = std::thread([this]() { accept_loop(); });
  LOG_INFO("LAN peer cache server listening on ` (peers=`)", bound_addr(),
           peers_.size());
  return 0;
}

void PeerCacheCluster::stop() {
  if (!running_.exchange(false, std::memory_order_acq_rel)) return;
  stopping_.store(true, std::memory_order_release);
  if (stop_pipe_[1] >= 0) {
    char b = 1;
    ssize_t w = ::write(stop_pipe_[1], &b, 1);
    (void)w;
  }
  if (accept_thread_.joinable()) accept_thread_.join();
  if (listen_fd_ >= 0) {
    ::close(listen_fd_);
    listen_fd_ = -1;
  }
  if (stop_pipe_[0] >= 0) {
    ::close(stop_pipe_[0]);
    stop_pipe_[0] = -1;
  }
  if (stop_pipe_[1] >= 0) {
    ::close(stop_pipe_[1]);
    stop_pipe_[1] = -1;
  }
}

std::string PeerCacheCluster::select_peer(std::string_view rc_key,
                                          uint64_t block_idx) const {
  if (peers_.empty() || rc_key.empty()) return {};
  std::string self_addr;
  {
    std::lock_guard<std::mutex> lk(mu_);
    self_addr = bound_addr_.empty() ? listen_addr_ : bound_addr_;
  }
  std::string best_peer;
  uint64_t best_score = 0;
  std::string key_suffix = "|" + std::string(rc_key) + "|" +
                           std::to_string(block_idx);
  for (const auto &p : peers_) {
    std::string combined = p + key_suffix;
    uint64_t score = CityHash64(combined.data(), combined.size());
    if (best_peer.empty() || score > best_score) {
      best_score = score;
      best_peer = p;
    }
  }
  if (best_peer == self_addr || best_peer == listen_addr_) return {};
  return best_peer;
}

bool PeerCacheCluster::is_peer_cooled_down(const std::string &peer) const {
  uint64_t now = peer_now_us();
  std::lock_guard<std::mutex> lk(mu_);
  auto it = peer_cooldown_until_us_.find(peer);
  return it != peer_cooldown_until_us_.end() && now < it->second;
}

void PeerCacheCluster::mark_peer_failed(const std::string &peer) {
  std::lock_guard<std::mutex> lk(mu_);
  peer_cooldown_until_us_[peer] = peer_now_us() + kPeerCooldownUs;
}

void PeerCacheCluster::accept_loop() {
  while (!stopping_.load(std::memory_order_acquire)) {
    struct pollfd pfds[2] {};
    pfds[0].fd = listen_fd_;
    pfds[0].events = POLLIN;
    pfds[1].fd = stop_pipe_[0];
    pfds[1].events = POLLIN;
    int r = ::poll(pfds, 2, 200);
    if (r <= 0) continue;
    if (pfds[1].revents & POLLIN) break;
    if (pfds[0].revents & POLLIN) {
      while (!stopping_.load(std::memory_order_acquire)) {
        int cfd =
            ::accept4(listen_fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) break;
        handle_connection(cfd);
        ::close(cfd);
      }
    }
  }
}

void PeerCacheCluster::handle_connection(int client_fd) {
  int one = 1;
  (void)::setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  const uint64_t deadline = peer_now_us() + 2000ULL * 1000;

  std::string req;
  req.reserve(512);
  char hbuf[2048];
  size_t hend = std::string::npos;
  while (hend == std::string::npos && req.size() < 8192) {
    uint64_t now = peer_now_us();
    if (now >= deadline) return;
    struct pollfd pfd {client_fd, POLLIN, 0};
    int pr = ::poll(&pfd, 1, 200);
    if (pr <= 0) {
      if (pr < 0 && errno == EINTR) continue;
      return;
    }
    ssize_t n = ::recv(client_fd, hbuf, sizeof(hbuf), 0);
    if (n <= 0) return;
    req.append(hbuf, static_cast<size_t>(n));
    hend = req.find("\r\n\r\n");
  }
  if (hend == std::string::npos) return;

  auto send_status = [&](const char *status_line) {
    std::string r = std::string("HTTP/1.1 ") + status_line +
                    "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    (void)write_all_timeout(client_fd, r.data(), r.size(), deadline);
  };

  if (!auth_secret_.empty()) {
    std::string needle = "X-Ossfs2-Peer-Auth: " + auth_secret_ + "\r\n";
    if (req.find(needle) == std::string::npos) {
      send_status("401 Unauthorized");
      return;
    }
  }

  size_t line_end = req.find("\r\n");
  if (line_end == std::string::npos) {
    send_status("400 Bad Request");
    return;
  }
  std::string_view rline(req.data(), line_end);
  if (rline.compare(0, 16, "GET /peer-block?") != 0) {
    send_status("404 Not Found");
    return;
  }
  size_t sp = rline.find(' ', 16);
  if (sp == std::string_view::npos) {
    send_status("400 Bad Request");
    return;
  }
  std::string_view query = rline.substr(16, sp - 16);
  std::string key = get_query_param(query, "key");
  std::string off_s = get_query_param(query, "off");
  std::string len_s = get_query_param(query, "len");
  std::string sz_s = get_query_param(query, "size");
  if (!is_safe_cache_key(key) || off_s.empty() || len_s.empty() ||
      sz_s.empty() || !read_cache_) {
    send_status("400 Bad Request");
    return;
  }
  uint64_t offset = std::strtoull(off_s.c_str(), nullptr, 10);
  uint64_t len = std::strtoull(len_s.c_str(), nullptr, 10);
  uint64_t file_size = std::strtoull(sz_s.c_str(), nullptr, 10);
  if (len == 0 || len > kMaxPeerBlockBytes || offset >= file_size ||
      len > file_size - offset) {
    send_status("400 Bad Request");
    return;
  }

  // Fast path: zero-copy ::sendfile() directly from SparseReadCache fd.
  int cached_fd = -1;
  off_t cached_off = 0;
  ssize_t clamped = read_cache_->open_cached_range_fd(
      key, file_size, offset, static_cast<size_t>(len), &cached_fd, &cached_off,
      /*count_hit=*/false);
  if (clamped == static_cast<ssize_t>(len) && cached_fd >= 0) {
    std::string hdr = "HTTP/1.1 200 OK\r\nContent-Length: " +
                      std::to_string(len) +
                      "\r\nConnection: close\r\n\r\n";
    bool ok = write_all_timeout(client_fd, hdr.data(), hdr.size(), deadline);
    uint64_t sent = 0;
    while (ok && sent < len) {
      uint64_t now = peer_now_us();
      if (now >= deadline) {
        ok = false;
        break;
      }
      off_t cur_off = cached_off + static_cast<off_t>(sent);
      ssize_t w = ::sendfile(client_fd, cached_fd, &cur_off,
                             static_cast<size_t>(len - sent));
      if (w > 0) {
        sent += static_cast<uint64_t>(w);
        continue;
      }
      if (w < 0 && errno == EINTR) continue;
      if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        struct pollfd pfd {client_fd, POLLOUT, 0};
        if (::poll(&pfd, 1, 200) <= 0) {
          ok = false;
          break;
        }
        continue;
      }
      ok = false;
      break;
    }
    ::close(cached_fd);
    if (ok && sent == len) {
      served_requests_.fetch_add(1, std::memory_order_relaxed);
      served_bytes_.fetch_add(sent, std::memory_order_relaxed);
    }
    return;
  }
  if (cached_fd >= 0) ::close(cached_fd);

  // Fallback for LZ4-compressed cached blocks: decompress into buffer & send.
  std::string tmp(static_cast<size_t>(len), '\0');
  struct iovec iv {tmp.data(), tmp.size()};
  ssize_t got = read_cache_->read_to_iov(key, file_size, offset, &iv, 1, false);
  if (got == static_cast<ssize_t>(len)) {
    std::string hdr = "HTTP/1.1 200 OK\r\nContent-Length: " +
                      std::to_string(len) +
                      "\r\nConnection: close\r\n\r\n";
    if (write_all_timeout(client_fd, hdr.data(), hdr.size(), deadline) &&
        write_all_timeout(client_fd, tmp.data(), tmp.size(), deadline)) {
      served_requests_.fetch_add(1, std::memory_order_relaxed);
      served_bytes_.fetch_add(len, std::memory_order_relaxed);
    }
    return;
  }

  send_status("404 Not Found");
}

bool PeerCacheCluster::try_fetch_block(const std::string &rc_key,
                                       uint64_t file_size, uint64_t offset,
                                       uint64_t len, std::string *out) {
  if (!out || rc_key.empty() || len == 0 || len > kMaxPeerBlockBytes) {
    return false;
  }
  uint64_t blk_sz = read_cache_ ? read_cache_->block_size() : (1024ULL * 1024);
  uint64_t blk_idx = offset / std::max<uint64_t>(1, blk_sz);
  std::string peer = select_peer(rc_key, blk_idx);
  if (peer.empty()) return false;
  if (is_peer_cooled_down(peer)) {
    misses_.fetch_add(1, std::memory_order_relaxed);
    return false;
  }

  std::string host;
  uint16_t port = 0;
  if (!parse_host_port(peer, &host, &port) || port == 0) return false;

  const uint64_t deadline = peer_now_us() + timeout_ms_ * 1000ULL;

  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
    struct addrinfo hints {};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = nullptr;
    if (::getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || !res) {
      mark_peer_failed(peer);
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    addr.sin_addr =
        reinterpret_cast<struct sockaddr_in *>(res->ai_addr)->sin_addr;
    ::freeaddrinfo(res);
  }

  int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) return false;
  int one = 1;
  (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

  int cr = ::connect(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr));
  if (cr < 0) {
    if (errno != EINPROGRESS) {
      ::close(fd);
      mark_peer_failed(peer);
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    uint64_t now = peer_now_us();
    int wait_ms = now < deadline
                      ? static_cast<int>((deadline - now + 999ULL) / 1000ULL)
                      : 0;
    struct pollfd pfd {fd, POLLOUT, 0};
    int pr = ::poll(&pfd, 1, wait_ms);
    int so_err = 0;
    socklen_t elen = sizeof(so_err);
    if (pr <= 0 ||
        ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0 ||
        so_err != 0) {
      ::close(fd);
      mark_peer_failed(peer);
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
  }

  std::string req = "GET /peer-block?key=" + rc_key +
                    "&off=" + std::to_string(offset) +
                    "&len=" + std::to_string(len) +
                    "&size=" + std::to_string(file_size) +
                    " HTTP/1.1\r\nHost: " + peer + "\r\nConnection: close\r\n";
  if (!auth_secret_.empty()) {
    req += "X-Ossfs2-Peer-Auth: " + auth_secret_ + "\r\n";
  }
  req += "\r\n";

  if (!write_all_timeout(fd, req.data(), req.size(), deadline)) {
    ::close(fd);
    mark_peer_failed(peer);
    misses_.fetch_add(1, std::memory_order_relaxed);
    return false;
  }

  std::string raw_hdr;
  raw_hdr.reserve(512);
  char buf[4096];
  size_t hend = std::string::npos;
  while (hend == std::string::npos && raw_hdr.size() < 8192) {
    uint64_t now = peer_now_us();
    if (now >= deadline) {
      ::close(fd);
      mark_peer_failed(peer);
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    int wait_ms = static_cast<int>((deadline - now + 999ULL) / 1000ULL);
    struct pollfd pfd {fd, POLLIN, 0};
    int pr = ::poll(&pfd, 1, wait_ms);
    if (pr <= 0) {
      if (pr < 0 && errno == EINTR) continue;
      ::close(fd);
      mark_peer_failed(peer);
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n <= 0) {
      ::close(fd);
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    raw_hdr.append(buf, static_cast<size_t>(n));
    hend = raw_hdr.find("\r\n\r\n");
  }
  if (hend == std::string::npos ||
      raw_hdr.compare(0, 12, "HTTP/1.1 200") != 0) {
    ::close(fd);
    misses_.fetch_add(1, std::memory_order_relaxed);
    return false;
  }

  out->clear();
  out->reserve(static_cast<size_t>(len));
  size_t body_start = hend + 4;
  if (body_start < raw_hdr.size()) {
    size_t take = std::min<size_t>(raw_hdr.size() - body_start,
                                   static_cast<size_t>(len));
    out->append(raw_hdr.data() + body_start, take);
  }
  while (out->size() < len) {
    uint64_t now = peer_now_us();
    if (now >= deadline) {
      ::close(fd);
      mark_peer_failed(peer);
      misses_.fetch_add(1, std::memory_order_relaxed);
      out->clear();
      return false;
    }
    int wait_ms = static_cast<int>((deadline - now + 999ULL) / 1000ULL);
    struct pollfd pfd {fd, POLLIN, 0};
    int pr = ::poll(&pfd, 1, wait_ms);
    if (pr <= 0) {
      if (pr < 0 && errno == EINTR) continue;
      ::close(fd);
      mark_peer_failed(peer);
      misses_.fetch_add(1, std::memory_order_relaxed);
      out->clear();
      return false;
    }
    size_t prev_sz = out->size();
    size_t need = static_cast<size_t>(len) - prev_sz;
    out->resize(prev_sz + std::min<size_t>(need, 256 * 1024));
    ssize_t n = ::recv(fd, &(*out)[prev_sz], out->size() - prev_sz, 0);
    if (n <= 0) {
      ::close(fd);
      misses_.fetch_add(1, std::memory_order_relaxed);
      out->clear();
      return false;
    }
    out->resize(prev_sz + static_cast<size_t>(n));
  }
  ::close(fd);
  hits_.fetch_add(1, std::memory_order_relaxed);
  DECLARE_METRIC_VALUE(cd_peer_cache_hit, Metric::kInternalMetrics, 0, len, 1);
  return true;
}

}  // namespace clouddrive
}  // namespace OssFileSystem

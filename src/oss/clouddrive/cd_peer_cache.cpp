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

#include "common/op_hang_monitor.h"

#include <arpa/inet.h>
#include <city.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <photon/io/fd-events.h>
#include <photon/thread/thread.h>
#include <poll.h>
#include <signal.h>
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
constexpr char kRdmaPeerBanner[16] = "OSSFS_RDMA_PC01";
constexpr uint32_t kRdmaRpcMagic = 0x52504331u;  // "RPC1"

struct __attribute__((packed)) RdmaBlockReq {
  uint32_t magic = kRdmaRpcMagic;
  uint32_t key_len = 0;
  uint64_t file_size = 0;
  uint64_t offset = 0;
  uint64_t len = 0;
  char key[64] = {};
};
static_assert(sizeof(RdmaBlockReq) == 96, "RdmaBlockReq must be 96 bytes");

struct __attribute__((packed)) RdmaBlockResp {
  uint32_t magic = kRdmaRpcMagic;
  uint32_t status = 0;  // 0=hit, 404=miss, 400=bad req, 500=err
  uint64_t mr_offset = 0;
  uint64_t len = 0;
};
static_assert(sizeof(RdmaBlockResp) == 24, "RdmaBlockResp must be 24 bytes");

uint64_t peer_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

// Photon-aware fd readiness wait: yields the Photon coroutine when invoked on
// a Photon vCPU thread instead of blocking the entire vCPU in ::poll() (H19).
int peer_wait_fd(int fd, short events, int wait_ms) {
  if (wait_ms < 0) wait_ms = 0;
  if (photon::CURRENT != nullptr) {
    const uint64_t timeout_us = static_cast<uint64_t>(wait_ms) * 1000ULL;
    int r = (events & POLLOUT)
                ? photon::wait_for_fd_writable(fd, photon::Timeout(timeout_us))
                : photon::wait_for_fd_readable(fd, photon::Timeout(timeout_us));
    if (r == 0) return 1;
    if (errno == ETIMEDOUT) return 0;
    return -1;
  }
  struct pollfd pfd {fd, events, 0};
  return ::poll(&pfd, 1, wait_ms);
}

bool read_all_timeout(int fd, void *buf, size_t len, uint64_t deadline_us,
                      const std::atomic<bool> *stopping = nullptr) {
  char *p = static_cast<char *>(buf);
  size_t done = 0;
  while (done < len) {
    if (stopping && stopping->load(std::memory_order_acquire)) return false;
    uint64_t now = peer_now_us();
    if (now >= deadline_us) return false;
    int wait_ms = static_cast<int>(
        std::min<uint64_t>((deadline_us - now + 999ULL) / 1000ULL, 200ULL));
    int pr = peer_wait_fd(fd, POLLIN, wait_ms);
    if (pr < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (pr == 0) continue;
    ssize_t r = ::recv(fd, p + done, len - done, 0);
    if (r < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
      return false;
    }
    if (r == 0) return false;
    done += static_cast<size_t>(r);
  }
  return true;
}

std::string resolve_rdma_dev_name(const std::string &requested) {
  if (requested.empty()) return {};
  auto &ibv = rdma::IbvLoader::global();
  if (!ibv.available()) return {};
  int n = 0;
  rdma::IbvDevice **list = ibv.get_device_list(&n);
  if (!list || n <= 0) {
    if (list) ibv.free_device_list(list);
    return {};
  }
  std::string chosen;
  for (int i = 0; i < n; ++i) {
    const char *nm = ibv.get_device_name(list[i]);
    if (!nm) continue;
    if (requested == "auto") {
      chosen = nm;
      break;
    }
    if (requested == nm) {
      chosen = nm;
      break;
    }
  }
  ibv.free_device_list(list);
  return chosen;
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
    int pr = peer_wait_fd(fd, POLLOUT, wait_ms);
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

PeerCacheCluster::RdmaClientSession::~RdmaClientSession() {
  ep.close();
  if (ctrl_fd >= 0) {
    ::close(ctrl_fd);
    ctrl_fd = -1;
  }
}

PeerCacheCluster::PeerCacheCluster(std::shared_ptr<SparseReadCache> read_cache,
                                   std::string listen_addr,
                                   std::vector<std::string> peers,
                                   uint64_t timeout_ms,
                                   std::string auth_secret,
                                   uint64_t bypass_slow_ms,
                                   std::string rdma_dev, uint64_t rdma_mr_mb,
                                   uint32_t rdma_qps, uint32_t rdma_tos)
    : read_cache_(std::move(read_cache)),
      listen_addr_(std::move(listen_addr)),
      peers_(std::move(peers)),
      timeout_ms_(std::clamp<uint64_t>(timeout_ms, 20, 5000)),
      auth_secret_(std::move(auth_secret)),
      rdma_mr_bytes_(std::clamp<uint64_t>(rdma_mr_mb, 4, 512) * 1024ULL *
                     1024ULL),
      rdma_qps_(std::clamp<uint32_t>(rdma_qps, 1, 8)),
      rdma_tos_(std::min<uint32_t>(rdma_tos, 255)),
      bypass_([bypass_slow_ms]() {
        SlidingCacheBypass::Config c;
        c.slow_threshold_us =
            std::max<uint64_t>(5, bypass_slow_ms) * 1000ULL;
        return c;
      }()) {
  if (!rdma_dev.empty()) {
    rdma_dev_ = resolve_rdma_dev_name(rdma_dev);
    rdma_enabled_ = !rdma_dev_.empty();
    if (rdma_enabled_) {
      LOG_INFO(
          "PeerCacheCluster native RoCEv2 RDMA enabled on dev=` (mr=` MiB, qps=`, tos=`)",
          rdma_dev_, rdma_mr_bytes_ / (1024ULL * 1024ULL), rdma_qps_,
          rdma_tos_);
    } else {
      LOG_WARN("PeerCacheCluster RDMA device '`' unavailable; using HTTP/TCP",
               rdma_dev);
    }
  }
}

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
    std::unordered_set<std::string> local_ips;
    const bool wildcard = (host == "0.0.0.0" || host == "*");
    if (wildcard) {
      local_ips.insert("127.0.0.1");
      local_ips.insert("localhost");
      local_ips.insert("0.0.0.0");
      struct ifaddrs *ifap = nullptr;
      if (::getifaddrs(&ifap) == 0 && ifap) {
        for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
          if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_INET) {
            char lif[INET_ADDRSTRLEN] = {};
            const auto *sin =
                reinterpret_cast<const struct sockaddr_in *>(ifa->ifa_addr);
            if (::inet_ntop(AF_INET, &sin->sin_addr, lif, sizeof(lif))) {
              local_ips.insert(lif);
            }
          }
        }
        ::freeifaddrs(ifap);
      }
    }
    std::lock_guard<std::mutex> lk(mu_);
    bound_port_ = ntohs(addr.sin_port);
    listen_wildcard_ = wildcard;
    local_ipv4_addrs_ = std::move(local_ips);
    bound_addr_ =
        std::string(ipbuf) + ":" + std::to_string(bound_port_);
  }

  listen_fd_ = fd;
  stopping_.store(false, std::memory_order_release);
  running_.store(true, std::memory_order_release);
  for (int i = 0; i < 4; ++i) {
    tcp_workers_.emplace_back([this]() { tcp_worker_loop(); });
  }
  accept_thread_ = std::thread([this]() { accept_loop(); });
  LOG_INFO("LAN peer cache server listening on ` (peers=`)", bound_addr(),
           peers_.size());
  return 0;
}

void PeerCacheCluster::stop() {
  stopping_.store(true, std::memory_order_release);
  {
    std::unordered_map<std::string,
                       std::vector<std::shared_ptr<RdmaClientSession>>>
        old_s;
    {
      std::lock_guard<std::mutex> lk(mu_);
      old_s.swap(rdma_sessions_);
    }
    for (auto &kv : old_s) {
      for (auto &sess : kv.second) {
        if (!sess) continue;
        std::lock_guard<std::mutex> slk(sess->mu);
        if (sess->ctrl_fd >= 0) {
          ::shutdown(sess->ctrl_fd, SHUT_RDWR);
          ::close(sess->ctrl_fd);
          sess->ctrl_fd = -1;
        }
        sess->ep.close();
        sess->ready = false;
      }
    }
  }
  if (!running_.exchange(false, std::memory_order_acq_rel)) return;
  if (stop_pipe_[1] >= 0) {
    char b = 1;
    ssize_t w = ::write(stop_pipe_[1], &b, 1);
    (void)w;
  }
  if (accept_thread_.joinable()) accept_thread_.join();
  {
    std::lock_guard<std::mutex> qlk(tcp_q_mu_);
    while (!tcp_conn_queue_.empty()) {
      ::close(tcp_conn_queue_.front());
      tcp_conn_queue_.pop_front();
    }
  }
  tcp_q_cv_.notify_all();
  for (auto &tw : tcp_workers_) {
    if (tw.joinable()) tw.join();
  }
  tcp_workers_.clear();
  std::vector<std::thread> srv_threads;
  {
    std::lock_guard<std::mutex> lk(mu_);
    srv_threads.swap(rdma_server_threads_);
  }
  for (auto &t : srv_threads) {
    if (t.joinable()) t.join();
  }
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
  uint16_t self_port = 0;
  bool wildcard = false;
  std::unordered_set<std::string> local_ips;
  {
    std::lock_guard<std::mutex> lk(mu_);
    self_addr = bound_addr_.empty() ? listen_addr_ : bound_addr_;
    self_port = bound_port_;
    wildcard = listen_wildcard_;
    if (wildcard) local_ips = local_ipv4_addrs_;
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
  if (wildcard && self_port > 0) {
    std::string phost;
    uint16_t pport = 0;
    if (parse_host_port(best_peer, &phost, &pport) && pport == self_port) {
      if (local_ips.count(phost) > 0) return {};
      struct in_addr resolved {};
      if (resolve_ipv4_cached(phost, &resolved)) {
        char ipbuf[INET_ADDRSTRLEN] = {};
        if (::inet_ntop(AF_INET, &resolved, ipbuf, sizeof(ipbuf)) &&
            local_ips.count(ipbuf) > 0) {
          return {};
        }
      }
    }
  }
  return best_peer;
}

bool PeerCacheCluster::resolve_ipv4_cached(const std::string &host,
                                           struct in_addr *out) const {
  if (!out || host.empty()) return false;
  if (::inet_pton(AF_INET, host.c_str(), out) == 1) return true;
  const uint64_t now = peer_now_us();
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = dns_cache_.find(host);
    if (it != dns_cache_.end() && now < it->second.expire_us) {
      *out = it->second.addr;
      return true;
    }
  }
  struct addrinfo hints {};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  struct addrinfo *res = nullptr;
  if (::getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || !res) {
    return false;
  }
  struct in_addr resolved =
      reinterpret_cast<struct sockaddr_in *>(res->ai_addr)->sin_addr;
  ::freeaddrinfo(res);
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (dns_cache_.size() >= 256) dns_cache_.clear();
    dns_cache_[host] = DnsCacheEntry{resolved, now + 300ULL * 1000 * 1000};
  }
  *out = resolved;
  return true;
}

void PeerCacheCluster::tcp_worker_loop() {
  sigset_t all_sigs;
  sigfillset(&all_sigs);
  ::pthread_sigmask(SIG_BLOCK, &all_sigs, nullptr);
  while (true) {
    int cfd = -1;
    {
      std::unique_lock<std::mutex> lk(tcp_q_mu_);
      tcp_q_cv_.wait(lk, [this]() {
        return stopping_.load(std::memory_order_acquire) ||
               !tcp_conn_queue_.empty();
      });
      if (stopping_.load(std::memory_order_acquire) &&
          tcp_conn_queue_.empty()) {
        break;
      }
      if (!tcp_conn_queue_.empty()) {
        cfd = tcp_conn_queue_.front();
        tcp_conn_queue_.pop_front();
      }
    }
    if (cfd >= 0) {
      if (stopping_.load(std::memory_order_acquire)) {
        ::close(cfd);
      } else {
        handle_connection(cfd);
      }
    }
  }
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

bool PeerCacheCluster::is_rdma_cooled_down(const std::string &peer) const {
  uint64_t now = peer_now_us();
  std::lock_guard<std::mutex> lk(mu_);
  auto it = rdma_cooldown_until_us_.find(peer);
  return it != rdma_cooldown_until_us_.end() && now < it->second;
}

void PeerCacheCluster::mark_rdma_failed(const std::string &peer) {
  std::lock_guard<std::mutex> lk(mu_);
  rdma_cooldown_until_us_[peer] = peer_now_us() + kPeerCooldownUs;
}

void PeerCacheCluster::accept_loop() {
  sigset_t all_sigs;
  sigfillset(&all_sigs);
  ::pthread_sigmask(SIG_BLOCK, &all_sigs, nullptr);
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
        bool queued = false;
        {
          std::lock_guard<std::mutex> qlk(tcp_q_mu_);
          if (tcp_conn_queue_.size() < 64) {
            tcp_conn_queue_.push_back(cfd);
            queued = true;
          }
        }
        if (queued) {
          tcp_q_cv_.notify_one();
        } else {
          ::close(cfd);
        }
      }
    }
  }
}

void PeerCacheCluster::run_rdma_server_session(int client_fd) {
  const uint64_t hs_deadline = peer_now_us() + 5000ULL * 1000;
  uint32_t auth_len = 0;
  if (!read_all_timeout(client_fd, &auth_len, sizeof(auth_len), hs_deadline,
                        &stopping_) ||
      auth_len > 256) {
    ::close(client_fd);
    return;
  }
  std::string got_auth(auth_len, '\0');
  if (auth_len > 0 &&
      !read_all_timeout(client_fd, got_auth.data(), auth_len, hs_deadline,
                        &stopping_)) {
    ::close(client_fd);
    return;
  }
  rdma::RdmaQpWireInfo client_wire{};
  if (!read_all_timeout(client_fd, &client_wire, sizeof(client_wire),
                        hs_deadline, &stopping_)) {
    ::close(client_fd);
    return;
  }

  auto reply_err = [&](uint32_t st) {
    rdma::RdmaQpWireInfo empty{};
    (void)write_all_timeout(client_fd, &st, sizeof(st), hs_deadline);
    (void)write_all_timeout(client_fd, &empty, sizeof(empty), hs_deadline);
    ::close(client_fd);
  };

  if (!rdma_enabled_ || !read_cache_) {
    reply_err(501);
    return;
  }
  if (!auth_secret_.empty() && got_auth != auth_secret_) {
    reply_err(401);
    return;
  }

  rdma::RdmaRcEndpoint ep;
  if (rdma_tos_ > 0) {
    ep.set_traffic_class(static_cast<uint8_t>(rdma_tos_),
                         static_cast<uint8_t>((rdma_tos_ >> 5) & 0x7u));
  }
  std::string err;
  if (ep.init(rdma_dev_, rdma_mr_bytes_, 1, -1, &err) < 0) {
    LOG_WARN("PeerCache RDMA server ep.init failed: `", err);
    reply_err(500);
    return;
  }
  if (ep.connect(client_wire, &err) < 0) {
    LOG_WARN("PeerCache RDMA server ep.connect failed: `", err);
    reply_err(500);
    return;
  }

  uint32_t ok_st = 0;
  auto srv_wire = ep.local_wire_info();
  if (!write_all_timeout(client_fd, &ok_st, sizeof(ok_st), hs_deadline) ||
      !write_all_timeout(client_fd, &srv_wire, sizeof(srv_wire), hs_deadline)) {
    ::close(client_fd);
    return;
  }

  char go = 0;
  if (!read_all_timeout(client_fd, &go, 1, hs_deadline, &stopping_) ||
      go != 'G') {
    ::close(client_fd);
    return;
  }

  // Slot ring inside registered hardware MR for zero-copy repeat hits.
  const size_t slot_sz =
      std::min<size_t>(rdma_mr_bytes_, 4ULL * 1024 * 1024);
  const size_t num_slots = std::max<size_t>(1, rdma_mr_bytes_ / slot_sz);
  struct SlotTag {
    std::string key;
    uint64_t offset = 0;
    uint64_t len = 0;
    bool valid = false;
  };
  std::vector<SlotTag> slots(num_slots);
  size_t next_slot = 0;

  while (!stopping_.load(std::memory_order_acquire)) {
    struct pollfd pfd {client_fd, POLLIN, 0};
    int pr = ::poll(&pfd, 1, 200);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pr == 0) continue;

    const uint64_t req_deadline = peer_now_us() + 5000ULL * 1000;
    RdmaBlockReq req{};
    if (!read_all_timeout(client_fd, &req, sizeof(req), req_deadline,
                          &stopping_)) {
      break;
    }
    if (req.magic != kRdmaRpcMagic || req.key_len == 0 || req.key_len > 64) {
      RdmaBlockResp bad{kRdmaRpcMagic, 400, 0, 0};
      if (!write_all_timeout(client_fd, &bad, sizeof(bad), req_deadline)) break;
      continue;
    }
    std::string key(req.key, req.key_len);
    if (!is_safe_cache_key(key) || req.len == 0 ||
        req.len > rdma_mr_bytes_ || req.offset >= req.file_size ||
        req.len > req.file_size - req.offset) {
      RdmaBlockResp bad{kRdmaRpcMagic, 400, 0, 0};
      if (!write_all_timeout(client_fd, &bad, sizeof(bad), req_deadline)) break;
      continue;
    }

    size_t mr_off = 0;
    bool mr_hit = false;
    if (req.len <= slot_sz) {
      for (size_t i = 0; i < num_slots; ++i) {
        if (slots[i].valid && slots[i].offset == req.offset &&
            slots[i].len == req.len && slots[i].key == key) {
          mr_off = i * slot_sz;
          mr_hit = true;
          break;
        }
      }
    }

    if (!mr_hit) {
      size_t target_slot = 0;
      if (req.len <= slot_sz) {
        target_slot = next_slot++ % num_slots;
        mr_off = target_slot * slot_sz;
      } else {
        mr_off = 0;
        for (auto &s : slots) s.valid = false;
      }
      struct iovec iv {
        ep.buffer() + mr_off, static_cast<size_t>(req.len)
      };
      ssize_t got = read_cache_->read_to_iov(key, req.file_size, req.offset,
                                             &iv, 1, /*count_hit=*/false);
      if (got != static_cast<ssize_t>(req.len)) {
        RdmaBlockResp miss{kRdmaRpcMagic, 404, 0, 0};
        if (!write_all_timeout(client_fd, &miss, sizeof(miss), req_deadline)) {
          break;
        }
        continue;
      }
      if (req.len <= slot_sz) {
        slots[target_slot] = SlotTag{key, req.offset, req.len, true};
      }
    }

    RdmaBlockResp ok{kRdmaRpcMagic, 0, static_cast<uint64_t>(mr_off), req.len};
    if (!write_all_timeout(client_fd, &ok, sizeof(ok), req_deadline)) break;
    served_requests_.fetch_add(1, std::memory_order_relaxed);
    served_bytes_.fetch_add(req.len, std::memory_order_relaxed);
    rdma_served_requests_.fetch_add(1, std::memory_order_relaxed);
    rdma_served_bytes_.fetch_add(req.len, std::memory_order_relaxed);
  }
  ::close(client_fd);
}

void PeerCacheCluster::handle_connection(int client_fd) {
  int one = 1;
  (void)::setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  const uint64_t deadline = peer_now_us() + 2000ULL * 1000;

  // Peek first 16 bytes to detect native RoCEv2 persistent RDMA session upgrade.
  char magic_peek[16] = {};
  size_t peek_got = 0;
  while (peek_got < 16) {
    uint64_t now = peer_now_us();
    if (now >= deadline) {
      ::close(client_fd);
      return;
    }
    struct pollfd pfd {client_fd, POLLIN, 0};
    int pr = ::poll(&pfd, 1, 200);
    if (pr <= 0) {
      if (pr < 0 && errno == EINTR) continue;
      ::close(client_fd);
      return;
    }
    ssize_t n = ::recv(client_fd, magic_peek + peek_got, 16 - peek_got, 0);
    if (n <= 0) {
      ::close(client_fd);
      return;
    }
    peek_got += static_cast<size_t>(n);
  }
  if (std::memcmp(magic_peek, kRdmaPeerBanner, 16) == 0) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!stopping_.load(std::memory_order_acquire)) {
      rdma_server_threads_.emplace_back(
          [this, client_fd]() { run_rdma_server_session(client_fd); });
      return;
    }
    ::close(client_fd);
    return;
  }

  std::string req(magic_peek, 16);
  req.reserve(512);
  char hbuf[2048];
  size_t hend = req.find("\r\n\r\n");
  while (hend == std::string::npos && req.size() < 8192) {
    uint64_t now = peer_now_us();
    if (now >= deadline) {
      ::close(client_fd);
      return;
    }
    struct pollfd pfd {client_fd, POLLIN, 0};
    int pr = ::poll(&pfd, 1, 200);
    if (pr <= 0) {
      if (pr < 0 && errno == EINTR) continue;
      ::close(client_fd);
      return;
    }
    ssize_t n = ::recv(client_fd, hbuf, sizeof(hbuf), 0);
    if (n <= 0) {
      ::close(client_fd);
      return;
    }
    req.append(hbuf, static_cast<size_t>(n));
    hend = req.find("\r\n\r\n");
  }
  if (hend == std::string::npos) {
    ::close(client_fd);
    return;
  }

  auto close_guard = [&]() { ::close(client_fd); };
  struct FdCloser {
    int fd;
    ~FdCloser() {
      if (fd >= 0) ::close(fd);
    }
  } fd_closer{client_fd};
  (void)close_guard;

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

std::shared_ptr<PeerCacheCluster::RdmaClientSession>
PeerCacheCluster::get_or_connect_rdma_session(const std::string &peer,
                                              size_t *slot_out) {
  const size_t slot = static_cast<size_t>(
      rdma_rr_.fetch_add(1, std::memory_order_relaxed) %
      std::max<uint32_t>(1, rdma_qps_));
  if (slot_out) *slot_out = slot;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = rdma_sessions_.find(peer);
    if (it != rdma_sessions_.end() && slot < it->second.size() &&
        it->second[slot] && it->second[slot]->ready) {
      return it->second[slot];
    }
  }

  std::string host;
  uint16_t port = 0;
  if (!parse_host_port(peer, &host, &port) || port == 0) return nullptr;

  const uint64_t deadline = peer_now_us() + std::max<uint64_t>(timeout_ms_, 500) * 1000ULL;
  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (!resolve_ipv4_cached(host, &addr.sin_addr)) {
    return nullptr;
  }

  int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) return nullptr;
  int one = 1;
  (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  int cr =
      ::connect(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr));
  if (cr < 0) {
    if (errno != EINPROGRESS) {
      ::close(fd);
      return nullptr;
    }
    uint64_t now = peer_now_us();
    int wait_ms = now < deadline
                      ? static_cast<int>((deadline - now + 999ULL) / 1000ULL)
                      : 0;
    int pr = peer_wait_fd(fd, POLLOUT, wait_ms);
    int so_err = 0;
    socklen_t elen = sizeof(so_err);
    if (pr <= 0 ||
        ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0 ||
        so_err != 0) {
      ::close(fd);
      return nullptr;
    }
  }

  auto sess = std::make_shared<RdmaClientSession>();
  sess->ctrl_fd = fd;
  if (rdma_tos_ > 0) {
    sess->ep.set_traffic_class(static_cast<uint8_t>(rdma_tos_),
                               static_cast<uint8_t>((rdma_tos_ >> 5) & 0x7u));
  }
  std::string err;
  // Client MR needs to hold at least one max peer block (up to 16 MiB).
  size_t cli_mr = std::min<size_t>(rdma_mr_bytes_, kMaxPeerBlockBytes);
  if (sess->ep.init(rdma_dev_, cli_mr, 1, -1, &err) < 0) {
    LOG_WARN("PeerCache RDMA client ep.init failed: `", err);
    return nullptr;
  }

  auto cli_wire = sess->ep.local_wire_info();
  uint32_t auth_len = static_cast<uint32_t>(auth_secret_.size());
  if (!write_all_timeout(fd, kRdmaPeerBanner, 16, deadline) ||
      !write_all_timeout(fd, &auth_len, sizeof(auth_len), deadline) ||
      (auth_len > 0 &&
       !write_all_timeout(fd, auth_secret_.data(), auth_len, deadline)) ||
      !write_all_timeout(fd, &cli_wire, sizeof(cli_wire), deadline)) {
    return nullptr;
  }

  uint32_t srv_status = 500;
  rdma::RdmaQpWireInfo srv_wire{};
  if (!read_all_timeout(fd, &srv_status, sizeof(srv_status), deadline) ||
      !read_all_timeout(fd, &srv_wire, sizeof(srv_wire), deadline) ||
      srv_status != 0) {
    return nullptr;
  }

  if (sess->ep.connect(srv_wire, &err) < 0) {
    LOG_WARN("PeerCache RDMA client ep.connect failed: `", err);
    return nullptr;
  }
  const char go = 'G';
  if (!write_all_timeout(fd, &go, 1, deadline)) {
    return nullptr;
  }
  sess->ready = true;

  std::lock_guard<std::mutex> lk(mu_);
  if (stopping_.load(std::memory_order_acquire)) return nullptr;
  auto &pool = rdma_sessions_[peer];
  if (pool.size() < rdma_qps_) {
    pool.resize(rdma_qps_);
  }
  pool[slot] = sess;
  const uint32_t cli_qpn = cli_wire.qpn;
  const uint32_t srv_qpn = srv_wire.qpn;
  LOG_INFO(
      "PeerCache RoCEv2 persistent RC QP established to ` (dev=` slot=`/` qpn=`->` tos=`)",
      peer, rdma_dev_, slot, rdma_qps_, cli_qpn, srv_qpn, rdma_tos_);
  return sess;
}

void PeerCacheCluster::invalidate_rdma_session(
    const std::string &peer, size_t slot,
    const std::shared_ptr<RdmaClientSession> &bad) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = rdma_sessions_.find(peer);
  if (it != rdma_sessions_.end() && slot < it->second.size() &&
      it->second[slot] == bad) {
    it->second[slot].reset();
  }
}

bool PeerCacheCluster::try_fetch_block_rdma(
    const std::string &peer, const std::string &rc_key, uint64_t file_size,
    uint64_t offset, uint64_t len, std::string *out, bool *confirmed_miss) {
  *confirmed_miss = false;
  if (!rdma_enabled_ || rc_key.size() > 64 || len > rdma_mr_bytes_) {
    return false;
  }
  size_t slot = 0;
  auto sess = get_or_connect_rdma_session(peer, &slot);
  if (!sess) return false;

  std::lock_guard<std::mutex> slk(sess->mu);
  if (!sess->ready || sess->ctrl_fd < 0 || len > sess->ep.mr_bytes()) {
    return false;
  }

  const uint64_t deadline = peer_now_us() + timeout_ms_ * 1000ULL;
  RdmaBlockReq req{};
  req.magic = kRdmaRpcMagic;
  req.key_len = static_cast<uint32_t>(rc_key.size());
  req.file_size = file_size;
  req.offset = offset;
  req.len = len;
  std::memcpy(req.key, rc_key.data(), rc_key.size());

  RdmaBlockResp resp{};
  if (!write_all_timeout(sess->ctrl_fd, &req, sizeof(req), deadline) ||
      !read_all_timeout(sess->ctrl_fd, &resp, sizeof(resp), deadline) ||
      resp.magic != kRdmaRpcMagic) {
    sess->ready = false;
    invalidate_rdma_session(peer, slot, sess);
    return false;
  }
  if (resp.status == 404) {
    *confirmed_miss = true;
    return false;
  }
  if (resp.status != 0 || resp.len != len) {
    return false;
  }

  // Real hardware zero-CPU one-sided IBV_WR_RDMA_READ directly from peer's
  // ConnectX MR into local ConnectX MR!
  std::string rerr;
  int rrc = sess->ep.rdma_read(0, static_cast<size_t>(resp.mr_offset),
                               static_cast<size_t>(len),
                               static_cast<int>(timeout_ms_), &rerr);
  if (rrc < 0) {
    LOG_WARN("PeerCache RDMA_READ failed from ` (falling back to HTTP): `",
             peer, rerr);
    sess->ready = false;
    invalidate_rdma_session(peer, slot, sess);
    return false;
  }

  out->assign(reinterpret_cast<const char *>(sess->ep.buffer()),
              static_cast<size_t>(len));
  return true;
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
  SdkStageGuard stage_chk(SdkRequestStage::kPeerCacheBypassCheck);
  // P58 (N-P1-30): Honor BOTH local adaptive SlidingCacheBypass AND process-wide
  // admin `cd-bypass-cache` override (`SlidingCacheBypass::global_control()`).
  if (SlidingCacheBypass::global_control().should_bypass(rc_key) ||
      bypass_.should_bypass(rc_key)) {
    misses_.fetch_add(1, std::memory_order_relaxed);
    return false;
  }
  if (is_peer_cooled_down(peer)) {
    bypass_.record(false, 0);
    misses_.fetch_add(1, std::memory_order_relaxed);
    return false;
  }
  SdkStageGuard stage_fetch(SdkRequestStage::kPeerCacheFetch);
  const uint64_t fetch_t0 = peer_now_us();

  // P12-2: Prefer native hardware RoCEv2 one-sided RDMA_READ when enabled;
  // seamlessly fall back to HTTP/TCP sendfile on non-RDMA peers or congestion.
  if (rdma_enabled_ && !is_rdma_cooled_down(peer) && len <= rdma_mr_bytes_) {
    bool confirmed_miss = false;
    if (try_fetch_block_rdma(peer, rc_key, file_size, offset, len, out,
                             &confirmed_miss)) {
      bypass_.record(true, peer_now_us() - fetch_t0);
      hits_.fetch_add(1, std::memory_order_relaxed);
      rdma_hits_.fetch_add(1, std::memory_order_relaxed);
      rdma_bytes_.fetch_add(len, std::memory_order_relaxed);
      DECLARE_METRIC_VALUE(cd_peer_cache_hit, Metric::kInternalMetrics, 0, len,
                           1);
      return true;
    }
    if (confirmed_miss) {
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    rdma_fallbacks_.fetch_add(1, std::memory_order_relaxed);
    mark_rdma_failed(peer);
  }

  std::string host;
  uint16_t port = 0;
  if (!parse_host_port(peer, &host, &port) || port == 0) return false;

  const uint64_t deadline = peer_now_us() + timeout_ms_ * 1000ULL;

  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (!resolve_ipv4_cached(host, &addr.sin_addr)) {
    mark_peer_failed(peer);
    misses_.fetch_add(1, std::memory_order_relaxed);
    return false;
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
      bypass_.record(false, peer_now_us() - fetch_t0);
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    uint64_t now = peer_now_us();
    int wait_ms = now < deadline
                      ? static_cast<int>((deadline - now + 999ULL) / 1000ULL)
                      : 0;
    int pr = peer_wait_fd(fd, POLLOUT, wait_ms);
    int so_err = 0;
    socklen_t elen = sizeof(so_err);
    if (pr <= 0 ||
        ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0 ||
        so_err != 0) {
      ::close(fd);
      mark_peer_failed(peer);
      bypass_.record(false, peer_now_us() - fetch_t0);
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
      bypass_.record(false, peer_now_us() - fetch_t0);
      misses_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    int wait_ms = static_cast<int>((deadline - now + 999ULL) / 1000ULL);
    int pr = peer_wait_fd(fd, POLLIN, wait_ms);
    if (pr <= 0) {
      if (pr < 0 && errno == EINTR) continue;
      ::close(fd);
      mark_peer_failed(peer);
      bypass_.record(false, peer_now_us() - fetch_t0);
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
    int pr = peer_wait_fd(fd, POLLIN, wait_ms);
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
  bypass_.record(true, peer_now_us() - fetch_t0);
  hits_.fetch_add(1, std::memory_order_relaxed);
  DECLARE_METRIC_VALUE(cd_peer_cache_hit, Metric::kInternalMetrics, 0, len, 1);
  return true;
}

}  // namespace clouddrive
}  // namespace OssFileSystem

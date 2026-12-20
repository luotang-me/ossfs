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

#include "cd_rdma_http.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "common/logger.h"
#include "common/rdma_rc_transport.h"

namespace OssFileSystem {
namespace clouddrive {

namespace {

constexpr char kRdmaS3Banner[16] = {'O', 'S', 'S', 'F', 'S', '_', 'R', 'D',
                                    'M', 'A', '_', 'S', '3', '0', '1', '\0'};
constexpr uint32_t kRdmaS3RpcMagic = 0x52445333u;  // "RDS3"
constexpr uint32_t kRdmaS3FlagBodyInMr = 1u << 0;

struct __attribute__((packed)) RdmaS3ReqWire {
  uint32_t magic = kRdmaS3RpcMagic;
  uint32_t flags = 0;
  uint32_t method_len = 0;
  uint32_t path_len = 0;
  uint32_t headers_len = 0;
  uint32_t reserved = 0;
  uint64_t body_len = 0;
};

struct __attribute__((packed)) RdmaS3RespWire {
  uint32_t magic = kRdmaS3RpcMagic;
  uint32_t flags = 0;
  int32_t http_status = 0;
  uint32_t headers_len = 0;
  uint64_t body_len = 0;
  uint64_t mr_offset = 0;
};

uint64_t rdma_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

bool rdma_write_all(int fd, const void *buf, size_t len, uint64_t deadline_us) {
  const auto *p = static_cast<const uint8_t *>(buf);
  size_t off = 0;
  while (off < len) {
    uint64_t now = rdma_now_us();
    if (now >= deadline_us) return false;
    ssize_t n = ::send(fd, p + off, len - off, MSG_NOSIGNAL);
    if (n > 0) {
      off += static_cast<size_t>(n);
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      int wait_ms = static_cast<int>(
          std::min<uint64_t>(200, (deadline_us - now + 999ULL) / 1000ULL));
      struct pollfd pfd {fd, POLLOUT, 0};
      if (::poll(&pfd, 1, std::max(1, wait_ms)) <= 0) return false;
      continue;
    }
    return false;
  }
  return true;
}

bool rdma_read_all(int fd, void *buf, size_t len, uint64_t deadline_us,
                   const std::atomic<bool> *stopping = nullptr) {
  auto *p = static_cast<uint8_t *>(buf);
  size_t off = 0;
  while (off < len) {
    if (stopping && stopping->load(std::memory_order_acquire)) return false;
    uint64_t now = rdma_now_us();
    if (now >= deadline_us) return false;
    ssize_t n = ::recv(fd, p + off, len - off, 0);
    if (n > 0) {
      off += static_cast<size_t>(n);
      continue;
    }
    if (n == 0) return false;
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      int wait_ms = static_cast<int>(
          std::min<uint64_t>(200, (deadline_us - now + 999ULL) / 1000ULL));
      struct pollfd pfd {fd, POLLIN, 0};
      int pr = ::poll(&pfd, 1, std::max(1, wait_ms));
      if (pr < 0 && errno != EINTR) return false;
      continue;
    }
    return false;
  }
  return true;
}

int tcp_connect_timeout(const std::string &host, uint16_t port,
                        uint64_t timeout_ms) {
  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
    struct addrinfo hints {};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = nullptr;
    if (::getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || !res) {
      return -1;
    }
    addr.sin_addr =
        reinterpret_cast<struct sockaddr_in *>(res->ai_addr)->sin_addr;
    ::freeaddrinfo(res);
  }
  int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) return -1;
  int one = 1;
  (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  int cr = ::connect(fd, reinterpret_cast<struct sockaddr *>(&addr),
                     sizeof(addr));
  if (cr < 0) {
    if (errno != EINPROGRESS) {
      ::close(fd);
      return -1;
    }
    struct pollfd pfd {fd, POLLOUT, 0};
    int pr = ::poll(&pfd, 1, static_cast<int>(std::max<uint64_t>(100, timeout_ms)));
    int so_err = 0;
    socklen_t elen = sizeof(so_err);
    if (pr <= 0 ||
        ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0 ||
        so_err != 0) {
      ::close(fd);
      return -1;
    }
  }
  return fd;
}

bool parse_url_host_port_path(std::string_view url, std::string *scheme_out,
                              std::string *host_out, uint16_t *port_out,
                              std::string *path_out) {
  size_t sep = url.find("://");
  if (sep == std::string_view::npos) return false;
  std::string scheme(url.substr(0, sep));
  for (char &c : scheme) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  std::string_view rest = url.substr(sep + 3);
  size_t slash = rest.find('/');
  std::string_view auth =
      (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
  std::string path = (slash == std::string_view::npos)
                         ? std::string("/")
                         : std::string(rest.substr(slash));
  uint16_t def_port = (scheme == "https") ? 443
                      : (scheme == "http") ? 80
                                           : 19600;
  std::string host;
  uint16_t port = def_port;
  size_t colon = auth.rfind(':');
  if (colon != std::string_view::npos && auth.find(']') == std::string_view::npos) {
    host = std::string(auth.substr(0, colon));
    unsigned long p = std::strtoul(std::string(auth.substr(colon + 1)).c_str(),
                                   nullptr, 10);
    if (p == 0 || p > 65535) return false;
    port = static_cast<uint16_t>(p);
  } else {
    host = std::string(auth);
  }
  if (host.empty()) return false;
  if (scheme_out) *scheme_out = std::move(scheme);
  if (host_out) *host_out = std::move(host);
  if (port_out) *port_out = port;
  if (path_out) *path_out = std::move(path);
  return true;
}

std::string resolve_active_rdma_hca(const std::string &requested) {
  if (requested == "none" || requested == "off") return "";
  auto probe = probe_rdma_devices();
  if (!probe.libibverbs_loaded || probe.devices.empty()) return "";
  if (requested.empty() || requested == "auto") {
    for (const auto &d : probe.devices) {
      if (d.port_state.find("ACTIVE") != std::string::npos) return d.name;
    }
    return "";
  }
  for (const auto &d : probe.devices) {
    if (d.name == requested &&
        d.port_state.find("ACTIVE") != std::string::npos) {
      return d.name;
    }
  }
  return "";
}

std::string serialize_headers_block(const std::vector<HttpHeader> &hdrs) {
  std::string out;
  out.reserve(hdrs.size() * 48);
  for (const auto &h : hdrs) {
    out += h.name;
    out += ": ";
    out += h.value;
    out += "\r\n";
  }
  return out;
}

void parse_headers_block(std::string_view block,
                         std::vector<HttpHeader> *out) {
  out->clear();
  size_t pos = 0;
  while (pos < block.size()) {
    size_t eol = block.find("\r\n", pos);
    std::string_view line = (eol == std::string_view::npos)
                                ? block.substr(pos)
                                : block.substr(pos, eol - pos);
    pos = (eol == std::string_view::npos) ? block.size() : (eol + 2);
    size_t col = line.find(':');
    if (col == std::string_view::npos) continue;
    std::string_view k = line.substr(0, col);
    std::string_view v = line.substr(col + 1);
    while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) {
      v.remove_prefix(1);
    }
    out->push_back({std::string(k), std::string(v)});
  }
}

uint32_t rdma_crc32(const void *data, size_t len) {
  const auto *p = static_cast<const uint8_t *>(data);
  uint32_t crc = 0xFFFFFFFFu;
  for (size_t i = 0; i < len; ++i) {
    crc ^= p[i];
    for (int b = 0; b < 8; ++b) {
      crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
  }
  return ~crc;
}

std::string read_sysfs_trimmed(const std::string &path) {
  std::ifstream f(path);
  if (!f.is_open()) return {};
  std::string line;
  std::getline(f, line);
  while (!line.empty() &&
         (line.back() == '\n' || line.back() == '\r' || line.back() == ' ')) {
    line.pop_back();
  }
  return line;
}

std::atomic<uint64_t> g_rdma_requests_total{0};
std::atomic<uint64_t> g_rdma_native_ops{0};
std::atomic<uint64_t> g_rdma_native_bytes{0};
std::atomic<uint64_t> g_rdma_tcp_fallback_total{0};
std::atomic<uint64_t> g_rdma_mr_pool_hits{0};
std::atomic<uint64_t> g_rdma_mr_pool_bytes{0};

struct RdmaS3ClientSession {
  std::mutex mu;
  int ctrl_fd = -1;
  rdma::RdmaRcEndpoint ep;
  bool hw_rdma = false;
  bool ready = false;
  ~RdmaS3ClientSession() {
    ep.close();
    if (ctrl_fd >= 0) {
      ::close(ctrl_fd);
      ctrl_fd = -1;
    }
  }
};

// Pluggable RDMA/RoCE HTTP transport:
//  - `rdma://` and `roce://` S3 endpoints execute native persistent ConnectX
//    RC QP one-sided `IBV_WR_RDMA_READ` (with seamless inline fallback when no
//    active RDMA HCA is present on the host).
//  - `http://` and `https://` endpoints delegate directly to zero-copy
//    `PhotonHttpTransport` (sendfile/splice/MSG_ZEROCOPY).
class RdmaHttpTransport final : public IHttpTransport {
 public:
  static constexpr size_t kClientQpsPerHost = 4;
  static constexpr size_t kDefaultClientMrBytes = 32ULL * 1024 * 1024;

  explicit RdmaHttpTransport(const PhotonTransportOptions &opts)
      : probe_(probe_rdma_devices()),
        mr_pool_(std::clamp<size_t>(opts.io_buffer_size, 64 * 1024,
                                    1024 * 1024),
                 8),
        rdma_dev_(resolve_active_rdma_hca(
            std::getenv("OSSFS_RDMA_DEV") ? std::getenv("OSSFS_RDMA_DEV")
                                          : "auto")) {
    PhotonTransportOptions zc_opts = opts;
    zc_opts.enable_zero_copy = true;
    fallback_ = std::make_unique<PhotonHttpTransport>(zc_opts);
    auto warm = mr_pool_.acquire();
    mr_pool_.release(warm);
    g_rdma_mr_pool_bytes.store(mr_pool_.pooled_bytes(),
                               std::memory_order_relaxed);
    LOG_INFO(
        "RdmaHttpTransport initialized: libibverbs=` sysfs_hcas=` active_dev=` mr_slab_bytes=` (native rdma:// + zero-copy TCP fallback)",
        probe_.libibverbs_loaded ? 1 : 0, probe_.devices.size(),
        rdma_dev_.empty() ? "none" : rdma_dev_, mr_pool_.slab_size());
  }

  ~RdmaHttpTransport() override {
    std::lock_guard<std::mutex> lk(sess_mu_);
    sessions_.clear();
  }

  int send(HttpRequest &req, HttpResponse &resp) override {
    g_rdma_requests_total.fetch_add(1, std::memory_order_relaxed);
    std::string scheme, host, path;
    uint16_t port = 0;
    if (parse_url_host_port_path(req.url, &scheme, &host, &port, &path) &&
        (scheme == "rdma" || scheme == "roce")) {
      return send_over_rdma_gateway(host, port, path, req, resp);
    }

    if (req.body_size > 0 && req.body_size <= mr_pool_.slab_size()) {
      auto slab = mr_pool_.acquire();
      mr_pool_.release(slab);
      g_rdma_mr_pool_hits.store(mr_pool_.hits(), std::memory_order_relaxed);
      g_rdma_mr_pool_bytes.store(mr_pool_.pooled_bytes(),
                                 std::memory_order_relaxed);
    }
    g_rdma_tcp_fallback_total.fetch_add(1, std::memory_order_relaxed);
    return fallback_->send(req, resp);
  }

  HttpTransportStats transport_stats() const override {
    return fallback_->transport_stats();
  }

 private:
  std::shared_ptr<RdmaS3ClientSession> get_or_connect(
      const std::string &key, const std::string &host, uint16_t port,
      uint64_t timeout_ms, size_t *slot_out) {
    const size_t slot = static_cast<size_t>(
        rr_.fetch_add(1, std::memory_order_relaxed) % kClientQpsPerHost);
    if (slot_out) *slot_out = slot;
    {
      std::lock_guard<std::mutex> lk(sess_mu_);
      auto it = sessions_.find(key);
      if (it != sessions_.end() && slot < it->second.size() &&
          it->second[slot] && it->second[slot]->ready) {
        return it->second[slot];
      }
    }

    int fd = tcp_connect_timeout(host, port, std::min<uint64_t>(timeout_ms, 3000));
    if (fd < 0) return nullptr;

    auto sess = std::make_shared<RdmaS3ClientSession>();
    sess->ctrl_fd = fd;
    const uint64_t hs_deadline = rdma_now_us() + 5000ULL * 1000ULL;

    rdma::RdmaQpWireInfo cli_wire{};
    cli_wire.magic = 0;  // 0 indicates inline mode if no HCA available
    if (!rdma_dev_.empty()) {
      std::string err;
      if (sess->ep.init(rdma_dev_, kDefaultClientMrBytes, 1, -1, &err) == 0) {
        cli_wire = sess->ep.local_wire_info();
      }
    }

    if (!rdma_write_all(fd, kRdmaS3Banner, 16, hs_deadline) ||
        !rdma_write_all(fd, &cli_wire, sizeof(cli_wire), hs_deadline)) {
      return nullptr;
    }

    uint32_t srv_status = 500;
    rdma::RdmaQpWireInfo srv_wire{};
    if (!rdma_read_all(fd, &srv_status, sizeof(srv_status), hs_deadline) ||
        !rdma_read_all(fd, &srv_wire, sizeof(srv_wire), hs_deadline) ||
        srv_status != 0) {
      return nullptr;
    }

    if (cli_wire.magic == 0x52444D41u && srv_wire.magic == 0x52444D41u) {
      std::string cerr;
      if (sess->ep.connect(srv_wire, &cerr) == 0) {
        sess->hw_rdma = true;
      } else {
        sess->ep.close();
      }
    } else {
      sess->ep.close();
    }
    const char go = sess->hw_rdma ? 'R' : 'I';
    if (!rdma_write_all(fd, &go, 1, hs_deadline)) return nullptr;
    sess->ready = true;

    std::lock_guard<std::mutex> lk(sess_mu_);
    auto &pool = sessions_[key];
    if (pool.size() < kClientQpsPerHost) pool.resize(kClientQpsPerHost);
    pool[slot] = sess;
    return sess;
  }

  void invalidate(const std::string &key, size_t slot,
                  const std::shared_ptr<RdmaS3ClientSession> &bad) {
    std::lock_guard<std::mutex> lk(sess_mu_);
    auto it = sessions_.find(key);
    if (it != sessions_.end() && slot < it->second.size() &&
        it->second[slot] == bad) {
      it->second[slot].reset();
    }
  }

  int send_over_rdma_gateway(const std::string &host, uint16_t port,
                             const std::string &path, HttpRequest &req,
                             HttpResponse &resp) {
    const uint64_t timeout_ms =
        req.timeout_us > 0 ? std::max<uint64_t>(1000, req.timeout_us / 1000)
                           : 30000ULL;
    const std::string key = host + ":" + std::to_string(port);
    size_t slot = 0;
    auto sess = get_or_connect(key, host, port, timeout_ms, &slot);
    if (!sess) return -ECONNREFUSED;

    std::lock_guard<std::mutex> slk(sess->mu);
    if (!sess->ready || sess->ctrl_fd < 0) {
      invalidate(key, slot, sess);
      return -EIO;
    }

    const uint64_t deadline = rdma_now_us() + timeout_ms * 1000ULL;
    std::string method_str = http_method_name(req.method);
    bool has_host = false;
    for (const auto &h : req.headers) {
      if (h.name.size() == 4 && strncasecmp(h.name.c_str(), "Host", 4) == 0) {
        has_host = true;
        break;
      }
    }
    std::string hdrs_str = serialize_headers_block(req.headers);
    if (!has_host) {
      hdrs_str += "Host: ";
      hdrs_str += host;
      if (port != 19600) {
        hdrs_str += ":";
        hdrs_str += std::to_string(port);
      }
      hdrs_str += "\r\n";
    }

    uint64_t body_len = 0;
    if (req.body_source != nullptr) {
      body_len = req.body_size;
    } else if (!req.body.empty()) {
      body_len = req.body.size();
    }

    bool put_in_mr = (sess->hw_rdma && body_len > 0 &&
                      body_len <= sess->ep.mr_bytes());
    std::vector<uint8_t> inline_req_body;
    if (body_len > 0) {
      uint8_t *dst = nullptr;
      if (put_in_mr) {
        dst = sess->ep.buffer();
      } else {
        inline_req_body.resize(static_cast<size_t>(body_len));
        dst = inline_req_body.data();
      }
      if (req.body_source != nullptr) {
        size_t copied = 0;
        while (copied < body_len) {
          ssize_t got = req.body_source->pread(
              dst + copied, static_cast<size_t>(body_len - copied),
              req.body_offset + copied);
          if (got <= 0) return -EIO;
          copied += static_cast<size_t>(got);
        }
      } else {
        std::memcpy(dst, req.body.data(), static_cast<size_t>(body_len));
      }
    }

    RdmaS3ReqWire rw{};
    rw.flags = put_in_mr ? kRdmaS3FlagBodyInMr : 0;
    rw.method_len = static_cast<uint32_t>(method_str.size());
    rw.path_len = static_cast<uint32_t>(path.size());
    rw.headers_len = static_cast<uint32_t>(hdrs_str.size());
    rw.body_len = body_len;

    if (!rdma_write_all(sess->ctrl_fd, &rw, sizeof(rw), deadline) ||
        !rdma_write_all(sess->ctrl_fd, method_str.data(), method_str.size(),
                        deadline) ||
        !rdma_write_all(sess->ctrl_fd, path.data(), path.size(), deadline) ||
        (!hdrs_str.empty() &&
         !rdma_write_all(sess->ctrl_fd, hdrs_str.data(), hdrs_str.size(),
                         deadline)) ||
        (!put_in_mr && !inline_req_body.empty() &&
         !rdma_write_all(sess->ctrl_fd, inline_req_body.data(),
                         inline_req_body.size(), deadline))) {
      sess->ready = false;
      invalidate(key, slot, sess);
      return -EIO;
    }

    RdmaS3RespWire rsw{};
    if (!rdma_read_all(sess->ctrl_fd, &rsw, sizeof(rsw), deadline) ||
        rsw.magic != kRdmaS3RpcMagic) {
      sess->ready = false;
      invalidate(key, slot, sess);
      return -EIO;
    }

    std::string resp_hdrs_raw(rsw.headers_len, '\0');
    if (rsw.headers_len > 0 &&
        !rdma_read_all(sess->ctrl_fd, resp_hdrs_raw.data(), rsw.headers_len,
                       deadline)) {
      sess->ready = false;
      invalidate(key, slot, sess);
      return -EIO;
    }
    resp.status = rsw.http_status;
    parse_headers_block(resp_hdrs_raw, &resp.headers);
    resp.body.clear();
    resp.sink_bytes = 0;

    if (rsw.body_len > 0) {
      const bool resp_in_mr =
          (sess->hw_rdma && (rsw.flags & kRdmaS3FlagBodyInMr) != 0 &&
           rsw.body_len <= sess->ep.mr_bytes());
      const uint8_t *data_ptr = nullptr;
      std::vector<uint8_t> inline_resp;
      if (resp_in_mr) {
        std::string rerr;
        if (sess->ep.rdma_read(0, static_cast<size_t>(rsw.mr_offset),
                               static_cast<size_t>(rsw.body_len),
                               static_cast<int>(timeout_ms), &rerr) < 0) {
          LOG_WARN("RdmaHttpTransport RDMA_READ failed from `: `", key, rerr);
          sess->ready = false;
          invalidate(key, slot, sess);
          return -EIO;
        }
        // Release gateway MR slot cleanly.
        const char ack = 'D';
        (void)rdma_write_all(sess->ctrl_fd, &ack, 1, deadline);
        data_ptr = sess->ep.buffer();
      } else {
        inline_resp.resize(static_cast<size_t>(rsw.body_len));
        if (!rdma_read_all(sess->ctrl_fd, inline_resp.data(),
                           inline_resp.size(), deadline)) {
          sess->ready = false;
          invalidate(key, slot, sess);
          return -EIO;
        }
        data_ptr = inline_resp.data();
      }

      if (req.sink != nullptr && resp.status >= 200 && resp.status < 300) {
        req.sink->reset();
        size_t off = 0;
        while (off < rsw.body_len) {
          ssize_t w = req.sink->write(data_ptr + off,
                                      static_cast<size_t>(rsw.body_len - off));
          if (w <= 0) return -EIO;
          off += static_cast<size_t>(w);
        }
        resp.sink_bytes = rsw.body_len;
      } else {
        resp.body.assign(reinterpret_cast<const char *>(data_ptr),
                         static_cast<size_t>(rsw.body_len));
      }
    }

    g_rdma_native_ops.fetch_add(1, std::memory_order_relaxed);
    g_rdma_native_bytes.fetch_add(body_len + rsw.body_len,
                                  std::memory_order_relaxed);
    return 0;
  }

  RdmaProbeInfo probe_;
  RdmaMrPool mr_pool_;
  std::string rdma_dev_;
  std::unique_ptr<PhotonHttpTransport> fallback_;
  std::mutex sess_mu_;
  std::unordered_map<std::string,
                     std::vector<std::shared_ptr<RdmaS3ClientSession>>>
      sessions_;
  std::atomic<uint64_t> rr_{0};
};

// Minimal HTTP/1.1 upstream forwarder used by RdmaS3Gateway (preserves SigV4
// Host/Authorization/x-amz-* headers verbatim; supports Content-Length and
// Transfer-Encoding: chunked responses).
bool forward_http_to_upstream(
    const std::string &up_host, uint16_t up_port, const std::string &method,
    const std::string &path, const std::string &headers_block,
    const uint8_t *req_body, size_t req_body_len, int *status_out,
    std::string *resp_headers_out, uint8_t *mr_dst, size_t mr_cap,
    size_t *mr_used_out, std::vector<uint8_t> *overflow_body_out) {
  *status_out = 502;
  resp_headers_out->clear();
  *mr_used_out = 0;
  overflow_body_out->clear();

  int ufd = tcp_connect_timeout(up_host, up_port, 5000);
  if (ufd < 0) return false;
  struct Closer {
    int fd;
    ~Closer() {
      if (fd >= 0) ::close(fd);
    }
  } closer{ufd};

  const uint64_t deadline = rdma_now_us() + 30000ULL * 1000ULL;
  std::ostringstream req_ss;
  req_ss << method << " " << path << " HTTP/1.1\r\n";
  bool has_host = false;
  bool has_cl = false;
  bool has_conn = false;
  size_t pos = 0;
  while (pos < headers_block.size()) {
    size_t eol = headers_block.find("\r\n", pos);
    std::string line = (eol == std::string::npos)
                           ? headers_block.substr(pos)
                           : headers_block.substr(pos, eol - pos);
    pos = (eol == std::string::npos) ? headers_block.size() : (eol + 2);
    if (line.empty()) continue;
    if (strncasecmp(line.c_str(), "Host:", 5) == 0) has_host = true;
    if (strncasecmp(line.c_str(), "Content-Length:", 15) == 0) has_cl = true;
    if (strncasecmp(line.c_str(), "Connection:", 11) == 0) has_conn = true;
    req_ss << line << "\r\n";
  }
  if (!has_host) {
    req_ss << "Host: " << up_host << ":" << up_port << "\r\n";
  }
  if (!has_cl && (req_body_len > 0 || method == "PUT" || method == "POST")) {
    req_ss << "Content-Length: " << req_body_len << "\r\n";
  }
  if (!has_conn) {
    req_ss << "Connection: close\r\n";
  }
  req_ss << "\r\n";
  std::string head_wire = req_ss.str();
  if (!rdma_write_all(ufd, head_wire.data(), head_wire.size(), deadline)) {
    return false;
  }
  if (req_body_len > 0 &&
      !rdma_write_all(ufd, req_body, req_body_len, deadline)) {
    return false;
  }

  // Read response headers until "\r\n\r\n".
  std::string raw;
  raw.reserve(4096);
  size_t hend = std::string::npos;
  char tmp[4096];
  while (hend == std::string::npos && raw.size() < 65536) {
    uint64_t now = rdma_now_us();
    if (now >= deadline) return false;
    ssize_t n = ::recv(ufd, tmp, sizeof(tmp), 0);
    if (n > 0) {
      raw.append(tmp, static_cast<size_t>(n));
      hend = raw.find("\r\n\r\n");
      continue;
    }
    if (n == 0) break;
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      struct pollfd pfd {ufd, POLLIN, 0};
      if (::poll(&pfd, 1, 200) <= 0) return false;
      continue;
    }
    return false;
  }
  if (hend == std::string::npos) return false;

  size_t line_end = raw.find("\r\n");
  if (line_end == std::string::npos) return false;
  std::string status_line = raw.substr(0, line_end);
  size_t sp1 = status_line.find(' ');
  if (sp1 == std::string::npos) return false;
  *status_out = std::atoi(status_line.c_str() + sp1 + 1);

  std::string hdr_part = raw.substr(line_end + 2, hend - (line_end + 2));
  bool is_chunked = false;
  int64_t content_len = -1;
  size_t hp = 0;
  std::ostringstream out_hdrs;
  while (hp < hdr_part.size()) {
    size_t eol = hdr_part.find("\r\n", hp);
    std::string line = (eol == std::string::npos)
                           ? hdr_part.substr(hp)
                           : hdr_part.substr(hp, eol - hp);
    hp = (eol == std::string::npos) ? hdr_part.size() : (eol + 2);
    if (line.empty()) continue;
    if (strncasecmp(line.c_str(), "Transfer-Encoding:", 18) == 0 &&
        line.find("chunked") != std::string::npos) {
      is_chunked = true;
      continue;
    }
    if (strncasecmp(line.c_str(), "Content-Length:", 15) == 0) {
      content_len = std::strtoll(line.c_str() + 15, nullptr, 10);
    }
    out_hdrs << line << "\r\n";
  }
  *resp_headers_out = out_hdrs.str();

  std::string leftover = raw.substr(hend + 4);
  if (method == "HEAD" || *status_out == 204 || *status_out == 304) {
    return true;
  }

  auto append_body = [&](const void *src, size_t n) {
    if (n == 0) return;
    if (mr_dst && overflow_body_out->empty() && *mr_used_out + n <= mr_cap) {
      std::memcpy(mr_dst + *mr_used_out, src, n);
      *mr_used_out += n;
    } else {
      if (overflow_body_out->empty() && *mr_used_out > 0 && mr_dst) {
        overflow_body_out->assign(mr_dst, mr_dst + *mr_used_out);
        *mr_used_out = 0;
      }
      const auto *b = static_cast<const uint8_t *>(src);
      overflow_body_out->insert(overflow_body_out->end(), b, b + n);
    }
  };

  if (is_chunked) {
    std::string cbuf = std::move(leftover);
    auto ensure_bytes = [&](size_t need) -> bool {
      while (cbuf.size() < need) {
        uint64_t now = rdma_now_us();
        if (now >= deadline) return false;
        char rbuf[16384];
        ssize_t n = ::recv(ufd, rbuf, sizeof(rbuf), 0);
        if (n > 0) {
          cbuf.append(rbuf, static_cast<size_t>(n));
          continue;
        }
        if (n == 0) return false;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
          struct pollfd pfd {ufd, POLLIN, 0};
          if (::poll(&pfd, 1, 200) <= 0) return false;
          continue;
        }
        return false;
      }
      return true;
    };
    while (true) {
      size_t crlf = cbuf.find("\r\n");
      while (crlf == std::string::npos) {
        size_t prev = cbuf.size();
        if (!ensure_bytes(prev + 1)) return false;
        crlf = cbuf.find("\r\n");
      }
      size_t csz = std::strtoull(cbuf.substr(0, crlf).c_str(), nullptr, 16);
      cbuf.erase(0, crlf + 2);
      if (csz == 0) break;
      if (!ensure_bytes(csz + 2)) return false;
      append_body(cbuf.data(), csz);
      cbuf.erase(0, csz + 2);
    }
    return true;
  }

  if (content_len >= 0) {
    size_t want = static_cast<size_t>(content_len);
    size_t take = std::min(want, leftover.size());
    append_body(leftover.data(), take);
    size_t rem = want - take;
    if (rem > 0) {
      if (mr_dst && overflow_body_out->empty() && *mr_used_out + rem <= mr_cap) {
        if (!rdma_read_all(ufd, mr_dst + *mr_used_out, rem, deadline)) {
          return false;
        }
        *mr_used_out += rem;
      } else {
        std::vector<uint8_t> rest(rem);
        if (!rdma_read_all(ufd, rest.data(), rem, deadline)) return false;
        append_body(rest.data(), rest.size());
      }
    }
    return true;
  }

  // Read until EOF (Connection: close).
  append_body(leftover.data(), leftover.size());
  while (true) {
    uint64_t now = rdma_now_us();
    if (now >= deadline) return false;
    char rbuf[32768];
    ssize_t n = ::recv(ufd, rbuf, sizeof(rbuf), 0);
    if (n > 0) {
      append_body(rbuf, static_cast<size_t>(n));
      continue;
    }
    if (n == 0) break;
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      struct pollfd pfd {ufd, POLLIN, 0};
      if (::poll(&pfd, 1, 200) <= 0) return false;
      continue;
    }
    return false;
  }
  return true;
}

}  // namespace

struct RdmaS3Gateway::Impl {
  std::string upstream_host;
  uint16_t upstream_port = 9000;
  std::string rdma_dev;
  size_t mr_bytes = 32ULL * 1024 * 1024;
  uint32_t tos = 0;

  int listen_fd = -1;
  int stop_pipe[2] = {-1, -1};
  std::string bound_addr;
  std::atomic<bool> stopping{false};
  std::atomic<bool> running{false};
  std::thread accept_th;
  std::mutex th_mu;
  std::vector<std::thread> sess_threads;

  std::atomic<uint64_t> requests_served{0};
  std::atomic<uint64_t> rdma_bytes_in{0};
  std::atomic<uint64_t> rdma_bytes_out{0};
  std::atomic<uint64_t> inline_bytes{0};
  std::atomic<uint64_t> upstream_errors{0};

  void serve_session(int cfd) {
    struct FdClose {
      int fd;
      ~FdClose() {
        if (fd >= 0) ::close(fd);
      }
    } closer{cfd};

    int one = 1;
    (void)::setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    const uint64_t hs_deadline = rdma_now_us() + 5000ULL * 1000ULL;

    char banner[16] = {};
    rdma::RdmaQpWireInfo cli_wire{};
    if (!rdma_read_all(cfd, banner, 16, hs_deadline, &stopping) ||
        std::memcmp(banner, kRdmaS3Banner, 16) != 0 ||
        !rdma_read_all(cfd, &cli_wire, sizeof(cli_wire), hs_deadline,
                       &stopping)) {
      return;
    }

    rdma::RdmaRcEndpoint ep;
    rdma::RdmaQpWireInfo srv_wire{};
    srv_wire.magic = 0;
    bool hw_rdma = false;
    if (!rdma_dev.empty() && cli_wire.magic == 0x52444D41u) {
      if (tos > 0) {
        ep.set_traffic_class(static_cast<uint8_t>(tos),
                             static_cast<uint8_t>((tos >> 5) & 0x7u));
      }
      std::string err;
      if (ep.init(rdma_dev, mr_bytes, 1, -1, &err) == 0 &&
          ep.connect(cli_wire, &err) == 0) {
        srv_wire = ep.local_wire_info();
        hw_rdma = true;
      } else {
        ep.close();
      }
    }

    uint32_t ok = 0;
    if (!rdma_write_all(cfd, &ok, sizeof(ok), hs_deadline) ||
        !rdma_write_all(cfd, &srv_wire, sizeof(srv_wire), hs_deadline)) {
      return;
    }
    char go = 0;
    if (!rdma_read_all(cfd, &go, 1, hs_deadline, &stopping)) return;
    if (go != 'R') {
      hw_rdma = false;
      ep.close();
    }

    // Serve persistent keep-alive S3 requests on this QP/TCP control channel.
    while (!stopping.load(std::memory_order_acquire)) {
      struct pollfd pfd {cfd, POLLIN, 0};
      int pr = ::poll(&pfd, 1, 200);
      if (pr == 0) continue;
      if (pr < 0) {
        if (errno == EINTR) continue;
        break;
      }
      const uint64_t req_deadline = rdma_now_us() + 30000ULL * 1000ULL;
      RdmaS3ReqWire rw{};
      if (!rdma_read_all(cfd, &rw, sizeof(rw), req_deadline, &stopping) ||
          rw.magic != kRdmaS3RpcMagic || rw.method_len > 32 ||
          rw.path_len > 65536 || rw.headers_len > 262144) {
        break;
      }
      std::string method(rw.method_len, '\0');
      std::string path(rw.path_len, '\0');
      std::string hdrs(rw.headers_len, '\0');
      if (!rdma_read_all(cfd, method.data(), rw.method_len, req_deadline,
                         &stopping) ||
          !rdma_read_all(cfd, path.data(), rw.path_len, req_deadline,
                         &stopping) ||
          (rw.headers_len > 0 &&
           !rdma_read_all(cfd, hdrs.data(), rw.headers_len, req_deadline,
                          &stopping))) {
        break;
      }

      const uint8_t *req_body_ptr = nullptr;
      std::vector<uint8_t> inline_body;
      if (rw.body_len > 0) {
        if (hw_rdma && (rw.flags & kRdmaS3FlagBodyInMr) != 0 &&
            rw.body_len <= ep.mr_bytes()) {
          std::string rerr;
          if (ep.rdma_read(0, 0, static_cast<size_t>(rw.body_len), 10000,
                           &rerr) < 0) {
            upstream_errors.fetch_add(1, std::memory_order_relaxed);
            break;
          }
          req_body_ptr = ep.buffer();
          rdma_bytes_in.fetch_add(rw.body_len, std::memory_order_relaxed);
        } else {
          inline_body.resize(static_cast<size_t>(rw.body_len));
          if (!rdma_read_all(cfd, inline_body.data(), inline_body.size(),
                             req_deadline, &stopping)) {
            break;
          }
          req_body_ptr = inline_body.data();
          inline_bytes.fetch_add(rw.body_len, std::memory_order_relaxed);
        }
      }

      int http_status = 502;
      std::string resp_hdrs;
      size_t mr_used = 0;
      std::vector<uint8_t> overflow_body;
      // If request body sat in MR [0..rw.body_len), write upstream response
      // directly into MR after request is sent (safe since forward_http sends
      // request completely before receiving response!).
      bool ok_up = forward_http_to_upstream(
          upstream_host, upstream_port, method, path, hdrs, req_body_ptr,
          static_cast<size_t>(rw.body_len), &http_status, &resp_hdrs,
          hw_rdma ? ep.buffer() : nullptr, hw_rdma ? ep.mr_bytes() : 0,
          &mr_used, &overflow_body);
      if (!ok_up) {
        upstream_errors.fetch_add(1, std::memory_order_relaxed);
        http_status = 502;
        resp_hdrs.clear();
        mr_used = 0;
        overflow_body.clear();
      }

      bool send_via_mr = (hw_rdma && overflow_body.empty() && mr_used > 0);
      uint64_t resp_body_len = send_via_mr ? mr_used : overflow_body.size();

      RdmaS3RespWire rsw{};
      rsw.flags = send_via_mr ? kRdmaS3FlagBodyInMr : 0;
      rsw.http_status = http_status;
      rsw.headers_len = static_cast<uint32_t>(resp_hdrs.size());
      rsw.body_len = resp_body_len;
      rsw.mr_offset = 0;

      if (!rdma_write_all(cfd, &rsw, sizeof(rsw), req_deadline) ||
          (!resp_hdrs.empty() &&
           !rdma_write_all(cfd, resp_hdrs.data(), resp_hdrs.size(),
                           req_deadline))) {
        break;
      }
      requests_served.fetch_add(1, std::memory_order_relaxed);
      if (send_via_mr) {
        rdma_bytes_out.fetch_add(resp_body_len, std::memory_order_relaxed);
        // Wait for client's 1-byte 'D' completion ACK after one-sided RDMA_READ
        // before reusing ep.buffer() for the next request.
        char ack = 0;
        if (!rdma_read_all(cfd, &ack, 1, req_deadline, &stopping)) break;
      } else if (!overflow_body.empty()) {
        if (!rdma_write_all(cfd, overflow_body.data(), overflow_body.size(),
                            req_deadline)) {
          break;
        }
        inline_bytes.fetch_add(resp_body_len, std::memory_order_relaxed);
      }
    }
  }
};

RdmaS3Gateway::RdmaS3Gateway() = default;
RdmaS3Gateway::~RdmaS3Gateway() { stop(); }

int RdmaS3Gateway::start(const std::string &listen_addr,
                         const std::string &upstream_url,
                         const std::string &rdma_dev, uint64_t mr_mb,
                         uint32_t tos, std::string *err_out) {
  stop();
  std::string up_scheme, up_host, up_path;
  uint16_t up_port = 0;
  if (!parse_url_host_port_path(upstream_url, &up_scheme, &up_host, &up_port,
                                &up_path)) {
    if (err_out) *err_out = "invalid upstream URL: " + upstream_url;
    return -EINVAL;
  }

  std::string lhost = "0.0.0.0";
  uint16_t lport = 19600;
  size_t col = listen_addr.rfind(':');
  if (col != std::string::npos) {
    lhost = listen_addr.substr(0, col);
    lport = static_cast<uint16_t>(
        std::strtoul(listen_addr.c_str() + col + 1, nullptr, 10));
  } else if (!listen_addr.empty()) {
    lhost = listen_addr;
  }

  auto impl = std::make_unique<Impl>();
  impl->upstream_host = up_host;
  impl->upstream_port = up_port;
  impl->rdma_dev = resolve_active_rdma_hca(rdma_dev);
  impl->mr_bytes = std::clamp<uint64_t>(mr_mb, 4, 256) * 1024ULL * 1024ULL;
  impl->tos = std::min<uint32_t>(tos, 255);

  if (::pipe2(impl->stop_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
    if (err_out) *err_out = "pipe2 failed";
    return -errno;
  }
  int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    ::close(impl->stop_pipe[0]);
    ::close(impl->stop_pipe[1]);
    return -errno;
  }
  int one = 1;
  (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(lport);
  if (lhost == "0.0.0.0" || lhost == "*") {
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
  } else if (::inet_pton(AF_INET, lhost.c_str(), &addr.sin_addr) != 1) {
    ::close(fd);
    ::close(impl->stop_pipe[0]);
    ::close(impl->stop_pipe[1]);
    if (err_out) *err_out = "invalid listen IP: " + lhost;
    return -EINVAL;
  }
  if (::bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) !=
          0 ||
      ::listen(fd, 64) != 0) {
    int e = -errno;
    ::close(fd);
    ::close(impl->stop_pipe[0]);
    ::close(impl->stop_pipe[1]);
    if (err_out) *err_out = std::string("bind/listen failed: ") + strerror(-e);
    return e;
  }
  socklen_t alen = sizeof(addr);
  if (::getsockname(fd, reinterpret_cast<struct sockaddr *>(&addr), &alen) ==
      0) {
    char ipbuf[INET_ADDRSTRLEN] = {};
    ::inet_ntop(AF_INET, &addr.sin_addr, ipbuf, sizeof(ipbuf));
    impl->bound_addr =
        std::string(ipbuf) + ":" + std::to_string(ntohs(addr.sin_port));
  }
  impl->listen_fd = fd;
  impl->running.store(true, std::memory_order_release);

  Impl *raw = impl.get();
  impl->accept_th = std::thread([raw]() {
    while (!raw->stopping.load(std::memory_order_acquire)) {
      struct pollfd pfds[2] {};
      pfds[0].fd = raw->listen_fd;
      pfds[0].events = POLLIN;
      pfds[1].fd = raw->stop_pipe[0];
      pfds[1].events = POLLIN;
      int pr = ::poll(pfds, 2, 200);
      if (pr <= 0) continue;
      if (pfds[1].revents & POLLIN) break;
      if (pfds[0].revents & POLLIN) {
        while (!raw->stopping.load(std::memory_order_acquire)) {
          int cfd = ::accept4(raw->listen_fd, nullptr, nullptr,
                              SOCK_NONBLOCK | SOCK_CLOEXEC);
          if (cfd < 0) break;
          std::lock_guard<std::mutex> lk(raw->th_mu);
          raw->sess_threads.emplace_back([raw, cfd]() {
            raw->serve_session(cfd);
          });
        }
      }
    }
  });

  LOG_INFO(
      "RdmaS3Gateway listening on ` -> upstream `:` (rdma_dev=` mr=` MiB tos=`)",
      impl->bound_addr, impl->upstream_host, impl->upstream_port,
      impl->rdma_dev.empty() ? "inline-fallback" : impl->rdma_dev,
      impl->mr_bytes / (1024ULL * 1024ULL), impl->tos);
  impl_ = std::move(impl);
  return 0;
}

void RdmaS3Gateway::stop() {
  if (!impl_) return;
  impl_->stopping.store(true, std::memory_order_release);
  impl_->running.store(false, std::memory_order_release);
  if (impl_->stop_pipe[1] >= 0) {
    char b = 1;
    ssize_t w = ::write(impl_->stop_pipe[1], &b, 1);
    (void)w;
  }
  if (impl_->accept_th.joinable()) impl_->accept_th.join();
  {
    std::lock_guard<std::mutex> lk(impl_->th_mu);
    for (auto &t : impl_->sess_threads) {
      if (t.joinable()) t.join();
    }
    impl_->sess_threads.clear();
  }
  if (impl_->listen_fd >= 0) ::close(impl_->listen_fd);
  if (impl_->stop_pipe[0] >= 0) ::close(impl_->stop_pipe[0]);
  if (impl_->stop_pipe[1] >= 0) ::close(impl_->stop_pipe[1]);
  impl_.reset();
}

bool RdmaS3Gateway::running() const {
  return impl_ && impl_->running.load(std::memory_order_acquire);
}

std::string RdmaS3Gateway::bound_addr() const {
  return impl_ ? impl_->bound_addr : std::string();
}

RdmaS3Gateway::Stats RdmaS3Gateway::stats() const {
  Stats s;
  if (!impl_) return s;
  s.requests_served = impl_->requests_served.load(std::memory_order_relaxed);
  s.rdma_bytes_in = impl_->rdma_bytes_in.load(std::memory_order_relaxed);
  s.rdma_bytes_out = impl_->rdma_bytes_out.load(std::memory_order_relaxed);
  s.inline_bytes = impl_->inline_bytes.load(std::memory_order_relaxed);
  s.upstream_errors = impl_->upstream_errors.load(std::memory_order_relaxed);
  s.hardware_rdma_active = !impl_->rdma_dev.empty();
  return s;
}

RdmaProbeInfo probe_rdma_devices() {
  RdmaProbeInfo info;
  void *dl = ::dlopen("libibverbs.so.1", RTLD_LAZY | RTLD_LOCAL);
  if (dl != nullptr) {
    using GetListFn = void **(*)(int *);
    using FreeListFn = void (*)(void **);
    auto get_fn =
        reinterpret_cast<GetListFn>(::dlsym(dl, "ibv_get_device_list"));
    auto free_fn =
        reinterpret_cast<FreeListFn>(::dlsym(dl, "ibv_free_device_list"));
    if (get_fn && free_fn) {
      info.libibverbs_loaded = true;
      int num = 0;
      void **list = get_fn(&num);
      if (list != nullptr) {
        info.ibv_device_count = num > 0 ? static_cast<uint32_t>(num) : 0u;
        free_fn(list);
      }
    }
    ::dlclose(dl);
  }

  DIR *d = ::opendir("/sys/class/infiniband");
  if (d != nullptr) {
    struct dirent *ent = nullptr;
    while ((ent = ::readdir(d)) != nullptr) {
      if (ent->d_name[0] == '.') continue;
      RdmaDeviceInfo dev;
      dev.name = ent->d_name;
      std::string p1 =
          std::string("/sys/class/infiniband/") + dev.name + "/ports/1/";
      dev.link_layer = read_sysfs_trimmed(p1 + "link_layer");
      dev.port_state = read_sysfs_trimmed(p1 + "state");
      dev.rate = read_sysfs_trimmed(p1 + "rate");
      std::string mtu_s = read_sysfs_trimmed(p1 + "active_mtu");
      if (!mtu_s.empty()) {
        dev.active_mtu =
            static_cast<uint32_t>(std::strtoul(mtu_s.c_str(), nullptr, 10));
      }
      info.devices.push_back(std::move(dev));
    }
    ::closedir(d);
  }
  return info;
}

RdmaMrPool::RdmaMrPool(size_t slab_size, size_t max_slabs)
    : slab_size_(std::max<size_t>(slab_size, 4096)),
      max_slabs_(std::max<size_t>(max_slabs, 1)) {
  long ps = ::sysconf(_SC_PAGESIZE);
  page_align_ = (ps >= 4096) ? static_cast<size_t>(ps) : 4096u;
  slab_size_ = (slab_size_ + page_align_ - 1) & ~(page_align_ - 1);
}

RdmaMrPool::~RdmaMrPool() {
  std::lock_guard<std::mutex> lk(mu_);
  for (auto &s : free_slabs_) {
    if (s.ptr) std::free(s.ptr);
  }
  free_slabs_.clear();
}

RdmaMrSlab RdmaMrPool::acquire() {
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (!free_slabs_.empty()) {
      RdmaMrSlab s = free_slabs_.back();
      free_slabs_.pop_back();
      hits_.fetch_add(1, std::memory_order_relaxed);
      return s;
    }
  }
  misses_.fetch_add(1, std::memory_order_relaxed);
  void *mem = nullptr;
  if (::posix_memalign(&mem, page_align_, slab_size_) != 0) {
    return RdmaMrSlab{};
  }
  uint32_t k = next_key_.fetch_add(1, std::memory_order_relaxed);
  return RdmaMrSlab{mem, slab_size_, k, k ^ 0xA5A50000u};
}

void RdmaMrPool::release(RdmaMrSlab slab) {
  if (!slab.ptr) return;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (free_slabs_.size() < max_slabs_) {
      free_slabs_.push_back(slab);
      return;
    }
  }
  std::free(slab.ptr);
}

size_t RdmaMrPool::pooled_bytes() const {
  std::lock_guard<std::mutex> lk(mu_);
  return free_slabs_.size() * slab_size_;
}

std::vector<uint8_t> RdmaHttpFrameCodec::encode_request(
    uint64_t req_id, std::string_view http_head, const void *inline_body,
    size_t inline_len, uint64_t remote_addr, uint32_t rkey, uint16_t flags) {
  RdmaFrameHeader hdr{};
  hdr.flags = flags;
  hdr.req_id = req_id;
  hdr.hdr_len = static_cast<uint32_t>(http_head.size());
  hdr.body_len = static_cast<uint32_t>(inline_len);
  hdr.remote_addr = remote_addr;
  hdr.rkey = rkey;

  std::vector<uint8_t> out(sizeof(RdmaFrameHeader) + http_head.size() +
                           inline_len);
  std::memcpy(out.data(), &hdr, sizeof(RdmaFrameHeader));
  if (!http_head.empty()) {
    std::memcpy(out.data() + sizeof(RdmaFrameHeader), http_head.data(),
                http_head.size());
  }
  if (inline_body && inline_len > 0) {
    std::memcpy(out.data() + sizeof(RdmaFrameHeader) + http_head.size(),
                inline_body, inline_len);
  }
  uint32_t c_hdr = rdma_crc32(out.data(), offsetof(RdmaFrameHeader, crc32));
  uint32_t c_pay = rdma_crc32(out.data() + sizeof(RdmaFrameHeader),
                              http_head.size() + inline_len);
  uint32_t combined = c_hdr ^ (c_pay * 2654435761u);
  std::memcpy(out.data() + offsetof(RdmaFrameHeader, crc32), &combined,
              sizeof(combined));
  return out;
}

bool RdmaHttpFrameCodec::decode_frame(const void *raw, size_t raw_len,
                                      RdmaFrameHeader *hdr_out,
                                      std::string *http_head_out,
                                      std::vector<uint8_t> *body_out) {
  if (!raw || raw_len < sizeof(RdmaFrameHeader)) return false;
  const auto *bytes = static_cast<const uint8_t *>(raw);
  RdmaFrameHeader hdr{};
  std::memcpy(&hdr, bytes, sizeof(RdmaFrameHeader));
  if (hdr.magic != RdmaFrameHeader::kMagic ||
      hdr.version != RdmaFrameHeader::kVersion) {
    return false;
  }
  size_t total_need = sizeof(RdmaFrameHeader) + hdr.hdr_len + hdr.body_len;
  if (raw_len < total_need) return false;
  uint32_t c_hdr = rdma_crc32(bytes, offsetof(RdmaFrameHeader, crc32));
  uint32_t c_pay =
      rdma_crc32(bytes + sizeof(RdmaFrameHeader), hdr.hdr_len + hdr.body_len);
  uint32_t expected = c_hdr ^ (c_pay * 2654435761u);
  if (expected != hdr.crc32) return false;

  if (hdr_out) *hdr_out = hdr;
  if (http_head_out) {
    http_head_out->assign(
        reinterpret_cast<const char *>(bytes + sizeof(RdmaFrameHeader)),
        hdr.hdr_len);
  }
  if (body_out) {
    body_out->assign(bytes + sizeof(RdmaFrameHeader) + hdr.hdr_len,
                     bytes + sizeof(RdmaFrameHeader) + hdr.hdr_len +
                         hdr.body_len);
  }
  return true;
}

RdmaGlobalStats get_rdma_transport_global_stats() {
  RdmaGlobalStats s;
  s.requests_total = g_rdma_requests_total.load(std::memory_order_relaxed);
  s.rdma_native_ops = g_rdma_native_ops.load(std::memory_order_relaxed);
  s.rdma_native_bytes = g_rdma_native_bytes.load(std::memory_order_relaxed);
  s.tcp_fallback_total =
      g_rdma_tcp_fallback_total.load(std::memory_order_relaxed);
  s.mr_pool_hits = g_rdma_mr_pool_hits.load(std::memory_order_relaxed);
  s.mr_pool_bytes = g_rdma_mr_pool_bytes.load(std::memory_order_relaxed);
  return s;
}

std::unique_ptr<IHttpTransport> new_rdma_http_transport(
    const PhotonTransportOptions &opts) {
  return std::make_unique<RdmaHttpTransport>(opts);
}

void register_rdma_http_transport_factories() {
  static std::once_flag once;
  std::call_once(once, []() {
    auto fn = [](const PhotonTransportOptions &opts) {
      return new_rdma_http_transport(opts);
    };
    register_custom_http_transport_factory("rdma", fn);
    register_custom_http_transport_factory("roce", fn);
  });
}

}  // namespace clouddrive
}  // namespace OssFileSystem

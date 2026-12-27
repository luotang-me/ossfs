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

#include "cd_socketio.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <vector>

#include "cd_json.h"
#include "cd_util.h"
#include "common/logger.h"

namespace OssFileSystem {
namespace clouddrive {

namespace {

constexpr const char *kWsMagicGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
constexpr size_t kMaxWsFrameBytes = 1024 * 1024;
constexpr size_t kMaxHandshakeHeaderBytes = 64 * 1024;

std::string base64_encode_bytes(const unsigned char *data, size_t len) {
  static constexpr char kTable[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  for (size_t i = 0; i < len; i += 3) {
    uint32_t v = static_cast<uint32_t>(data[i]) << 16;
    if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
    if (i + 2 < len) v |= static_cast<uint32_t>(data[i + 2]);
    out.push_back(kTable[(v >> 18) & 0x3F]);
    out.push_back(kTable[(v >> 12) & 0x3F]);
    out.push_back((i + 1 < len) ? kTable[(v >> 6) & 0x3F] : '=');
    out.push_back((i + 2 < len) ? kTable[v & 0x3F] : '=');
  }
  return out;
}

struct ParsedWsUrl {
  bool tls = false;
  std::string host;
  std::string port;
  std::string target;
  std::string host_header;
};

bool parse_ws_url(std::string_view url, ParsedWsUrl *out) {
  if (!out) return false;
  *out = {};
  size_t pos = 0;
  if (url.compare(0, 6, "wss://") == 0) {
    out->tls = true;
    pos = 6;
  } else if (url.compare(0, 5, "ws://") == 0) {
    out->tls = false;
    pos = 5;
  } else if (url.compare(0, 8, "https://") == 0) {
    out->tls = true;
    pos = 8;
  } else if (url.compare(0, 7, "http://") == 0) {
    out->tls = false;
    pos = 7;
  } else {
    return false;
  }

  size_t path_pos = url.find_first_of("/?", pos);
  std::string_view authority =
      (path_pos == std::string_view::npos) ? url.substr(pos)
                                           : url.substr(pos, path_pos - pos);
  if (authority.empty()) return false;

  if (authority.front() == '[') {
    size_t rb = authority.find(']');
    if (rb == std::string_view::npos) return false;
    out->host.assign(authority.substr(1, rb - 1));
    if (rb + 1 < authority.size() && authority[rb + 1] == ':') {
      out->port.assign(authority.substr(rb + 2));
    }
  } else {
    size_t colon = authority.rfind(':');
    if (colon != std::string_view::npos) {
      out->host.assign(authority.substr(0, colon));
      out->port.assign(authority.substr(colon + 1));
    } else {
      out->host.assign(authority);
    }
  }
  if (out->host.empty()) return false;
  const std::string default_port = out->tls ? "443" : "80";
  if (out->port.empty()) out->port = default_port;

  if (out->host.find(':') != std::string::npos) {
    out->host_header = "[" + out->host + "]";
  } else {
    out->host_header = out->host;
  }
  if (out->port != default_port) {
    out->host_header += ":" + out->port;
  }

  if (path_pos == std::string_view::npos) {
    out->target = "/";
  } else if (url[path_pos] == '?') {
    out->target = "/" + std::string(url.substr(path_pos));
  } else {
    out->target.assign(url.substr(path_pos));
  }
  return true;
}

std::string find_ca_bundle(const std::string &configured) {
  if (!configured.empty() && ::access(configured.c_str(), R_OK) == 0) {
    return configured;
  }
  const char *env_ca = ::getenv("SSL_CERT_FILE");
  if (env_ca && *env_ca && ::access(env_ca, R_OK) == 0) {
    return env_ca;
  }
  static constexpr const char *kCandidates[] = {
      "/etc/ssl/certs/ca-certificates.crt",
      "/etc/pki/tls/certs/ca-bundle.crt",
      "/etc/ssl/ca-bundle.pem",
      "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
      "/etc/ssl/cert.pem",
  };
  for (const char *p : kCandidates) {
    if (::access(p, R_OK) == 0) return p;
  }
  return {};
}

bool is_ip_literal(const std::string &host) {
  struct in_addr a4 {};
  struct in6_addr a6 {};
  return ::inet_pton(AF_INET, host.c_str(), &a4) == 1 ||
         ::inet_pton(AF_INET6, host.c_str(), &a6) == 1;
}

uint64_t steady_now_ms() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

bool query_has_param(std::string_view query, std::string_view key) {
  size_t pos = 0;
  while (pos < query.size()) {
    size_t amp = query.find('&', pos);
    std::string_view part = (amp == std::string_view::npos)
                                ? query.substr(pos)
                                : query.substr(pos, amp - pos);
    size_t eq = part.find('=');
    std::string_view k =
        (eq == std::string_view::npos) ? part : part.substr(0, eq);
    if (k == key) return true;
    if (amp == std::string_view::npos) break;
    pos = amp + 1;
  }
  return false;
}

// Non-blocking TCP + optional TLS stream with stop_pipe interruption.
class WsTransport {
 public:
  WsTransport(int sock_fd, int stop_fd, SSL_CTX *ctx, SSL *ssl)
      : sock_fd_(sock_fd), stop_fd_(stop_fd), ctx_(ctx), ssl_(ssl) {}

  ~WsTransport() {
    if (ssl_) {
      SSL_shutdown(ssl_);
      SSL_free(ssl_);
    }
    if (ctx_) SSL_CTX_free(ctx_);
    if (sock_fd_ >= 0) ::close(sock_fd_);
  }

  bool poll_wait(short events, uint64_t deadline_ms) {
    while (true) {
      uint64_t now = steady_now_ms();
      if (now >= deadline_ms) return false;
      int rem = static_cast<int>(
          std::min<uint64_t>(deadline_ms - now, 60000ULL));
      struct pollfd pfds[2] = {};
      pfds[0].fd = sock_fd_;
      pfds[0].events = events;
      pfds[1].fd = stop_fd_;
      pfds[1].events = POLLIN;
      int pr = ::poll(pfds, 2, rem);
      if (pr < 0) {
        if (errno == EINTR) continue;
        return false;
      }
      if (pr == 0) continue;  // Loop until deadline_ms instead of timing out at 60s
      if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) return false;
      if (pfds[0].revents & (events | POLLERR | POLLHUP)) return true;
    }
  }

  bool write_all(const void *data, size_t len, uint64_t timeout_ms) {
    const uint8_t *p = static_cast<const uint8_t *>(data);
    size_t sent = 0;
    uint64_t deadline = steady_now_ms() + timeout_ms;
    while (sent < len) {
      if (ssl_) {
        int n = SSL_write(ssl_, p + sent, static_cast<int>(len - sent));
        if (n > 0) {
          sent += static_cast<size_t>(n);
          continue;
        }
        int err = SSL_get_error(ssl_, n);
        if (err == SSL_ERROR_WANT_READ) {
          if (!poll_wait(POLLIN, deadline)) return false;
          continue;
        }
        if (err == SSL_ERROR_WANT_WRITE) {
          if (!poll_wait(POLLOUT, deadline)) return false;
          continue;
        }
        return false;
      }
      ssize_t n = ::send(sock_fd_, p + sent, len - sent, MSG_NOSIGNAL);
      if (n > 0) {
        sent += static_cast<size_t>(n);
        continue;
      }
      if (n < 0 && errno == EINTR) continue;
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        if (!poll_wait(POLLOUT, deadline)) return false;
        continue;
      }
      return false;
    }
    return true;
  }

  ssize_t read_some(uint8_t *dst, size_t cap, uint64_t deadline_ms) {
    while (true) {
      if (ssl_) {
        int n = SSL_read(ssl_, dst, static_cast<int>(cap));
        if (n > 0) return n;
        int err = SSL_get_error(ssl_, n);
        if (err == SSL_ERROR_WANT_READ) {
          if (!poll_wait(POLLIN, deadline_ms)) return -1;
          continue;
        }
        if (err == SSL_ERROR_WANT_WRITE) {
          if (!poll_wait(POLLOUT, deadline_ms)) return -1;
          continue;
        }
        return (err == SSL_ERROR_ZERO_RETURN) ? 0 : -1;
      }
      ssize_t n = ::recv(sock_fd_, dst, cap, 0);
      if (n > 0) return n;
      if (n == 0) return 0;
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        if (!poll_wait(POLLIN, deadline_ms)) return -1;
        continue;
      }
      return -1;
    }
  }

  bool read_exact_from_buf(std::string &rbuf, uint8_t *dst, size_t need,
                           uint64_t deadline_ms) {
    while (rbuf.size() < need) {
      uint8_t tmp[4096];
      ssize_t n = read_some(tmp, sizeof(tmp), deadline_ms);
      if (n <= 0) return false;
      rbuf.append(reinterpret_cast<const char *>(tmp), static_cast<size_t>(n));
    }
    if (need > 0) {
      std::memcpy(dst, rbuf.data(), need);
      rbuf.erase(0, need);
    }
    return true;
  }

  bool send_ws_frame(uint8_t opcode, std::string_view payload,
                     uint64_t timeout_ms = 10000) {
    uint8_t mask[4] = {};
    if (RAND_bytes(mask, sizeof(mask)) != 1) {
      uint64_t t = steady_now_ms();
      std::memcpy(mask, &t, sizeof(mask));
    }
    std::vector<uint8_t> frame;
    frame.reserve(14 + payload.size());
    frame.push_back(static_cast<uint8_t>(0x80 | (opcode & 0x0F)));
    const uint64_t len = payload.size();
    if (len < 126) {
      frame.push_back(static_cast<uint8_t>(0x80 | len));
    } else if (len <= 0xFFFF) {
      frame.push_back(static_cast<uint8_t>(0x80 | 126));
      frame.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
      frame.push_back(static_cast<uint8_t>(len & 0xFF));
    } else {
      frame.push_back(static_cast<uint8_t>(0x80 | 127));
      for (int i = 7; i >= 0; i--) {
        frame.push_back(static_cast<uint8_t>((len >> (i * 8)) & 0xFF));
      }
    }
    frame.insert(frame.end(), mask, mask + 4);
    for (size_t i = 0; i < payload.size(); i++) {
      frame.push_back(static_cast<uint8_t>(payload[i]) ^ mask[i & 3]);
    }
    return write_all(frame.data(), frame.size(), timeout_ms);
  }

  bool read_ws_message(std::string &rbuf, uint8_t *opcode_out,
                       std::string *payload_out, uint64_t timeout_ms) {
    payload_out->clear();
    uint8_t msg_opcode = 0;
    bool have_first = false;
    uint64_t deadline = steady_now_ms() + timeout_ms;

    while (true) {
      uint8_t hdr[2];
      if (!read_exact_from_buf(rbuf, hdr, 2, deadline)) return false;
      bool fin = (hdr[0] & 0x80) != 0;
      uint8_t op = hdr[0] & 0x0F;
      bool masked = (hdr[1] & 0x80) != 0;
      uint64_t plen = hdr[1] & 0x7F;
      if (plen == 126) {
        uint8_t ext[2];
        if (!read_exact_from_buf(rbuf, ext, 2, deadline)) return false;
        plen = (static_cast<uint64_t>(ext[0]) << 8) | ext[1];
      } else if (plen == 127) {
        uint8_t ext[8];
        if (!read_exact_from_buf(rbuf, ext, 8, deadline)) return false;
        plen = 0;
        for (int i = 0; i < 8; i++) plen = (plen << 8) | ext[i];
      }
      if (plen > kMaxWsFrameBytes ||
          payload_out->size() + plen > kMaxWsFrameBytes) {
        return false;
      }
      uint8_t mask[4] = {};
      if (masked) {
        if (!read_exact_from_buf(rbuf, mask, 4, deadline)) return false;
      }
      std::string chunk(static_cast<size_t>(plen), '\0');
      if (plen > 0) {
        if (!read_exact_from_buf(rbuf,
                                 reinterpret_cast<uint8_t *>(chunk.data()),
                                 static_cast<size_t>(plen), deadline)) {
          return false;
        }
        if (masked) {
          for (size_t i = 0; i < chunk.size(); i++) {
            chunk[i] = static_cast<char>(static_cast<uint8_t>(chunk[i]) ^
                                         mask[i & 3]);
          }
        }
      }

      // Handle control frames inline (RFC 6455 §5.5 allows them mid-message).
      if (op == 0x9) {  // Ping
        if (!send_ws_frame(0xA, chunk)) return false;
        continue;
      }
      if (op == 0xA) {  // Pong
        continue;
      }
      if (op == 0x8) {  // Close
        send_ws_frame(0x8, {});
        return false;
      }

      if (op != 0x0) {
        if (have_first) return false;
        msg_opcode = op;
        have_first = true;
      } else if (!have_first) {
        return false;
      }
      payload_out->append(chunk);
      if (fin) {
        *opcode_out = msg_opcode;
        return true;
      }
    }
  }

 private:
  int sock_fd_ = -1;
  int stop_fd_ = -1;
  SSL_CTX *ctx_ = nullptr;
  SSL *ssl_ = nullptr;
};

int connect_tcp_nonblock(const std::string &host, const std::string &port,
                         int stop_fd, uint64_t timeout_ms) {
  struct addrinfo hints {};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  struct addrinfo *res = nullptr;
  if (::getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || !res) {
    return -1;
  }

  uint64_t deadline = steady_now_ms() + timeout_ms;
  int connected_fd = -1;
  for (struct addrinfo *rp = res; rp != nullptr; rp = rp->ai_next) {
    int fd = ::socket(rp->ai_family, rp->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                      rp->ai_protocol);
    if (fd < 0) continue;
    int cr = ::connect(fd, rp->ai_addr, rp->ai_addrlen);
    if (cr == 0) {
      connected_fd = fd;
      break;
    }
    if (errno == EINPROGRESS) {
      while (true) {
        uint64_t now = steady_now_ms();
        if (now >= deadline) {
          ::close(fd);
          fd = -1;
          break;
        }
        int rem = static_cast<int>(std::min<uint64_t>(deadline - now, 60000ULL));
        struct pollfd pfds[2] = {};
        pfds[0].fd = fd;
        pfds[0].events = POLLOUT;
        pfds[1].fd = stop_fd;
        pfds[1].events = POLLIN;
        int pr = ::poll(pfds, 2, rem);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0 || (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
          ::close(fd);
          fd = -1;
          break;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 &&
            so_err == 0) {
          connected_fd = fd;
        } else {
          ::close(fd);
          fd = -1;
        }
        break;
      }
      if (connected_fd >= 0) break;
    } else {
      ::close(fd);
    }
  }
  ::freeaddrinfo(res);
  return connected_fd;
}

bool parse_proxy_host_port(std::string_view proxy_url, std::string *host_out,
                           std::string *port_out) {
  std::string_view s = proxy_url;
  size_t scheme = s.find("://");
  if (scheme != std::string_view::npos) s = s.substr(scheme + 3);
  size_t slash = s.find('/');
  if (slash != std::string_view::npos) s = s.substr(0, slash);
  size_t at = s.rfind('@');
  if (at != std::string_view::npos) s = s.substr(at + 1);
  if (s.empty()) return false;
  if (s.front() == '[') {
    size_t rb = s.find(']');
    if (rb == std::string_view::npos) return false;
    *host_out = std::string(s.substr(1, rb - 1));
    if (rb + 1 < s.size() && s[rb + 1] == ':') {
      *port_out = std::string(s.substr(rb + 2));
    } else {
      *port_out = "8080";
    }
    return !host_out->empty();
  }
  size_t colon = s.rfind(':');
  if (colon != std::string_view::npos) {
    *host_out = std::string(s.substr(0, colon));
    *port_out = std::string(s.substr(colon + 1));
  } else {
    *host_out = std::string(s);
    *port_out = "8080";
  }
  return !host_out->empty() && !port_out->empty();
}

int connect_via_http_proxy(const std::string &proxy_url,
                           const std::string &target_host,
                           const std::string &target_port, int stop_fd,
                           uint64_t timeout_ms) {
  std::string phost, pport;
  if (!parse_proxy_host_port(proxy_url, &phost, &pport)) return -1;
  int fd = connect_tcp_nonblock(phost, pport, stop_fd, timeout_ms);
  if (fd < 0) return -1;
  WsTransport tunnel(fd, stop_fd, nullptr, nullptr);
  std::string authority =
      (target_host.find(':') != std::string::npos ? "[" + target_host + "]"
                                                  : target_host) +
      ":" + target_port;
  std::string req = "CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority +
                    "\r\nProxy-Connection: keep-alive\r\n\r\n";
  if (!tunnel.write_all(req.data(), req.size(), timeout_ms)) return -1;
  std::string rbuf;
  uint64_t deadline = steady_now_ms() + timeout_ms;
  while (rbuf.find("\r\n\r\n") == std::string::npos) {
    if (rbuf.size() > 8192) return -1;
    uint8_t tmp[512];
    ssize_t n = tunnel.read_some(tmp, sizeof(tmp), deadline);
    if (n <= 0) return -1;
    rbuf.append(reinterpret_cast<const char *>(tmp), static_cast<size_t>(n));
  }
  size_t eol = rbuf.find("\r\n");
  std::string_view st_line = (eol == std::string::npos)
                                 ? std::string_view(rbuf)
                                 : std::string_view(rbuf).substr(0, eol);
  if (st_line.find(" 200") == std::string_view::npos) return -1;
  // Duplicate fd so WsTransport destructor closes its copy without closing ours.
  int out_fd = ::fcntl(fd, F_DUPFD_CLOEXEC, 0);
  if (out_fd >= 0) {
    int fl = ::fcntl(out_fd, F_GETFL, 0);
    if (fl >= 0) ::fcntl(out_fd, F_SETFL, fl | O_NONBLOCK);
  }
  return out_fd;
}

}  // namespace

std::string extract_socketio_namespace(std::string_view notification_url) {
  size_t scheme = notification_url.find("://");
  if (scheme == std::string_view::npos) return {};
  size_t host_start = scheme + 3;
  size_t path_start = notification_url.find('/', host_start);
  if (path_start == std::string_view::npos) return {};
  size_t qpos = notification_url.find('?', path_start);
  std::string_view path = (qpos == std::string_view::npos)
                              ? notification_url.substr(path_start)
                              : notification_url.substr(path_start,
                                                        qpos - path_start);
  if (path.empty() || path == "/" || path == "/socket.io" ||
      path == "/socket.io/" ||
      path.find("/socket.io/") != std::string_view::npos) {
    return {};
  }
  std::string ns(path);
  while (ns.size() > 1 && ns.back() == '/') ns.pop_back();
  return ns == "/" ? std::string() : ns;
}

std::string build_socketio_ws_url(std::string_view notification_url) {
  if (notification_url.empty()) return {};
  std::string url;
  if (notification_url.compare(0, 8, "https://") == 0) {
    url = "wss://" + std::string(notification_url.substr(8));
  } else if (notification_url.compare(0, 7, "http://") == 0) {
    url = "ws://" + std::string(notification_url.substr(7));
  } else if (notification_url.compare(0, 6, "wss://") == 0 ||
             notification_url.compare(0, 5, "ws://") == 0) {
    url.assign(notification_url);
  } else {
    return {};
  }

  // Microsoft Graph returns https://<region>-pushnp.svc.ms/notifications?...
  // where /notifications is the Socket.IO namespace while the Engine.IO v4
  // WebSocket handshake endpoint lives at /socket.io/.
  std::string ns = extract_socketio_namespace(url);
  if (!ns.empty()) {
    size_t scheme = url.find("://");
    size_t path_start = url.find('/', scheme + 3);
    size_t qpos = url.find('?', path_start);
    std::string tail = (qpos == std::string::npos) ? "" : url.substr(qpos);
    url = url.substr(0, path_start) + "/socket.io/" + tail;
  }

  size_t qpos = url.find('?');
  std::string_view existing_q =
      (qpos == std::string::npos) ? std::string_view()
                                  : std::string_view(url).substr(qpos + 1);
  auto append_param = [&](std::string_view k, std::string_view v) {
    if (query_has_param(existing_q, k)) return;
    url.push_back(url.find('?') == std::string::npos ? '?' : '&');
    url.append(k);
    url.push_back('=');
    url.append(v);
    qpos = url.find('?');
    existing_q = std::string_view(url).substr(qpos + 1);
  };
  append_param("EIO", "4");
  append_param("transport", "websocket");
  return url;
}

std::string compute_websocket_accept_key(std::string_view client_key) {
  std::string concat;
  concat.reserve(client_key.size() + std::strlen(kWsMagicGuid));
  concat.append(client_key);
  concat.append(kWsMagicGuid);
  unsigned char digest[SHA_DIGEST_LENGTH];
  SHA1(reinterpret_cast<const unsigned char *>(concat.data()), concat.size(),
       digest);
  return base64_encode_bytes(digest, sizeof(digest));
}

SocketIoPushClient::SocketIoPushClient(EndpointProvider endpoint_provider,
                                       NotificationCallback on_notification,
                                       SocketIoOptions opts)
    : endpoint_provider_(std::move(endpoint_provider)),
      on_notification_(std::move(on_notification)),
      opts_(std::move(opts)) {}

SocketIoPushClient::~SocketIoPushClient() {
  stop();
}

int SocketIoPushClient::start() {
  if (running_.load(std::memory_order_acquire)) return 0;
  if (!endpoint_provider_) return -EINVAL;
  if (::pipe(stop_pipe_) != 0) return -errno;
  for (int fd : stop_pipe_) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int cflags = ::fcntl(fd, F_GETFD, 0);
    if (cflags >= 0) ::fcntl(fd, F_SETFD, cflags | FD_CLOEXEC);
  }
  stopping_.store(false, std::memory_order_release);
  running_.store(true, std::memory_order_release);
  worker_ = std::thread([this]() { run_loop(); });
  return 0;
}

void SocketIoPushClient::stop() {
  if (!running_.exchange(false, std::memory_order_acq_rel)) return;
  stopping_.store(true, std::memory_order_release);
  if (stop_pipe_[1] >= 0) {
    char b = 1;
    ssize_t wn = 0;
    do {
      wn = ::write(stop_pipe_[1], &b, 1);
    } while (wn < 0 && errno == EINTR);
    if (wn < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
      LOG_WARN("socketio stop wakeup pipe write failed: errno=`", errno);
    }
  }
  if (worker_.joinable()) worker_.join();
  connected_.store(false, std::memory_order_release);
  for (int i = 0; i < 2; i++) {
    if (stop_pipe_[i] >= 0) {
      ::close(stop_pipe_[i]);
      stop_pipe_[i] = -1;
    }
  }
}

bool SocketIoPushClient::wait_stop_or_ms(uint64_t ms) {
  if (stopping_.load(std::memory_order_acquire)) return true;
  if (stop_pipe_[0] < 0) return true;
  uint64_t deadline = steady_now_ms() + ms;
  while (true) {
    if (stopping_.load(std::memory_order_acquire)) return true;
    uint64_t now = steady_now_ms();
    if (now >= deadline) return false;
    struct pollfd pfd {};
    pfd.fd = stop_pipe_[0];
    pfd.events = POLLIN;
    int rem = static_cast<int>(std::min<uint64_t>(deadline - now, 60000ULL));
    int pr = ::poll(&pfd, 1, rem);
    if (pr < 0 && errno == EINTR) continue;
    if (pr > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR))) return true;
  }
}

bool SocketIoPushClient::run_single_session(const std::string &ws_url,
                                            const std::string &sio_namespace,
                                            uint64_t *connected_ms_out) {
  if (connected_ms_out) *connected_ms_out = 0;
  ParsedWsUrl parsed;
  if (!parse_ws_url(ws_url, &parsed)) return false;

  int sock = -1;
  if (!opts_.proxy.empty()) {
    sock = connect_via_http_proxy(opts_.proxy, parsed.host, parsed.port,
                                  stop_pipe_[0], opts_.connect_timeout_ms);
  } else {
    sock = connect_tcp_nonblock(parsed.host, parsed.port, stop_pipe_[0],
                                opts_.connect_timeout_ms);
  }
  if (sock < 0) return false;

  SSL_CTX *ctx = nullptr;
  SSL *ssl = nullptr;
  if (parsed.tls) {
    ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
      ::close(sock);
      return false;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (opts_.tls_verify) {
      std::string ca = find_ca_bundle(opts_.ca_file);
      if (ca.empty() || SSL_CTX_load_verify_locations(ctx, ca.c_str(), nullptr) != 1) {
        SSL_CTX_free(ctx);
        ::close(sock);
        LOG_WARN("socketio TLS CA bundle unavailable");
        return false;
      }
      SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    } else {
      SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    }
    ssl = SSL_new(ctx);
    if (!ssl) {
      SSL_CTX_free(ctx);
      ::close(sock);
      return false;
    }
    if (!is_ip_literal(parsed.host)) {
      SSL_set_tlsext_host_name(ssl, parsed.host.c_str());
    }
    if (opts_.tls_verify) {
      X509_VERIFY_PARAM *vp = SSL_get0_param(ssl);
      if (vp) {
        if (is_ip_literal(parsed.host)) {
          X509_VERIFY_PARAM_set1_ip_asc(vp, parsed.host.c_str());
        } else {
          X509_VERIFY_PARAM_set_hostflags(vp, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
          X509_VERIFY_PARAM_set1_host(vp, parsed.host.c_str(), parsed.host.size());
        }
      }
    }
    SSL_set_fd(ssl, sock);
  }

  WsTransport tx(sock, stop_pipe_[0], ctx, ssl);

  if (ssl) {
    uint64_t deadline = steady_now_ms() + opts_.connect_timeout_ms;
    while (true) {
      int sr = SSL_connect(ssl);
      if (sr == 1) break;
      int err = SSL_get_error(ssl, sr);
      if (err == SSL_ERROR_WANT_READ) {
        if (!tx.poll_wait(POLLIN, deadline)) return false;
        continue;
      }
      if (err == SSL_ERROR_WANT_WRITE) {
        if (!tx.poll_wait(POLLOUT, deadline)) return false;
        continue;
      }
      return false;
    }
  }

  unsigned char rand_key[16];
  if (RAND_bytes(rand_key, sizeof(rand_key)) != 1) {
    uint64_t now = steady_now_ms();
    std::memcpy(rand_key, &now, sizeof(now));
    std::memcpy(rand_key + 8, &now, sizeof(now));
  }
  std::string ws_key = base64_encode_bytes(rand_key, sizeof(rand_key));
  std::string expected_accept = compute_websocket_accept_key(ws_key);

  std::string req = "GET " + parsed.target + " HTTP/1.1\r\n" +
                    "Host: " + parsed.host_header + "\r\n" +
                    "Upgrade: websocket\r\n" +
                    "Connection: Upgrade\r\n" +
                    "Sec-WebSocket-Key: " + ws_key + "\r\n" +
                    "Sec-WebSocket-Version: 13\r\n" +
                    "User-Agent: NONISV|AlibabaCloud|ossfs2/2.0\r\n\r\n";
  if (!tx.write_all(req.data(), req.size(), opts_.connect_timeout_ms)) {
    return false;
  }

  std::string rbuf;
  uint64_t hs_deadline = steady_now_ms() + opts_.connect_timeout_ms;
  size_t hdr_end = std::string::npos;
  while (hdr_end == std::string::npos) {
    if (rbuf.size() > kMaxHandshakeHeaderBytes) return false;
    uint8_t tmp[2048];
    ssize_t n = tx.read_some(tmp, sizeof(tmp), hs_deadline);
    if (n <= 0) return false;
    rbuf.append(reinterpret_cast<const char *>(tmp), static_cast<size_t>(n));
    hdr_end = rbuf.find("\r\n\r\n");
  }
  std::string hdrs = rbuf.substr(0, hdr_end);
  rbuf.erase(0, hdr_end + 4);

  // Verify HTTP 101 Switching Protocols + Sec-WebSocket-Accept.
  size_t first_crlf = hdrs.find("\r\n");
  std::string_view status_line = (first_crlf == std::string::npos)
                                     ? std::string_view(hdrs)
                                     : std::string_view(hdrs).substr(0, first_crlf);
  if (status_line.find(" 101") == std::string_view::npos) {
    if ((status_line.find(" 401") != std::string_view::npos ||
         status_line.find(" 403") != std::string_view::npos) &&
        opts_.on_auth_rejected) {
      opts_.on_auth_rejected();
    }
    return false;
  }

  bool accept_ok = false;
  size_t line_pos = (first_crlf == std::string::npos) ? hdrs.size() : first_crlf + 2;
  while (line_pos < hdrs.size()) {
    size_t next = hdrs.find("\r\n", line_pos);
    std::string_view line = (next == std::string::npos)
                                ? std::string_view(hdrs).substr(line_pos)
                                : std::string_view(hdrs).substr(line_pos, next - line_pos);
    size_t colon = line.find(':');
    if (colon != std::string_view::npos) {
      std::string_view hname = line.substr(0, colon);
      std::string_view hval = line.substr(colon + 1);
      while (!hval.empty() && (hval.front() == ' ' || hval.front() == '\t')) {
        hval.remove_prefix(1);
      }
      if (ascii_equals_ignore_case(hname, "Sec-WebSocket-Accept") &&
          hval == expected_accept) {
        accept_ok = true;
      }
    }
    if (next == std::string::npos) break;
    line_pos = next + 2;
  }
  if (!accept_ok) return false;

  uint64_t ping_interval_ms = 25000;
  uint64_t ping_timeout_ms = 20000;
  bool got_sio_ack = false;
  uint64_t connected_at_ms = 0;

  while (!stopping_.load(std::memory_order_acquire)) {
    uint64_t read_timeout = ping_interval_ms + ping_timeout_ms + 5000;
    uint8_t opcode = 0;
    std::string msg;
    if (!tx.read_ws_message(rbuf, &opcode, &msg, read_timeout)) {
      break;
    }
    if (opcode != 0x1 || msg.empty()) continue;  // Text Engine.IO packet

    char eio_type = msg[0];
    if (eio_type == '0') {  // Engine.IO OPEN
      auto doc = parse_json(std::string_view(msg).substr(1));
      if (doc) {
        int64_t pi = json_int(doc["pingInterval"], 25000);
        int64_t pt = json_int(doc["pingTimeout"], 20000);
        if (pi >= 1000 && pi <= 600000) ping_interval_ms = static_cast<uint64_t>(pi);
        if (pt >= 1000 && pt <= 300000) ping_timeout_ms = static_cast<uint64_t>(pt);
      }
      // Send Socket.IO CONNECT to target namespace (or default "/").
      std::string connect_pkt =
          sio_namespace.empty() ? std::string("40") : ("40" + sio_namespace + ",");
      if (!tx.send_ws_frame(0x1, connect_pkt)) break;
    } else if (eio_type == '2') {  // Engine.IO PING -> reply PONG
      if (!tx.send_ws_frame(0x1, "3")) break;
    } else if (eio_type == '1') {  // Engine.IO CLOSE
      break;
    } else if (eio_type == '4') {  // Engine.IO MESSAGE (Socket.IO packet)
      if (msg.size() >= 2 && msg[1] == '0') {
        got_sio_ack = true;
        connected_at_ms = steady_now_ms();
        connected_.store(true, std::memory_order_release);
      } else if (msg.size() >= 2 && msg[1] == '4') {
        // Socket.IO CONNECT_ERROR (e.g. expired subscription token)
        if (opts_.on_auth_rejected) opts_.on_auth_rejected();
        break;
      } else if (msg.size() >= 2 && msg[1] == '1') {
        break;  // Socket.IO DISCONNECT
      } else if (msg.size() >= 2 && msg[1] == '2') {
        // Socket.IO EVENT payload (e.g. ["notification", ...] or /ns,["notification",...])
        std::string_view body(msg.data() + 2, msg.size() - 2);
        if (!sio_namespace.empty() &&
            body.size() > sio_namespace.size() &&
            body.compare(0, sio_namespace.size(), sio_namespace) == 0 &&
            body[sio_namespace.size()] == ',') {
          body.remove_prefix(sio_namespace.size() + 1);
        }
        notifications_received_.fetch_add(1, std::memory_order_acq_rel);
        if (on_notification_) {
          on_notification_(body);
        }
      }
    }
  }

  connected_.store(false, std::memory_order_release);
  if (got_sio_ack && connected_ms_out && connected_at_ms > 0) {
    uint64_t now = steady_now_ms();
    *connected_ms_out = now >= connected_at_ms ? (now - connected_at_ms) : 0;
  }
  return got_sio_ack;
}

void SocketIoPushClient::run_loop() {
  uint64_t backoff_ms = std::max<uint64_t>(100, opts_.reconnect_base_ms);
  const uint64_t max_backoff = std::max<uint64_t>(backoff_ms, opts_.reconnect_max_ms);
  bool had_session = false;

  while (!stopping_.load(std::memory_order_acquire)) {
    std::string notif_url = endpoint_provider_();
    std::string ws_url = build_socketio_ws_url(notif_url);
    std::string ns = extract_socketio_namespace(notif_url);
    if (ws_url.empty()) {
      if (wait_stop_or_ms(backoff_ms)) break;
      backoff_ms = std::min<uint64_t>(backoff_ms * 2, max_backoff);
      continue;
    }
    if (had_session) {
      reconnects_.fetch_add(1, std::memory_order_acq_rel);
    }
    had_session = true;
    uint64_t dwell_ms = 0;
    bool established = run_single_session(ws_url, ns, &dwell_ms);
    if (stopping_.load(std::memory_order_acquire)) break;
    if (established && dwell_ms >= opts_.stable_dwell_ms) {
      backoff_ms = std::max<uint64_t>(100, opts_.reconnect_base_ms);
    }
    if (wait_stop_or_ms(backoff_ms)) break;
    backoff_ms = std::min<uint64_t>(backoff_ms * 2, max_backoff);
  }
  connected_.store(false, std::memory_order_release);
}

}  // namespace clouddrive
}  // namespace OssFileSystem

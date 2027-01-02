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

#include "p2p_protocol.h"

#include <arpa/inet.h>
#include <city.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>
#include <sstream>
#include <thread>

#include <photon/thread/thread.h>

#include "common/compute_offload.h"
#include "common/logger.h"
#include "oss/clouddrive/cd_lz4.h"

namespace OssFileSystem {
namespace tiered_cache {

namespace {

uint64_t steady_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

std::string to_lower_ascii(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (unsigned char c : sv) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

std::string_view trim_ascii(std::string_view sv) {
  while (!sv.empty() &&
         (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' ||
          sv.front() == '\n')) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() &&
         (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' ||
          sv.back() == '\n')) {
    sv.remove_suffix(1);
  }
  return sv;
}

bool set_nonblocking(int fd) {
  int fl = ::fcntl(fd, F_GETFL, 0);
  if (fl < 0) return false;
  return ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0;
}

void set_tcp_nodelay(int fd) {
  int one = 1;
  (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

void set_tcp_keepalive(int fd) {
  int one = 1;
  (void)::setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
#ifdef TCP_KEEPIDLE
  int idle = 30;
  (void)::setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
#endif
#ifdef TCP_KEEPINTVL
  int intvl = 10;
  (void)::setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
#endif
#ifdef TCP_KEEPCNT
  int cnt = 3;
  (void)::setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
#endif
}

bool is_peer_loopback_fd(int fd) {
  struct sockaddr_storage ss {};
  socklen_t slen = sizeof(ss);
  if (::getpeername(fd, reinterpret_cast<struct sockaddr *>(&ss), &slen) != 0) {
    return false;
  }
  if (ss.ss_family == AF_UNIX) return true;
  if (ss.ss_family == AF_INET) {
    auto *s4 = reinterpret_cast<struct sockaddr_in *>(&ss);
    return (ntohl(s4->sin_addr.s_addr) >> 24) == 127u;
  }
  if (ss.ss_family == AF_INET6) {
    auto *s6 = reinterpret_cast<struct sockaddr_in6 *>(&ss);
    return IN6_IS_ADDR_LOOPBACK(&s6->sin6_addr);
  }
  return false;
}

int wait_fd_event(int fd, short events, uint64_t deadline_us,
                  int stop_fd = -1) {
  while (true) {
    uint64_t now = steady_now_us();
    int timeout_ms = 0;
    if (deadline_us == 0) {
      timeout_ms = -1;
    } else if (now >= deadline_us) {
      return -ETIMEDOUT;
    } else {
      uint64_t rem_ms = (deadline_us - now + 999) / 1000;
      timeout_ms = static_cast<int>(std::min<uint64_t>(rem_ms, 10000));
    }
    struct pollfd pfds[2];
    nfds_t nfds = 1;
    pfds[0].fd = fd;
    pfds[0].events = events;
    pfds[0].revents = 0;
    if (stop_fd >= 0) {
      pfds[1].fd = stop_fd;
      pfds[1].events = POLLIN;
      pfds[1].revents = 0;
      nfds = 2;
    }
    int pr = ::poll(pfds, nfds, timeout_ms);
    if (pr < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    if (pr == 0) {
      if (deadline_us > 0 && steady_now_us() >= deadline_us) {
        return -ETIMEDOUT;
      }
      continue;
    }
    if (stop_fd >= 0 && (pfds[1].revents & POLLIN)) {
      return -ECANCELED;
    }
    if (pfds[0].revents & (POLLERR | POLLNVAL)) {
      return -EIO;
    }
    if (pfds[0].revents & (events | POLLHUP)) {
      return 0;
    }
  }
}

int write_all_nb(int fd, const char *data, size_t len, uint64_t deadline_us,
                 int stop_fd = -1) {
  size_t off = 0;
  while (off < len) {
    ssize_t n = ::send(fd, data + off, len - off, MSG_NOSIGNAL);
    if (n > 0) {
      off += static_cast<size_t>(n);
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      int wr = wait_fd_event(fd, POLLOUT, deadline_us, stop_fd);
      if (wr != 0) return wr;
      continue;
    }
    return n < 0 ? -errno : -EPIPE;
  }
  return 0;
}

int read_all_nb(int fd, void *dst, size_t len, uint64_t deadline_us,
                int stop_fd = -1) {
  char *p = static_cast<char *>(dst);
  size_t off = 0;
  while (off < len) {
    ssize_t n = ::recv(fd, p + off, len - off, 0);
    if (n > 0) {
      off += static_cast<size_t>(n);
      continue;
    }
    if (n == 0) return -ECONNRESET;
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      int wr = wait_fd_event(fd, POLLIN, deadline_us, stop_fd);
      if (wr != 0) return wr;
      continue;
    }
    return -errno;
  }
  return 0;
}

int sendfile_all_nb(int sock_fd, int file_fd, off_t file_off, size_t len,
                    uint64_t deadline_us, int stop_fd = -1) {
  off_t off = file_off;
  size_t rem = len;
  while (rem > 0) {
    ssize_t n = ::sendfile(sock_fd, file_fd, &off, rem);
    if (n > 0) {
      rem -= static_cast<size_t>(n);
      continue;
    }
    if (n == 0) return -EIO;
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      int wr = wait_fd_event(sock_fd, POLLOUT, deadline_us, stop_fd);
      if (wr != 0) return wr;
      continue;
    }
    if (errno == EINVAL || errno == ENOSYS) {
      // Fallback to pread + send when kernel/fs does not support sendfile.
      std::vector<char> tmp(std::min<size_t>(rem, 256 * 1024));
      while (rem > 0) {
        size_t chunk = std::min(tmp.size(), rem);
        ssize_t rn = ::pread(file_fd, tmp.data(), chunk, off);
        if (rn <= 0) return rn < 0 ? -errno : -EIO;
        int wr = write_all_nb(sock_fd, tmp.data(), static_cast<size_t>(rn),
                              deadline_us, stop_fd);
        if (wr != 0) return wr;
        off += rn;
        rem -= static_cast<size_t>(rn);
      }
      return 0;
    }
    return -errno;
  }
  return 0;
}

int read_until_hdr_end(int fd, std::string *buf, size_t *hdr_end_out,
                       uint64_t deadline_us, int stop_fd = -1) {
  static constexpr size_t kMaxHeaderBytes = 64 * 1024;
  char tmp[4096];
  while (true) {
    size_t pos = buf->find("\r\n\r\n");
    if (pos != std::string::npos) {
      *hdr_end_out = pos + 4;
      return 0;
    }
    if (buf->size() >= kMaxHeaderBytes) return -E2BIG;
    ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
    if (n > 0) {
      buf->append(tmp, static_cast<size_t>(n));
      continue;
    }
    if (n == 0) return -ECONNRESET;
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      int wr = wait_fd_event(fd, POLLIN, deadline_us, stop_fd);
      if (wr != 0) return wr;
      continue;
    }
    return -errno;
  }
}

int read_exact_body(int fd, std::string *buf, size_t hdr_end,
                    size_t content_len, uint64_t deadline_us,
                    int stop_fd = -1) {
  const size_t total_need = hdr_end + content_len;
  if (buf->size() >= total_need) return 0;
  buf->reserve(total_need);
  char tmp[16384];
  while (buf->size() < total_need) {
    const size_t want = std::min(sizeof(tmp), total_need - buf->size());
    ssize_t n = ::recv(fd, tmp, want, 0);
    if (n > 0) {
      buf->append(tmp, static_cast<size_t>(n));
      continue;
    }
    if (n == 0) return -ECONNRESET;
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      int wr = wait_fd_event(fd, POLLIN, deadline_us, stop_fd);
      if (wr != 0) return wr;
      continue;
    }
    return -errno;
  }
  return 0;
}

int ssl_handshake_nb(SSL *ssl, int fd, bool is_server, uint64_t deadline_us,
                     int stop_fd = -1) {
  while (true) {
    int rc = is_server ? ::SSL_accept(ssl) : ::SSL_connect(ssl);
    if (rc == 1) return 0;
    int err = ::SSL_get_error(ssl, rc);
    if (err == SSL_ERROR_WANT_READ) {
      int wr = wait_fd_event(fd, POLLIN, deadline_us, stop_fd);
      if (wr != 0) return wr;
      continue;
    }
    if (err == SSL_ERROR_WANT_WRITE) {
      int wr = wait_fd_event(fd, POLLOUT, deadline_us, stop_fd);
      if (wr != 0) return wr;
      continue;
    }
    return -EPROTO;
  }
}

int write_all_nb_io(int fd, SSL *ssl, const char *data, size_t len,
                    uint64_t deadline_us, int stop_fd = -1) {
  if (!ssl) return write_all_nb(fd, data, len, deadline_us, stop_fd);
  size_t off = 0;
  while (off < len) {
    int chunk = static_cast<int>(std::min<size_t>(len - off, 1U << 20));
    int n = ::SSL_write(ssl, data + off, chunk);
    if (n > 0) {
      off += static_cast<size_t>(n);
      continue;
    }
    int err = ::SSL_get_error(ssl, n);
    if (err == SSL_ERROR_WANT_READ) {
      int wr = wait_fd_event(fd, POLLIN, deadline_us, stop_fd);
      if (wr != 0) return wr;
      continue;
    }
    if (err == SSL_ERROR_WANT_WRITE) {
      int wr = wait_fd_event(fd, POLLOUT, deadline_us, stop_fd);
      if (wr != 0) return wr;
      continue;
    }
    return -EPIPE;
  }
  return 0;
}

int sendfile_or_ssl_nb(int sock_fd, SSL *ssl, int file_fd, off_t file_off,
                       size_t len, uint64_t deadline_us, int stop_fd = -1) {
  if (!ssl) {
    return sendfile_all_nb(sock_fd, file_fd, file_off, len, deadline_us,
                           stop_fd);
  }
  off_t off = file_off;
  size_t rem = len;
  std::vector<char> tmp(std::min<size_t>(rem, 256 * 1024));
  while (rem > 0) {
    size_t chunk = std::min(tmp.size(), rem);
    ssize_t rn = ::pread(file_fd, tmp.data(), chunk, off);
    if (rn <= 0) {
      if (rn < 0 && errno == EINTR) continue;
      return rn < 0 ? -errno : -EIO;
    }
    int wr = write_all_nb_io(sock_fd, ssl, tmp.data(), static_cast<size_t>(rn),
                             deadline_us, stop_fd);
    if (wr != 0) return wr;
    off += rn;
    rem -= static_cast<size_t>(rn);
  }
  return 0;
}

int throttle_egress_chunk(size_t chunk_bytes, uint64_t deadline_us, int stop_fd,
                          P2pEgressLimiter *srv_limiter,
                          uint64_t per_resp_mbps) {
  if (srv_limiter && srv_limiter->rate_mbps() > 0) {
    int rc = srv_limiter->acquire(chunk_bytes, deadline_us, stop_fd);
    if (rc != 0) return rc;
  }
  if (per_resp_mbps > 0) {
    const double bps = static_cast<double>(per_resp_mbps) * 1024.0 * 1024.0;
    uint64_t wait_us =
        static_cast<uint64_t>((static_cast<double>(chunk_bytes) * 1e6) / bps);
    if (wait_us > 0) {
      const uint64_t target_us = steady_now_us() + wait_us;
      while (true) {
        const uint64_t now = steady_now_us();
        if (now >= target_us) break;
        if (deadline_us > 0 && now >= deadline_us) return -ETIMEDOUT;
        uint64_t rem_us = target_us - now;
        if (deadline_us > 0 && deadline_us - now < rem_us) {
          rem_us = deadline_us - now;
        }
        int ms = static_cast<int>(
            std::max<uint64_t>(1, std::min<uint64_t>((rem_us + 999ULL) / 1000ULL,
                                                     25ULL)));
        if (stop_fd >= 0) {
          struct pollfd pfd {
            stop_fd, POLLIN, 0
          };
          int pr = ::poll(&pfd, 1, ms);
          if (pr > 0 && (pfd.revents & POLLIN)) {
            char peek = 0;
            if (::recv(stop_fd, &peek, 1, MSG_PEEK) > 0 && peek == 'q') {
              return -ECANCELED;
            }
            // Regular pipe does not support recv(MSG_PEEK); yield cleanly.
            std::this_thread::sleep_for(
                std::chrono::microseconds(std::min<uint64_t>(rem_us, 5000ULL)));
          }
        } else {
          std::this_thread::sleep_for(
              std::chrono::microseconds(std::min<uint64_t>(rem_us, 10000ULL)));
        }
      }
    }
  }
  return 0;
}

int write_all_nb_io_throttled(int fd, SSL *ssl, const char *data, size_t len,
                              uint64_t deadline_us, int stop_fd,
                              P2pEgressLimiter *srv_limiter,
                              uint64_t per_resp_mbps) {
  const bool need_throttle =
      ((srv_limiter && srv_limiter->rate_mbps() > 0) || per_resp_mbps > 0);
  if (!need_throttle) {
    return write_all_nb_io(fd, ssl, data, len, deadline_us, stop_fd);
  }
  static constexpr size_t kThrottleChunk = 64 * 1024;
  size_t off = 0;
  while (off < len) {
    const size_t chunk = std::min(kThrottleChunk, len - off);
    int trc = throttle_egress_chunk(chunk, deadline_us, stop_fd, srv_limiter,
                                    per_resp_mbps);
    if (trc != 0) return trc;
    int wrc =
        write_all_nb_io(fd, ssl, data + off, chunk, deadline_us, stop_fd);
    if (wrc != 0) return wrc;
    off += chunk;
  }
  return 0;
}

int writev_two_nb_io(int fd, SSL *ssl, const char *hdr, size_t hdr_len,
                     const void *body, size_t body_len, uint64_t deadline_us,
                     int stop_fd, P2pEgressLimiter *srv_limiter,
                     uint64_t per_resp_mbps) {
  const bool need_throttle =
      ((srv_limiter && srv_limiter->rate_mbps() > 0) || per_resp_mbps > 0);
  if (ssl || need_throttle) {
    int rc = write_all_nb_io_throttled(fd, ssl, hdr, hdr_len, deadline_us,
                                       stop_fd, srv_limiter, per_resp_mbps);
    if (rc != 0) return rc;
    if (body_len == 0) return 0;
    return write_all_nb_io_throttled(fd, ssl, static_cast<const char *>(body),
                                     body_len, deadline_us, stop_fd,
                                     srv_limiter, per_resp_mbps);
  }
  // True zero-copy plaintext HTTP header + pinned SHM buffer via ::writev()!
  size_t off0 = 0;
  size_t off1 = 0;
  const char *bptr = static_cast<const char *>(body);
  while (off0 < hdr_len || off1 < body_len) {
    struct iovec iov[2];
    int cnt = 0;
    if (off0 < hdr_len) {
      iov[cnt].iov_base = const_cast<char *>(hdr + off0);
      iov[cnt].iov_len = hdr_len - off0;
      ++cnt;
    }
    if (off1 < body_len) {
      iov[cnt].iov_base = const_cast<char *>(bptr + off1);
      iov[cnt].iov_len = body_len - off1;
      ++cnt;
    }
    struct msghdr msg {};
    msg.msg_iov = iov;
    msg.msg_iovlen = static_cast<size_t>(cnt);
    ssize_t n = ::sendmsg(fd, &msg, MSG_NOSIGNAL);
    if (n > 0) {
      size_t adv = static_cast<size_t>(n);
      if (off0 < hdr_len) {
        size_t take = std::min(adv, hdr_len - off0);
        off0 += take;
        adv -= take;
      }
      if (adv > 0 && off1 < body_len) {
        off1 += std::min(adv, body_len - off1);
      }
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      int wr = wait_fd_event(fd, POLLOUT, deadline_us, stop_fd);
      if (wr != 0) return wr;
      continue;
    }
    return n < 0 ? -errno : -EPIPE;
  }
  return 0;
}

int sendfile_or_ssl_nb_throttled(int sock_fd, SSL *ssl, int file_fd,
                                 off_t file_off, size_t len,
                                 uint64_t deadline_us, int stop_fd,
                                 P2pEgressLimiter *srv_limiter,
                                 uint64_t per_resp_mbps) {
  const bool need_throttle =
      ((srv_limiter && srv_limiter->rate_mbps() > 0) || per_resp_mbps > 0);
  if (!need_throttle) {
    return sendfile_or_ssl_nb(sock_fd, ssl, file_fd, file_off, len, deadline_us,
                              stop_fd);
  }
  static constexpr size_t kThrottleChunk = 64 * 1024;
  off_t off = file_off;
  size_t rem = len;
  while (rem > 0) {
    const size_t chunk = std::min(kThrottleChunk, rem);
    int trc = throttle_egress_chunk(chunk, deadline_us, stop_fd, srv_limiter,
                                    per_resp_mbps);
    if (trc != 0) return trc;
    int src = sendfile_or_ssl_nb(sock_fd, ssl, file_fd, off, chunk, deadline_us,
                                 stop_fd);
    if (src != 0) return src;
    off += static_cast<off_t>(chunk);
    rem -= chunk;
  }
  return 0;
}

int read_until_hdr_end_io(int fd, SSL *ssl, std::string *buf,
                          size_t *hdr_end_out, uint64_t deadline_us,
                          int stop_fd = -1) {
  if (!ssl) {
    return read_until_hdr_end(fd, buf, hdr_end_out, deadline_us, stop_fd);
  }
  static constexpr size_t kMaxHeaderBytes = 64 * 1024;
  char tmp[4096];
  while (true) {
    size_t pos = buf->find("\r\n\r\n");
    if (pos != std::string::npos) {
      *hdr_end_out = pos + 4;
      return 0;
    }
    if (buf->size() >= kMaxHeaderBytes) return -E2BIG;
    int n = ::SSL_read(ssl, tmp, static_cast<int>(sizeof(tmp)));
    if (n > 0) {
      buf->append(tmp, static_cast<size_t>(n));
      continue;
    }
    int err = ::SSL_get_error(ssl, n);
    if (err == SSL_ERROR_ZERO_RETURN) return -ECONNRESET;
    if (err == SSL_ERROR_WANT_READ) {
      int wr = wait_fd_event(fd, POLLIN, deadline_us, stop_fd);
      if (wr != 0) return wr;
      continue;
    }
    if (err == SSL_ERROR_WANT_WRITE) {
      int wr = wait_fd_event(fd, POLLOUT, deadline_us, stop_fd);
      if (wr != 0) return wr;
      continue;
    }
    return -ECONNRESET;
  }
}

int read_exact_body_io(int fd, SSL *ssl, std::string *buf, size_t hdr_end,
                       size_t content_len, uint64_t deadline_us,
                       int stop_fd = -1) {
  if (!ssl) {
    return read_exact_body(fd, buf, hdr_end, content_len, deadline_us, stop_fd);
  }
  const size_t total_need = hdr_end + content_len;
  if (buf->size() >= total_need) return 0;
  buf->reserve(total_need);
  char tmp[16384];
  while (buf->size() < total_need) {
    const int want = static_cast<int>(
        std::min<size_t>(sizeof(tmp), total_need - buf->size()));
    int n = ::SSL_read(ssl, tmp, want);
    if (n > 0) {
      buf->append(tmp, static_cast<size_t>(n));
      continue;
    }
    int err = ::SSL_get_error(ssl, n);
    if (err == SSL_ERROR_ZERO_RETURN) return -ECONNRESET;
    if (err == SSL_ERROR_WANT_READ) {
      int wr = wait_fd_event(fd, POLLIN, deadline_us, stop_fd);
      if (wr != 0) return wr;
      continue;
    }
    if (err == SSL_ERROR_WANT_WRITE) {
      int wr = wait_fd_event(fd, POLLOUT, deadline_us, stop_fd);
      if (wr != 0) return wr;
      continue;
    }
    return -ECONNRESET;
  }
  return 0;
}

SSL_CTX *create_p2p_ssl_ctx(const P2pTlsOptions &tls, bool is_server) {
  if (!tls.enabled) return nullptr;
  SSL_CTX *ctx =
      ::SSL_CTX_new(is_server ? ::TLS_server_method() : ::TLS_client_method());
  if (!ctx) return nullptr;
  ::SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

  if (!tls.cert_file.empty()) {
    if (::SSL_CTX_use_certificate_chain_file(ctx, tls.cert_file.c_str()) != 1) {
      LOG_ERROR("P2P TLS failed to load cert_file=`", tls.cert_file);
      ::SSL_CTX_free(ctx);
      return nullptr;
    }
  } else if (is_server) {
    LOG_ERROR("P2P TLS server requires cert_file");
    ::SSL_CTX_free(ctx);
    return nullptr;
  }

  if (!tls.key_file.empty()) {
    if (::SSL_CTX_use_PrivateKey_file(ctx, tls.key_file.c_str(),
                                      SSL_FILETYPE_PEM) != 1 ||
        ::SSL_CTX_check_private_key(ctx) != 1) {
      LOG_ERROR("P2P TLS failed to load/verify key_file=`", tls.key_file);
      ::SSL_CTX_free(ctx);
      return nullptr;
    }
  } else if (is_server) {
    LOG_ERROR("P2P TLS server requires key_file");
    ::SSL_CTX_free(ctx);
    return nullptr;
  }

  if (!tls.ca_file.empty()) {
    if (::SSL_CTX_load_verify_locations(ctx, tls.ca_file.c_str(), nullptr) !=
        1) {
      LOG_ERROR("P2P TLS failed to load ca_file=`", tls.ca_file);
      ::SSL_CTX_free(ctx);
      return nullptr;
    }
  } else if (!is_server && !tls.insecure_skip_verify) {
    ::SSL_CTX_set_default_verify_paths(ctx);
  }

  if (is_server) {
    if (tls.require_client_cert) {
      ::SSL_CTX_set_verify(
          ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    } else {
      ::SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    }
  } else {
    ::SSL_CTX_set_verify(
        ctx, tls.insecure_skip_verify ? SSL_VERIFY_NONE : SSL_VERIFY_PEER,
        nullptr);
  }
  return ctx;
}

// Lazy dynamic Zstd loader (libzstd.so.1) so zero link-flag coupling is needed
// and non-zstd environments seamlessly fall back to built-in LZ4.
struct DynZstd {
  using BoundFn = size_t (*)(size_t);
  using CompFn = size_t (*)(void *, size_t, const void *, size_t, int);
  using DecompFn = size_t (*)(void *, size_t, const void *, size_t);
  using IsErrFn = unsigned (*)(size_t);

  BoundFn compress_bound = nullptr;
  CompFn compress = nullptr;
  DecompFn decompress = nullptr;
  IsErrFn is_error = nullptr;
  bool loaded = false;

  DynZstd() {
    void *h = ::dlopen("libzstd.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (!h) h = ::dlopen("libzstd.so", RTLD_LAZY | RTLD_LOCAL);
    if (!h) return;
    compress_bound = reinterpret_cast<BoundFn>(::dlsym(h, "ZSTD_compressBound"));
    compress = reinterpret_cast<CompFn>(::dlsym(h, "ZSTD_compress"));
    decompress = reinterpret_cast<DecompFn>(::dlsym(h, "ZSTD_decompress"));
    is_error = reinterpret_cast<IsErrFn>(::dlsym(h, "ZSTD_isError"));
    loaded = (compress_bound && compress && decompress && is_error);
  }

  static const DynZstd &global() {
    static DynZstd inst;
    return inst;
  }
};

std::string hex_bytes(const unsigned char *buf, size_t len) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    out.push_back(kHex[(buf[i] >> 4) & 0xF]);
    out.push_back(kHex[buf[i] & 0xF]);
  }
  return out;
}

uint64_t wall_epoch_sec() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
}

std::string compute_p2p_hmac_hex(const std::string &secret,
                                 std::string_view method,
                                 std::string_view target_uri,
                                 std::string_view ts,
                                 std::string_view nonce) {
  std::string msg;
  msg.reserve(method.size() + target_uri.size() + ts.size() + nonce.size() + 4);
  msg.append(method);
  msg.push_back('\n');
  msg.append(target_uri);
  msg.push_back('\n');
  msg.append(ts);
  msg.push_back('\n');
  msg.append(nonce);
  unsigned char mac[EVP_MAX_MD_SIZE];
  unsigned int mac_len = 0;
  if (!::HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
              reinterpret_cast<const unsigned char *>(msg.data()), msg.size(),
              mac, &mac_len) ||
      mac_len == 0) {
    return {};
  }
  return hex_bytes(mac, mac_len);
}

// Parses a DNS wire name (RFC 1035 with compression pointers) into dot string.
bool dns_read_name(const uint8_t *msg, size_t msg_len, size_t *off_io,
                   std::string *name_out) {
  size_t off = *off_io;
  size_t jumped_end = 0;
  bool jumped = false;
  int hops = 0;
  std::string out;
  while (off < msg_len && ++hops < 64) {
    uint8_t len = msg[off];
    if (len == 0) {
      ++off;
      break;
    }
    if ((len & 0xC0u) == 0xC0u) {
      if (off + 1 >= msg_len) return false;
      uint16_t ptr = static_cast<uint16_t>(((len & 0x3Fu) << 8) | msg[off + 1]);
      if (!jumped) {
        jumped_end = off + 2;
        jumped = true;
      }
      if (ptr >= msg_len) return false;
      off = ptr;
      continue;
    }
    ++off;
    if (off + len > msg_len) return false;
    if (!out.empty()) out.push_back('.');
    out.append(reinterpret_cast<const char *>(msg + off), len);
    off += len;
  }
  *off_io = jumped ? jumped_end : off;
  *name_out = std::move(out);
  return true;
}

std::vector<std::string> resolve_dns_srv_records(const std::string &srv_name) {
  std::vector<std::string> out;
  using ResQueryFn = int (*)(const char *, int, int, unsigned char *, int);
  static ResQueryFn fn = []() -> ResQueryFn {
    void *h = ::dlopen("libresolv.so.2", RTLD_LAZY | RTLD_LOCAL);
    if (!h) h = ::dlopen("libresolv.so", RTLD_LAZY | RTLD_LOCAL);
    if (!h) return nullptr;
    auto *p = reinterpret_cast<ResQueryFn>(::dlsym(h, "__res_query"));
    if (!p) p = reinterpret_cast<ResQueryFn>(::dlsym(h, "res_query"));
    return p;
  }();
  if (!fn) return out;

  std::vector<uint8_t> ans(8192);
  // C_IN = 1, T_SRV = 33
  int n = fn(srv_name.c_str(), 1, 33, ans.data(), static_cast<int>(ans.size()));
  if (n < 12) return out;
  const size_t msg_len = static_cast<size_t>(n);
  const uint16_t qdcount =
      static_cast<uint16_t>((ans[4] << 8) | ans[5]);
  const uint16_t ancount =
      static_cast<uint16_t>((ans[6] << 8) | ans[7]);
  size_t off = 12;
  std::string tmp;
  for (uint16_t i = 0; i < qdcount; ++i) {
    if (!dns_read_name(ans.data(), msg_len, &off, &tmp) || off + 4 > msg_len) {
      return out;
    }
    off += 4;
  }
  std::set<std::string> uniq;
  for (uint16_t i = 0; i < ancount; ++i) {
    if (!dns_read_name(ans.data(), msg_len, &off, &tmp) || off + 10 > msg_len) {
      break;
    }
    uint16_t rtype = static_cast<uint16_t>((ans[off] << 8) | ans[off + 1]);
    uint16_t rdlen = static_cast<uint16_t>((ans[off + 8] << 8) | ans[off + 9]);
    off += 10;
    if (off + rdlen > msg_len) break;
    size_t rdata_end = off + rdlen;
    if (rtype == 33 && rdlen >= 7) {
      uint16_t port =
          static_cast<uint16_t>((ans[off + 4] << 8) | ans[off + 5]);
      size_t target_off = off + 6;
      std::string target;
      if (dns_read_name(ans.data(), msg_len, &target_off, &target) &&
          !target.empty() && port > 0) {
        uniq.insert(target + ":" + std::to_string(port));
      }
    }
    off = rdata_end;
  }
  out.assign(uniq.begin(), uniq.end());
  return out;
}

std::string json_escape(std::string_view sv) {
  std::string out;
  out.reserve(sv.size() + 4);
  for (char c : sv) {
    if (c == '"' || c == '\\') {
      out.push_back('\\');
      out.push_back(c);
    } else if (c == '\n') {
      out += "\\n";
    } else if (c == '\r') {
      out += "\\r";
    } else if (c == '\t') {
      out += "\\t";
    } else {
      out.push_back(c);
    }
  }
  return out;
}

}  // namespace

// ==================== Endpoint & URL Utilities ====================

bool parse_host_port(std::string_view addr, std::string *host_out,
                     uint16_t *port_out) {
  addr = trim_ascii(addr);
  if (addr.empty()) return false;
  std::string host;
  std::string_view port_sv;
  if (addr.front() == '[') {
    size_t rb = addr.find(']');
    if (rb == std::string_view::npos || rb + 2 > addr.size() ||
        addr[rb + 1] != ':') {
      return false;
    }
    host = std::string(addr.substr(1, rb - 1));
    port_sv = addr.substr(rb + 2);
  } else {
    size_t colon = addr.rfind(':');
    if (colon == std::string_view::npos) return false;
    host = std::string(addr.substr(0, colon));
    port_sv = addr.substr(colon + 1);
  }
  if (port_sv.empty()) return false;
  uint64_t p = 0;
  for (char c : port_sv) {
    if (c < '0' || c > '9') return false;
    p = p * 10 + static_cast<uint64_t>(c - '0');
    if (p > 65535) return false;
  }
  if (host_out) *host_out = std::move(host);
  if (port_out) *port_out = static_cast<uint16_t>(p);
  return true;
}

std::vector<std::string> parse_addr_list(std::string_view csv) {
  std::vector<std::string> out;
  size_t pos = 0;
  while (pos < csv.size()) {
    size_t sep = csv.find_first_of(",; \t\r\n", pos);
    std::string_view tok = (sep == std::string_view::npos)
                               ? csv.substr(pos)
                               : csv.substr(pos, sep - pos);
    tok = trim_ascii(tok);
    if (!tok.empty()) out.emplace_back(tok);
    if (sep == std::string_view::npos) break;
    pos = sep + 1;
  }
  return out;
}

std::string url_encode(std::string_view s) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(s.size() + 16);
  for (unsigned char c : s) {
    if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('%');
      out.push_back(kHex[c >> 4]);
      out.push_back(kHex[c & 0x0Fu]);
    }
  }
  return out;
}

std::string url_decode(std::string_view s) {
  auto hex_val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
  };
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '%' && i + 2 < s.size()) {
      int hi = hex_val(s[i + 1]);
      int lo = hex_val(s[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
        continue;
      }
    }
    out.push_back(s[i]);
  }
  return out;
}

std::unordered_map<std::string, std::string> parse_query_string(
    std::string_view query) {
  std::unordered_map<std::string, std::string> out;
  size_t pos = 0;
  while (pos < query.size()) {
    size_t amp = query.find('&', pos);
    std::string_view part = (amp == std::string_view::npos)
                                ? query.substr(pos)
                                : query.substr(pos, amp - pos);
    if (!part.empty()) {
      size_t eq = part.find('=');
      if (eq == std::string_view::npos) {
        out[url_decode(part)] = "";
      } else {
        out[url_decode(part.substr(0, eq))] = url_decode(part.substr(eq + 1));
      }
    }
    if (amp == std::string_view::npos) break;
    pos = amp + 1;
  }
  return out;
}

// ==================== P2pBlacklist ====================

void P2pBlacklist::add(const std::string &addr, uint64_t ttl_sec) {
  if (addr.empty()) return;
  uint64_t ttl = ttl_sec > 0 ? ttl_sec : default_ttl_sec_;
  uint64_t exp = steady_now_us() + ttl * 1000000ULL;
  std::lock_guard<std::mutex> lk(mu_);
  entries_[addr] = exp;
}

void P2pBlacklist::remove(const std::string &addr) {
  std::lock_guard<std::mutex> lk(mu_);
  entries_.erase(addr);
}

bool P2pBlacklist::contains(const std::string &addr) const {
  uint64_t now = steady_now_us();
  std::lock_guard<std::mutex> lk(mu_);
  auto it = entries_.find(addr);
  if (it == entries_.end()) return false;
  if (now >= it->second) {
    entries_.erase(it);
    return false;
  }
  return true;
}

std::vector<std::string> P2pBlacklist::active_list() const {
  uint64_t now = steady_now_us();
  std::vector<std::string> out;
  std::lock_guard<std::mutex> lk(mu_);
  for (auto it = entries_.begin(); it != entries_.end();) {
    if (now >= it->second) {
      it = entries_.erase(it);
    } else {
      out.push_back(it->first);
      ++it;
    }
  }
  return out;
}

void P2pBlacklist::clear() {
  std::lock_guard<std::mutex> lk(mu_);
  entries_.clear();
}

// ==================== P2pPeerHealthTracker ====================

bool P2pPeerHealthTracker::record(const std::string &peer, uint64_t latency_us,
                                  bool ok, uint64_t now_override_ms) {
  if (peer.empty()) return false;
  const uint64_t now_ms =
      now_override_ms ? now_override_ms : (steady_now_us() / 1000ULL);
  const bool is_slow = (!ok) || (cfg_.slow_threshold_us > 0 &&
                                 latency_us >= cfg_.slow_threshold_us);

  std::lock_guard<std::mutex> lk(mu_);
  auto it = peers_.find(peer);
  if (it == peers_.end()) {
    if (peers_.size() >= cfg_.max_peers && !peers_.empty()) {
      auto oldest = peers_.begin();
      for (auto pit = peers_.begin(); pit != peers_.end(); ++pit) {
        if (pit->second.last_seen_ms < oldest->second.last_seen_ms) {
          oldest = pit;
        }
      }
      peers_.erase(oldest);
    }
    PeerState ps;
    ps.ewma_us = latency_us;
    ps.window_start_ms = now_ms;
    ps.last_seen_ms = now_ms;
    it = peers_.emplace(peer, ps).first;
  }

  PeerState &st = it->second;
  st.last_seen_ms = now_ms;
  if (st.ewma_us == 0) {
    st.ewma_us = latency_us;
  } else {
    // Fast-adapting EWMA (alpha = 0.25).
    st.ewma_us = (st.ewma_us * 3ULL + latency_us) / 4ULL;
  }

  if (now_ms >= st.window_start_ms + cfg_.window_ms) {
    st.window_start_ms = now_ms;
    st.win_total = 0;
    st.win_slow = 0;
  }

  st.win_total += 1;
  if (is_slow) {
    st.win_slow += 1;
    st.consecutive_slow += 1;
  } else {
    st.consecutive_slow = 0;
  }

  if (cfg_.consecutive_slow_to_eject > 0 &&
      st.consecutive_slow >= cfg_.consecutive_slow_to_eject) {
    return true;
  }
  if (st.win_total >= cfg_.min_samples) {
    const double ratio =
        static_cast<double>(st.win_slow) / static_cast<double>(st.win_total);
    if (ratio >= cfg_.slow_ratio_to_eject) {
      return true;
    }
  }
  return false;
}

bool P2pPeerHealthTracker::is_elevated(const std::string &peer,
                                       uint64_t threshold_us) const {
  if (peer.empty()) return false;
  const uint64_t thr =
      threshold_us > 0 ? threshold_us : (cfg_.slow_threshold_us / 2ULL);
  if (thr == 0) return false;
  std::lock_guard<std::mutex> lk(mu_);
  auto it = peers_.find(peer);
  if (it == peers_.end()) return false;
  return it->second.consecutive_slow > 0 || it->second.ewma_us >= thr;
}

uint64_t P2pPeerHealthTracker::ewma_us(const std::string &peer) const {
  if (peer.empty()) return 0;
  std::lock_guard<std::mutex> lk(mu_);
  auto it = peers_.find(peer);
  return it != peers_.end() ? it->second.ewma_us : 0;
}

void P2pPeerHealthTracker::reset(const std::string &peer) {
  if (peer.empty()) return;
  std::lock_guard<std::mutex> lk(mu_);
  peers_.erase(peer);
}

void P2pPeerHealthTracker::clear() {
  std::lock_guard<std::mutex> lk(mu_);
  peers_.clear();
}

// ==================== P2pSubhealthArbitrator ====================

P2pSubhealthArbitrator::P2pSubhealthArbitrator(const Config &cfg) : cfg_(cfg) {
  if (cfg_.window_ms == 0) cfg_.window_ms = 5000;
  if (cfg_.min_distinct_peers_for_local_slow < 2) {
    cfg_.min_distinct_peers_for_local_slow = 2;
  }
  if (cfg_.min_peer_samples == 0) cfg_.min_peer_samples = 1;
  if (cfg_.consecutive_slow_to_eject == 0) cfg_.consecutive_slow_to_eject = 1;
  if (cfg_.blackhole_min_timeouts == 0) cfg_.blackhole_min_timeouts = 2;
}

P2pSubhealthArbitrator::Verdict P2pSubhealthArbitrator::record_sample(
    const std::string &peer, const std::string &file_key, uint64_t latency_us,
    uint64_t bytes_received, bool ok, bool timed_out,
    uint64_t now_override_ms) {
  if (peer.empty()) return Verdict::kHealthy;
  const uint64_t now_ms =
      now_override_ms > 0 ? now_override_ms : (steady_now_us() / 1000ULL);
  const bool is_slow =
      !ok || timed_out ||
      (cfg_.slow_threshold_us > 0 && latency_us >= cfg_.slow_threshold_us);

  std::lock_guard<std::mutex> lk(mu_);
  if (peers_.size() >= cfg_.max_peers && peers_.find(peer) == peers_.end()) {
    for (auto it = peers_.begin(); it != peers_.end();) {
      if (now_ms > it->second.last_seen_ms + cfg_.window_ms * 4ULL) {
        it = peers_.erase(it);
      } else {
        ++it;
      }
    }
    if (peers_.size() >= cfg_.max_peers && !peers_.empty()) {
      peers_.erase(peers_.begin());
    }
  }

  auto &pw = peers_[peer];
  if (pw.win_start_ms == 0 || now_ms >= pw.win_start_ms + cfg_.window_ms) {
    pw.win_start_ms = now_ms;
    pw.total = 0;
    pw.slow_or_err = 0;
    pw.bytes_received_in_win = 0;
  }
  pw.last_seen_ms = now_ms;
  ++pw.total;
  pw.bytes_received_in_win += bytes_received;
  if (is_slow) {
    ++pw.slow_or_err;
    ++pw.consecutive_slow;
  } else {
    pw.consecutive_slow = 0;
  }
  if ((timed_out || !ok) && bytes_received == 0) {
    ++pw.consecutive_timeouts_zero_bytes;
  } else if (bytes_received > 0 || ok) {
    pw.consecutive_timeouts_zero_bytes = 0;
  }

  if (!file_key.empty() && is_slow) {
    if (files_.size() >= cfg_.max_files &&
        files_.find(file_key) == files_.end()) {
      files_.erase(files_.begin());
    }
    auto &fw = files_[file_key];
    if (fw.win_start_ms == 0 || now_ms >= fw.win_start_ms + cfg_.window_ms) {
      fw.win_start_ms = now_ms;
      fw.slow_peers.clear();
    }
    fw.last_seen_ms = now_ms;
    fw.slow_peers.insert(peer);
  }

  if (!is_slow) return Verdict::kHealthy;

  // Stage 1: LocalClientSlowFilter — check if a majority of distinct active
  // peers/roots are simultaneously slow/failing in the current window!
  uint32_t active_peers = 0;
  uint32_t degraded_peers = 0;
  for (const auto &[paddr, st] : peers_) {
    (void)paddr;
    if (now_ms > st.last_seen_ms + cfg_.window_ms) continue;
    if (st.total == 0) continue;
    ++active_peers;
    const double ratio =
        static_cast<double>(st.slow_or_err) / static_cast<double>(st.total);
    if (ratio >= cfg_.peer_slow_ratio_to_eject || st.consecutive_slow >= 2) {
      ++degraded_peers;
    }
  }
  if (active_peers >= cfg_.min_distinct_peers_for_local_slow &&
      static_cast<double>(degraded_peers) / static_cast<double>(active_peers) >=
          cfg_.local_slow_peer_ratio) {
    local_slow_suppressed_.fetch_add(1, std::memory_order_relaxed);
    return Verdict::kLocalClientSlow;
  }

  // Stage 4 (high-severity fast check): BlackholeArbitrator — zero bytes
  // received across repeated timeouts while sibling peers are healthy!
  if (pw.consecutive_timeouts_zero_bytes >= cfg_.blackhole_min_timeouts &&
      pw.bytes_received_in_win == 0) {
    blackhole_quarantines_.fetch_add(1, std::memory_order_relaxed);
    return Verdict::kQuarantineBlackhole;
  }

  // Stage 2: FileStripeSlowFilter — same file/stripe slow across >= 2 distinct
  // upstream nodes indicates origin slowdown, not node subhealth.
  if (!file_key.empty()) {
    auto fit = files_.find(file_key);
    if (fit != files_.end() &&
        now_ms <= fit->second.last_seen_ms + cfg_.window_ms &&
        fit->second.slow_peers.size() >= 2 &&
        pw.bytes_received_in_win > 0) {
      file_slow_suppressed_.fetch_add(1, std::memory_order_relaxed);
      return Verdict::kFileOriginSlow;
    }
  }

  // Stage 3: PeerSlowArbitrator — node-specific slowness confirmed!
  if (pw.consecutive_slow >= cfg_.consecutive_slow_to_eject) {
    peer_slow_ejections_.fetch_add(1, std::memory_order_relaxed);
    return Verdict::kEjectSlowPeer;
  }
  if (pw.total >= cfg_.min_peer_samples) {
    const double ratio =
        static_cast<double>(pw.slow_or_err) / static_cast<double>(pw.total);
    if (ratio >= cfg_.peer_slow_ratio_to_eject) {
      peer_slow_ejections_.fetch_add(1, std::memory_order_relaxed);
      return Verdict::kEjectSlowPeer;
    }
  }
  return Verdict::kHealthy;
}

void P2pSubhealthArbitrator::reset_peer(const std::string &peer) {
  std::lock_guard<std::mutex> lk(mu_);
  peers_.erase(peer);
}

void P2pSubhealthArbitrator::clear() {
  std::lock_guard<std::mutex> lk(mu_);
  peers_.clear();
  files_.clear();
}

P2pSubhealthArbitrator::Stats P2pSubhealthArbitrator::stats() const {
  Stats s;
  s.local_slow_suppressed =
      local_slow_suppressed_.load(std::memory_order_relaxed);
  s.file_slow_suppressed =
      file_slow_suppressed_.load(std::memory_order_relaxed);
  s.peer_slow_ejections = peer_slow_ejections_.load(std::memory_order_relaxed);
  s.blackhole_quarantines =
      blackhole_quarantines_.load(std::memory_order_relaxed);
  return s;
}

// ==================== AdjacentReadCoalescer ====================

AdjacentReadCoalescer::AdjacentReadCoalescer(const Config &cfg) : cfg_(cfg) {
  if (cfg_.max_coalesce_blocks == 0) cfg_.max_coalesce_blocks = 1;
}

int AdjacentReadCoalescer::fetch_block(const std::string &file_key,
                                       uint64_t block_index,
                                       uint64_t deadline_us,
                                       const BatchFetchFn &batch_fn,
                                       std::string *block_data_out) {
  if (!batch_fn || !block_data_out) return -EINVAL;
  const uint64_t now_us = steady_now_us();
  if (deadline_us > 0 && now_us >= deadline_us) {
    expired_waiters_.fetch_add(1, std::memory_order_relaxed);
    return -ETIMEDOUT;
  }
  total_requests_.fetch_add(1, std::memory_order_relaxed);

  std::shared_ptr<PendingBatch> batch;
  bool is_leader = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto &vec = pending_[file_key];
    for (auto &cand : vec) {
      std::lock_guard<std::mutex> blk(cand->mu);
      if (cand->dispatched) continue;
      const uint64_t new_start = std::min(cand->start_block, block_index);
      const uint64_t new_end = std::max(cand->end_block, block_index);
      const uint64_t span = (new_end - new_start) + 1;
      const bool within_gap =
          (block_index >= cand->start_block && block_index <= cand->end_block) ||
          (block_index > cand->end_block &&
           block_index - cand->end_block <= cfg_.max_gap_blocks + 1) ||
          (block_index < cand->start_block &&
           cand->start_block - block_index <= cfg_.max_gap_blocks + 1);
      if (within_gap && span <= cfg_.max_coalesce_blocks) {
        cand->start_block = new_start;
        cand->end_block = new_end;
        ++cand->waiter_count;
        if (deadline_us > 0 &&
            (cand->min_deadline_us == 0 || deadline_us < cand->min_deadline_us)) {
          cand->min_deadline_us = deadline_us;
        }
        batch = cand;
        coalesced_requests_.fetch_add(1, std::memory_order_relaxed);
        if (span >= cfg_.max_coalesce_blocks) {
          // Batch full -> wake leader immediately.
          cand->cv.notify_all();
        }
        break;
      }
    }
    if (!batch) {
      batch = std::make_shared<PendingBatch>();
      batch->start_block = block_index;
      batch->end_block = block_index;
      batch->min_deadline_us = deadline_us;
      batch->waiter_count = 1;
      vec.push_back(batch);
      is_leader = true;
    }
  }

  if (is_leader) {
    // Micro-batch wait window so adjacent concurrent readers can join cleanly.
    if (cfg_.coalesce_window_us > 0) {
      uint64_t wait_us = cfg_.coalesce_window_us;
      if (deadline_us > 0) {
        const uint64_t cur = steady_now_us();
        if (cur >= deadline_us) {
          wait_us = 0;
        } else {
          wait_us = std::min<uint64_t>(wait_us, (deadline_us - cur) / 4ULL);
        }
      }
      if (wait_us > 0) {
        std::unique_lock<std::mutex> blk(batch->mu);
        batch->cv.wait_for(
            blk, std::chrono::microseconds(wait_us), [&]() {
              return (batch->end_block - batch->start_block + 1) >=
                     cfg_.max_coalesce_blocks;
            });
      }
    }

    uint64_t start_b = 0;
    size_t count = 1;
    uint64_t min_dl = 0;
    size_t waiters = 1;
    {
      std::lock_guard<std::mutex> lk(mu_);
      {
        std::lock_guard<std::mutex> blk(batch->mu);
        batch->dispatched = true;
        start_b = batch->start_block;
        count = static_cast<size_t>((batch->end_block - batch->start_block) + 1);
        min_dl = batch->min_deadline_us;
        waiters = batch->waiter_count;
      }
      auto it = pending_.find(file_key);
      if (it != pending_.end()) {
        auto &vec = it->second;
        vec.erase(std::remove(vec.begin(), vec.end(), batch), vec.end());
        if (vec.empty()) pending_.erase(it);
      }
    }

    if (waiters > 1) {
      coalesced_batches_.fetch_add(1, std::memory_order_relaxed);
      saved_rpcs_.fetch_add(waiters - 1, std::memory_order_relaxed);
    }

    std::vector<std::string> fetched;
    ssize_t rc = batch_fn(start_b, count, min_dl, &fetched);
    {
      std::lock_guard<std::mutex> blk(batch->mu);
      batch->rc = (rc >= 0) ? 0 : static_cast<int>(rc);
      batch->blocks = std::move(fetched);
      batch->done = true;
    }
    batch->cv.notify_all();
  } else {
    std::unique_lock<std::mutex> blk(batch->mu);
    if (deadline_us > 0) {
      const uint64_t cur = steady_now_us();
      if (cur >= deadline_us) {
        expired_waiters_.fetch_add(1, std::memory_order_relaxed);
        return -ETIMEDOUT;
      }
      bool ok = batch->cv.wait_for(
          blk, std::chrono::microseconds(deadline_us - cur),
          [&]() { return batch->done; });
      if (!ok) {
        expired_waiters_.fetch_add(1, std::memory_order_relaxed);
        return -ETIMEDOUT;
      }
    } else {
      batch->cv.wait(blk, [&]() { return batch->done; });
    }
  }

  std::lock_guard<std::mutex> blk(batch->mu);
  if (batch->rc != 0) return batch->rc;
  if (block_index < batch->start_block) return -ENOENT;
  const size_t idx = static_cast<size_t>(block_index - batch->start_block);
  if (idx >= batch->blocks.size() || batch->blocks[idx].empty()) {
    return -ENOENT;
  }
  *block_data_out = batch->blocks[idx];
  return 0;
}

AdjacentReadCoalescer::Stats AdjacentReadCoalescer::stats() const {
  Stats s;
  s.total_requests = total_requests_.load(std::memory_order_relaxed);
  s.coalesced_requests = coalesced_requests_.load(std::memory_order_relaxed);
  s.coalesced_batches = coalesced_batches_.load(std::memory_order_relaxed);
  s.saved_rpcs = saved_rpcs_.load(std::memory_order_relaxed);
  s.expired_waiters = expired_waiters_.load(std::memory_order_relaxed);
  return s;
}

// ==================== P2pConnectionTracer ====================

bool P2pConnectionTracer::get(const std::string &file_key,
                              std::string *upstream_out) const {
  return get(file_key, upstream_out, nullptr);
}

bool P2pConnectionTracer::get(const std::string &file_key,
                              std::string *upstream_out,
                              bool *is_root_out) const {
  uint64_t now = steady_now_us();
  std::lock_guard<std::mutex> lk(mu_);
  auto it = map_.find(file_key);
  if (it == map_.end()) return false;
  if (now >= it->second.expire_us) {
    map_.erase(it);
    return false;
  }
  if (upstream_out) *upstream_out = it->second.upstream;
  if (is_root_out) *is_root_out = it->second.is_root;
  return true;
}

void P2pConnectionTracer::set(const std::string &file_key,
                              const std::string &upstream,
                              uint64_t override_ttl_sec, bool is_root) {
  if (file_key.empty() || upstream.empty()) return;
  const uint64_t ttl = override_ttl_sec > 0 ? override_ttl_sec : ttl_sec_;
  uint64_t exp = steady_now_us() + ttl * 1000000ULL;
  std::lock_guard<std::mutex> lk(mu_);
  if (map_.size() >= max_entries_ && map_.find(file_key) == map_.end()) {
    // Drop expired entries first; if still full, drop arbitrary entry.
    uint64_t now = steady_now_us();
    for (auto it = map_.begin(); it != map_.end();) {
      if (now >= it->second.expire_us) {
        it = map_.erase(it);
      } else {
        ++it;
      }
    }
    if (map_.size() >= max_entries_ && !map_.empty()) {
      map_.erase(map_.begin());
    }
  }
  map_[file_key] = Entry{upstream, exp, is_root};
}

void P2pConnectionTracer::erase(const std::string &file_key) {
  std::lock_guard<std::mutex> lk(mu_);
  map_.erase(file_key);
}

void P2pConnectionTracer::erase_file_prefix(std::string_view file_key_prefix) {
  if (file_key_prefix.empty()) return;
  std::lock_guard<std::mutex> lk(mu_);
  for (auto it = map_.begin(); it != map_.end();) {
    if (it->first.size() >= file_key_prefix.size() &&
        it->first.compare(0, file_key_prefix.size(), file_key_prefix) == 0) {
      it = map_.erase(it);
    } else {
      ++it;
    }
  }
}

void P2pConnectionTracer::erase_upstream(const std::string &dead_upstream) {
  std::lock_guard<std::mutex> lk(mu_);
  for (auto it = map_.begin(); it != map_.end();) {
    if (it->second.upstream == dead_upstream) {
      it = map_.erase(it);
    } else {
      ++it;
    }
  }
}

void P2pConnectionTracer::clear() {
  std::lock_guard<std::mutex> lk(mu_);
  map_.clear();
}

size_t P2pConnectionTracer::size() const {
  std::lock_guard<std::mutex> lk(mu_);
  return map_.size();
}

// ==================== P2pRootSelector ====================

std::string make_stripe_routing_key(const TierCacheKey &key,
                                    uint64_t stripe_bytes,
                                    uint64_t stripe_threshold_bytes) {
  std::string base = key.file_key();
  if (stripe_bytes == 0 || key.block_size == 0 ||
      key.file_size < stripe_threshold_bytes) {
    return base;
  }
  const uint64_t blk_off = key.block_index * key.block_size;
  const uint64_t stripe_id = blk_off / stripe_bytes;
  base += "#s";
  base += std::to_string(stripe_id);
  return base;
}

P2pRootSelector::P2pRootSelector(std::vector<std::string> roots)
    : default_roots_(std::move(roots)) {}

void P2pRootSelector::set_roots(std::vector<std::string> roots) {
  std::lock_guard<std::mutex> lk(mu_);
  default_roots_ = std::move(roots);
}

void P2pRootSelector::add_prefix_group(std::string prefix,
                                       std::vector<std::string> roots) {
  std::lock_guard<std::mutex> lk(mu_);
  prefix_groups_.emplace_back(std::move(prefix), std::move(roots));
}

void P2pRootSelector::clear_prefix_groups() {
  std::lock_guard<std::mutex> lk(mu_);
  prefix_groups_.clear();
}

std::vector<std::string> P2pRootSelector::roots() const {
  std::lock_guard<std::mutex> lk(mu_);
  return default_roots_;
}

std::vector<std::string> P2pRootSelector::all_roots() const {
  std::lock_guard<std::mutex> lk(mu_);
  std::set<std::string> uniq(default_roots_.begin(), default_roots_.end());
  for (const auto &[pfx, grp] : prefix_groups_) {
    (void)pfx;
    uniq.insert(grp.begin(), grp.end());
  }
  return std::vector<std::string>(uniq.begin(), uniq.end());
}

std::vector<std::string> P2pRootSelector::rank_roots(
    std::string_view routing_key, std::string_view path) const {
  std::vector<std::string> cands;
  {
    std::lock_guard<std::mutex> lk(mu_);
    size_t best_len = 0;
    const std::vector<std::string> *chosen = &default_roots_;
    if (!path.empty()) {
      for (const auto &[pfx, grp] : prefix_groups_) {
        if (!pfx.empty() && !grp.empty() && path.size() >= pfx.size() &&
            path.compare(0, pfx.size(), pfx) == 0 && pfx.size() > best_len) {
          best_len = pfx.size();
          chosen = &grp;
        }
      }
    }
    cands = *chosen;
  }
  if (cands.size() <= 1) return cands;

  std::vector<std::pair<uint64_t, std::string>> scored;
  scored.reserve(cands.size());
  for (auto &r : cands) {
    std::string combined;
    combined.reserve(r.size() + routing_key.size() + 1);
    combined.append(r);
    combined.push_back('|');
    combined.append(routing_key);
    uint64_t score = CityHash64(combined.data(), combined.size());
    scored.emplace_back(score, std::move(r));
  }
  std::sort(scored.begin(), scored.end(), [](const auto &a, const auto &b) {
    if (a.first != b.first) return a.first > b.first;
    return a.second < b.second;
  });
  std::vector<std::string> ranked;
  ranked.reserve(scored.size());
  for (auto &p : scored) ranked.push_back(std::move(p.second));
  return ranked;
}

std::string P2pRootSelector::select_root(
    std::string_view routing_key,
    const std::unordered_set<std::string> &blacklist, std::string_view path,
    std::string_view exclude_self, bool allow_blacklisted_fallback) const {
  auto ranked = rank_roots(routing_key, path);
  std::string first_non_self;
  for (const auto &r : ranked) {
    if (!exclude_self.empty() && r == exclude_self) continue;
    if (first_non_self.empty()) first_non_self = r;
    if (blacklist.find(r) == blacklist.end()) {
      return r;
    }
  }
  if (allow_blacklisted_fallback && !first_non_self.empty()) {
    return first_non_self;
  }
  return {};
}

// ==================== P2pTreeManager ====================

P2pTreeManager::P2pTreeManager(Options opts) : opts_(opts) {
  if (opts_.max_direct_children == 0) opts_.max_direct_children = 1;
  if (opts_.max_agent_children == 0) opts_.max_agent_children = 1;
  if (opts_.tree_ttl_sec == 0) opts_.tree_ttl_sec = 60;
  if (opts_.max_trees == 0) opts_.max_trees = 1024;
}

void P2pTreeManager::recompute_depths_locked(FileTree *tree,
                                             const std::string &root_addr,
                                             uint32_t new_depth) {
  std::deque<std::pair<std::string, uint32_t>> q;
  q.emplace_back(root_addr, new_depth);
  std::unordered_set<std::string> seen;
  while (!q.empty()) {
    auto [cur, d] = std::move(q.front());
    q.pop_front();
    if (!seen.insert(cur).second) continue;
    auto it = tree->nodes.find(cur);
    if (it == tree->nodes.end()) continue;
    it->second.depth = d;
    for (const auto &ch : it->second.children) {
      q.emplace_back(ch, d + 1);
    }
  }
}

std::string P2pTreeManager::choose_parent_locked(
    const FileTree &tree, const std::string &client_addr,
    const std::unordered_set<std::string> &exclude, const std::string &domain,
    uint64_t now_us, uint32_t *parent_depth_out,
    size_t *skipped_slow_out) const {
  std::string best_parent;
  bool best_degraded = true;
  uint32_t best_depth = UINT32_MAX;
  uint64_t best_score = UINT64_MAX;
  size_t skipped_slow = 0;

  const uint64_t slow_thr = opts_.slow_parent_latency_us;
  const uint64_t severe_thr = slow_thr > 0 ? (slow_thr * 2ULL) : UINT64_MAX;

  for (const auto &[addr, node] : tree.nodes) {
    if (addr == client_addr || exclude.count(addr) > 0) continue;
    // Domain / AZ / VPC isolation: when domain is set, only peer within the
    // exact same domain so cross-VPC/AZ redirects never occur.
    if (!domain.empty() && node.domain != domain) continue;
    if (domain.empty() && !node.domain.empty()) continue;
    if (node.children.size() >= opts_.max_agent_children) continue;

    uint64_t lat_us = 0;
    uint32_t load_in = 0;
    uint32_t max_in = 16;
    auto hit = agent_health_.find(addr);
    if (hit != agent_health_.end()) {
      if (now_us >= hit->second.updated_us &&
          (now_us - hit->second.updated_us) <= 60ULL * 1000000ULL) {
        lat_us = hit->second.latency_us;
        load_in = hit->second.active_inbound;
        max_in = hit->second.max_inbound > 0 ? hit->second.max_inbound : 16;
      }
    }

    if (lat_us >= severe_thr) {
      ++skipped_slow;
      continue;
    }

    const bool busy =
        opts_.busy_load_percent > 0 &&
        (static_cast<uint64_t>(load_in) * 100ULL >=
         static_cast<uint64_t>(max_in) * opts_.busy_load_percent);
    const bool degraded = busy || (slow_thr > 0 && lat_us >= slow_thr);
    if (degraded) ++skipped_slow;

    const uint64_t score =
        static_cast<uint64_t>(node.children.size()) * 10000ULL +
        static_cast<uint64_t>(load_in) * 2500ULL + (lat_us / 100ULL);

    const bool better =
        best_parent.empty() || (!degraded && best_degraded) ||
        (degraded == best_degraded &&
         (node.depth < best_depth ||
          (node.depth == best_depth && score < best_score)));
    if (better) {
      best_degraded = degraded;
      best_depth = node.depth;
      best_score = score;
      best_parent = addr;
    }
  }
  if (skipped_slow_out) *skipped_slow_out = skipped_slow;
  if (parent_depth_out) *parent_depth_out = best_depth;
  return best_parent;
}

void P2pTreeManager::detach_node_and_reparent_locked(
    FileTree *tree, const std::string &node_addr, uint64_t now_us,
    std::vector<std::string> *reparented_out) {
  auto it = tree->nodes.find(node_addr);
  if (it == tree->nodes.end()) return;

  // 1. Detach `node_addr` from its own parent (or Root's direct_children).
  if (it->second.parent.empty()) {
    auto &dc = tree->direct_children;
    dc.erase(std::remove(dc.begin(), dc.end(), node_addr), dc.end());
  } else {
    auto pit = tree->nodes.find(it->second.parent);
    if (pit != tree->nodes.end()) {
      auto &ch = pit->second.children;
      ch.erase(std::remove(ch.begin(), ch.end(), node_addr), ch.end());
    }
  }

  // 2. Save direct children in arrival order (warmer caches stay closer to
  // Root — eic-p2p Tree::erase / HList semantics) and erase ONLY `node_addr`,
  // keeping each surviving child's own downstream subtree intact!
  std::vector<std::string> orphaned_children = std::move(it->second.children);
  tree->nodes.erase(it);

  // 3. Re-parent each surviving child (first promoting into free Root direct
  // slots, otherwise attaching to the healthiest surviving peer outside its
  // own subtree to guarantee cycle-freedom).
  for (const auto &ch_addr : orphaned_children) {
    auto cit = tree->nodes.find(ch_addr);
    if (cit == tree->nodes.end()) continue;

    // Collect `ch_addr` + all of its descendants to avoid creating cycles.
    std::unordered_set<std::string> subtree_set;
    std::deque<std::string> bfs;
    bfs.push_back(ch_addr);
    while (!bfs.empty()) {
      std::string cur = std::move(bfs.front());
      bfs.pop_front();
      if (!subtree_set.insert(cur).second) continue;
      auto sub_it = tree->nodes.find(cur);
      if (sub_it == tree->nodes.end()) continue;
      for (const auto &gc : sub_it->second.children) bfs.push_back(gc);
    }

    if (tree->direct_children.size() < opts_.max_direct_children) {
      cit->second.parent.clear();
      tree->direct_children.push_back(ch_addr);
      recompute_depths_locked(tree, ch_addr, 1);
    } else {
      uint32_t pdepth = 1;
      std::string new_parent = choose_parent_locked(
          *tree, ch_addr, subtree_set, cit->second.domain, now_us, &pdepth,
          nullptr);
      if (!new_parent.empty()) {
        cit->second.parent = new_parent;
        tree->nodes[new_parent].children.push_back(ch_addr);
        recompute_depths_locked(tree, ch_addr, pdepth + 1);
      } else {
        // No healthy peer capacity -> promote directly under Root.
        cit->second.parent.clear();
        tree->direct_children.push_back(ch_addr);
        recompute_depths_locked(tree, ch_addr, 1);
      }
    }
    if (reparented_out) reparented_out->push_back(ch_addr);
  }
  total_heals_.fetch_add(1, std::memory_order_relaxed);
}

void P2pTreeManager::prune_expired_locked(uint64_t now_us) {
  const uint64_t ttl_us = opts_.tree_ttl_sec * 1000000ULL;
  while (!lru_.empty()) {
    const std::string &oldest = lru_.back();
    auto it = trees_.find(oldest);
    if (it == trees_.end()) {
      lru_.pop_back();
      continue;
    }
    if (trees_.size() > opts_.max_trees ||
        (now_us >= it->second.last_access_us &&
         now_us - it->second.last_access_us >= ttl_us)) {
      trees_.erase(it);
      lru_.pop_back();
    } else {
      break;
    }
  }
}

P2pTreeManager::RouteDecision P2pTreeManager::route_request(
    const std::string &file_key, const std::string &client_addr,
    const std::vector<std::string> &blacklist, const std::string &domain,
    bool rearrange) {
  RouteDecision dec;
  if (file_key.empty()) return dec;

  const uint64_t now_us = steady_now_us();
  std::unordered_set<std::string> bl(blacklist.begin(), blacklist.end());

  std::lock_guard<std::mutex> lk(mu_);
  prune_expired_locked(now_us);

  auto it = trees_.find(file_key);
  if (it == trees_.end()) {
    lru_.push_front(file_key);
    FileTree ft;
    ft.last_access_us = now_us;
    ft.lru_it = lru_.begin();
    it = trees_.emplace(file_key, std::move(ft)).first;
  } else {
    it->second.last_access_us = now_us;
    lru_.splice(lru_.begin(), lru_, it->second.lru_it);
  }

  FileTree &tree = it->second;

  // Apply reported blacklist to heal broken branches via re-parenting
  // (eic-p2p Tree::erase merge semantics — preserves surviving subtrees!).
  for (const auto &dead : blacklist) {
    if (!dead.empty() && tree.nodes.count(dead) > 0) {
      detach_node_and_reparent_locked(&tree, dead, now_us);
    }
  }

  if (client_addr.empty()) {
    return dec;  // Anonymous / direct client served by Root.
  }
  agent_heartbeats_us_[client_addr] = now_us;

  // Case 1: Client is already present in this file's tree.
  auto nit = tree.nodes.find(client_addr);
  if (nit != tree.nodes.end()) {
    nit->second.last_seen_us = now_us;
    if (!domain.empty()) nit->second.domain = domain;
    if (!rearrange) {
      if (nit->second.parent.empty()) {
        dec.redirect = false;
        dec.assigned_depth = 1;
        return dec;
      }
      const std::string &p = nit->second.parent;
      if (bl.count(p) == 0 && tree.nodes.count(p) > 0 &&
          (domain.empty() || tree.nodes[p].domain == domain)) {
        dec.redirect = true;
        dec.redirect_to = p;
        dec.assigned_depth = nit->second.depth;
        total_redirects_.fetch_add(1, std::memory_order_relaxed);
        return dec;
      }
    }
    // Existing parent disappeared, blacklisted, or caller requested rearrange.
    detach_node_and_reparent_locked(&tree, client_addr, now_us);
  }

  // Case 2: Root still has free direct child slots (per-domain fairness when
  // domain is set: count direct children in the same domain).
  size_t same_domain_direct = 0;
  if (domain.empty()) {
    same_domain_direct = tree.direct_children.size();
  } else {
    for (const auto &dc : tree.direct_children) {
      auto dcit = tree.nodes.find(dc);
      if (dcit != tree.nodes.end() && dcit->second.domain == domain) {
        ++same_domain_direct;
      }
    }
  }
  if (same_domain_direct < opts_.max_direct_children) {
    TreeNode node;
    node.addr = client_addr;
    node.parent.clear();
    node.domain = domain;
    node.depth = 1;
    node.last_seen_us = now_us;
    tree.direct_children.push_back(client_addr);
    tree.nodes[client_addr] = std::move(node);
    dec.redirect = false;
    dec.assigned_depth = 1;
    return dec;
  }

  // Case 3: Root direct fan-out saturated -> pick healthiest non-blacklisted
  // same-domain parent Agent with free child capacity.
  uint32_t best_depth = 1;
  size_t skipped_slow = 0;
  std::string best_parent = choose_parent_locked(
      tree, client_addr, bl, domain, now_us, &best_depth, &skipped_slow);
  if (skipped_slow > 0) {
    slow_parent_skips_.fetch_add(skipped_slow, std::memory_order_relaxed);
  }

  if (!best_parent.empty()) {
    TreeNode node;
    node.addr = client_addr;
    node.parent = best_parent;
    node.domain = domain;
    node.depth = best_depth + 1;
    node.last_seen_us = now_us;
    tree.nodes[best_parent].children.push_back(client_addr);
    tree.nodes[client_addr] = std::move(node);
    dec.redirect = true;
    dec.redirect_to = best_parent;
    dec.assigned_depth = best_depth + 1;
    total_redirects_.fetch_add(1, std::memory_order_relaxed);
    return dec;
  }

  // Tree fully saturated across all Agents (or all candidates severely slow)
  // -> serve directly from Root rather than cascading slow hops or deadlocking.
  dec.redirect = false;
  dec.assigned_depth = 1;
  return dec;
}

void P2pTreeManager::report_node_failed(const std::string &node_addr,
                                        const std::string &file_key) {
  if (node_addr.empty()) return;
  const uint64_t now_us = steady_now_us();
  std::lock_guard<std::mutex> lk(mu_);
  agent_heartbeats_us_.erase(node_addr);
  agent_health_.erase(node_addr);
  if (!file_key.empty()) {
    auto it = trees_.find(file_key);
    if (it != trees_.end()) {
      detach_node_and_reparent_locked(&it->second, node_addr, now_us);
    }
    return;
  }
  for (auto &[fk, tree] : trees_) {
    (void)fk;
    if (tree.nodes.count(node_addr) > 0) {
      detach_node_and_reparent_locked(&tree, node_addr, now_us);
    }
  }
}

void P2pTreeManager::record_heartbeat(const std::string &agent_addr) {
  if (agent_addr.empty()) return;
  std::lock_guard<std::mutex> lk(mu_);
  agent_heartbeats_us_[agent_addr] = steady_now_us();
}

void P2pTreeManager::record_heartbeat(const std::string &agent_addr,
                                      const AgentHealth &health) {
  if (agent_addr.empty()) return;
  const uint64_t now_us = steady_now_us();
  std::lock_guard<std::mutex> lk(mu_);
  agent_heartbeats_us_[agent_addr] = now_us;
  AgentHealth h = health;
  h.updated_us = now_us;
  agent_health_[agent_addr] = h;
}

bool P2pTreeManager::is_severely_degraded(const AgentHealth &health) const {
  return opts_.slow_parent_latency_us > 0 &&
         health.latency_us >= opts_.slow_parent_latency_us * 2ULL;
}

size_t P2pTreeManager::detach_degraded_parent(
    const std::string &agent_addr,
    std::vector<std::string> *affected_children_out) {
  if (agent_addr.empty()) return 0;
  const uint64_t now_us = steady_now_us();
  std::unordered_set<std::string> unique_children;
  std::lock_guard<std::mutex> lk(mu_);
  for (auto &[fk, tree] : trees_) {
    (void)fk;
    auto nit = tree.nodes.find(agent_addr);
    if (nit == tree.nodes.end() || nit->second.children.empty()) continue;
    std::vector<std::string> reparented;
    detach_node_and_reparent_locked(&tree, agent_addr, now_us, &reparented);
    for (const auto &ch : reparented) {
      if (!ch.empty() && ch != agent_addr) unique_children.insert(ch);
    }
  }
  if (affected_children_out) {
    affected_children_out->assign(unique_children.begin(),
                                  unique_children.end());
  }
  return unique_children.size();
}

size_t P2pTreeManager::prune_idle_agents(uint64_t max_idle_sec) {
  if (max_idle_sec == 0) return 0;
  const uint64_t now_us = steady_now_us();
  const uint64_t cutoff_us = max_idle_sec * 1000000ULL;
  std::vector<std::string> stale;
  std::lock_guard<std::mutex> lk(mu_);
  for (auto it = agent_heartbeats_us_.begin();
       it != agent_heartbeats_us_.end();) {
    if (now_us >= it->second && (now_us - it->second) >= cutoff_us) {
      stale.push_back(it->first);
      agent_health_.erase(it->first);
      it = agent_heartbeats_us_.erase(it);
    } else {
      ++it;
    }
  }
  for (const auto &dead : stale) {
    for (auto &[fk, tree] : trees_) {
      (void)fk;
      if (tree.nodes.count(dead) > 0) {
        detach_node_and_reparent_locked(&tree, dead, now_us);
      }
    }
  }
  return stale.size();
}

void P2pTreeManager::invalidate_file_key(const std::string &file_key) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = trees_.find(file_key);
  if (it != trees_.end()) {
    lru_.erase(it->second.lru_it);
    trees_.erase(it);
  }
}

void P2pTreeManager::invalidate_file_prefix(std::string_view file_key_prefix) {
  if (file_key_prefix.empty()) return;
  std::lock_guard<std::mutex> lk(mu_);
  for (auto it = trees_.begin(); it != trees_.end();) {
    if (it->first.size() >= file_key_prefix.size() &&
        it->first.compare(0, file_key_prefix.size(), file_key_prefix) == 0) {
      lru_.erase(it->second.lru_it);
      it = trees_.erase(it);
    } else {
      ++it;
    }
  }
}

size_t P2pTreeManager::active_tree_count() const {
  std::lock_guard<std::mutex> lk(mu_);
  return trees_.size();
}

size_t P2pTreeManager::active_agent_count() const {
  std::lock_guard<std::mutex> lk(mu_);
  return agent_heartbeats_us_.size();
}

std::vector<std::string> P2pTreeManager::active_agent_addrs() const {
  std::lock_guard<std::mutex> lk(mu_);
  std::set<std::string> addrs;
  for (const auto &[addr, ts] : agent_heartbeats_us_) {
    (void)ts;
    if (!addr.empty()) addrs.insert(addr);
  }
  for (const auto &[fk, tree] : trees_) {
    (void)fk;
    for (const auto &[addr, node] : tree.nodes) {
      (void)node;
      if (!addr.empty()) addrs.insert(addr);
    }
  }
  return std::vector<std::string>(addrs.begin(), addrs.end());
}

std::string P2pTreeManager::topology_json() const {
  std::lock_guard<std::mutex> lk(mu_);
  std::ostringstream os;
  os << "{\"max_direct_children\":" << opts_.max_direct_children
     << ",\"max_agent_children\":" << opts_.max_agent_children
     << ",\"active_trees\":" << trees_.size()
     << ",\"active_agents\":" << agent_heartbeats_us_.size()
     << ",\"total_redirects\":" << total_redirects()
     << ",\"total_heals\":" << total_heals()
     << ",\"slow_parent_skips\":" << slow_parent_skips() << ",\"trees\":{";
  bool first_t = true;
  for (const auto &[fk, tree] : trees_) {
    if (!first_t) os << ",";
    first_t = false;
    os << "\"" << json_escape(fk) << "\":{\"direct_children\":[";
    for (size_t i = 0; i < tree.direct_children.size(); ++i) {
      if (i > 0) os << ",";
      os << "\"" << json_escape(tree.direct_children[i]) << "\"";
    }
    os << "],\"nodes\":{";
    bool first_n = true;
    for (const auto &[addr, n] : tree.nodes) {
      if (!first_n) os << ",";
      first_n = false;
      os << "\"" << json_escape(addr) << "\":{\"parent\":\""
         << json_escape(n.parent) << "\",\"depth\":" << n.depth
         << ",\"children\":[";
      for (size_t j = 0; j < n.children.size(); ++j) {
        if (j > 0) os << ",";
        os << "\"" << json_escape(n.children[j]) << "\"";
      }
      os << "]}";
    }
    os << "}}";
  }
  os << "}}";
  return os.str();
}

// ==================== Wire Compression, HMAC Auth & DNS Discovery ===========

P2pWireCompress parse_p2p_wire_compress(std::string_view s) {
  std::string l = to_lower_ascii(trim_ascii(s));
  if (l == "auto") return P2pWireCompress::kAuto;
  if (l == "lz4") return P2pWireCompress::kLz4;
  if (l == "zstd" || l == "zst") return P2pWireCompress::kZstd;
  return P2pWireCompress::kOff;
}

const char *p2p_wire_compress_name(P2pWireCompress m) {
  switch (m) {
    case P2pWireCompress::kAuto:
      return "auto";
    case P2pWireCompress::kLz4:
      return "lz4";
    case P2pWireCompress::kZstd:
      return "zstd";
    case P2pWireCompress::kOff:
    default:
      return "off";
  }
}

// ==================== CompressInflightLimiter ====================

uint64_t CompressInflightLimiter::steady_now_ms() {
  return steady_now_us() / 1000ULL;
}

uint32_t &CompressInflightLimiter::tl_inflight() {
  thread_local uint32_t count = 0;
  return count;
}

CompressInflightLimiter::CompressInflightLimiter(const Config &cfg)
    : cfg_(cfg) {}

CompressInflightLimiter &CompressInflightLimiter::global() {
  static CompressInflightLimiter inst;
  return inst;
}

void CompressInflightLimiter::configure(const Config &cfg) {
  cfg_ = cfg;
}

bool CompressInflightLimiter::is_silent_mode_active(
    uint64_t now_override_ms) const {
  const uint64_t until = silent_until_ms_.load(std::memory_order_acquire);
  if (until == 0) return false;
  const uint64_t now =
      now_override_ms > 0 ? now_override_ms : steady_now_ms();
  return now < until;
}

CompressInflightLimiter::AcquireGuard CompressInflightLimiter::try_acquire(
    uint64_t now_override_ms) {
  if (is_silent_mode_active(now_override_ms)) {
    bypassed_silent_.fetch_add(1, std::memory_order_relaxed);
    return AcquireGuard(nullptr, BypassReason::kSilentBreaker);
  }
  uint32_t &tl = tl_inflight();
  if (cfg_.max_thread_inflight > 0 && tl >= cfg_.max_thread_inflight) {
    bypassed_thread_.fetch_add(1, std::memory_order_relaxed);
    return AcquireGuard(nullptr, BypassReason::kThreadInflight);
  }
  if (cfg_.max_global_inflight > 0) {
    uint32_t cur = active_global_.load(std::memory_order_relaxed);
    while (true) {
      if (cur >= cfg_.max_global_inflight) {
        bypassed_global_.fetch_add(1, std::memory_order_relaxed);
        return AcquireGuard(nullptr, BypassReason::kGlobalInflight);
      }
      if (active_global_.compare_exchange_weak(cur, cur + 1,
                                               std::memory_order_acq_rel,
                                               std::memory_order_relaxed)) {
        break;
      }
    }
  } else {
    active_global_.fetch_add(1, std::memory_order_acq_rel);
  }
  ++tl;
  admitted_.fetch_add(1, std::memory_order_relaxed);
  return AcquireGuard(this, BypassReason::kNone);
}

void CompressInflightLimiter::AcquireGuard::release() {
  if (!owner_) return;
  auto *o = owner_;
  owner_ = nullptr;
  o->release_one(has_duration_, recorded_us_);
}

void CompressInflightLimiter::release_one(bool has_duration,
                                          uint64_t duration_us) {
  uint32_t &tl = tl_inflight();
  if (tl > 0) --tl;
  active_global_.fetch_sub(1, std::memory_order_acq_rel);

  if (has_duration && cfg_.slow_compress_us > 0) {
    if (duration_us >= cfg_.slow_compress_us) {
      slow_events_.fetch_add(1, std::memory_order_relaxed);
      const uint32_t c =
          consecutive_slow_.fetch_add(1, std::memory_order_acq_rel) + 1;
      if (cfg_.consecutive_slow_to_trip > 0 &&
          c >= cfg_.consecutive_slow_to_trip) {
        consecutive_slow_.store(0, std::memory_order_release);
        silent_until_ms_.store(steady_now_ms() + cfg_.silent_cooldown_ms,
                               std::memory_order_release);
        breaker_trips_.fetch_add(1, std::memory_order_relaxed);
      }
    } else {
      consecutive_slow_.store(0, std::memory_order_release);
    }
  }
}

void CompressInflightLimiter::reset() {
  consecutive_slow_.store(0, std::memory_order_release);
  silent_until_ms_.store(0, std::memory_order_release);
  admitted_.store(0, std::memory_order_relaxed);
  bypassed_thread_.store(0, std::memory_order_relaxed);
  bypassed_global_.store(0, std::memory_order_relaxed);
  bypassed_silent_.store(0, std::memory_order_relaxed);
  slow_events_.store(0, std::memory_order_relaxed);
  breaker_trips_.store(0, std::memory_order_relaxed);
}

CompressInflightLimiter::Stats CompressInflightLimiter::stats(
    uint64_t now_override_ms) const {
  Stats s;
  s.active_global_inflight = active_global_.load(std::memory_order_relaxed);
  s.admitted = admitted_.load(std::memory_order_relaxed);
  s.bypassed_thread_inflight = bypassed_thread_.load(std::memory_order_relaxed);
  s.bypassed_global_inflight = bypassed_global_.load(std::memory_order_relaxed);
  s.bypassed_silent_breaker = bypassed_silent_.load(std::memory_order_relaxed);
  s.slow_events = slow_events_.load(std::memory_order_relaxed);
  s.breaker_trips = breaker_trips_.load(std::memory_order_relaxed);
  s.silent_mode_active = is_silent_mode_active(now_override_ms);
  return s;
}

P2pWireCompress p2p_wire_compress_adaptive(const void *src, size_t src_len,
                                           P2pWireCompress mode,
                                           std::string_view accept_encoding,
                                           std::string *out_wire,
                                           uint32_t min_saving_pct) {
  if (!src || !out_wire || src_len < 4096 || mode == P2pWireCompress::kOff) {
    return P2pWireCompress::kOff;
  }

  // UniStore CompressInflightLimiter + Silent Health Breaker: bypass straight
  // to raw wire payload when CPU compression concurrency saturates or trips!
  auto comp_guard = CompressInflightLimiter::global().try_acquire();
  if (comp_guard.bypassed()) {
    return P2pWireCompress::kOff;
  }
  const uint64_t comp_t0_us = steady_now_us();

  std::string acc = to_lower_ascii(accept_encoding);
  const bool allow_zstd =
      acc.empty() || acc.find("zstd") != std::string::npos;
  const bool allow_lz4 =
      acc.empty() || acc.find("lz4") != std::string::npos;

  // Quick dual-region (head + mid) entropy probe: skip compression immediately
  // on random/encrypted/media/quantized-weight blobs with near-zero CPU cost!
  const auto *bytes = static_cast<const uint8_t *>(src);
  if (!clouddrive::lz4_is_compressible_sample(bytes, src_len)) {
    return P2pWireCompress::kOff;
  }
  if (src_len >= 16384 && mode == P2pWireCompress::kAuto) {
    // Also probe the middle 4 KiB window so files with an ASCII header
    // followed by compressed/encrypted payload don't waste 1 MiB Zstd CPU!
    if (!clouddrive::lz4_is_compressible_sample(bytes + (src_len / 2), 4096)) {
      return P2pWireCompress::kOff;
    }
  }

  // Auto mode enforces >= 25% wire savings (avoiding marginal CPU burn on
  // 100GbE links); explicit kLz4/kZstd keeps >= 10% threshold.
  const uint32_t eff_min_save =
      min_saving_pct > 0
          ? std::min<uint32_t>(min_saving_pct, 90u)
          : (mode == P2pWireCompress::kAuto ? 25u : 10u);
  const size_t max_keep_bytes =
      (src_len * static_cast<size_t>(100u - eff_min_save)) / 100u;

  P2pWireCompress chosen = P2pWireCompress::kOff;
  auto run_compress = [&]() {
    const bool try_zstd =
        (mode == P2pWireCompress::kZstd || mode == P2pWireCompress::kAuto) &&
        allow_zstd && DynZstd::global().loaded;
    if (try_zstd) {
      const auto &zs = DynZstd::global();
      size_t bound = zs.compress_bound(src_len);
      std::string buf(bound, '\0');
      size_t csz =
          zs.compress(buf.data(), buf.size(), src, src_len, /*level=*/1);
      if (!zs.is_error(csz) && csz > 0 && csz <= max_keep_bytes) {
        buf.resize(csz);
        *out_wire = std::move(buf);
        chosen = P2pWireCompress::kZstd;
        return;
      }
      if (mode == P2pWireCompress::kZstd) return;
    }

    if ((mode == P2pWireCompress::kLz4 || mode == P2pWireCompress::kAuto ||
         mode == P2pWireCompress::kZstd) &&
        allow_lz4) {
      size_t bound = clouddrive::lz4_compress_bound(src_len);
      std::string buf(bound, '\0');
      size_t csz = 0;
      if (clouddrive::lz4_compress_block(
              bytes, src_len, reinterpret_cast<uint8_t *>(buf.data()),
              buf.size(), &csz) == 0 &&
          csz > 0 && csz <= max_keep_bytes) {
        buf.resize(csz);
        *out_wire = std::move(buf);
        chosen = P2pWireCompress::kLz4;
      }
    }
  };

  // Coroutine Compute Offload Invariant: when invoked on a Photon coroutine
  // with a large block (>= 256 KiB), offload CPU-bound compression off the
  // vCPU event loop onto ComputeOffloadPool!
  if (photon::CURRENT != nullptr && src_len >= 256ULL * 1024ULL) {
    (void)ComputeOffloadPool::global().run_or_offload(
        src_len, ComputeOffloadPool::Priority::kNormal, /*deadline_us=*/0,
        run_compress);
  } else {
    run_compress();
  }

  comp_guard.record_duration_us(steady_now_us() - comp_t0_us);
  return chosen;
}

int p2p_wire_decompress(std::string_view encoding, const void *wire,
                        size_t wire_len, size_t raw_len, std::string *out_raw) {
  if (!wire || !out_raw || raw_len > 64ULL * 1024 * 1024) return -EINVAL;
  std::string enc = to_lower_ascii(trim_ascii(encoding));
  if (enc == "lz4") {
    std::string dst(raw_len, '\0');
    size_t out_n = 0;
    if (clouddrive::lz4_decompress_block(
            static_cast<const uint8_t *>(wire), wire_len,
            reinterpret_cast<uint8_t *>(dst.data()), dst.size(), &out_n) != 0 ||
        out_n != raw_len) {
      return -EIO;
    }
    *out_raw = std::move(dst);
    return 0;
  }
  if (enc == "zstd" || enc == "zst") {
    const auto &zs = DynZstd::global();
    if (!zs.loaded) return -ENOTSUP;
    std::string dst(raw_len, '\0');
    size_t n = zs.decompress(dst.data(), dst.size(), wire, wire_len);
    if (zs.is_error(n) || n != raw_len) return -EIO;
    *out_raw = std::move(dst);
    return 0;
  }
  return -EINVAL;
}

void sign_p2p_request(const std::string &secret, std::string_view method,
                      std::string_view target_uri,
                      std::vector<std::pair<std::string, std::string>> *headers,
                      uint64_t override_epoch_sec) {
  if (secret.empty() || !headers) return;
  const uint64_t ts =
      override_epoch_sec > 0 ? override_epoch_sec : wall_epoch_sec();
  unsigned char rnd[8];
  if (::RAND_bytes(rnd, sizeof(rnd)) != 1) {
    uint64_t fallback = steady_now_us() ^ (ts * 0x9e3779b97f4a7c15ULL);
    std::memcpy(rnd, &fallback, sizeof(rnd));
  }
  std::string ts_str = std::to_string(ts);
  std::string nonce = hex_bytes(rnd, sizeof(rnd));
  std::string sig =
      compute_p2p_hmac_hex(secret, method, target_uri, ts_str, nonce);
  headers->emplace_back("X-Ossfs2-P2P-Ts", std::move(ts_str));
  headers->emplace_back("X-Ossfs2-P2P-Nonce", std::move(nonce));
  headers->emplace_back("X-Ossfs2-P2P-Sig", std::move(sig));
}

P2pAuthVerifier::P2pAuthVerifier(std::string secret, bool require_hmac,
                                 uint64_t max_skew_sec, size_t max_nonces)
    : secret_(std::move(secret)),
      require_hmac_(require_hmac),
      max_skew_sec_(max_skew_sec > 0 ? max_skew_sec : 60),
      max_nonces_(max_nonces > 0 ? max_nonces : 65536) {}

bool P2pAuthVerifier::verify(const P2pHttpRequest &req,
                             uint64_t override_epoch_sec) {
  if (secret_.empty()) return true;

  const std::string sig = req.header("x-ossfs2-p2p-sig");
  const std::string ts_s = req.header("x-ossfs2-p2p-ts");
  const std::string nonce = req.header("x-ossfs2-p2p-nonce");

  if (!sig.empty() && !ts_s.empty() && !nonce.empty()) {
    char *endp = nullptr;
    unsigned long long ts_val = std::strtoull(ts_s.c_str(), &endp, 10);
    if (!endp || *endp != '\0') {
      rejected_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    const uint64_t now =
        override_epoch_sec > 0 ? override_epoch_sec : wall_epoch_sec();
    const uint64_t diff = (now >= ts_val) ? (now - ts_val) : (ts_val - now);
    if (diff > max_skew_sec_) {
      rejected_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    std::string target_uri = req.path;
    if (!req.query.empty()) {
      target_uri.push_back('?');
      target_uri.append(req.query);
    }
    std::string expected =
        compute_p2p_hmac_hex(secret_, req.method, target_uri, ts_s, nonce);
    if (expected.size() != sig.size() ||
        ::CRYPTO_memcmp(expected.data(), sig.data(), expected.size()) != 0) {
      rejected_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }

    // Bounded anti-replay nonce cache: reject duplicate (ts:nonce) replays!
    std::string replay_key = ts_s + ":" + nonce;
    std::lock_guard<std::mutex> lk(mu_);
    const uint64_t expire_cutoff =
        (now > max_skew_sec_ * 2) ? (now - max_skew_sec_ * 2) : 0ULL;
    while (!nonce_order_.empty() &&
           (nonce_order_.front().second < expire_cutoff ||
            nonce_order_.size() >= max_nonces_)) {
      seen_nonces_.erase(nonce_order_.front().first);
      nonce_order_.pop_front();
    }
    if (!seen_nonces_.insert(replay_key).second) {
      replay_rejected_.fetch_add(1, std::memory_order_relaxed);
      rejected_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    nonce_order_.emplace_back(std::move(replay_key), now);
    return true;
  }

  // Backward-compatible legacy static header when require_hmac == false.
  if (!require_hmac_) {
    const std::string legacy = req.header("x-ossfs2-p2p-auth");
    if (legacy.size() == secret_.size() &&
        ::CRYPTO_memcmp(legacy.data(), secret_.data(), secret_.size()) == 0) {
      return true;
    }
  }
  rejected_.fetch_add(1, std::memory_order_relaxed);
  return false;
}

std::vector<std::string> resolve_p2p_roots_from_dns(std::string_view spec) {
  std::string trimmed(trim_ascii(spec));
  if (trimmed.empty()) return {};

  // 1. "srv:_ossfs2-root._tcp.cluster.local" -> RFC 2782 DNS SRV lookup
  if (trimmed.size() > 4 &&
      to_lower_ascii(trimmed.substr(0, 4)) == "srv:") {
    return resolve_dns_srv_records(trimmed.substr(4));
  }

  // 2. "dns:headless.svc.cluster.local:19000" -> K8s Headless multi-A/AAAA
  if (trimmed.size() > 4 &&
      to_lower_ascii(trimmed.substr(0, 4)) == "dns:") {
    std::string hp = trimmed.substr(4);
    std::string host;
    uint16_t port = 0;
    if (!parse_host_port(hp, &host, &port) || host.empty() || port == 0) {
      return {};
    }
    struct addrinfo hints {};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    struct addrinfo *res = nullptr;
    std::string port_s = std::to_string(port);
    if (::getaddrinfo(host.c_str(), port_s.c_str(), &hints, &res) != 0 ||
        !res) {
      return {};
    }
    std::set<std::string> addrs;
    for (struct addrinfo *rp = res; rp != nullptr; rp = rp->ai_next) {
      char ipbuf[INET6_ADDRSTRLEN] = {};
      if (rp->ai_family == AF_INET) {
        auto *s4 = reinterpret_cast<struct sockaddr_in *>(rp->ai_addr);
        if (::inet_ntop(AF_INET, &s4->sin_addr, ipbuf, sizeof(ipbuf))) {
          addrs.insert(std::string(ipbuf) + ":" + port_s);
        }
      } else if (rp->ai_family == AF_INET6) {
        auto *s6 = reinterpret_cast<struct sockaddr_in6 *>(rp->ai_addr);
        if (::inet_ntop(AF_INET6, &s6->sin6_addr, ipbuf, sizeof(ipbuf))) {
          addrs.insert("[" + std::string(ipbuf) + "]:" + port_s);
        }
      }
    }
    ::freeaddrinfo(res);
    return std::vector<std::string>(addrs.begin(), addrs.end());
  }

  // 2b. "file:<path>" -> watched local / ConfigMap / YAML / newline rootlist
  if (trimmed.size() > 5 &&
      to_lower_ascii(trimmed.substr(0, 5)) == "file:") {
    return load_roots_backup_file(trimmed.substr(5));
  }

  // 3. Plain static CSV list fallback.
  return parse_addr_list(trimmed);
}

int save_roots_backup_file(const std::string &path,
                           const std::vector<std::string> &roots) {
  if (path.empty() || roots.empty()) return -EINVAL;
  std::string body;
  for (const auto &r : roots) {
    if (r.empty()) continue;
    body.append(r);
    body.push_back('\n');
  }
  if (body.empty()) return -EINVAL;

  static std::atomic<uint64_t> tmp_seq{0};
  const std::string tmp =
      path + ".tmp." + std::to_string(::getpid()) + "." +
      std::to_string(tmp_seq.fetch_add(1, std::memory_order_relaxed));
  int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_SYNC,
                  0644);
  if (fd < 0) return -errno;
  size_t off = 0;
  while (off < body.size()) {
    ssize_t n = ::write(fd, body.data() + off, body.size() - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      int err = -errno;
      ::close(fd);
      ::unlink(tmp.c_str());
      return err;
    }
    off += static_cast<size_t>(n);
  }
  ::close(fd);
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    int err = -errno;
    ::unlink(tmp.c_str());
    return err;
  }
  return 0;
}

std::vector<std::string> load_roots_backup_file(const std::string &path) {
  if (path.empty()) return {};
  int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return {};
  std::string content;
  char buf[4096];
  ssize_t n = 0;
  while ((n = ::read(fd, buf, sizeof(buf))) > 0) {
    content.append(buf, static_cast<size_t>(n));
    if (content.size() > 1024 * 1024) break;
  }
  ::close(fd);

  std::vector<std::string> out;
  std::unordered_set<std::string> seen;
  size_t pos = 0;
  while (pos < content.size()) {
    size_t nl = content.find('\n', pos);
    if (nl == std::string::npos) nl = content.size();
    std::string_view line(content.data() + pos, nl - pos);
    pos = nl + 1;
    // Strip inline `#` comment and optional YAML `- ` list prefix.
    size_t hash = line.find('#');
    if (hash != std::string_view::npos) line = line.substr(0, hash);
    line = trim_ascii(line);
    if (line.size() >= 2 && line[0] == '-' &&
        (line[1] == ' ' || line[1] == '\t')) {
      line = trim_ascii(line.substr(2));
    }
    if (line.empty()) continue;
    for (auto &addr : parse_addr_list(line)) {
      if (!addr.empty() && seen.insert(addr).second) {
        out.push_back(std::move(addr));
      }
    }
  }
  return out;
}

bool is_wildcard_host(std::string_view host) {
  return host.empty() || host == "0.0.0.0" || host == "::" || host == "[::]" ||
         host == "*";
}

namespace {
std::string probe_udp_local_ip(std::string_view remote_host, uint16_t port) {
  if (remote_host.empty() || port == 0) return {};
  struct addrinfo hints {};
  hints.ai_socktype = SOCK_DGRAM;
  hints.ai_family = AF_UNSPEC;
  struct addrinfo *res = nullptr;
  std::string ps = std::to_string(port);
  std::string rh(remote_host);
  if (::getaddrinfo(rh.c_str(), ps.c_str(), &hints, &res) != 0 || !res) {
    return {};
  }
  std::string ip_out;
  for (struct addrinfo *rp = res; rp != nullptr; rp = rp->ai_next) {
    int fd = ::socket(rp->ai_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) continue;
    if (::connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) {
      struct sockaddr_storage local {};
      socklen_t llen = sizeof(local);
      if (::getsockname(fd, reinterpret_cast<struct sockaddr *>(&local),
                        &llen) == 0) {
        char buf[INET6_ADDRSTRLEN] = {};
        if (local.ss_family == AF_INET) {
          auto *s4 = reinterpret_cast<struct sockaddr_in *>(&local);
          if (::inet_ntop(AF_INET, &s4->sin_addr, buf, sizeof(buf))) {
            ip_out = buf;
          }
        } else if (local.ss_family == AF_INET6) {
          auto *s6 = reinterpret_cast<struct sockaddr_in6 *>(&local);
          if (::inet_ntop(AF_INET6, &s6->sin6_addr, buf, sizeof(buf))) {
            ip_out = buf;
          }
        }
      }
    }
    ::close(fd);
    if (!ip_out.empty() && !is_wildcard_host(ip_out)) break;
  }
  ::freeaddrinfo(res);
  return ip_out;
}
}  // namespace

std::string resolve_routable_advertise_addr(
    const std::string &explicit_adv, const std::string &bound_addr,
    const std::vector<std::string> &peer_hints) {
  if (!explicit_adv.empty()) {
    std::string eh;
    uint16_t ep = 0;
    if (!parse_host_port(explicit_adv, &eh, &ep) || !is_wildcard_host(eh)) {
      return explicit_adv;
    }
  }
  if (bound_addr.empty()) return explicit_adv;

  std::string bhost;
  uint16_t bport = 0;
  if (!parse_host_port(bound_addr, &bhost, &bport) || bport == 0) {
    return bound_addr;
  }
  if (!is_wildcard_host(bhost)) {
    return bound_addr;
  }

  auto format_hp = [bport](const std::string &ip) -> std::string {
    if (ip.find(':') != std::string::npos && ip.front() != '[') {
      return "[" + ip + "]:" + std::to_string(bport);
    }
    return ip + ":" + std::to_string(bport);
  };

  // 1. Check explicit environment variable override (K8s downward API POD_IP).
  if (const char *env_ip = std::getenv("OSSFS2_P2P_ADVERTISE_IP")) {
    std::string s(trim_ascii(env_ip));
    if (!s.empty() && !is_wildcard_host(s)) return format_hp(s);
  }

  // 2. UDP route probe toward first known Root/peer hint.
  for (const auto &hint : peer_hints) {
    std::string hh;
    uint16_t hp = 0;
    if (parse_host_port(hint, &hh, &hp) && !is_wildcard_host(hh) && hp > 0) {
      std::string probed = probe_udp_local_ip(hh, hp);
      if (!probed.empty()) return format_hp(probed);
    }
  }

  // 3. Fallback UDP route probe against well-known public IP (no packets sent).
  std::string probed = (bhost == "::" || bhost == "[::]")
                           ? probe_udp_local_ip("2606:4700:4700::1111", 80)
                           : probe_udp_local_ip("1.1.1.1", 80);
  if (!probed.empty()) return format_hp(probed);

  return bound_addr;
}

std::vector<std::pair<std::string, std::vector<std::string>>>
parse_p2p_prefix_groups(std::string_view spec) {
  std::vector<std::pair<std::string, std::vector<std::string>>> out;
  size_t pos = 0;
  while (pos < spec.size()) {
    size_t semi = spec.find(';', pos);
    if (semi == std::string_view::npos) semi = spec.size();
    std::string_view item = trim_ascii(spec.substr(pos, semi - pos));
    pos = semi + 1;
    if (item.empty()) continue;
    size_t eq = item.find('=');
    if (eq == std::string_view::npos || eq == 0 || eq + 1 >= item.size()) {
      continue;
    }
    std::string pfx(trim_ascii(item.substr(0, eq)));
    auto roots = parse_addr_list(item.substr(eq + 1));
    if (!pfx.empty() && !roots.empty()) {
      out.emplace_back(std::move(pfx), std::move(roots));
    }
  }
  return out;
}

bool p2p_gzip_compress(std::string_view in, std::string *out) {
  if (!out) return false;
  out->clear();
  z_stream zs{};
  if (::deflateInit2(&zs, Z_BEST_SPEED, Z_DEFLATED, 15 + 16, 8,
                     Z_DEFAULT_STRATEGY) != Z_OK) {
    return false;
  }
  zs.next_in =
      reinterpret_cast<Bytef *>(const_cast<char *>(in.data()));
  zs.avail_in = static_cast<uInt>(in.size());
  char buf[16384];
  int ret = Z_OK;
  do {
    zs.next_out = reinterpret_cast<Bytef *>(buf);
    zs.avail_out = static_cast<uInt>(sizeof(buf));
    ret = ::deflate(&zs, Z_FINISH);
    if (ret == Z_STREAM_ERROR) {
      ::deflateEnd(&zs);
      out->clear();
      return false;
    }
    size_t have = sizeof(buf) - zs.avail_out;
    if (have > 0) out->append(buf, have);
  } while (ret != Z_STREAM_END);
  ::deflateEnd(&zs);
  return true;
}

int parse_http_byte_range(std::string_view range_hdr, uint64_t total_size,
                          uint64_t *start_out, uint64_t *end_out) {
  range_hdr = trim_ascii(range_hdr);
  if (range_hdr.empty()) {
    if (start_out) *start_out = 0;
    if (end_out) *end_out = total_size > 0 ? (total_size - 1) : 0;
    return 0;
  }
  if (total_size == 0) return -ERANGE;
  std::string lower = to_lower_ascii(range_hdr);
  if (lower.rfind("bytes=", 0) != 0) return -ERANGE;
  std::string_view spec = trim_ascii(std::string_view(lower).substr(6));
  // Single range only (if comma-separated multi-range, take first or reject).
  size_t comma = spec.find(',');
  if (comma != std::string_view::npos) spec = trim_ascii(spec.substr(0, comma));
  size_t dash = spec.find('-');
  if (dash == std::string_view::npos) return -ERANGE;

  std::string_view a = trim_ascii(spec.substr(0, dash));
  std::string_view b = trim_ascii(spec.substr(dash + 1));
  auto parse_u64 = [](std::string_view sv, uint64_t *v) -> bool {
    if (sv.empty()) return false;
    std::string s(sv);
    char *ep = nullptr;
    errno = 0;
    unsigned long long n = std::strtoull(s.c_str(), &ep, 10);
    if (errno != 0 || ep != s.c_str() + s.size()) return false;
    *v = static_cast<uint64_t>(n);
    return true;
  };

  uint64_t start = 0;
  uint64_t end = total_size - 1;
  if (a.empty()) {
    // Suffix range: bytes=-N
    uint64_t suffix = 0;
    if (!parse_u64(b, &suffix) || suffix == 0) return -ERANGE;
    start = (suffix >= total_size) ? 0 : (total_size - suffix);
    end = total_size - 1;
  } else {
    if (!parse_u64(a, &start) || start >= total_size) return -ERANGE;
    if (!b.empty()) {
      if (!parse_u64(b, &end) || end < start) return -ERANGE;
      if (end >= total_size) end = total_size - 1;
    } else {
      end = total_size - 1;
    }
  }
  if (start_out) *start_out = start;
  if (end_out) *end_out = end;
  return 1;
}

// ==================== P2pEgressLimiter & P2pScopeBreaker =====================

P2pEgressLimiter::P2pEgressLimiter(uint64_t rate_mbps)
    : rate_mbps_(rate_mbps), last_refill_us_(steady_now_us()) {
  if (rate_mbps > 0) {
    const double bps = static_cast<double>(rate_mbps) * 1024.0 * 1024.0;
    tokens_bytes_ = std::max<double>(bps * 0.1, 65536.0);
  }
}

void P2pEgressLimiter::set_rate_mbps(uint64_t rate_mbps) {
  std::lock_guard<std::mutex> lk(mu_);
  rate_mbps_.store(rate_mbps, std::memory_order_release);
  last_refill_us_ = steady_now_us();
  if (rate_mbps > 0) {
    const double bps = static_cast<double>(rate_mbps) * 1024.0 * 1024.0;
    tokens_bytes_ = std::max<double>(bps * 0.1, 65536.0);
  }
}

int P2pEgressLimiter::acquire(size_t bytes, uint64_t deadline_us,
                              int stop_fd) {
  const uint64_t mbps = rate_mbps_.load(std::memory_order_acquire);
  if (mbps == 0 || bytes == 0) return 0;

  while (true) {
    uint64_t wait_us = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      const uint64_t cur_mbps = rate_mbps_.load(std::memory_order_relaxed);
      if (cur_mbps == 0) return 0;
      const double bps = static_cast<double>(cur_mbps) * 1024.0 * 1024.0;
      const double max_burst = std::max<double>(bps * 0.25, 262144.0);
      const uint64_t now = steady_now_us();
      if (now > last_refill_us_) {
        const double added =
            bps * static_cast<double>(now - last_refill_us_) / 1e6;
        tokens_bytes_ = std::min(max_burst, tokens_bytes_ + added);
        last_refill_us_ = now;
      }
      if (tokens_bytes_ >= static_cast<double>(bytes)) {
        tokens_bytes_ -= static_cast<double>(bytes);
        return 0;
      }
      const double deficit = static_cast<double>(bytes) - tokens_bytes_;
      tokens_bytes_ = 0.0;
      wait_us = static_cast<uint64_t>((deficit * 1e6) / bps);
      if (wait_us == 0) wait_us = 1000;
      throttled_events_.fetch_add(1, std::memory_order_relaxed);
      throttled_bytes_.fetch_add(bytes, std::memory_order_relaxed);
    }
    const uint64_t target = steady_now_us() + wait_us;
    while (true) {
      const uint64_t now = steady_now_us();
      if (now >= target) return 0;
      if (deadline_us > 0 && now >= deadline_us) return -ETIMEDOUT;
      uint64_t rem = target - now;
      if (deadline_us > 0 && deadline_us - now < rem) rem = deadline_us - now;
      std::this_thread::sleep_for(
          std::chrono::microseconds(std::min<uint64_t>(rem, 10000ULL)));
      (void)stop_fd;
    }
  }
}

P2pScopeBreaker::P2pScopeBreaker(std::string_view spec) {
  if (!spec.empty()) (void)update_rules(spec);
}

int P2pScopeBreaker::update_rules(std::string_view spec) {
  std::vector<Rule> parsed;
  size_t pos = 0;
  while (pos < spec.size()) {
    size_t semi = spec.find(';', pos);
    if (semi == std::string_view::npos) semi = spec.size();
    std::string_view item = trim_ascii(spec.substr(pos, semi - pos));
    pos = semi + 1;
    if (item.empty()) continue;
    size_t eq = item.rfind('=');
    if (eq == std::string_view::npos || eq == 0 || eq + 1 >= item.size()) {
      continue;
    }
    std::string_view pat = trim_ascii(item.substr(0, eq));
    std::string_view val_sv = trim_ascii(item.substr(eq + 1));
    if (pat.empty() || val_sv.empty()) continue;
    char *ep = nullptr;
    std::string val_s(val_sv);
    unsigned long long mbps = std::strtoull(val_s.c_str(), &ep, 10);
    if (ep != val_s.c_str() + val_s.size()) continue;

    Rule r;
    r.limit_mbps = static_cast<uint64_t>(mbps);
    if (pat.size() >= 3 && pat.substr(0, 3) == "re:") {
      r.is_regex = true;
      r.raw_pattern = std::string(pat.substr(3));
    } else if (!pat.empty() && pat.front() == '^') {
      r.is_regex = true;
      r.raw_pattern = std::string(pat);
    } else {
      r.is_regex = false;
      r.raw_pattern = std::string(pat);
    }
    if (r.is_regex) {
      auto *rx = new regex_t();
      if (::regcomp(rx, r.raw_pattern.c_str(), REG_EXTENDED | REG_NOSUB) != 0) {
        delete rx;
        continue;
      }
      r.compiled = std::shared_ptr<regex_t>(rx, [](regex_t *p) {
        if (p) {
          ::regfree(p);
          delete p;
        }
      });
    }
    parsed.push_back(std::move(r));
  }
  std::lock_guard<std::mutex> lk(mu_);
  rules_ = std::move(parsed);
  return 0;
}

size_t P2pScopeBreaker::rule_count() const {
  std::lock_guard<std::mutex> lk(mu_);
  return rules_.size();
}

bool P2pScopeBreaker::evaluate(std::string_view scope, std::string_view path,
                               uint64_t *rate_limit_mbps_out) {
  if (rate_limit_mbps_out) *rate_limit_mbps_out = 0;
  std::lock_guard<std::mutex> lk(mu_);
  if (rules_.empty()) return true;

  std::string full_key;
  if (!scope.empty()) {
    full_key.reserve(scope.size() + 1 + path.size());
    full_key.append(scope);
    full_key.push_back(':');
    full_key.append(path);
  }
  const std::string path_s(path);

  uint64_t min_cap = 0;
  for (const auto &r : rules_) {
    bool matched = false;
    if (r.is_regex) {
      matched =
          r.compiled &&
          (::regexec(r.compiled.get(), path_s.c_str(), 0, nullptr, 0) == 0 ||
           (!full_key.empty() &&
            ::regexec(r.compiled.get(), full_key.c_str(), 0, nullptr, 0) == 0));
    } else {
      matched =
          (path.size() >= r.raw_pattern.size() &&
           path.compare(0, r.raw_pattern.size(), r.raw_pattern) == 0) ||
          (!full_key.empty() && full_key.size() >= r.raw_pattern.size() &&
           full_key.compare(0, r.raw_pattern.size(), r.raw_pattern) == 0);
    }
    if (!matched) continue;
    if (r.limit_mbps == 0) {
      blocked_requests_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    if (min_cap == 0 || r.limit_mbps < min_cap) min_cap = r.limit_mbps;
  }
  if (min_cap > 0) {
    throttled_requests_.fetch_add(1, std::memory_order_relaxed);
    if (rate_limit_mbps_out) *rate_limit_mbps_out = min_cap;
  }
  return true;
}

// ==================== P2pHttpClient ====================

P2pHttpClient::P2pHttpClient(uint64_t timeout_ms, size_t max_idle_per_peer,
                             P2pTlsOptions tls)
    : timeout_ms_(timeout_ms > 0 ? timeout_ms : 500),
      max_idle_per_peer_(max_idle_per_peer > 0 ? max_idle_per_peer : 16),
      tls_(std::move(tls)) {
  if (tls_.enabled) {
    ssl_ctx_ = create_p2p_ssl_ctx(tls_, /*is_server=*/false);
  }
}

P2pHttpClient::~P2pHttpClient() {
  close_all();
  if (ssl_ctx_) {
    ::SSL_CTX_free(ssl_ctx_);
    ssl_ctx_ = nullptr;
  }
}

void P2pHttpClient::close_conn(int fd, ssl_st *ssl) {
  if (ssl) {
    ::SSL_shutdown(ssl);
    ::SSL_free(ssl);
  }
  if (fd >= 0) ::close(fd);
}

int P2pHttpClient::connect_peer(const std::string &peer_addr,
                                uint64_t timeout_ms, ssl_st **ssl_out) {
  if (ssl_out) *ssl_out = nullptr;
  if (tls_.enabled && !ssl_ctx_) return -EPROTO;

  const uint64_t deadline = steady_now_us() + timeout_ms * 1000ULL;

  // Unix domain socket fast path ("unix:/path/to.sock"): zero DNS/TCP cost.
  if (peer_addr.rfind("unix:", 0) == 0 && peer_addr.size() > 5) {
    const std::string sock_path = peer_addr.substr(5);
    struct sockaddr_un un {};
    if (sock_path.size() >= sizeof(un.sun_path)) return -ENAMETOOLONG;
    un.sun_family = AF_UNIX;
    std::memcpy(un.sun_path, sock_path.data(), sock_path.size());
    int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    int cr = ::connect(fd, reinterpret_cast<struct sockaddr *>(&un), sizeof(un));
    if (cr != 0) {
      if (errno == EINPROGRESS) {
        int wr = wait_fd_event(fd, POLLOUT, deadline);
        if (wr != 0) {
          ::close(fd);
          return wr;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 ||
            so_err != 0) {
          ::close(fd);
          return so_err != 0 ? -so_err : -ECONNREFUSED;
        }
      } else {
        int err = -errno;
        ::close(fd);
        return err;
      }
    }
    if (ssl_ctx_) {
      SSL *ssl = ::SSL_new(ssl_ctx_);
      if (!ssl) {
        ::close(fd);
        return -ENOMEM;
      }
      ::SSL_set_fd(ssl, fd);
      int hrc = ssl_handshake_nb(ssl, fd, /*is_server=*/false, deadline);
      if (hrc != 0) {
        ::SSL_free(ssl);
        ::close(fd);
        return hrc;
      }
      tls_handshakes_.fetch_add(1, std::memory_order_relaxed);
      if (ssl_out) *ssl_out = ssl;
    }
    return fd;
  }

  std::string host;
  uint16_t port = 0;
  if (!parse_host_port(peer_addr, &host, &port) || port == 0) {
    return -EINVAL;
  }
  if (host.empty()) host = "127.0.0.1";

  // Resolve target addresses: numeric IP literals bypass getaddrinfo() with
  // zero syscalls; DNS hostnames use a 30s TTL cache.
  std::vector<CachedAddr> addrs;
  bool is_numeric_ip = false;
  {
    struct in_addr v4 {};
    struct in6_addr v6 {};
    if (::inet_pton(AF_INET, host.c_str(), &v4) == 1) {
      is_numeric_ip = true;
      CachedAddr ca;
      struct sockaddr_in s4 {};
      s4.sin_family = AF_INET;
      s4.sin_port = htons(port);
      s4.sin_addr = v4;
      std::memcpy(ca.storage, &s4, sizeof(s4));
      ca.addrlen = sizeof(s4);
      ca.family = AF_INET;
      ca.socktype = SOCK_STREAM;
      ca.protocol = IPPROTO_TCP;
      addrs.push_back(ca);
    } else if (::inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
      is_numeric_ip = true;
      CachedAddr ca;
      struct sockaddr_in6 s6 {};
      s6.sin6_family = AF_INET6;
      s6.sin6_port = htons(port);
      s6.sin6_addr = v6;
      std::memcpy(ca.storage, &s6, sizeof(s6));
      ca.addrlen = sizeof(s6);
      ca.family = AF_INET6;
      ca.socktype = SOCK_STREAM;
      ca.protocol = IPPROTO_TCP;
      addrs.push_back(ca);
    }
  }

  if (!is_numeric_ip) {
    static constexpr uint64_t kDnsCacheTtlUs = 30ULL * 1000000ULL;
    const uint64_t now_us = steady_now_us();
    bool cache_hit = false;
    {
      std::lock_guard<std::mutex> lk(dns_cache_mu_);
      auto it = dns_cache_.find(peer_addr);
      if (it != dns_cache_.end() && now_us < it->second.expire_us &&
          !it->second.addrs.empty()) {
        addrs = it->second.addrs;
        cache_hit = true;
      }
    }
    if (cache_hit) {
      dns_cache_hits_.fetch_add(1, std::memory_order_relaxed);
    } else {
      dns_cache_misses_.fetch_add(1, std::memory_order_relaxed);
      struct addrinfo hints {};
      hints.ai_socktype = SOCK_STREAM;
      hints.ai_family = AF_UNSPEC;
      struct addrinfo *res = nullptr;
      std::string port_str = std::to_string(port);
      int gai = ::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
      if (gai != 0 || !res) return -EHOSTUNREACH;
      for (struct addrinfo *rp = res; rp != nullptr; rp = rp->ai_next) {
        if (rp->ai_addrlen > sizeof(CachedAddr::storage)) continue;
        CachedAddr ca;
        std::memcpy(ca.storage, rp->ai_addr, rp->ai_addrlen);
        ca.addrlen = static_cast<uint32_t>(rp->ai_addrlen);
        ca.family = rp->ai_family;
        ca.socktype = rp->ai_socktype;
        ca.protocol = rp->ai_protocol;
        addrs.push_back(ca);
      }
      ::freeaddrinfo(res);
      if (addrs.empty()) return -EHOSTUNREACH;
      std::lock_guard<std::mutex> lk(dns_cache_mu_);
      if (dns_cache_.size() >= 4096) dns_cache_.clear();
      dns_cache_[peer_addr] = DnsCacheEntry{addrs, now_us + kDnsCacheTtlUs};
    }
  }

  int last_err = -ECONNREFUSED;
  int connected_fd = -1;

  for (const auto &ca : addrs) {
    int fd = ::socket(ca.family,
                      ca.socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                      ca.protocol);
    if (fd < 0) {
      last_err = -errno;
      continue;
    }
    set_tcp_nodelay(fd);
    set_tcp_keepalive(fd);
    int cr = ::connect(fd, reinterpret_cast<const struct sockaddr *>(ca.storage),
                       static_cast<socklen_t>(ca.addrlen));
    if (cr == 0) {
      connected_fd = fd;
      break;
    }
    if (errno == EINPROGRESS) {
      int wr = wait_fd_event(fd, POLLOUT, deadline);
      if (wr == 0) {
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 &&
            so_err == 0) {
          connected_fd = fd;
          break;
        }
        last_err = so_err != 0 ? -so_err : -ECONNREFUSED;
      } else {
        last_err = wr;
      }
    } else {
      last_err = -errno;
    }
    ::close(fd);
  }
  if (connected_fd < 0) return last_err;

  if (ssl_ctx_) {
    SSL *ssl = ::SSL_new(ssl_ctx_);
    if (!ssl) {
      ::close(connected_fd);
      return -ENOMEM;
    }
    ::SSL_set_fd(ssl, connected_fd);
    if (!is_numeric_ip) {
      ::SSL_set_tlsext_host_name(ssl, host.c_str());
    }
    int hrc = ssl_handshake_nb(ssl, connected_fd, /*is_server=*/false, deadline);
    if (hrc != 0) {
      ::SSL_free(ssl);
      ::close(connected_fd);
      return hrc;
    }
    tls_handshakes_.fetch_add(1, std::memory_order_relaxed);
    if (ssl_out) *ssl_out = ssl;
  }
  return connected_fd;
}

P2pHttpClient::PooledSocket P2pHttpClient::borrow_socket(
    const std::string &peer_addr, bool *reused) {
  static constexpr uint64_t kMaxIdleUs = 25ULL * 1000000ULL;
  const uint64_t now = steady_now_us();
  std::lock_guard<std::mutex> lk(pool_mu_);
  auto it = pool_.find(peer_addr);
  if (it == pool_.end()) return PooledSocket{};
  auto &dq = it->second;
  while (!dq.empty()) {
    PooledSocket ps = dq.back();
    dq.pop_back();
    if (now >= ps.last_used_us && (now - ps.last_used_us) > kMaxIdleUs) {
      close_conn(ps.fd, ps.ssl);
      continue;
    }
    *reused = true;
    return ps;
  }
  return PooledSocket{};
}

void P2pHttpClient::return_socket(const std::string &peer_addr, int fd,
                                  ssl_st *ssl) {
  if (fd < 0) return;
  std::lock_guard<std::mutex> lk(pool_mu_);
  auto &dq = pool_[peer_addr];
  while (dq.size() >= max_idle_per_peer_) {
    close_conn(dq.front().fd, dq.front().ssl);
    dq.pop_front();
  }
  dq.push_back(PooledSocket{fd, ssl, steady_now_us()});
}

void P2pHttpClient::drop_peer_connections(const std::string &peer_addr) {
  std::lock_guard<std::mutex> lk(pool_mu_);
  auto it = pool_.find(peer_addr);
  if (it != pool_.end()) {
    for (auto &ps : it->second) close_conn(ps.fd, ps.ssl);
    pool_.erase(it);
  }
}

void P2pHttpClient::close_all() {
  std::lock_guard<std::mutex> lk(pool_mu_);
  for (auto &[peer, dq] : pool_) {
    (void)peer;
    for (auto &ps : dq) close_conn(ps.fd, ps.ssl);
  }
  pool_.clear();
}

int P2pHttpClient::finish_read_response(int fd, ssl_st *ssl,
                                        uint64_t deadline_us,
                                        P2pHttpResponse *resp,
                                        bool *peer_wants_close,
                                        bool is_head) {
  std::string raw_resp;
  size_t hdr_end = 0;
  int rr = read_until_hdr_end_io(fd, ssl, &raw_resp, &hdr_end, deadline_us);
  if (rr != 0) return rr;

  // Parse status line + headers.
  resp->status = 0;
  resp->status_text.clear();
  resp->headers.clear();
  resp->body.clear();

  size_t line_end = raw_resp.find("\r\n");
  if (line_end == std::string::npos || line_end >= hdr_end) return -EPROTO;
  std::string_view status_line(raw_resp.data(), line_end);
  size_t sp1 = status_line.find(' ');
  if (sp1 == std::string_view::npos) return -EPROTO;
  size_t sp2 = status_line.find(' ', sp1 + 1);
  std::string_view code_sv = (sp2 == std::string_view::npos)
                                 ? status_line.substr(sp1 + 1)
                                 : status_line.substr(sp1 + 1, sp2 - sp1 - 1);
  resp->status = std::atoi(std::string(code_sv).c_str());
  if (sp2 != std::string_view::npos) {
    resp->status_text = std::string(status_line.substr(sp2 + 1));
  }

  size_t pos = line_end + 2;
  size_t content_len = 0;
  bool has_content_len = false;
  *peer_wants_close = false;

  while (pos + 2 < hdr_end) {
    size_t next = raw_resp.find("\r\n", pos);
    if (next == std::string::npos || next >= hdr_end) break;
    std::string_view line(raw_resp.data() + pos, next - pos);
    size_t colon = line.find(':');
    if (colon != std::string_view::npos) {
      std::string k = to_lower_ascii(trim_ascii(line.substr(0, colon)));
      std::string v(trim_ascii(line.substr(colon + 1)));
      if (k == "content-length") {
        content_len = static_cast<size_t>(std::strtoull(v.c_str(), nullptr, 10));
        has_content_len = true;
      } else if (k == "connection") {
        if (to_lower_ascii(v).find("close") != std::string::npos) {
          *peer_wants_close = true;
        }
      }
      resp->headers[std::move(k)] = std::move(v);
    }
    pos = next + 2;
  }

  if (!is_head && has_content_len && content_len > 0) {
    int br = read_exact_body_io(fd, ssl, &raw_resp, hdr_end, content_len,
                                deadline_us);
    if (br != 0) return br;
    resp->body.assign(raw_resp.data() + hdr_end, content_len);
  }
  return 0;
}

int P2pHttpClient::do_exchange(int fd, ssl_st *ssl, const std::string &raw_req,
                               uint64_t deadline_us, P2pHttpResponse *resp,
                               bool *peer_wants_close, bool is_head) {
  int wr = write_all_nb_io(fd, ssl, raw_req.data(), raw_req.size(), deadline_us);
  if (wr != 0) return wr;
  return finish_read_response(fd, ssl, deadline_us, resp, peer_wants_close,
                              is_head);
}

int P2pHttpClient::send_request_hedged(
    const std::string &primary_addr, const std::string &method,
    const std::string &target_uri,
    const std::vector<std::pair<std::string, std::string>> &primary_headers,
    const std::string &backup_addr,
    const std::vector<std::pair<std::string, std::string>> &backup_headers,
    std::string_view body, uint64_t hedge_delay_ms,
    uint64_t primary_timeout_ms, uint64_t backup_timeout_ms,
    P2pHttpResponse *resp, bool *hedge_fired_out, bool *used_backup_out) {
  if (hedge_fired_out) *hedge_fired_out = false;
  if (used_backup_out) *used_backup_out = false;
  if (!resp || primary_addr.empty()) return -EINVAL;

  const uint64_t p_to_ms =
      primary_timeout_ms > 0 ? primary_timeout_ms : timeout_ms_;
  const uint64_t b_to_ms =
      backup_timeout_ms > 0 ? backup_timeout_ms : timeout_ms_;

  if (backup_addr.empty() || backup_addr == primary_addr ||
      hedge_delay_ms == 0 || hedge_delay_ms >= p_to_ms) {
    return send_request(primary_addr, method, target_uri, primary_headers, body,
                        resp, p_to_ms);
  }

  auto build_raw = [&](const std::string &host,
                       const std::vector<std::pair<std::string, std::string>>
                           &hdrs) {
    std::string raw;
    raw.reserve(256 + target_uri.size() + body.size());
    raw += method;
    raw += " ";
    raw += target_uri;
    raw += " HTTP/1.1\r\nHost: ";
    raw += host;
    raw += "\r\nConnection: keep-alive\r\nContent-Length: ";
    raw += std::to_string(body.size());
    raw += "\r\n";
    for (const auto &[k, v] : hdrs) {
      raw += k;
      raw += ": ";
      raw += v;
      raw += "\r\n";
    }
    raw += "\r\n";
    if (!body.empty()) raw.append(body.data(), body.size());
    return raw;
  };

  const std::string raw_primary = build_raw(primary_addr, primary_headers);
  const uint64_t t0 = steady_now_us();
  const uint64_t p_deadline = t0 + p_to_ms * 1000ULL;
  const uint64_t hedge_deadline = t0 + hedge_delay_ms * 1000ULL;

  PooledSocket pconn;
  bool p_reused = false;
  int p_init_rc = 0;

  for (int attempt = 0; attempt < 2; ++attempt) {
    p_reused = false;
    pconn = (attempt == 0) ? borrow_socket(primary_addr, &p_reused)
                           : PooledSocket{};
    if (pconn.fd < 0) {
      const uint64_t now = steady_now_us();
      const uint64_t conn_ms =
          (now < hedge_deadline)
              ? std::max<uint64_t>(1, (hedge_deadline - now) / 1000ULL)
              : 1ULL;
      int fd = connect_peer(primary_addr, conn_ms, &pconn.ssl);
      if (fd < 0) {
        p_init_rc = fd;
        break;
      }
      pconn.fd = fd;
    }

    int wr = write_all_nb_io(pconn.fd, pconn.ssl, raw_primary.data(),
                             raw_primary.size(), hedge_deadline);
    if (wr != 0) {
      close_conn(pconn.fd, pconn.ssl);
      pconn = PooledSocket{};
      p_init_rc = wr;
      if (p_reused && attempt == 0) continue;
      break;
    }

    // Fast path (99.9%): wait up to hedge_delay_ms for primary readability.
    bool p_ready = (pconn.ssl != nullptr && ::SSL_pending(pconn.ssl) > 0);
    if (!p_ready) {
      int wait_rc = wait_fd_event(pconn.fd, POLLIN, hedge_deadline);
      if (wait_rc == 0) {
        p_ready = true;
      } else if (wait_rc != -ETIMEDOUT) {
        close_conn(pconn.fd, pconn.ssl);
        pconn = PooledSocket{};
        p_init_rc = wait_rc;
        if (p_reused && attempt == 0) continue;
        break;
      }
    }

    if (p_ready) {
      bool p_close = false;
      int prc = finish_read_response(pconn.fd, pconn.ssl, p_deadline, resp,
                                     &p_close);
      if (prc == 0) {
        if (p_close) {
          close_conn(pconn.fd, pconn.ssl);
        } else {
          return_socket(primary_addr, pconn.fd, pconn.ssl);
        }
        return 0;
      }
      close_conn(pconn.fd, pconn.ssl);
      pconn = PooledSocket{};
      p_init_rc = prc;
      if (p_reused && attempt == 0) continue;
      break;
    }
    // Timed out at hedge_deadline while primary request is still in-flight!
    p_init_rc = 0;
    break;
  }

  // If primary failed outright with a hard transport error (e.g. ECONNREFUSED,
  // not a slow-connect timeout), return immediately so the caller blacklists
  // the dead peer and propagates X-Ossfs2-P2P-Blacklist to Root for immediate
  // subtree healing! Only fire the backup hedge here on connect/write timeout.
  if (pconn.fd < 0) {
    if (p_init_rc != -ETIMEDOUT) {
      return p_init_rc != 0 ? p_init_rc : -EIO;
    }
    if (hedge_fired_out) *hedge_fired_out = true;
    int brc = send_request(backup_addr, method, target_uri, backup_headers,
                           body, resp, b_to_ms);
    if (brc == 0) {
      if (used_backup_out) *used_backup_out = true;
      return 0;
    }
    return p_init_rc;
  }

  // Slow primary path: fire backup Root request in parallel and multiplex both
  // sockets via a single 2-fd poll() loop (zero extra threads!).
  if (hedge_fired_out) *hedge_fired_out = true;
  const std::string raw_backup = build_raw(backup_addr, backup_headers);
  const uint64_t b_deadline = steady_now_us() + b_to_ms * 1000ULL;

  PooledSocket bconn;
  bool b_reused = false;
  for (int b_att = 0; b_att < 2; ++b_att) {
    b_reused = false;
    bconn = (b_att == 0) ? borrow_socket(backup_addr, &b_reused)
                         : PooledSocket{};
    if (bconn.fd < 0) {
      int fd = connect_peer(backup_addr, b_to_ms, &bconn.ssl);
      if (fd < 0) break;
      bconn.fd = fd;
    }
    int wr = write_all_nb_io(bconn.fd, bconn.ssl, raw_backup.data(),
                             raw_backup.size(), b_deadline);
    if (wr == 0) break;
    close_conn(bconn.fd, bconn.ssl);
    bconn = PooledSocket{};
    if (b_reused && b_att == 0) continue;
    break;
  }

  int last_err = -ETIMEDOUT;
  while (pconn.fd >= 0 || bconn.fd >= 0) {
    const uint64_t now = steady_now_us();
    if (pconn.fd >= 0 && now >= p_deadline) {
      close_conn(pconn.fd, pconn.ssl);
      pconn = PooledSocket{};
      last_err = -ETIMEDOUT;
    }
    if (bconn.fd >= 0 && now >= b_deadline) {
      close_conn(bconn.fd, bconn.ssl);
      bconn = PooledSocket{};
      last_err = -ETIMEDOUT;
    }
    if (pconn.fd < 0 && bconn.fd < 0) break;

    bool b_ready =
        (bconn.fd >= 0 && bconn.ssl != nullptr && ::SSL_pending(bconn.ssl) > 0);
    bool p_ready =
        (pconn.fd >= 0 && pconn.ssl != nullptr && ::SSL_pending(pconn.ssl) > 0);

    if (!b_ready && !p_ready) {
      struct pollfd pfds[2];
      nfds_t nfds = 0;
      int p_idx = -1, b_idx = -1;
      uint64_t next_dl = UINT64_MAX;
      if (bconn.fd >= 0) {
        b_idx = static_cast<int>(nfds);
        pfds[nfds++] = {bconn.fd, POLLIN, 0};
        next_dl = std::min(next_dl, b_deadline);
      }
      if (pconn.fd >= 0) {
        p_idx = static_cast<int>(nfds);
        pfds[nfds++] = {pconn.fd, POLLIN, 0};
        next_dl = std::min(next_dl, p_deadline);
      }
      int wait_ms = (next_dl > now)
                        ? static_cast<int>(
                              std::min<uint64_t>((next_dl - now + 999ULL) / 1000ULL,
                                                 1000ULL))
                        : 0;
      int pr = ::poll(pfds, nfds, wait_ms);
      if (pr < 0) {
        if (errno == EINTR) continue;
        last_err = -errno;
        break;
      }
      if (pr == 0) continue;
      if (b_idx >= 0 && pfds[b_idx].revents != 0) b_ready = true;
      if (p_idx >= 0 && pfds[p_idx].revents != 0) p_ready = true;
    }

    // Prefer backup if both became ready simultaneously after hedge fired.
    if (b_ready && bconn.fd >= 0) {
      P2pHttpResponse tmp_resp;
      bool b_close = false;
      int brc = finish_read_response(bconn.fd, bconn.ssl, b_deadline, &tmp_resp,
                                     &b_close);
      if (brc == 0 && (tmp_resp.status < 500 || pconn.fd < 0)) {
        if (b_close) {
          close_conn(bconn.fd, bconn.ssl);
        } else {
          return_socket(backup_addr, bconn.fd, bconn.ssl);
        }
        bconn = PooledSocket{};
        if (pconn.fd >= 0) {
          close_conn(pconn.fd, pconn.ssl);
          pconn = PooledSocket{};
        }
        *resp = std::move(tmp_resp);
        if (used_backup_out) *used_backup_out = true;
        return 0;
      }
      close_conn(bconn.fd, bconn.ssl);
      bconn = PooledSocket{};
      last_err = (brc != 0) ? brc : -EIO;
      // Retry once if backup had a stale pooled socket.
      if (b_reused) {
        b_reused = false;
        int fd = connect_peer(backup_addr, b_to_ms, &bconn.ssl);
        if (fd >= 0) {
          bconn.fd = fd;
          if (write_all_nb_io(bconn.fd, bconn.ssl, raw_backup.data(),
                              raw_backup.size(), b_deadline) != 0) {
            close_conn(bconn.fd, bconn.ssl);
            bconn = PooledSocket{};
          }
        }
      }
    }

    if (p_ready && pconn.fd >= 0) {
      P2pHttpResponse tmp_resp;
      bool p_close = false;
      int prc = finish_read_response(pconn.fd, pconn.ssl, p_deadline, &tmp_resp,
                                     &p_close);
      if (prc == 0 && (tmp_resp.status < 500 || bconn.fd < 0)) {
        if (p_close) {
          close_conn(pconn.fd, pconn.ssl);
        } else {
          return_socket(primary_addr, pconn.fd, pconn.ssl);
        }
        pconn = PooledSocket{};
        if (bconn.fd >= 0) {
          close_conn(bconn.fd, bconn.ssl);
          bconn = PooledSocket{};
        }
        *resp = std::move(tmp_resp);
        if (used_backup_out) *used_backup_out = false;
        return 0;
      }
      close_conn(pconn.fd, pconn.ssl);
      pconn = PooledSocket{};
      last_err = (prc != 0) ? prc : -EIO;
    }
  }

  if (pconn.fd >= 0) close_conn(pconn.fd, pconn.ssl);
  if (bconn.fd >= 0) close_conn(bconn.fd, bconn.ssl);
  return last_err;
}

int P2pHttpClient::send_request(
    const std::string &peer_addr, const std::string &method,
    const std::string &target_uri,
    const std::vector<std::pair<std::string, std::string>> &headers,
    std::string_view body, P2pHttpResponse *resp, uint64_t override_timeout_ms) {
  if (!resp || peer_addr.empty()) return -EINVAL;
  const uint64_t to_ms =
      override_timeout_ms > 0 ? override_timeout_ms : timeout_ms_;

  std::string raw_req;
  raw_req.reserve(256 + target_uri.size() + body.size());
  raw_req += method;
  raw_req += " ";
  raw_req += target_uri;
  raw_req += " HTTP/1.1\r\nHost: ";
  raw_req += peer_addr;
  raw_req += "\r\nConnection: keep-alive\r\nContent-Length: ";
  raw_req += std::to_string(body.size());
  raw_req += "\r\n";
  for (const auto &[k, v] : headers) {
    raw_req += k;
    raw_req += ": ";
    raw_req += v;
    raw_req += "\r\n";
  }
  raw_req += "\r\n";
  if (!body.empty()) {
    raw_req.append(body.data(), body.size());
  }

  for (int attempt = 0; attempt < 2; ++attempt) {
    bool reused = false;
    PooledSocket conn = (attempt == 0) ? borrow_socket(peer_addr, &reused)
                                       : PooledSocket{};
    if (conn.fd < 0) {
      int fd = connect_peer(peer_addr, to_ms, &conn.ssl);
      if (fd < 0) return fd;
      conn.fd = fd;
    }

    const uint64_t deadline = steady_now_us() + to_ms * 1000ULL;
    bool peer_close = false;
    const bool is_head = (method == "HEAD");
    int rc = do_exchange(conn.fd, conn.ssl, raw_req, deadline, resp,
                         &peer_close, is_head);
    if (rc == 0) {
      if (peer_close) {
        close_conn(conn.fd, conn.ssl);
      } else {
        return_socket(peer_addr, conn.fd, conn.ssl);
      }
      return 0;
    }
    close_conn(conn.fd, conn.ssl);
    // Transparently retry once if a pooled keep-alive socket was closed by peer.
    if (reused && attempt == 0) continue;
    return rc;
  }
  return -EIO;
}

// ==================== P2pHttpServer ====================

struct P2pHttpServer::ConnState {
  int fd = -1;
  SSL *ssl = nullptr;
  std::string buf;
  bool banner_checked = false;
  bool ssl_handshaked = false;
  bool in_epoll = false;
  bool is_loopback = false;
  uint64_t idle_since_us = 0;

  explicit ConnState(int f, bool loopback = false)
      : fd(f), is_loopback(loopback) {}
  ~ConnState() {
    if (ssl) {
      ::SSL_shutdown(ssl);
      ::SSL_free(ssl);
      ssl = nullptr;
    }
    if (fd >= 0) {
      ::close(fd);
      fd = -1;
    }
  }
};

P2pHttpServer::P2pHttpServer(std::string listen_addr, Handler handler,
                             size_t worker_threads, P2pTlsOptions tls)
    : listen_addr_(std::move(listen_addr)),
      handler_(std::move(handler)),
      worker_threads_(std::clamp<size_t>(worker_threads, 1, 64)),
      tls_(std::move(tls)) {}

P2pHttpServer::~P2pHttpServer() {
  stop();
  if (ssl_ctx_) {
    ::SSL_CTX_free(ssl_ctx_);
    ssl_ctx_ = nullptr;
  }
}

int P2pHttpServer::start() {
  if (running_.load(std::memory_order_acquire)) return 0;

  if (tls_.enabled && !ssl_ctx_) {
    ssl_ctx_ = create_p2p_ssl_ctx(tls_, /*is_server=*/true);
    if (!ssl_ctx_) return -EINVAL;
  }

  if (::pipe2(stop_pipe_, O_NONBLOCK | O_CLOEXEC) != 0) {
    return -errno;
  }

  int fd = -1;
  std::string resolved_addr = listen_addr_;
  uint16_t resolved_port = 0;
  unix_sock_path_.clear();

  if (listen_addr_.rfind("unix:", 0) == 0 && listen_addr_.size() > 5) {
    const std::string sock_path = listen_addr_.substr(5);
    struct sockaddr_un un {};
    if (sock_path.size() >= sizeof(un.sun_path)) {
      ::close(stop_pipe_[0]);
      ::close(stop_pipe_[1]);
      stop_pipe_[0] = stop_pipe_[1] = -1;
      return -ENAMETOOLONG;
    }
    ::unlink(sock_path.c_str());
    fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
      int err = -errno;
      ::close(stop_pipe_[0]);
      ::close(stop_pipe_[1]);
      stop_pipe_[0] = stop_pipe_[1] = -1;
      return err;
    }
    un.sun_family = AF_UNIX;
    std::memcpy(un.sun_path, sock_path.data(), sock_path.size());
    if (::bind(fd, reinterpret_cast<struct sockaddr *>(&un), sizeof(un)) != 0 ||
        ::listen(fd, 512) != 0) {
      int err = -errno;
      ::close(fd);
      ::unlink(sock_path.c_str());
      ::close(stop_pipe_[0]);
      ::close(stop_pipe_[1]);
      stop_pipe_[0] = stop_pipe_[1] = -1;
      return err;
    }
    unix_sock_path_ = sock_path;
    resolved_addr = listen_addr_;
  } else {
    std::string host;
    uint16_t port = 0;
    if (!parse_host_port(listen_addr_, &host, &port)) {
      ::close(stop_pipe_[0]);
      ::close(stop_pipe_[1]);
      stop_pipe_[0] = stop_pipe_[1] = -1;
      return -EINVAL;
    }
    if (host.empty()) host = "0.0.0.0";
    resolved_port = port;

    struct addrinfo hints {};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    hints.ai_family = (host.find(':') != std::string::npos) ? AF_INET6 : AF_INET;
    struct addrinfo *res = nullptr;
    std::string port_str = std::to_string(port);
    int gai = ::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
    if (gai != 0 || !res) {
      ::close(stop_pipe_[0]);
      ::close(stop_pipe_[1]);
      stop_pipe_[0] = stop_pipe_[1] = -1;
      return -EINVAL;
    }

    fd = ::socket(res->ai_family,
                  res->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                  res->ai_protocol);
    if (fd < 0) {
      int err = -errno;
      ::freeaddrinfo(res);
      ::close(stop_pipe_[0]);
      ::close(stop_pipe_[1]);
      stop_pipe_[0] = stop_pipe_[1] = -1;
      return err;
    }
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
    if (::bind(fd, res->ai_addr, res->ai_addrlen) != 0 ||
        ::listen(fd, 512) != 0) {
      int err = -errno;
      ::close(fd);
      ::freeaddrinfo(res);
      ::close(stop_pipe_[0]);
      ::close(stop_pipe_[1]);
      stop_pipe_[0] = stop_pipe_[1] = -1;
      return err;
    }
    ::freeaddrinfo(res);

    struct sockaddr_storage ss {};
    socklen_t slen = sizeof(ss);
    if (::getsockname(fd, reinterpret_cast<struct sockaddr *>(&ss), &slen) == 0) {
      char ipbuf[INET6_ADDRSTRLEN] = {};
      if (ss.ss_family == AF_INET) {
        auto *s4 = reinterpret_cast<struct sockaddr_in *>(&ss);
        resolved_port = ntohs(s4->sin_port);
        ::inet_ntop(AF_INET, &s4->sin_addr, ipbuf, sizeof(ipbuf));
        resolved_addr = std::string(ipbuf) + ":" + std::to_string(resolved_port);
      } else if (ss.ss_family == AF_INET6) {
        auto *s6 = reinterpret_cast<struct sockaddr_in6 *>(&ss);
        resolved_port = ntohs(s6->sin6_port);
        ::inet_ntop(AF_INET6, &s6->sin6_addr, ipbuf, sizeof(ipbuf));
        resolved_addr =
            "[" + std::string(ipbuf) + "]:" + std::to_string(resolved_port);
      }
    }
  }

  int epfd = ::epoll_create1(EPOLL_CLOEXEC);
  if (epfd < 0) {
    int err = -errno;
    ::close(fd);
    ::close(stop_pipe_[0]);
    ::close(stop_pipe_[1]);
    stop_pipe_[0] = stop_pipe_[1] = -1;
    return err;
  }
  struct epoll_event lev {};
  lev.events = EPOLLIN;
  lev.data.fd = fd;
  struct epoll_event sev {};
  sev.events = EPOLLIN;
  sev.data.fd = stop_pipe_[0];
  if (::epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &lev) != 0 ||
      ::epoll_ctl(epfd, EPOLL_CTL_ADD, stop_pipe_[0], &sev) != 0) {
    int err = -errno;
    ::close(epfd);
    ::close(fd);
    ::close(stop_pipe_[0]);
    ::close(stop_pipe_[1]);
    stop_pipe_[0] = stop_pipe_[1] = -1;
    return err;
  }

  listen_fd_ = fd;
  epoll_fd_ = epfd;
  {
    std::lock_guard<std::mutex> lk(mu_);
    bound_addr_ = std::move(resolved_addr);
    bound_port_ = resolved_port;
  }
  draining_.store(false, std::memory_order_release);
  stopping_.store(false, std::memory_order_release);
  running_.store(true, std::memory_order_release);

  workers_.reserve(worker_threads_);
  for (size_t i = 0; i < worker_threads_; ++i) {
    workers_.emplace_back(&P2pHttpServer::worker_loop, this);
  }
  accept_thread_ = std::thread(&P2pHttpServer::accept_loop, this);
  return 0;
}

void P2pHttpServer::graceful_stop(uint64_t drain_timeout_ms) {
  if (!running_.load(std::memory_order_acquire)) return;
  draining_.store(true, std::memory_order_release);
  if (stop_pipe_[1] >= 0) {
    char b = 'd';
    if (::write(stop_pipe_[1], &b, 1) < 0) {}
  }
  if (drain_timeout_ms > 0) {
    std::unique_lock<std::mutex> lk(drain_mu_);
    drain_cv_.wait_for(lk, std::chrono::milliseconds(drain_timeout_ms), [&]() {
      return active_requests_.load(std::memory_order_acquire) == 0;
    });
  }
  stop();
}

void P2pHttpServer::stop() {
  if (!running_.exchange(false, std::memory_order_acq_rel)) return;
  draining_.store(true, std::memory_order_release);
  stopping_.store(true, std::memory_order_release);
  if (stop_pipe_[1] >= 0) {
    char b = 'q';
    if (::write(stop_pipe_[1], &b, 1) < 0) {}
  }
  if (accept_thread_.joinable()) accept_thread_.join();
  {
    std::lock_guard<std::mutex> lk(q_mu_);
    conn_queue_.clear();
  }
  q_cv_.notify_all();
  for (auto &w : workers_) {
    if (w.joinable()) w.join();
  }
  workers_.clear();
  std::vector<std::thread> rdma_ts;
  {
    std::lock_guard<std::mutex> lk(rdma_threads_mu_);
    rdma_ts.swap(rdma_threads_);
  }
  for (auto &t : rdma_ts) {
    if (t.joinable()) t.join();
  }
  {
    std::lock_guard<std::mutex> lk(idle_mu_);
    idle_conns_.clear();
  }
  if (epoll_fd_ >= 0) {
    ::close(epoll_fd_);
    epoll_fd_ = -1;
  }
  if (listen_fd_ >= 0) {
    ::close(listen_fd_);
    listen_fd_ = -1;
  }
  if (!unix_sock_path_.empty()) {
    ::unlink(unix_sock_path_.c_str());
    unix_sock_path_.clear();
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

void P2pHttpServer::park_idle_conn(std::unique_ptr<ConnState> conn) {
  if (!conn || conn->fd < 0) return;
  if (stopping_.load(std::memory_order_acquire) || epoll_fd_ < 0) {
    if (conn->in_epoll && epoll_fd_ >= 0) {
      ::epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, conn->fd, nullptr);
    }
    return;
  }
  constexpr size_t kMaxIdleConns = 4096;
  std::lock_guard<std::mutex> lk(idle_mu_);
  if (stopping_.load(std::memory_order_acquire) ||
      idle_conns_.size() >= kMaxIdleConns) {
    if (conn->in_epoll) {
      ::epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, conn->fd, nullptr);
    }
    return;
  }
  const int fd = conn->fd;
  const bool was_in_epoll = conn->in_epoll;
  conn->idle_since_us = steady_now_us();
  conn->in_epoll = true;
  idle_conns_[fd] = std::move(conn);
  struct epoll_event ev {};
  ev.events = EPOLLIN | EPOLLONESHOT;
  ev.data.fd = fd;
  const int op = was_in_epoll ? EPOLL_CTL_MOD : EPOLL_CTL_ADD;
  if (::epoll_ctl(epoll_fd_, op, fd, &ev) != 0) {
    idle_conns_.erase(fd);
  }
}

void P2pHttpServer::accept_loop() {
  constexpr uint64_t kIdleKeepAliveTimeoutUs = 15ULL * 1000 * 1000;
  uint64_t last_sweep_us = steady_now_us();
  struct epoll_event events[128];

  while (!stopping_.load(std::memory_order_acquire)) {
    int nfds = ::epoll_wait(epoll_fd_, events, 128, 200);
    if (nfds < 0) {
      if (errno == EINTR) continue;
      break;
    }
    for (int i = 0; i < nfds; ++i) {
      const int efd = events[i].data.fd;
      if (efd == stop_pipe_[0]) {
        char cmd = 0;
        bool should_quit = false;
        while (::read(stop_pipe_[0], &cmd, 1) == 1) {
          if (cmd == 'q') should_quit = true;
          if (cmd == 'd' && listen_fd_ >= 0) {
            ::epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, listen_fd_, nullptr);
            ::close(listen_fd_);
            listen_fd_ = -1;
          }
        }
        if (should_quit || stopping_.load(std::memory_order_acquire)) return;
        continue;
      }
      if (listen_fd_ >= 0 && efd == listen_fd_) {
        while (!stopping_.load(std::memory_order_acquire) &&
               !draining_.load(std::memory_order_acquire)) {
          int cfd = ::accept4(listen_fd_, nullptr, nullptr,
                              SOCK_NONBLOCK | SOCK_CLOEXEC);
          if (cfd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            break;
          }
          const bool is_uds = !unix_sock_path_.empty();
          if (!is_uds) {
            set_tcp_nodelay(cfd);
            set_tcp_keepalive(cfd);
          }
          const bool loopback = is_uds || is_peer_loopback_fd(cfd);
          park_idle_conn(std::make_unique<ConnState>(cfd, loopback));
        }
        continue;
      }
      // An idle keep-alive socket became readable (or closed/errored): hand
      // ownership to a worker thread immediately without blocking the reactor!
      std::unique_ptr<ConnState> conn;
      {
        std::lock_guard<std::mutex> lk(idle_mu_);
        auto it = idle_conns_.find(efd);
        if (it != idle_conns_.end()) {
          conn = std::move(it->second);
          idle_conns_.erase(it);
        }
      }
      if (conn) {
        {
          std::lock_guard<std::mutex> lk(q_mu_);
          conn_queue_.push_back(std::move(conn));
        }
        q_cv_.notify_one();
      }
    }

    const uint64_t now_us = steady_now_us();
    if (now_us >= last_sweep_us + 1000000ULL) {
      last_sweep_us = now_us;
      std::vector<std::unique_ptr<ConnState>> expired;
      {
        std::lock_guard<std::mutex> lk(idle_mu_);
        for (auto it = idle_conns_.begin(); it != idle_conns_.end();) {
          if (now_us > it->second->idle_since_us &&
              (now_us - it->second->idle_since_us) > kIdleKeepAliveTimeoutUs) {
            ::epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, it->first, nullptr);
            expired.push_back(std::move(it->second));
            it = idle_conns_.erase(it);
          } else {
            ++it;
          }
        }
      }
      expired.clear();
    }
  }
}

void P2pHttpServer::worker_loop() {
  while (true) {
    std::unique_ptr<ConnState> conn;
    {
      std::unique_lock<std::mutex> lk(q_mu_);
      q_cv_.wait(lk, [&]() {
        return stopping_.load(std::memory_order_acquire) ||
               !conn_queue_.empty();
      });
      if (stopping_.load(std::memory_order_acquire) && conn_queue_.empty()) {
        break;
      }
      if (conn_queue_.empty()) continue;
      conn = std::move(conn_queue_.front());
      conn_queue_.pop_front();
    }
    serve_connection(std::move(conn));
  }
}

void P2pHttpServer::serve_connection(std::unique_ptr<ConnState> conn) {
  if (!conn || conn->fd < 0) return;
  const int client_fd = conn->fd;
  (void)set_nonblocking(client_fd);

  auto detach_epoll_on_close = [&]() {
    if (conn && conn->in_epoll && epoll_fd_ >= 0 && conn->fd >= 0) {
      ::epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, conn->fd, nullptr);
      conn->in_epoll = false;
    }
  };

  // Sniff the first 16 bytes on fresh connections when RoCEv2 RDMA handler is
  // registered so HTTP/1.1 and RDMA QP handshakes multiplex cleanly on the
  // same TCP port (when TLS is enabled, check 0x16 TLS ClientHello vs 'O'
  // RDMA banner).
  if (rdma_handler_ && !conn->banner_checked) {
    conn->banner_checked = true;
    const uint64_t sniff_deadline = steady_now_us() + 5000000ULL;
    char peek_buf[16];
    if (ssl_ctx_) {
      while (!stopping_.load(std::memory_order_acquire)) {
        ssize_t n = ::recv(client_fd, peek_buf, sizeof(peek_buf), MSG_PEEK);
        if (n > 0) {
          if (static_cast<unsigned char>(peek_buf[0]) == 0x16u) break;
          if (peek_buf[0] != kP2pRdmaBanner[0]) break;
          if (static_cast<size_t>(n) < sizeof(kP2pRdmaBanner)) {
            if (wait_fd_event(client_fd, POLLIN, sniff_deadline,
                              stop_pipe_[0]) != 0) {
              detach_epoll_on_close();
              return;
            }
            continue;
          }
          if (std::memcmp(peek_buf, kP2pRdmaBanner, sizeof(kP2pRdmaBanner)) ==
              0) {
            if (read_all_nb(client_fd, peek_buf, sizeof(kP2pRdmaBanner),
                            sniff_deadline, stop_pipe_[0]) != 0) {
              detach_epoll_on_close();
              return;
            }
            detach_epoll_on_close();
            int rdma_fd = conn->fd;
            conn->fd = -1;
            std::lock_guard<std::mutex> lk(rdma_threads_mu_);
            rdma_threads_.emplace_back(
                [h = rdma_handler_, fd = rdma_fd]() { h(fd); });
            return;
          }
          break;
        }
        if (n == 0) {
          detach_epoll_on_close();
          return;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
          if (wait_fd_event(client_fd, POLLIN, sniff_deadline, stop_pipe_[0]) !=
              0) {
            detach_epoll_on_close();
            return;
          }
          continue;
        }
        detach_epoll_on_close();
        return;
      }
    } else {
      while (conn->buf.size() < sizeof(kP2pRdmaBanner) &&
             !stopping_.load(std::memory_order_acquire)) {
        ssize_t n = ::recv(client_fd, peek_buf,
                           sizeof(kP2pRdmaBanner) - conn->buf.size(), 0);
        if (n > 0) {
          conn->buf.append(peek_buf, static_cast<size_t>(n));
          if (!conn->buf.empty() && conn->buf[0] != kP2pRdmaBanner[0]) break;
          continue;
        }
        if (n == 0) {
          detach_epoll_on_close();
          return;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
          if (wait_fd_event(client_fd, POLLIN, sniff_deadline, stop_pipe_[0]) !=
              0) {
            detach_epoll_on_close();
            return;
          }
          continue;
        }
        detach_epoll_on_close();
        return;
      }
      if (conn->buf.size() == sizeof(kP2pRdmaBanner) &&
          std::memcmp(conn->buf.data(), kP2pRdmaBanner,
                      sizeof(kP2pRdmaBanner)) == 0) {
        detach_epoll_on_close();
        int rdma_fd = conn->fd;
        conn->fd = -1;
        std::lock_guard<std::mutex> lk(rdma_threads_mu_);
        rdma_threads_.emplace_back(
            [h = rdma_handler_, fd = rdma_fd]() { h(fd); });
        return;
      }
    }
  }

  if (ssl_ctx_ && !conn->ssl_handshaked) {
    conn->ssl = ::SSL_new(ssl_ctx_);
    if (!conn->ssl) {
      detach_epoll_on_close();
      return;
    }
    ::SSL_set_fd(conn->ssl, client_fd);
    const uint64_t hs_deadline = steady_now_us() + 5000000ULL;
    if (ssl_handshake_nb(conn->ssl, client_fd, /*is_server=*/true, hs_deadline,
                         stop_pipe_[0]) != 0) {
      detach_epoll_on_close();
      return;
    }
    conn->ssl_handshaked = true;
    tls_handshakes_.fetch_add(1, std::memory_order_relaxed);
  }

  SSL *ssl = conn->ssl;
  std::string &buf = conn->buf;

  while (!stopping_.load(std::memory_order_acquire)) {
    const uint64_t hdr_deadline = steady_now_us() + 5000000ULL;
    size_t hdr_end = 0;
    int rr = read_until_hdr_end_io(client_fd, ssl, &buf, &hdr_end, hdr_deadline,
                                   stop_pipe_[0]);
    if (rr != 0) {
      detach_epoll_on_close();
      return;
    }

    P2pHttpRequest req;
    size_t line_end = buf.find("\r\n");
    if (line_end == std::string::npos || line_end >= hdr_end) {
      detach_epoll_on_close();
      return;
    }
    std::string_view req_line(buf.data(), line_end);
    size_t sp1 = req_line.find(' ');
    if (sp1 == std::string_view::npos) {
      detach_epoll_on_close();
      return;
    }
    size_t sp2 = req_line.find(' ', sp1 + 1);
    if (sp2 == std::string_view::npos) {
      detach_epoll_on_close();
      return;
    }

    req.method = std::string(req_line.substr(0, sp1));
    std::string_view uri = req_line.substr(sp1 + 1, sp2 - sp1 - 1);
    size_t qmark = uri.find('?');
    if (qmark == std::string_view::npos) {
      req.path = std::string(uri);
    } else {
      req.path = std::string(uri.substr(0, qmark));
      req.query = std::string(uri.substr(qmark + 1));
    }

    size_t pos = line_end + 2;
    size_t content_len = 0;
    req.keep_alive = true;
    while (pos + 2 < hdr_end) {
      size_t next = buf.find("\r\n", pos);
      if (next == std::string::npos || next >= hdr_end) break;
      std::string_view line(buf.data() + pos, next - pos);
      size_t colon = line.find(':');
      if (colon != std::string_view::npos) {
        std::string k = to_lower_ascii(trim_ascii(line.substr(0, colon)));
        std::string v(trim_ascii(line.substr(colon + 1)));
        if (k == "content-length") {
          content_len =
              static_cast<size_t>(std::strtoull(v.c_str(), nullptr, 10));
        } else if (k == "connection") {
          if (to_lower_ascii(v).find("close") != std::string::npos) {
            req.keep_alive = false;
          }
        }
        req.headers[std::move(k)] = std::move(v);
      }
      pos = next + 2;
    }

    if (content_len > 64ULL * 1024 * 1024) {
      detach_epoll_on_close();
      return;
    }
    if (content_len > 0) {
      const uint64_t body_deadline = steady_now_us() + 10000000ULL;
      if (read_exact_body_io(client_fd, ssl, &buf, hdr_end, content_len,
                             body_deadline, stop_pipe_[0]) != 0) {
        detach_epoll_on_close();
        return;
      }
      req.body.assign(buf.data() + hdr_end, content_len);
    }
    buf.erase(0, hdr_end + content_len);

    active_requests_.fetch_add(1, std::memory_order_acq_rel);
    struct ActiveReqGuard {
      std::atomic<uint32_t> *cnt;
      std::atomic<bool> *draining_flag;
      std::mutex *d_mu;
      std::condition_variable *d_cv;
      ~ActiveReqGuard() {
        uint32_t rem = cnt->fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (rem == 0 && draining_flag->load(std::memory_order_acquire)) {
          std::lock_guard<std::mutex> lk(*d_mu);
          d_cv->notify_all();
        }
      }
    } req_guard{&active_requests_, &draining_, &drain_mu_, &drain_cv_};

    P2pHttpResponse resp;
    if (handler_) {
      handler_(req, &resp);
    } else {
      resp.status = 404;
      resp.status_text = "Not Found";
    }

    const bool is_head_req = (req.method == "HEAD");
    const bool use_sendfile = (!is_head_req && resp.sendfile_fd >= 0);
    const bool use_zc_shm =
        (!is_head_req && !use_sendfile && resp.zc_data != nullptr &&
         resp.zc_len > 0);
    const size_t body_len =
        is_head_req
            ? (resp.head_content_length >= 0
                   ? static_cast<size_t>(resp.head_content_length)
                   : resp.body.size())
            : (use_sendfile ? resp.sendfile_len
                            : (use_zc_shm ? resp.zc_len : resp.body.size()));
    const bool close_after =
        !req.keep_alive || stopping_.load(std::memory_order_acquire) ||
        draining_.load(std::memory_order_acquire);

    std::string raw_resp;
    raw_resp.reserve(256 + ((is_head_req || use_sendfile || use_zc_shm)
                                ? 0
                                : resp.body.size()));
    raw_resp += "HTTP/1.1 ";
    raw_resp += std::to_string(resp.status);
    raw_resp += " ";
    raw_resp += resp.status_text.empty() ? "OK" : resp.status_text;
    raw_resp += "\r\nContent-Length: ";
    raw_resp += std::to_string(body_len);
    raw_resp += "\r\nConnection: ";
    raw_resp += close_after ? "close" : "keep-alive";
    raw_resp += "\r\n";
    for (const auto &[hk, hv] : resp.headers) {
      raw_resp += hk;
      raw_resp += ": ";
      raw_resp += hv;
      raw_resp += "\r\n";
    }
    raw_resp += "\r\n";
    if (!is_head_req && !use_sendfile && !use_zc_shm && !resp.body.empty()) {
      raw_resp.append(resp.body);
    }

    const bool apply_egress_cap =
        !(exempt_loopback_egress_.load(std::memory_order_acquire) &&
          conn->is_loopback);
    P2pEgressLimiter *eff_limiter = apply_egress_cap ? &egress_limiter_ : nullptr;
    const uint64_t resp_mbps = resp.egress_limit_mbps;

    const uint64_t wr_deadline = steady_now_us() + 10000000ULL;
    if (use_zc_shm) {
      if (writev_two_nb_io(client_fd, ssl, raw_resp.data(), raw_resp.size(),
                           resp.zc_data, resp.zc_len, wr_deadline,
                           stop_pipe_[0], eff_limiter, resp_mbps) != 0) {
        resp.reset_sendfile_fd();
        detach_epoll_on_close();
        return;
      }
      zerocopy_shm_responses_.fetch_add(1, std::memory_order_relaxed);
      zerocopy_shm_bytes_.fetch_add(resp.zc_len, std::memory_order_relaxed);
    } else {
      if (write_all_nb_io_throttled(client_fd, ssl, raw_resp.data(),
                                    raw_resp.size(), wr_deadline, stop_pipe_[0],
                                    eff_limiter, resp_mbps) != 0) {
        resp.reset_sendfile_fd();
        detach_epoll_on_close();
        return;
      }
      if (use_sendfile && resp.sendfile_len > 0) {
        int sf_rc = sendfile_or_ssl_nb_throttled(
            client_fd, ssl, resp.sendfile_fd, resp.sendfile_off,
            resp.sendfile_len, wr_deadline, stop_pipe_[0], eff_limiter,
            resp_mbps);
        if (sf_rc != 0) {
          resp.reset_sendfile_fd();
          detach_epoll_on_close();
          return;
        }
        sendfile_responses_.fetch_add(1, std::memory_order_relaxed);
        sendfile_bytes_.fetch_add(resp.sendfile_len, std::memory_order_relaxed);
      }
    }
    resp.reset_sendfile_fd();
    if (close_after) {
      detach_epoll_on_close();
      return;
    }
    // If pipelined bytes or decrypted TLS records are already buffered,
    // immediately process the next request; otherwise return this keep-alive
    // connection to the epoll reactor so the worker thread is freed for other
    // peers (eliminating head-of-line worker starvation under 12..1000+ Agents).
    if (buf.empty() && !(ssl && ::SSL_pending(ssl) > 0)) {
      park_idle_conn(std::move(conn));
      return;
    }
  }
  detach_epoll_on_close();
}

// ==================== RoCEv2 One-Sided RDMA_READ Fast Path ==================

std::string resolve_p2p_rdma_device(const std::string &requested) {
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
    if (requested == "auto" || requested == nm) {
      chosen = nm;
      break;
    }
  }
  ibv.free_device_list(list);
  return chosen;
}

P2pRdmaClient::P2pRdmaClient(std::string rdma_dev, uint64_t mr_mb, uint32_t tos,
                             std::string auth_secret, uint64_t timeout_ms,
                             uint32_t num_qps, int gid_index)
    : resolved_dev_(resolve_p2p_rdma_device(rdma_dev)),
      mr_bytes_(std::clamp<uint64_t>(mr_mb > 0 ? mr_mb : 8, 4, 256) * 1024ULL *
                1024ULL),
      tos_(tos),
      auth_secret_(std::move(auth_secret)),
      timeout_ms_(std::clamp<uint64_t>(timeout_ms > 0 ? timeout_ms : 500, 50,
                                       30000)),
      num_qps_(std::clamp<uint32_t>(num_qps > 0 ? num_qps : 8, 1, 32)),
      gid_index_(gid_index) {}

P2pRdmaClient::~P2pRdmaClient() { close_all(); }

bool P2pRdmaClient::is_cooled_down(const std::string &peer_addr) const {
  const uint64_t now = steady_now_us();
  std::lock_guard<std::mutex> lk(mu_);
  auto it = cooldown_until_us_.find(peer_addr);
  return it != cooldown_until_us_.end() && now < it->second;
}

void P2pRdmaClient::mark_failed(const std::string &peer_addr) {
  std::lock_guard<std::mutex> lk(mu_);
  cooldown_until_us_[peer_addr] = steady_now_us() + 10ULL * 1000000ULL;
}

void P2pRdmaClient::drop_peer(const std::string &peer_addr) {
  std::shared_ptr<PeerPool> pool;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = pools_.find(peer_addr);
    if (it != pools_.end()) {
      pool = std::move(it->second);
      pools_.erase(it);
    }
  }
  if (!pool) return;
  std::vector<std::shared_ptr<Session>> qps;
  {
    std::lock_guard<std::mutex> plk(pool->pool_mu);
    qps.swap(pool->qps);
  }
  for (auto &sess : qps) {
    if (!sess) continue;
    std::lock_guard<std::mutex> slk(sess->mu);
    if (sess->ctrl_fd >= 0) {
      ::shutdown(sess->ctrl_fd, SHUT_RDWR);
      ::close(sess->ctrl_fd);
      sess->ctrl_fd = -1;
    }
    sess->ep.close();
    sess->ready.store(false, std::memory_order_release);
  }
}

void P2pRdmaClient::close_all() {
  std::unordered_map<std::string, std::shared_ptr<PeerPool>> old;
  {
    std::lock_guard<std::mutex> lk(mu_);
    old.swap(pools_);
  }
  for (auto &[peer, pool] : old) {
    (void)peer;
    if (!pool) continue;
    std::vector<std::shared_ptr<Session>> qps;
    {
      std::lock_guard<std::mutex> plk(pool->pool_mu);
      qps.swap(pool->qps);
    }
    for (auto &sess : qps) {
      if (!sess) continue;
      std::lock_guard<std::mutex> slk(sess->mu);
      if (sess->ctrl_fd >= 0) {
        ::shutdown(sess->ctrl_fd, SHUT_RDWR);
        ::close(sess->ctrl_fd);
        sess->ctrl_fd = -1;
      }
      sess->ep.close();
      sess->ready.store(false, std::memory_order_release);
    }
  }
}

std::shared_ptr<P2pRdmaClient::Session> P2pRdmaClient::connect_one_session(
    const std::string &peer_addr) {
  std::string host;
  uint16_t port = 0;
  if (!parse_host_port(peer_addr, &host, &port) || port == 0) return nullptr;
  if (host.empty()) host = "127.0.0.1";

  struct addrinfo hints {};
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_family = AF_UNSPEC;
  struct addrinfo *res = nullptr;
  if (::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) !=
          0 ||
      !res) {
    return nullptr;
  }
  int fd = -1;
  const uint64_t deadline = steady_now_us() + timeout_ms_ * 1000ULL;
  for (struct addrinfo *rp = res; rp != nullptr; rp = rp->ai_next) {
    int s = ::socket(rp->ai_family,
                     rp->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                     rp->ai_protocol);
    if (s < 0) continue;
    set_tcp_nodelay(s);
    int cr = ::connect(s, rp->ai_addr, rp->ai_addrlen);
    if (cr == 0 ||
        (errno == EINPROGRESS && wait_fd_event(s, POLLOUT, deadline) == 0)) {
      int so_err = 0;
      socklen_t slen = sizeof(so_err);
      if (::getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 &&
          so_err == 0) {
        fd = s;
        break;
      }
    }
    ::close(s);
  }
  ::freeaddrinfo(res);
  if (fd < 0) return nullptr;

  auto sess = std::make_shared<Session>();
  sess->ctrl_fd = fd;
  if (tos_ > 0) sess->ep.set_traffic_class(static_cast<uint8_t>(tos_));
  std::string err;
  const size_t per_qp_mr =
      (num_qps_ > 1) ? std::min<size_t>(mr_bytes_, 8ULL * 1024 * 1024)
                     : mr_bytes_;
  const int eff_gid =
      (gid_index_ >= 0)
          ? gid_index_
          : rdma::find_rocev2_gid_index_for_socket(resolved_dev_, fd, 1);
  if (sess->ep.init(resolved_dev_, per_qp_mr, /*port=*/1, eff_gid,
                    &err) != 0) {
    ::close(fd);
    return nullptr;
  }

  rdma::RdmaQpWireInfo local_wire = sess->ep.local_wire_info();
  uint32_t auth_len = static_cast<uint32_t>(auth_secret_.size());
  if (write_all_nb(fd, kP2pRdmaBanner, sizeof(kP2pRdmaBanner), deadline) != 0 ||
      write_all_nb(fd, reinterpret_cast<const char *>(&auth_len),
                   sizeof(auth_len), deadline) != 0 ||
      (auth_len > 0 &&
       write_all_nb(fd, auth_secret_.data(), auth_len, deadline) != 0) ||
      write_all_nb(fd, reinterpret_cast<const char *>(&local_wire),
                   sizeof(local_wire), deadline) != 0) {
    ::close(fd);
    sess->ep.close();
    return nullptr;
  }

  uint32_t srv_status = 0;
  rdma::RdmaQpWireInfo srv_wire{};
  if (read_all_nb(fd, &srv_status, sizeof(srv_status), deadline) != 0 ||
      srv_status != 200 ||
      read_all_nb(fd, &srv_wire, sizeof(srv_wire), deadline) != 0 ||
      sess->ep.connect(srv_wire, &err) != 0) {
    ::close(fd);
    sess->ep.close();
    return nullptr;
  }

  sess->ready.store(true, std::memory_order_release);
  return sess;
}

std::shared_ptr<P2pRdmaClient::Session> P2pRdmaClient::acquire_session(
    const std::string &peer_addr,
    std::unique_lock<std::mutex> *session_lock_out) {
  if (resolved_dev_.empty() || is_cooled_down(peer_addr)) return nullptr;

  std::shared_ptr<PeerPool> pool;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto &slot = pools_[peer_addr];
    if (!slot) slot = std::make_shared<PeerPool>();
    pool = slot;
  }

  std::vector<std::shared_ptr<Session>> snap;
  bool should_spawn = false;
  {
    std::lock_guard<std::mutex> plk(pool->pool_mu);
    pool->qps.erase(
        std::remove_if(pool->qps.begin(), pool->qps.end(),
                       [](const std::shared_ptr<Session> &s) {
                         return !s || !s->ready.load(std::memory_order_acquire);
                       }),
        pool->qps.end());
    snap = pool->qps;
    if (snap.empty()) should_spawn = true;
  }

  if (!snap.empty()) {
    const size_t n = snap.size();
    const uint32_t start = pool->rr.fetch_add(1, std::memory_order_relaxed);
    for (size_t i = 0; i < n; ++i) {
      auto &cand = snap[(start + i) % n];
      if (!cand || !cand->ready.load(std::memory_order_acquire)) continue;
      std::unique_lock<std::mutex> try_lk(cand->mu, std::try_to_lock);
      if (try_lk.owns_lock() && cand->ready.load(std::memory_order_acquire) &&
          cand->ctrl_fd >= 0) {
        *session_lock_out = std::move(try_lk);
        return cand;
      }
    }
    if (n + pool->connecting.load(std::memory_order_relaxed) < num_qps_) {
      should_spawn = true;
    }
  }

  if (should_spawn) {
    uint32_t prev_c = pool->connecting.fetch_add(1, std::memory_order_acq_rel);
    bool allow = false;
    {
      std::lock_guard<std::mutex> plk(pool->pool_mu);
      allow = (pool->qps.size() + prev_c < num_qps_);
    }
    if (allow) {
      auto fresh = connect_one_session(peer_addr);
      pool->connecting.fetch_sub(1, std::memory_order_acq_rel);
      if (fresh) {
        std::unique_lock<std::mutex> flk(fresh->mu);
        {
          std::lock_guard<std::mutex> plk(pool->pool_mu);
          pool->qps.push_back(fresh);
        }
        *session_lock_out = std::move(flk);
        return fresh;
      }
      if (snap.empty()) {
        mark_failed(peer_addr);
        return nullptr;
      }
    } else {
      pool->connecting.fetch_sub(1, std::memory_order_acq_rel);
    }
  }

  if (snap.empty()) {
    std::lock_guard<std::mutex> plk(pool->pool_mu);
    snap = pool->qps;
  }
  if (snap.empty()) return nullptr;
  const uint32_t idx =
      pool->rr.fetch_add(1, std::memory_order_relaxed) % snap.size();
  auto chosen = snap[idx];
  if (!chosen) return nullptr;
  std::unique_lock<std::mutex> lk(chosen->mu);
  if (!chosen->ready.load(std::memory_order_acquire) || chosen->ctrl_fd < 0) {
    return nullptr;
  }
  *session_lock_out = std::move(lk);
  return chosen;
}

ssize_t P2pRdmaClient::try_read_block(
    const std::string &peer_addr, const TierCacheKey &key, uint64_t off_in_blk,
    void *dst, size_t len, uint16_t ttl, bool direct_mode, bool verify_crc,
    uint8_t *hit_tier_out, uint8_t *role_out) {
  if (!available() || !dst || len == 0 || len > mr_bytes_) return -EAGAIN;
  if (key.scope.size() > 65535 || key.path.size() > 65535 ||
      key.version.size() > 65535) {
    return -EAGAIN;
  }

  std::unique_lock<std::mutex> slk;
  auto sess = acquire_session(peer_addr, &slk);
  if (!sess) {
    rdma_fallbacks_.fetch_add(1, std::memory_order_relaxed);
    return -EAGAIN;
  }
  if (!sess->ready.load(std::memory_order_acquire) || sess->ctrl_fd < 0 ||
      len > sess->ep.mr_bytes()) {
    rdma_fallbacks_.fetch_add(1, std::memory_order_relaxed);
    return -EAGAIN;
  }

  P2pRdmaBlockReqHdr req{};
  req.magic = kP2pRdmaMagic;
  req.scope_len = static_cast<uint16_t>(key.scope.size());
  req.path_len = static_cast<uint16_t>(key.path.size());
  req.ver_len = static_cast<uint16_t>(key.version.size());
  req.ttl = ttl;
  req.flags = direct_mode ? 1u : 0u;
  req.file_size = key.file_size;
  req.block_size = key.block_size;
  req.block_index = key.block_index;
  req.off_in_blk = off_in_blk;
  req.req_len = len;

  std::string wire;
  wire.reserve(sizeof(req) + key.scope.size() + key.path.size() +
               key.version.size());
  wire.append(reinterpret_cast<const char *>(&req), sizeof(req));
  wire.append(key.scope);
  wire.append(key.path);
  wire.append(key.version);

  const uint64_t fence_gen = sess->fence.generation();
  auto fence_session_on_transport_error = [&]() {
    sess->fence.set_reset_callback([&]() {
      sess->ready.store(false, std::memory_order_release);
      sess->ep.fence_qp_to_error();
      if (sess->ctrl_fd >= 0) {
        ::close(sess->ctrl_fd);
        sess->ctrl_fd = -1;
      }
      sess->ep.close();
    });
    if (sess->fence.fence(fence_gen)) {
      rdma_fence_resets_.fetch_add(1, std::memory_order_relaxed);
    }
  };

  const uint64_t deadline = steady_now_us() + timeout_ms_ * 1000ULL;
  P2pRdmaBlockRespHdr resp{};
  if (write_all_nb(sess->ctrl_fd, wire.data(), wire.size(), deadline) != 0 ||
      read_all_nb(sess->ctrl_fd, &resp, sizeof(resp), deadline) != 0 ||
      resp.magic != kP2pRdmaMagic) {
    fence_session_on_transport_error();
    rdma_fallbacks_.fetch_add(1, std::memory_order_relaxed);
    return -EAGAIN;
  }

  if (resp.status == 412) return -ESTALE;
  if (resp.status == 508) return -EDEADLK;
  if (resp.status != 200 || resp.len > len || resp.len > sess->ep.mr_bytes()) {
    rdma_fallbacks_.fetch_add(1, std::memory_order_relaxed);
    return -EAGAIN;
  }

  bool is_zc = false;
  if (resp.len > 0) {
    std::string rerr;
    int rrc = 0;
    if ((resp.zc_flags & 1u) != 0 && resp.remote_addr != 0 &&
        resp.remote_rkey != 0) {
      is_zc = true;
      rrc = sess->ep.rdma_read_remote(/*local_off=*/0, resp.remote_addr,
                                      resp.remote_rkey,
                                      static_cast<size_t>(resp.len),
                                      static_cast<int>(timeout_ms_), &rerr);
    } else {
      rrc = sess->ep.rdma_read(/*local_off=*/0, resp.mr_offset,
                               static_cast<size_t>(resp.len),
                               static_cast<int>(timeout_ms_), &rerr);
    }
    if (rrc != 0) {
      fence_session_on_transport_error();
      rdma_fallbacks_.fetch_add(1, std::memory_order_relaxed);
      return -EAGAIN;
    }
    if (verify_crc && resp.crc32c != 0 &&
        tiered_crc32c(sess->ep.buffer(), static_cast<size_t>(resp.len)) !=
            resp.crc32c) {
      rdma_fallbacks_.fetch_add(1, std::memory_order_relaxed);
      return -EAGAIN;
    }
    std::memcpy(dst, sess->ep.buffer(), static_cast<size_t>(resp.len));
  }

  if (hit_tier_out) *hit_tier_out = resp.hit_tier;
  if (role_out) *role_out = resp.role;
  rdma_hits_.fetch_add(1, std::memory_order_relaxed);
  if (is_zc) rdma_zerocopy_hits_.fetch_add(1, std::memory_order_relaxed);
  return static_cast<ssize_t>(resp.len);
}

void serve_p2p_rdma_session(int client_fd, const std::string &rdma_dev,
                            size_t mr_bytes, uint32_t tos,
                            const std::string &auth_secret,
                            const P2pRdmaBlockProvider &provider,
                            const std::atomic<bool> *stopping,
                            std::atomic<uint64_t> *zerocopy_hits_out,
                            int gid_index) {
  auto close_fd = [&]() {
    if (client_fd >= 0) {
      ::close(client_fd);
      client_fd = -1;
    }
  };
  if (rdma_dev.empty() || !provider) {
    close_fd();
    return;
  }
  const uint64_t hs_deadline = steady_now_us() + 5000000ULL;
  uint32_t auth_len = 0;
  if (read_all_nb(client_fd, &auth_len, sizeof(auth_len), hs_deadline) != 0 ||
      auth_len > 256) {
    close_fd();
    return;
  }
  std::string got_auth(auth_len, '\0');
  if (auth_len > 0 &&
      read_all_nb(client_fd, got_auth.data(), auth_len, hs_deadline) != 0) {
    close_fd();
    return;
  }
  rdma::RdmaQpWireInfo client_wire{};
  if (read_all_nb(client_fd, &client_wire, sizeof(client_wire), hs_deadline) !=
      0) {
    close_fd();
    return;
  }
  if (!auth_secret.empty() && got_auth != auth_secret) {
    uint32_t status = 403;
    (void)write_all_nb(client_fd, reinterpret_cast<const char *>(&status),
                       sizeof(status), hs_deadline);
    close_fd();
    return;
  }

  rdma::RdmaRcEndpoint ep;
  if (tos > 0) ep.set_traffic_class(static_cast<uint8_t>(tos));
  const size_t eff_mr = std::clamp<size_t>(
      mr_bytes > 0 ? std::min<size_t>(mr_bytes, 8ULL * 1024 * 1024)
                   : (8ULL * 1024 * 1024),
      4ULL * 1024 * 1024, 64ULL * 1024 * 1024);
  const int eff_gid =
      (gid_index >= 0)
          ? gid_index
          : rdma::find_rocev2_gid_index_for_socket(rdma_dev, client_fd, 1,
                                                   client_wire.gid);
  std::string err;
  if (ep.init(rdma_dev, eff_mr, /*port=*/1, eff_gid, &err) != 0 ||
      ep.connect(client_wire, &err) != 0) {
    uint32_t status = 503;
    (void)write_all_nb(client_fd, reinterpret_cast<const char *>(&status),
                       sizeof(status), hs_deadline);
    close_fd();
    return;
  }
  uint32_t ok_status = 200;
  rdma::RdmaQpWireInfo srv_wire = ep.local_wire_info();
  if (write_all_nb(client_fd, reinterpret_cast<const char *>(&ok_status),
                   sizeof(ok_status), hs_deadline) != 0 ||
      write_all_nb(client_fd, reinterpret_cast<const char *>(&srv_wire),
                   sizeof(srv_wire), hs_deadline) != 0) {
    ep.close();
    close_fd();
    return;
  }

  std::shared_ptr<void> active_pin;
  while (!stopping || !stopping->load(std::memory_order_acquire)) {
    P2pRdmaBlockReqHdr req{};
    const uint64_t req_deadline = steady_now_us() + 5000000ULL;
    int rr = read_all_nb(client_fd, &req, sizeof(req), req_deadline);
    if (rr == -ETIMEDOUT) continue;
    active_pin.reset();
    if (rr != 0 || req.magic != kP2pRdmaMagic) break;

    const size_t str_bytes = static_cast<size_t>(req.scope_len) +
                             req.path_len + req.ver_len;
    if (str_bytes > 64 * 1024) break;
    std::string strs(str_bytes, '\0');
    if (str_bytes > 0 &&
        read_all_nb(client_fd, strs.data(), str_bytes, req_deadline) != 0) {
      break;
    }

    P2pRdmaBlockRespHdr resp{};
    resp.magic = kP2pRdmaMagic;
    if (req.req_len == 0 || req.req_len > eff_mr || req.block_size == 0) {
      resp.status = 400;
    } else {
      TierCacheKey key;
      key.scope = strs.substr(0, req.scope_len);
      key.path = strs.substr(req.scope_len, req.path_len);
      key.version = strs.substr(req.scope_len + req.path_len, req.ver_len);
      key.file_size = req.file_size;
      key.block_size = req.block_size;
      key.block_index = req.block_index;

      size_t out_len = 0;
      uint32_t out_crc = 0;
      uint8_t hit_tier = 0;
      uint8_t role = 0;
      P2pRdmaZeroCopyPin zc_pin;
      int st = provider(key, req.off_in_blk, static_cast<size_t>(req.req_len),
                        req.ttl, (req.flags & 1u) != 0, ep.buffer(), &out_len,
                        &out_crc, &hit_tier, &role, &zc_pin);
      resp.status = static_cast<uint32_t>(st);
      resp.mr_offset = 0;
      resp.len = out_len;
      resp.crc32c = out_crc;
      resp.hit_tier = hit_tier;
      resp.role = role;

      if (st == 200 && out_len > 0 && zc_pin.data_ptr != nullptr) {
        uint32_t ext_rkey = 0;
        if (zc_pin.mr_base != nullptr && zc_pin.mr_size > 0 &&
            ep.register_external_mr(zc_pin.mr_base, zc_pin.mr_size,
                                    &ext_rkey) == 0 &&
            ext_rkey != 0) {
          resp.zc_flags = 1u;
          resp.remote_addr = reinterpret_cast<uint64_t>(zc_pin.data_ptr);
          resp.remote_rkey = ext_rkey;
          active_pin = std::move(zc_pin.pin_holder);
          if (zerocopy_hits_out) {
            zerocopy_hits_out->fetch_add(1, std::memory_order_relaxed);
          }
        } else {
          std::memcpy(ep.buffer(), zc_pin.data_ptr, out_len);
        }
      }
    }
    if (write_all_nb(client_fd, reinterpret_cast<const char *>(&resp),
                     sizeof(resp), req_deadline) != 0) {
      break;
    }
  }

  active_pin.reset();
  ep.close();
  close_fd();
}

}  // namespace tiered_cache
}  // namespace OssFileSystem

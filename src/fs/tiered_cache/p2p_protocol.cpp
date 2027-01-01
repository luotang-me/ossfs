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
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>
#include <sstream>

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

// ==================== P2pConnectionTracer ====================

bool P2pConnectionTracer::get(const std::string &file_key,
                              std::string *upstream_out) const {
  uint64_t now = steady_now_us();
  std::lock_guard<std::mutex> lk(mu_);
  auto it = map_.find(file_key);
  if (it == map_.end()) return false;
  if (now >= it->second.expire_us) {
    map_.erase(it);
    return false;
  }
  if (upstream_out) *upstream_out = it->second.upstream;
  return true;
}

void P2pConnectionTracer::set(const std::string &file_key,
                              const std::string &upstream) {
  if (file_key.empty() || upstream.empty()) return;
  uint64_t exp = steady_now_us() + ttl_sec_ * 1000000ULL;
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
  map_[file_key] = Entry{upstream, exp};
}

void P2pConnectionTracer::erase(const std::string &file_key) {
  std::lock_guard<std::mutex> lk(mu_);
  map_.erase(file_key);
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

std::vector<std::string> P2pRootSelector::roots() const {
  std::lock_guard<std::mutex> lk(mu_);
  return default_roots_;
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
    const std::unordered_set<std::string> &blacklist,
    std::string_view path) const {
  auto ranked = rank_roots(routing_key, path);
  for (const auto &r : ranked) {
    if (blacklist.find(r) == blacklist.end()) {
      return r;
    }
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

void P2pTreeManager::erase_subtree_locked(FileTree *tree,
                                          const std::string &node_addr) {
  auto it = tree->nodes.find(node_addr);
  if (it == tree->nodes.end()) return;

  // Detach from parent's children list (or Root's direct_children).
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

  // BFS collect node + all descendants and remove them so orphaned downstream
  // Agents re-attach smoothly to healthy branches on their next request.
  std::deque<std::string> q;
  q.push_back(node_addr);
  while (!q.empty()) {
    std::string cur = std::move(q.front());
    q.pop_front();
    auto cit = tree->nodes.find(cur);
    if (cit == tree->nodes.end()) continue;
    for (const auto &c : cit->second.children) {
      q.push_back(c);
    }
    tree->nodes.erase(cit);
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
    const std::vector<std::string> &blacklist) {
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

  // Apply reported blacklist to heal broken branches before making routing
  // decisions (exact eic-p2p Tree::erase healing semantics).
  for (const auto &dead : blacklist) {
    if (!dead.empty() && tree.nodes.count(dead) > 0) {
      erase_subtree_locked(&tree, dead);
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
    if (nit->second.parent.empty()) {
      dec.redirect = false;
      dec.assigned_depth = 1;
      return dec;
    }
    const std::string &p = nit->second.parent;
    if (bl.count(p) == 0 && tree.nodes.count(p) > 0) {
      dec.redirect = true;
      dec.redirect_to = p;
      dec.assigned_depth = nit->second.depth;
      total_redirects_.fetch_add(1, std::memory_order_relaxed);
      return dec;
    }
    // Existing parent disappeared or was blacklisted -> detach and re-place.
    erase_subtree_locked(&tree, client_addr);
  }

  // Case 2: Root still has free direct child slots -> admit directly under Root.
  if (tree.direct_children.size() < opts_.max_direct_children) {
    TreeNode node;
    node.addr = client_addr;
    node.parent.clear();
    node.depth = 1;
    node.last_seen_us = now_us;
    tree.direct_children.push_back(client_addr);
    tree.nodes[client_addr] = std::move(node);
    dec.redirect = false;
    dec.assigned_depth = 1;
    return dec;
  }

  // Case 3: Root direct fan-out saturated -> pick healthiest non-blacklisted
  // parent Agent with free child capacity minimizing (depth, children.size())!
  std::string best_parent;
  uint32_t best_depth = UINT32_MAX;
  size_t best_load = SIZE_MAX;
  for (const auto &[addr, node] : tree.nodes) {
    if (addr == client_addr || bl.count(addr) > 0) continue;
    if (node.children.size() >= opts_.max_agent_children) continue;
    if (node.depth < best_depth ||
        (node.depth == best_depth && node.children.size() < best_load)) {
      best_depth = node.depth;
      best_load = node.children.size();
      best_parent = addr;
    }
  }

  if (!best_parent.empty()) {
    TreeNode node;
    node.addr = client_addr;
    node.parent = best_parent;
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

  // Tree fully saturated across all Agents -> serve directly from Root rather
  // than deadlocking.
  dec.redirect = false;
  dec.assigned_depth = 1;
  return dec;
}

void P2pTreeManager::report_node_failed(const std::string &node_addr,
                                        const std::string &file_key) {
  if (node_addr.empty()) return;
  std::lock_guard<std::mutex> lk(mu_);
  agent_heartbeats_us_.erase(node_addr);
  if (!file_key.empty()) {
    auto it = trees_.find(file_key);
    if (it != trees_.end()) erase_subtree_locked(&it->second, node_addr);
    return;
  }
  for (auto &[fk, tree] : trees_) {
    (void)fk;
    if (tree.nodes.count(node_addr) > 0) {
      erase_subtree_locked(&tree, node_addr);
    }
  }
}

void P2pTreeManager::record_heartbeat(const std::string &agent_addr) {
  if (agent_addr.empty()) return;
  std::lock_guard<std::mutex> lk(mu_);
  agent_heartbeats_us_[agent_addr] = steady_now_us();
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
      it = agent_heartbeats_us_.erase(it);
    } else {
      ++it;
    }
  }
  for (const auto &dead : stale) {
    for (auto &[fk, tree] : trees_) {
      (void)fk;
      if (tree.nodes.count(dead) > 0) {
        erase_subtree_locked(&tree, dead);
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
     << ",\"total_heals\":" << total_heals() << ",\"trees\":{";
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

P2pWireCompress p2p_wire_compress_adaptive(const void *src, size_t src_len,
                                           P2pWireCompress mode,
                                           std::string_view accept_encoding,
                                           std::string *out_wire) {
  if (!src || !out_wire || src_len < 4096 || mode == P2pWireCompress::kOff) {
    return P2pWireCompress::kOff;
  }
  std::string acc = to_lower_ascii(accept_encoding);
  const bool allow_zstd =
      acc.empty() || acc.find("zstd") != std::string::npos;
  const bool allow_lz4 =
      acc.empty() || acc.find("lz4") != std::string::npos;

  // Quick entropy probe: skip compression on random/encrypted/media blobs!
  if (!clouddrive::lz4_is_compressible_sample(
          static_cast<const uint8_t *>(src), src_len)) {
    return P2pWireCompress::kOff;
  }

  const bool try_zstd =
      (mode == P2pWireCompress::kZstd || mode == P2pWireCompress::kAuto) &&
      allow_zstd && DynZstd::global().loaded;
  if (try_zstd) {
    const auto &zs = DynZstd::global();
    size_t bound = zs.compress_bound(src_len);
    std::string buf(bound, '\0');
    size_t csz = zs.compress(buf.data(), buf.size(), src, src_len, /*level=*/1);
    if (!zs.is_error(csz) && csz > 0 && csz * 10 <= src_len * 9) {
      buf.resize(csz);
      *out_wire = std::move(buf);
      return P2pWireCompress::kZstd;
    }
    if (mode == P2pWireCompress::kZstd) return P2pWireCompress::kOff;
  }

  if ((mode == P2pWireCompress::kLz4 || mode == P2pWireCompress::kAuto ||
       mode == P2pWireCompress::kZstd) &&
      allow_lz4) {
    size_t bound = clouddrive::lz4_compress_bound(src_len);
    std::string buf(bound, '\0');
    size_t csz = 0;
    if (clouddrive::lz4_compress_block(
            static_cast<const uint8_t *>(src), src_len,
            reinterpret_cast<uint8_t *>(buf.data()), buf.size(), &csz) == 0 &&
        csz > 0 && csz * 10 <= src_len * 9) {
      buf.resize(csz);
      *out_wire = std::move(buf);
      return P2pWireCompress::kLz4;
    }
  }
  return P2pWireCompress::kOff;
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

  // 3. Plain static CSV list fallback.
  return parse_addr_list(trimmed);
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
  std::string host;
  uint16_t port = 0;
  if (!parse_host_port(peer_addr, &host, &port) || port == 0) {
    return -EINVAL;
  }
  if (host.empty()) host = "127.0.0.1";

  struct addrinfo hints {};
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_family = AF_UNSPEC;
  struct addrinfo *res = nullptr;
  std::string port_str = std::to_string(port);
  int gai = ::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
  if (gai != 0 || !res) return -EHOSTUNREACH;

  const uint64_t deadline = steady_now_us() + timeout_ms * 1000ULL;
  int last_err = -ECONNREFUSED;
  int connected_fd = -1;

  for (struct addrinfo *rp = res; rp != nullptr; rp = rp->ai_next) {
    int fd = ::socket(rp->ai_family,
                      rp->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                      rp->ai_protocol);
    if (fd < 0) {
      last_err = -errno;
      continue;
    }
    set_tcp_nodelay(fd);
    int cr = ::connect(fd, rp->ai_addr, rp->ai_addrlen);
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
  ::freeaddrinfo(res);
  if (connected_fd < 0) return last_err;

  if (ssl_ctx_) {
    SSL *ssl = ::SSL_new(ssl_ctx_);
    if (!ssl) {
      ::close(connected_fd);
      return -ENOMEM;
    }
    ::SSL_set_fd(ssl, connected_fd);
    struct in_addr v4 {};
    struct in6_addr v6 {};
    if (::inet_pton(AF_INET, host.c_str(), &v4) != 1 &&
        ::inet_pton(AF_INET6, host.c_str(), &v6) != 1) {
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

int P2pHttpClient::do_exchange(int fd, ssl_st *ssl, const std::string &raw_req,
                               uint64_t deadline_us, P2pHttpResponse *resp,
                               bool *peer_wants_close) {
  int wr = write_all_nb_io(fd, ssl, raw_req.data(), raw_req.size(), deadline_us);
  if (wr != 0) return wr;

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

  if (has_content_len && content_len > 0) {
    int br = read_exact_body_io(fd, ssl, &raw_resp, hdr_end, content_len,
                                deadline_us);
    if (br != 0) return br;
    resp->body.assign(raw_resp.data() + hdr_end, content_len);
  }
  return 0;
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
    int rc = do_exchange(conn.fd, conn.ssl, raw_req, deadline, resp, &peer_close);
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
  uint64_t idle_since_us = 0;

  explicit ConnState(int f) : fd(f) {}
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

  std::string host;
  uint16_t port = 0;
  if (!parse_host_port(listen_addr_, &host, &port)) {
    return -EINVAL;
  }
  if (host.empty()) host = "0.0.0.0";

  if (::pipe2(stop_pipe_, O_NONBLOCK | O_CLOEXEC) != 0) {
    return -errno;
  }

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

  int fd = ::socket(res->ai_family,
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
  std::string resolved_addr = listen_addr_;
  uint16_t resolved_port = port;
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
  stopping_.store(false, std::memory_order_release);
  running_.store(true, std::memory_order_release);

  workers_.reserve(worker_threads_);
  for (size_t i = 0; i < worker_threads_; ++i) {
    workers_.emplace_back(&P2pHttpServer::worker_loop, this);
  }
  accept_thread_ = std::thread(&P2pHttpServer::accept_loop, this);
  return 0;
}

void P2pHttpServer::stop() {
  if (!running_.exchange(false, std::memory_order_acq_rel)) return;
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
      if (efd == stop_pipe_[0]) return;
      if (efd == listen_fd_) {
        while (!stopping_.load(std::memory_order_acquire)) {
          int cfd = ::accept4(listen_fd_, nullptr, nullptr,
                              SOCK_NONBLOCK | SOCK_CLOEXEC);
          if (cfd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            break;
          }
          set_tcp_nodelay(cfd);
          park_idle_conn(std::make_unique<ConnState>(cfd));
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

    P2pHttpResponse resp;
    if (handler_) {
      handler_(req, &resp);
    } else {
      resp.status = 404;
      resp.status_text = "Not Found";
    }

    const bool use_sendfile = (resp.sendfile_fd >= 0);
    const size_t body_len = use_sendfile ? resp.sendfile_len : resp.body.size();

    std::string raw_resp;
    raw_resp.reserve(256 + (use_sendfile ? 0 : resp.body.size()));
    raw_resp += "HTTP/1.1 ";
    raw_resp += std::to_string(resp.status);
    raw_resp += " ";
    raw_resp += resp.status_text.empty() ? "OK" : resp.status_text;
    raw_resp += "\r\nContent-Length: ";
    raw_resp += std::to_string(body_len);
    raw_resp += "\r\nConnection: ";
    raw_resp += (req.keep_alive && !stopping_.load(std::memory_order_acquire))
                    ? "keep-alive"
                    : "close";
    raw_resp += "\r\n";
    for (const auto &[hk, hv] : resp.headers) {
      raw_resp += hk;
      raw_resp += ": ";
      raw_resp += hv;
      raw_resp += "\r\n";
    }
    raw_resp += "\r\n";
    if (!use_sendfile && !resp.body.empty()) {
      raw_resp.append(resp.body);
    }

    const uint64_t wr_deadline = steady_now_us() + 10000000ULL;
    if (write_all_nb_io(client_fd, ssl, raw_resp.data(), raw_resp.size(),
                        wr_deadline, stop_pipe_[0]) != 0) {
      resp.reset_sendfile_fd();
      detach_epoll_on_close();
      return;
    }
    if (use_sendfile && resp.sendfile_len > 0) {
      int sf_rc = sendfile_or_ssl_nb(client_fd, ssl, resp.sendfile_fd,
                                     resp.sendfile_off, resp.sendfile_len,
                                     wr_deadline, stop_pipe_[0]);
      if (sf_rc != 0) {
        resp.reset_sendfile_fd();
        detach_epoll_on_close();
        return;
      }
      sendfile_responses_.fetch_add(1, std::memory_order_relaxed);
      sendfile_bytes_.fetch_add(resp.sendfile_len, std::memory_order_relaxed);
    }
    resp.reset_sendfile_fd();
    if (!req.keep_alive || stopping_.load(std::memory_order_acquire)) {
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
                             uint32_t num_qps)
    : resolved_dev_(resolve_p2p_rdma_device(rdma_dev)),
      mr_bytes_(std::clamp<uint64_t>(mr_mb > 0 ? mr_mb : 8, 4, 256) * 1024ULL *
                1024ULL),
      tos_(tos),
      auth_secret_(std::move(auth_secret)),
      timeout_ms_(std::clamp<uint64_t>(timeout_ms > 0 ? timeout_ms : 500, 50,
                                       30000)),
      num_qps_(std::clamp<uint32_t>(num_qps > 0 ? num_qps : 8, 1, 32)) {}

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
  if (sess->ep.init(resolved_dev_, per_qp_mr, /*port=*/1, /*gid_index=*/-1,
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

  const uint64_t deadline = steady_now_us() + timeout_ms_ * 1000ULL;
  P2pRdmaBlockRespHdr resp{};
  if (write_all_nb(sess->ctrl_fd, wire.data(), wire.size(), deadline) != 0 ||
      read_all_nb(sess->ctrl_fd, &resp, sizeof(resp), deadline) != 0 ||
      resp.magic != kP2pRdmaMagic) {
    sess->ready.store(false, std::memory_order_release);
    ::close(sess->ctrl_fd);
    sess->ctrl_fd = -1;
    sess->ep.close();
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
      sess->ready.store(false, std::memory_order_release);
      ::close(sess->ctrl_fd);
      sess->ctrl_fd = -1;
      sess->ep.close();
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
                            std::atomic<uint64_t> *zerocopy_hits_out) {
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
  std::string err;
  if (ep.init(rdma_dev, eff_mr, /*port=*/1, /*gid_index=*/-1, &err) != 0 ||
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

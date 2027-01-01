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

// P55 (P2-33): Standalone C++ offline cache/WAL/staging parser & verifier
// (`ossfs2-cache-parser`, inspired by TosFuse fuse/tools/cache_parser.cc).
// Supports inspect, verify (with optional expected ETag/CRC64 remote reconcile),
// repair, seal, abandon (--authorize-abandon), export, and JSON record dump.

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#ifdef OSSFS_HAVE_LIBCURL
#include <curl/curl.h>
#endif

#include "common/ops_self_heal.h"
#include "fs/tiered_cache/engine/chunk_block_cache_engine.h"
#include "fs/tiered_cache/shm_cache_engine.h"

namespace {
std::string trim_header_value(std::string v) {
  while (!v.empty() &&
         (v.front() == ' ' || v.front() == '\t' || v.front() == '\r' ||
          v.front() == '\n')) {
    v.erase(v.begin());
  }
  while (!v.empty() &&
         (v.back() == ' ' || v.back() == '\t' || v.back() == '\r' ||
          v.back() == '\n')) {
    v.pop_back();
  }
  if (v.size() >= 2 && v.front() == '"' && v.back() == '"') {
    v = v.substr(1, v.size() - 2);
  }
  return v;
}

bool parse_u64_decimal(const std::string &s, uint64_t *out) {
  if (s.empty() || !out) return false;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
  }
  char *ep = nullptr;
  errno = 0;
  unsigned long long cv = std::strtoull(s.c_str(), &ep, 10);
  if (errno != 0 || ep != s.c_str() + s.size()) return false;
  *out = static_cast<uint64_t>(cv);
  return true;
}

// P78 (G71-P2-07): Strictly parse the first HTTP status line (`HTTP/1.x <code>`).
int parse_http_status_code(const std::string &resp) {
  size_t eol = resp.find("\r\n");
  if (eol == std::string::npos) eol = resp.find('\n');
  std::string line = (eol == std::string::npos) ? resp : resp.substr(0, eol);
  if (line.rfind("HTTP/", 0) != 0) return -1;
  size_t sp = line.find(' ');
  if (sp == std::string::npos) return -1;
  while (sp < line.size() && line[sp] == ' ') ++sp;
  if (sp + 3 > line.size()) return -1;
  if (!std::isdigit(static_cast<unsigned char>(line[sp])) ||
      !std::isdigit(static_cast<unsigned char>(line[sp + 1])) ||
      !std::isdigit(static_cast<unsigned char>(line[sp + 2]))) {
    return -1;
  }
  if (sp + 3 < line.size() && line[sp + 3] != ' ' && line[sp + 3] != '\t') {
    return -1;
  }
  return (line[sp] - '0') * 100 + (line[sp + 1] - '0') * 10 +
         (line[sp + 2] - '0');
}

// P78 (G71-P2-07): RFC 3986 host:port parser supporting IPv6 literals `[::1]:port`.
bool parse_host_port(const std::string &hostport, const std::string &default_port,
                     std::string *host_out, std::string *port_out) {
  if (hostport.empty() || !host_out || !port_out) return false;
  if (hostport.front() == '[') {
    size_t rb = hostport.find(']');
    if (rb == std::string::npos || rb <= 1) return false;
    *host_out = hostport.substr(1, rb - 1);
    if (rb + 1 == hostport.size()) {
      *port_out = default_port;
      return true;
    }
    if (hostport[rb + 1] != ':' || rb + 2 >= hostport.size()) return false;
    *port_out = hostport.substr(rb + 2);
  } else {
    size_t first_col = hostport.find(':');
    size_t last_col = hostport.rfind(':');
    if (first_col != last_col) {
      // Unbracketed IPv6 literal is ambiguous with :port; require `[...]`.
      return false;
    }
    if (first_col != std::string::npos) {
      *host_out = hostport.substr(0, first_col);
      *port_out = hostport.substr(first_col + 1);
    } else {
      *host_out = hostport;
      *port_out = default_port;
    }
  }
  if (host_out->empty() || port_out->empty()) return false;
  for (char c : *port_out) {
    if (c < '0' || c > '9') return false;
  }
  return true;
}

#ifdef OSSFS_HAVE_LIBCURL
struct CurlHeadAccum {
  std::string etag;
  std::string crc64_str;
};

size_t curl_head_header_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
  const size_t total = size * nmemb;
  auto *acc = static_cast<CurlHeadAccum *>(userdata);
  if (!acc || total == 0) return total;
  std::string line(ptr, total);
  size_t colon = line.find(':');
  if (colon != std::string::npos) {
    std::string k = line.substr(0, colon);
    for (char &ch : k) {
      if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }
    if (k == "etag") {
      acc->etag = trim_header_value(line.substr(colon + 1));
    } else if (k == "x-oss-hash-crc64ecma" || k == "x-tos-hash-crc64ecma") {
      acc->crc64_str = trim_header_value(line.substr(colon + 1));
    }
  }
  return total;
}

bool fetch_remote_head_curl(const std::string &url, std::string *etag_out,
                            uint64_t *crc64_out, bool *has_crc64_out,
                            std::string *err_out) {
  CURL *curl = ::curl_easy_init();
  if (!curl) {
    if (err_out) *err_out = "curl_easy_init() failed";
    return false;
  }
  CurlHeadAccum acc;
  ::curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
  ::curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
  ::curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  ::curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 5L);
  ::curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
  ::curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
  ::curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, curl_head_header_cb);
  ::curl_easy_setopt(curl, CURLOPT_HEADERDATA, &acc);
  CURLcode crc = ::curl_easy_perform(curl);
  long http_code = 0;
  if (crc == CURLE_OK) {
    ::curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
  }
  ::curl_easy_cleanup(curl);
  if (crc != CURLE_OK) {
    if (err_out) {
      *err_out = std::string("curl HEAD failed: ") + ::curl_easy_strerror(crc);
    }
    return false;
  }
  if (http_code != 200L) {
    if (err_out) {
      *err_out = "remote HEAD returned HTTP " + std::to_string(http_code);
    }
    return false;
  }
  if (etag_out) *etag_out = acc.etag;
  if (!acc.crc64_str.empty() && crc64_out && has_crc64_out) {
    uint64_t cv = 0;
    if (parse_u64_decimal(acc.crc64_str, &cv)) {
      *crc64_out = cv;
      *has_crc64_out = true;
    }
  }
  return true;
}
#endif

// P62 (N-P1-31) + P78 (G71-P2-07): Live remote HTTP/HTTPS S3 HEAD metadata
// fetcher with strict HTTP status-line parsing, IPv6 `[::1]:port` literal
// support, and libcurl TLS support for `https://`.
bool fetch_remote_http_head(const std::string &url, std::string *etag_out,
                            uint64_t *crc64_out, bool *has_crc64_out,
                            std::string *err_out) {
  if (has_crc64_out) *has_crc64_out = false;
  if (url.rfind("https://", 0) == 0) {
#ifdef OSSFS_HAVE_LIBCURL
    return fetch_remote_head_curl(url, etag_out, crc64_out, has_crc64_out,
                                  err_out);
#else
    if (err_out) *err_out = "https:// remote-url requires libcurl support";
    return false;
#endif
  }
  if (url.rfind("http://", 0) != 0) {
    if (err_out) *err_out = "remote-url must start with http:// or https://";
    return false;
  }
  std::string rest = url.substr(7);
  size_t slash = rest.find('/');
  std::string hostport = (slash == std::string::npos) ? rest : rest.substr(0, slash);
  std::string path = (slash == std::string::npos) ? "/" : rest.substr(slash);
  std::string host;
  std::string port;
  if (!parse_host_port(hostport, "80", &host, &port)) {
    if (err_out) *err_out = "invalid host:port in remote-url: " + hostport;
    return false;
  }
  struct addrinfo hints {};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  struct addrinfo *res = nullptr;
  if (::getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || !res) {
    if (err_out) *err_out = "DNS resolution failed for " + host;
    return false;
  }
  int fd = ::socket(res->ai_family, res->ai_socktype | SOCK_CLOEXEC, res->ai_protocol);
  if (fd < 0) {
    ::freeaddrinfo(res);
    if (err_out) *err_out = "socket() failed";
    return false;
  }
  struct timeval tv { 5, 0 };
  (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  if (::connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
    ::close(fd);
    ::freeaddrinfo(res);
    if (err_out) *err_out = "connect() failed to " + hostport;
    return false;
  }
  ::freeaddrinfo(res);
  std::string req = "HEAD " + path + " HTTP/1.1\r\nHost: " + hostport +
                    "\r\nConnection: close\r\n\r\n";
  if (::send(fd, req.data(), req.size(), MSG_NOSIGNAL) <= 0) {
    ::close(fd);
    if (err_out) *err_out = "send() failed";
    return false;
  }
  std::string resp;
  char buf[2048];
  ssize_t rn = 0;
  while ((rn = ::recv(fd, buf, sizeof(buf), 0)) > 0) {
    resp.append(buf, static_cast<size_t>(rn));
    if (resp.find("\r\n\r\n") != std::string::npos || resp.size() > 32768) break;
  }
  ::close(fd);
  int status_code = parse_http_status_code(resp);
  if (status_code != 200) {
    if (err_out) {
      *err_out = (status_code > 0)
                     ? ("remote HEAD returned HTTP " + std::to_string(status_code))
                     : "malformed HTTP status line from remote HEAD";
    }
    return false;
  }
  auto extract_hdr = [&](const std::string &target_lower) -> std::string {
    size_t pos = resp.find("\r\n");
    while (pos != std::string::npos && pos + 2 < resp.size()) {
      pos += 2;
      size_t end = resp.find("\r\n", pos);
      if (end == std::string::npos || end == pos) break;
      std::string line = resp.substr(pos, end - pos);
      size_t c = line.find(':');
      if (c != std::string::npos) {
        std::string k = line.substr(0, c);
        for (char &ch : k) {
          if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
        }
        if (k == target_lower) {
          return trim_header_value(line.substr(c + 1));
        }
      }
      pos = end;
    }
    return {};
  };
  if (etag_out) *etag_out = extract_hdr("etag");
  std::string crc_s = extract_hdr("x-oss-hash-crc64ecma");
  if (crc_s.empty()) crc_s = extract_hdr("x-tos-hash-crc64ecma");
  if (!crc_s.empty() && crc64_out && has_crc64_out) {
    uint64_t cv = 0;
    if (parse_u64_decimal(crc_s, &cv)) {
      *crc64_out = cv;
      *has_crc64_out = true;
    }
  }
  return true;
}
}  // namespace

static void print_usage() {
  fprintf(
      stderr,
      "Usage: ossfs2-cache-parser "
      "[--mode=inspect|verify|repair|seal|abandon|export] "
      "[--shm-cache] [--chunk-block] [--verify-data] [--offline] "
      "[--authorize-abandon] [--export=<path>] "
      "[--remote-url=http(s)://host:port/key] "
      "[--expected-etag=<etag>] [--expected-crc64=<u64>] [--dump-records] "
      "<path>\n");
}

int main(int argc, char **argv) {
  using Inspector = OssFileSystem::OfflineCacheInspector;
  Inspector::Mode mode = Inspector::Mode::kInspect;
  Inspector::RunOptions opts;
  bool dump_records = false;
  bool shm_cache_mode = false;
  bool chunk_block_mode = false;
  bool chunk_block_verify_data = false;
  std::string target_path;
  std::string remote_url;

  for (int i = 1; i < argc; ++i) {
    std::string a(argv[i]);
    if (a == "-h" || a == "--help") {
      print_usage();
      return 0;
    } else if (a == "--shm-cache") {
      shm_cache_mode = true;
    } else if (a == "--chunk-block") {
      chunk_block_mode = true;
    } else if (a == "--verify-data") {
      chunk_block_verify_data = true;
    } else if (a == "--offline") {
      opts.offline = true;
    } else if (a == "--authorize-abandon") {
      opts.authorize_abandon = true;
    } else if (a == "--dump-records") {
      dump_records = true;
    } else if (a.rfind("--mode=", 0) == 0) {
      if (!Inspector::parse_mode(a.substr(7), &mode)) {
        fprintf(stderr, "ERROR: invalid mode '%s'\n", a.substr(7).c_str());
        return 2;
      }
    } else if (a.rfind("--export=", 0) == 0) {
      opts.export_path = a.substr(9);
    } else if (a.rfind("--remote-url=", 0) == 0) {
      remote_url = a.substr(13);
    } else if (a.rfind("--expected-etag=", 0) == 0) {
      opts.expected_etag = a.substr(16);
    } else if (a.rfind("--expected-crc64=", 0) == 0) {
      std::string v = a.substr(17);
      char *ep = nullptr;
      errno = 0;
      unsigned long long crc = std::strtoull(v.c_str(), &ep, 10);
      if (v.empty() || errno != 0 || ep != v.c_str() + v.size()) {
        fprintf(stderr, "ERROR: invalid --expected-crc64 value\n");
        return 2;
      }
      opts.expected_crc64 = static_cast<uint64_t>(crc);
      opts.has_expected_crc64 = true;
    } else if (!a.empty() && a[0] != '-') {
      target_path = a;
    } else {
      fprintf(stderr, "ERROR: unknown option '%s'\n", a.c_str());
      return 2;
    }
  }

  if (target_path.empty()) {
    print_usage();
    return 2;
  }

  if (shm_cache_mode) {
    std::string json_out, err_out;
    int rc = OssFileSystem::tiered_cache::shm_engine::CacheInstance::
        inspect_offline_json(target_path, &json_out, &err_out);
    if (!json_out.empty()) {
      printf("%s\n", json_out.c_str());
    } else {
      fprintf(stderr, "ERROR: SHM cache inspection failed (%d): %s\n", rc,
              err_out.c_str());
    }
    return rc == 0 ? 0 : 1;
  }

  if (chunk_block_mode) {
    std::string json_out, err_out;
    int rc = OssFileSystem::tiered_cache::engine::ChunkBlockCacheEngine::
        inspect_offline_json(target_path, chunk_block_verify_data, &json_out,
                             &err_out);
    if (!json_out.empty()) {
      printf("%s\n", json_out.c_str());
    } else {
      fprintf(stderr, "ERROR: ChunkBlock inspection failed (%d): %s\n", rc,
              err_out.c_str());
    }
    return rc == 0 ? 0 : 1;
  }

  if (!remote_url.empty() && !opts.offline) {
    std::string r_etag, r_err;
    uint64_t r_crc = 0;
    bool r_has_crc = false;
    if (!fetch_remote_http_head(remote_url, &r_etag, &r_crc, &r_has_crc, &r_err)) {
      fprintf(stderr, "ERROR: remote HEAD failed: %s\n", r_err.c_str());
      return 1;
    }
    if (opts.expected_etag.empty() && !r_etag.empty()) {
      opts.expected_etag = r_etag;
    }
    if (!opts.has_expected_crc64 && r_has_crc) {
      opts.expected_crc64 = r_crc;
      opts.has_expected_crc64 = true;
    }
  }

  if (dump_records) {
    printf("%s\n", Inspector::dump_records_json(target_path).c_str());
    return 0;
  }

  auto rep = Inspector::run_mode(target_path, mode, opts);
  printf("%s\n", Inspector::format_report_json(rep).c_str());
  const bool do_repair = (mode == Inspector::Mode::kRepair);
  return (rep.ok || (do_repair && rep.repaired_bytes > 0)) ? 0 : 1;
}

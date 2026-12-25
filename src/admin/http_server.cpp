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

#include "http_server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <photon/net/http/server.h>
#include <photon/thread/thread.h>
#include <poll.h>
#include <pthread.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include <atomic>
#include <cctype>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#include <sstream>
#include <system_error>
#include <thread>
#include <vector>

#include "common/cgroup_mem.h"
#include "common/filesystem.h"
#include "common/logger.h"
#include "common/uds_path_util.h"
#include "common/utils.h"
#include "metric/metrics_server.h"

namespace OssFileSystem {
namespace Admin {

namespace {

std::atomic<uint64_t> g_ctrl_http_request_total{0};
std::atomic<uint64_t> g_ctrl_http_rejected_total{0};
std::atomic<int64_t> g_ctrl_http_inflight{0};

const char *http_status_reason(int status) {
  switch (status) {
    case 200: return "OK";
    case 400: return "Bad Request";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 408: return "Request Timeout";
    case 409: return "Conflict";
    case 422: return "Unprocessable Entity";
    case 429: return "Too Many Requests";
    case 500: return "Internal Server Error";
    case 501: return "Not Implemented";
    case 503: return "Service Unavailable";
    case 504: return "Gateway Timeout";
    default: return "OK";
  }
}

int hex_digit_val(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::string url_decode_query_component(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (size_t i = 0; i < sv.size(); ++i) {
    if (sv[i] == '%' && i + 2 < sv.size()) {
      int hi = hex_digit_val(sv[i + 1]);
      int lo = hex_digit_val(sv[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
        continue;
      }
    }
    out.push_back(sv[i]);
  }
  return out;
}

// P59 (N-P0-23): Sanitize request_id to prevent CRLF HTTP header injection
// and JSON injection in responses.
std::string sanitize_request_id(std::string_view raw) {
  std::string out;
  out.reserve(std::min<size_t>(raw.size(), 128));
  for (size_t i = 0; i < raw.size() && out.size() < 128; ++i) {
    unsigned char c = static_cast<unsigned char>(raw[i]);
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

bool verify_uds_peer_uid(int fd) {
#ifdef SO_PEERCRED
  struct ucred cred {};
  socklen_t len = sizeof(cred);
  if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0 &&
      len == sizeof(cred)) {
    const uid_t self_uid = ::geteuid();
    return cred.uid == 0 || cred.uid == self_uid;
  }
#endif
  // P66 (G63-P0-30): Fail CLOSED if SO_PEERCRED cannot be retrieved.
  return false;
}

// P74 (G71-P0-28 / G71-P2-13): Proper JSON top-level string-field parser
// (immune to value-shadowing where another string value contains `"key":"fake"`).
bool parse_json_string_at(const std::string &body, size_t *idx_io,
                          std::string *out) {
  size_t i = *idx_io;
  if (i >= body.size() || body[i] != '"') return false;
  ++i;
  std::string val;
  while (i < body.size()) {
    char c = body[i++];
    if (c == '"') {
      *idx_io = i;
      if (out) *out = std::move(val);
      return true;
    }
    if (c == '\\') {
      if (i >= body.size()) return false;
      char e = body[i++];
      switch (e) {
        case '"': val.push_back('"'); break;
        case '\\': val.push_back('\\'); break;
        case '/': val.push_back('/'); break;
        case 'b': val.push_back('\b'); break;
        case 'f': val.push_back('\f'); break;
        case 'n': val.push_back('\n'); break;
        case 'r': val.push_back('\r'); break;
        case 't': val.push_back('\t'); break;
        default: val.push_back(e); break;
      }
    } else {
      val.push_back(c);
    }
  }
  return false;
}

void skip_json_ws(const std::string &body, size_t *idx_io) {
  while (*idx_io < body.size() &&
         (body[*idx_io] == ' ' || body[*idx_io] == '\t' ||
          body[*idx_io] == '\r' || body[*idx_io] == '\n')) {
    ++(*idx_io);
  }
}

bool skip_json_value(const std::string &body, size_t *idx_io) {
  skip_json_ws(body, idx_io);
  if (*idx_io >= body.size()) return false;
  char c = body[*idx_io];
  if (c == '"') {
    return parse_json_string_at(body, idx_io, nullptr);
  }
  if (c == '{' || c == '[') {
    int depth = 0;
    while (*idx_io < body.size()) {
      char ch = body[*idx_io];
      if (ch == '"') {
        if (!parse_json_string_at(body, idx_io, nullptr)) return false;
        continue;
      }
      if (ch == '{' || ch == '[') {
        ++depth;
      } else if (ch == '}' || ch == ']') {
        if (--depth == 0) {
          ++(*idx_io);
          return true;
        }
      }
      ++(*idx_io);
    }
    return false;
  }
  // Primitive (number, true, false, null).
  while (*idx_io < body.size() && body[*idx_io] != ',' &&
         body[*idx_io] != '}' && body[*idx_io] != ']' &&
         body[*idx_io] != ' ' && body[*idx_io] != '\t' &&
         body[*idx_io] != '\r' && body[*idx_io] != '\n') {
    ++(*idx_io);
  }
  return true;
}

std::string extract_json_field_simple(const std::string &body,
                                      const std::string &key) {
  size_t i = 0;
  skip_json_ws(body, &i);
  if (i >= body.size() || body[i] != '{') return {};
  ++i;
  while (i < body.size()) {
    skip_json_ws(body, &i);
    if (i >= body.size() || body[i] == '}') return {};
    if (body[i] == ',') {
      ++i;
      continue;
    }
    std::string field_key;
    if (!parse_json_string_at(body, &i, &field_key)) return {};
    skip_json_ws(body, &i);
    if (i >= body.size() || body[i] != ':') return {};
    ++i;
    skip_json_ws(body, &i);
    if (field_key == key) {
      std::string val;
      if (i < body.size() && body[i] == '"' &&
          parse_json_string_at(body, &i, &val)) {
        return val;
      }
      return {};
    }
    if (!skip_json_value(body, &i)) return {};
  }
  return {};
}

// Strict RFC 9112 Transfer-Encoding parser: accepts ONLY a single exact
// `"chunked"` token; rejects empty/duplicate/stacked/unknown transfer codings.
// Returns 0 if valid `"chunked"`, 501 for unknown coding, 400 for malformed/dup.
int parse_strict_transfer_encoding(std::string_view raw,
                                   bool already_saw_te) {
  if (already_saw_te) return 400;
  std::vector<std::string> tokens;
  size_t pos = 0;
  while (pos <= raw.size()) {
    size_t comma = raw.find(',', pos);
    std::string_view tok = (comma == std::string_view::npos)
                               ? raw.substr(pos)
                               : raw.substr(pos, comma - pos);
    while (!tok.empty() && (tok.front() == ' ' || tok.front() == '\t')) {
      tok.remove_prefix(1);
    }
    while (!tok.empty() && (tok.back() == ' ' || tok.back() == '\t')) {
      tok.remove_suffix(1);
    }
    if (tok.empty()) return 400;
    std::string low(tok.size(), '\0');
    for (size_t k = 0; k < tok.size(); ++k) {
      low[k] = static_cast<char>(
          std::tolower(static_cast<unsigned char>(tok[k])));
    }
    tokens.push_back(std::move(low));
    if (comma == std::string_view::npos) break;
    pos = comma + 1;
  }
  if (tokens.size() != 1) {
    // Reject stacked/duplicate transfer-encodings (e.g. `gzip, chunked` or
    // `chunked, chunked`).
    return (tokens.size() > 1 && tokens.back() != "chunked") ? 400 : 501;
  }
  if (tokens[0] != "chunked") return 501;
  return 0;
}

constexpr size_t kMaxHttpUdsBodyBytes = (1u << 20);
constexpr size_t kMaxHttpUdsTrailerBytes = 4096;

bool parse_strict_dec_size(std::string_view s, size_t *out) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
  if (s.empty() || s.size() > 18) return false;
  size_t v = 0;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
    v = v * 10 + static_cast<size_t>(c - '0');
    if (v > kMaxHttpUdsBodyBytes) return false;
  }
  *out = v;
  return true;
}

bool decode_chunked_body(std::string_view raw, std::string *decoded_out,
                         bool *complete_out) {
  *complete_out = false;
  decoded_out->clear();
  size_t pos = 0;
  while (pos < raw.size()) {
    size_t crlf = raw.find("\r\n", pos);
    if (crlf == std::string_view::npos) {
      if (raw.size() - pos > 64) return false;
      return true;  // need more bytes
    }
    std::string_view size_sv = raw.substr(pos, crlf - pos);
    size_t semi = size_sv.find(';');
    if (semi != std::string_view::npos) size_sv = size_sv.substr(0, semi);
    while (!size_sv.empty() && (size_sv.front() == ' ' || size_sv.front() == '\t')) {
      size_sv.remove_prefix(1);
    }
    while (!size_sv.empty() && (size_sv.back() == ' ' || size_sv.back() == '\t')) {
      size_sv.remove_suffix(1);
    }
    if (size_sv.empty() || size_sv.size() > 16) return false;
    size_t chunk_sz = 0;
    for (char c : size_sv) {
      unsigned digit = 0;
      if (c >= '0' && c <= '9') {
        digit = static_cast<unsigned>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        digit = static_cast<unsigned>(c - 'a' + 10);
      } else if (c >= 'A' && c <= 'F') {
        digit = static_cast<unsigned>(c - 'A' + 10);
      } else {
        return false;
      }
      if (chunk_sz > (kMaxHttpUdsBodyBytes >> 4)) return false;
      chunk_sz = (chunk_sz << 4) | digit;
    }
    pos = crlf + 2;
    if (chunk_sz == 0) {
      // Bound optional trailers and require terminating CRLF.
      std::string_view rem = raw.substr(pos);
      if (rem.size() > kMaxHttpUdsTrailerBytes) return false;
      if (rem.size() >= 2 && rem[0] == '\r' && rem[1] == '\n') {
        *complete_out = true;
        return true;
      }
      if (rem.find("\r\n\r\n") != std::string_view::npos) {
        *complete_out = true;
        return true;
      }
      return true;  // wait for terminating CRLF / trailer end
    }
    if (chunk_sz > kMaxHttpUdsBodyBytes ||
        decoded_out->size() > kMaxHttpUdsBodyBytes - chunk_sz) {
      return false;
    }
    if (raw.size() - pos < chunk_sz + 2) return true;  // need more bytes
    if (raw[pos + chunk_sz] != '\r' || raw[pos + chunk_sz + 1] != '\n') {
      return false;
    }
    decoded_out->append(raw.data() + pos, chunk_sz);
    pos += chunk_sz + 2;
  }
  return true;
}

bool read_http_uds_request(int fd, HttpUdsRequest *req_out, int timeout_ms,
                           int *error_status_out = nullptr) {
  if (error_status_out) *error_status_out = 0;
  std::string raw;
  raw.reserve(1024);
  char buf[4096];
  size_t header_end = std::string::npos;
  size_t content_len = 0;
  bool has_content_length = false;
  bool is_chunked = false;
  bool has_transfer_encoding = false;
  auto deadline = std::chrono::steady_clock::now() +
                  std::chrono::milliseconds(timeout_ms);
  while (raw.size() < kMaxHttpUdsBodyBytes + 65536u) {
    auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return false;
    int wait_ms = static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
            .count());
    struct pollfd pfd { fd, POLLIN, 0 };
    int pr = ::poll(&pfd, 1, std::max(1, wait_ms));
    if (pr <= 0) return false;
    ssize_t rn = ::read(fd, buf, sizeof(buf));
    if (rn <= 0) {
      if (rn < 0 && errno == EINTR) continue;
      break;
    }
    raw.append(buf, static_cast<size_t>(rn));
    if (header_end == std::string::npos) {
      header_end = raw.find("\r\n\r\n");
      if (header_end == std::string::npos && raw.size() > 65536u) {
        if (error_status_out) *error_status_out = 400;
        return false;
      }
      if (header_end != std::string::npos) {
        std::string hdrs = raw.substr(0, header_end);
        std::istringstream iss(hdrs);
        std::string line;
        if (std::getline(iss, line)) {
          if (!line.empty() && line.back() == '\r') line.pop_back();
          std::istringstream ls(line);
          ls >> req_out->method >> req_out->target;
        }
        while (std::getline(iss, line)) {
          if (!line.empty() && line.back() == '\r') line.pop_back();
          size_t c = line.find(':');
          if (c == std::string::npos) continue;
          std::string k = line.substr(0, c);
          std::string v = line.substr(c + 1);
          while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) {
            v.erase(0, 1);
          }
          for (char &ch : k) {
            ch = static_cast<char>(
                std::tolower(static_cast<unsigned char>(ch)));
          }
          if (k == "content-length") {
            size_t parsed_cl = 0;
            if (!parse_strict_dec_size(v, &parsed_cl)) {
              if (error_status_out) *error_status_out = 400;
              return false;
            }
            if (has_content_length && parsed_cl != content_len) {
              if (error_status_out) *error_status_out = 400;
              return false;
            }
            content_len = parsed_cl;
            has_content_length = true;
          } else if (k == "transfer-encoding") {
            int te_err =
                parse_strict_transfer_encoding(v, has_transfer_encoding);
            if (te_err != 0) {
              if (error_status_out) *error_status_out = te_err;
              return false;
            }
            has_transfer_encoding = true;
            is_chunked = true;
          } else if (k == "x-request-id") {
            req_out->request_id = sanitize_request_id(v);
          }
        }
        // P66 (G63-P0-30) + P74 (G71-P2-13): Reject dual Transfer-Encoding +
        // Content-Length HTTP request smuggling (RFC 9112 Section 6.3).
        if (has_transfer_encoding && has_content_length) {
          if (error_status_out) *error_status_out = 400;
          return false;
        }
      }
    }
    if (header_end != std::string::npos) {
      if (is_chunked) {
        std::string decoded;
        bool done = false;
        if (!decode_chunked_body(
                std::string_view(raw).substr(header_end + 4), &decoded,
                &done)) {
          if (error_status_out) *error_status_out = 400;
          return false;
        }
        if (done) {
          req_out->body = std::move(decoded);
          req_out->query_params = parse_http_query_params(req_out->target);
          return !req_out->method.empty() && !req_out->target.empty();
        }
      } else if (raw.size() - (header_end + 4) >= content_len) {
        req_out->body = raw.substr(header_end + 4, content_len);
        req_out->query_params = parse_http_query_params(req_out->target);
        return !req_out->method.empty() && !req_out->target.empty();
      }
    }
  }
  return false;
}

void write_all_fd(int fd, const std::string &data) {
  size_t off = 0;
  while (off < data.size()) {
    ssize_t wn =
        ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
    if (wn < 0 && errno == EINTR) continue;
    if (wn <= 0) break;
    off += static_cast<size_t>(wn);
  }
}

HttpUdsResponse dispatch_http_uds(const HttpUdsRequest &req,
                                  ControlAdmissionGate *admission,
                                  const HttpUdsRouteHandler &custom_handler,
                                  const HttpUdsServerOptions *opts) {
  g_ctrl_http_request_total.fetch_add(1, std::memory_order_relaxed);
  HttpUdsResponse resp;
  // P66 (G63-P0-29): Strip `?query` for clean route matching while preserving
  // full `req.target` and parsed `req.query_params` for inspection.
  const size_t qpos = req.target.find('?');
  const std::string_view route =
      (qpos == std::string::npos)
          ? std::string_view(req.target)
          : std::string_view(req.target).substr(0, qpos);
  if (route == "/metrics") {
    // Allow custom_handler (e.g. `ossfs2 monitor` Prometheus aggregator) to
    // serve `/metrics` when provided instead of preempting it!
    if (custom_handler) {
      auto custom_resp = custom_handler(req);
      if (custom_resp.status != 404) return custom_resp;
    }
    resp.status = 200;
    resp.content_type = "text/plain; version=0.0.4; charset=utf-8";
    resp.body = Metric::format_prometheus_metrics_cached(1000) +
                format_controller_prometheus_metrics();
    return resp;
  }
  if (route == "/healthz") {
    resp.status = 200;
    resp.body = "{\"status\":\"ok\"}\n";
    return resp;
  }
  if (route == "/readyz") {
    const bool ready = Metric::is_service_ready();
    resp.status = ready ? 200 : 503;
    resp.body = ready ? "{\"status\":\"ready\"}\n" : "{\"status\":\"not_ready\"}\n";
    return resp;
  }
  if (route == "/v1/metrics") {
    if (req.target.find("operation_stats") != std::string::npos && admission) {
      resp.status = 200;
      resp.body = admission->format_stats_json() + "\n";
      return resp;
    }
    if (req.target.find("instance_state") != std::string::npos) {
      resp.status = 200;
      if (opts && opts->instance_state_cb) {
        resp.body = opts->instance_state_cb();
        if (resp.body.empty() || resp.body.back() != '\n') {
          resp.body.push_back('\n');
        }
      } else {
        resp.body = std::string("{\"service_ready\":") +
                    (Metric::is_service_ready() ? "true" : "false") +
                    ",\"pid\":" + std::to_string(::getpid()) + "}\n";
      }
      return resp;
    }
    if (req.target.find("cgroup_memory") != std::string::npos) {
      const std::string cg_root =
          (opts && !opts->cgroup_root.empty()) ? opts->cgroup_root
                                               : std::string("/sys/fs/cgroup");
      const std::string slice_pfx =
          (opts && !opts->pool_slice_name.empty()) ? opts->pool_slice_name
                                                   : std::string("ossfs2");
      auto cg = detect_cgroup_memory(cg_root);
      // P74 (G71-P0-28): Aggregate the daemon pool slice instead of scanning
      // only the controller's own leaf `.service` cgroup!
      auto slice = aggregate_ossfs2_pool_cgroup_memory(cg_root, slice_pfx);
      std::ostringstream oss;
      oss << "{\"cgroup_version\":" << cg.cgroup_version
          << ",\"limit_bytes\":" << cg.limit_bytes
          << ",\"current_bytes\":" << cg.current_bytes
          << ",\"oom_kill_count\":" << cg.oom_kill_count
          << ",\"is_unlimited\":" << (cg.is_unlimited ? "true" : "false")
          << ",\"limit_known\":" << (cg.limit_opt.has_value() ? "true" : "false")
          << ",\"current_known\":"
          << (cg.current_opt.has_value() ? "true" : "false")
          << ",\"slice_total_current_bytes\":" << slice.total_current_bytes
          << ",\"slice_total_oom_kills\":" << slice.total_oom_kills
          << ",\"slice_units_scanned\":" << slice.units_scanned << "}\n";
      resp.status = 200;
      resp.body = oss.str();
      return resp;
    }
    resp.status = 200;
    resp.content_type = "text/plain; version=0.0.4; charset=utf-8";
    resp.body = Metric::format_prometheus_metrics_cached(1000) +
                format_controller_prometheus_metrics();
    return resp;
  }

  // Control mutations (`/v1/mount`, `/v1/umount`, `/v1/switchbackend`) pass
  // through ControlAdmissionGate (409/429/503) before hitting custom_handler.
  if (route == "/v1/mount" || route == "/v1/umount" ||
      route == "/v1/switchbackend") {
    ControlAdmissionGate::Lease lease;
    if (admission) {
      std::string target_key = extract_json_field_simple(req.body, "mountpoint");
      if (target_key.empty()) {
        auto qit = req.query_params.find("mountpoint");
        if (qit != req.query_params.end()) target_key = qit->second;
      }
      if (target_key.empty()) {
        target_key = extract_json_field_simple(req.body, "slot_id");
      }
      if (target_key.empty()) {
        auto qit = req.query_params.find("slot_id");
        if (qit != req.query_params.end()) target_key = qit->second;
      }
      auto verdict =
          admission->try_admit(target_key, std::string(route), &lease);
      if (verdict != ControlAdmissionGate::Verdict::kAdmitted) {
        g_ctrl_http_rejected_total.fetch_add(1, std::memory_order_relaxed);
        resp.status = static_cast<int>(verdict);
        resp.body = "{\"ok\":false,\"status\":" + std::to_string(resp.status) +
                    ",\"request_id\":\"" + req.request_id +
                    "\",\"error\":\"admission_rejected\"}\n";
        return resp;
      }
    }
    if (custom_handler) {
      HttpUdsRequest norm_req = req;
      norm_req.target = std::string(route);
      resp = custom_handler(norm_req);
      if (lease) lease.release(resp.status >= 200 && resp.status < 300);
      return resp;
    }
    resp.status = 200;
    resp.body = "{\"ok\":true,\"request_id\":\"" + req.request_id + "\"}\n";
    return resp;
  }

  if (custom_handler) {
    HttpUdsRequest norm_req = req;
    norm_req.target = std::string(route);
    return custom_handler(norm_req);
  }
  resp.status = 404;
  resp.body = "{\"ok\":false,\"error\":\"not_found\"}\n";
  return resp;
}

}  // namespace

std::map<std::string, std::string> parse_http_query_params(
    std::string_view target) {
  std::map<std::string, std::string> out;
  size_t qpos = target.find('?');
  if (qpos == std::string_view::npos || qpos + 1 >= target.size()) return out;
  std::string_view qs = target.substr(qpos + 1);
  size_t frag = qs.find('#');
  if (frag != std::string_view::npos) qs = qs.substr(0, frag);
  size_t pos = 0;
  while (pos < qs.size()) {
    size_t amp = qs.find('&', pos);
    std::string_view pair = (amp == std::string_view::npos)
                                ? qs.substr(pos)
                                : qs.substr(pos, amp - pos);
    if (!pair.empty()) {
      size_t eq = pair.find('=');
      if (eq == std::string_view::npos) {
        std::string k = url_decode_query_component(pair);
        if (!k.empty()) out[std::move(k)] = "";
      } else {
        std::string k = url_decode_query_component(pair.substr(0, eq));
        std::string v = url_decode_query_component(pair.substr(eq + 1));
        if (!k.empty()) out[std::move(k)] = std::move(v);
      }
    }
    if (amp == std::string_view::npos) break;
    pos = amp + 1;
  }
  return out;
}

std::string format_controller_prometheus_metrics() {
  std::ostringstream oss;
  oss << "# HELP ossfs2_controller_http_request_total Total HTTP-over-UDS requests handled.\n"
      << "# TYPE ossfs2_controller_http_request_total counter\n"
      << "ossfs2_controller_http_request_total "
      << g_ctrl_http_request_total.load(std::memory_order_relaxed) << "\n"
      << "# HELP ossfs2_controller_rejected_total Total HTTP-over-UDS requests rejected (403/409/429/503).\n"
      << "# TYPE ossfs2_controller_rejected_total counter\n"
      << "ossfs2_controller_rejected_total "
      << g_ctrl_http_rejected_total.load(std::memory_order_relaxed) << "\n"
      << "# HELP ossfs2_controller_inflight Current inflight HTTP-over-UDS requests.\n"
      << "# TYPE ossfs2_controller_inflight gauge\n"
      << "ossfs2_controller_inflight "
      << std::max<int64_t>(0, g_ctrl_http_inflight.load(std::memory_order_relaxed))
      << "\n";
  return oss.str();
}

int start_http_server(const std::atomic<bool> &is_stopping,
                      std::string &exposed_ip, uint16_t port) {
  std::string bind_ip = exposed_ip;
  if (bind_ip == "localhost") {
    bind_ip = "127.0.0.1";
  }
  struct in_addr v4 {};
  struct in6_addr v6 {};
  if (bind_ip.empty() ||
      (::inet_pton(AF_INET, bind_ip.c_str(), &v4) != 1 &&
       ::inet_pton(AF_INET6, bind_ip.c_str(), &v6) != 1)) {
    LOG_ERROR("Refusing to bind metrics HTTP server on invalid --metrics_ip=`",
              exposed_ip);
    return -EINVAL;
  }

  Metric::MetricHandler *handler = new Metric::MetricHandler();
  if (!handler) {
    LOG_ERRNO_RETURN(1, -1, "fail to new MetricHandler");
  }
  DEFER(delete handler);

  auto server = photon::net::http::new_http_server();
  if (!server) {
    LOG_ERRNO_RETURN(1, -1, "fail to new_http_server");
  }
  DEFER(delete server);

  auto tcpserver = photon::net::new_tcp_socket_server();
  if (!tcpserver) {
    LOG_ERRNO_RETURN(1, -1, "fail to new_tcp_socket_server");
  }
  DEFER({
    tcpserver->terminate();
    delete tcpserver;
  });

  tcpserver->timeout(1000UL * 1000 * 10);  // 10s
  int reuse = 1;
  if (tcpserver->setsockopt(SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) !=
      0) {
    LOG_WARN("metrics HTTP server setsockopt(SO_REUSEADDR) failed: `",
             strerror(errno));
  }
  if (tcpserver->bind(port, photon::net::IPAddr(bind_ip.c_str())) != 0) {
    LOG_ERROR("metrics HTTP server bind(`:`) failed: `", bind_ip, port,
              strerror(errno));
    return -1;
  }
  if (tcpserver->listen() != 0) {
    LOG_ERROR("metrics HTTP server listen(`:`) failed: `", bind_ip, port,
              strerror(errno));
    return -1;
  }

  server->add_handler(handler);
  tcpserver->set_handler(server->get_connection_handler());
  tcpserver->start_loop();

  while (!is_stopping.load(std::memory_order_acquire)) {
    photon::thread_usleep(200 * 1000);
  }

  LOG_INFO("http server stopped.");
  return 0;
}

int start_http_uds_server(const std::atomic<bool> &is_stopping,
                          const std::string &uds_path,
                          ControlAdmissionGate *admission,
                          HttpUdsRouteHandler custom_handler,
                          const HttpUdsServerOptions *opts) {
  // P59 (N-P0-23) + P66 (G63-P0-30): Race-free verified flock BEFORE unlinking
  // any prior socket; fail CLOSED if lock cannot be acquired, and NEVER unlink
  // the lockfile inode on shutdown!
  const std::string lock_path = uds_path + ".lock";
  int lock_fd = open_or_create_with_flock_verified(lock_path, 0600, 0);
  if (lock_fd < 0) {
    return (errno == EWOULDBLOCK || errno == EAGAIN) ? -EADDRINUSE : -errno;
  }

  int lfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (lfd < 0) {
    int err = -errno;
    if (lock_fd >= 0) ::close(lock_fd);
    return err;
  }
  int br = bind_uds_socket_long_path(lfd, uds_path, /*unlink_existing=*/true);
  if (br < 0) {
    ::close(lfd);
    if (lock_fd >= 0) ::close(lock_fd);
    return br;
  }
  (void)::chmod(uds_path.c_str(), 0600);
  struct stat bound_st {};
  const bool have_bound_st = (::lstat(uds_path.c_str(), &bound_st) == 0);
  if (::listen(lfd, 128) != 0) {
    int err = -errno;
    ::close(lfd);
    (void)::unlink(uds_path.c_str());
    if (lock_fd >= 0) ::close(lock_fd);
    return err;
  }

  // P59 (N-P0-22) + P74 (G71-P0-28): Bounded multi-threaded worker pool (8
  // workers, max 128 queued sockets), SO_SNDTIMEO on worker sockets, and
  // lock-released non-blocking 503 busy reply on accept queue saturation.
  static constexpr size_t kWorkers = 8;
  static constexpr size_t kMaxQueuedFds = 128;
  std::mutex q_mu;
  std::condition_variable q_cv;
  std::deque<int> q_fds;
  bool workers_stopping = false;
  static std::atomic<uint64_t> req_seq{1};
  const HttpUdsServerOptions opts_copy = opts ? *opts : HttpUdsServerOptions{};
  const HttpUdsServerOptions *eff_opts = opts ? &opts_copy : nullptr;

  auto handle_conn = [&](int cfd) {
    struct InflightGuard {
      InflightGuard() {
        g_ctrl_http_inflight.fetch_add(1, std::memory_order_relaxed);
      }
      ~InflightGuard() {
        g_ctrl_http_inflight.fetch_sub(1, std::memory_order_relaxed);
      }
    } inflight_guard;

    struct timeval snd_tv {};
    snd_tv.tv_sec = 5;
    snd_tv.tv_usec = 0;
    (void)::setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &snd_tv, sizeof(snd_tv));

    if (!verify_uds_peer_uid(cfd)) {
      g_ctrl_http_rejected_total.fetch_add(1, std::memory_order_relaxed);
      const std::string denied =
          "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n"
          "Content-Length: 36\r\nConnection: close\r\n\r\n"
          "{\"ok\":false,\"error\":\"unauthorized\"}\n";
      write_all_fd(cfd, denied);
      ::close(cfd);
      return;
    }
    HttpUdsRequest req;
    int parse_err_status = 0;
    if (read_http_uds_request(cfd, &req, 3000, &parse_err_status)) {
      req.request_id = sanitize_request_id(req.request_id);
      if (req.request_id.empty()) {
        req.request_id =
            "req-" + std::to_string(req_seq.fetch_add(1, std::memory_order_relaxed));
      }
      HttpUdsResponse resp =
          dispatch_http_uds(req, admission, custom_handler, eff_opts);
      std::ostringstream oss;
      oss << "HTTP/1.1 " << resp.status << " " << http_status_reason(resp.status)
          << "\r\nContent-Type: " << resp.content_type
          << "\r\nX-Request-Id: " << req.request_id
          << "\r\nContent-Length: " << resp.body.size()
          << "\r\nConnection: close\r\n\r\n"
          << resp.body;
      write_all_fd(cfd, oss.str());
    } else if (parse_err_status != 0) {
      g_ctrl_http_rejected_total.fetch_add(1, std::memory_order_relaxed);
      std::string body =
          "{\"ok\":false,\"error\":\"malformed_http_request\"}\n";
      std::ostringstream oss;
      oss << "HTTP/1.1 " << parse_err_status << " "
          << http_status_reason(parse_err_status)
          << "\r\nContent-Type: application/json"
          << "\r\nContent-Length: " << body.size()
          << "\r\nConnection: close\r\n\r\n"
          << body;
      write_all_fd(cfd, oss.str());
    }
    ::close(cfd);
  };

  std::vector<std::thread> workers;
  workers.reserve(kWorkers);
  try {
    for (size_t i = 0; i < kWorkers; ++i) {
      workers.emplace_back([&]() {
#ifdef __linux__
        (void)::pthread_setname_np(::pthread_self(), "ossfs2-http-uds");
#endif
        while (true) {
          int cfd = -1;
          {
            std::unique_lock<std::mutex> lk(q_mu);
            q_cv.wait(lk, [&]() { return workers_stopping || !q_fds.empty(); });
            if (q_fds.empty() && workers_stopping) break;
            cfd = q_fds.front();
            q_fds.pop_front();
          }
          handle_conn(cfd);
        }
      });
    }
  } catch (const std::system_error &e) {
    {
      std::lock_guard<std::mutex> lk(q_mu);
      workers_stopping = true;
    }
    q_cv.notify_all();
    for (auto &w : workers) {
      if (w.joinable()) w.join();
    }
    ::close(lfd);
    (void)::unlink(uds_path.c_str());
    if (lock_fd >= 0) ::close(lock_fd);
    int err = e.code().value();
    return err > 0 ? -err : -EAGAIN;
  }

  while (!is_stopping.load(std::memory_order_acquire)) {
    struct pollfd pfd { lfd, POLLIN, 0 };
    int pr = ::poll(&pfd, 1, 50);
    if (pr <= 0) continue;
    int cfd = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
    if (cfd < 0) continue;
    bool overloaded = false;
    {
      std::lock_guard<std::mutex> lk(q_mu);
      if (q_fds.size() >= kMaxQueuedFds) {
        overloaded = true;
      } else {
        q_fds.push_back(cfd);
      }
    }
    if (overloaded) {
      // P74 (G71-P0-28): Release `q_mu` BEFORE non-blocking 503 send so a
      // stalled client can never freeze the worker pool or accept loop!
      g_ctrl_http_rejected_total.fetch_add(1, std::memory_order_relaxed);
      static constexpr char kBusy[] =
          "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n"
          "Content-Length: 34\r\nConnection: close\r\n\r\n"
          "{\"ok\":false,\"error\":\"overloaded\"}\n";
      (void)::send(cfd, kBusy, sizeof(kBusy) - 1, MSG_DONTWAIT | MSG_NOSIGNAL);
      ::close(cfd);
      continue;
    }
    q_cv.notify_one();
  }
  // P66 (G63-P0-29): Fence admission and drain active control operations BEFORE
  // tearing down the worker threads so in-flight handlers finish cleanly while
  // any newly queued requests immediately receive 503.
  if (admission) {
    (void)admission->fence_and_drain(5000);
  }
  {
    std::lock_guard<std::mutex> lk(q_mu);
    workers_stopping = true;
  }
  q_cv.notify_all();
  for (auto &w : workers) {
    if (w.joinable()) w.join();
  }
  ::close(lfd);
  if (have_bound_st) {
    struct stat cur_st {};
    if (::lstat(uds_path.c_str(), &cur_st) == 0 &&
        cur_st.st_dev == bound_st.st_dev && cur_st.st_ino == bound_st.st_ino) {
      (void)::unlink(uds_path.c_str());
    }
  } else {
    (void)::unlink(uds_path.c_str());
  }
  if (lock_fd >= 0) {
    ::close(lock_fd);
  }
  return 0;
}

int send_http_uds_request(const std::string &uds_path,
                          const std::string &method,
                          const std::string &target,
                          const std::string &body,
                          const std::string &request_id,
                          HttpUdsResponse *resp_out, int timeout_ms) {
  if (!resp_out) return -EINVAL;
  int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -errno;
  int cr = connect_uds_socket_long_path(fd, uds_path);
  if (cr < 0) {
    ::close(fd);
    return cr;
  }
  if (timeout_ms > 0) {
    struct timeval tv {};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  }
  std::ostringstream oss;
  oss << method << " " << target << " HTTP/1.1\r\nHost: localhost\r\n";
  if (!request_id.empty()) {
    oss << "X-Request-Id: " << request_id << "\r\n";
  }
  if (!body.empty()) {
    oss << "Content-Type: application/json\r\nContent-Length: " << body.size()
        << "\r\n";
  }
  oss << "Connection: close\r\n\r\n" << body;
  write_all_fd(fd, oss.str());

  std::string raw;
  char buf[4096];
  auto deadline = std::chrono::steady_clock::now() +
                  std::chrono::milliseconds(timeout_ms);
  while (true) {
    auto now = std::chrono::steady_clock::now();
    if (now >= deadline) break;
    int wait_ms = static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
            .count());
    struct pollfd pfd { fd, POLLIN, 0 };
    int pr = ::poll(&pfd, 1, std::max(1, wait_ms));
    if (pr <= 0) break;
    ssize_t rn = ::read(fd, buf, sizeof(buf));
    if (rn <= 0) {
      if (rn < 0 && errno == EINTR) continue;
      break;
    }
    raw.append(buf, static_cast<size_t>(rn));
  }
  ::close(fd);

  size_t sep = raw.find("\r\n\r\n");
  if (sep == std::string::npos) return -EIO;
  std::string status_line = raw.substr(0, raw.find("\r\n"));
  std::istringstream ss(status_line);
  std::string proto;
  int code = 0;
  ss >> proto >> code;
  resp_out->status = code;
  resp_out->body = raw.substr(sep + 4);
  return 0;
}

}  // namespace Admin
}  // namespace OssFileSystem

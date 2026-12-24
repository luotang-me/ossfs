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

#pragma once

#include <arpa/inet.h>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <photon/common/executor/executor.h>
#include <photon/net/http/server.h>
#include <photon/net/security-context/tls-stream.h>
#include <photon/net/socket.h>
#include <photon/photon.h>
#include <photon/thread/thread11.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "common/fuse.h"
#include "common/macros.h"
#include "fs/file.h"
#include "fs/fs.h"
#include "metric/metrics_server.h"
#include "fs/random_write_context.h"
#include "metric/metrics.h"
#include "oss/clouddrive/cd_admin.h"
#include "oss/clouddrive/cd_api.h"
#include "oss/clouddrive/cd_authorize.h"
#include "oss/clouddrive/cd_photon_http.h"
#include "oss/clouddrive/cd_id_cache.h"
#include "oss/clouddrive/cd_journal.h"
#include "oss/clouddrive/cd_socketio.h"
#include "oss/clouddrive/cd_json.h"
#include "oss/clouddrive/cd_oauth.h"
#include "oss/clouddrive/cd_read_cache.h"
#include "oss/clouddrive/cd_store.h"
#include "oss/clouddrive/cd_util.h"


namespace OssFileSystem {
namespace clouddrive {
namespace test_harness {

class TempDirGuard {
 public:
  explicit TempDirGuard(const std::string &prefix) {
    std::string tmpl = "/tmp/" + prefix + "_XXXXXX";
    char *p = ::mkdtemp(tmpl.data());
    EXPECT_NE(p, nullptr);
    if (p) path_ = p;
  }
  ~TempDirGuard() {
    if (!path_.empty()) {
      std::error_code ec;
      std::filesystem::remove_all(path_, ec);
    }
  }
  const std::string &path() const {
    return path_;
  }

 private:
  std::string path_;
};

inline std::string read_upload_source(UploadSource *src, uint64_t offset,
                               uint64_t size) {
  std::string out(size, '\0');
  if (size > 0) {
    EXPECT_EQ(src->pread(&out[0], size, offset), static_cast<ssize_t>(size));
  }
  return out;
}

class FakeHttpTransport : public IHttpTransport {
 public:
  struct RecordedRequest {
    HttpMethod method;
    std::string url;
    std::vector<HttpHeader> headers;
    std::string body;
    bool accept_gzip = false;
    uint64_t timeout_us = 0;
  };

  using Handler = std::function<int(const RecordedRequest &, HttpResponse &)>;

  explicit FakeHttpTransport(Handler h) : handler_(std::move(h)) {}

  int send(HttpRequest &req, HttpResponse &resp) override {
    resp.clear();
    RecordedRequest rec;
    rec.method = req.method;
    rec.url = req.url;
    rec.headers = req.headers;
    rec.accept_gzip = req.accept_gzip;
    rec.timeout_us = req.timeout_us;
    if (!req.body.empty()) {
      rec.body = req.body;
    } else if (req.body_source && req.body_size > 0) {
      rec.body = read_upload_source(req.body_source, req.body_offset,
                                    req.body_size);
    }
    {
      std::lock_guard<std::mutex> lk(mu_);
      requests.push_back(rec);
    }

    int r = handler_(rec, resp);
    if (r < 0) return r;
    if (req.sink && resp.ok() && !resp.body.empty()) {
      req.sink->reset();
      ssize_t w = req.sink->write(resp.body.data(), resp.body.size());
      if (w < 0) return static_cast<int>(w);
      resp.sink_bytes = static_cast<uint64_t>(w);
      resp.body.clear();
    }
    return 0;
  }

  std::vector<RecordedRequest> requests;

 private:
  std::mutex mu_;
  Handler handler_;
};

inline std::string header_value(const std::vector<HttpHeader> &headers,
                         std::string_view name) {
  for (const auto &h : headers) {
    if (h.name.size() == name.size() &&
        strncasecmp(h.name.data(), name.data(), name.size()) == 0) {
      return h.value;
    }
  }
  return {};
}


struct MockCloudNode {
  std::string id;
  std::string name;
  std::string parent_id;
  bool is_dir = false;
  bool trashed = false;
  std::string data;
  std::string version = "v1";
  std::string mtime = "2026-01-01T00:00:00Z";
  uint64_t fs_id = 0;
};

class MockCloudHttpServer {
 public:
  explicit MockCloudHttpServer(Provider provider) : provider_(provider) {
    if (provider == Provider::kBaidu) {
      nodes_["/"] = {"/", "/", "", true, false, "", "v0",
                     "2026-01-01T00:00:00Z", 1};
    } else {
      nodes_["root-id"] = {"root-id", "root", "", true, false, "", "v0"};
    }
  }

  ~MockCloudHttpServer() {
    sock_.reset();
    http_.reset();
  }

  uint16_t start() {
    sock_.reset(photon::net::new_tcp_socket_server());
    http_.reset(photon::net::http::new_http_server());
    sock_->timeout(10UL * 1000 * 1000);
    if (sock_->bind_v4localhost(0) < 0 || sock_->listen() < 0) return 0;
    http_->add_handler({this, &MockCloudHttpServer::handle});
    sock_->set_handler(http_->get_connection_handler());
    sock_->start_loop();
    port_ = sock_->getsockname().port;
    return port_;
  }

  void add_node(MockCloudNode n) {
    std::lock_guard<std::mutex> l(mu_);
    nodes_[n.id] = std::move(n);
  }

  void set_fail_uploads(int count) {
    fail_uploads_remaining_.store(count);
  }

  void set_fail_chunk_puts_after(int pass_chunks, int fail_count) {
    std::lock_guard<std::mutex> l(mu_);
    chunk_puts_to_pass_ = pass_chunks;
    chunk_puts_to_fail_ = fail_count;
  }

  void clear_upload_stats() {
    std::lock_guard<std::mutex> l(mu_);
    chunk_put_offsets_.clear();
    session_creates_ = 0;
    session_cancels_ = 0;
  }

  void clear_sessions() {
    std::lock_guard<std::mutex> l(mu_);
    sessions_.clear();
  }

  std::vector<uint64_t> chunk_put_offsets() {
    std::lock_guard<std::mutex> l(mu_);
    return chunk_put_offsets_;
  }

  int session_creates() {
    std::lock_guard<std::mutex> l(mu_);
    return session_creates_;
  }

  int session_cancels() {
    std::lock_guard<std::mutex> l(mu_);
    return session_cancels_;
  }

  void clear_recorded_ranges() {
    std::lock_guard<std::mutex> l(mu_);
    recorded_ranges_.clear();
  }

  std::vector<std::pair<uint64_t, uint64_t>> recorded_ranges() {
    std::lock_guard<std::mutex> l(mu_);
    return recorded_ranges_;
  }

  std::string get_single_node_data_named(const std::string &parent_id,
                                         const std::string &name) {
    std::lock_guard<std::mutex> l(mu_);
    for (const auto &kv : nodes_) {
      if (!kv.second.trashed && kv.second.parent_id == parent_id &&
          kv.second.name == name) {
        return kv.second.data;
      }
    }
    return {};
  }

  int count_nodes_named(const std::string &parent_id, const std::string &name) {
    std::lock_guard<std::mutex> l(mu_);
    int cnt = 0;
    for (const auto &kv : nodes_) {
      if (!kv.second.trashed && kv.second.parent_id == parent_id &&
          kv.second.name == name) {
        cnt++;
      }
    }
    return cnt;
  }

  std::string get_node_data(const std::string &id) {
    std::lock_guard<std::mutex> l(mu_);
    auto it = nodes_.find(id);
    return it == nodes_.end() ? std::string() : it->second.data;
  }

  void update_node_content(const std::string &id, std::string data,
                           std::string version) {
    std::lock_guard<std::mutex> l(mu_);
    auto it = nodes_.find(id);
    if (it != nodes_.end()) {
      it->second.data = std::move(data);
      it->second.version = std::move(version);
    }
  }

  void move_node(const std::string &id, const std::string &new_parent_id,
                 const std::string &new_name) {
    std::lock_guard<std::mutex> l(mu_);
    auto it = nodes_.find(id);
    if (it != nodes_.end()) {
      it->second.parent_id = new_parent_id;
      it->second.name = new_name;
    }
  }

  int copy_calls() {
    std::lock_guard<std::mutex> l(mu_);
    return copy_calls_;
  }
  int filemetas_calls() {
    std::lock_guard<std::mutex> l(mu_);
    return filemetas_calls_;
  }
  int locateupload_calls() {
    std::lock_guard<std::mutex> l(mu_);
    return locateupload_calls_;
  }
  void set_rotate_token_every(int every_n_requests) {
    std::lock_guard<std::mutex> l(mu_);
    rotate_token_every_ = every_n_requests;
    active_token_ = "mock-at-0";
    token_gen_ = 0;
    authed_req_count_ = 0;
    token_refresh_count_ = 0;
  }
  int token_refresh_count() {
    std::lock_guard<std::mutex> l(mu_);
    return token_refresh_count_;
  }

 private:
  struct UploadSession {
    std::string parent_id;
    std::string existing_id;
    std::string name;
    std::string buf;
    uint64_t expected_total = 0;
    std::map<uint64_t, std::string> parts;
  };

  static std::string url_decode(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
      if (s[i] == '%' && i + 2 < s.size()) {
        auto hex = [](char c) -> int {
          if (c >= '0' && c <= '9') return c - '0';
          if (c >= 'a' && c <= 'f') return c - 'a' + 10;
          if (c >= 'A' && c <= 'F') return c - 'A' + 10;
          return -1;
        };
        int h = hex(s[i + 1]), l = hex(s[i + 2]);
        if (h >= 0 && l >= 0) {
          out += static_cast<char>((h << 4) | l);
          i += 2;
          continue;
        }
      } else if (s[i] == '+') {
        out += ' ';
        continue;
      }
      out += s[i];
    }
    return out;
  }

  static std::string query_param(std::string_view target, std::string_view key) {
    size_t q = target.find('?');
    if (q == std::string_view::npos) return {};
    std::string_view qs = target.substr(q + 1);
    while (!qs.empty()) {
      size_t amp = qs.find('&');
      std::string_view pair = qs.substr(0, amp);
      size_t eq = pair.find('=');
      if (eq != std::string_view::npos && pair.substr(0, eq) == key) {
        return url_decode(pair.substr(eq + 1));
      }
      if (amp == std::string_view::npos) break;
      qs.remove_prefix(amp + 1);
    }
    return {};
  }

  static std::string read_req_body(photon::net::http::Request &req) {
    std::string body;
    char buf[65536];
    while (true) {
      ssize_t n = req.read(buf, sizeof(buf));
      if (n <= 0) break;
      body.append(buf, n);
    }
    return body;
  }

  static int send_json(photon::net::http::Response &resp, int code,
                       const std::string &json) {
    resp.set_result(code);
    resp.headers.insert("Content-Type", "application/json");
    resp.headers.content_length(json.size());
    if (!json.empty()) resp.write(json.data(), json.size());
    return 0;
  }

  static std::string gdrive_item_json(const MockCloudNode &n) {
    std::string mime = n.is_dir ? "application/vnd.google-apps.folder"
                                : "application/octet-stream";
    return "{\"id\":\"" + json_escape(n.id) + "\",\"name\":\"" +
           json_escape(n.name) + "\",\"mimeType\":\"" + mime +
           "\",\"size\":\"" + std::to_string(n.data.size()) +
           "\",\"modifiedTime\":\"" + n.mtime + "\",\"md5Checksum\":\"" +
           json_escape(n.version) + "\",\"parents\":[\"" +
           json_escape(n.parent_id) + "\"],\"trashed\":false}";
  }

  static std::string onedrive_item_json(const MockCloudNode &n) {
    std::string kind = n.is_dir ? "\"folder\":{}" : "\"file\":{}";
    std::string parent =
        n.parent_id.empty()
            ? ""
            : ",\"parentReference\":{\"id\":\"" + json_escape(n.parent_id) +
                  "\"}";
    return "{\"id\":\"" + json_escape(n.id) + "\",\"name\":\"" +
           json_escape(n.name) + "\",\"size\":" +
           std::to_string(n.is_dir ? 0 : n.data.size()) +
           ",\"lastModifiedDateTime\":\"" + n.mtime + "\",\"cTag\":\"" +
           json_escape(n.version) + "\"," + kind + parent + "}";
  }

  std::string next_id() {
    return "item-" + std::to_string(seq_.fetch_add(1));
  }

  int handle_range_download(const MockCloudNode &n,
                            photon::net::http::Request &req,
                            photon::net::http::Response &resp,
                            std::unique_lock<std::mutex> *lk = nullptr) {
    auto rng = req.headers.range();
    uint64_t total = n.data.size();
    if (rng.first >= 0) {
      uint64_t start = static_cast<uint64_t>(rng.first);
      if (start >= total) {
        if (lk && lk->owns_lock()) lk->unlock();
        resp.set_result(416);
        resp.headers.content_length(0);
        return 0;
      }
      uint64_t end = (rng.second >= 0)
                         ? std::min<uint64_t>(rng.second, total - 1)
                         : (total - 1);
      uint64_t len = end - start + 1;
      recorded_ranges_.emplace_back(start, len);
      std::string slice(n.data.data() + start, len);
      if (lk && lk->owns_lock()) lk->unlock();
      resp.set_result(206);
      resp.headers.content_range(start, end, total);
      resp.headers.content_length(len);
      resp.write(slice.data(), slice.size());
      return 0;
    }
    std::string full = n.data;
    if (lk && lk->owns_lock()) lk->unlock();
    resp.set_result(200);
    resp.headers.content_length(total);
    if (total > 0) resp.write(full.data(), full.size());
    return 0;
  }

  int handle(photon::net::http::Request &req,
             photon::net::http::Response &resp, std::string_view) {
    std::string target(req.target());
    std::string path = target.substr(0, target.find('?'));
    std::string body = read_req_body(req);

    if (path == "/token" && req.verb() == photon::net::http::Verb::POST) {
      std::string tok = "mock-at";
      {
        std::lock_guard<std::mutex> l(mu_);
        token_refresh_count_++;
        if (rotate_token_every_ > 0) {
          tok = active_token_;
        }
      }
      return send_json(
          resp, 200,
          "{\"access_token\":\"" + tok + "\",\"expires_in\":3600}");
    }
    if (path == "/mock_slow") {
      int delay_ms = atoi(query_param(target, "ms").c_str());
      if (delay_ms > 0) {
        photon::thread_usleep(static_cast<uint64_t>(delay_ms) * 1000ULL);
      }
      return send_json(resp, 200, R"({"slow_ok":true})");
    }
    if (path == "/mock_echo_auth") {
      std::string auth(req.headers["Authorization"]);
      std::string out = "{\"method\":\"" +
                        std::string(req.verb() == photon::net::http::Verb::GET
                                        ? "GET"
                                        : req.verb() == photon::net::http::Verb::POST
                                              ? "POST"
                                              : req.verb() == photon::net::http::Verb::PUT
                                                    ? "PUT"
                                                    : req.verb() == photon::net::http::Verb::PATCH
                                                          ? "PATCH"
                                                          : "DELETE") +
                        "\",\"auth\":\"" + json_escape(auth) +
                        "\",\"body_len\":" + std::to_string(body.size()) + "}";
      return send_json(resp, 200, out);
    }
    if (path == "/mock_redirect") {
      std::string loc = query_param(target, "to");
      resp.set_result(302);
      resp.headers.insert("Location", loc);
      resp.headers.content_length(0);
      return 0;
    }
    if (path == "/mock_gzip") {
      std::string payload = query_param(target, "repeat") == "big"
                                ? std::string(128 * 1024, 'G')
                                : std::string("{\"gzip_ok\":true,\"msg\":\"hello_curl_h2\"}");
      z_stream zs{};
      deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 16 + MAX_WBITS, 8,
                   Z_DEFAULT_STRATEGY);
      zs.next_in = reinterpret_cast<Bytef *>(payload.data());
      zs.avail_in = static_cast<uInt>(payload.size());
      std::string gz;
      char outbuf[16384];
      int ret = Z_OK;
      do {
        zs.next_out = reinterpret_cast<Bytef *>(outbuf);
        zs.avail_out = sizeof(outbuf);
        ret = deflate(&zs, Z_FINISH);
        gz.append(outbuf, sizeof(outbuf) - zs.avail_out);
      } while (ret == Z_OK);
      deflateEnd(&zs);
      resp.set_result(200);
      resp.headers.insert("Content-Type", "application/json");
      resp.headers.insert("Content-Encoding", "gzip");
      resp.headers.content_length(gz.size());
      resp.write(gz.data(), gz.size());
      return 0;
    }

    {
      std::lock_guard<std::mutex> l(mu_);
      if (rotate_token_every_ > 0) {
        std::string auth(req.headers["Authorization"]);
        if (!auth.empty()) {
          if (auth != "Bearer " + active_token_) {
            return send_json(resp, 401,
                             R"({"error":{"message":"token rotated"}})");
          }
          authed_req_count_++;
          if (authed_req_count_ % rotate_token_every_ == 0) {
            token_gen_++;
            active_token_ = "mock-at-" + std::to_string(token_gen_);
          }
        }
      }
    }

    if (provider_ == Provider::kGoogleDrive) {
      return handle_gdrive(req, resp, target, path, body);
    }
    if (provider_ == Provider::kBaidu) {
      return handle_baidu(req, resp, target, path, body);
    }
    return handle_onedrive(req, resp, target, path, body);
  }

  int handle_gdrive(photon::net::http::Request &req,
                    photon::net::http::Response &resp,
                    const std::string &target, const std::string &path,
                    const std::string &body) {
    using photon::net::http::Verb;
    std::unique_lock<std::mutex> l(mu_);

    if (path == "/upload/drive/v3/files" && req.verb() == Verb::POST) {
      if (consume_upload_failure()) {
        return send_json(resp, 500, R"({"error":{"message":"injected"}})");
      }
      if (query_param(target, "uploadType") == "multipart") {
        std::string ct(req.headers["Content-Type"]);
        size_t bpos = ct.find("boundary=");
        if (bpos == std::string::npos) {
          return send_json(resp, 400, R"({"error":{"message":"no boundary"}})");
        }
        std::string boundary = ct.substr(bpos + 9);
        std::string delim = "--" + boundary;
        size_t p1 = body.find(delim);
        size_t p1_hdr_end = (p1 != std::string::npos)
                                ? body.find("\r\n\r\n", p1)
                                : std::string::npos;
        size_t p2 = (p1_hdr_end != std::string::npos)
                        ? body.find("\r\n" + delim, p1_hdr_end + 4)
                        : std::string::npos;
        size_t p2_hdr_end = (p2 != std::string::npos)
                                ? body.find("\r\n\r\n", p2 + 2)
                                : std::string::npos;
        size_t p_end = (p2_hdr_end != std::string::npos)
                           ? body.rfind("\r\n" + delim + "--")
                           : std::string::npos;
        if (p1_hdr_end == std::string::npos || p2 == std::string::npos ||
            p2_hdr_end == std::string::npos || p_end == std::string::npos ||
            p_end < p2_hdr_end + 4) {
          return send_json(resp, 400,
                           R"({"error":{"message":"bad multipart"}})");
        }
        std::string meta_json =
            body.substr(p1_hdr_end + 4, p2 - (p1_hdr_end + 4));
        std::string payload =
            body.substr(p2_hdr_end + 4, p_end - (p2_hdr_end + 4));
        auto doc = parse_json(meta_json);
        std::string id = next_id();
        MockCloudNode &node = nodes_[id];
        node.id = id;
        node.name = json_str(doc["name"]);
        auto parents = doc["parents"];
        node.parent_id = parents ? json_str(parents[(size_t)0]) : "root-id";
        node.is_dir = false;
        node.trashed = false;
        node.data = std::move(payload);
        node.version = "v-" + std::to_string(seq_.fetch_add(1));
        return send_json(resp, 200, gdrive_item_json(node));
      }
      auto doc = parse_json(body);
      UploadSession s;
      s.name = json_str(doc["name"]);
      auto parents = doc["parents"];
      s.parent_id = parents ? json_str(parents[(size_t)0]) : "root-id";
      std::string sid = "gsess-" + std::to_string(seq_.fetch_add(1));
      sessions_[sid] = std::move(s);
      session_creates_++;
      resp.set_result(200);
      resp.headers.insert("Location",
                          "http://127.0.0.1:" + std::to_string(port_) +
                              "/upload/session/" + sid);
      resp.headers.content_length(0);
      return 0;
    }

    if (path.rfind("/upload/drive/v3/files/", 0) == 0 &&
        req.verb() == Verb::PATCH) {
      if (consume_upload_failure()) {
        return send_json(resp, 500, R"({"error":{"message":"injected"}})");
      }
      std::string id =
          url_decode(path.substr(strlen("/upload/drive/v3/files/")));
      if (!nodes_.count(id) || nodes_[id].trashed) {
        return send_json(resp, 404, R"({"error":{"message":"not found"}})");
      }
      if (query_param(target, "uploadType") == "media") {
        MockCloudNode &node = nodes_[id];
        node.data = body;
        node.version = "v-" + std::to_string(seq_.fetch_add(1));
        return send_json(resp, 200, gdrive_item_json(node));
      }
      UploadSession s;
      s.existing_id = id;
      std::string sid = "gsess-" + std::to_string(seq_.fetch_add(1));
      sessions_[sid] = std::move(s);
      session_creates_++;
      resp.set_result(200);
      resp.headers.insert("Location",
                          "http://127.0.0.1:" + std::to_string(port_) +
                              "/upload/session/" + sid);
      resp.headers.content_length(0);
      return 0;
    }

    if (path.rfind("/upload/session/", 0) == 0 && req.verb() == Verb::DELETE) {
      std::string sid = path.substr(strlen("/upload/session/"));
      sessions_.erase(sid);
      session_cancels_++;
      resp.set_result(204);
      resp.headers.content_length(0);
      return 0;
    }

    if (path.rfind("/upload/session/", 0) == 0 && req.verb() == Verb::PUT) {
      std::string sid = path.substr(strlen("/upload/session/"));
      auto sit = sessions_.find(sid);
      if (sit == sessions_.end()) {
        return send_json(resp, 404, R"({"error":{"message":"no session"}})");
      }
      std::string cr(req.headers["Content-Range"]);
      UploadSession &s = sit->second;
      bool is_probe = (cr.rfind("bytes */", 0) == 0 && cr != "bytes */0" &&
                       body.empty());
      if (!is_probe) {
        if (!body.empty() && consume_chunk_put_failure_locked()) {
          return send_json(resp, 500,
                           R"({"error":{"message":"injected chunk"}})");
        }
        uint64_t start = s.buf.size();
        if (cr.rfind("bytes ", 0) == 0 && cr.find("*/") == std::string::npos) {
          size_t dash = cr.find('-', 6);
          if (dash != std::string::npos) {
            start = std::stoull(cr.substr(6, dash - 6));
          }
        }
        if (!body.empty()) {
          chunk_put_offsets_.push_back(start);
          if (start <= s.buf.size()) {
            if (start + body.size() > s.buf.size()) {
              s.buf.resize(start);
              s.buf.append(body);
            }
          } else {
            s.buf.append(body);
          }
        }
        size_t slash = cr.rfind('/');
        bool unknown_total =
            (slash != std::string::npos && cr.substr(slash + 1) == "*");
        uint64_t total =
            (!unknown_total && slash != std::string::npos)
                ? std::stoull(cr.substr(slash + 1))
                : s.buf.size();
        if (unknown_total || s.buf.size() < total) {
          resp.set_result(308);
          if (!s.buf.empty()) {
            resp.headers.insert("Range",
                                "bytes=0-" + std::to_string(s.buf.size() - 1));
          }
          resp.headers.content_length(0);
          return 0;
        }
        std::string id = s.existing_id.empty() ? next_id() : s.existing_id;
        MockCloudNode &node = nodes_[id];
        if (s.existing_id.empty()) {
          node.id = id;
          node.name = s.name;
          node.parent_id = s.parent_id;
          node.is_dir = false;
        }
        node.trashed = false;
        node.data = std::move(s.buf);
        node.version = "v-" + std::to_string(seq_.fetch_add(1));
        std::string out = gdrive_item_json(node);
        sessions_.erase(sit);
        return send_json(resp, 200, out);
      }
      resp.set_result(308);
      if (!s.buf.empty()) {
        resp.headers.insert("Range",
                            "bytes=0-" + std::to_string(s.buf.size() - 1));
      }
      resp.headers.content_length(0);
      return 0;
    }

    if (path == "/drive/v3/about" && req.verb() == Verb::GET) {
      return send_json(
          resp, 200,
          R"({"storageQuota":{"limit":"16106127360","usage":"4294967296"}})");
    }

    if (path == "/drive/v3/files" && req.verb() == Verb::GET) {
      std::string q = query_param(target, "q");
      // Parse "'<parent>' in parents" and optional "name = '<name>'".
      std::string parent_id, match_name;
      size_t inp = q.find(" in parents");
      if (inp != std::string::npos && inp >= 2) {
        size_t qstart = q.rfind('\'', inp - 2);
        if (qstart != std::string::npos) {
          parent_id = q.substr(qstart + 1, inp - 2 - qstart);
        }
      }
      size_t neq = q.find("name = '");
      if (neq != std::string::npos) {
        size_t pos = neq + 8;
        while (pos < q.size()) {
          if (q[pos] == '\\' && pos + 1 < q.size()) {
            match_name += q[++pos];
          } else if (q[pos] == '\'') {
            break;
          } else {
            match_name += q[pos];
          }
          pos++;
        }
      }

      std::string arr = "{\"files\":[";
      bool first = true;
      for (const auto &kv : nodes_) {
        const auto &n = kv.second;
        if (n.trashed || n.parent_id != parent_id) continue;
        if (!match_name.empty() && n.name != match_name) continue;
        if (!first) arr += ',';
        first = false;
        arr += gdrive_item_json(n);
      }
      arr += "]}";
      return send_json(resp, 200, arr);
    }

    if (path == "/drive/v3/files" && req.verb() == Verb::POST) {
      auto doc = parse_json(body);
      std::string id = next_id();
      MockCloudNode n;
      n.id = id;
      n.name = json_str(doc["name"]);
      auto parents = doc["parents"];
      n.parent_id = parents ? json_str(parents[(size_t)0]) : "root-id";
      n.is_dir =
          json_str(doc["mimeType"]) == "application/vnd.google-apps.folder";
      nodes_[id] = n;
      return send_json(resp, 200, gdrive_item_json(n));
    }

    if (path.rfind("/drive/v3/files/", 0) == 0) {
      std::string rest = path.substr(strlen("/drive/v3/files/"));
      size_t slash = rest.find('/');
      std::string id =
          url_decode(slash == std::string::npos ? rest : rest.substr(0, slash));
      std::string action =
          slash == std::string::npos ? "" : rest.substr(slash);
      if (id == "root") id = "root-id";
      auto it = nodes_.find(id);
      if (it == nodes_.end() || it->second.trashed) {
        return send_json(resp, 404, R"({"error":{"message":"not found"}})");
      }
      if (action == "/copy" && req.verb() == Verb::POST) {
        auto doc = parse_json(body);
        std::string new_id = next_id();
        MockCloudNode c = it->second;
        c.id = new_id;
        std::string nm = json_str(doc["name"]);
        if (!nm.empty()) c.name = nm;
        auto parents = doc["parents"];
        if (parents && parents.num_children() > 0) {
          c.parent_id = json_str(parents[(size_t)0]);
        }
        c.version = "v-" + std::to_string(seq_.fetch_add(1));
        nodes_[new_id] = c;
        copy_calls_++;
        return send_json(resp, 200, gdrive_item_json(c));
      }
      if (!action.empty()) {
        return send_json(resp, 404, R"({"error":{"message":"unknown"}})");
      }
      if (req.verb() == Verb::GET) {
        if (query_param(target, "alt") == "media") {
          return handle_range_download(it->second, req, resp, &l);
        }
        return send_json(resp, 200, gdrive_item_json(it->second));
      }
      if (req.verb() == Verb::PATCH) {
        auto doc = parse_json(body);
        if (doc["trashed"] && json_bool(doc["trashed"])) {
          it->second.trashed = true;
          return send_json(resp, 200, "{\"id\":\"" + id + "\"}");
        }
        std::string new_name = json_str(doc["name"]);
        if (!new_name.empty()) it->second.name = new_name;
        std::string new_mtime = json_str(doc["modifiedTime"]);
        if (!new_mtime.empty()) it->second.mtime = new_mtime;
        std::string add_p = query_param(target, "addParents");
        if (!add_p.empty()) it->second.parent_id = add_p;
        return send_json(resp, 200, gdrive_item_json(it->second));
      }
      if (req.verb() == Verb::DELETE) {
        nodes_.erase(it);
        resp.set_result(204);
        resp.headers.content_length(0);
        return 0;
      }
    }
    return send_json(resp, 404, R"({"error":{"message":"unknown"}})");
  }

  MockCloudNode *find_child_onedrive(const std::string &parent_id,
                                     std::string_view name) {
    for (auto &kv : nodes_) {
      if (!kv.second.trashed && kv.second.parent_id == parent_id &&
          strcasecmp(kv.second.name.c_str(), std::string(name).c_str()) == 0) {
        return &kv.second;
      }
    }
    return nullptr;
  }

  int handle_onedrive(photon::net::http::Request &req,
                      photon::net::http::Response &resp,
                      const std::string &target, const std::string &path,
                      const std::string &body) {
    using photon::net::http::Verb;
    std::unique_lock<std::mutex> l(mu_);

    if (path == "/v1.0/me/drive") {
      return send_json(resp, 200, R"({"id":"od-drive"})");
    }
    if (path == "/v1.0/drives/od-drive" && req.verb() == Verb::GET) {
      return send_json(
          resp, 200,
          R"({"id":"od-drive","quota":{"total":1099511627776,"used":10737418240,"remaining":1088774209536}})");
    }
    if (path.rfind("/od-monitor/", 0) == 0 && req.verb() == Verb::GET) {
      if (!req.headers["Authorization"].empty()) {
        return send_json(resp, 400, R"({"error":{"code":"authLeaked"}})");
      }
      std::string res_id = path.substr(strlen("/od-monitor/"));
      return send_json(resp, 200,
                       "{\"status\":\"completed\",\"resourceId\":\"" +
                           json_escape(res_id) + "\"}");
    }
    if (path == "/v1.0/drives/od-drive/root") {
      return send_json(resp, 200, onedrive_item_json(nodes_["root-id"]));
    }

    if (path.rfind("/od-cdn/", 0) == 0 && req.verb() == Verb::GET) {
      std::string id = path.substr(strlen("/od-cdn/"));
      auto it = nodes_.find(id);
      if (it == nodes_.end()) return send_json(resp, 404, "{}");
      return handle_range_download(it->second, req, resp, &l);
    }

    if (path.rfind("/od-upload/", 0) == 0) {
      std::string sid = path.substr(strlen("/od-upload/"));
      auto sit = sessions_.find(sid);
      if (sit == sessions_.end()) return send_json(resp, 404, "{}");
      if (req.verb() == Verb::GET) {
        return send_json(
            resp, 200,
            "{\"nextExpectedRanges\":[\"" +
                std::to_string(sit->second.buf.size()) + "-\"]}");
      }
      if (req.verb() == Verb::DELETE) {
        session_cancels_++;
        sessions_.erase(sit);
        resp.set_result(204);
        resp.headers.content_length(0);
        return 0;
      }
      if (req.verb() == Verb::PUT) {
        if (consume_chunk_put_failure_locked()) {
          return send_json(resp, 500,
                           R"({"error":{"code":"generalException"}})");
        }
        std::string cr(req.headers["Content-Range"]);
        size_t slash = cr.rfind('/');
        uint64_t total = std::stoull(cr.substr(slash + 1));
        UploadSession &s = sit->second;
        uint64_t start = s.buf.size();
        if (cr.rfind("bytes ", 0) == 0) {
          size_t dash = cr.find('-', 6);
          if (dash != std::string::npos) {
            start = std::stoull(cr.substr(6, dash - 6));
          }
        }
        chunk_put_offsets_.push_back(start);
        if (start <= s.buf.size()) {
          if (start + body.size() > s.buf.size()) {
            s.buf.resize(start);
            s.buf.append(body);
          }
        } else {
          s.buf.append(body);
        }
        if (s.buf.size() < total) {
          return send_json(
              resp, 202,
              "{\"nextExpectedRanges\":[\"" + std::to_string(s.buf.size()) +
                  "-\"]}");
        }
        std::string id = s.existing_id.empty() ? next_id() : s.existing_id;
        MockCloudNode &node = nodes_[id];
        if (s.existing_id.empty()) {
          node.id = id;
          node.name = s.name;
          node.parent_id = s.parent_id;
          node.is_dir = false;
        }
        node.data = std::move(s.buf);
        node.version = "v-" + std::to_string(seq_.fetch_add(1));
        std::string out = onedrive_item_json(node);
        sessions_.erase(sit);
        return send_json(resp, 200, out);
      }
    }

    constexpr const char kItemsPrefix[] = "/v1.0/drives/od-drive/items/";
    if (path.rfind(kItemsPrefix, 0) != 0) {
      return send_json(resp, 404, R"({"error":{"code":"itemNotFound"}})");
    }
    std::string rest = path.substr(strlen(kItemsPrefix));

    // /items/{parent}:/{name}:[/content|/createUploadSession]
    size_t colon = rest.find(":/");
    if (colon != std::string::npos) {
      std::string parent_id = url_decode(rest.substr(0, colon));
      size_t end_colon = rest.find(':', colon + 2);
      if (end_colon == std::string::npos) {
        return send_json(resp, 400, "{}");
      }
      std::string name =
          url_decode(rest.substr(colon + 2, end_colon - (colon + 2)));
      std::string suffix = rest.substr(end_colon + 1);

      if (suffix == "/content" && req.verb() == Verb::PUT) {
        if (consume_upload_failure()) {
          return send_json(resp, 500, R"({"error":{"code":"generalException"}})");
        }
        MockCloudNode *existing = find_child_onedrive(parent_id, name);
        std::string id = existing ? existing->id : next_id();
        MockCloudNode &node = nodes_[id];
        node.id = id;
        node.name = name;
        node.parent_id = parent_id;
        node.is_dir = false;
        node.data = body;
        node.version = "v-" + std::to_string(seq_.fetch_add(1));
        return send_json(resp, existing ? 200 : 201, onedrive_item_json(node));
      }
      if (suffix == "/createUploadSession" && req.verb() == Verb::POST) {
        if (consume_upload_failure()) {
          return send_json(resp, 500, R"({"error":{"code":"generalException"}})");
        }
        MockCloudNode *existing = find_child_onedrive(parent_id, name);
        UploadSession s;
        s.parent_id = parent_id;
        s.name = name;
        if (existing) s.existing_id = existing->id;
        std::string sid = "osess-" + std::to_string(seq_.fetch_add(1));
        sessions_[sid] = std::move(s);
        session_creates_++;
        return send_json(resp, 200,
                         "{\"uploadUrl\":\"http://127.0.0.1:" +
                             std::to_string(port_) + "/od-upload/" + sid +
                             "\"}");
      }
      if (suffix.empty() && req.verb() == Verb::GET) {
        MockCloudNode *c = find_child_onedrive(parent_id, name);
        if (!c) {
          return send_json(resp, 404, R"({"error":{"code":"itemNotFound"}})");
        }
        return send_json(resp, 200, onedrive_item_json(*c));
      }
    }

    size_t slash = rest.find('/');
    std::string id =
        url_decode(slash == std::string::npos ? rest : rest.substr(0, slash));
    std::string action =
        (slash == std::string::npos) ? "" : rest.substr(slash);
    auto it = nodes_.find(id);
    if (it == nodes_.end() || it->second.trashed) {
      return send_json(resp, 404, R"({"error":{"code":"itemNotFound"}})");
    }

    if (action.empty()) {
      if (req.verb() == Verb::GET) {
        std::string inm(req.headers["If-None-Match"]);
        if (!inm.empty() && inm == "\"et-" + it->second.version + "\"") {
          resp.set_result(304);
          resp.headers.content_length(0);
          return 0;
        }
        return send_json(resp, 200, onedrive_item_json(it->second));
      }
      if (req.verb() == Verb::PATCH) {
        auto doc = parse_json(body);
        std::string new_name = json_str(doc["name"]);
        std::string new_parent = json_str(doc["parentReference"]["id"]);
        if (new_parent.empty()) new_parent = it->second.parent_id;
        MockCloudNode *conflict =
            find_child_onedrive(new_parent, new_name.empty() ? it->second.name
                                                             : new_name);
        if (conflict && conflict->id != id) {
          return send_json(resp, 409,
                           R"({"error":{"code":"nameAlreadyExists"}})");
        }
        if (!new_name.empty()) it->second.name = new_name;
        it->second.parent_id = new_parent;
        std::string new_mtime =
            json_str(doc["fileSystemInfo"]["lastModifiedDateTime"]);
        if (!new_mtime.empty()) it->second.mtime = new_mtime;
        return send_json(resp, 200, onedrive_item_json(it->second));
      }
      if (req.verb() == Verb::DELETE) {
        nodes_.erase(it);
        resp.set_result(204);
        resp.headers.content_length(0);
        return 0;
      }
    }

    if (action == "/children" && req.verb() == Verb::GET) {
      std::vector<MockCloudNode> children;
      for (const auto &kv : nodes_) {
        if (!kv.second.trashed && kv.second.parent_id == id) {
          children.push_back(kv.second);
        }
      }
      std::sort(children.begin(), children.end(),
                [](const MockCloudNode &a, const MockCloudNode &b) {
                  return a.id < b.id;
                });
      std::string skip_s = query_param(target, "$skiptoken");
      size_t skip = skip_s.empty() ? 0 : std::stoull(skip_s);
      // Force pagination across pages in tests (2 items per page unless top=1).
      size_t page_sz = query_param(target, "$top") == "1" ? 1 : 2;
      size_t end = std::min(children.size(), skip + page_sz);
      std::string out = "{\"value\":[";
      for (size_t i = skip; i < end; i++) {
        if (i > skip) out += ',';
        out += onedrive_item_json(children[i]);
      }
      out += "]";
      if (end < children.size() && page_sz > 1) {
        out += ",\"@odata.nextLink\":\"http://127.0.0.1:" +
               std::to_string(port_) + "/v1.0/drives/od-drive/items/" + id +
               "/children?$skiptoken=" + std::to_string(end) + "\"";
      }
      out += "}";
      return send_json(resp, 200, out);
    }

    if (action == "/children" && req.verb() == Verb::POST) {
      auto doc = parse_json(body);
      std::string name = json_str(doc["name"]);
      if (find_child_onedrive(id, name)) {
        return send_json(resp, 409,
                         R"({"error":{"code":"nameAlreadyExists"}})");
      }
      std::string cid = next_id();
      MockCloudNode c{cid, name, id, true, false, "", "v1"};
      nodes_[cid] = c;
      return send_json(resp, 201, onedrive_item_json(c));
    }

    if (action == "/content" && req.verb() == Verb::GET) {
      resp.set_result(302);
      resp.headers.insert("Location",
                          "http://127.0.0.1:" + std::to_string(port_) +
                              "/od-cdn/" + id);
      resp.headers.content_length(0);
      return 0;
    }

    if (action == "/content" && req.verb() == Verb::PUT) {
      if (consume_upload_failure()) {
        return send_json(resp, 500, R"({"error":{"code":"generalException"}})");
      }
      std::string if_match(req.headers["If-Match"]);
      if (!if_match.empty() && if_match != it->second.version) {
        return send_json(
            resp, 412,
            R"({"error":{"code":"preconditionFailed","message":"etag mismatch"}})");
      }
      it->second.data = body;
      it->second.version = "v-" + std::to_string(seq_.fetch_add(1));
      return send_json(resp, 200, onedrive_item_json(it->second));
    }

    if (action == "/copy" && req.verb() == Verb::POST) {
      auto doc = parse_json(body);
      std::string dst_name = json_str(doc["name"], it->second.name);
      std::string dst_parent =
          json_str(doc["parentReference"]["id"], it->second.parent_id);
      std::string new_id = next_id();
      MockCloudNode c = it->second;
      c.id = new_id;
      c.name = dst_name;
      c.parent_id = dst_parent;
      c.version = "v-" + std::to_string(seq_.fetch_add(1));
      nodes_[new_id] = c;
      copy_calls_++;
      resp.set_result(202);
      resp.headers.insert("Location",
                          "http://127.0.0.1:" + std::to_string(port_) +
                              "/od-monitor/" + new_id);
      resp.headers.content_length(0);
      return 0;
    }

    if (action == "/createUploadSession" && req.verb() == Verb::POST) {
      if (consume_upload_failure()) {
        return send_json(resp, 500, R"({"error":{"code":"generalException"}})");
      }
      std::string if_match(req.headers["If-Match"]);
      if (!if_match.empty() && if_match != it->second.version) {
        return send_json(
            resp, 412,
            R"({"error":{"code":"preconditionFailed","message":"etag mismatch"}})");
      }
      UploadSession s;
      s.existing_id = id;
      std::string sid = "osess-" + std::to_string(seq_.fetch_add(1));
      sessions_[sid] = std::move(s);
      session_creates_++;
      return send_json(resp, 200,
                       "{\"uploadUrl\":\"http://127.0.0.1:" +
                           std::to_string(port_) + "/od-upload/" + sid + "\"}");
    }

    return send_json(resp, 404, R"({"error":{"code":"itemNotFound"}})");
  }

  static std::string form_param(std::string_view form, std::string_view key) {
    while (!form.empty()) {
      size_t amp = form.find('&');
      std::string_view pair = form.substr(0, amp);
      size_t eq = pair.find('=');
      if (eq != std::string_view::npos && pair.substr(0, eq) == key) {
        return url_decode(pair.substr(eq + 1));
      }
      if (amp == std::string_view::npos) break;
      form.remove_prefix(amp + 1);
    }
    return {};
  }

  static std::string compute_md5(std::string_view data) {
    unsigned char d[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_md5(), nullptr);
    EVP_DigestUpdate(ctx, data.data(), data.size());
    EVP_DigestFinal_ex(ctx, d, &n);
    EVP_MD_CTX_free(ctx);
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    for (unsigned int i = 0; i < n; i++) {
      out += kHex[(d[i] >> 4) & 0xf];
      out += kHex[d[i] & 0xf];
    }
    return out;
  }

  static std::string baidu_item_json(const MockCloudNode &n) {
    return "{\"fs_id\":" + std::to_string(n.fs_id) + ",\"path\":\"" +
           json_escape(n.id) + "\",\"server_filename\":\"" +
           json_escape(n.name) + "\",\"isdir\":" + (n.is_dir ? "1" : "0") +
           ",\"size\":" + std::to_string(n.is_dir ? 0 : n.data.size()) +
           ",\"server_mtime\":1767225600,\"md5\":\"" +
           json_escape(n.version) + "\"}";
  }

  MockCloudNode *find_baidu_by_fsid(uint64_t fs_id) {
    for (auto &kv : nodes_) {
      if (!kv.second.trashed && kv.second.fs_id == fs_id) return &kv.second;
    }
    return nullptr;
  }

  int handle_baidu(photon::net::http::Request &req,
                   photon::net::http::Response &resp,
                   const std::string &target, const std::string &path,
                   const std::string &body) {
    using photon::net::http::Verb;
    std::unique_lock<std::mutex> l(mu_);

    if (path.rfind("/bd-cdn/", 0) == 0 && req.verb() == Verb::GET) {
      if (req.headers["User-Agent"] != "pan.baidu.com" ||
          !query_param(target, "access_token").empty()) {
        return send_json(resp, 403, R"({"errno":-7})");
      }
      uint64_t fs_id = std::stoull(path.substr(strlen("/bd-cdn/")));
      MockCloudNode *n = find_baidu_by_fsid(fs_id);
      if (!n) return send_json(resp, 404, R"({"errno":-9})");
      return handle_range_download(*n, req, resp, &l);
    }

    if (path.rfind("/bd-dlink/", 0) == 0 &&
        (req.verb() == Verb::GET || req.verb() == Verb::HEAD)) {
      if (req.headers["User-Agent"] != "pan.baidu.com" ||
          query_param(target, "access_token").empty()) {
        return send_json(resp, 403, R"({"errno":-6})");
      }
      std::string fs_s = path.substr(strlen("/bd-dlink/"));
      resp.set_result(302);
      resp.headers.insert("Location",
                          "http://127.0.0.1:" + std::to_string(port_) +
                              "/bd-cdn/" + fs_s);
      resp.headers.content_length(0);
      return 0;
    }

    if (query_param(target, "access_token").empty()) {
      return send_json(resp, 200, R"({"errno":-6,"errmsg":"missing token"})");
    }

    if (path == "/api/quota" && req.verb() == Verb::GET) {
      return send_json(
          resp, 200,
          R"({"errno":0,"total":5497558138880,"used":53687091200,"free":5443871047680})");
    }

    if (path == "/rest/2.0/xpan/multimedia" &&
        query_param(target, "method") == "filemetas") {
      if (req.headers["User-Agent"] != "pan.baidu.com") {
        return send_json(resp, 403, R"({"errno":-7})");
      }
      filemetas_calls_++;
      auto fdoc = parse_json("{\"a\":" + query_param(target, "fsids") + "}");
      auto farr = fdoc ? fdoc["a"] : JsonNode();
      std::string list_json = "[";
      bool first = true;
      for (size_t i = 0; farr && i < farr.num_children(); i++) {
        uint64_t fs_id = static_cast<uint64_t>(json_int(farr[i], 0));
        MockCloudNode *n = find_baidu_by_fsid(fs_id);
        if (!n) continue;
        if (!first) list_json += ',';
        first = false;
        std::string dlink = "http://127.0.0.1:" + std::to_string(port_) +
                            "/bd-dlink/" + std::to_string(fs_id) + "?fid=" +
                            std::to_string(fs_id);
        list_json += "{\"fs_id\":" + std::to_string(fs_id) + ",\"dlink\":\"" +
                     json_escape(dlink) + "\",\"size\":" +
                     std::to_string(n->data.size()) + "}";
      }
      list_json += "]";
      return send_json(resp, 200, "{\"errno\":0,\"list\":" + list_json + "}");
    }

    if (path == "/rest/2.0/pcs/file" &&
        query_param(target, "method") == "locateupload") {
      locateupload_calls_++;
      return send_json(
          resp, 200,
          "{\"host\":\"127.0.0.1:" + std::to_string(port_) +
              "\",\"servers\":[{\"server\":\"http://127.0.0.1:" +
              std::to_string(port_) + "\"}]}");
    }

    if (path == "/rest/2.0/pcs/superfile2" &&
        query_param(target, "method") == "upload") {
      std::string sid = query_param(target, "uploadid");
      uint64_t partseq = std::stoull(query_param(target, "partseq"));
      auto sit = sessions_.find(sid);
      if (sit == sessions_.end()) {
        return send_json(resp, 404, R"({"error_code":31066})");
      }
      if (consume_chunk_put_failure_locked()) {
        return send_json(resp, 500, R"({"errno":31034})");
      }
      size_t hdr_end = body.find("\r\n\r\n");
      size_t tail = body.rfind("\r\n--");
      if (hdr_end == std::string::npos || tail == std::string::npos ||
          tail < hdr_end + 4) {
        return send_json(resp, 400, R"({"error_code":2})");
      }
      std::string slice = body.substr(hdr_end + 4, tail - (hdr_end + 4));
      chunk_put_offsets_.push_back(partseq);
      sit->second.parts[partseq] = slice;
      return send_json(resp, 200,
                       "{\"md5\":\"" + compute_md5(slice) + "\"}");
    }

    if (path == "/rest/2.0/xpan/file") {
      std::string method = query_param(target, "method");
      if (method == "list") {
        std::string dir = normalize_path(query_param(target, "dir"));
        if (!nodes_.count(dir) || !nodes_[dir].is_dir) {
          return send_json(resp, 200, R"({"errno":-9})");
        }
        std::vector<MockCloudNode> children;
        for (const auto &kv : nodes_) {
          if (!kv.second.trashed && kv.second.parent_id == dir) {
            children.push_back(kv.second);
          }
        }
        std::sort(children.begin(), children.end(),
                  [](const MockCloudNode &a, const MockCloudNode &b) {
                    return a.name < b.name;
                  });
        std::string start_s = query_param(target, "start");
        std::string limit_s = query_param(target, "limit");
        size_t start = start_s.empty() ? 0 : std::stoull(start_s);
        size_t req_limit = limit_s.empty() ? 1000 : std::stoull(limit_s);
        size_t page_sz = std::max<size_t>(1, req_limit);
        size_t end = std::min(children.size(), start + page_sz);
        std::string out = "{\"errno\":0,\"list\":[";
        for (size_t i = start; i < end; i++) {
          if (i > start) out += ',';
          out += baidu_item_json(children[i]);
        }
        out += "]}";
        return send_json(resp, 200, out);
      }

      if (method == "precreate" && req.verb() == Verb::POST) {
        if (consume_upload_failure()) {
          return send_json(resp, 500, R"({"errno":31034})");
        }
        std::string fpath = normalize_path(form_param(body, "path"));
        auto bl_doc =
            parse_json("{\"a\":" + form_param(body, "block_list") + "}");
        auto bl_arr = bl_doc ? bl_doc["a"] : JsonNode();
        size_t num_parts = bl_arr ? bl_arr.num_children() : 0;
        UploadSession s;
        s.existing_id = fpath;
        std::string sid = "bdsess-" + std::to_string(seq_.fetch_add(1));
        sessions_[sid] = std::move(s);
        session_creates_++;
        std::string bl_idx = "[";
        for (size_t i = 0; i < num_parts; i++) {
          if (i > 0) bl_idx += ',';
          bl_idx += std::to_string(i);
        }
        bl_idx += "]";
        return send_json(resp, 200,
                         "{\"errno\":0,\"return_type\":1,\"uploadid\":\"" +
                             sid + "\",\"block_list\":" + bl_idx + "}");
      }

      if (method == "create" && req.verb() == Verb::POST) {
        std::string fpath = normalize_path(form_param(body, "path"));
        std::string isdir = form_param(body, "isdir");
        std::string_view p_sv, n_sv;
        split_path(fpath, &p_sv, &n_sv);
        if (!nodes_.count(std::string(p_sv))) {
          return send_json(resp, 200, R"({"errno":-9})");
        }
        if (isdir == "1") {
          if (nodes_.count(fpath) && !nodes_[fpath].trashed) {
            return send_json(resp, 200, R"({"errno":-8})");
          }
          uint64_t fs_id = 1000 + seq_.fetch_add(1);
          MockCloudNode dir{fpath, std::string(n_sv), std::string(p_sv),
                            true,  false,             "",
                            "",    "2026-01-01T00:00:00Z", fs_id};
          nodes_[fpath] = dir;
          return send_json(resp, 200,
                           "{\"errno\":0,\"fs_id\":" + std::to_string(fs_id) +
                               ",\"path\":\"" + json_escape(fpath) +
                               "\",\"mtime\":1767225600,\"isdir\":1}");
        }

        std::string sid = form_param(body, "uploadid");
        std::string full_data;
        auto sit = sessions_.find(sid);
        if (sit != sessions_.end()) {
          for (const auto &pkv : sit->second.parts) {
            full_data.append(pkv.second);
          }
          sessions_.erase(sit);
        }
        uint64_t fs_id = nodes_.count(fpath) && nodes_[fpath].fs_id > 0
                             ? nodes_[fpath].fs_id
                             : (1000 + seq_.fetch_add(1));
        std::string md5 = compute_md5(full_data);
        MockCloudNode fn{fpath, std::string(n_sv), std::string(p_sv),
                         false, false,             std::move(full_data),
                         md5,   "2026-01-01T00:00:00Z", fs_id};
        nodes_[fpath] = fn;
        return send_json(resp, 200,
                         "{\"errno\":0,\"fs_id\":" + std::to_string(fs_id) +
                             ",\"path\":\"" + json_escape(fpath) +
                             "\",\"size\":" + std::to_string(fn.data.size()) +
                             ",\"mtime\":1767225600,\"isdir\":0,\"md5\":\"" +
                             md5 + "\"}");
      }

      if (method == "filemanager" && req.verb() == Verb::POST) {
        std::string opera = query_param(target, "opera");
        auto fl_wrap =
            parse_json("{\"a\":" + form_param(body, "filelist") + "}");
        auto fl_doc = fl_wrap ? fl_wrap["a"] : JsonNode();
        if (!fl_doc || fl_doc.num_children() == 0) {
          return send_json(resp, 200, R"({"errno":2})");
        }
        if (opera == "delete") {
          std::string target_path = normalize_path(json_str(fl_doc[(size_t)0]));
          if (!nodes_.count(target_path)) {
            return send_json(resp, 200, R"({"errno":-9})");
          }
          std::string prefix = target_path + "/";
          for (auto it = nodes_.begin(); it != nodes_.end();) {
            if (it->first == target_path || it->first.rfind(prefix, 0) == 0) {
              it = nodes_.erase(it);
            } else {
              ++it;
            }
          }
          return send_json(resp, 200, R"({"errno":0,"info":[{"errno":0}]})");
        }
        if (opera == "copy") {
          auto entry = fl_doc[(size_t)0];
          std::string src = normalize_path(json_str(entry["path"]));
          auto sit = nodes_.find(src);
          if (sit == nodes_.end()) {
            return send_json(resp, 200, R"({"errno":-9})");
          }
          std::string_view sp_sv, sn_sv;
          split_path(src, &sp_sv, &sn_sv);
          std::string dest = normalize_path(json_str(entry["dest"], sp_sv));
          std::string newname = json_str(entry["newname"], sn_sv);
          std::string dst = join_path(dest, newname);
          MockCloudNode c = sit->second;
          c.id = dst;
          c.name = newname;
          c.parent_id = dest;
          c.fs_id = 1000 + seq_.fetch_add(1);
          nodes_[dst] = std::move(c);
          copy_calls_++;
          return send_json(resp, 200, R"({"errno":0,"info":[{"errno":0}]})");
        }
        if (opera == "rename" || opera == "move") {
          auto entry = fl_doc[(size_t)0];
          std::string src = normalize_path(json_str(entry["path"]));
          if (!nodes_.count(src)) {
            return send_json(resp, 200, R"({"errno":-9})");
          }
          std::string_view sp_sv, sn_sv;
          split_path(src, &sp_sv, &sn_sv);
          std::string dest =
              (opera == "rename")
                  ? std::string(sp_sv)
                  : normalize_path(json_str(entry["dest"], sp_sv));
          std::string newname = json_str(entry["newname"], sn_sv);
          std::string dst = join_path(dest, newname);
          std::string old_pfx = src + "/";
          std::vector<std::pair<std::string, MockCloudNode>> moved;
          for (auto it = nodes_.begin(); it != nodes_.end();) {
            if (it->first == src || it->first.rfind(old_pfx, 0) == 0) {
              std::string np = dst + it->first.substr(src.size());
              MockCloudNode node = std::move(it->second);
              node.id = np;
              if (np == dst) {
                node.name = newname;
                node.parent_id = dest;
              } else {
                std::string_view np_p, np_n;
                split_path(np, &np_p, &np_n);
                node.parent_id = std::string(np_p);
              }
              moved.emplace_back(np, std::move(node));
              it = nodes_.erase(it);
            } else {
              ++it;
            }
          }
          for (auto &mkv : moved) nodes_[mkv.first] = std::move(mkv.second);
          return send_json(resp, 200, R"({"errno":0,"info":[{"errno":0}]})");
        }
      }
    }

    return send_json(resp, 404, R"({"errno":-9})");
  }

  bool consume_upload_failure() {
    int cur = fail_uploads_remaining_.load();
    while (cur > 0) {
      if (fail_uploads_remaining_.compare_exchange_weak(cur, cur - 1)) {
        return true;
      }
    }
    return false;
  }

  bool consume_chunk_put_failure_locked() {
    if (chunk_puts_to_fail_ <= 0) return false;
    if (chunk_puts_to_pass_ > 0) {
      chunk_puts_to_pass_--;
      return false;
    }
    chunk_puts_to_fail_--;
    return true;
  }

  Provider provider_;
  std::unique_ptr<photon::net::ISocketServer> sock_;
  std::unique_ptr<photon::net::http::HTTPServer> http_;
  uint16_t port_ = 0;
  std::mutex mu_;
  std::map<std::string, MockCloudNode> nodes_;
  std::map<std::string, UploadSession> sessions_;
  std::atomic<uint64_t> seq_{1};
  std::atomic<int> fail_uploads_remaining_{0};
  int chunk_puts_to_pass_ = 0;
  int chunk_puts_to_fail_ = 0;
  std::vector<uint64_t> chunk_put_offsets_;
  int session_creates_ = 0;
  int session_cancels_ = 0;
  int copy_calls_ = 0;
  int filemetas_calls_ = 0;
  int locateupload_calls_ = 0;
  int rotate_token_every_ = 0;
  int token_gen_ = 0;
  int authed_req_count_ = 0;
  int token_refresh_count_ = 0;
  std::string active_token_ = "mock-at";
  std::vector<std::pair<uint64_t, uint64_t>> recorded_ranges_;
};

// Minimal helper that mounts an OssFs instance over a MockCloudHttpServer.
struct MountedCloudFs {
  std::unique_ptr<BGVCpuObjStoreEnv> bg_env;
  std::unique_ptr<OssFs> fs;
  photon::Executor *executor = nullptr;
  CloudDriveStore *store = nullptr;

  ~MountedCloudFs() {
    fs.reset();
    bg_env.reset();
  }
};

inline std::unique_ptr<MountedCloudFs> mount_cloud_fs(
    Provider provider, uint16_t port, const std::string &temp_dir,
    uint64_t upload_chunk_size = 1280 * 1024,
    const std::string &journal_dir = {}, bool recover_on_mount = true,
    bool fast_retry = false) {
  CloudDriveConfig cfg;
  cfg.provider = provider;
  cfg.client_id = "test-cid";
  cfg.client_secret = "test-secret";
  cfg.refresh_token = "test-rt";
  cfg.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";
  if (provider == Provider::kBaidu) {
    cfg.api_base_url = "http://127.0.0.1:" + std::to_string(port);
    cfg.upload_base_url = "http://127.0.0.1:" + std::to_string(port);
  } else {
    cfg.api_base_url = "http://127.0.0.1:" + std::to_string(port) +
                       (provider == Provider::kGoogleDrive ? "/drive/v3" : "/v1.0");
    if (provider == Provider::kGoogleDrive) {
      cfg.upload_base_url =
          "http://127.0.0.1:" + std::to_string(port) + "/upload/drive/v3";
    }
  }
  cfg.tls_verify = false;
  cfg.upload_chunk_size = upload_chunk_size;
  cfg.journal_dir = journal_dir;
  cfg.recover_on_mount = recover_on_mount;
  std::string err;
  EXPECT_EQ(cfg.finalize(&err), 0) << err;

  ObjStoreOptions store_opts;
  store_opts.request_timeout_us = 10ULL * 1000 * 1000;
  store_opts.cloud_drive_shared =
      make_cloud_drive_shared(cfg, "", journal_dir.empty() ? "" : temp_dir);

  auto mounted = std::make_unique<MountedCloudFs>();
  mounted->bg_env = std::make_unique<BGVCpuObjStoreEnv>();
  auto *executor = new photon::Executor(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE,
                                       {}, EXECUTOR_QUEUE_OPTION);
  IObjStore *store = executor->perform([&]() {
    IObjStore *s = new_obj_store("", "", store_opts);
    if (fast_retry) {
      auto *cd = static_cast<CloudDriveStore *>(s);
      static_cast<CloudApiBase *>(cd->api())
          ->set_retry_policy(RetryPolicy{3, 1000, 5000});
    }
    return s;
  });
  mounted->executor = executor;
  mounted->store = static_cast<CloudDriveStore *>(store);
  mounted->bg_env->add_obj_store_env(executor, store);

  OssFsOptions fs_opts;
  fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
  fs_opts.temp_dir = temp_dir;
  fs_opts.temp_dir_free_bytes = 64ULL * 1024 * 1024;
  fs_opts.attr_timeout = 1;
  fs_opts.enable_admin_server = false;
  fs_opts.allow_rename_dir = true;
  fs_opts.rmdir_complete_empty_check = true;
  fs_opts.prefetch_concurrency = 0;

  BackgroundVCpuEnv bg{};
  bg.bg_obj_store_env = mounted->bg_env.get();
  mounted->fs = std::make_unique<OssFs>(fs_opts, bg);
  EXPECT_EQ(mounted->fs->init(), 0);
  return mounted;
}

inline std::vector<std::string> list_fs_dir(OssFs *fs, uint64_t dir_nodeid) {
  struct fuse_file_info fi {};
  EXPECT_EQ(fs->opendir(dir_nodeid, &fi), 0);
  std::vector<std::string> names;
  auto filler = [](void *ctx, uint64_t, const char *name, const struct stat *,
                   off_t) -> int {
    if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0) {
      static_cast<std::vector<std::string> *>(ctx)->emplace_back(name);
    }
    return 0;
  };
  EXPECT_EQ(fs->readdir(dir_nodeid, 0, reinterpret_cast<void *>(fi.fh), filler,
                        &names, nullptr, true, nullptr),
            0);
  EXPECT_EQ(fs->releasedir(dir_nodeid, reinterpret_cast<void *>(fi.fh)), 0);
  return names;
}

inline std::string read_fs_file(OssFs *fs, uint64_t nodeid, size_t size) {
  void *fh = nullptr;
  bool keep = false;
  EXPECT_EQ(fs->open(nodeid, O_RDONLY, &fh, &keep), 0);
  std::string out;
  out.reserve(size);
  size_t off = 0;
  while (off < size) {
    ssize_t got = fs->read(
        nodeid, fh, std::min<size_t>(65536, size - off), off,
        [&](void *buf, size_t n) { out.append(static_cast<char *>(buf), n); });
    if (got <= 0) break;
    off += static_cast<size_t>(got);
  }
  EXPECT_EQ(fs->release(nodeid, fh), 0);
  return out;
}

inline std::string read_fs_range_open(OssFs *fs, uint64_t nodeid, void *fh, off_t off,
                               size_t size) {
  std::string out;
  out.reserve(size);
  size_t done = 0;
  while (done < size) {
    ssize_t got = fs->read(
        nodeid, fh, std::min<size_t>(65536, size - done), off + done,
        [&](void *buf, size_t n) { out.append(static_cast<char *>(buf), n); });
    if (got <= 0) break;
    done += static_cast<size_t>(got);
  }
  return out;
}


class MockOAuthServer {
 public:
  ~MockOAuthServer() {
    sock_.reset();
    http_.reset();
  }

  uint16_t start() {
    sock_.reset(photon::net::new_tcp_socket_server());
    http_.reset(photon::net::http::new_http_server());
    sock_->timeout(10UL * 1000 * 1000);
    if (sock_->bind_v4localhost(0) < 0 || sock_->listen() < 0) return 0;
    http_->add_handler({this, &MockOAuthServer::handle});
    sock_->set_handler(http_->get_connection_handler());
    sock_->start_loop();
    return sock_->getsockname().port;
  }

  std::string last_token_body;
  int device_polls = 0;

 private:
  int handle(photon::net::http::Request &req,
             photon::net::http::Response &resp, std::string_view) {
    std::string target(req.target());
    std::string body;
    char buf[4096];
    while (true) {
      ssize_t n = req.read(buf, sizeof(buf));
      if (n <= 0) break;
      body.append(buf, n);
    }

    auto send_json = [&](int status, const std::string &j) {
      resp.set_result(status);
      resp.headers.insert("Content-Type", "application/json");
      resp.headers.content_length(j.size());
      resp.write(j.data(), j.size());
      return 0;
    };

    if (target == "/devicecode") {
      return send_json(200,
                       "{\"device_code\":\"dev-123\",\"user_code\":\"ABCD-1234\","
                       "\"verification_uri\":\"https://microsoft.com/devicelogin\","
                       "\"expires_in\":900,\"interval\":1}");
    }
    if (target == "/me/drive") {
      return send_json(200, "{\"id\":\"drv-999\",\"driveType\":\"personal\"}");
    }
    if (target == "/token") {
      last_token_body = body;
      if (body.find("device_code=dev-123") != std::string::npos ||
          (body.find("grant_type=device_token") != std::string::npos &&
           body.find("code=dev-123") != std::string::npos)) {
        device_polls++;
        if (device_polls == 1) {
          return send_json(400, "{\"error\":\"authorization_pending\"}");
        }
        if (device_polls == 2) {
          return send_json(400, "{\"error\":\"slow_down\"}");
        }
      }
      return send_json(200,
                       "{\"token_type\":\"Bearer\",\"scope\":\"Files.ReadWrite "
                       "offline_access\",\"expires_in\":3600,"
                       "\"access_token\":\"at-xyz\","
                       "\"refresh_token\":\"rt-xyz\"}");
    }
    return send_json(404, "{\"error\":\"not_found\"}");
  }

  std::unique_ptr<photon::net::ISocketServer> sock_;
  std::unique_ptr<photon::net::http::HTTPServer> http_;
};


inline std::string read_local_file(const std::string &path) {
  std::ifstream ifs(path, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(ifs)),
                     std::istreambuf_iterator<char>());
}


// Lightweight virtual UploadSource that serves deterministic bytes without
// allocating giant buffers (used to test Baidu 1024-slice -EFBIG guard).
class VirtualZeroUploadSource : public UploadSource {
 public:
  explicit VirtualZeroUploadSource(uint64_t sz) : size_(sz) {}
  uint64_t size() const override {
    return size_;
  }
  ssize_t pread(void *buf, size_t n, uint64_t offset) override {
    if (offset + n > size_) return -EINVAL;
    memset(buf, 0, n);
    return static_cast<ssize_t>(n);
  }

 private:
  uint64_t size_;
};

inline std::string generate_test_rsa_pem(EVP_PKEY **pub_out) {
  EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
  if (!kctx) return {};
  EVP_PKEY *pkey = nullptr;
  if (EVP_PKEY_keygen_init(kctx) != 1 ||
      EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) != 1 ||
      EVP_PKEY_keygen(kctx, &pkey) != 1) {
    EVP_PKEY_CTX_free(kctx);
    return {};
  }
  EVP_PKEY_CTX_free(kctx);

  BIO *bio = BIO_new(BIO_s_mem());
  PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
  char *data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  std::string pem(data, static_cast<size_t>(len));
  BIO_free(bio);
  if (pub_out) {
    *pub_out = pkey;
  } else {
    EVP_PKEY_free(pkey);
  }
  return pem;
}

inline std::string base64url_decode_test(std::string_view in) {
  static const int8_t kDec[256] = {
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,62,-1,63,
      52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
      -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
      15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,63,
      -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
      41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  };
  std::string out;
  uint32_t val = 0;
  int bits = -8;
  for (unsigned char c : in) {
    if (c == '=') break;
    int d = kDec[c];
    if (d < 0) continue;
    val = (val << 6) | static_cast<uint32_t>(d);
    bits += 6;
    if (bits >= 0) {
      out.push_back(static_cast<char>((val >> bits) & 0xFF));
      bits -= 8;
    }
  }
  return out;
}



inline std::string gzip_compress_for_test(std::string_view input) {
  z_stream zs {};
  EXPECT_EQ(deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 16 + MAX_WBITS,
                         8, Z_DEFAULT_STRATEGY),
            Z_OK);
  zs.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(input.data()));
  zs.avail_in = static_cast<uInt>(input.size());
  std::string out;
  char buf[4096];
  int ret = Z_OK;
  while (ret == Z_OK) {
    zs.next_out = reinterpret_cast<Bytef *>(buf);
    zs.avail_out = sizeof(buf);
    ret = deflate(&zs, Z_FINISH);
    size_t produced = sizeof(buf) - zs.avail_out;
    if (produced > 0) out.append(buf, produced);
  }
  EXPECT_EQ(ret, Z_STREAM_END);
  deflateEnd(&zs);
  return out;
}

class LambdaHttpHandler : public photon::net::http::HTTPHandler {
 public:
  using Fn =
      std::function<int(photon::net::http::Request &, photon::net::http::Response &)>;
  explicit LambdaHttpHandler(Fn fn) : fn_(std::move(fn)) {}
  int handle_request(photon::net::http::Request &req,
                     photon::net::http::Response &resp,
                     std::string_view /*key*/) override {
    return fn_(req, resp);
  }

 private:
  Fn fn_;
};


inline bool generate_test_ca_and_leaf(const std::string &san_value,
                                      std::string *ca_pem,
                                      std::string *leaf_cert_pem,
                                      std::string *leaf_key_pem) {
  auto make_rsa = []() -> EVP_PKEY * {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    return EVP_RSA_gen(2048);
#else
    EVP_PKEY *pk = EVP_PKEY_new();
    RSA *rsa = RSA_new();
    BIGNUM *e = BN_new();
    BN_set_word(e, RSA_F4);
    if (!pk || !rsa || !e || RSA_generate_key_ex(rsa, 2048, e, nullptr) != 1 ||
        EVP_PKEY_assign_RSA(pk, rsa) != 1) {
      BN_free(e);
      RSA_free(rsa);
      EVP_PKEY_free(pk);
      return nullptr;
    }
    BN_free(e);
    return pk;
#endif
  };
  auto cert_to_pem = [](X509 *x) -> std::string {
    BIO *bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(bio, x);
    char *data = nullptr;
    long len = BIO_get_mem_data(bio, &data);
    std::string out(data, static_cast<size_t>(len));
    BIO_free(bio);
    return out;
  };
  auto key_to_pem = [](EVP_PKEY *pk) -> std::string {
    BIO *bio = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(bio, pk, nullptr, nullptr, 0, nullptr, nullptr);
    char *data = nullptr;
    long len = BIO_get_mem_data(bio, &data);
    std::string out(data, static_cast<size_t>(len));
    BIO_free(bio);
    return out;
  };
  auto add_ext = [](X509 *issuer, X509 *subj, int nid, const char *val) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, subj, nullptr, nullptr, 0);
    X509_EXTENSION *ex =
        X509V3_EXT_conf_nid(nullptr, &ctx, nid, const_cast<char *>(val));
    if (!ex) return false;
    X509_add_ext(subj, ex, -1);
    X509_EXTENSION_free(ex);
    return true;
  };

  EVP_PKEY *ca_key = make_rsa();
  EVP_PKEY *leaf_key = make_rsa();
  X509 *ca = X509_new();
  X509 *leaf = X509_new();
  if (!ca_key || !leaf_key || !ca || !leaf) {
    EVP_PKEY_free(ca_key);
    EVP_PKEY_free(leaf_key);
    X509_free(ca);
    X509_free(leaf);
    return false;
  }

  X509_set_version(ca, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(ca), 1);
  X509_gmtime_adj(X509_get_notBefore(ca), -60);
  X509_gmtime_adj(X509_get_notAfter(ca), 3600);
  X509_set_pubkey(ca, ca_key);
  X509_NAME_add_entry_by_txt(
      X509_get_subject_name(ca), "CN", MBSTRING_ASC,
      reinterpret_cast<const unsigned char *>("TestCA"), -1, -1, 0);
  X509_set_issuer_name(ca, X509_get_subject_name(ca));
  bool ok = add_ext(ca, ca, NID_basic_constraints, "critical,CA:TRUE") &&
            add_ext(ca, ca, NID_key_usage, "critical,keyCertSign,cRLSign") &&
            X509_sign(ca, ca_key, EVP_sha256()) > 0;

  X509_set_version(leaf, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(leaf), 2);
  X509_gmtime_adj(X509_get_notBefore(leaf), -60);
  X509_gmtime_adj(X509_get_notAfter(leaf), 3600);
  X509_set_pubkey(leaf, leaf_key);
  X509_NAME_add_entry_by_txt(
      X509_get_subject_name(leaf), "CN", MBSTRING_ASC,
      reinterpret_cast<const unsigned char *>("leaf.test"), -1, -1, 0);
  X509_set_issuer_name(leaf, X509_get_subject_name(ca));
  ok = ok && add_ext(ca, leaf, NID_basic_constraints, "CA:FALSE") &&
       add_ext(ca, leaf, NID_subject_alt_name, san_value.c_str()) &&
       X509_sign(leaf, ca_key, EVP_sha256()) > 0;

  if (ok) {
    *ca_pem = cert_to_pem(ca);
    *leaf_cert_pem = cert_to_pem(leaf);
    *leaf_key_pem = key_to_pem(leaf_key);
  }
  EVP_PKEY_free(ca_key);
  EVP_PKEY_free(leaf_key);
  X509_free(ca);
  X509_free(leaf);
  return ok;
}


}  // namespace test_harness
}  // namespace clouddrive
}  // namespace OssFileSystem

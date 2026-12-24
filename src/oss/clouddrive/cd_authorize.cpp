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

#include "cd_authorize.h"
#include "cd_photon_http.h"

#include <errno.h>
#include <fcntl.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <photon/net/http/server.h>
#include <photon/net/socket.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>

extern "C" {
extern char **environ;
}
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstring>
#include <memory>
#include <mutex>
#include <sstream>
#include <thread>
#include <vector>

#include "cd_json.h"
#include "common/logger.h"

namespace OssFileSystem {
namespace clouddrive {

namespace {

constexpr const char kGoogleAuthUrl[] =
    "https://accounts.google.com/o/oauth2/v2/auth";
constexpr const char kGoogleTokenUrl[] = "https://oauth2.googleapis.com/token";
constexpr const char kGoogleApiBase[] = "https://www.googleapis.com/drive/v3";
constexpr const char kGoogleUploadBase[] =
    "https://www.googleapis.com/upload/drive/v3";
constexpr const char kGoogleDefaultScope[] = "drive";

constexpr const char kOneDriveDefaultScope[] =
    "Files.Read Files.ReadWrite Files.Read.All Files.ReadWrite.All Sites.Read.All "
    "offline_access";

constexpr const char kBaiduAuthUrl[] =
    "https://openapi.baidu.com/oauth/2.0/authorize";
constexpr const char kBaiduTokenUrl[] =
    "https://openapi.baidu.com/oauth/2.0/token";
constexpr const char kBaiduDeviceCodeUrl[] =
    "https://openapi.baidu.com/oauth/2.0/device/code";
constexpr const char kBaiduApiBase[] = "https://pan.baidu.com";
constexpr const char kBaiduUploadBase[] = "https://d.pcs.baidu.com";
constexpr const char kBaiduDefaultScope[] = "basic,netdisk";

struct OneDriveEndpoints {
  const char *login_base;
  const char *graph_base;
};

OneDriveEndpoints onedrive_endpoints_for_region(std::string_view region) {
  std::string lower(region);
  std::transform(lower.begin(), lower.end(), lower.begin(),
                 [](unsigned char c) { return std::tolower(c); });
  if (lower == "cn" || lower == "china" || lower == "21vianet") {
    return {"https://login.chinacloudapi.cn",
            "https://microsoftgraph.chinacloudapi.cn/v1.0"};
  }
  if (lower == "us" || lower == "usgov" || lower == "gcc" ||
      lower == "gcchigh") {
    return {"https://login.microsoftonline.us",
            "https://graph.microsoft.us/v1.0"};
  }
  if (lower == "us_dod" || lower == "dod") {
    return {"https://login.microsoftonline.us",
            "https://dod-graph.microsoft.us/v1.0"};
  }
  if (lower == "de" || lower == "germany") {
    return {"https://login.microsoftonline.de",
            "https://graph.microsoft.de/v1.0"};
  }
  return {"https://login.microsoftonline.com",
          "https://graph.microsoft.com/v1.0"};
}

bool is_truthy(std::string_view s) {
  std::string lower(s);
  std::transform(lower.begin(), lower.end(), lower.begin(),
                 [](unsigned char c) { return std::tolower(c); });
  return lower == "1" || lower == "true" || lower == "yes" || lower == "on";
}

std::string strip_trailing_slashes(std::string s) {
  while (!s.empty() && s.back() == '/') s.pop_back();
  return s;
}

std::string trim_ws(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
    s.remove_prefix(1);
  }
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
    s.remove_suffix(1);
  }
  return std::string(s);
}

std::vector<std::string> split_scope_tokens(std::string_view raw) {
  std::vector<std::string> tokens;
  size_t i = 0;
  while (i < raw.size()) {
    while (i < raw.size() &&
           (raw[i] == ',' || std::isspace(static_cast<unsigned char>(raw[i])))) {
      i++;
    }
    if (i >= raw.size()) break;
    size_t start = i;
    while (i < raw.size() && raw[i] != ',' &&
           !std::isspace(static_cast<unsigned char>(raw[i]))) {
      i++;
    }
    tokens.emplace_back(raw.substr(start, i - start));
  }
  return tokens;
}

std::string normalize_google_scopes(std::string_view raw) {
  auto tokens = split_scope_tokens(raw.empty() ? kGoogleDefaultScope : raw);
  std::string result;
  for (const auto &tok : tokens) {
    std::string expanded;
    if (tok.rfind("http://", 0) == 0 || tok.rfind("https://", 0) == 0) {
      expanded = tok;
    } else if (tok == "drive") {
      expanded = "https://www.googleapis.com/auth/drive";
    } else if (tok == "drive.readonly") {
      expanded = "https://www.googleapis.com/auth/drive.readonly";
    } else if (tok == "drive.file") {
      expanded = "https://www.googleapis.com/auth/drive.file";
    } else if (tok == "drive.appfolder") {
      expanded = "https://www.googleapis.com/auth/drive.appdata";
    } else if (tok == "drive.metadata.readonly") {
      expanded = "https://www.googleapis.com/auth/drive.metadata.readonly";
    } else if (tok == "drive.metadata") {
      expanded = "https://www.googleapis.com/auth/drive.metadata";
    } else if (tok == "drive.photos.readonly") {
      expanded = "https://www.googleapis.com/auth/drive.photos.readonly";
    } else if (tok == "drive.labels") {
      expanded = "https://www.googleapis.com/auth/drive.labels";
    } else if (tok == "drive.labels.readonly") {
      expanded = "https://www.googleapis.com/auth/drive.labels.readonly";
    } else if (tok == "drive.scripts") {
      expanded = "https://www.googleapis.com/auth/drive.scripts";
    } else if (tok == "drive.activity.readonly") {
      expanded = "https://www.googleapis.com/auth/drive.activity.readonly";
    } else {
      expanded = tok;
    }
    if (!result.empty()) result += ' ';
    result += expanded;
  }
  return result;
}

std::string normalize_onedrive_scopes(std::string_view raw,
                                      bool disable_site_permission) {
  auto tokens = split_scope_tokens(raw.empty() ? kOneDriveDefaultScope : raw);
  std::string result;
  for (const auto &tok : tokens) {
    if (disable_site_permission &&
        (tok == "Sites.Read.All" || tok == "Sites.ReadWrite.All")) {
      continue;
    }
    if (!result.empty()) result += ' ';
    result += tok;
  }
  return result;
}

std::string html_escape(std::string_view s) {
  std::string result;
  result.reserve(s.size() + 16);
  for (char c : s) {
    switch (c) {
      case '&':
        result += "&amp;";
        break;
      case '<':
        result += "&lt;";
        break;
      case '>':
        result += "&gt;";
        break;
      case '"':
        result += "&quot;";
        break;
      case '\'':
        result += "&#39;";
        break;
      default:
        result += c;
    }
  }
  return result;
}

int parse_json_token_response(std::string_view body, OAuthTokenResult *result,
                              std::string *err_code, std::string *err_desc) {
  auto doc = parse_json(body);
  if (!doc) {
    if (err_desc) *err_desc = "token endpoint returned invalid JSON";
    return -EPROTO;
  }
  std::string ec = json_str(doc["error"]);
  if (!ec.empty()) {
    if (err_code) *err_code = ec;
    if (err_desc) *err_desc = json_str(doc["error_description"]);
    return -EACCES;
  }
  std::string at = json_str(doc["access_token"]);
  if (at.empty()) {
    if (err_desc) *err_desc = "token response carries no access_token";
    return -EPROTO;
  }
  result->access_token = std::move(at);
  result->token_type = json_str(doc["token_type"], "Bearer");
  std::string rt = json_str(doc["refresh_token"]);
  if (!rt.empty()) result->refresh_token = std::move(rt);
  std::string sc = json_str(doc["scope"]);
  if (!sc.empty()) result->scope = std::move(sc);
  int64_t exp = json_int(doc["expires_in"], 3600);
  if (exp <= 0) exp = 3600;
  result->expires_in = exp;
  result->expires_at = time(nullptr) + exp;
  return 0;
}

std::string query_param_raw(std::string_view target, std::string_view key,
                            bool *found = nullptr) {
  if (found) *found = false;
  size_t q = target.find('?');
  if (q == std::string_view::npos) return {};
  std::string_view qs = target.substr(q + 1);
  size_t hash = qs.find('#');
  if (hash != std::string_view::npos) qs = qs.substr(0, hash);
  while (!qs.empty()) {
    size_t amp = qs.find('&');
    std::string_view pair = qs.substr(0, amp);
    size_t eq = pair.find('=');
    std::string_view k = (eq == std::string_view::npos) ? pair : pair.substr(0, eq);
    if (k == key) {
      if (found) *found = true;
      if (eq == std::string_view::npos) return {};
      return url_decode(pair.substr(eq + 1));
    }
    if (amp == std::string_view::npos) break;
    qs.remove_prefix(amp + 1);
  }
  return {};
}

class LoopbackAuthServer {
 public:
  explicit LoopbackAuthServer(std::string expected_state)
      : expected_state_(std::move(expected_state)) {}

  ~LoopbackAuthServer() {
    sock_.reset();
    http_.reset();
  }

  int start(uint16_t requested_port, uint16_t *actual_port,
            std::string *error) {
    sock_.reset(photon::net::new_tcp_socket_server());
    http_.reset(photon::net::http::new_http_server());
    if (!sock_ || !http_) {
      *error = "failed to allocate Photon HTTP callback server";
      return -ENOMEM;
    }
    sock_->timeout(30ULL * 1000 * 1000);
    if (sock_->bind_v4localhost(requested_port) < 0) {
      int e = errno ? errno : EADDRINUSE;
      *error = "failed to bind 127.0.0.1:" + std::to_string(requested_port) +
               ": " + std::string(strerror(e));
      return -e;
    }
    if (sock_->listen() < 0) {
      int e = errno ? errno : EIO;
      *error = "failed to listen on loopback callback port: " +
               std::string(strerror(e));
      return -e;
    }
    http_->add_handler({this, &LoopbackAuthServer::handle});
    sock_->set_handler(http_->get_connection_handler());
    if (sock_->start_loop() < 0) {
      int e = errno ? errno : EIO;
      *error = "failed to start loopback server loop";
      return -e;
    }
    *actual_port = sock_->getsockname().port;
    return 0;
  }

  bool is_done() const {
    return done_.load(std::memory_order_acquire);
  }

  void take_result(int *rc, std::string *code, std::string *err) {
    std::lock_guard<std::mutex> l(mu_);
    *rc = result_rc_;
    *code = result_code_;
    *err = result_err_;
  }

 private:
  int send_html(photon::net::http::Response &resp, int status,
                const std::string &html) {
    resp.set_result(status);
    resp.headers.insert("Content-Type", "text/html; charset=utf-8");
    resp.headers.insert("Cache-Control", "no-store");
    resp.headers.content_length(html.size());
    if (!html.empty()) resp.write(html.data(), html.size());
    return 0;
  }

  int handle(photon::net::http::Request &req,
             photon::net::http::Response &resp, std::string_view) {
    std::string_view target = req.target();
    if (target.rfind("/favicon.ico", 0) == 0) {
      return send_html(resp, 404, "");
    }
    // Ignore unrelated requests without code or error so browsers fetching
    // secondary assets do not prematurely fail the wait loop.
    bool has_code = false, has_error = false;
    query_param_raw(target, "code", &has_code);
    query_param_raw(target, "error", &has_error);
    if (!has_code && !has_error) {
      return send_html(
          resp, 400,
          "<html><body><h2>Waiting for OAuth callback...</h2></body></html>");
    }

    // Verify CSRF state BEFORE accepting either code= or error= callbacks so
    // an unsolicited local request (e.g. /?error=access_denied without matching
    // state) cannot abort the active loopback authorization flow.
    if (!expected_state_.empty()) {
      bool has_state = false;
      std::string got_state = query_param_raw(target, "state", &has_state);
      if (!has_state || got_state != expected_state_) {
        return send_html(
            resp, 400,
            "<html><body><h1>Invalid OAuth state</h1>"
            "<p>Ignoring request with missing or mismatched state; still "
            "waiting for valid OAuth callback.</p></body></html>");
      }
    }

    std::string code, err;
    int r = parse_oauth_callback_input(target, expected_state_, &code, &err);
    {
      std::lock_guard<std::mutex> l(mu_);
      if (!done_.load(std::memory_order_relaxed)) {
        result_rc_ = r;
        result_code_ = code;
        result_err_ = err;
        done_.store(true, std::memory_order_release);
      }
    }

    if (r == 0) {
      return send_html(
          resp, 200,
          "<html><body><h1>Success!</h1>"
          "<p>Authorization succeeded. You may close this window and return to "
          "ossfs2.</p></body></html>");
    }
    return send_html(resp, 400,
                     "<html><body><h1>Authorization failed</h1><p>" +
                         html_escape(err) + "</p></body></html>");
  }

  std::string expected_state_;
  std::unique_ptr<photon::net::ISocketServer> sock_;
  std::unique_ptr<photon::net::http::HTTPServer> http_;
  std::mutex mu_;
  std::atomic<bool> done_{false};
  int result_rc_ = -EINTR;
  std::string result_code_;
  std::string result_err_;
};

void try_open_browser(std::string_view url, bool no_browser) {
  if (no_browser) return;
  const char *display = ::getenv("DISPLAY");
  const char *wayland = ::getenv("WAYLAND_DISPLAY");
  if ((!display || !*display) && (!wayland || !*wayland)) return;

  std::string url_str(url);
  // P30 (P1): Use posix_spawnp instead of raw ::fork() in multi-threaded process.
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null", O_RDWR, 0);
  posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, "/dev/null", O_RDWR, 0);
  posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_RDWR, 0);
  posix_spawnattr_t attr;
  posix_spawnattr_init(&attr);
  sigset_t empty_mask, def_sigs;
  sigemptyset(&empty_mask);
  sigfillset(&def_sigs);
  posix_spawnattr_setsigmask(&attr, &empty_mask);
  posix_spawnattr_setsigdefault(&attr, &def_sigs);
  posix_spawnattr_setflags(&attr,
                           POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
  char *argv[] = {const_cast<char *>("xdg-open"),
                  const_cast<char *>(url_str.c_str()), nullptr};
  pid_t pid = -1;
  if (::posix_spawnp(&pid, "xdg-open", &fa, &attr, argv, ::environ) == 0 &&
      pid > 0) {
    int status = 0;
    ::waitpid(pid, &status, WNOHANG);
  }
  posix_spawn_file_actions_destroy(&fa);
  posix_spawnattr_destroy(&attr);
}

bool read_file_small(const std::string &path, std::string *text,
                     std::string *error) {
  int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    int e = errno;
    *error = "cannot open " + path + ": " + std::string(strerror(e));
    return false;
  }
  struct stat st;
  if (::fstat(fd, &st) != 0) {
    int e = errno;
    ::close(fd);
    *error = "cannot stat " + path + ": " + std::string(strerror(e));
    return false;
  }
  if (st.st_size > 1024 * 1024) {
    ::close(fd);
    *error = path + " is too large";
    return false;
  }
  text->assign(st.st_size, '\0');
  size_t done = 0;
  while (done < text->size()) {
    ssize_t n = ::read(fd, &(*text)[done], text->size() - done);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    done += n;
  }
  ::close(fd);
  text->resize(done);
  return true;
}

}  // namespace

Provider parse_authorize_provider(std::string_view s) {
  std::string lower(s);
  std::transform(lower.begin(), lower.end(), lower.begin(),
                 [](unsigned char c) { return std::tolower(c); });
  if (lower == "drive") return Provider::kGoogleDrive;
  return parse_provider(lower);
}

std::string base64url_encode(std::string_view data) {
  static constexpr char kAlphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string result;
  result.reserve(((data.size() + 2) / 3) * 4);
  size_t i = 0;
  while (i + 3 <= data.size()) {
    uint32_t v = (static_cast<uint8_t>(data[i]) << 16) |
                 (static_cast<uint8_t>(data[i + 1]) << 8) |
                 static_cast<uint8_t>(data[i + 2]);
    result += kAlphabet[(v >> 18) & 0x3f];
    result += kAlphabet[(v >> 12) & 0x3f];
    result += kAlphabet[(v >> 6) & 0x3f];
    result += kAlphabet[v & 0x3f];
    i += 3;
  }
  size_t rem = data.size() - i;
  if (rem == 1) {
    uint32_t v = static_cast<uint8_t>(data[i]) << 16;
    result += kAlphabet[(v >> 18) & 0x3f];
    result += kAlphabet[(v >> 12) & 0x3f];
  } else if (rem == 2) {
    uint32_t v = (static_cast<uint8_t>(data[i]) << 16) |
                 (static_cast<uint8_t>(data[i + 1]) << 8);
    result += kAlphabet[(v >> 18) & 0x3f];
    result += kAlphabet[(v >> 12) & 0x3f];
    result += kAlphabet[(v >> 6) & 0x3f];
  }
  return result;
}

std::string random_base64url(size_t num_bytes) {
  if (num_bytes == 0) return {};
  std::string buf(num_bytes, '\0');
  if (RAND_bytes(reinterpret_cast<unsigned char *>(&buf[0]),
                 static_cast<int>(num_bytes)) != 1) {
    return {};
  }
  return base64url_encode(buf);
}

std::string pkce_s256_challenge(std::string_view code_verifier) {
  unsigned char digest[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const unsigned char *>(code_verifier.data()),
         code_verifier.size(), digest);
  return base64url_encode(
      std::string_view(reinterpret_cast<const char *>(digest), sizeof(digest)));
}

std::string url_decode(std::string_view s, bool plus_as_space) {
  auto hex_val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::string result;
  result.reserve(s.size());
  for (size_t i = 0; i < s.size(); i++) {
    if (s[i] == '%' && i + 2 < s.size()) {
      int hi = hex_val(s[i + 1]);
      int lo = hex_val(s[i + 2]);
      if (hi >= 0 && lo >= 0) {
        result += static_cast<char>((hi << 4) | lo);
        i += 2;
        continue;
      }
    } else if (plus_as_space && s[i] == '+') {
      result += ' ';
      continue;
    }
    result += s[i];
  }
  return result;
}

int resolve_authorize_params(
    const AuthorizeOptions &opts, ResolvedAuthorizeParams *res,
    std::string *error, std::function<const char *(const char *)> getenv_fn) {
  if (!getenv_fn) {
    getenv_fn = [](const char *name) { return ::getenv(name); };
  }
  auto env_str = [&](const char *name) -> std::string {
    const char *v = getenv_fn(name);
    return v ? std::string(v) : std::string();
  };

  std::string cfg_provider, cfg_client_id, cfg_client_secret, cfg_scope;
  std::string cfg_token_url, cfg_api_base, cfg_upload_base;
  if (!opts.template_config_path.empty()) {
    std::string body, read_err;
    if (!read_file_small(opts.template_config_path, &body, &read_err)) {
      *error = read_err;
      return -errno ? -errno : -EINVAL;
    }
    auto doc = parse_json(body);
    if (!doc) {
      *error = "template config is not valid JSON: " + opts.template_config_path;
      return -EINVAL;
    }
    cfg_provider = json_str(doc["provider"]);
    cfg_client_id = json_str(doc["client_id"]);
    cfg_client_secret = json_str(doc["client_secret"]);
    cfg_scope = json_str(doc["scope"]);
    cfg_token_url = json_str(doc["token_url"]);
    cfg_api_base = json_str(doc["api_base_url"]);
    cfg_upload_base = json_str(doc["upload_base_url"]);
  }

  std::string backend = !opts.backend.empty() ? opts.backend : cfg_provider;
  Provider provider = parse_authorize_provider(backend);
  if (provider == Provider::kUnknown) {
    *error = "unsupported provider \"" + backend +
             "\" (expected \"onedrive\", \"drive\", \"gdrive\", or \"baidu\")";
    return -EINVAL;
  }

  ResolvedAuthorizeParams p;
  p.provider = provider;
  p.listen_host = opts.listen_host.empty() ? "127.0.0.1" : opts.listen_host;
  p.listen_port = opts.listen_port;

  auto first_non_empty = [](std::initializer_list<std::string_view> vals) {
    for (auto v : vals) {
      if (!v.empty()) return std::string(v);
    }
    return std::string();
  };

  if (provider == Provider::kOneDrive) {
    std::string e_cid = env_str("RCLONE_ONEDRIVE_CLIENT_ID");
    std::string e_csec = env_str("RCLONE_ONEDRIVE_CLIENT_SECRET");
    std::string e_gen_cid = env_str("OSSFS2_CLOUD_CLIENT_ID");
    std::string e_gen_csec = env_str("OSSFS2_CLOUD_CLIENT_SECRET");
    std::string e_scope = env_str("RCLONE_ONEDRIVE_ACCESS_SCOPES");
    std::string e_disable_site = env_str("RCLONE_ONEDRIVE_DISABLE_SITE_PERMISSION");
    std::string e_region = env_str("RCLONE_ONEDRIVE_REGION");
    std::string e_tenant = env_str("RCLONE_ONEDRIVE_TENANT");
    std::string e_auth = env_str("RCLONE_ONEDRIVE_AUTH_URL");
    std::string e_token = env_str("RCLONE_ONEDRIVE_TOKEN_URL");

    p.client_id = first_non_empty(
        {opts.client_id, e_cid, e_gen_cid, cfg_client_id});
    p.client_secret = first_non_empty(
        {opts.client_secret, e_csec, e_gen_csec, cfg_client_secret});
    p.region = first_non_empty({opts.region, e_region, "global"});
    p.tenant = first_non_empty({opts.tenant, e_tenant, "common"});

    bool disable_site = opts.disable_site_permission_set
                            ? opts.disable_site_permission
                            : is_truthy(e_disable_site);
    std::string raw_scope = first_non_empty({opts.scope, e_scope, cfg_scope});
    p.scope = normalize_onedrive_scopes(raw_scope, disable_site);

    OneDriveEndpoints ep = onedrive_endpoints_for_region(p.region);
    std::string enc_tenant = url_encode(p.tenant);
    p.auth_url = first_non_empty(
        {opts.auth_url, e_auth,
         std::string(ep.login_base) + "/" + enc_tenant +
             "/oauth2/v2.0/authorize"});
    p.token_url = first_non_empty(
        {opts.token_url, e_token, cfg_token_url,
         std::string(ep.login_base) + "/" + enc_tenant +
             "/oauth2/v2.0/token"});
    p.device_code_url = first_non_empty(
        {opts.device_code_url,
         std::string(ep.login_base) + "/" + enc_tenant +
             "/oauth2/v2.0/devicecode"});
    p.api_base_url = strip_trailing_slashes(
        first_non_empty({opts.api_base_url, cfg_api_base, ep.graph_base}));

    std::string default_redir =
        "http://localhost:" + std::to_string(p.listen_port) + "/";
    p.redirect_uri = first_non_empty({opts.redirect_uri, default_redir});
  } else if (provider == Provider::kBaidu) {
    std::string e_cid = env_str("OSSFS2_BAIDU_CLIENT_ID");
    std::string e_csec = env_str("OSSFS2_BAIDU_CLIENT_SECRET");
    std::string e_rcid = env_str("RCLONE_BAIDU_CLIENT_ID");
    std::string e_rcsec = env_str("RCLONE_BAIDU_CLIENT_SECRET");
    std::string e_gen_cid = env_str("OSSFS2_CLOUD_CLIENT_ID");
    std::string e_gen_csec = env_str("OSSFS2_CLOUD_CLIENT_SECRET");
    std::string e_scope = env_str("OSSFS2_BAIDU_SCOPE");
    std::string e_auth = env_str("OSSFS2_BAIDU_AUTH_URL");
    std::string e_token = env_str("OSSFS2_BAIDU_TOKEN_URL");
    std::string e_dev = env_str("OSSFS2_BAIDU_DEVICE_CODE_URL");

    p.client_id = first_non_empty(
        {opts.client_id, e_cid, e_rcid, e_gen_cid, cfg_client_id});
    p.client_secret = first_non_empty(
        {opts.client_secret, e_csec, e_rcsec, e_gen_csec, cfg_client_secret});
    p.scope = first_non_empty({opts.scope, e_scope, cfg_scope, kBaiduDefaultScope});
    p.use_pkce = false;

    p.auth_url = first_non_empty({opts.auth_url, e_auth, kBaiduAuthUrl});
    p.token_url = first_non_empty(
        {opts.token_url, e_token, cfg_token_url, kBaiduTokenUrl});
    p.device_code_url = first_non_empty(
        {opts.device_code_url, e_dev, kBaiduDeviceCodeUrl});
    p.api_base_url = strip_trailing_slashes(
        first_non_empty({opts.api_base_url, cfg_api_base, kBaiduApiBase}));
    p.upload_base_url = strip_trailing_slashes(first_non_empty(
        {opts.upload_base_url, cfg_upload_base, kBaiduUploadBase}));

    std::string default_redir =
        (opts.flow == AuthorizeFlow::kManual)
            ? "oob"
            : ("http://127.0.0.1:" + std::to_string(p.listen_port) + "/");
    p.redirect_uri = first_non_empty({opts.redirect_uri, default_redir});
  } else {
    std::string e_cid = env_str("RCLONE_DRIVE_CLIENT_ID");
    std::string e_csec = env_str("RCLONE_DRIVE_CLIENT_SECRET");
    std::string e_gen_cid = env_str("OSSFS2_CLOUD_CLIENT_ID");
    std::string e_gen_csec = env_str("OSSFS2_CLOUD_CLIENT_SECRET");
    std::string e_scope = env_str("RCLONE_DRIVE_SCOPE");
    std::string e_auth = env_str("RCLONE_DRIVE_AUTH_URL");
    std::string e_token = env_str("RCLONE_DRIVE_TOKEN_URL");

    p.client_id = first_non_empty(
        {opts.client_id, e_cid, e_gen_cid, cfg_client_id});
    p.client_secret = first_non_empty(
        {opts.client_secret, e_csec, e_gen_csec, cfg_client_secret});
    std::string raw_scope = first_non_empty({opts.scope, e_scope, cfg_scope});
    p.scope = normalize_google_scopes(raw_scope);

    p.auth_url = first_non_empty({opts.auth_url, e_auth, kGoogleAuthUrl});
    p.token_url = first_non_empty(
        {opts.token_url, e_token, cfg_token_url, kGoogleTokenUrl});
    p.device_code_url = first_non_empty(
        {opts.device_code_url, "https://oauth2.googleapis.com/device/code"});
    p.api_base_url = strip_trailing_slashes(
        first_non_empty({opts.api_base_url, cfg_api_base, kGoogleApiBase}));
    p.upload_base_url = strip_trailing_slashes(first_non_empty(
        {opts.upload_base_url, cfg_upload_base, kGoogleUploadBase}));

    std::string default_redir =
        "http://127.0.0.1:" + std::to_string(p.listen_port) + "/";
    p.redirect_uri = first_non_empty({opts.redirect_uri, default_redir});
  }

  if (p.client_id.empty()) {
    if (provider == Provider::kOneDrive) {
      *error = "client_id is required (--client_id or "
               "RCLONE_ONEDRIVE_CLIENT_ID / OSSFS2_CLOUD_CLIENT_ID)";
    } else if (provider == Provider::kBaidu) {
      *error = "client_id is required (--client_id or "
               "OSSFS2_BAIDU_CLIENT_ID / OSSFS2_CLOUD_CLIENT_ID)";
    } else {
      *error = "client_id is required (--client_id or "
               "RCLONE_DRIVE_CLIENT_ID / OSSFS2_CLOUD_CLIENT_ID)";
    }
    return -EINVAL;
  }
  if (provider == Provider::kBaidu && p.client_secret.empty()) {
    *error = "client_secret is required for Baidu Netdisk (--client_secret or "
             "OSSFS2_BAIDU_CLIENT_SECRET / OSSFS2_CLOUD_CLIENT_SECRET)";
    return -EINVAL;
  }

  *res = std::move(p);
  return 0;
}

std::string build_authorize_url(const ResolvedAuthorizeParams &params,
                                std::string_view state,
                                std::string_view code_challenge) {
  std::string url = params.auth_url;
  url += (url.find('?') == std::string::npos) ? '?' : '&';
  url += "client_id=" + url_encode(params.client_id);
  url += "&response_type=code";
  url += "&redirect_uri=" + url_encode(params.redirect_uri);
  if (!params.scope.empty()) {
    url += "&scope=" + url_encode(params.scope);
  }
  if (!state.empty()) {
    url += "&state=" + url_encode(state);
  }
  if (params.use_pkce && !code_challenge.empty()) {
    url += "&code_challenge=" + url_encode(code_challenge);
    url += "&code_challenge_method=S256";
  }
  if (params.provider == Provider::kGoogleDrive) {
    url += "&access_type=offline&prompt=consent";
  } else if (params.provider == Provider::kOneDrive) {
    url += "&response_mode=query";
  }
  return url;
}

int parse_oauth_callback_input(std::string_view input,
                               std::string_view expected_state,
                               std::string *code, std::string *error) {
  std::string trimmed = trim_ws(input);
  if (trimmed.empty()) {
    *error = "empty OAuth callback input";
    return -EINVAL;
  }

  // Raw code pasted without URL / query syntax. Only allowed when no expected
  // CSRF state is enforced (e.g. out-of-band manual code flows).
  if (trimmed.find('?') == std::string::npos &&
      trimmed.find("://") == std::string::npos &&
      trimmed.find("code=") == std::string::npos &&
      trimmed.find("error=") == std::string::npos) {
    if (!expected_state.empty()) {
      *error = "OAuth state missing (paste full callback URL including state)";
      return -EACCES;
    }
    *code = trimmed;
    return 0;
  }

  // Support "code=...&state=..." pasted without a leading '?'.
  std::string normalized;
  if (trimmed.find('?') == std::string::npos) {
    normalized = "?" + trimmed;
  } else {
    normalized = trimmed;
  }

  // Check state mismatch BEFORE processing error= whenever state is present.
  bool has_state = false;
  std::string got_state = query_param_raw(normalized, "state", &has_state);
  if (!expected_state.empty() && has_state && got_state != expected_state) {
    *error = "OAuth state mismatch (possible CSRF or stale callback)";
    return -EACCES;
  }

  bool has_err = false;
  std::string err = query_param_raw(normalized, "error", &has_err);
  if (has_err) {
    std::string desc = query_param_raw(normalized, "error_description");
    *error = err + (desc.empty() ? "" : (": " + desc));
    return -EACCES;
  }

  if (!expected_state.empty()) {
    if (!has_state || got_state != expected_state) {
      *error = "OAuth state mismatch (possible CSRF or stale callback)";
      return -EACCES;
    }
  }

  bool has_code = false;
  std::string got_code = query_param_raw(normalized, "code", &has_code);
  if (!has_code || got_code.empty()) {
    *error = "callback URL contains no authorization code";
    return -EINVAL;
  }
  *code = std::move(got_code);
  return 0;
}

int exchange_authorization_code(IHttpTransport *transport,
                                const ResolvedAuthorizeParams &params,
                                std::string_view code,
                                std::string_view code_verifier,
                                OAuthTokenResult *result, std::string *error) {
  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = params.token_url;
  req.authenticated = false;
  req.add_header("Content-Type", "application/x-www-form-urlencoded");
  req.add_header("Accept", "application/json");

  req.body = "grant_type=authorization_code&code=" + url_encode(code) +
             "&redirect_uri=" + url_encode(params.redirect_uri) +
             "&client_id=" + url_encode(params.client_id);
  if (!params.client_secret.empty()) {
    req.body += "&client_secret=" + url_encode(params.client_secret);
  }
  if (params.use_pkce && !code_verifier.empty()) {
    req.body += "&code_verifier=" + url_encode(code_verifier);
  }
  if (params.provider == Provider::kOneDrive && !params.scope.empty()) {
    req.body += "&scope=" + url_encode(params.scope);
  }

  HttpResponse resp;
  int r = transport->send(req, resp);
  if (r < 0) {
    *error = "token exchange transport error: " + std::to_string(r);
    return r;
  }

  std::string err_code, err_desc;
  int pr = parse_json_token_response(resp.body, result, &err_code, &err_desc);
  if (resp.ok() && pr == 0) {
    return 0;
  }
  if (!err_code.empty()) {
    *error = "OAuth token exchange rejected (" + err_code + ")" +
             (err_desc.empty() ? "" : (": " + err_desc));
    return -EACCES;
  }
  if (!resp.ok()) {
    *error = "OAuth token endpoint returned HTTP " + std::to_string(resp.status);
    return http_status_to_errno(resp.status);
  }
  *error = err_desc.empty() ? "invalid token response" : err_desc;
  return pr;
}

int run_device_code_flow(
    IHttpTransport *transport, const ResolvedAuthorizeParams &params,
    uint64_t timeout_sec,
    const std::function<void(std::string_view user_code,
                             std::string_view verification_uri,
                             std::string_view message)> &prompt_cb,
    OAuthTokenResult *result, std::string *error,
    uint64_t min_poll_interval_ms) {
  if (params.device_code_url.empty()) {
    *error = "device_code_url is not supported for this provider";
    return -ENOTSUP;
  }

  HttpRequest dreq;
  dreq.method = HttpMethod::kPost;
  dreq.url = params.device_code_url;
  dreq.authenticated = false;
  dreq.add_header("Content-Type", "application/x-www-form-urlencoded");
  dreq.add_header("Accept", "application/json");
  if (params.provider == Provider::kBaidu) {
    dreq.body = "response_type=device_code&client_id=" +
                url_encode(params.client_id);
  } else {
    dreq.body = "client_id=" + url_encode(params.client_id);
  }
  if (!params.scope.empty()) {
    dreq.body += "&scope=" + url_encode(params.scope);
  }

  HttpResponse dresp;
  int r = transport->send(dreq, dresp);
  if (r < 0) {
    *error = "device code request failed: " + std::to_string(r);
    return r;
  }
  auto ddoc = parse_json(dresp.body);
  if (!dresp.ok() || !ddoc) {
    *error = "device code endpoint failed with HTTP " +
             std::to_string(dresp.status);
    return dresp.ok() ? -EPROTO : http_status_to_errno(dresp.status);
  }

  std::string device_code = json_str(ddoc["device_code"]);
  std::string user_code = json_str(ddoc["user_code"]);
  std::string verification_uri = json_str(
      ddoc["verification_uri"], json_str(ddoc["verification_url"]));
  std::string qrcode_url = json_str(ddoc["qrcode_url"]);
  std::string message = json_str(ddoc["message"]);
  if (message.empty() && !qrcode_url.empty()) {
    message = "To sign in, open " + verification_uri + " and enter code: " +
              user_code + "\nOr scan QR code: " + qrcode_url;
  } else if (!qrcode_url.empty() &&
             message.find(qrcode_url) == std::string::npos) {
    message += "\nQR code URL: " + qrcode_url;
  }
  if (device_code.empty() || user_code.empty()) {
    std::string e = json_str(ddoc["error"]);
    std::string ed = json_str(ddoc["error_description"]);
    *error = e.empty() ? "invalid device code response" : (e + ": " + ed);
    return -EPROTO;
  }

  int64_t expires_in = json_int(ddoc["expires_in"], 900);
  int64_t interval_sec = json_int(ddoc["interval"], 5);
  if (interval_sec <= 0) interval_sec = 5;

  if (prompt_cb) prompt_cb(user_code, verification_uri, message);

  uint64_t effective_timeout =
      timeout_sec > 0 ? std::min<uint64_t>(timeout_sec, expires_in)
                      : static_cast<uint64_t>(expires_in);
  time_t deadline = time(nullptr) + static_cast<time_t>(effective_timeout);

  while (time(nullptr) <= deadline) {
    uint64_t wait_ms = min_poll_interval_ms > 0
                           ? min_poll_interval_ms
                           : static_cast<uint64_t>(interval_sec) * 1000;
    sleep_us(wait_ms * 1000);

    HttpRequest treq;
    treq.method = HttpMethod::kPost;
    treq.url = params.token_url;
    treq.authenticated = false;
    treq.add_header("Content-Type", "application/x-www-form-urlencoded");
    treq.add_header("Accept", "application/json");
    if (params.provider == Provider::kBaidu) {
      treq.body = "grant_type=device_token&code=" + url_encode(device_code) +
                  "&client_id=" + url_encode(params.client_id) +
                  "&client_secret=" + url_encode(params.client_secret);
    } else {
      treq.body = "grant_type=urn:ietf:params:oauth:grant-type:device_code"
                  "&client_id=" +
                  url_encode(params.client_id) +
                  "&device_code=" + url_encode(device_code);
      if (params.provider == Provider::kGoogleDrive &&
          !params.client_secret.empty()) {
        treq.body += "&client_secret=" + url_encode(params.client_secret);
      }
    }

    HttpResponse tresp;
    int tr = transport->send(treq, tresp);
    if (tr < 0) {
      *error = "device token polling failed: " + std::to_string(tr);
      return tr;
    }

    std::string err_code, err_desc;
    int pr = parse_json_token_response(tresp.body, result, &err_code, &err_desc);
    if (tresp.ok() && pr == 0) {
      return 0;
    }
    if (err_code == "authorization_pending") {
      continue;
    }
    if (err_code == "slow_down") {
      interval_sec += 5;
      continue;
    }
    if (!err_code.empty()) {
      *error = err_code + (err_desc.empty() ? "" : (": " + err_desc));
      return err_code == "expired_token" ? -ETIMEDOUT : -EACCES;
    }
    *error = "unexpected device token response HTTP " +
             std::to_string(tresp.status);
    return http_status_to_errno(tresp.status);
  }

  *error = "timed out waiting for device authorization";
  return -ETIMEDOUT;
}

int fetch_onedrive_drive_info(IHttpTransport *transport,
                              std::string_view api_base_url,
                              std::string_view access_token,
                              std::string *drive_id, std::string *drive_type,
                              std::string *error) {
  HttpRequest req;
  req.method = HttpMethod::kGet;
  req.url = strip_trailing_slashes(std::string(api_base_url)) + "/me/drive";
  req.authenticated = false;
  req.add_header("Authorization", "Bearer " + std::string(access_token));
  req.add_header("Accept", "application/json");

  HttpResponse resp;
  int r = transport->send(req, resp);
  if (r < 0) {
    *error = "failed to query /me/drive: " + std::to_string(r);
    return r;
  }
  if (!resp.ok()) {
    *error = "/me/drive returned HTTP " + std::to_string(resp.status);
    return http_status_to_errno(resp.status);
  }
  auto doc = parse_json(resp.body);
  if (!doc) {
    *error = "/me/drive returned invalid JSON";
    return -EPROTO;
  }
  *drive_id = json_str(doc["id"]);
  *drive_type = json_str(doc["driveType"]);
  if (drive_id->empty()) {
    *error = "/me/drive response contains no drive id";
    return -EPROTO;
  }
  return 0;
}

namespace {

bool is_same_graph_origin(std::string_view base_url, std::string_view url) {
  // Match scheme + host[:port] prefix so paginated @odata.nextLink cannot
  // redirect Authorization headers off-origin.
  size_t scheme_end = base_url.find("://");
  if (scheme_end == std::string_view::npos) return false;
  size_t host_end = base_url.find('/', scheme_end + 3);
  std::string_view origin = (host_end == std::string_view::npos)
                                ? base_url
                                : base_url.substr(0, host_end);
  if (url.size() < origin.size()) return false;
  if (url.compare(0, origin.size(), origin) != 0) return false;
  if (url.size() == origin.size()) return true;
  char next = url[origin.size()];
  return next == '/' || next == '?';
}

bool parse_discovered_drive(const JsonNode &n, DiscoveredOneDrive *out) {
  std::string id = json_str(n["id"]);
  if (id.empty()) return false;
  out->drive_id = std::move(id);
  out->drive_type = json_str(n["driveType"]);
  out->name = json_str(n["name"]);
  out->web_url = json_str(n["webUrl"]);
  if (n["owner"]) {
    out->owner_name = json_str(n["owner"]["user"]["displayName"]);
    if (out->owner_name.empty()) {
      out->owner_name = json_str(n["owner"]["group"]["displayName"]);
    }
  }
  return true;
}

std::string strip_url_query(std::string_view url) {
  size_t q = url.find('?');
  return q == std::string_view::npos ? std::string(url)
                                     : std::string(url.substr(0, q));
}

int graph_get_json(IHttpTransport *transport, const std::string &url,
                   std::string_view access_token, JsonNode *doc_out,
                   int *http_status_out, std::string *error) {
  HttpRequest req;
  req.method = HttpMethod::kGet;
  req.url = url;
  req.authenticated = false;
  req.add_header("Authorization", "Bearer " + std::string(access_token));
  req.add_header("Accept", "application/json");
  req.accept_gzip = true;

  HttpResponse resp;
  int r = 0;
  for (int attempt = 0; attempt < 3; attempt++) {
    resp.clear();
    r = transport->send(req, resp);
    if (http_status_out) *http_status_out = resp.status;
    if (r == 0 && (resp.ok() ||
                   (resp.status != 429 && resp.status != 503 &&
                    resp.status != 509 && resp.status < 500))) {
      break;
    }
    if (attempt + 1 < 3) {
      uint64_t wait_ms = static_cast<uint64_t>(attempt + 1) * 1000ULL;
      std::string_view ra = resp.header("Retry-After");
      if (!ra.empty()) {
        int sec = std::atoi(std::string(ra).c_str());
        if (sec > 0 && sec <= 30) wait_ms = static_cast<uint64_t>(sec) * 1000ULL;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(wait_ms));
    }
  }
  if (r < 0) {
    if (error) *error = "HTTP request failed: " + std::to_string(r);
    return r;
  }
  if (!resp.ok()) {
    if (error) {
      *error = "HTTP " + std::to_string(resp.status) + " from " +
               strip_url_query(url);
    }
    return http_status_to_errno(resp.status);
  }
  *doc_out = parse_json(resp.body);
  if (!*doc_out) {
    if (error) *error = "invalid JSON response from " + strip_url_query(url);
    return -EPROTO;
  }
  return 0;
}

}  // namespace

int discover_onedrive_drives(IHttpTransport *transport,
                             std::string_view api_base_url,
                             std::string_view access_token,
                             std::vector<DiscoveredOneDrive> *out,
                             std::string *error) {
  if (!transport || !out) return -EINVAL;
  out->clear();
  std::string base = strip_trailing_slashes(std::string(api_base_url));
  std::string url =
      base + "/me/drives?$select=id,name,driveType,webUrl,owner";

  constexpr int kMaxPages = 10;
  bool any_page_ok = false;
  std::string first_err;
  for (int page = 0; page < kMaxPages && !url.empty(); page++) {
    if (!is_same_graph_origin(base, url)) {
      if (error) *error = "refusing off-origin @odata.nextLink in /me/drives";
      return -EPROTO;
    }
    JsonNode doc;
    int st = 0;
    std::string perr;
    int r = graph_get_json(transport, url, access_token, &doc, &st, &perr);
    if (r < 0) {
      if (!any_page_ok) {
        first_err = std::move(perr);
        break;
      }
      if (error) *error = std::move(perr);
      return r;
    }
    any_page_ok = true;
    auto val = doc["value"];
    for (size_t i = 0; val && i < val.num_children(); i++) {
      DiscoveredOneDrive d;
      if (parse_discovered_drive(val[i], &d)) {
        // Deduplicate duplicate drive_id entries returned by Microsoft Graph
        // personal accounts (e.g. "Bundles_..." sharing the primary drive_id).
        bool dup = false;
        for (auto &existing : *out) {
          if (existing.drive_id == d.drive_id) {
            if (existing.name != "OneDrive" && d.name == "OneDrive") {
              existing = std::move(d);
            }
            dup = true;
            break;
          }
        }
        if (!dup) out->push_back(std::move(d));
      }
    }
    url = json_str(doc["@odata.nextLink"]);
  }

  // Probe `/me/drive` both as fallback when `/me/drives` fails and to promote
  // the user's primary drive to index 0 (ahead of internal archive/GUID drives).
  {
    JsonNode doc;
    int st = 0;
    std::string derr;
    int r = graph_get_json(
        transport, base + "/me/drive?$select=id,name,driveType,webUrl,owner",
        access_token, &doc, &st, &derr);
    if (r == 0) {
      DiscoveredOneDrive primary;
      if (parse_discovered_drive(doc, &primary)) {
        bool found = false;
        for (size_t i = 0; i < out->size(); i++) {
          if ((*out)[i].drive_id == primary.drive_id) {
            if (primary.name == "OneDrive" || (*out)[i].name.empty()) {
              (*out)[i] = primary;
            }
            if (i > 0) {
              DiscoveredOneDrive chosen = std::move((*out)[i]);
              out->erase(out->begin() + static_cast<ptrdiff_t>(i));
              out->insert(out->begin(), std::move(chosen));
            }
            found = true;
            break;
          }
        }
        if (!found) {
          out->insert(out->begin(), std::move(primary));
        }
      }
    } else if (out->empty()) {
      if (error) *error = !first_err.empty() ? first_err : derr;
      return r;
    }
  }
  if (out->empty()) {
    if (error) *error = "/me/drive response contains no drive id";
    return -EPROTO;
  }
  return 0;
}

int discover_sharepoint_sites(IHttpTransport *transport,
                              std::string_view api_base_url,
                              std::string_view access_token,
                              std::string_view search_query,
                              std::vector<DiscoveredSharePointSite> *out,
                              std::string *error) {
  if (!transport || !out) return -EINVAL;
  out->clear();
  std::string base = strip_trailing_slashes(std::string(api_base_url));
  std::string q = search_query.empty() ? "*" : std::string(search_query);
  std::string url = base + "/sites?search=" + url_encode(q) +
                    "&$select=id,name,displayName,webUrl";

  constexpr int kMaxPages = 5;
  constexpr size_t kMaxSites = 100;
  for (int page = 0; page < kMaxPages && !url.empty() && out->size() < kMaxSites;
       page++) {
    if (!is_same_graph_origin(base, url)) {
      if (error) *error = "refusing off-origin @odata.nextLink in /sites";
      return -EPROTO;
    }
    JsonNode doc;
    int st = 0;
    int r = graph_get_json(transport, url, access_token, &doc, &st, error);
    if (r < 0) return r;
    auto val = doc["value"];
    for (size_t i = 0; val && i < val.num_children() && out->size() < kMaxSites;
         i++) {
      auto n = val[i];
      std::string sid = json_str(n["id"]);
      if (sid.empty()) continue;
      DiscoveredSharePointSite s;
      s.site_id = std::move(sid);
      s.name = json_str(n["name"]);
      s.display_name = json_str(n["displayName"]);
      s.web_url = json_str(n["webUrl"]);
      out->push_back(std::move(s));
    }
    url = json_str(doc["@odata.nextLink"]);
  }
  return 0;
}

int discover_sharepoint_site_drives(IHttpTransport *transport,
                                    std::string_view api_base_url,
                                    std::string_view access_token,
                                    const DiscoveredSharePointSite &site,
                                    std::vector<DiscoveredOneDrive> *out,
                                    std::string *error) {
  if (!transport || !out || site.site_id.empty()) return -EINVAL;
  out->clear();
  std::string base = strip_trailing_slashes(std::string(api_base_url));
  std::string url = base + "/sites/" + url_encode(site.site_id) +
                    "/drives?$select=id,name,driveType,webUrl,owner";
  const std::string sname =
      !site.display_name.empty() ? site.display_name : site.name;

  constexpr int kMaxPages = 5;
  for (int page = 0; page < kMaxPages && !url.empty(); page++) {
    if (!is_same_graph_origin(base, url)) {
      if (error) {
        *error = "refusing off-origin @odata.nextLink in /sites/{id}/drives";
      }
      return -EPROTO;
    }
    JsonNode doc;
    int st = 0;
    int r = graph_get_json(transport, url, access_token, &doc, &st, error);
    if (r < 0) return r;
    auto val = doc["value"];
    for (size_t i = 0; val && i < val.num_children(); i++) {
      DiscoveredOneDrive d;
      if (parse_discovered_drive(val[i], &d)) {
        d.site_id = site.site_id;
        d.site_name = sname;
        out->push_back(std::move(d));
      }
    }
    url = json_str(doc["@odata.nextLink"]);
  }
  return 0;
}

bool parse_sharepoint_site_url(std::string_view site_url, std::string *host_out,
                               std::string *path_out) {
  std::string s = trim_ws(site_url);
  if (s.empty()) return false;
  if (s.rfind("https://", 0) == 0) {
    s.erase(0, 8);
  } else if (s.rfind("http://", 0) == 0) {
    s.erase(0, 7);
  }
  size_t q = s.find_first_of("?#");
  if (q != std::string::npos) s.resize(q);

  std::string host;
  std::string rel_path;
  size_t colon_slash = s.find(":/");
  if (colon_slash != std::string::npos) {
    host = s.substr(0, colon_slash);
    rel_path = s.substr(colon_slash + 1);  // starts with '/'
  } else {
    size_t slash = s.find('/');
    if (slash == std::string::npos) {
      host = s;
    } else {
      host = s.substr(0, slash);
      rel_path = s.substr(slash);
    }
  }
  while (!rel_path.empty() && rel_path.back() == '/') rel_path.pop_back();
  if (host.empty()) return false;
  for (unsigned char c : host) {
    if (std::isspace(c) || c == '/') return false;
  }
  if (host_out) *host_out = std::move(host);
  if (path_out) *path_out = std::move(rel_path);
  return true;
}

int resolve_sharepoint_site_by_url(IHttpTransport *transport,
                                   std::string_view api_base_url,
                                   std::string_view access_token,
                                   std::string_view site_url,
                                   DiscoveredSharePointSite *site_out,
                                   std::vector<DiscoveredOneDrive> *drives_out,
                                   std::string *error) {
  if (!transport || !site_out) return -EINVAL;
  std::string host, rel_path;
  if (!parse_sharepoint_site_url(site_url, &host, &rel_path)) {
    if (error) *error = "invalid SharePoint site URL: " + std::string(site_url);
    return -EINVAL;
  }

  std::string base = strip_trailing_slashes(std::string(api_base_url));
  std::string url = base + "/sites/" + url_encode(host);
  if (!rel_path.empty()) {
    std::string encoded_path;
    size_t pos = 0;
    while (pos < rel_path.size()) {
      if (rel_path[pos] == '/') {
        encoded_path.push_back('/');
        pos++;
        continue;
      }
      size_t next = rel_path.find('/', pos);
      std::string_view seg = (next == std::string::npos)
                                 ? std::string_view(rel_path).substr(pos)
                                 : std::string_view(rel_path).substr(pos, next - pos);
      encoded_path += url_encode(seg);
      if (next == std::string::npos) break;
      pos = next;
    }
    url += ":" + encoded_path;
  }
  url += "?$select=id,name,displayName,webUrl";

  JsonNode doc;
  int st = 0;
  int r = graph_get_json(transport, url, access_token, &doc, &st, error);
  if (r < 0) return r;

  std::string sid = json_str(doc["id"]);
  if (sid.empty()) {
    if (error) *error = "SharePoint /sites response contains no site id";
    return -EPROTO;
  }
  site_out->site_id = sid;
  site_out->name = json_str(doc["name"]);
  site_out->display_name = json_str(doc["displayName"]);
  site_out->web_url = json_str(doc["webUrl"]);

  if (drives_out) {
    drives_out->clear();
    int dr = discover_sharepoint_site_drives(transport, api_base_url,
                                             access_token, *site_out,
                                             drives_out, error);
    if (dr < 0) return dr;
  }
  return 0;
}

int discover_all_onedrive_targets(IHttpTransport *transport,
                                  std::string_view api_base_url,
                                  std::string_view access_token,
                                  bool include_sharepoint_sites,
                                  std::string_view site_search,
                                  std::vector<DiscoveredOneDrive> *out,
                                  std::string *warning) {
  if (!transport || !out) return -EINVAL;
  out->clear();
  if (warning) warning->clear();

  std::string derr;
  int r = discover_onedrive_drives(transport, api_base_url, access_token, out,
                                   &derr);
  if (r < 0 && !include_sharepoint_sites) {
    if (warning) *warning = derr;
    return r;
  }

  if (include_sharepoint_sites) {
    auto merge_drive = [&](DiscoveredOneDrive sd) {
      for (auto &existing : *out) {
        if (existing.drive_id == sd.drive_id) {
          if (existing.site_id.empty()) existing.site_id = sd.site_id;
          if (existing.site_name.empty()) existing.site_name = sd.site_name;
          return;
        }
      }
      out->push_back(std::move(sd));
    };

    std::vector<DiscoveredSharePointSite> sites;
    std::string serr;
    int sr = discover_sharepoint_sites(transport, api_base_url, access_token,
                                       site_search, &sites, &serr);
    // Fallback 1: /me/followedSites when /sites?search=* fails (403) or returns empty.
    if (sr < 0 || sites.empty()) {
      std::string base = strip_trailing_slashes(std::string(api_base_url));
      JsonNode fdoc;
      int fst = 0;
      std::string ferr;
      if (graph_get_json(transport,
                         base + "/me/followedSites?$select=id,name,displayName,webUrl",
                         access_token, &fdoc, &fst, &ferr) == 0) {
        auto vals = fdoc["value"];
        for (size_t i = 0; vals && i < vals.num_children(); i++) {
          DiscoveredSharePointSite s;
          s.site_id = json_str(vals[i]["id"]);
          if (s.site_id.empty()) continue;
          s.name = json_str(vals[i]["name"]);
          s.display_name = json_str(vals[i]["displayName"]);
          s.web_url = json_str(vals[i]["webUrl"]);
          sites.push_back(std::move(s));
        }
      }
    }
    // Fallback 2: /sites/root/drives directly for tenants that restrict search.
    {
      std::string base = strip_trailing_slashes(std::string(api_base_url));
      JsonNode rdoc;
      int rst = 0;
      std::string rerr;
      if (graph_get_json(
              transport,
              base + "/sites/root/drives?$select=id,name,driveType,webUrl,owner",
              access_token, &rdoc, &rst, &rerr) == 0) {
        auto vals = rdoc["value"];
        for (size_t i = 0; vals && i < vals.num_children(); i++) {
          DiscoveredOneDrive d;
          if (parse_discovered_drive(vals[i], &d)) {
            d.site_id = "root";
            d.site_name = "SharePoint Root";
            merge_drive(std::move(d));
          }
        }
      }
    }

    if (sr < 0 && sites.empty()) {
      // Personal Microsoft accounts (MSA) or tokens without Sites.Read.All
      // routinely reject /sites with HTTP 400/401/403; warn non-fatally.
      if (warning) {
        *warning = "SharePoint site discovery skipped (" + serr + ")";
      }
    } else if (!sites.empty()) {
      constexpr size_t kMaxSitesToExpand = 20;
      size_t limit = std::min(sites.size(), kMaxSitesToExpand);
      std::vector<bool> site_done(limit, false);
      // Batch up to 20 /sites/{id}/drives queries into a single POST /$batch
      // RTT instead of 20 serial requests; fall back per-site on any failure.
      if (limit >= 2) {
        std::string base = strip_trailing_slashes(std::string(api_base_url));
        std::string batch_body = "{\"requests\":[";
        for (size_t i = 0; i < limit; i++) {
          if (i > 0) batch_body += ',';
          batch_body += "{\"id\":\"" + std::to_string(i) +
                        "\",\"method\":\"GET\",\"url\":\"/sites/" +
                        url_encode(sites[i].site_id) +
                        "/drives?$select=id,name,driveType,webUrl,owner\"}";
        }
        batch_body += "]}";
        HttpRequest breq;
        breq.method = HttpMethod::kPost;
        breq.url = base + "/$batch";
        breq.authenticated = false;
        breq.accept_gzip = true;
        breq.add_header("Authorization", "Bearer " + std::string(access_token));
        breq.add_header("Content-Type", "application/json");
        breq.add_header("Accept", "application/json");
        breq.body = std::move(batch_body);
        HttpResponse bresp;
        if (transport->send(breq, bresp) == 0 && bresp.ok()) {
          auto bdoc = parse_json(bresp.body);
          auto resps = bdoc ? bdoc["responses"] : JsonNode();
          for (size_t k = 0; resps && k < resps.num_children(); k++) {
            std::string sid = json_str(resps[k]["id"]);
            if (sid.empty()) continue;
            char *endp = nullptr;
            unsigned long idx = std::strtoul(sid.c_str(), &endp, 10);
            if (!endp || *endp != '\0' || idx >= limit) continue;
            int st = static_cast<int>(json_int(resps[k]["status"], 0));
            if (st >= 200 && st < 300) {
              site_done[idx] = true;
              auto vals = resps[k]["body"]["value"];
              for (size_t v = 0; vals && v < vals.num_children(); v++) {
                DiscoveredOneDrive d;
                if (parse_discovered_drive(vals[v], &d)) {
                  d.site_id = sites[idx].site_id;
                  d.site_name = sites[idx].display_name.empty()
                                    ? sites[idx].name
                                    : sites[idx].display_name;
                  merge_drive(std::move(d));
                }
              }
            }
          }
        }
      }
      for (size_t i = 0; i < limit; i++) {
        if (site_done[i]) continue;
        std::vector<DiscoveredOneDrive> sdrives;
        std::string sderr;
        if (discover_sharepoint_site_drives(transport, api_base_url,
                                            access_token, sites[i], &sdrives,
                                            &sderr) < 0) {
          continue;
        }
        for (auto &sd : sdrives) {
          merge_drive(std::move(sd));
        }
      }
      if (sites.size() > kMaxSitesToExpand && warning) {
        *warning = "Showing document libraries from first " +
                   std::to_string(kMaxSitesToExpand) + " of " +
                   std::to_string(sites.size()) +
                   " SharePoint sites; pass --site_search to narrow results";
      }
    }
  }

  if (out->empty()) {
    if (warning && warning->empty()) *warning = derr;
    return r < 0 ? r : -ENOENT;
  }
  return 0;
}

std::string format_discovered_onedrives(
    const std::vector<DiscoveredOneDrive> &drives) {
  std::ostringstream oss;
  oss << "Discovered OneDrive / SharePoint drives (" << drives.size()
      << "):\n";
  for (size_t i = 0; i < drives.size(); i++) {
    const auto &d = drives[i];
    oss << "  [" << (i + 1) << "] "
        << (d.name.empty() ? "(unnamed)" : d.name) << " ("
        << (d.drive_type.empty() ? "unknown" : d.drive_type);
    if (!d.site_name.empty()) {
      oss << ", site=\"" << d.site_name << "\"";
    } else if (!d.owner_name.empty()) {
      oss << ", owner=\"" << d.owner_name << "\"";
    }
    oss << ") | drive_id=" << d.drive_id;
    if (!d.site_id.empty()) {
      oss << " | site_id=" << d.site_id;
    }
    if (!d.web_url.empty()) {
      oss << " | " << d.web_url;
    }
    oss << "\n";
  }
  return oss.str();
}

int discover_google_shared_drives(IHttpTransport *transport,
                                  std::string_view api_base_url,
                                  std::string_view access_token,
                                  bool use_domain_admin_access,
                                  std::vector<DiscoveredGoogleDrive> *out,
                                  std::string *error) {
  if (!transport || !out) return -EINVAL;
  out->clear();
  std::string base = strip_trailing_slashes(std::string(api_base_url));
  std::string page_token;
  for (int page = 0; page < 20; page++) {
    std::string url = base + "/drives?pageSize=100";
    if (use_domain_admin_access) url += "&useDomainAdminAccess=true";
    if (!page_token.empty()) url += "&pageToken=" + url_encode(page_token);
    JsonNode doc;
    int st = 0;
    int r = graph_get_json(transport, url, access_token, &doc, &st, error);
    if (r < 0) return r;
    auto drives = doc["drives"];
    for (size_t i = 0; drives && i < drives.num_children(); i++) {
      DiscoveredGoogleDrive d;
      d.drive_id = json_str(drives[i]["id"]);
      d.name = json_str(drives[i]["name"]);
      if (!d.drive_id.empty()) out->push_back(std::move(d));
    }
    page_token = json_str(doc["nextPageToken"]);
    if (page_token.empty()) break;
  }
  return 0;
}

std::string format_discovered_google_drives(
    const std::vector<DiscoveredGoogleDrive> &drives) {
  std::ostringstream oss;
  oss << "Discovered Google Shared Drives (" << drives.size() << "):\n";
  for (size_t i = 0; i < drives.size(); i++) {
    oss << "  [" << (i + 1) << "] "
        << (drives[i].name.empty() ? "(unnamed)" : drives[i].name)
        << " | team_drive_id=" << drives[i].drive_id << "\n";
  }
  return oss.str();
}

int discover_baidu_account_info(IHttpTransport *transport,
                                std::string_view api_base_url,
                                std::string_view access_token,
                                BaiduAccountInfo *out, std::string *error) {
  if (!transport || !out) return -EINVAL;
  *out = BaiduAccountInfo{};
  std::string base = strip_trailing_slashes(std::string(api_base_url));
  auto get_baidu_json = [&](const std::string &url, JsonNode *doc) -> int {
    HttpRequest req;
    req.method = HttpMethod::kGet;
    req.url = url;
    req.authenticated = false;
    req.add_header("User-Agent", "pan.baidu.com");
    HttpResponse resp;
    int r = transport->send(req, resp);
    if (r < 0) return r;
    if (!resp.ok()) return http_status_to_errno(resp.status);
    *doc = parse_json(resp.body);
    if (!*doc) return -EPROTO;
    int64_t errn = json_int((*doc)["errno"], 0);
    if (errn != 0) return -EIO;
    return 0;
  };

  JsonNode udoc;
  int r = get_baidu_json(base + "/rest/2.0/xpan/nas?method=uinfo&vip_version=v2"
                                "&access_token=" +
                             url_encode(access_token),
                         &udoc);
  if (r < 0) {
    if (error) *error = "Baidu uinfo request failed (" + std::to_string(r) + ")";
    return r;
  }
  out->uk = static_cast<uint64_t>(json_int(udoc["uk"], 0));
  out->netdisk_name = json_str(udoc["netdisk_name"], json_str(udoc["baidu_name"]));
  out->vip_type = json_int(udoc["vip_type"], 0);

  JsonNode qdoc;
  if (get_baidu_json(base + "/api/quota?checkfree=1&checkexpire=1&access_token=" +
                         url_encode(access_token),
                     &qdoc) == 0) {
    out->total_bytes = static_cast<uint64_t>(std::max<int64_t>(0, json_int(qdoc["total"], 0)));
    out->used_bytes = static_cast<uint64_t>(std::max<int64_t>(0, json_int(qdoc["used"], 0)));
  }

  JsonNode ldoc;
  out->can_list_root =
      (get_baidu_json(base + "/rest/2.0/xpan/file?method=list&dir=%2F&limit=1"
                             "&access_token=" +
                          url_encode(access_token),
                      &ldoc) == 0);
  return 0;
}

std::string format_baidu_account_info(const BaiduAccountInfo &info) {
  std::ostringstream oss;
  const char *tier = (info.vip_type >= 2) ? "SVIP (32 MiB slices)"
                     : (info.vip_type == 1) ? "VIP (16 MiB slices)"
                                            : "Free (4 MiB slices)";
  oss << "Baidu Netdisk account:\n"
      << "  uk=" << info.uk
      << " | user=" << (info.netdisk_name.empty() ? "(unknown)" : info.netdisk_name)
      << " | vip_type=" << info.vip_type << " (" << tier << ")\n"
      << "  quota: used=" << info.used_bytes << " / total=" << info.total_bytes
      << " bytes\n"
      << "  scope: "
      << (info.can_list_root ? "full pan (/)" : "app sandbox (/apps/<app_name>)")
      << "\n";
  return oss.str();
}

std::string format_rclone_token_json(const OAuthTokenResult &tok) {
  std::string expiry = format_rfc3339_utc(tok.expires_at);
  std::string json = "{\"access_token\":\"";
  json += json_escape(tok.access_token);
  json += "\",\"token_type\":\"";
  json += json_escape(tok.token_type.empty() ? "Bearer" : tok.token_type);
  if (!tok.refresh_token.empty()) {
    json += "\",\"refresh_token\":\"";
    json += json_escape(tok.refresh_token);
  }
  json += "\",\"expiry\":\"";
  json += expiry;
  json += "\"}";
  return json;
}

CloudDriveConfig build_ossfs_config_from_token(
    const ResolvedAuthorizeParams &params, const AuthorizeOptions &opts,
    const OAuthTokenResult &tok) {
  CloudDriveConfig cfg;
  cfg.provider = params.provider;
  cfg.client_id = params.client_id;
  cfg.client_secret = params.client_secret;
  cfg.refresh_token = tok.refresh_token;
  cfg.access_token = tok.access_token;
  cfg.access_token_expiry = tok.expires_at;
  cfg.token_url = params.token_url;
  cfg.scope = !tok.scope.empty() ? tok.scope : params.scope;
  cfg.api_base_url = params.api_base_url;
  cfg.upload_base_url = params.upload_base_url;
  if (!params.region.empty() && params.region != "global") {
    cfg.region = params.region;
  }
  if (!params.tenant.empty() && params.tenant != "common") {
    cfg.tenant_id = params.tenant;
  }
  cfg.drive_id = tok.drive_id;
  cfg.drive_type = tok.drive_type;
  cfg.site_id = tok.site_id;
  cfg.team_drive_id = tok.team_drive_id;
  cfg.tls_verify = opts.tls_verify;
  cfg.ca_file = opts.ca_file;
  std::string err;
  cfg.finalize(&err);
  return cfg;
}

int write_secret_file_atomic(const std::string &path, std::string_view content,
                             std::string *error) {
  static std::atomic<uint64_t> tmp_seq{0};
  // Never overwrite an existing symlink or non-regular file with secrets.
  struct stat dst_st {};
  if (::lstat(path.c_str(), &dst_st) == 0) {
    if (S_ISLNK(dst_st.st_mode)) {
      *error = "refusing to overwrite symlink at " + path;
      return -ELOOP;
    }
    if (!S_ISREG(dst_st.st_mode)) {
      *error = "refusing to overwrite non-regular file at " + path;
      return -EINVAL;
    }
  } else if (errno != ENOENT) {
    int e = errno;
    *error = "cannot stat " + path + ": " + std::string(strerror(e));
    return -e;
  }

  std::string tmp;
  int fd = -1;
  int open_errno = 0;
  for (int attempt = 0; attempt < 8; ++attempt) {
    uint64_t seq = tmp_seq.fetch_add(1, std::memory_order_relaxed) + 1;
    tmp = path + ".tmp." + std::to_string(::getpid()) + "." +
          std::to_string(seq);
    fd = ::open(tmp.c_str(),
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd >= 0) break;
    open_errno = errno;
    if (open_errno != EEXIST) break;
  }
  if (fd < 0) {
    *error = "cannot create " + tmp + ": " + std::string(strerror(open_errno));
    return -open_errno;
  }

  size_t done = 0;
  bool ok = true;
  while (done < content.size()) {
    ssize_t n = ::write(fd, content.data() + done, content.size() - done);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      ok = false;
      break;
    }
    done += static_cast<size_t>(n);
  }
  ok = ok && (::fchmod(fd, 0600) == 0);
  ok = ok && (::fsync(fd) == 0);
  int save_errno = ok ? 0 : errno;
  ::close(fd);
  if (!ok) {
    ::unlink(tmp.c_str());
    *error = "failed writing " + tmp + ": " + std::string(strerror(save_errno));
    return -save_errno;
  }
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    int e = errno;
    ::unlink(tmp.c_str());
    *error = "failed renaming " + tmp + " to " + path + ": " +
             std::string(strerror(e));
    return -e;
  }
  // Best-effort fsync parent dir so the rename is durable.
  size_t slash = path.find_last_of('/');
  std::string parent_dir =
      (slash == std::string::npos) ? "." : (slash == 0 ? "/" : path.substr(0, slash));
  int dfd = ::open(parent_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd >= 0) {
    ::fsync(dfd);
    ::close(dfd);
  }
  return 0;
}

int run_authorize_command(const AuthorizeOptions &opts_in) {
  AuthorizeOptions opts = opts_in;
  const char *env_nobrowser = ::getenv("RCLONE_AUTH_NO_OPEN_BROWSER");
  if (!opts.no_browser && env_nobrowser && is_truthy(env_nobrowser)) {
    opts.no_browser = true;
  }

  if (opts.discover_only) {
    Provider dprov = parse_authorize_provider(opts.backend);
    if (dprov == Provider::kUnknown) {
      fprintf(stderr,
              "ERROR: --discover_only requires provider onedrive, gdrive, or "
              "baidu\n");
      return -EINVAL;
    }
    if (opts.template_config_path.empty()) {
      fprintf(stderr,
              "ERROR: --discover_only requires -c/--config pointing to an "
              "existing cloud drive config JSON\n");
      return -EINVAL;
    }
    CloudDriveConfig cfg;
    std::string cerr;
    int lr = load_cloud_drive_config(opts.template_config_path, &cfg, &cerr);
    if (lr < 0) {
      fprintf(stderr, "ERROR: cannot load %s: %s\n",
              opts.template_config_path.c_str(), cerr.c_str());
      return lr;
    }
    if (cfg.provider != dprov) {
      fprintf(stderr, "ERROR: config %s provider mismatch\n",
              opts.template_config_path.c_str());
      return -EINVAL;
    }
    PhotonTransportOptions topts;
    topts.verify_peer = opts.tls_verify && cfg.tls_verify;
    topts.ca_file = !opts.ca_file.empty() ? opts.ca_file : cfg.ca_file;
    topts.user_agent = (dprov == Provider::kOneDrive)
                           ? "NONISV|AlibabaCloud|ossfs2-auth/2.0"
                           : "ossfs2-clouddrive-auth/2.0";
    PhotonHttpTransport transport(topts);

    OAuthTokenManager tokens(cfg, opts.template_config_path);
    std::string access_token;
    uint64_t tok_gen = 0;
    int tr = tokens.get_access_token(&transport, &access_token, &tok_gen);
    if (tr < 0) {
      fprintf(stderr, "ERROR: failed to obtain access token: %d\n", tr);
      return tr;
    }

    if (dprov == Provider::kGoogleDrive) {
      std::vector<DiscoveredGoogleDrive> drives;
      std::string gerr;
      int dr = discover_google_shared_drives(
          &transport, cfg.api_base_url, access_token,
          opts.use_domain_admin_access || cfg.use_domain_admin_access, &drives,
          &gerr);
      if (dr < 0) {
        fprintf(stderr, "ERROR: failed to list Google Shared Drives: %s\n",
                gerr.c_str());
        return dr;
      }
      printf("%s", format_discovered_google_drives(drives).c_str());
      if (!opts.output_path.empty() && !drives.empty()) {
        size_t chosen = 0;
        if (opts.select_drive_index > 0 &&
            static_cast<size_t>(opts.select_drive_index) <= drives.size()) {
          chosen = static_cast<size_t>(opts.select_drive_index - 1);
        }
        cfg.team_drive_id = drives[chosen].drive_id;
        std::string werr;
        int wr =
            write_secret_file_atomic(opts.output_path, cfg.to_json(), &werr);
        if (wr < 0) {
          fprintf(stderr, "ERROR: %s\n", werr.c_str());
          return wr;
        }
        fprintf(stderr,
                "Wrote ossfs2 Google Drive config (team_drive_id=%s) to %s\n",
                cfg.team_drive_id.c_str(), opts.output_path.c_str());
      }
      return 0;
    }

    if (dprov == Provider::kBaidu) {
      BaiduAccountInfo info;
      std::string berr;
      int dr = discover_baidu_account_info(&transport, cfg.api_base_url,
                                           access_token, &info, &berr);
      if (dr < 0) {
        fprintf(stderr, "ERROR: failed to inspect Baidu account: %s\n",
                berr.c_str());
        return dr;
      }
      printf("%s", format_baidu_account_info(info).c_str());
      return 0;
    }

    bool include_sites = !opts.disable_site_permission;
    std::vector<DiscoveredOneDrive> drives;
    std::string warn;
    int dr = 0;
    if (!opts.site_url.empty()) {
      DiscoveredSharePointSite site;
      std::string serr;
      dr = resolve_sharepoint_site_by_url(&transport, cfg.api_base_url,
                                          access_token, opts.site_url, &site,
                                          &drives, &serr);
      if (dr < 0) {
        fprintf(stderr, "ERROR: failed to resolve SharePoint site %s: %s\n",
                opts.site_url.c_str(), serr.c_str());
        return dr;
      }
    } else {
      dr = discover_all_onedrive_targets(&transport, cfg.api_base_url,
                                         access_token, include_sites,
                                         opts.site_search, &drives, &warn);
    }
    if (!warn.empty()) {
      fprintf(stderr, "NOTE: %s\n", warn.c_str());
    }
    if (dr < 0) {
      fprintf(stderr, "ERROR: failed to discover OneDrive drives: %d\n", dr);
      return dr;
    }
    std::string table = format_discovered_onedrives(drives);
    printf("%s", table.c_str());
    if (!opts.output_path.empty() && !drives.empty()) {
      size_t chosen = 0;
      if (opts.select_drive_index > 0 &&
          static_cast<size_t>(opts.select_drive_index) <= drives.size()) {
        chosen = static_cast<size_t>(opts.select_drive_index - 1);
      } else if (drives.size() > 1 && ::isatty(STDIN_FILENO) == 1) {
        fprintf(stderr, "Select drive [1-%zu, default 1]: ", drives.size());
        fflush(stderr);
        char buf[64];
        if (::fgets(buf, sizeof(buf), stdin)) {
          int idx = ::atoi(buf);
          if (idx >= 1 && static_cast<size_t>(idx) <= drives.size()) {
            chosen = static_cast<size_t>(idx - 1);
          }
        }
      }
      cfg.drive_id = drives[chosen].drive_id;
      cfg.drive_type = drives[chosen].drive_type;
      cfg.site_id = drives[chosen].site_id;
      std::string werr;
      int wr = write_secret_file_atomic(opts.output_path, cfg.to_json(), &werr);
      if (wr < 0) {
        fprintf(stderr, "ERROR: %s\n", werr.c_str());
        return wr;
      }
      fprintf(stderr,
              "Wrote ossfs2 OneDrive config (drive_id=%s%s%s) to %s\n",
              cfg.drive_id.c_str(),
              cfg.site_id.empty() ? "" : ", site_id=",
              cfg.site_id.c_str(), opts.output_path.c_str());
    }
    return 0;
  }

  ResolvedAuthorizeParams params;
  std::string error;
  int r = resolve_authorize_params(opts, &params, &error);
  if (r < 0) {
    fprintf(stderr, "ERROR: %s\n", error.c_str());
    return r;
  }

  if (params.provider == Provider::kOneDrive &&
      params.scope.find("offline_access") == std::string::npos) {
    fprintf(stderr,
            "WARNING: OneDrive scope \"%s\" does not include offline_access; "
            "the server may not issue a refresh_token.\n",
            params.scope.c_str());
  }

  PhotonTransportOptions topts;
  topts.verify_peer = opts.tls_verify;
  topts.ca_file = opts.ca_file;
  topts.user_agent = (params.provider == Provider::kOneDrive)
                         ? "NONISV|AlibabaCloud|ossfs2/2.0"
                         : "ossfs2-clouddrive-auth/1.0";
  PhotonHttpTransport transport(topts);

  OAuthTokenResult tok;
  if (opts.flow == AuthorizeFlow::kDeviceCode) {
    bool gdrive_device_allowed = false;
    if (params.provider == Provider::kGoogleDrive) {
      // Google TV/limited-input device flow supports drive.file & drive.appdata.
      auto toks = split_scope_tokens(params.scope);
      gdrive_device_allowed = !toks.empty();
      for (const auto &t : toks) {
        if (t != "https://www.googleapis.com/auth/drive.file" &&
            t != "https://www.googleapis.com/auth/drive.appdata") {
          gdrive_device_allowed = false;
          break;
        }
      }
    }
    if (params.provider != Provider::kOneDrive &&
        params.provider != Provider::kBaidu && !gdrive_device_allowed) {
      fprintf(stderr,
              "ERROR: --device_code is only supported for OneDrive, Baidu "
              "Netdisk, or Google Drive with --scope drive.file / drive.appdata\n");
      return -ENOTSUP;
    }
    r = run_device_code_flow(
        &transport, params, opts.timeout_sec,
        [](std::string_view user_code, std::string_view uri,
           std::string_view msg) {
          if (!msg.empty()) {
            fprintf(stderr, "%.*s\n", static_cast<int>(msg.size()), msg.data());
          } else {
            fprintf(stderr,
                    "To sign in, open %.*s and enter code: %.*s\n",
                    static_cast<int>(uri.size()), uri.data(),
                    static_cast<int>(user_code.size()), user_code.data());
          }
          fflush(stderr);
        },
        &tok, &error);
    if (r < 0) {
      fprintf(stderr, "ERROR: %s\n", error.c_str());
      return r;
    }
  } else {
    std::string state = random_base64url(18);
    std::string code_verifier = random_base64url(32);
    if (state.empty() || code_verifier.empty()) {
      fprintf(stderr, "ERROR: failed to generate random OAuth PKCE secrets\n");
      return -EIO;
    }
    std::string code_challenge = pkce_s256_challenge(code_verifier);
    std::string code;

    if (!opts.manual_code.empty()) {
      r = parse_oauth_callback_input(opts.manual_code, "", &code, &error);
      if (r < 0) {
        fprintf(stderr, "ERROR: %s\n", error.c_str());
        return r;
      }
    } else if (opts.flow == AuthorizeFlow::kManual) {
      std::string auth_url =
          build_authorize_url(params, state, code_challenge);
      fprintf(stderr,
              "If your browser doesn't open automatically go to the following "
              "link:\n%s\n",
              auth_url.c_str());
      try_open_browser(auth_url, opts.no_browser);
      fprintf(stderr, "Paste the redirected URL (or authorization code): ");
      fflush(stderr);

      char buf[8192];
      if (!::fgets(buf, sizeof(buf), stdin)) {
        fprintf(stderr, "ERROR: failed to read code from stdin\n");
        return -EINVAL;
      }
      std::string pasted = trim_ws(buf);
      bool looks_like_url = (pasted.find('?') != std::string::npos ||
                             pasted.find("://") != std::string::npos ||
                             pasted.find("code=") != std::string::npos ||
                             pasted.find("error=") != std::string::npos);
      r = parse_oauth_callback_input(pasted, looks_like_url ? state : "", &code,
                                     &error);
      if (r < 0) {
        fprintf(stderr, "ERROR: %s\n", error.c_str());
        return r;
      }
    } else {
      LoopbackAuthServer server(state);
      uint16_t bound_port = params.listen_port;
      r = server.start(params.listen_port, &bound_port, &error);
      if (r < 0) {
        fprintf(stderr, "ERROR: %s\n", error.c_str());
        return r;
      }
      if (opts.redirect_uri.empty() && bound_port != params.listen_port) {
        const char *host =
            (params.provider == Provider::kOneDrive) ? "localhost" : "127.0.0.1";
        params.redirect_uri =
            std::string("http://") + host + ":" + std::to_string(bound_port) +
            "/";
      }

      std::string auth_url =
          build_authorize_url(params, state, code_challenge);
      fprintf(stderr,
              "If your browser doesn't open automatically go to the following "
              "link:\n%s\n",
              auth_url.c_str());
      fprintf(stderr,
              "Log in and authorize ossfs2 for access.\n"
              "Waiting for code on %s ...\n",
              params.redirect_uri.c_str());
      bool can_read_stdin = ::isatty(STDIN_FILENO) == 1;
      if (can_read_stdin) {
        fprintf(stderr,
                "(Or paste the redirected URL / code here and press Enter)\n");
      }
      fflush(stderr);
      try_open_browser(auth_url, opts.no_browser);

      time_t deadline =
          time(nullptr) + static_cast<time_t>(opts.timeout_sec ? opts.timeout_sec
                                                               : 300);
      bool got_code = false;
      while (!got_code) {
        if (server.is_done()) {
          int srv_rc = 0;
          std::string srv_code, srv_err;
          server.take_result(&srv_rc, &srv_code, &srv_err);
          if (srv_rc < 0) {
            fprintf(stderr, "ERROR: %s\n", srv_err.c_str());
            return srv_rc;
          }
          code = std::move(srv_code);
          got_code = true;
          break;
        }
        if (can_read_stdin) {
          struct pollfd pfd = {STDIN_FILENO, POLLIN, 0};
          if (::poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN)) {
            char buf[8192];
            if (::fgets(buf, sizeof(buf), stdin)) {
              std::string line = trim_ws(buf);
              if (!line.empty()) {
                std::string perr;
                bool looks_like_url = (line.find('?') != std::string::npos ||
                                       line.find("://") != std::string::npos ||
                                       line.find("code=") != std::string::npos ||
                                       line.find("error=") != std::string::npos);
                if (parse_oauth_callback_input(line, looks_like_url ? state : "",
                                               &code, &perr) == 0) {
                  got_code = true;
                  break;
                }
                fprintf(stderr, "Ignoring invalid paste (%s), still waiting...\n",
                        perr.c_str());
              }
            }
          }
        }
        if (time(nullptr) >= deadline) {
          fprintf(stderr, "ERROR: timed out waiting for OAuth callback\n");
          return -ETIMEDOUT;
        }
        sleep_us(50 * 1000);
      }
    }

    r = exchange_authorization_code(&transport, params, code, code_verifier,
                                    &tok, &error);
    if (r < 0) {
      fprintf(stderr, "ERROR: %s\n", error.c_str());
      return r;
    }
  }

  if (tok.refresh_token.empty() && !opts.allow_no_refresh_token) {
    fprintf(stderr,
            "ERROR: OAuth token response did not include a refresh_token "
            "(ensure offline_access / access_type=offline&prompt=consent)\n");
    return -EPROTO;
  }

  if (params.provider == Provider::kOneDrive &&
      (!opts.site_url.empty() || opts.list_drives || opts.fetch_drive_id)) {
    if (!opts.site_url.empty() || opts.list_drives) {
      std::vector<DiscoveredOneDrive> drives;
      std::string warn;
      int dr = 0;
      if (!opts.site_url.empty()) {
        DiscoveredSharePointSite site;
        dr = resolve_sharepoint_site_by_url(&transport, params.api_base_url,
                                            tok.access_token, opts.site_url,
                                            &site, &drives, &warn);
        if (dr == 0 && drives.empty()) {
          tok.site_id = site.site_id;
        }
      } else {
        bool include_sites =
            params.scope.find("Sites.Read") != std::string::npos ||
            params.scope.find("Sites.ReadWrite") != std::string::npos;
        dr = discover_all_onedrive_targets(&transport, params.api_base_url,
                                           tok.access_token, include_sites,
                                           opts.site_search, &drives, &warn);
      }
      if (!warn.empty()) {
        fprintf(stderr, "NOTE: %s\n", warn.c_str());
      }
      if (dr < 0 || drives.empty()) {
        fprintf(stderr,
                "WARNING: could not enumerate OneDrive/SharePoint drives\n");
      } else {
        std::string table = format_discovered_onedrives(drives);
        fprintf(stderr, "%s", table.c_str());
        size_t chosen = 0;
        if (opts.select_drive_index > 0 &&
            static_cast<size_t>(opts.select_drive_index) <= drives.size()) {
          chosen = static_cast<size_t>(opts.select_drive_index - 1);
        } else if (drives.size() > 1 && ::isatty(STDIN_FILENO) == 1) {
          fprintf(stderr, "Select drive [1-%zu, default 1]: ", drives.size());
          fflush(stderr);
          char buf[64];
          if (::fgets(buf, sizeof(buf), stdin)) {
            int idx = ::atoi(buf);
            if (idx >= 1 && static_cast<size_t>(idx) <= drives.size()) {
              chosen = static_cast<size_t>(idx - 1);
            }
          }
        }
        tok.drive_id = drives[chosen].drive_id;
        tok.drive_type = drives[chosen].drive_type;
        tok.site_id = drives[chosen].site_id;
      }
    } else {
      std::string derr;
      if (fetch_onedrive_drive_info(&transport, params.api_base_url,
                                    tok.access_token, &tok.drive_id,
                                    &tok.drive_type, &derr) < 0) {
        fprintf(stderr, "WARNING: could not fetch OneDrive drive_id: %s\n",
                derr.c_str());
      }
    }
  }

  if (params.provider == Provider::kGoogleDrive && opts.list_drives) {
    std::vector<DiscoveredGoogleDrive> drives;
    std::string gerr;
    int dr = discover_google_shared_drives(&transport, params.api_base_url,
                                           tok.access_token,
                                           opts.use_domain_admin_access,
                                           &drives, &gerr);
    if (dr < 0) {
      fprintf(stderr, "WARNING: could not list Google Shared Drives: %s\n",
              gerr.c_str());
    } else if (!drives.empty()) {
      fprintf(stderr, "%s", format_discovered_google_drives(drives).c_str());
      size_t chosen = 0;
      if (opts.select_drive_index > 0 &&
          static_cast<size_t>(opts.select_drive_index) <= drives.size()) {
        chosen = static_cast<size_t>(opts.select_drive_index - 1);
        tok.team_drive_id = drives[chosen].drive_id;
      }
    }
  }

  CloudDriveConfig cfg = build_ossfs_config_from_token(params, opts, tok);
  std::string cfg_json = cfg.to_json();
  std::string rclone_json = format_rclone_token_json(tok);

  if (!opts.output_path.empty()) {
    std::string werr;
    r = write_secret_file_atomic(opts.output_path, cfg_json, &werr);
    if (r < 0) {
      fprintf(stderr, "ERROR: %s\n", werr.c_str());
      return r;
    }
    fprintf(stderr, "Wrote ossfs2 cloud drive config (mode 0600) to %s\n",
            opts.output_path.c_str());
  }

  if (opts.format == AuthorizeOutputFormat::kOssfs2) {
    printf("%s", cfg_json.c_str());
  } else if (opts.format == AuthorizeOutputFormat::kRclone) {
    printf("Paste the following into your remote machine --->\n%s\n<---End paste\n",
           rclone_json.c_str());
  } else {
    printf("Paste the following into your remote machine --->\n%s\n<---End paste\n",
           rclone_json.c_str());
    if (opts.output_path.empty()) {
      printf("\n# Ready-to-use ossfs2 --cloud_drive_config JSON:\n%s",
             cfg_json.c_str());
    }
  }
  return 0;
}

}  // namespace clouddrive
}  // namespace OssFileSystem

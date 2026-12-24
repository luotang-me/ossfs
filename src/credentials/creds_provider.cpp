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

#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <photon/ecosystem/simple_dom.h>
#include <photon/thread/thread.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <random>

#include "common/logger.h"
#include "common/utils.h"
#include "oss/clouddrive/cd_http.h"
#include "process_creds.h"
#include "ram_role_creds.h"

namespace OssFileSystem {

int CredentialsParser::from_json(const std::string &body, Result &out) {
  if (body.empty()) return -EINVAL;
  // parse_copy() copies via strndup(), which stops at an embedded NUL yet
  // still passes the original length to the parser, causing a heap
  // out-of-bounds read (CWE-125). Reject such bodies before parsing.
  if (body.find('\0') != std::string::npos) return -EINVAL;
  auto root = photon::SimpleDOM::parse_copy(body.c_str(), body.size(),
                                            photon::SimpleDOM::DOC_JSON);
  if (!root[kAccessKeyId] || !root[kAccessKeySecret]) {
    return -EINVAL;
  }

  out.clear();
  out.emplace(kAccessKeyId, root[kAccessKeyId].to_string_view());
  out.emplace(kAccessKeySecret, root[kAccessKeySecret].to_string_view());
  out.emplace(kSecurityToken, root[kSecurityToken].to_string_view());
  out.emplace(kExpiration, root[kExpiration].to_string_view());
  return 0;
}

time_t CredentialsParser::expiration_to_time(std::string_view expiration) {
  return parse_iso8601_time(expiration);
}

int CredentialsParser::read_file_safe(const std::string &path,
                                      std::string *body_out,
                                      std::string *err_out, size_t max_bytes) {
  if (path.empty() || !body_out) {
    if (err_out) *err_out = "invalid credentials path";
    return -EINVAL;
  }
  body_out->clear();
  int fd = ::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    int e = -errno;
    if (err_out) {
      *err_out = "open(" + path + ") failed: " + std::string(strerror(-e));
    }
    return e;
  }
  struct stat st {};
  if (::fstat(fd, &st) != 0) {
    int e = -errno;
    ::close(fd);
    if (err_out) *err_out = "fstat failed";
    return e;
  }
  if (!S_ISREG(st.st_mode)) {
    ::close(fd);
    if (err_out) {
      *err_out = "credentials path is not a regular file (rejected FIFO/device/dir): " +
                 path;
    }
    return -EINVAL;
  }
  if (static_cast<uint64_t>(st.st_size) > max_bytes) {
    ::close(fd);
    if (err_out) *err_out = "credentials file exceeds size limit";
    return -EFBIG;
  }
  std::string buf;
  buf.reserve(static_cast<size_t>(st.st_size) + 1);
  char chunk[4096];
  while (buf.size() <= max_bytes) {
    ssize_t n = ::read(fd, chunk, sizeof(chunk));
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) {
      int e = -errno;
      ::close(fd);
      if (err_out) *err_out = "read failed";
      return e;
    }
    if (n == 0) break;
    if (buf.size() + static_cast<size_t>(n) > max_bytes) {
      ::close(fd);
      if (err_out) *err_out = "credentials file grew past size limit";
      return -EFBIG;
    }
    buf.append(chunk, static_cast<size_t>(n));
  }
  ::close(fd);
  *body_out = std::move(buf);
  return 0;
}

namespace {

int64_t monotonic_now_usec() {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

bool creds_differ(const ObjCredentials &a, const ObjCredentials &b) {
  if (a.accessKeyId.empty() || b.accessKeyId.empty()) return true;
  return a.accessKeyId != b.accessKeyId ||
         a.accessKeySecret != b.accessKeySecret ||
         a.securityToken != b.securityToken;
}

}  // namespace

int64_t FixedIntervalRetryStrategy::next_failure_interval_usec() {
  LOG_WARN("credential refresh failed, next attempt in ` us",
           kRetryIntervalInUsec);
  return kRetryIntervalInUsec;
}

int64_t BackoffRetryStrategy::failure_backoff_usec(uint32_t n) {
  if (n == 0) n = 1;
  int64_t backoff = kRetryIntervalInUsec;
  for (uint32_t i = 1; i < n; ++i) {
    backoff = std::min(backoff * 2, kMaxBackoffInUsec);
    if (backoff == kMaxBackoffInUsec) break;
  }
  return backoff;
}

void BackoffRetryStrategy::set_retry_after(uint64_t seconds) {
  if (seconds == 0) return;
  int64_t capped = std::min<int64_t>(seconds, kMaxRetryAfterInUsec / 1000000);
  retry_after_deadline_us_ = monotonic_now_usec() + capped * 1000000;
  LOG_WARN("credential refresh deferred for ` second(s) per Retry-After",
           capped);
}

void BackoffRetryStrategy::on_success() {
  consecutive_failures_ = 0;
  retry_after_deadline_us_ = 0;
}

int64_t BackoffRetryStrategy::next_failure_interval_usec() {
  consecutive_failures_++;
  int64_t backoff = failure_backoff_usec(consecutive_failures_);

  // Jitter spreads mounts that fail in phase (e.g. batch-started sandboxes):
  // pick uniformly from [backoff/2, backoff].
  // P29 (NEW-P0-8): Avoid raw std::random_device (throws on EMFILE).
  thread_local std::mt19937_64 rng{safe_random_seed()};
  std::uniform_int_distribution<int64_t> dist(backoff / 2, backoff);
  int64_t interval = dist(rng);

  int64_t retry_after_wait = retry_after_deadline_us_ - monotonic_now_usec();
  if (retry_after_wait > interval) {
    interval = std::min(retry_after_wait, kMaxRetryAfterInUsec);
  }

  LOG_WARN(
      "credential refresh failed ` consecutive time(s), next attempt in ` us",
      consecutive_failures_, interval);
  return interval;
}

std::unique_ptr<RefreshRetryStrategy> make_refresh_retry_strategy(
    bool backoff_enabled) {
  if (backoff_enabled) {
    return std::make_unique<BackoffRetryStrategy>();
  }
  return std::make_unique<FixedIntervalRetryStrategy>();
}

void CredentialsProvider::set_retry_after(uint64_t seconds) {
  retry_strategy_->set_retry_after(seconds);
}

bool CredentialsProvider::fetch_creds_with_retry(ObjCredentials &out_creds,
                                                 time_t &out_expiration) {
  for (int i = 0; i < 3; i++) {
    auto t0 = std::chrono::steady_clock::now();
    int r = get_credentials(out_creds, out_expiration);
    auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
                       std::chrono::steady_clock::now() - t0)
                       .count();
    LOG_INFO("get_credentials attempt ` completed in ` us, r: `", i + 1,
             elapsed, r);
    if (r == 0) return true;
    photon::thread_usleep(100000);
  }
  return false;
}

CredentialsProvider::CredentialsInfo CredentialsProvider::refresh_credentials(
    CredentialsValidator validator, bool force) {
  if (refresh_interval_sec_ > 0) {
    return refresh_with_fixed_interval(validator, force);
  }

  // Expiration-based refresh mode.
  const auto poll_interval = std::chrono::microseconds(15ULL * 1000 * 1000);
  const time_t now_sec = time(nullptr);
  const time_t lifetime_sec =
      (current_expiration_ > 0 && current_issued_time_ > 0 &&
       current_expiration_ > current_issued_time_)
          ? (current_expiration_ - current_issued_time_)
          : 3600;
  const time_t expire_margin_in_sec =
      compute_proportional_refresh_margin_sec(lifetime_sec);

  if (!force && current_expiration_ >= now_sec + expire_margin_in_sec) {
    return {nullptr, poll_interval.count()};
  }

  ObjCredentials new_creds;
  time_t new_expiration = 0;
  if (!fetch_creds_with_retry(new_creds, new_expiration)) {
    if (log_dedup_.should_log_failure("fetch_failed")) {
      LOG_WARN("credentials refresh failed to fetch credentials");
    }
    return {nullptr, retry_strategy_->next_failure_interval_usec()};
  }

  const bool changed = creds_differ(current_creds_, new_creds);

  if ((force || changed || current_expiration_ != new_expiration) &&
      !validator(new_creds)) {
    if (log_dedup_.should_log_failure("validation_failed")) {
      LOG_WARN("credentials refresh failed validation");
    }
    current_expiration_ = 0;
    return {nullptr, retry_strategy_->next_failure_interval_usec()};
  }

  uint64_t suppressed = 0;
  if (log_dedup_.should_log_recovery(&suppressed)) {
    LOG_INFO("credentials refresh recovered (suppressed ` duplicate failure logs)",
             suppressed);
  }
  current_creds_ = new_creds;
  current_expiration_ = new_expiration;
  current_issued_time_ = time(nullptr);
  retry_strategy_->on_success();
  if (changed) generation_++;

  // A credential that never expires schedules no auto refresh.
  const int64_t next_us = new_expiration == -1 ? -1 : poll_interval.count();
  return {std::make_shared<ObjCredentials>(current_creds_),
          next_us,
          {new_expiration, generation_}};
}

CredentialsProvider::CredentialsInfo
CredentialsProvider::refresh_with_fixed_interval(CredentialsValidator validator,
                                                 bool force) {
  time_t now = time(nullptr);

  time_t next_refresh_time = last_refresh_time_ + refresh_interval_sec_;
  if (!force && last_refresh_time_ > 0 && now < next_refresh_time) {
    int64_t wait_sec = next_refresh_time - now;
    return {nullptr, std::chrono::seconds(wait_sec).count() * 1000000};
  }

  ObjCredentials new_creds;
  time_t new_expiration = 0;
  if (!fetch_creds_with_retry(new_creds, new_expiration)) {
    return {nullptr, retry_strategy_->next_failure_interval_usec()};
  }

  const bool changed = creds_differ(current_creds_, new_creds);

  if ((force || changed) && !validator(new_creds)) {
    last_refresh_time_ = 0;
    return {nullptr, retry_strategy_->next_failure_interval_usec()};
  }

  current_creds_ = new_creds;
  last_refresh_time_ = time(nullptr);
  retry_strategy_->on_success();
  if (changed) generation_++;

  return {std::make_shared<ObjCredentials>(current_creds_),
          std::chrono::seconds(refresh_interval_sec_).count() * 1000000,
          {new_expiration, generation_}};
}

int CredentialsProvider::force_refresh(uint64_t observed_gen,
                                       CredentialsValidator validator,
                                       CredentialsInfo *info) {
  if (generation_ > observed_gen) {
    return 0;
  }
  if (monotonic_now_usec() < force_refresh_not_before_us_) {
    LOG_WARN("skip forced credential refresh, cooling down, gen `",
             observed_gen);
    return -1;
  }

  *info = refresh_credentials(validator, true);
  // Set on failure too, so an unreachable STS is not hammered per request.
  force_refresh_not_before_us_ =
      monotonic_now_usec() + kForceRefreshCooldownUSec;

  if (info->creds == nullptr) {
    LOG_ERROR("forced credential refresh got no credentials, gen `",
              observed_gen);
    return -1;
  }

  LOG_INFO("forced credential refresh done, gen ` -> `", observed_gen,
           info->meta.generation);
  return 0;
}

CredentialsProvider *new_ram_role_creds_provider(std::string_view ram_role,
                                                 bool backoff_enabled) {
  return new RamRoleCredentialsProvider(ram_role, backoff_enabled);
}

CredentialsProvider *new_process_creds_provider(std::string_view process_cmd,
                                                uint64_t refresh_interval_sec,
                                                bool backoff_enabled) {
  return new ProcessCredentialsProvider(process_cmd, refresh_interval_sec,
                                        backoff_enabled);
}

OidcIrsaCredentialsProvider::OidcIrsaCredentialsProvider(OidcIrsaConfig cfg,
                                                         bool backoff_enabled)
    : CredentialsProvider(backoff_enabled), cfg_(std::move(cfg)) {}

OidcIrsaCredentialsProvider::~OidcIrsaCredentialsProvider() = default;

OidcIrsaConfig OidcIrsaCredentialsProvider::from_environment() {
  OidcIrsaConfig cfg;
  auto env_str = [](const char *k) -> std::string {
    const char *v = std::getenv(k);
    return (v && v[0] != '\0') ? std::string(v) : std::string();
  };
  cfg.token_file = env_str("AWS_WEB_IDENTITY_TOKEN_FILE");
  if (cfg.token_file.empty()) {
    cfg.token_file = env_str("ALIBABA_CLOUD_OIDC_TOKEN_FILE");
  }
  cfg.role_arn = env_str("AWS_ROLE_ARN");
  if (cfg.role_arn.empty()) {
    cfg.role_arn = env_str("ALIBABA_CLOUD_ROLE_ARN");
  }
  cfg.oidc_provider_arn = env_str("ALIBABA_CLOUD_OIDC_PROVIDER_ARN");
  std::string sess = env_str("AWS_ROLE_SESSION_NAME");
  if (sess.empty()) sess = env_str("ALIBABA_CLOUD_ROLE_SESSION_NAME");
  if (!sess.empty()) cfg.role_session_name = std::move(sess);
  cfg.sts_endpoint = env_str("AWS_STS_ENDPOINT");
  if (cfg.sts_endpoint.empty()) {
    cfg.sts_endpoint = env_str("ALIBABA_CLOUD_STS_ENDPOINT");
  }
  if (cfg.sts_endpoint.empty() && !cfg.oidc_provider_arn.empty()) {
    cfg.sts_endpoint = "https://sts.aliyuncs.com/";
  }
  return cfg;
}

int OidcIrsaCredentialsProvider::parse_sts_response(const std::string &body,
                                                    ObjCredentials *out_creds,
                                                    time_t *out_expiration) {
  if (!out_creds || !out_expiration || body.empty()) return -EINVAL;
  if (body.find('\0') != std::string::npos) return -EINVAL;

  auto parse_exp_sv = [](std::string_view exp) -> time_t {
    if (exp.empty()) return -1;
    // P37-14: Support numeric epoch seconds/milliseconds (AWS JSON STS) as well
    // as RFC3339 / ISO-8601 strings!
    bool all_digits = true;
    for (char c : exp) {
      if (c < '0' || c > '9') {
        all_digits = false;
        break;
      }
    }
    if (all_digits) {
      uint64_t v = 0;
      for (char c : exp) {
        if (v > (UINT64_MAX - 9ULL) / 10ULL) return -1;
        v = v * 10ULL + static_cast<uint64_t>(c - '0');
      }
      // Convert millisecond epochs (>= year 5138 in sec) to seconds.
      if (v > 100000000000ULL) v /= 1000ULL;
      return static_cast<time_t>(v);
    }
    return CredentialsParser::expiration_to_time(exp);
  };

  // Support standard JSON (Alibaba STS, AWS nested AssumeRoleWithWebIdentityResponse,
  // or custom JSON STS) AND XML (AWS AssumeRoleWithWebIdentityResponse).
  auto trimmed = body;
  size_t first_non_ws = trimmed.find_first_not_of(" \t\r\n");
  if (first_non_ws == std::string::npos) return -EINVAL;

  if (trimmed[first_non_ws] == '{') {
    auto root = photon::SimpleDOM::parse_copy(body.c_str(), body.size(),
                                              photon::SimpleDOM::DOC_JSON);
    auto node = root;
    if (root["AssumeRoleWithWebIdentityResponse"] &&
        root["AssumeRoleWithWebIdentityResponse"]
            ["AssumeRoleWithWebIdentityResult"] &&
        root["AssumeRoleWithWebIdentityResponse"]
            ["AssumeRoleWithWebIdentityResult"]["Credentials"]) {
      node = root["AssumeRoleWithWebIdentityResponse"]
                 ["AssumeRoleWithWebIdentityResult"]["Credentials"];
    } else if (root["AssumeRoleWithOIDCResponse"] &&
               root["AssumeRoleWithOIDCResponse"]["Credentials"]) {
      node = root["AssumeRoleWithOIDCResponse"]["Credentials"];
    } else if (root["Credentials"]) {
      node = root["Credentials"];
    }
    auto ak = node["AccessKeyId"] ? node["AccessKeyId"].to_string_view()
                                  : std::string_view{};
    auto sk = node["AccessKeySecret"]
                  ? node["AccessKeySecret"].to_string_view()
                  : (node["SecretAccessKey"]
                         ? node["SecretAccessKey"].to_string_view()
                         : std::string_view{});
    auto tok = node["SecurityToken"]
                   ? node["SecurityToken"].to_string_view()
                   : (node["SessionToken"]
                          ? node["SessionToken"].to_string_view()
                          : std::string_view{});
    auto exp = node["Expiration"] ? node["Expiration"].to_string_view()
                                  : std::string_view{};
    if (ak.empty() || sk.empty()) return -EINVAL;
    out_creds->accessKeyId.assign(ak.data(), ak.size());
    out_creds->accessKeySecret.assign(sk.data(), sk.size());
    out_creds->securityToken.assign(tok.data(), tok.size());
    *out_expiration = parse_exp_sv(exp);
    return 0;
  }

  auto extract_xml_tag = [&](std::string_view tag) -> std::string {
    std::string open = "<" + std::string(tag) + ">";
    std::string close = "</" + std::string(tag) + ">";
    size_t p = body.find(open);
    if (p == std::string::npos) return {};
    p += open.size();
    size_t e = body.find(close, p);
    if (e == std::string::npos) return {};
    return body.substr(p, e - p);
  };
  std::string ak = extract_xml_tag("AccessKeyId");
  std::string sk = extract_xml_tag("SecretAccessKey");
  if (sk.empty()) sk = extract_xml_tag("AccessKeySecret");
  std::string tok = extract_xml_tag("SessionToken");
  if (tok.empty()) tok = extract_xml_tag("SecurityToken");
  std::string exp = extract_xml_tag("Expiration");
  if (ak.empty() || sk.empty()) return -EINVAL;
  out_creds->accessKeyId = std::move(ak);
  out_creds->accessKeySecret = std::move(sk);
  out_creds->securityToken = std::move(tok);
  *out_expiration = parse_exp_sv(exp);
  return 0;
}

int OidcIrsaCredentialsProvider::get_credentials(ObjCredentials &out_creds,
                                                 time_t &expiration) {
  if (cfg_.token_file.empty()) {
    LOG_WARN("OIDC/IRSA credentials provider missing token_file");
    return -EINVAL;
  }
  std::string jwt;
  DEFER({
    if (!jwt.empty()) {
      OPENSSL_cleanse(jwt.data(), jwt.size());
      jwt.clear();
    }
  });
  std::string read_err;
  int rr = CredentialsParser::read_file_safe(cfg_.token_file, &jwt, &read_err,
                                             256ULL * 1024);
  if (rr < 0) {
    LOG_WARN("OIDC/IRSA failed reading token_file `: ` (err=`)",
             log_escaped(cfg_.token_file), log_escaped(read_err), rr);
    return rr;
  }
  while (!jwt.empty() && (jwt.back() == '\n' || jwt.back() == '\r' ||
                          jwt.back() == ' ' || jwt.back() == '\t')) {
    jwt.pop_back();
  }
  if (jwt.empty()) return -EINVAL;

  if (!cfg_.sts_exchange_fn) {
    // Allow direct JSON/XML credential projection when token_file itself
    // carries projected STS output (common in local/sidecar token injectors).
    if (!jwt.empty() && (jwt.front() == '{' || jwt.front() == '<')) {
      return parse_sts_response(jwt, &out_creds, &expiration);
    }
    // P35-11 + P37-14: Built-in HTTP POST STS exchange supporting BOTH:
    //   - Alibaba Cloud RRSA (Action=AssumeRoleWithOIDC, Version=2015-04-01)
    //   - AWS EKS IRSA (Action=AssumeRoleWithWebIdentity, Version=2011-06-15)
    // with a persistent reusable HTTP transport and 5xx/429 retry.
    if (cfg_.role_arn.empty()) {
      return -ENOTSUP;
    }
    auto url_enc = [](std::string_view s) -> std::string {
      static const char kHex[] = "0123456789ABCDEF";
      std::string out;
      out.reserve(s.size() * 3 / 2 + 8);
      for (unsigned char c : s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
            c == '~') {
          out.push_back(static_cast<char>(c));
        } else {
          out.push_back('%');
          out.push_back(kHex[(c >> 4) & 0xF]);
          out.push_back(kHex[c & 0xF]);
        }
      }
      return out;
    };
    const bool is_alibaba_rrsa =
        !cfg_.oidc_provider_arn.empty() ||
        cfg_.sts_endpoint.find("aliyuncs.com") != std::string::npos;
    const std::string endpoint =
        cfg_.sts_endpoint.empty()
            ? (is_alibaba_rrsa ? "https://sts.aliyuncs.com/"
                               : "https://sts.amazonaws.com/")
            : cfg_.sts_endpoint;
    const std::string session_name =
        cfg_.role_session_name.empty() ? "ossfs2-oidc" : cfg_.role_session_name;
    std::string form;
    DEFER({
      if (!form.empty()) {
        OPENSSL_cleanse(form.data(), form.size());
        form.clear();
      }
    });
    if (is_alibaba_rrsa) {
      form = "Action=AssumeRoleWithOIDC&Version=2015-04-01&Format=JSON";
      form += "&RoleArn=" + url_enc(cfg_.role_arn);
      form += "&RoleSessionName=" + url_enc(session_name);
      form += "&OIDCToken=" + url_enc(jwt);
      if (!cfg_.oidc_provider_arn.empty()) {
        form += "&OIDCProviderArn=" + url_enc(cfg_.oidc_provider_arn);
      }
    } else {
      form = "Action=AssumeRoleWithWebIdentity&Version=2011-06-15";
      form += "&RoleArn=" + url_enc(cfg_.role_arn);
      form += "&RoleSessionName=" + url_enc(session_name);
      form += "&WebIdentityToken=" + url_enc(jwt);
    }

    // P42-3: Hold transport_mu_ ONLY to obtain/create the shared transport,
    // NEVER across network send() or retry backoff sleeps!
    std::shared_ptr<clouddrive::IHttpTransport> transport;
    {
      std::lock_guard<std::mutex> tlk(transport_mu_);
      if (!transport_ || transport_endpoint_ != endpoint) {
        clouddrive::PhotonTransportOptions topts;
        topts.timeout_us = 10ULL * 1000 * 1000;
        topts.verify_peer =
            (endpoint.size() >= 8 &&
             ::strncasecmp(endpoint.c_str(), "https://", 8) == 0);
        std::unique_ptr<clouddrive::IHttpTransport> created =
            clouddrive::new_curl_http_transport(topts, true);
        if (!created) {
          created = std::make_unique<clouddrive::PhotonHttpTransport>(topts);
        }
        transport_ = std::shared_ptr<clouddrive::IHttpTransport>(
            std::move(created));
        transport_endpoint_ = endpoint;
      }
      transport = transport_;
    }

    int last_err = -EIO;
    for (int attempt = 1; attempt <= 3; ++attempt) {
      clouddrive::HttpRequest hreq;
      hreq.method = clouddrive::HttpMethod::kPost;
      hreq.url = endpoint;
      hreq.headers.push_back(
          {"Content-Type", "application/x-www-form-urlencoded; charset=utf-8"});
      hreq.headers.push_back({"Accept", "application/json, application/xml"});
      hreq.body = form;
      hreq.body_size = form.size();
      hreq.timeout_us = 10ULL * 1000 * 1000;
      DEFER({
        if (!hreq.body.empty()) {
          OPENSSL_cleanse(hreq.body.data(), hreq.body.size());
          hreq.body.clear();
        }
      });
      clouddrive::HttpResponse hresp;
      int hr = transport->send(hreq, hresp);
      if (hr == 0 && hresp.ok()) {
        return parse_sts_response(hresp.body, &out_creds, &expiration);
      }
      const bool retryable_http =
          (hr == 0 && (hresp.status == 429 || hresp.status >= 500));
      if (hr == 0 && !hresp.ok()) {
        auto ra = hresp.header("Retry-After");
        if (!ra.empty()) {
          uint64_t ra_sec = 0;
          for (char c : ra) {
            if (c >= '0' && c <= '9') {
              ra_sec = ra_sec * 10 + static_cast<uint64_t>(c - '0');
            } else {
              ra_sec = 0;
              break;
            }
          }
          if (ra_sec > 0) set_retry_after(ra_sec);
        }
        LOG_WARN("OIDC/IRSA STS HTTP exchange to ` returned status=` (attempt `/3)",
                 log_escaped(clouddrive::redact_http_url(endpoint)),
                 hresp.status, attempt);
        last_err = (hresp.status == 401 || hresp.status == 403) ? -EACCES : -EIO;
        if (!retryable_http) return last_err;
      } else {
        LOG_WARN("OIDC/IRSA STS HTTP exchange to ` failed: err=` (attempt `/3)",
                 log_escaped(clouddrive::redact_http_url(endpoint)), hr,
                 attempt);
        last_err = hr;
      }
      if (attempt < 3) {
        const uint64_t backoff_us = static_cast<uint64_t>(attempt) * 200000ULL;
        if (photon::CURRENT != nullptr) {
          photon::thread_usleep(backoff_us);
        } else {
          ::usleep(static_cast<useconds_t>(backoff_us));
        }
      }
    }
    return last_err;
  }
  std::string resp_body;
  int er = cfg_.sts_exchange_fn(jwt, cfg_, &resp_body);
  if (er < 0) return er;
  return parse_sts_response(resp_body, &out_creds, &expiration);
}

CredentialsProvider *new_oidc_irsa_creds_provider(const OidcIrsaConfig &cfg,
                                                  bool backoff_enabled) {
  return new OidcIrsaCredentialsProvider(cfg, backoff_enabled);
}

};  // namespace OssFileSystem

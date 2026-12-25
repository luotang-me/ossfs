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


#include <openssl/crypto.h>
#include "cd_photon_http.h"
#include "cd_s3_internal.h"
#include "common/p53_scaling_helpers.h"
#include "credentials/creds_provider.h"
#include "metric/metrics_server.h"

namespace OssFileSystem {
namespace clouddrive {


namespace {

int bg_execute_http(IHttpTransport *tr, const RetryPolicy &retry,
                    HttpRequest &req, HttpResponse &resp, bool allow_retry) {
  if (!tr) return -EINVAL;
  const int max_attempts =
      allow_retry ? std::max(1, retry.effective_max_attempts(false)) : 1;
  for (int attempt = 1;; ++attempt) {
    if (req.cancel_token && req.cancel_token->is_cancelled()) {
      return -ECANCELED;
    }
    resp.clear();
    int r = tr->send(req, resp);
    if (r < 0) {
      const bool retryable_err =
          (r != -ENOMEM && r != -ENOBUFS && r != -EINVAL && r != -ECANCELED &&
           r != -EMSGSIZE);
      if (!allow_retry || !retryable_err || attempt >= max_attempts) {
        return r;
      }
      uint64_t delay = jitter_us(retry.delay_us(attempt));
      if (!sleep_us_cancelable(delay, req.cancel_token)) return -ECANCELED;
      continue;
    }
    const bool retryable_status = RetryPolicy::is_retryable_status(resp.status);
    const bool post_ambiguous_5xx =
        (req.method == HttpMethod::kPost && !req.idempotent_post &&
         !req.body.empty() && resp.status >= 500 && resp.status != 429);
    if (!allow_retry || !retryable_status || post_ambiguous_5xx ||
        attempt >= max_attempts) {
      return 0;
    }
    uint64_t delay =
        jitter_us(retry.delay_us(attempt, resp.header("Retry-After")));
    if (!sleep_us_cancelable(delay, req.cancel_token)) return -ECANCELED;
  }
}

using CredSendFn =
    std::function<int(HttpRequest &, HttpResponse &, bool allow_retry)>;

bool run_oidc_refresh(const CloudDriveConfig &cfg,
                      const std::shared_ptr<HazardCredentialStore> &creds,
                      CloudProviderShared::S3DynamicCredState &state,
                      const CredSendFn &send_fn, const CancelTokenPtr &cancel,
                      std::string *err_out) {
  if (cancel && cancel->is_cancelled()) {
    if (err_out) *err_out = "OIDC refresh cancelled";
    return false;
  }
  std::string jwt;
  std::string form;
  HttpRequest req;
  HttpResponse resp;
  DEFER({
    if (!jwt.empty()) OPENSSL_cleanse(jwt.data(), jwt.size());
    if (!form.empty()) OPENSSL_cleanse(form.data(), form.size());
    if (!req.body.empty()) OPENSSL_cleanse(req.body.data(), req.body.size());
    if (!resp.body.empty()) OPENSSL_cleanse(resp.body.data(), resp.body.size());
  });
  if (!HazardCredentialStore::read_regular_file_bounded(
          cfg.s3_web_identity_token_file, &jwt, err_out)) {
    return false;
  }
  while (!jwt.empty() &&
         (jwt.back() == '\r' || jwt.back() == '\n' || jwt.back() == ' ' ||
          jwt.back() == '\t')) {
    jwt.pop_back();
  }
  if (jwt.empty()) {
    if (err_out) *err_out = "OIDC web identity token file is empty";
    return false;
  }
  const bool is_volc_trn = (cfg.s3_role_arn.compare(0, 4, "trn:") == 0);
  const std::string sess_name =
      cfg.s3_role_session_name.empty() ? "ossfs2-session"
                                       : cfg.s3_role_session_name;
  if (is_volc_trn) {
    // P67 (G63-P1-04): Volcengine VKE/ECS TRN OIDC STS exchange.
    form = "Action=AssumeRoleWithOIDC&Version=2018-01-01&RoleTrn=" +
           url_encode(cfg.s3_role_arn, false) +
           "&RoleSessionName=" + url_encode(sess_name, false) +
           "&OIDCToken=" + url_encode(jwt, false);
  } else {
    form =
        "Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn=" +
        url_encode(cfg.s3_role_arn, false) +
        "&RoleSessionName=" + url_encode(sess_name, false) +
        "&WebIdentityToken=" + url_encode(jwt, false);
  }
  req.method = HttpMethod::kPost;
  req.url = cfg.s3_sts_endpoint.empty()
                ? (is_volc_trn
                       ? std::string("https://sts.volcengineapi.com")
                       : ("https://sts." + cfg.s3_region + ".amazonaws.com"))
                : cfg.s3_sts_endpoint;
  req.add_header("Content-Type", "application/x-www-form-urlencoded");
  req.add_header("Accept", is_volc_trn ? "application/json, application/xml"
                                       : "application/xml, application/json");
  req.body = form;
  req.authenticated = false;
  req.follow_redirects = false;
  // P46-6: AssumeRoleWithWebIdentity is idempotent; enable 5xx & network
  // retries cleanly across CloudApiBase::execute() and background refresh!
  req.idempotent_post = true;
  req.cancel_token = cancel;

  int r = send_fn(req, resp, /*allow_retry=*/true);
  if (r < 0 || !resp.ok()) {
    if (err_out) {
      *err_out = "OIDC AssumeRoleWithWebIdentity failed (rc=" +
                 std::to_string(r) + ", status=" +
                 std::to_string(resp.status) + ")";
    }
    return false;
  }
  // P47-7 + P67 (G63-P1-04): Support both AWS XML and Volcengine/JSON STS responses.
  std::string ak, sk, st, exp_str;
  size_t first_nb = resp.body.find_first_not_of(" \t\r\n");
  if (first_nb != std::string::npos && resp.body[first_nb] == '{') {
    if (CredentialsParser::validate_json_unique_keys(resp.body) != 0) {
      if (err_out) {
        *err_out = "OIDC JSON STS response contains duplicate keys or invalid JSON";
      }
      return false;
    }
    auto doc = parse_json(resp.body);
    if (!doc) {
      if (err_out) *err_out = "OIDC JSON STS response is not valid JSON";
      return false;
    }
    JsonNode cred_obj = doc["Result"]["Credentials"];
    if (!cred_obj) cred_obj = doc["Credentials"];
    if (!cred_obj) cred_obj = doc;
    ak = json_str(cred_obj["AccessKeyId"]);
    sk = json_str(cred_obj["SecretAccessKey"]);
    st = json_str(cred_obj["SessionToken"], json_str(cred_obj["Token"]));
    exp_str = json_str(cred_obj["Expiration"],
                       json_str(cred_obj["ExpiredTime"]));
    if (ak.empty() || sk.empty()) {
      if (err_out) {
        *err_out = "OIDC JSON STS response missing AccessKeyId/SecretAccessKey";
      }
      return false;
    }
  } else {
    auto ak_rc = extract_singleton_xml_tag(resp.body, "AccessKeyId", &ak);
    auto sk_rc = extract_singleton_xml_tag(resp.body, "SecretAccessKey", &sk);
    auto st_rc = extract_singleton_xml_tag(resp.body, "SessionToken", &st);
    auto exp_rc = extract_singleton_xml_tag(resp.body, "Expiration", &exp_str);
    if (ak_rc == XmlSingletonStatus::kDuplicate ||
        ak_rc == XmlSingletonStatus::kMalformed ||
        sk_rc == XmlSingletonStatus::kDuplicate ||
        sk_rc == XmlSingletonStatus::kMalformed ||
        st_rc == XmlSingletonStatus::kDuplicate ||
        st_rc == XmlSingletonStatus::kMalformed ||
        exp_rc == XmlSingletonStatus::kDuplicate ||
        exp_rc == XmlSingletonStatus::kMalformed) {
      if (err_out) {
        *err_out =
            "OIDC STS response contains duplicate or malformed credential XML tags";
      }
      return false;
    }
    if (ak_rc != XmlSingletonStatus::kOk || sk_rc != XmlSingletonStatus::kOk ||
        ak.empty() || sk.empty()) {
      if (err_out) {
        *err_out = "OIDC STS response missing AccessKeyId/SecretAccessKey";
      }
      return false;
    }
  }
  creds->publish(std::move(ak), std::move(sk), std::move(st));
  S3Api::update_next_cred_refresh_state(cfg, state, exp_str);
  return true;
}

bool run_imdsv2_refresh(const CloudDriveConfig &cfg,
                        const std::shared_ptr<HazardCredentialStore> &creds,
                        CloudProviderShared::S3DynamicCredState &state,
                        const CredSendFn &send_fn, const CancelTokenPtr &cancel,
                        std::string *err_out) {
  if (cancel && cancel->is_cancelled()) {
    if (err_out) *err_out = "IMDSv2 refresh cancelled";
    return false;
  }
  const std::string base = cfg.s3_imds_endpoint.empty()
                               ? "http://169.254.169.254"
                               : cfg.s3_imds_endpoint;
  // Step 1: Acquire IMDSv2 session token via PUT /latest/api/token.
  HttpRequest tok_req;
  tok_req.method = HttpMethod::kPut;
  tok_req.url = base + "/latest/api/token";
  tok_req.add_header("X-aws-ec2-metadata-token-ttl-seconds", "21600");
  tok_req.send_empty_body = true;
  tok_req.authenticated = false;
  tok_req.follow_redirects = false;
  tok_req.cancel_token = cancel;

  HttpResponse tok_resp;
  std::string imds_token;
  HttpResponse cred_resp;
  DEFER({
    if (!tok_resp.body.empty()) {
      OPENSSL_cleanse(tok_resp.body.data(), tok_resp.body.size());
    }
    if (!imds_token.empty()) {
      OPENSSL_cleanse(imds_token.data(), imds_token.size());
    }
    if (!cred_resp.body.empty()) {
      OPENSSL_cleanse(cred_resp.body.data(), cred_resp.body.size());
    }
  });
  // P67 (G63-P1-04): Enable transient retry on all 3 idempotent IMDSv2 steps.
  int r = send_fn(tok_req, tok_resp, /*allow_retry=*/true);
  if (r < 0 || !tok_resp.ok()) {
    if (err_out) {
      *err_out = "IMDSv2 token request failed (rc=" + std::to_string(r) +
                 ", status=" + std::to_string(tok_resp.status) + ")";
    }
    return false;
  }
  imds_token = trim_and_collapse_ws(tok_resp.body);
  if (imds_token.empty()) {
    if (err_out) *err_out = "IMDSv2 returned empty metadata token";
    return false;
  }

  // Step 2: Discover IAM role name if not explicitly configured.
  std::string role = cfg.s3_imds_role_name;
  if (role.empty()) {
    HttpRequest role_req;
    role_req.method = HttpMethod::kGet;
    role_req.url = base + "/latest/meta-data/iam/security-credentials/";
    role_req.add_header("X-aws-ec2-metadata-token", imds_token);
    role_req.authenticated = false;
    role_req.follow_redirects = false;
    role_req.cancel_token = cancel;
    HttpResponse role_resp;
    r = send_fn(role_req, role_resp, /*allow_retry=*/true);
    if (r < 0 || !role_resp.ok()) {
      if (err_out) {
        *err_out = "IMDSv2 role discovery failed (rc=" + std::to_string(r) +
                   ", status=" + std::to_string(role_resp.status) + ")";
      }
      return false;
    }
    size_t nl = role_resp.body.find_first_of("\r\n");
    role = trim_and_collapse_ws(
        nl == std::string::npos
            ? std::string_view(role_resp.body)
            : std::string_view(role_resp.body).substr(0, nl));
    if (role.empty()) {
      if (err_out) *err_out = "IMDSv2 returned empty IAM role name";
      return false;
    }
  }

  // Step 3: Fetch temporary IAM role credentials JSON.
  HttpRequest cred_req;
  cred_req.method = HttpMethod::kGet;
  cred_req.url = base + "/latest/meta-data/iam/security-credentials/" +
                 url_encode(role, false);
  cred_req.add_header("X-aws-ec2-metadata-token", imds_token);
  cred_req.authenticated = false;
  cred_req.follow_redirects = false;
  cred_req.cancel_token = cancel;
  r = send_fn(cred_req, cred_resp, /*allow_retry=*/true);
  if (r < 0 || !cred_resp.ok()) {
    if (err_out) {
      *err_out = "IMDSv2 credential fetch failed (rc=" + std::to_string(r) +
                 ", status=" + std::to_string(cred_resp.status) + ")";
    }
    return false;
  }
  if (CredentialsParser::validate_json_unique_keys(cred_resp.body) != 0) {
    if (err_out) {
      *err_out = "IMDSv2 response contains duplicate JSON keys or invalid JSON";
    }
    return false;
  }
  auto doc = parse_json(cred_resp.body);
  if (!doc) {
    if (err_out) *err_out = "IMDSv2 response is not valid JSON";
    return false;
  }
  std::string ak = json_str(doc["AccessKeyId"]);
  std::string sk = json_str(doc["SecretAccessKey"]);
  std::string st = json_str(doc["Token"], json_str(doc["SessionToken"]));
  std::string exp_str = json_str(doc["Expiration"]);
  if (ak.empty() || sk.empty()) {
    if (err_out) {
      *err_out = "IMDSv2 credentials JSON missing AccessKeyId/SecretAccessKey";
    }
    return false;
  }
  creds->publish(std::move(ak), std::move(sk), std::move(st));
  S3Api::update_next_cred_refresh_state(cfg, state, exp_str);
  return true;
}

bool refresh_dynamic_credentials_shared(
    const CloudDriveConfig &cfg,
    const std::shared_ptr<HazardCredentialStore> &creds,
    CloudProviderShared::S3DynamicCredState &state, const CredSendFn &send_fn,
    bool force, std::string *err_out, const CancelTokenPtr &cancel) {
  const bool oidc =
      !cfg.s3_web_identity_token_file.empty() && !cfg.s3_role_arn.empty();
  if (!oidc && !cfg.s3_use_imdsv2 && cfg.s3_credentials_file.empty()) {
    return false;
  }
  uint64_t observed_gen = 0;
  {
    std::unique_lock<std::mutex> lk(state.refresh_mu);
    while (true) {
      if (cancel && cancel->is_cancelled()) {
        if (err_out) *err_out = "dynamic credential refresh cancelled";
        return false;
      }
      const time_t now = ::time(nullptr);
      if (!force) {
        auto g = creds->acquire();
        const bool empty =
            (!g || g->access_key.empty() || g->secret_key.empty());
        const time_t due =
            state.next_refresh_at.load(std::memory_order_acquire);
        if (!empty && (due == 0 || now < due)) {
          return true;
        }
      }
      if (!state.refresh_in_flight) {
        state.refresh_in_flight = true;
        observed_gen = state.refresh_gen;
        break;
      }
      const uint64_t wait_gen = state.refresh_gen;
      if (photon::CURRENT != nullptr) {
        lk.unlock();
        photon::thread_usleep(2000);
        lk.lock();
      } else if (cancel) {
        state.refresh_cv.wait_for(lk, std::chrono::milliseconds(20), [&]() {
          return !state.refresh_in_flight || state.refresh_gen != wait_gen ||
                 cancel->is_cancelled();
        });
      } else {
        state.refresh_cv.wait(lk, [&]() {
          return !state.refresh_in_flight || state.refresh_gen != wait_gen;
        });
      }
      if (state.refresh_gen != wait_gen) {
        if (!state.refresh_last_ok && err_out) {
          *err_out = state.refresh_last_err;
        }
        return state.refresh_last_ok;
      }
    }
  }

  std::string local_err;
  bool ok = false;
  if (oidc) {
    ok = run_oidc_refresh(cfg, creds, state, send_fn, cancel, &local_err);
  } else if (cfg.s3_use_imdsv2) {
    ok = run_imdsv2_refresh(cfg, creds, state, send_fn, cancel, &local_err);
  } else if (!cfg.s3_credentials_file.empty()) {
    ok = creds->reload_from_json_file(cfg.s3_credentials_file, &local_err);
    if (ok) S3Api::update_next_cred_refresh_state(cfg, state, {});
  }
  if (!ok && !local_err.empty() && !(cancel && cancel->is_cancelled())) {
    LOG_WARN("s3 dynamic credential refresh failed: `",
             diagnostic_log::sanitize(local_err));
  }
  if (err_out && !local_err.empty()) {
    *err_out = local_err;
  }
  if (!ok) {
    Metric::record_cred_refresh_fail("s3_dynamic");
  }
  {
    std::lock_guard<std::mutex> lk(state.refresh_mu);
    state.refresh_last_ok = ok;
    state.refresh_last_err = std::move(local_err);
    state.refresh_gen = observed_gen + 1;
    state.refresh_in_flight = false;
  }
  state.refresh_cv.notify_all();
  return ok;
}

}  // namespace

void S3Api::start_dynamic_cred_refresher() {
    if (!dyn_cred_state_ || !creds_) return;
    std::shared_ptr<CloudProviderShared::S3DynamicCredState> state =
        dyn_cred_state_;
    std::lock_guard<std::mutex> lk(state->bg_mu);
    if (!dyn_cred_registered_) {
      state->active_apis++;
      dyn_cred_registered_ = true;
    }
    if (state->bg_th.joinable()) {
      // P46-6: Single mount-wide refresher thread is already active.
      return;
    }
    // P46-6: Never invoke a non-thread-safe transport (e.g. PhotonHttpTransport)
    // from a raw non-Photon OS thread! Reuse transport_ only when thread-safe
    // (CurlHttpTransport or mock transports), otherwise allocate a dedicated
    // thread-safe CurlHttpTransport for the refresher thread.
    std::shared_ptr<IHttpTransport> bg_tr;
    if (transport_ && transport_->is_thread_safe_for_hedging()) {
      bg_tr = transport_;
    } else if (curl_http_transport_supported()) {
      PhotonTransportOptions topts;
      topts.timeout_us = 10ULL * 1000 * 1000;
      topts.verify_peer = cfg_.tls_verify;
      topts.ca_file = cfg_.ca_file;
      topts.curl_multi_shards = 1;
      bg_tr = new_curl_http_transport(topts, /*enable_http2=*/false);
    }
    if (!bg_tr) {
      LOG_WARN(
          "s3 dynamic cred refresher: active transport is not thread-safe and "
          "libcurl is unavailable; relying on foreground cooperative refresh");
      return;
    }
    state->bg_stop = false;
    state->bg_cancel = std::make_shared<CancelToken>();
    CancelTokenPtr bg_cancel = state->bg_cancel;
    CloudDriveConfig cfg_copy = cfg_;
    std::shared_ptr<HazardCredentialStore> creds_copy = creds_;
    RetryPolicy retry_copy = retry_;
    state->bg_thread_starts.fetch_add(1, std::memory_order_relaxed);
    state->bg_th = std::thread([state, bg_tr = std::move(bg_tr),
                                bg_cancel = std::move(bg_cancel),
                                cfg_copy = std::move(cfg_copy),
                                creds_copy = std::move(creds_copy),
                                retry_copy]() {
      auto bg_send = [&bg_tr, &retry_copy](HttpRequest &req, HttpResponse &resp,
                                           bool allow_retry) -> int {
        return bg_execute_http(bg_tr.get(), retry_copy, req, resp, allow_retry);
      };
      std::unique_lock<std::mutex> ul(state->bg_mu);
      while (!state->bg_stop && !bg_cancel->is_cancelled()) {
        const time_t now = ::time(nullptr);
        const time_t due =
            state->next_refresh_at.load(std::memory_order_acquire);
        uint64_t wait_sec = 30;
        if (due > now) {
          wait_sec = std::clamp<uint64_t>(static_cast<uint64_t>(due - now), 1,
                                          60);
        } else if (due == 0) {
          wait_sec = std::clamp<uint64_t>(
              cfg_copy.s3_cred_reload_interval_sec > 0
                  ? cfg_copy.s3_cred_reload_interval_sec
                  : 60,
              5, 60);
        } else {
          wait_sec = 1;
        }
        state->bg_cv.wait_for(ul, std::chrono::seconds(wait_sec), [&]() {
          return state->bg_stop || bg_cancel->is_cancelled();
        });
        if (state->bg_stop || bg_cancel->is_cancelled()) break;
        ul.unlock();
        std::string err;
        (void)refresh_dynamic_credentials_shared(cfg_copy, creds_copy, *state,
                                                 bg_send, /*force=*/false, &err,
                                                 bg_cancel);
        ul.lock();
      }
    });
  }

void S3Api::stop_dynamic_cred_refresher() {
    if (!dyn_cred_state_ || !dyn_cred_registered_) return;
    std::thread th;
    CancelTokenPtr tok;
    {
      std::lock_guard<std::mutex> lk(dyn_cred_state_->bg_mu);
      dyn_cred_registered_ = false;
      if (dyn_cred_state_->active_apis > 0) {
        dyn_cred_state_->active_apis--;
      }
      if (dyn_cred_state_->active_apis == 0) {
        dyn_cred_state_->bg_stop = true;
        tok = dyn_cred_state_->bg_cancel;
        dyn_cred_state_->bg_cv.notify_all();
        th = std::move(dyn_cred_state_->bg_th);
      }
    }
    if (tok) tok->cancel();
    if (th.joinable() && th.get_id() != std::this_thread::get_id()) {
      th.join();
    }
  }

bool S3Api::trigger_ssec_async_recovery() {
    if (!sse_mgr_ || !ssec_probe_ctx_ || endpoints_.empty()) return false;
    // Prepare self-contained weak-handle probe context (NO raw `this` pointer)
    // so ~S3Api() can cancel & exit in < 1ms without waiting on a stuck 4s
    // HeadBucket probe!
    std::shared_ptr<IHttpTransport> probe_tr;
    if (transport_ && transport_->is_thread_safe_for_hedging()) {
      probe_tr = transport_;
    } else if (curl_http_transport_supported()) {
      PhotonTransportOptions topts;
      topts.timeout_us = SsecRecovery::kDefaultProbeTimeoutMs * 1000ULL;
      topts.verify_peer = cfg_.tls_verify;
      topts.ca_file = cfg_.ca_file;
      topts.curl_multi_shards = 1;
      probe_tr = new_curl_http_transport(topts, /*enable_http2=*/false);
    }
    if (!probe_tr) return false;

    {
      std::lock_guard<std::mutex> lk(ssec_probe_ctx_->mu);
      if (ssec_probe_ctx_->closed) return false;
      ssec_probe_ctx_->transport = probe_tr;
      ssec_probe_ctx_->cfg = cfg_;
      ssec_probe_ctx_->endpoints = endpoints_;
      ssec_probe_ctx_->creds = creds_;
      ssec_probe_ctx_->sse_mgr = sse_mgr_;
      if (!ssec_probe_ctx_->cancel || ssec_probe_ctx_->cancel->is_cancelled()) {
        ssec_probe_ctx_->cancel = std::make_shared<CancelToken>();
      }
    }

    std::weak_ptr<SsecProbeContext> weak_ctx = ssec_probe_ctx_;
    bool started = sse_mgr_->start_async_recovery_cancelable(
        [weak_ctx](const std::shared_ptr<std::atomic<bool>> &cancelled,
                   uint64_t probe_timeout_ms) -> int {
          if (cancelled && cancelled->load(std::memory_order_acquire)) {
            return -ECANCELED;
          }
          std::shared_ptr<IHttpTransport> tr;
          CloudDriveConfig cfg;
          std::vector<S3ParsedEndpoint> eps;
          std::shared_ptr<HazardCredentialStore> creds;
          std::shared_ptr<S3SseManager> sse_mgr;
          CancelTokenPtr cancel_tok;
          {
            auto ctx = weak_ctx.lock();
            if (!ctx) return -ECANCELED;
            std::lock_guard<std::mutex> lk(ctx->mu);
            if (ctx->closed) return -ECANCELED;
            tr = ctx->transport;
            cfg = ctx->cfg;
            eps = ctx->endpoints;
            creds = ctx->creds;
            sse_mgr = ctx->sse_mgr;
            cancel_tok = ctx->cancel;
          }
          if (!tr || !sse_mgr || eps.empty()) return -EINVAL;

          if (!cfg.s3_sse_c_key_file.empty()) {
            std::string rerr;
            if (sse_mgr->is_failed_closed()) {
              if (!sse_mgr->reload_key_file(&rerr)) {
                return -EIO;
              }
            } else {
              (void)sse_mgr->maybe_reload_if_changed(&rerr);
            }
          }
          if (cancelled && cancelled->load(std::memory_order_acquire)) {
            return -ECANCELED;
          }
          if (cancel_tok && cancel_tok->is_cancelled()) {
            return -ECANCELED;
          }

          // Bounded 4-second HeadBucket verification probe.
          const S3ParsedEndpoint &ep = eps[0];
          std::string base_url, host_hdr, canonical_uri;
          if (cfg.s3_path_style) {
            base_url = ep.base_url;
            host_hdr = ep.host_hdr;
            canonical_uri = "/" + url_encode(cfg.s3_bucket, false);
          } else {
            host_hdr = cfg.s3_bucket + "." + ep.host_hdr;
            base_url = ep.scheme + "://" + host_hdr;
            canonical_uri = "/";
          }

          std::string ak = cfg.s3_access_key;
          std::string sk = cfg.s3_secret_key;
          std::string st = cfg.s3_session_token;
          if (creds) {
            auto cg = creds->acquire();
            if (cg) {
              ak = cg->access_key;
              sk = cg->secret_key;
              st = cg->session_token;
            }
          }

          S3SigV4Input sin;
          sin.method = "HEAD";
          sin.host_hdr = host_hdr;
          sin.canonical_uri = canonical_uri;
          sin.payload_sha256 = std::string(kEmptySha256Hex);
          sin.access_key = ak;
          sin.secret_key = sk;
          sin.session_token = st;
          sin.region = cfg.s3_region;
          sin.amz_date = format_amz_date_utc(time(nullptr));

          S3SigV4Output sout;
          if (!s3_sign_v4(sin, &sout, nullptr)) {
            return -EIO;
          }

          HttpRequest req;
          req.method = HttpMethod::kHead;
          req.url = base_url + canonical_uri;
          req.add_header("x-amz-date", sout.amz_date);
          req.add_header("x-amz-content-sha256", sout.payload_sha256);
          if (!st.empty()) {
            req.add_header("x-amz-security-token", st);
          }
          req.add_header("Authorization", sout.authorization);
          req.authenticated = false;
          req.follow_redirects = false;
          req.disable_inner_retries = true;
          req.strict_deadline = true;
          req.timeout_us = probe_timeout_ms * 1000ULL;
          req.connect_timeout_us =
              std::min<uint64_t>(1000ULL * 1000ULL, req.timeout_us);
          req.cancel_token = cancel_tok;

          HttpResponse resp;
          int r = tr->send(req, resp);
          if (cancelled && cancelled->load(std::memory_order_acquire)) {
            return -ECANCELED;
          }
          auto ctx_after = weak_ctx.lock();
          if (!ctx_after) return -ECANCELED;
          {
            std::lock_guard<std::mutex> lk(ctx_after->mu);
            if (ctx_after->closed) return -ECANCELED;
          }
          if (r < 0) return r;
          return resp.ok() ? 0 : -EIO;
        });
    if (started) {
      ssec_recovery_owned_.store(true, std::memory_order_release);
    }
    return started;
  }

void S3Api::stop_ssec_async_recovery() {
    CancelTokenPtr cancel;
    if (ssec_probe_ctx_) {
      std::lock_guard<std::mutex> lk(ssec_probe_ctx_->mu);
      ssec_probe_ctx_->closed = true;
      cancel = ssec_probe_ctx_->cancel;
      ssec_probe_ctx_->transport.reset();
    }
    if (cancel) cancel->cancel();
    const bool owned =
        ssec_recovery_owned_.exchange(false, std::memory_order_acq_rel);
    if (sse_mgr_) {
      if (!provider_shared_) {
        sse_mgr_->stop_async_recovery();
      } else if (owned) {
        sse_mgr_->recovery().cancel_current();
      }
    }
    ssec_probe_ctx_.reset();
  }



bool S3Api::is_known_s3_storage_class(std::string_view sc) {
    return ascii_equals_ignore_case(sc, "STANDARD") ||
           ascii_equals_ignore_case(sc, "REDUCED_REDUNDANCY") ||
           ascii_equals_ignore_case(sc, "STANDARD_IA") ||
           ascii_equals_ignore_case(sc, "ONEZONE_IA") ||
           ascii_equals_ignore_case(sc, "INTELLIGENT_TIERING") ||
           ascii_equals_ignore_case(sc, "GLACIER") ||
           ascii_equals_ignore_case(sc, "DEEP_ARCHIVE") ||
           ascii_equals_ignore_case(sc, "GLACIER_IR") ||
           ascii_equals_ignore_case(sc, "EXPRESS_ONEZONE") ||
           ascii_equals_ignore_case(sc, "IA") ||
           ascii_equals_ignore_case(sc, "ARCHIVE") ||
           ascii_equals_ignore_case(sc, "COLD_ARCHIVE") ||
           ascii_equals_ignore_case(sc, "ARCHIVE_FR");
  }



bool S3Api::refresh_via_oidc(std::string *err_out,
                             const CancelTokenPtr &cancel) {
    if (!dyn_cred_state_ || !creds_) return false;
    auto fg_send = [this](HttpRequest &req, HttpResponse &resp,
                          bool allow_retry) -> int {
      return execute(req, resp, allow_retry);
    };
    return run_oidc_refresh(cfg_, creds_, *dyn_cred_state_, fg_send, cancel,
                            err_out);
  }



bool S3Api::refresh_via_imdsv2(std::string *err_out,
                               const CancelTokenPtr &cancel) {
    if (!dyn_cred_state_ || !creds_) return false;
    auto fg_send = [this](HttpRequest &req, HttpResponse &resp,
                          bool allow_retry) -> int {
      return execute(req, resp, allow_retry);
    };
    return run_imdsv2_refresh(cfg_, creds_, *dyn_cred_state_, fg_send, cancel,
                              err_out);
  }



void S3Api::update_next_cred_refresh_state(
    const CloudDriveConfig &cfg, CloudProviderShared::S3DynamicCredState &state,
    std::string_view exp_iso) {
    const time_t now = ::time(nullptr);
    uint64_t interval =
        cfg.s3_cred_reload_interval_sec > 0 ? cfg.s3_cred_reload_interval_sec
                                            : 300;
    time_t next_t = now + static_cast<time_t>(interval);
    struct timespec exp_ts {};
    if (!exp_iso.empty() && parse_rfc3339(exp_iso, &exp_ts) &&
        exp_ts.tv_sec > now) {
      time_t lead = (exp_ts.tv_sec - now > 300)
                        ? (exp_ts.tv_sec - 300)
                        : (now + (exp_ts.tv_sec - now) / 2);
      next_t = std::min(next_t, std::max<time_t>(now + 1, lead));
    }
    state.next_refresh_at.store(next_t, std::memory_order_release);
  }



  // P42-3 + P46-6: Mount-wide singleflight lock-free-I/O credential refresh.
bool S3Api::refresh_dynamic_credentials(bool force, std::string *err_out,
                                        const CancelTokenPtr &cancel) {
    if (!has_dynamic_creds() || !dyn_cred_state_ || !creds_) return false;
    auto fg_send = [this](HttpRequest &req, HttpResponse &resp,
                          bool allow_retry) -> int {
      return execute(req, resp, allow_retry);
    };
    return refresh_dynamic_credentials_shared(
        cfg_, creds_, *dyn_cred_state_, fg_send, force, err_out, cancel);
  }



int S3Api::check_bucket_versioning(std::string *status_out) {
    if (status_out) status_out->clear();
    HttpResponse resp;
    int r = send_s3(HttpMethod::kGet, "", /*bucket_only=*/true,
                    {{"versioning", ""}}, {}, {}, nullptr, 0, 0, nullptr,
                    /*allow_retry=*/true, /*allow_unsigned=*/false, nullptr,
                    &resp, 0, 0, nullptr, 0, S3SseScope::kNone);
    if (r < 0) return r;
    if (resp.status != 200) {
      return resp.ok() ? -EIO : map_s3_error("GET", "?versioning", resp);
    }
    // P46-3: Reject any XML <Error> body returned under HTTP 200 fail-closed.
    size_t err_cur = 0;
    std::string_view err_block;
    if (find_next_xml_element(resp.body, "Error", &err_cur, &err_block)) {
      std::string err_code = s3_extract_xml_tag(err_block, "Code");
      LOG_ERROR("s3 GetBucketVersioning 200-Error code='`' for bucket `",
                err_code, cfg_.s3_bucket);
      return err_code.empty() ? -EIO : map_s3_error_code(err_code, 500);
    }
    // P67 (G63-P1-02) + P75 (G71-P1-02): Strict Volcengine TOS JSON
    // GetBucketVersioning validation: reject duplicate JSON keys, require
    // non-empty request-id header, reject non-string Status values, and accept
    // ONLY "" / "Enabled" / "Suspended" (fail closed with -EIO otherwise).
    size_t first_nb = resp.body.find_first_not_of(" \t\r\n");
    if (first_nb != std::string::npos && resp.body[first_nb] == '{') {
      if (CredentialsParser::validate_json_unique_keys(resp.body) != 0) {
        LOG_ERROR("s3 GetBucketVersioning duplicate/invalid JSON keys for bucket `",
                  cfg_.s3_bucket);
        return -EIO;
      }
      std::string_view rid = resp.header("x-tos-request-id");
      if (rid.empty()) rid = resp.header("x-amz-request-id");
      if (rid.empty()) rid = resp.header("x-oss-request-id");
      if (rid.empty()) {
        LOG_ERROR("s3 GetBucketVersioning JSON response missing request-id for bucket `",
                  cfg_.s3_bucket);
        return -EIO;
      }
      auto jdoc = parse_json(resp.body);
      if (!jdoc) {
        LOG_ERROR("s3 GetBucketVersioning malformed JSON for bucket `",
                  cfg_.s3_bucket);
        return -EIO;
      }
      std::string jerr = json_str(jdoc["Code"]);
      if (!jerr.empty()) {
        return map_s3_error_code(jerr, 500);
      }
      // Strictly inspect raw top-level "Status" value type (rejecting null,
      // booleans, numbers, objects, arrays which SimpleDOM::Node::value()
      // would coerce to string).
      auto inspect_top_level_field = [](std::string_view src,
                                        std::string_view target_key,
                                        bool *found_out, bool *is_string_out,
                                        std::string *val_out) -> bool {
        *found_out = false;
        *is_string_out = false;
        val_out->clear();
        size_t p = 0;
        auto skip_ws = [&]() {
          while (p < src.size() &&
                 (src[p] == ' ' || src[p] == '\t' || src[p] == '\r' ||
                  src[p] == '\n')) {
            ++p;
          }
        };
        auto parse_str = [&](std::string *out) -> bool {
          if (p >= src.size() || src[p] != '"') return false;
          ++p;
          if (out) out->clear();
          while (p < src.size()) {
            char c = src[p++];
            if (c == '"') return true;
            if (c == '\\') {
              if (p >= src.size()) return false;
              char e = src[p++];
              if (e == 'u') {
                if (p + 4 > src.size()) return false;
                if (out) {
                  uint32_t cp = 0;
                  for (int i = 0; i < 4; ++i) {
                    int nib = hex_nibble(src[p + i]);
                    if (nib < 0) return false;
                    cp = (cp << 4) | static_cast<uint32_t>(nib);
                  }
                  if (cp < 0x80) out->push_back(static_cast<char>(cp));
                }
                p += 4;
              } else if (out) {
                switch (e) {
                  case '"':
                  case '\\':
                  case '/':
                    out->push_back(e);
                    break;
                  case 'b':
                    out->push_back('\b');
                    break;
                  case 'f':
                    out->push_back('\f');
                    break;
                  case 'n':
                    out->push_back('\n');
                    break;
                  case 'r':
                    out->push_back('\r');
                    break;
                  case 't':
                    out->push_back('\t');
                    break;
                  default:
                    return false;
                }
              }
            } else if (out) {
              out->push_back(c);
            }
          }
          return false;
        };
        auto skip_val = [&]() -> bool {
          skip_ws();
          if (p >= src.size()) return false;
          if (src[p] == '"') return parse_str(nullptr);
          if (src[p] == '{' || src[p] == '[') {
            int depth = 0;
            while (p < src.size()) {
              if (src[p] == '"') {
                if (!parse_str(nullptr)) return false;
                continue;
              }
              if (src[p] == '{' || src[p] == '[') {
                ++depth;
              } else if (src[p] == '}' || src[p] == ']') {
                --depth;
                if (depth == 0) {
                  ++p;
                  return true;
                }
              }
              ++p;
            }
            return false;
          }
          while (p < src.size() && src[p] != ',' && src[p] != '}' &&
                 src[p] != ']' && src[p] != ' ' && src[p] != '\t' &&
                 src[p] != '\r' && src[p] != '\n') {
            ++p;
          }
          return true;
        };
        skip_ws();
        if (p >= src.size() || src[p] != '{') return false;
        ++p;
        skip_ws();
        if (p < src.size() && src[p] == '}') return true;
        while (p < src.size()) {
          skip_ws();
          std::string k;
          if (!parse_str(&k)) return false;
          skip_ws();
          if (p >= src.size() || src[p] != ':') return false;
          ++p;
          skip_ws();
          if (p >= src.size()) return false;
          if (k == target_key) {
            *found_out = true;
            if (src[p] == '"') {
              if (!parse_str(val_out)) return false;
              *is_string_out = true;
              return true;
            }
            *is_string_out = false;
            return true;
          }
          if (!skip_val()) return false;
          skip_ws();
          if (p >= src.size()) return false;
          if (src[p] == '}') return true;
          if (src[p] != ',') return false;
          ++p;
        }
        return false;
      };
      bool status_found = false;
      bool status_is_str = false;
      std::string status_raw;
      if (!inspect_top_level_field(resp.body, "Status", &status_found,
                                   &status_is_str, &status_raw)) {
        LOG_ERROR("s3 GetBucketVersioning JSON scan failed for bucket `",
                  cfg_.s3_bucket);
        return -EIO;
      }
      if (status_found && !status_is_str) {
        LOG_ERROR("s3 GetBucketVersioning non-string JSON Status rejected for bucket `",
                  cfg_.s3_bucket);
        return -EIO;
      }
      std::string status = trim_and_collapse_ws(status_raw);
      if (!status.empty() && status != "Enabled" && status != "Suspended") {
        LOG_ERROR("s3 GetBucketVersioning unexpected JSON Status '`' for bucket `",
                  diagnostic_log::sanitize(status), cfg_.s3_bucket);
        return -EIO;
      }
      if (status_out) *status_out = std::move(status);
      return 0;
    }
    // P46-3: Require a well-formed <VersioningConfiguration> root element so
    // HTML proxy portals or truncated non-XML 200 responses NEVER fail open!
    size_t root_cur = 0;
    std::string_view vc_body;
    if (!find_next_xml_element(resp.body, "VersioningConfiguration", &root_cur,
                               &vc_body)) {
      LOG_ERROR("s3 GetBucketVersioning missing <VersioningConfiguration> XML "
                "root for bucket ` (body_len=`)",
                cfg_.s3_bucket, resp.body.size());
      return -EIO;
    }
    std::string status_raw;
    auto st_rc = extract_singleton_xml_tag(vc_body, "Status", &status_raw);
    if (st_rc == XmlSingletonStatus::kDuplicate ||
        st_rc == XmlSingletonStatus::kMalformed) {
      LOG_ERROR("s3 GetBucketVersioning duplicate/malformed <Status> element "
                "for `",
                cfg_.s3_bucket);
      return -EIO;
    }
    std::string status;
    if (st_rc == XmlSingletonStatus::kOk) {
      status = trim_and_collapse_ws(status_raw);
    }
    if (status_out) *status_out = std::move(status);
    return 0;
  }



int S3Api::get_root(DriveItem *out) {
    if (!out) return -EINVAL;
    if (init_cred_error_ < 0) {
      LOG_ERROR("s3 get_root aborted: `", init_cred_error_msg_);
      return init_cred_error_;
    }
    // P21 (P1-8): On the initial mount probe of an S3Api instance, consult the
    // 3-hour InitProbeCache before issuing HEAD /<bucket> so co-located mounts
    // share warm bucket reachability probes, while explicit repeat get_root()
    // calls on an active mount still perform live round-robin checks.
    const bool first_probe =
        !root_probed_once_.exchange(true, std::memory_order_acq_rel);
    // P29 (P0-13) + P41-9: Bind InitProbeCache key to a full 256-bit length-
    // prefixed SHA-256 fingerprint over LIVE credential identity (ak, sk,
    // session_token), resolved SSE-C MD5, TLS verification policy, CA file,
    // region, IMDS role, and web-identity token file so distinct auth/TLS
    // profiles NEVER cross-contaminate cached bucket probes!
    std::string live_ak = cfg_.s3_access_key;
    std::string live_sk = cfg_.s3_secret_key;
    std::string live_tok = cfg_.s3_session_token;
    if (creds_) {
      auto cg = creds_->acquire();
      if (cg) {
        if (!cg->access_key.empty()) live_ak = cg->access_key;
        if (!cg->secret_key.empty()) live_sk = cg->secret_key;
        if (!cg->session_token.empty()) live_tok = cg->session_token;
      }
    }
    std::string eff_ssec_md5 = cfg_.s3_sse_c_key_md5;
    if (sse_mgr_) {
      auto ss = sse_mgr_->freeze_snapshot();
      if (ss && !ss->sse_c_key_md5_b64.empty()) {
        eff_ssec_md5 = ss->sse_c_key_md5_b64;
      }
    }
    std::string fp_input;
    auto append_fp = [&](std::string_view part) {
      fp_input += std::to_string(part.size());
      fp_input.push_back(':');
      fp_input.append(part.data(), part.size());
      fp_input.push_back('|');
    };
    append_fp(live_ak);
    append_fp(live_sk);
    append_fp(live_tok);
    append_fp(cfg_.s3_region);
    append_fp(cfg_.s3_role_arn);
    append_fp(cfg_.s3_credentials_file);
    append_fp(cfg_.s3_imds_role_name);
    append_fp(cfg_.s3_web_identity_token_file);
    append_fp(cfg_.s3_use_imdsv2 ? "1" : "0");
    append_fp(cfg_.s3_sse_mode);
    append_fp(cfg_.s3_sse_kms_key_id);
    append_fp(eff_ssec_md5);
    append_fp(cfg_.s3_sse_c_key_file);
    append_fp(cfg_.s3_reject_versioned_bucket ? "1" : "0");
    append_fp(cfg_.tls_verify ? "1" : "0");
    append_fp(cfg_.ca_file);
    std::string auth_fp = s3_sha256_hex(fp_input);
    if (auth_fp.size() != 64) {
      static std::atomic<uint64_t> uncache_seq{1};
      auth_fp = "uncacheable:" +
                std::to_string(uncache_seq.fetch_add(1, std::memory_order_relaxed));
    }
    const std::string probe_key = InitProbeCache::make_key(
        cfg_.s3_endpoint, cfg_.s3_bucket, cfg_.s3_prefix, auth_fp);
    const FastInitProbeConfig probe_cfg{};
    const uint64_t cold_req_us =
        first_probe ? (probe_cfg.request_timeout_ms * 1000ULL) : 0ULL;
    const uint64_t cold_conn_us =
        first_probe ? (probe_cfg.connect_timeout_ms * 1000ULL) : 0ULL;
    // P47-6: Sampled 1/sec slow-start breakdown logging (head_bucket_ms,
    // versioning_ms, total_ms).
    InitSpan init_span(cfg_.s3_bucket, InitSpan::kDefaultSlowThresholdMs,
                       /*auto_log_on_destroy=*/true);

    auto prep_cancel = std::make_shared<CancelToken>();
    auto prep_timed_out = std::make_shared<std::atomic<bool>>(false);
    auto run_live_probe = [&](InitProbeEntry *pe_out) -> int {
      HttpResponse resp;
      {
        auto hb_span = init_span.scope_head_bucket();
        int r = send_s3(HttpMethod::kHead, /*object_key=*/"",
                        /*bucket_only=*/true, {}, {}, {}, nullptr, 0, 0, nullptr,
                        /*allow_retry=*/!first_probe, /*allow_unsigned=*/false,
                        prep_cancel, &resp, cold_req_us, cold_conn_us, nullptr,
                        0, S3SseScope::kNone);
        if (r < 0) {
          const int eff_r =
              prep_timed_out->load(std::memory_order_acquire) ? -ETIMEDOUT : r;
          // P51 (W11 / P1-14): Classify libcurl transport init errors and
          // log whether the failure is deferrable (encrypted mounts fail-closed).
          const bool sse_enc =
              (cfg_.s3_sse_mode == "sse-c" || cfg_.s3_sse_mode == "sse-kms");
          const auto code = (resp.curl_code != 0)
                                ? classify_curl_init_error(resp.curl_code)
                                : classify_head_http_init_error(0, "", cfg_.s3_region);
          const bool deferrable = is_deferrable_init_error(
              code, InitStage::kHeadBucket, sse_enc);
          LOG_ERROR(
              "s3 bucket probe transport failed (curl=` deferrable=` sse=`): ` [`]",
              resp.curl_code, deferrable ? 1 : 0, sse_enc ? 1 : 0,
              format_init_error_json(code, "HEAD /" + cfg_.s3_bucket, -eff_r),
              format_fsxerr_v1(code, -eff_r,
                               classify_tos_inner_code(0, "", "")));
          return eff_r;
        }
        if (resp.status == 404 && cfg_.s3_auto_create_bucket) {
          HttpResponse cr;
          int cr_rc = send_s3(HttpMethod::kPut, "", /*bucket_only=*/true, {},
                              {}, {}, nullptr, 0, 0, nullptr,
                              /*allow_retry=*/true, /*allow_unsigned=*/false,
                              prep_cancel, &cr, cold_req_us, cold_conn_us,
                              nullptr, 0, S3SseScope::kNone);
          if (cr_rc < 0) return prep_timed_out->load(std::memory_order_acquire) ? -ETIMEDOUT : cr_rc;
          if (!cr.ok() && cr.status != 409) {
            return map_s3_error("PUT", "", cr);
          }
          resp.status = 200;
        } else if (resp.status == 405) {
          int lr = send_s3(HttpMethod::kGet, "", /*bucket_only=*/true,
                           {{"list-type", "2"}, {"max-keys", "1"}}, {}, {},
                           nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                           /*allow_unsigned=*/false, prep_cancel, &resp,
                           cold_req_us, cold_conn_us, nullptr, 0,
                           S3SseScope::kNone);
          if (lr < 0) return prep_timed_out->load(std::memory_order_acquire) ? -ETIMEDOUT : lr;
        }
      }
      if (!resp.ok()) {
        const bool sse_enc =
            (cfg_.s3_sse_mode == "sse-c" || cfg_.s3_sse_mode == "sse-kms");
        std::string xml_code = s3_extract_error_code(resp.body);
        auto code = !xml_code.empty()
                        ? classify_s3_xml_init_error(xml_code, resp.status)
                        : classify_head_http_init_error(
                              resp.status, resp.header("x-amz-bucket-region"),
                              cfg_.s3_region);
        const bool deferrable = is_deferrable_init_error(
            code, InitStage::kHeadBucket, sse_enc);
        const std::string xml_ec = s3_extract_error_ec(resp.body);
        const int mapped_err = map_s3_error("HEAD", "", resp);
        LOG_ERROR(
            "s3 bucket probe failed (deferrable=` sse=`): ` [`]",
            deferrable ? 1 : 0, sse_enc ? 1 : 0,
            format_init_error_json(
                code,
                "HEAD /" + cfg_.s3_bucket + " HTTP " +
                    std::to_string(resp.status) +
                    (xml_code.empty() ? "" : (" " + xml_code)),
                -mapped_err),
            format_fsxerr_v1(code, -mapped_err,
                             classify_tos_inner_code(resp.status, xml_code,
                                                     xml_ec)));
        return mapped_err;
      }
      // P67 (G63-P0-19): Detect Volcengine TOS HNS vs FNS bucket type from
      // `x-tos-bucket-type: hns` on HeadBucket response.
      {
        std::string_view bt = resp.header("x-tos-bucket-type");
        if (ascii_equals_ignore_case(bt, "hns")) {
          bucket_type_.store(static_cast<uint8_t>(S3BucketType::kHns),
                             std::memory_order_release);
        } else if (bucket_type_.load(std::memory_order_acquire) ==
                   static_cast<uint8_t>(S3BucketType::kUnknown)) {
          bucket_type_.store(static_cast<uint8_t>(S3BucketType::kFns),
                             std::memory_order_release);
        }
      }
      if (cfg_.s3_reject_versioned_bucket) {
        int cached_vr = versioning_check_result_.load(std::memory_order_acquire);
        if (cached_vr == 0) {
          std::string ver_status;
          int vr = 0;
          {
            auto ver_span = init_span.scope_versioning();
            vr = check_bucket_versioning(&ver_status);
          }
          if (vr == 0) {
            if (!ver_status.empty()) {
              // P30 (P1) + P46-3: Fail-closed on ANY non-empty <Status>
              // (Enabled, Suspended, or unknown status string).
              LOG_ERROR(
                  "s3 bucket ` has versioning status '`' (rejected fail-closed "
                  "by s3_reject_versioned_bucket)",
                  cfg_.s3_bucket, ver_status);
              versioning_check_result_.store(-EPERM, std::memory_order_release);
              return -EPERM;
            }
            versioning_check_result_.store(1, std::memory_order_release);
          } else {
            // P46-3: ANY non-zero error (403, 5xx, timeout, -EIO, malformed
            // XML) MUST fail closed and reject mount initialization!
            LOG_ERROR(
                "s3 bucket ` GetBucketVersioning failed (err=`); refusing "
                "mount fail-closed (s3_reject_versioned_bucket=true)",
                cfg_.s3_bucket, vr);
            if (vr == -EACCES || vr == -EPERM) {
              versioning_check_result_.store(vr, std::memory_order_release);
            }
            return vr;
          }
        } else if (cached_vr < 0) {
          return cached_vr;
        }
      }
      if (pe_out) {
        pe_out->reachable = true;
        pe_out->versioning_checked =
            cfg_.s3_reject_versioned_bucket &&
            (versioning_check_result_.load(std::memory_order_acquire) != 0);
        pe_out->bucket_versioned =
            (versioning_check_result_.load(std::memory_order_acquire) < 0);
        pe_out->last_err = 0;
        pe_out->region = cfg_.s3_region;
        pe_out->ttl_ms = probe_cfg.cache_ttl_sec * 1000ULL;
      }
      return 0;
    };

    InitProbeEntry resolved_probe;
    int probe_rc = 0;
    // P27 (P1-11) + P35-11 + P42-1: Enqueue with real CancelToken and propagate
    // queue-saturation -EAGAIN / deadline -ETIMEDOUT cleanly.
    PrefixPreparationDeadlineQueue::global().start_watchdog(200);
    const uint64_t prep_deadline_ms =
        static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count()) +
        15000ULL;
    int enq_rc = PrefixPreparationDeadlineQueue::global().enqueue(
        cfg_.s3_bucket, cfg_.s3_prefix, prep_deadline_ms,
        [prep_cancel, prep_timed_out](int err) {
          if (err < 0) {
            if (err == -ETIMEDOUT) {
              prep_timed_out->store(true, std::memory_order_release);
            }
            prep_cancel->cancel();
          }
        });
    if (enq_rc < 0) {
      return enq_rc;
    }
    if (first_probe) {
      // P24 (P1-7): Single-flight coalesced cold-mount probe with short
      // connect/request timeouts (1s / 4s) and 3-hour positive cache.
      probe_rc = InitProbeCache::global().lookup_or_probe(
          probe_key, run_live_probe, &resolved_probe, /*override_now_ms=*/0,
          /*require_versioning_checked=*/cfg_.s3_reject_versioned_bucket);
    } else {
      probe_rc = run_live_probe(&resolved_probe);
      if (probe_rc == 0) {
        InitProbeCache::global().record(probe_key, resolved_probe);
      } else {
        InitProbeCache::global().record_failure(probe_key);
      }
    }
    if (probe_rc < 0) {
      (void)PrefixPreparationDeadlineQueue::global().complete_prefix(
          cfg_.s3_bucket, cfg_.s3_prefix, probe_rc);
      (void)PrefixPreparationDeadlineQueue::global().expire_overdue();
      return probe_rc;
    }
    if (cfg_.s3_reject_versioned_bucket && resolved_probe.bucket_versioned) {
      (void)PrefixPreparationDeadlineQueue::global().complete_prefix(
          cfg_.s3_bucket, cfg_.s3_prefix, -EPERM);
      (void)PrefixPreparationDeadlineQueue::global().expire_overdue();
      return -EPERM;
    }
    (void)PrefixPreparationDeadlineQueue::global().complete_prefix(
        cfg_.s3_bucket, cfg_.s3_prefix, 0);

    DriveItem root;
    root.id = "/";
    root.name = "";
    root.parent_id = "";
    root.is_dir = true;
    root.size = 0;
    time_t now = time(nullptr);
    root.mtime = timespec{now, 0};
    root.btime = root.mtime;
    // P60 (N-P1-11) + P75 (G71-P1-06): When mounted on a bucket prefix,
    // support conditional prefix marker creation (`PUT <prefix>/` with
    // `If-None-Match: *` / `x-tos-forbid-overwrite: true`, treating 412/409 as
    // already-exists) without an extra synchronous HEAD probe when creating a
    // missing prefix marker, and track prefix_ready_state_ cleanly.
    if (!cfg_.s3_prefix.empty()) {
      const std::string pkey = item_id_to_key("/");
      auto hydrate_prefix_head = [&]() {
        HttpResponse hresp;
        int hr = send_s3(HttpMethod::kHead, pkey, /*bucket_only=*/false, {}, {},
                         {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                         /*allow_unsigned=*/false, nullptr, &hresp, 0, 0,
                         nullptr, 0, S3SseScope::kObjectData);
        if (hr == 0 && hresp.ok()) {
          bool hdr_err = false;
          DriveItem hydrated = item_from_head("/", "", "", hresp, &hdr_err,
                                              /*allow_missing_dir_cl=*/true);
          if (!hdr_err) {
            hydrated.is_dir = true;
            hydrated.size = 0;
            record_early_props(pkey, hydrated.version,
                               extract_preserved_pairs(hresp.headers),
                               EarlyPropOrigin::kHead);
            root = std::move(hydrated);
          }
          prefix_ready_state_.store(1, std::memory_order_release);
        } else if (hr == 0 && hresp.status == 404) {
          prefix_ready_state_.store(1, std::memory_order_release);
        } else if (hr < 0) {
          prefix_ready_state_.store(2, std::memory_order_release);
        }
      };

      const bool should_try_cond_create =
          (prefix_ready_state_.load(std::memory_order_acquire) == 0 &&
           !cfg_.trashed_only && cfg_.s3_conditional_create);
      if (should_try_cond_create) {
        std::vector<HttpHeader> put_hdrs = {
            {"Content-Type", "application/x-directory"},
            {"If-None-Match", "*"},
            {"x-amz-meta-mtime", std::to_string(now)},
            {"x-amz-meta-btime", std::to_string(now)},
        };
        const bool is_tos_ep =
            is_hns_bucket() ||
            cfg_.s3_endpoint.find("tos-") != std::string::npos ||
            cfg_.s3_endpoint.find("volces.com") != std::string::npos;
        if (is_tos_ep) {
          put_hdrs.push_back({"x-tos-forbid-overwrite", "true"});
        }
        maybe_add_storage_class(put_hdrs);
        HttpResponse presp;
        int pr = send_s3(HttpMethod::kPut, pkey, /*bucket_only=*/false, {},
                         put_hdrs, {}, nullptr, 0, 0, nullptr,
                         /*allow_retry=*/true, /*allow_unsigned=*/false,
                         nullptr, &presp, 0, 0, nullptr, 0,
                         S3SseScope::kWriteOrInit);
        if (pr == 0 && presp.ok()) {
          std::string pet = strip_etag_quotes(presp.header("ETag"));
          if (!pet.empty()) {
            root.version = pet;
            root.etag = quote_etag(pet);
            record_early_props(pkey, pet, extract_preserved_pairs(put_hdrs),
                               EarlyPropOrigin::kPut);
          }
          prefix_ready_state_.store(1, std::memory_order_release);
        } else if (pr == 0 && (presp.status == 412 || presp.status == 409)) {
          prefix_ready_state_.store(1, std::memory_order_release);
          hydrate_prefix_head();
        } else {
          hydrate_prefix_head();
        }
      } else {
        hydrate_prefix_head();
      }
    } else {
      prefix_ready_state_.store(1, std::memory_order_release);
    }
    *out = std::move(root);
    return 0;
  }



int S3Api::get_item(const std::string &id, DriveItem *out) {
    if (!out) return -EINVAL;
    SdkStageGuard stage(SdkRequestStage::kRemoteHead);
    std::string norm_id = normalize_item_id(id);
    if (norm_id == "/") return get_root(out);

    std::string_view parent_sv, name_sv;
    split_path(norm_id, &parent_sv, &name_sv);
    std::string parent_id(parent_sv);
    std::string name(name_sv);
    const std::string key = item_id_to_key(norm_id);

    // P75 (G71-P1-04): On HNS buckets, resolve files and directories in one
    // RPC via native GetFileStatus (`GET ?stat`), performing supplementary HEAD
    // hydration for non-directory user metadata when not already cached.
    if (is_hns_bucket()) {
      DriveItem stat_item;
      int sr = get_file_status_native(norm_id, &stat_item);
      if (sr == 0) {
        if (!stat_item.is_dir) {
          HttpResponse hresp;
          int hr = send_s3(HttpMethod::kHead, key, /*bucket_only=*/false, {},
                           {}, {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                           /*allow_unsigned=*/false, nullptr, &hresp, 0, 0,
                           nullptr, 0, S3SseScope::kObjectData);
          if (hr == 0 && hresp.ok()) {
            bool hdr_err = false;
            DriveItem hydrated = item_from_head(
                norm_id, parent_id, name, hresp, &hdr_err,
                /*allow_missing_dir_cl=*/false);
            if (!hdr_err) {
              record_early_props(
                  key, hydrated.version,
                  extract_preserved_pairs(hresp.headers),
                  response_is_versioned_object(hresp)
                      ? EarlyPropOrigin::kSynthetic
                      : EarlyPropOrigin::kHead);
              *out = std::move(hydrated);
              return 0;
            }
          }
        }
        *out = std::move(stat_item);
        return 0;
      }
      if (sr == -ENOENT) return -ENOENT;
      if (sr != -EOPNOTSUPP && sr != -ENOTSUP) return sr;
    }

    // 1. Check exact file object via HEAD.
    HttpResponse resp;
    int r = send_s3(HttpMethod::kHead, key, /*bucket_only=*/false, {}, {}, {},
                    nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, nullptr, &resp, 0, 0, nullptr, 0,
                    S3SseScope::kObjectData);
    if (r < 0) return r;
    if (resp.ok()) {
      bool hdr_err = false;
      *out = item_from_head(norm_id, parent_id, name, resp, &hdr_err,
                            /*allow_missing_dir_cl=*/false);
      if (hdr_err) return -EIO;
      // P27 (P1-4): Cache preserved HTTP headers from HEAD so immediate
      // setxattr/removexattr/set_mtime/upload_replace skips a duplicate HEAD!
      record_early_props(
          key, out->version, extract_preserved_pairs(resp.headers),
          response_is_versioned_object(resp) ? EarlyPropOrigin::kSynthetic
                                             : EarlyPropOrigin::kHead);
      return 0;
    }
    if (resp.status != 404) {
      return map_s3_error("HEAD", key, resp);
    }

    // 2. Fall back to checking whether key + "/" is a folder marker or
    // implicit prefix with >= 1 child object.
    return probe_folder(norm_id, parent_id, name, key + "/", out);
  }



int S3Api::find_children(const std::string &parent_id, std::string_view name,
                    std::vector<DriveItem> *out) {
    if (!out) return -EINVAL;
    out->clear();
    if (name.empty()) return 0;

    std::string norm_parent = normalize_item_id(parent_id);
    std::string child_id = join_item_id(norm_parent, name);
    DriveItem item;
    int r = get_item(child_id, &item);
    if (r == -ENOENT) return 0;
    if (r < 0) return r;
    out->push_back(std::move(item));
    return 0;
  }



int S3Api::list_children(const std::string &parent_id, std::vector<DriveItem> *out,
                    std::string *page_token, int page_size) {
    if (!out) return -EINVAL;
    // P75 (G71-P1-09): Isolate interactive readdir concurrency from background
    // directory rename workers via DirectoryRenamePool::ScopedReaddirSlot.
    DirectoryRenamePool::ScopedReaddirSlot rd_slot(
        &DirectoryRenamePool::global());
    SdkStageGuard stage(SdkRequestStage::kRemoteList);
    std::string norm_parent = normalize_item_id(parent_id);
    std::string dir_prefix = dir_id_to_prefix(norm_parent);

    uint64_t max_keys = (page_size > 0) ? static_cast<uint64_t>(page_size)
                                        : cfg_.list_chunk;
    max_keys = std::clamp<uint64_t>(max_keys, 1, 1000);

    std::vector<std::pair<std::string, std::string>> query = {
        {"list-type", "2"},
        {"delimiter", "/"},
        {"encoding-type", "url"},
        {"max-keys", std::to_string(max_keys)},
    };
    if (!dir_prefix.empty()) {
      query.emplace_back("prefix", dir_prefix);
    }
    if (page_token && !page_token->empty()) {
      query.emplace_back("continuation-token", *page_token);
    }
    // P67 (G63-P1-03): Request inline user metadata (`fetch-meta=true`) on TOS/HNS
    // buckets so cold listings surface real symlink/special-file/hardlink attrs.
    const bool is_tos_ep =
        (cfg_.s3_endpoint.find("tos-") != std::string::npos ||
         cfg_.s3_endpoint.find("volces.com") != std::string::npos);
    if (is_hns_bucket() || is_tos_ep) {
      query.emplace_back("fetch-meta", "true");
    }

    HttpResponse resp;
    int r = send_s3(HttpMethod::kGet, "", /*bucket_only=*/true, query, {}, {},
                    nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, nullptr, &resp, 0, 0, nullptr, 0,
                    S3SseScope::kNone);
    if (r < 0) return r;
    if (!resp.ok()) {
      return map_s3_error("GET", dir_prefix, resp);
    }

    S3ListV2Result parsed;
    if (!s3_parse_list_v2_xml(resp.body, &parsed)) {
      LOG_ERROR("s3: failed to parse ListObjectsV2 XML for prefix '`'",
                dir_prefix);
      return -EIO;
    }

    std::unordered_set<std::string> seen_dirs;
    time_t now = time(nullptr);

    for (const auto &cp : parsed.common_prefixes) {
      if (cp.size() <= dir_prefix.size() ||
          cp.compare(0, dir_prefix.size(), dir_prefix) != 0) {
        continue;
      }
      std::string rel = cp.substr(dir_prefix.size());
      while (!rel.empty() && rel.back() == '/') rel.pop_back();
      if (rel.empty() || rel.find('/') != std::string::npos) continue;
      if (!seen_dirs.insert(rel).second) continue;

      DriveItem d;
      d.id = join_item_id(norm_parent, rel);
      d.name = rel;
      d.parent_id = norm_parent;
      d.is_dir = true;
      d.size = 0;
      d.mtime = timespec{now, 0};
      d.btime = d.mtime;
      out->push_back(std::move(d));
    }

    for (const auto &obj : parsed.objects) {
      if (obj.key == dir_prefix) continue;  // Skip self directory marker.
      if (obj.key.size() <= dir_prefix.size() ||
          obj.key.compare(0, dir_prefix.size(), dir_prefix) != 0) {
        continue;
      }
      std::string rel = obj.key.substr(dir_prefix.size());
      if (rel.empty()) continue;
      if (rel.back() == '/') {
        rel.pop_back();
        if (rel.empty() || rel.find('/') != std::string::npos) continue;
        if (!seen_dirs.insert(rel).second) continue;
        DriveItem d;
        d.id = join_item_id(norm_parent, rel);
        d.name = rel;
        d.parent_id = norm_parent;
        d.is_dir = true;
        d.size = 0;
        d.mtime = obj.mtime.tv_sec > 0 ? obj.mtime : timespec{now, 0};
        d.btime = d.mtime;
        out->push_back(std::move(d));
        continue;
      }
      if (rel.find('/') != std::string::npos) continue;

      DriveItem f;
      f.id = join_item_id(norm_parent, rel);
      f.name = rel;
      f.parent_id = norm_parent;
      f.is_dir = false;
      f.size = obj.size;
      f.mtime = obj.mtime;
      f.btime = obj.mtime;
      f.version = obj.etag;
      f.etag = quote_etag(obj.etag);
      if (is_hex_md5(obj.etag)) {
        f.content_hash = to_lower_ascii(obj.etag);
      }
      // P20 (P0-8) + P67 (G63-P1-03): Hydrate symlink / special-file / hardlink
      // attributes from inline `<UserMeta>` (`fetch-meta=true`) AND
      // EarlyHttpPropertiesCache so cold listings surface real d_type & size!
      auto apply_meta_kv = [&](std::string_view k, std::string_view v) {
        std::string low = to_lower_ascii(k);
        if (low == "x-amz-meta-ossfs-symlink" ||
            low == "x-tos-meta-ossfs-symlink") {
          if (v == "1") f.is_symlink = true;
        } else if ((low == "x-amz-meta-ossfs-symlink-target" ||
                    low == "x-tos-meta-ossfs-symlink-target" ||
                    low == "x-tos-symlink-target") &&
                   !v.empty()) {
          f.is_symlink = true;
          f.symlink_target = s3_url_decode(v, false);
          if (f.size == 0) f.size = f.symlink_target.size();
        } else if (low == "x-amz-meta-ossfs-mode" ||
                   low == "x-tos-meta-ossfs-mode") {
          uint64_t m = 0;
          if (parse_u64_sv(v, &m) &&
              is_valid_st_mode(static_cast<uint32_t>(m & (S_IFMT | 07777ULL)))) {
            f.has_posix_mode = true;
            f.posix_mode = static_cast<uint32_t>(m & (S_IFMT | 07777ULL));
            if (S_ISLNK(f.posix_mode)) f.is_symlink = true;
          }
        } else if (low == "x-amz-meta-ossfs-hardlink-role") {
          f.hardlink_role.assign(v.data(), v.size());
        } else if (low == "x-amz-meta-ossfs-hardlink-anchor") {
          f.hardlink_anchor.assign(v.data(), v.size());
        } else if (low == "x-amz-meta-ossfs-hardlink-group") {
          f.hardlink_group.assign(v.data(), v.size());
        } else if (low == "x-amz-meta-ossfs-hardlink-size" && f.size == 0) {
          uint64_t hl_sz = 0;
          if (parse_u64_sv(v, &hl_sz)) f.size = hl_sz;
        }
      };
      for (const auto &um : obj.user_meta) {
        apply_meta_kv(um.first, um.second);
      }
      std::vector<EarlyHttpPropertiesCache::HeaderPair> cached_hdrs;
      if (early_http_props_.get(obj.key, obj.etag, &cached_hdrs)) {
        for (const auto &kv : cached_hdrs) {
          apply_meta_kv(kv.first, kv.second);
        }
      }
      out->push_back(std::move(f));
    }

    if (page_token) {
      if (parsed.is_truncated && !parsed.next_continuation_token.empty()) {
        *page_token = parsed.next_continuation_token;
      } else {
        page_token->clear();
      }
    }
    return 0;
  }



ssize_t S3Api::download(const DriveItem &item, uint64_t offset, uint64_t size,
                   ResponseSink *sink) {
    if (!sink) return -EINVAL;
    if (size == 0 || item.size == 0 || offset >= item.size) return 0;

    const uint64_t want = std::min<uint64_t>(size, item.size - offset);
    // P16-C1 (Anchor/Alias hardlink): 0-byte pointer aliases redirect reads
    // transparently to their data-bearing anchor object key. Skip If-Match
    // because the alias object's ETag is the empty-body MD5, not the anchor's.
    const bool is_alias_redirect =
        (item.hardlink_role == "alias" && !item.hardlink_anchor.empty());
    const std::string key =
        is_alias_redirect ? item.hardlink_anchor
                          : item_id_to_key(normalize_item_id(item.id));
    std::vector<HttpHeader> hdrs;
    hdrs.push_back(
        {"Range", "bytes=" + std::to_string(offset) + "-" +
                      std::to_string(offset + want - 1)});
    const bool use_if_match =
        !is_alias_redirect && cfg_.s3_conditional_read &&
        !item.version.empty() &&
        !is_synthetic_hash_etag(item.version) &&
        item.version.compare(0, 6, "local:") != 0;
    if (use_if_match) {
      hdrs.push_back({"If-Match", quote_etag(item.version)});
    }
    const S3ChecksumMode csum_mode = parse_s3_checksum_mode(cfg_.s3_checksum_mode);
    const bool request_csum = (csum_mode != S3ChecksumMode::kNone);
    const bool full_object_get = (offset == 0 && want == item.size);
    if (request_csum) {
      hdrs.push_back({"x-amz-checksum-mode", "ENABLED"});
    }

    struct ChecksumVerifySink final : public ResponseSink {
      ResponseSink *inner = nullptr;
      S3IncrementalChecksum hasher;
      bool track_crc64ecma = false;
      uint64_t crc64ecma_val = 0;
      void *last_direct_buf = nullptr;
      ChecksumVerifySink(ResponseSink *s, S3ChecksumMode m, bool track_ecma)
          : inner(s), hasher(m), track_crc64ecma(track_ecma) {}
      ssize_t write(const void *buf, size_t n) override {
        ssize_t r = inner ? inner->write(buf, n) : static_cast<ssize_t>(n);
        if (r > 0) {
          if (hasher.mode() != S3ChecksumMode::kNone) {
            hasher.update(buf, static_cast<size_t>(r));
          }
          if (track_crc64ecma) {
            crc64ecma_val = crc64ecma(buf, static_cast<size_t>(r), crc64ecma_val);
          }
        }
        return r;
      }
      bool next_writable_span(void **buf, size_t *len) override {
        if (!inner) return false;
        if (!inner->next_writable_span(buf, len)) return false;
        last_direct_buf = *buf;
        return true;
      }
      void advance_written(size_t n) override {
        if (last_direct_buf != nullptr && n > 0) {
          if (hasher.mode() != S3ChecksumMode::kNone) {
            hasher.update(last_direct_buf, n);
          }
          if (track_crc64ecma) {
            crc64ecma_val = crc64ecma(last_direct_buf, n, crc64ecma_val);
          }
          last_direct_buf = static_cast<uint8_t *>(last_direct_buf) + n;
        }
        if (inner) inner->advance_written(n);
      }
      void reset() override {
        last_direct_buf = nullptr;
        hasher = S3IncrementalChecksum(hasher.mode());
        crc64ecma_val = 0;
        if (inner) inner->reset();
      }
    };
    std::unique_ptr<ChecksumVerifySink> csum_sink;
    ResponseSink *use_sink = sink;
    if (request_csum || full_object_get) {
      csum_sink = std::make_unique<ChecksumVerifySink>(sink, csum_mode,
                                                       full_object_get);
      use_sink = csum_sink.get();
    }

    HttpResponse resp;
    int r = send_s3(HttpMethod::kGet, key, /*bucket_only=*/false, {}, hdrs, {},
                    nullptr, 0, 0, use_sink, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, nullptr, &resp, 0, 0, nullptr, 0,
                    S3SseScope::kObjectData);
    if (r < 0) return r;
    if (resp.status == 412) {
      if (provider_shared_) {
        provider_shared_->s3_conditional_read_stale.fetch_add(
            1, std::memory_order_relaxed);
      }
      return -ESTALE;
    }
    if (resp.status == 416) {
      // P20 (P0-7): Always signal -ESTALE on 416 RangeNotSatisfiable so caller
      // invalidates stale id_cache metadata and propagates the new shrunken ETag
      // instead of silently returning 0 with an outdated ETag.
      if (provider_shared_) {
        provider_shared_->s3_conditional_read_stale.fetch_add(
            1, std::memory_order_relaxed);
      }
      return -ESTALE;
    }
    if (!resp.ok()) {
      return map_s3_error("GET", key, resp);
    }
    // P33-7 (TosFuse cold-alias-metadata): When serving an alias read via
    // anchor redirect, verify the live GET response headers still confirm this
    // anchor belongs to the alias's hardlink group and claims this alias.
    if (is_alias_redirect && !item.hardlink_group.empty()) {
      const std::string live_gid(
          resp.header("x-amz-meta-ossfs-hardlink-group"));
      if (live_gid != item.hardlink_group) {
        invalidate_early_props(key);
        LOG_WARN("s3 alias download rejected: anchor ` group mismatch (` vs `)",
                 key, live_gid, item.hardlink_group);
        return -ESTALE;
      }
      const std::string live_refs_raw(
          resp.header("x-amz-meta-ossfs-hardlink-refs"));
      if (!live_refs_raw.empty()) {
        const std::string alias_norm = normalize_item_id(item.id);
        const std::string alias_key = item_id_to_key(alias_norm);
        bool claimed = false;
        size_t pos = 0;
        while (pos <= live_refs_raw.size()) {
          size_t comma = live_refs_raw.find(',', pos);
          std::string tok =
              s3_url_decode(live_refs_raw.substr(pos, comma - pos), false);
          if (tok == alias_norm || tok == alias_key ||
              ("/" + tok) == alias_norm) {
            claimed = true;
            break;
          }
          if (comma == std::string::npos) break;
          pos = comma + 1;
        }
        if (!claimed) {
          invalidate_early_props(key);
          LOG_WARN("s3 alias download rejected: anchor ` no longer claims `",
                   key, alias_norm);
          return -ESTALE;
        }
      }
    }

    uint64_t drift_total = 0;
    std::string reason;
    int vr = validate_range_response(resp, offset, want, item.size,
                                     &drift_total, &reason);
    if (vr < 0) {
      LOG_ERROR("s3 range validation failed for `: `", key, reason);
      return vr;
    }
    // P46-5: Enforce strict singleton_header() checks on ETag and checksum
    // headers so duplicate/conflicting headers always fail closed with -EIO.
    std::string_view etag_sv;
    if (!resp.singleton_header("ETag", &etag_sv)) {
      LOG_ERROR("s3 GET duplicate ETag header for `", key);
      return -EIO;
    }
    // P46-5 + P52 (P1-15) + P72 (G71-P0-16): Hoist obj_total and
    // covers_full_object ABOVE CRC64-ECMA verification so when a remote object
    // grew and S3 returns a partial 206 Range response with whole-object CRC64,
    // we do NOT falsely fail CRC64 comparison against the pre-request size!
    const uint64_t obj_total = drift_total > 0 ? drift_total : item.size;
    const bool covers_full_object =
        (resp.status == 200) || (offset == 0 && resp.sink_bytes == obj_total);
    auto check_crc64ecma_hdr = [&](const char *hdr_name) -> int {
      std::string_view crc_sv;
      if (!resp.singleton_header(hdr_name, &crc_sv)) {
        LOG_ERROR("s3 GET duplicate ` header for `", hdr_name, key);
        return -EIO;
      }
      if (!crc_sv.empty()) {
        uint64_t parsed_crc = 0;
        if (!parse_u64_sv(crc_sv, &parsed_crc)) {
          LOG_ERROR("s3 GET malformed ` header '`' for `", hdr_name, crc_sv,
                    key);
          return -EIO;
        }
        if (covers_full_object && csum_sink && csum_sink->track_crc64ecma &&
            csum_sink->crc64ecma_val != parsed_crc) {
          LOG_ERROR("s3 GET ` mismatch for `: computed=` server=`", hdr_name,
                    key, csum_sink->crc64ecma_val, parsed_crc);
          return -EIO;
        }
      }
      return 0;
    };
    if (check_crc64ecma_hdr("x-oss-hash-crc64ecma") < 0 ||
        check_crc64ecma_hdr("x-tos-hash-crc64ecma") < 0) {
      return -EIO;
    }
    if (request_csum && csum_sink) {
      std::string_view srv_csum;
      if (!resp.singleton_header(s3_checksum_header_name(csum_mode),
                                 &srv_csum)) {
        LOG_ERROR("s3 GET duplicate checksum header ` for `",
                  s3_checksum_header_name(csum_mode), key);
        return -EIO;
      }
      if (resp.sink_bytes > 0) {
        if (covers_full_object && !srv_csum.empty() &&
            srv_csum.find('-') == std::string_view::npos) {
          std::string local_b64 = csum_sink->hasher.finalize_base64();
          if (srv_csum != local_b64) {
            LOG_ERROR(
                "s3 checksum mismatch on GET `: mode=` expected=` actual=`",
                key, s3_checksum_mode_name(csum_mode), srv_csum, local_b64);
            return -EIO;
          }
        }
      }
    }
    return static_cast<ssize_t>(resp.sink_bytes);
  }



int S3Api::create_folder(const std::string &parent_id, std::string_view name,
                    DriveItem *out) {
    if (name.empty()) return -EINVAL;
    std::string norm_parent = normalize_item_id(parent_id);
    std::string child_id = join_item_id(norm_parent, name);
    std::string marker_key = item_id_to_key(child_id) + "/";

    const time_t now = time(nullptr);
    std::vector<HttpHeader> hdrs = {
        {"Content-Type", "application/x-directory"},
        {"x-amz-meta-mtime", std::to_string(now)},
        {"x-amz-meta-btime", std::to_string(now)},
    };
    maybe_add_storage_class(hdrs);
    if (cfg_.s3_conditional_create) {
      hdrs.push_back({"If-None-Match", "*"});
    }
    HttpResponse resp;
    int r = send_s3(HttpMethod::kPut, marker_key, /*bucket_only=*/false, {},
                    hdrs, {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, nullptr, &resp, 0, 0, nullptr, 0,
                    S3SseScope::kWriteOrInit);
    if (r < 0) return r;
    if (!resp.ok()) {
      if (resp.status == 412 && cfg_.s3_conditional_create) {
        return -EEXIST;
      }
      return map_s3_error("PUT", marker_key, resp);
    }
    if (out) {
      DriveItem d;
      d.id = child_id;
      d.name = std::string(name);
      d.parent_id = norm_parent;
      d.is_dir = true;
      d.size = 0;
      d.mtime = timespec{now, 0};
      d.btime = d.mtime;
      d.storage_class = cfg_.s3_storage_class;
      *out = std::move(d);
    }
    return 0;
  }



  // P18 (P1-1) / P20 (P0-8): S3 POSIX symlink object creation with conditional
  // `If-None-Match: *` cold-overwrite protection, >1 KiB long-target body
  // fallback (avoiding S3 2 KiB user-metadata ceiling), and uid/gid persistence.
int S3Api::create_symlink(const std::string &parent_id, std::string_view name,
                     std::string_view target, DriveItem *out) {
    if (name.empty() || target.empty()) return -EINVAL;
    std::string norm_parent = normalize_item_id(parent_id);
    std::string child_id = join_item_id(norm_parent, name);
    std::string key = item_id_to_key(child_id);
    const time_t now = time(nullptr);
    const bool native_mode =
        ascii_equals_ignore_case(cfg_.s3_symlink_mode, "native");
    const std::string encoded_target = url_encode(target, /*keep_slash=*/false);
    // S3 user-defined metadata total header size limit is 2 KiB; keep the
    // encoded target header <= 1024 B and fall back to object body for longer
    // paths (up to PATH_MAX 4096 B).
    const bool target_in_header = (encoded_target.size() <= 1024);
    const uint32_t cur_uid = static_cast<uint32_t>(::geteuid());
    const uint32_t cur_gid = static_cast<uint32_t>(::getegid());
    std::vector<HttpHeader> hdrs = {
        {"Content-Type", "application/x-symlink"},
        {"If-None-Match", "*"},
        {"x-amz-meta-ossfs-symlink", "1"},
        {"x-amz-meta-ossfs-mode",
         std::to_string(static_cast<uint32_t>(S_IFLNK | 0777))},
        {"x-amz-meta-ossfs-uid", std::to_string(cur_uid)},
        {"x-amz-meta-ossfs-gid", std::to_string(cur_gid)},
        {"x-amz-meta-mtime", std::to_string(now)},
        {"x-amz-meta-btime", std::to_string(now)},
    };
    if (target_in_header) {
      hdrs.push_back({"x-amz-meta-ossfs-symlink-target", encoded_target});
    }
    if (native_mode && target_in_header) {
      hdrs.push_back({"x-amz-meta-ossfs-symlink-mode", "native"});
    }
    maybe_add_storage_class(hdrs);
    std::string body =
        (native_mode && target_in_header) ? std::string{} : std::string(target);
    HttpResponse resp;
    int r = -1;
    // P67 (G63-P1-02): In native symlink mode, attempt true TOS/OSS native
    // `PUT /<key>?symlink` (`x-tos-symlink-target`) first when supported,
    // falling back cleanly to metadata-tagged PutObject on 400/405/501.
    if (native_mode && target_in_header &&
        native_symlink_support_.load(std::memory_order_acquire) >= 0) {
      std::vector<HttpHeader> nat_hdrs = hdrs;
      nat_hdrs.push_back({"x-tos-symlink-target", encoded_target});
      nat_hdrs.push_back({"x-tos-forbid-overwrite", "true"});
      int nr = send_s3(HttpMethod::kPut, key, /*bucket_only=*/false,
                       {{"symlink", ""}}, nat_hdrs, {}, nullptr, 0, 0, nullptr,
                       /*allow_retry=*/true, /*allow_unsigned=*/true, nullptr,
                       &resp, 0, 0, nullptr, 0, S3SseScope::kWriteOrInit);
      if (nr == 0 && resp.ok()) {
        native_symlink_support_.store(1, std::memory_order_release);
        r = 0;
      } else if (nr == 0 && (resp.status == 412 || resp.status == 409)) {
        return -EEXIST;
      } else if (nr == 0 && (resp.status == 400 || resp.status == 405 ||
                             resp.status == 501)) {
        native_symlink_support_.store(-1, std::memory_order_release);
        resp.clear();
      } else {
        return (nr < 0) ? nr : map_s3_error("PUT", key, resp);
      }
    }
    if (r != 0) {
      r = send_s3(HttpMethod::kPut, key, /*bucket_only=*/false, {}, hdrs, body,
                  nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                  /*allow_unsigned=*/true, nullptr, &resp, 0, 0, nullptr, 0,
                  S3SseScope::kWriteOrInit);
    }
    if (r < 0) return r;
    if (!resp.ok()) {
      if (resp.status == 412) return -EEXIST;
      return map_s3_error("PUT", key, resp);
    }
    std::string put_etag = strip_etag_quotes(resp.header("ETag"));
    record_early_props(key, put_etag, extract_preserved_pairs(hdrs),
                       EarlyPropOrigin::kPut);
    if (out) {
      DriveItem it;
      it.id = child_id;
      it.parent_id = norm_parent;
      it.name = std::string(name);
      it.is_dir = false;
      it.is_symlink = true;
      it.symlink_target = std::string(target);
      it.size = target.size();
      it.version = put_etag;
      it.etag = quote_etag(put_etag);
      it.mtime = timespec{now, 0};
      it.btime = it.mtime;
      it.has_posix_mode = true;
      it.posix_mode = static_cast<uint32_t>(S_IFLNK | 0777);
      it.has_posix_uid = true;
      it.posix_uid = cur_uid;
      it.has_posix_gid = true;
      it.posix_gid = cur_gid;
      it.user_xattrs_loaded = true;
      it.storage_class = cfg_.s3_storage_class;
      *out = std::move(it);
    }
    return 0;
  }



  // P18 (P1-1) / P20 (P0-8): S3 POSIX special file (FIFO/socket/char/block)
  // with conditional `If-None-Match: *` preventing silent cold-object overwrite.
int S3Api::create_special_file(const std::string &parent_id, std::string_view name,
                          mode_t mode, dev_t rdev, uid_t uid, gid_t gid,
                          DriveItem *out) {
    if (name.empty()) return -EINVAL;
    std::string norm_parent = normalize_item_id(parent_id);
    std::string child_id = join_item_id(norm_parent, name);
    std::string key = item_id_to_key(child_id);
    const time_t now = time(nullptr);
    std::vector<HttpHeader> hdrs = {
        {"Content-Type", "application/x-special"},
        {"If-None-Match", "*"},
        {"x-amz-meta-ossfs-mode",
         std::to_string(static_cast<uint32_t>(mode & (S_IFMT | 07777)))},
        {"x-amz-meta-ossfs-rdev", std::to_string(static_cast<uint64_t>(rdev))},
        {"x-amz-meta-ossfs-uid", std::to_string(static_cast<uint32_t>(uid))},
        {"x-amz-meta-ossfs-gid", std::to_string(static_cast<uint32_t>(gid))},
        {"x-amz-meta-mtime", std::to_string(now)},
        {"x-amz-meta-btime", std::to_string(now)},
    };
    maybe_add_storage_class(hdrs);
    HttpResponse resp;
    int r = send_s3(HttpMethod::kPut, key, /*bucket_only=*/false, {}, hdrs, {},
                    nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, nullptr, &resp, 0, 0, nullptr, 0,
                    S3SseScope::kWriteOrInit);
    if (r < 0) return r;
    if (!resp.ok()) {
      if (resp.status == 412) return -EEXIST;
      return map_s3_error("PUT", key, resp);
    }
    std::string put_etag = strip_etag_quotes(resp.header("ETag"));
    record_early_props(key, put_etag, extract_preserved_pairs(hdrs),
                       EarlyPropOrigin::kPut);
    if (out) {
      DriveItem it;
      it.id = child_id;
      it.parent_id = norm_parent;
      it.name = std::string(name);
      it.is_dir = false;
      it.size = 0;
      it.version = put_etag;
      it.etag = quote_etag(put_etag);
      it.mtime = timespec{now, 0};
      it.btime = it.mtime;
      it.has_posix_mode = true;
      it.posix_mode = static_cast<uint32_t>(mode & (S_IFMT | 07777));
      it.has_posix_rdev = true;
      it.posix_rdev = static_cast<uint64_t>(rdev);
      it.has_posix_uid = true;
      it.posix_uid = static_cast<uint32_t>(uid);
      it.has_posix_gid = true;
      it.posix_gid = static_cast<uint32_t>(gid);
      it.user_xattrs_loaded = true;
      it.storage_class = cfg_.s3_storage_class;
      *out = std::move(it);
    }
    return 0;
  }



int S3Api::get_dir_metadata(const std::string &dir_id, DriveItem *out) {
    if (!out) return -EINVAL;
    std::string norm_id = normalize_item_id(dir_id);
    if (norm_id == "/" && cfg_.s3_prefix.empty()) return -EOPNOTSUPP;
    std::string_view parent_sv, name_sv;
    if (norm_id != "/") {
      split_path(norm_id, &parent_sv, &name_sv);
    }
    std::string key = (norm_id == "/") ? item_id_to_key("/")
                                       : (item_id_to_key(norm_id) + "/");
    HttpResponse resp;
    int r = send_s3(HttpMethod::kHead, key, /*bucket_only=*/false, {}, {}, {},
                    nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, nullptr, &resp, 0, 0, nullptr, 0,
                    S3SseScope::kObjectData);
    if (r < 0) return r;
    if (!resp.ok()) return map_s3_error("HEAD", key, resp);
    bool hdr_err = false;
    *out = item_from_head(norm_id, std::string(parent_sv), std::string(name_sv),
                          resp, &hdr_err, /*allow_missing_dir_cl=*/true);
    if (hdr_err) return -EIO;
    // P27 (P1-4): Cache preserved HTTP headers from directory HEAD to eliminate
    // duplicate HEAD on directory setxattr/removexattr/set_mtime!
    record_early_props(key, out->version,
                       extract_preserved_pairs(resp.headers),
                       EarlyPropOrigin::kHead);
    out->is_dir = true;
    out->size = 0;
    return 0;
  }



int S3Api::upload_replace(const DriveItem &item, UploadSource *src, DriveItem *out,
                     UploadSessionState *state,
                     const std::string *expected_version) {
    std::string norm_id = normalize_item_id(item.id);
    if (norm_id == "/") return -EISDIR;
    std::string_view parent_sv, name_sv;
    split_path(norm_id, &parent_sv, &name_sv);
    std::vector<HttpHeader> preserved;
    if (cfg_.s3_preserve_http_meta_on_replace) {
      int phr = fetch_preserved_http_headers(
          item_id_to_key(norm_id), state ? state->cancel_token : nullptr,
          &preserved, item.version);
      if (phr < 0) return phr;
    }
    // P60 (N-P1-14): Honor expected_version with conditional S3 headers
    // (`If-None-Match: *` for exclusive create or `If-Match` for CAS replace).
    if (expected_version && !expected_version->empty()) {
      if (*expected_version == "*") {
        preserved.push_back({"If-None-Match", "*"});
      } else if (expected_version->compare(0, 6, "local:") != 0) {
        preserved.push_back({"If-Match", quote_etag(*expected_version)});
      }
    }
    return upload_object(norm_id, std::string(parent_sv), name_sv, src, out,
                         state, preserved);
  }



int S3Api::copy(const DriveItem &src, const std::string &dst_parent_id,
           std::string_view dst_name, DriveItem *out) {
    if (src.is_dir) return -EISDIR;
    if (dst_name.empty()) return -EINVAL;
    std::string norm_dst_parent = normalize_item_id(dst_parent_id);
    std::string dst_id = join_item_id(norm_dst_parent, dst_name);
    std::string src_key = item_id_to_key(normalize_item_id(src.id));
    std::string dst_key = item_id_to_key(dst_id);

    std::string copied_etag;
    struct timespec copied_mtime = src.mtime;
    RenameCopyEvidence ev;
    int r = (src.size > multipart_copy_threshold_)
                ? copy_key_multipart(src_key, dst_key, src.size, dst_name,
                                     &copied_etag, &copied_mtime, nullptr,
                                     src.version, /*if_none_match=*/false, &ev)
                : copy_single_key(src_key, dst_key, /*replace_metadata=*/false,
                                  {}, &copied_etag, &copied_mtime, src.version,
                                  /*if_none_match=*/false, &ev);
    {
      std::lock_guard<std::mutex> lk(rename_ev_mu_);
      last_rename_ev_ = ev;
      has_last_rename_ev_ = true;
    }
    if (r < 0) return r;

    if (out) {
      DriveItem dst = src;
      dst.id = dst_id;
      dst.parent_id = norm_dst_parent;
      dst.name = std::string(dst_name);
      dst.is_dir = false;
      if (!copied_etag.empty()) {
        dst.version = copied_etag;
        dst.etag = quote_etag(copied_etag);
        if (is_hex_md5(copied_etag)) {
          dst.content_hash = to_lower_ascii(copied_etag);
        }
      }
      if (copied_mtime.tv_sec > 0) dst.mtime = copied_mtime;
      *out = std::move(dst);
    }
    return 0;
  }



int S3Api::create_hardlink(const DriveItem &src, const std::string &dst_parent_id,
                      std::string_view dst_name, const std::string &group_id,
                      const std::vector<std::string> &refs, DriveItem *out,
                      bool fail_if_exists) {
    if (src.is_dir) return -EISDIR;
    if (dst_name.empty()) return -EINVAL;
    std::string norm_dst_parent = normalize_item_id(dst_parent_id);
    std::string dst_id = join_item_id(norm_dst_parent, dst_name);
    std::string src_key = item_id_to_key(normalize_item_id(src.id));
    std::string dst_key = item_id_to_key(dst_id);

    std::vector<HttpHeader> meta;
    int phr = fetch_preserved_http_headers(src_key, nullptr, &meta);
    if (phr < 0) return phr;
    meta.erase(
        std::remove_if(meta.begin(), meta.end(),
                       [](const HttpHeader &h) {
                         return ascii_equals_ignore_case(h.name, HardlinkRegistry::kHdrGroup) ||
                                ascii_equals_ignore_case(h.name, HardlinkRegistry::kHdrRole) ||
                                ascii_equals_ignore_case(h.name, HardlinkRegistry::kHdrAnchor) ||
                                ascii_equals_ignore_case(h.name, HardlinkRegistry::kHdrRefs) ||
                                ascii_equals_ignore_case(h.name, "x-amz-meta-ossfs-hardlink-size") ||
                                ascii_equals_ignore_case(h.name, "x-amz-meta-ossfs-hardlink-etag");
                       }),
        meta.end());
    if (!has_header_ci(meta, "Content-Type")) {
      meta.push_back({"Content-Type", infer_mime_type(dst_name)});
    }
    const bool is_self_retag = (src_key == dst_key);
    const std::string anchor_key =
        (!src.hardlink_anchor.empty() && src.hardlink_role == "alias")
            ? src.hardlink_anchor
            : src_key;
    if (!group_id.empty() && !refs.empty()) {
      meta.push_back({HardlinkRegistry::kHdrGroup, group_id});
      meta.push_back(
          {HardlinkRegistry::kHdrRole, is_self_retag ? "anchor" : "alias"});
      meta.push_back({HardlinkRegistry::kHdrAnchor, anchor_key});
      meta.push_back(
          {HardlinkRegistry::kHdrRefs, HardlinkRegistry::encode_refs(refs)});
      if (cfg_.s3_hardlink_anchor_alias && !is_self_retag) {
        meta.push_back({"x-amz-meta-ossfs-hardlink-size",
                        std::to_string(src.size)});
        if (!src.version.empty()) {
          meta.push_back({"x-amz-meta-ossfs-hardlink-etag", src.version});
        }
      }
    } else if (src.hardlink_role == "plain") {
      // P23 (P0-9): Explicit non-empty role tombstone so S3 gateways never
      // leave stale role metadata when demoting a lone surviving hardlink.
      meta.push_back({HardlinkRegistry::kHdrRole, "plain"});
    }
    // P16-C1 + P75 (G71-P1-10): Enforce exact URL-encoded 8 KiB wire-header
    // budget on hardlink growth, while exempting shrink/retire updates so
    // unlinking/demoting files with existing large xattrs never fails -EMLINK.
    const bool is_retire_or_shrink =
        group_id.empty() || refs.empty() || src.hardlink_role == "plain" ||
        (!fail_if_exists && !src.hardlink_refs.empty() &&
         refs.size() <= src.hardlink_refs.size());
    if (!is_retire_or_shrink) {
      std::vector<std::pair<std::string, std::string>> wire_meta;
      wire_meta.reserve(meta.size());
      for (const auto &h : meta) {
        if (to_lower_ascii(h.name).compare(0, 11, "x-amz-meta-") == 0) {
          wire_meta.emplace_back(h.name, h.value);
        }
      }
      if (!HardlinkRegistry::validate_wire_header_budget(wire_meta)) {
        return -EMLINK;
      }
    }

    std::string copied_etag;
    struct timespec copied_mtime = src.mtime;
    int r = 0;
    if (cfg_.s3_hardlink_anchor_alias && !is_self_retag && !group_id.empty()) {
      // P16-C1 / P37-3: Zero-copy 0-byte pointer alias PUT. When creating a
      // brand-new hardlink (`fail_if_exists=true`), send `If-None-Match: *` so
      // a cold existing remote object is NEVER silently overwritten.
      if (fail_if_exists) {
        meta.push_back({"If-None-Match", "*"});
      }
      HttpResponse alias_resp;
      r = send_s3(HttpMethod::kPut, dst_key, /*bucket_only=*/false, {}, meta,
                  {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                  /*allow_unsigned=*/false, nullptr, &alias_resp, 0, 0, nullptr,
                  0, S3SseScope::kWriteOrInit);
      if (r == 0 && !alias_resp.ok()) {
        if (fail_if_exists && alias_resp.status == 412) {
          r = -EEXIST;
        } else {
          r = map_s3_error("PUT", dst_key, alias_resp);
        }
      }
      // Preserve the backing anchor's data ETag on 0-byte pointer aliases
      // rather than adopting the empty-body MD5 (d41d8cd9...) of the alias
      // stub, which would poison shared-inode etag conflict checks!
      if (r == 0 && src.version.empty()) {
        copied_etag = strip_etag_quotes(alias_resp.header("ETag"));
      }
    } else {
      // P46-7: Route >5 GiB hardlink copies (including fail_if_exists=true)
      // through copy_key_multipart(..., if_none_match) instead of failing with
      // 400 EntityTooLarge on single-PUT CopyObject.
      const bool cond_no_overwrite = fail_if_exists && !is_self_retag;
      if (src.size > multipart_copy_threshold_) {
        r = copy_key_multipart(src_key, dst_key, src.size, dst_name,
                               &copied_etag, &copied_mtime, &meta,
                               /*src_etag=*/{},
                               /*if_none_match=*/cond_no_overwrite);
      } else {
        r = copy_single_key(src_key, dst_key, /*replace_metadata=*/true, meta,
                            &copied_etag, &copied_mtime, /*src_etag=*/{},
                            /*if_none_match=*/cond_no_overwrite);
      }
    }
    if (r < 0) return r;
    if (out) {
      DriveItem dst = src;
      dst.id = dst_id;
      dst.parent_id = norm_dst_parent;
      dst.name = std::string(dst_name);
      dst.is_dir = false;
      dst.hardlink_group = group_id;
      dst.hardlink_role =
          group_id.empty() ? std::string() : (is_self_retag ? "anchor" : "alias");
      dst.hardlink_anchor = group_id.empty() ? std::string() : anchor_key;
      dst.hardlink_refs = refs;
      if (!copied_etag.empty()) {
        dst.version = copied_etag;
        dst.etag = quote_etag(copied_etag);
        if (is_hex_md5(copied_etag)) {
          dst.content_hash = to_lower_ascii(copied_etag);
        }
      }
      if (copied_mtime.tv_sec > 0) dst.mtime = copied_mtime;
      *out = std::move(dst);
    }
    return 0;
  }



int S3Api::move(const DriveItem &item, const std::string &new_parent_id,
           std::string_view new_name, DriveItem *out) {
    return move_with_evidence(item, new_parent_id, new_name, out, nullptr,
                              /*no_replace=*/false);
  }

int S3Api::move_with_evidence(const DriveItem &item,
                              const std::string &new_parent_id,
                              std::string_view new_name, DriveItem *out,
                              RenameCopyEvidence *evidence_out,
                              bool no_replace) {
    if (new_name.empty()) return -EINVAL;
    SdkStageGuard stage(SdkRequestStage::kRemoteRename);
    std::string norm_src_id = normalize_item_id(item.id);
    if (norm_src_id == "/") return -EBUSY;

    std::string target_parent =
        new_parent_id.empty()
            ? (item.parent_id.empty() ? std::string("/") : item.parent_id)
            : new_parent_id;
    target_parent = normalize_item_id(target_parent);
    std::string dst_id = join_item_id(target_parent, new_name);
    if (dst_id == norm_src_id) {
      if (out) *out = item;
      return 0;
    }

    auto publish_ev = [&](const RenameCopyEvidence &cur) {
      {
        std::lock_guard<std::mutex> lk(rename_ev_mu_);
        last_rename_ev_ = cur;
        has_last_rename_ev_ = true;
      }
      if (evidence_out) *evidence_out = cur;
    };

    if (!item.is_dir) {
      const std::string src_key = item_id_to_key(norm_src_id);
      const std::string dst_key = item_id_to_key(dst_id);
      RenameCopyEvidence ev;
      ev.src_key = src_key;
      ev.dst_key = dst_key;
      ev.src_etag = item.version;
      ev.conditional_guard = no_replace;

      // P0-2 (TosFuse RenameCapabilityCache): Optionally try native server-side
      // rename (x-amz-rename-source) when enabled, caching bucket-level
      // unsupported/denied state with backoff so unsupported S3 clusters pay
      // at most one probe instead of failing on every rename.
      // P46-7: Skip native rename when `no_replace` is requested so conditional
      // `If-None-Match: *` destination protection is strictly enforced.
      const bool is_hidden_src =
          (norm_src_id.find("/.ossfs2-hidden/") != std::string::npos);
      const bool is_hidden_dst =
          (dst_id.find("/.ossfs2-hidden/") != std::string::npos);
      // P49 (P0-A25) + P64 (G63-P0-18): Allow native rename for both regular
      // and hidden moves (allow_denied_backoff only controls bucket-wide
      // AccessDenied backoff, NOT whether native rename is attempted!), support
      // no_replace via If-None-Match:*, support TOS PUT ?rename=&name= protocol,
      // and NEVER fall through to Copy+Delete on 404/409/412/500/timeout!
      const bool allow_denied_backoff = !(is_hidden_src || is_hidden_dst);
      bool native_probe_denied = false;
      bool native_used_cached_fallback = false;
      bool native_was_probe = false;
      uint64_t native_probe_gen = 0;
      RenameCapabilityCache::ProbeGuard probe_guard;
      // P72 (G71-P0-14): Always attempt native rename on HNS buckets even when
      // s3_try_native_rename defaults to false; use allow_denied_backoff in
      // RenameCapabilityCache::decide() so 10-min kUnsupported TTL expires for
      // hidden moves as well.
      const bool try_native =
          (cfg_.s3_try_native_rename && provider_shared_ != nullptr) ||
          is_hns_bucket();
      if (try_native) {
        auto dec = RenameCapabilityCache::Decision::kTryNative;
        if (!is_hns_bucket() && provider_shared_) {
          dec = provider_shared_->s3_rename_cap.decide(
              cfg_.s3_bucket, &native_was_probe, 0, &native_probe_gen,
              allow_denied_backoff);
          if (native_was_probe && allow_denied_backoff) {
            probe_guard = RenameCapabilityCache::ProbeGuard(
                &provider_shared_->s3_rename_cap, cfg_.s3_bucket,
                native_probe_gen);
          }
          if (dec == RenameCapabilityCache::Decision::kFallbackCopyDelete &&
              allow_denied_backoff) {
            native_used_cached_fallback = true;
          }
        }
        if (dec == RenameCapabilityCache::Decision::kTryNative) {
          const bool is_tos_endpoint =
              is_hns_bucket() ||
              (cfg_.s3_endpoint.find("tos-") != std::string::npos ||
               cfg_.s3_endpoint.find("volces.com") != std::string::npos);
          HttpResponse resp;
          int nr = 0;
          if (is_tos_endpoint) {
            // TOS/HNS native rename protocol: PUT /<src_key>?rename=&name=<dst_key>
            std::vector<HttpHeader> nr_hdrs;
            if (no_replace) {
              nr_hdrs.push_back({"x-tos-forbid-overwrite", "true"});
              nr_hdrs.push_back({"If-None-Match", "*"});
            }
            nr = send_s3(HttpMethod::kPut, src_key, /*bucket_only=*/false,
                         {{"rename", ""}, {"name", dst_key}}, nr_hdrs, {},
                         nullptr, 0, 0, nullptr, /*allow_retry=*/false,
                         /*allow_unsigned=*/false, nullptr, &resp, 0, 0,
                         nullptr, 0, S3SseScope::kNone);
          } else {
            std::string rename_src =
                "/" + url_encode(cfg_.s3_bucket, false) + "/" +
                url_encode(src_key, /*keep_slash=*/true);
            std::vector<HttpHeader> nr_hdrs = {
                {"x-amz-rename-source", rename_src}};
            if (no_replace) nr_hdrs.push_back({"If-None-Match", "*"});
            // Use POST /<dst>?rename (never bare PUT without ?rename= on
            // standard S3/RustFS/MinIO which treats PUT as 0-byte PutObject!).
            nr = send_s3(HttpMethod::kPost, dst_key, /*bucket_only=*/false,
                         {{"rename", ""}}, nr_hdrs, {}, nullptr, 0, 0, nullptr,
                         /*allow_retry=*/false, /*allow_unsigned=*/false,
                         nullptr, &resp, 0, 0, nullptr, 0, S3SseScope::kNone);
          }
          if (nr == 0 && resp.ok()) {
            if (allow_denied_backoff && provider_shared_) {
              provider_shared_->s3_rename_cap.record_supported(
                  cfg_.s3_bucket, native_probe_gen);
              probe_guard.disarm();
            }
            invalidate_early_props(src_key);
            invalidate_early_props(dst_key);
            std::string et = strip_etag_quotes(resp.header("ETag"));
            ev.outcome = RenameCopyEvidence::Outcome::kNativeRename;
            ev.dst_etag = et.empty() ? item.version : et;
            publish_ev(ev);
            if (out) {
              DriveItem moved = item;
              moved.id = dst_id;
              moved.parent_id = target_parent;
              moved.name = std::string(new_name);
              if (!et.empty()) {
                moved.version = et;
                moved.etag = quote_etag(et);
              }
              *out = std::move(moved);
            }
            return 0;
          }
          if (nr < 0) {
            // P64 (G63-P0-18): Network/timeout failure on native rename is
            // ambiguous — NEVER fall through to Copy+Delete (double-execution)!
            probe_guard.release();
            ev.outcome = RenameCopyEvidence::Outcome::kCopyFailed;
            ev.copy_err = nr;
            publish_ev(ev);
            return nr;
          }
          // P41-7 + P64 (G63-P0-18) + P72 (G71-P0-14): Only allow fallback to
          // Copy+Delete on explicit unsupported (405/501/unsupported 400/
          // bodyless 400/TOS EC 0017-00000604) or exact 403 AccessDenied.
          // Every other non-200 status (404/409/412/500/503) MUST return!
          static constexpr std::string_view kRenameObjectUnsupportedEc =
              "0017-00000604";
          std::string rc_code = s3_extract_error_code(resp.body);
          std::string rc_ec = s3_extract_error_ec(resp.body);
          if (rc_ec.empty()) {
            std::string_view hec = resp.header("x-tos-ec");
            rc_ec.assign(hec.data(), hec.size());
          }
          const bool explicit_unsupported_400 =
              (resp.status == 400 &&
               (rc_code.empty() || rc_code == "NotImplemented" ||
                rc_code == "MethodNotAllowed" ||
                rc_code == "UnsupportedOperation" ||
                rc_code == "InvalidAction" || rc_code == "InvalidArgument" ||
                rc_ec == kRenameObjectUnsupportedEc));
          if (resp.status == 405 || resp.status == 501 ||
              rc_ec == kRenameObjectUnsupportedEc || explicit_unsupported_400) {
            if (allow_denied_backoff && provider_shared_ && !is_hns_bucket()) {
              provider_shared_->s3_rename_cap.record_unsupported(
                  cfg_.s3_bucket, 0, native_probe_gen);
              probe_guard.disarm();
            }
          } else if (resp.status == 403 && rc_code == "AccessDenied") {
            if (allow_denied_backoff) native_probe_denied = true;
          } else {
            probe_guard.release();
            int nerr = ((resp.status == 409 || resp.status == 412) &&
                        no_replace)
                           ? -EEXIST
                           : map_s3_error(is_tos_endpoint ? "PUT" : "POST",
                                          dst_key, resp);
            ev.outcome = RenameCopyEvidence::Outcome::kCopyFailed;
            ev.copy_err = nerr;
            publish_ev(ev);
            return nerr;
          }
        }
      }
      // P67 (G63-P0-19): Enforce NativeRenameOnly fence on HNS buckets —
      // never silently degrade an atomic HNS directory/file rename to Copy+Delete!
      if (is_hns_bucket()) {
        ev.outcome = RenameCopyEvidence::Outcome::kCopyFailed;
        ev.copy_err = -EOPNOTSUPP;
        publish_ev(ev);
        return -EOPNOTSUPP;
      }
      auto hidden_op = (item.size > multipart_copy_threshold_)
                           ? RenameCapabilityCache::HiddenCopyOp::kMultipart
                           : RenameCapabilityCache::HiddenCopyOp::kSingle;
      uint64_t effective_src_size = item.size;
      if (is_hidden_dst && provider_shared_) {
        if (hidden_op == RenameCapabilityCache::HiddenCopyOp::kSingle &&
            provider_shared_->s3_rename_cap.is_hidden_copy_frozen(
                cfg_.s3_bucket, 0,
                RenameCapabilityCache::HiddenCopyOp::kSingle)) {
          // P72 (G71-P0-14): When only kSingle is frozen, HEAD src_key to
          // classify whether actual size > multipart_copy_threshold_ before
          // failing -EACCES.
          bool upgraded_to_multipart = false;
          if (!provider_shared_->s3_rename_cap.is_hidden_copy_frozen(
                  cfg_.s3_bucket, 0,
                  RenameCapabilityCache::HiddenCopyOp::kMultipart)) {
            HttpResponse head_resp;
            int hr = send_s3(HttpMethod::kHead, src_key, /*bucket_only=*/false,
                             {}, {}, {}, nullptr, 0, 0, nullptr,
                             /*allow_retry=*/true, /*allow_unsigned=*/false,
                             nullptr, &head_resp, 0, 0, nullptr, 0,
                             S3SseScope::kObjectData);
            if (hr == 0 && head_resp.ok()) {
              uint64_t real_size = 0;
              if (parse_u64_sv(head_resp.header("Content-Length"),
                               &real_size) &&
                  real_size > multipart_copy_threshold_) {
                effective_src_size = real_size;
                hidden_op = RenameCapabilityCache::HiddenCopyOp::kMultipart;
                upgraded_to_multipart = true;
              }
            }
          }
          if (!upgraded_to_multipart) {
            ev.outcome = RenameCopyEvidence::Outcome::kCopyFailed;
            ev.copy_err = -EACCES;
            publish_ev(ev);
            return -EACCES;
          }
        } else if (provider_shared_->s3_rename_cap.is_hidden_copy_frozen(
                       cfg_.s3_bucket, 0, hidden_op)) {
          ev.outcome = RenameCopyEvidence::Outcome::kCopyFailed;
          ev.copy_err = -EACCES;
          publish_ev(ev);
          return -EACCES;
        }
      }
      std::string copied_etag;
      struct timespec copied_mtime {};
      int r = (effective_src_size > multipart_copy_threshold_)
                  ? copy_key_multipart(src_key, dst_key, effective_src_size,
                                       new_name, &copied_etag, &copied_mtime,
                                       nullptr, item.version,
                                       /*if_none_match=*/no_replace, &ev)
                  : copy_single_key(src_key, dst_key,
                                    /*replace_metadata=*/false, {},
                                    &copied_etag, &copied_mtime, item.version,
                                    /*if_none_match=*/no_replace, &ev);
      // P49 (P0-A25) + P72 (G71-P0-14): If single CopyObject failed with -EFBIG,
      // HEAD src_key for authoritative size, switch hidden_op to kMultipart,
      // check kMultipart freeze first, and fall back to multipart UploadPartCopy!
      if (r == -EFBIG && effective_src_size <= multipart_copy_threshold_) {
        HttpResponse head_resp;
        int hr = send_s3(HttpMethod::kHead, src_key, /*bucket_only=*/false, {},
                         {}, {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                         /*allow_unsigned=*/false, nullptr, &head_resp, 0, 0,
                         nullptr, 0, S3SseScope::kObjectData);
        if (hr == 0 && head_resp.ok()) {
          uint64_t real_size = 0;
          if (parse_u64_sv(head_resp.header("Content-Length"), &real_size) &&
              real_size > 0) {
            hidden_op = RenameCapabilityCache::HiddenCopyOp::kMultipart;
            if (is_hidden_dst && provider_shared_ &&
                provider_shared_->s3_rename_cap.is_hidden_copy_frozen(
                    cfg_.s3_bucket, 0,
                    RenameCapabilityCache::HiddenCopyOp::kMultipart)) {
              r = -EACCES;
              ev.outcome = RenameCopyEvidence::Outcome::kCopyFailed;
              ev.copy_err = -EACCES;
            } else {
              r = copy_key_multipart(src_key, dst_key, real_size, new_name,
                                     &copied_etag, &copied_mtime, nullptr,
                                     item.version,
                                     /*if_none_match=*/no_replace, &ev);
            }
          }
        }
      }
      if (r < 0) {
        if (provider_shared_) {
          if (r == -EACCES && is_hidden_dst) {
            provider_shared_->s3_rename_cap.record_hidden_copy_denied(
                cfg_.s3_bucket, 0, 3600ULL * 1000, hidden_op);
          }
          if (!native_probe_denied && native_used_cached_fallback &&
              r == -EACCES) {
            provider_shared_->s3_rename_cap.cancel_revalidation(cfg_.s3_bucket);
          }
        }
        publish_ev(ev);
        return r;
      }
      DriveItem copied = item;
      copied.id = dst_id;
      copied.parent_id = target_parent;
      copied.name = std::string(new_name);
      copied.is_dir = false;
      if (!copied_etag.empty()) {
        copied.version = copied_etag;
        copied.etag = quote_etag(copied_etag);
        if (is_hex_md5(copied_etag)) {
          copied.content_hash = to_lower_ascii(copied_etag);
        }
      }
      if (copied_mtime.tv_sec > 0) copied.mtime = copied_mtime;
      // P29 (NEW-P0-12) + P64 (G63-P0-18): Require a non-empty ETag on ALL
      // copied objects (including 0-byte objects) before deleting src_key!
      if (copied.version.empty()) {
        LOG_ERROR("s3 move: copy returned empty ETag for dst `; "
                  "refusing to delete src `",
                  dst_id, norm_src_id);
        ev.outcome = RenameCopyEvidence::Outcome::kCopyFailed;
        ev.copy_err = -EIO;
        publish_ev(ev);
        return -EIO;
      }
      int dr = delete_single_key(src_key);
      if (dr < 0 && dr != -ENOENT) {
        LOG_ERROR(
            "s3 move: copy published dst ` but delete(src `) failed: err ` "
            "(published_before_delete_error)",
            dst_id, norm_src_id, dr);
        ev.outcome = RenameCopyEvidence::Outcome::kPublishedBeforeDeleteError;
        ev.delete_err = dr;
        publish_ev(ev);
        if (out) *out = std::move(copied);
        return dr;
      }
      ev.outcome = RenameCopyEvidence::Outcome::kPublishedAndDeleted;
      ev.delete_err = 0;
      publish_ev(ev);
      if (native_probe_denied && provider_shared_) {
        provider_shared_->s3_rename_cap.record_denied(cfg_.s3_bucket, 0,
                                                      native_probe_gen);
        probe_guard.disarm();
      }
      if (out) *out = std::move(copied);
      return 0;
    }

    // P75 (G71-P1-09): Serialize overlapping ancestor/descendant directory
    // renames atomically via DirectoryRenamePool::ScopedPipelineBarrier
    // (single atomic two-prefix acquisition eliminates AB-BA deadlocks).
    std::string barrier_a = norm_src_id;
    std::string barrier_b = dst_id;
    if (DirectoryRenamePool::prefixes_overlap(barrier_a, barrier_b)) {
      if (barrier_b.size() < barrier_a.size()) barrier_a = barrier_b;
      barrier_b.clear();
    }
    DirectoryRenamePool::ScopedPipelineBarrier dir_barrier(
        &DirectoryRenamePool::global(), std::move(barrier_a),
        std::move(barrier_b));

    const std::string src_prefix = item_id_to_key(norm_src_id) + "/";
    const std::string dst_prefix = item_id_to_key(dst_id) + "/";
    // P72 (G71-P0-14): On HNS buckets, execute native atomic directory rename
    // (`PUT /<src_prefix>?rename=&name=<dst_prefix>`) BEFORE any Copy+Delete
    // fallback, and enforce NativeRenameOnly (-EOPNOTSUPP on unsupported).
    if (is_hns_bucket()) {
      RenameCopyEvidence dir_ev;
      dir_ev.src_key = src_prefix;
      dir_ev.dst_key = dst_prefix;
      dir_ev.conditional_guard = no_replace;
      std::vector<HttpHeader> nr_hdrs;
      if (no_replace) {
        nr_hdrs.push_back({"x-tos-forbid-overwrite", "true"});
        nr_hdrs.push_back({"If-None-Match", "*"});
      }
      HttpResponse resp;
      int nr = send_s3(HttpMethod::kPut, src_prefix, /*bucket_only=*/false,
                       {{"rename", ""}, {"name", dst_prefix}}, nr_hdrs, {},
                       nullptr, 0, 0, nullptr, /*allow_retry=*/false,
                       /*allow_unsigned=*/false, nullptr, &resp, 0, 0, nullptr,
                       0, S3SseScope::kNone);
      if (nr == 0 && resp.ok()) {
        invalidate_early_props(src_prefix);
        invalidate_early_props(dst_prefix);
        dir_ev.outcome = RenameCopyEvidence::Outcome::kNativeRename;
        publish_ev(dir_ev);
        if (out) {
          DriveItem moved = item;
          moved.id = dst_id;
          moved.parent_id = target_parent;
          moved.name = std::string(new_name);
          moved.is_dir = true;
          moved.mtime = timespec{time(nullptr), 0};
          *out = std::move(moved);
        }
        return 0;
      }
      if (nr < 0) {
        dir_ev.outcome = RenameCopyEvidence::Outcome::kCopyFailed;
        dir_ev.copy_err = nr;
        publish_ev(dir_ev);
        return nr;
      }
      static constexpr std::string_view kRenameObjectUnsupportedEc =
          "0017-00000604";
      std::string rc_code = s3_extract_error_code(resp.body);
      std::string rc_ec = s3_extract_error_ec(resp.body);
      if (rc_ec.empty()) {
        std::string_view hec = resp.header("x-tos-ec");
        rc_ec.assign(hec.data(), hec.size());
      }
      int nerr = 0;
      if (resp.status == 405 || resp.status == 501 ||
          rc_ec == kRenameObjectUnsupportedEc ||
          (resp.status == 400 &&
           (rc_code.empty() || rc_code == "NotImplemented" ||
            rc_code == "MethodNotAllowed" ||
            rc_code == "UnsupportedOperation"))) {
        nerr = -EOPNOTSUPP;
      } else if ((resp.status == 409 || resp.status == 412) && no_replace) {
        nerr = -EEXIST;
      } else {
        nerr = map_s3_error("PUT", dst_prefix, resp);
      }
      dir_ev.outcome = RenameCopyEvidence::Outcome::kCopyFailed;
      dir_ev.copy_err = nerr;
      publish_ev(dir_ev);
      return nerr;
    }

    // Directory move (P17 P0-2): preserve {key, size, etag}, enforce strict
    // Barrier-1 destination marker creation BEFORE child copies via
    // DirectoryRenameScheduler (K = max(1, W/4)), automatically use multipart
    // copy for >5 GiB children with source ETag pinning, and delete source
    // keys + source marker ONLY AFTER all child copies succeed (Barrier 3).
    std::vector<S3ListObjectEntry> src_objs;
    int lr = list_all_objects_under_prefix(src_prefix, &src_objs);
    if (lr < 0) return lr;

    bool has_src_marker = false;
    std::string src_marker_etag;
    std::vector<std::pair<std::string, std::string>> nested_dir_markers;
    std::unordered_map<std::string, std::pair<std::string, std::string>>
        nested_dst_to_src;
    std::vector<std::pair<std::string, std::string>> child_moves;
    std::vector<std::string> child_src_keys;
    std::unordered_map<std::string, std::pair<uint64_t, std::string>> child_info;
    child_moves.reserve(src_objs.size());
    child_src_keys.reserve(src_objs.size());
    child_info.reserve(src_objs.size());
    for (const auto &obj : src_objs) {
      if (obj.key.size() < src_prefix.size() ||
          obj.key.compare(0, src_prefix.size(), src_prefix) != 0) {
        continue;
      }
      if (obj.key == src_prefix) {
        has_src_marker = true;
        src_marker_etag = obj.etag;
        continue;
      }
      std::string dk = dst_prefix + obj.key.substr(src_prefix.size());
      // P23 (P0-2): Partition nested subdirectory markers (`*/`) out of leaf
      // `child_moves` so DirectoryRenameScheduler creates them shallow-to-deep
      // BEFORE child copies and deletes them deep-to-shallow AFTER children.
      if (!obj.key.empty() && obj.key.back() == '/') {
        nested_dst_to_src.emplace(dk, std::make_pair(obj.key, obj.etag));
        nested_dir_markers.emplace_back(obj.key, std::move(dk));
        continue;
      }
      child_info.emplace(obj.key, std::make_pair(obj.size, obj.etag));
      child_src_keys.push_back(obj.key);
      child_moves.emplace_back(obj.key, std::move(dk));
    }

    auto create_dst_marker = [&](const std::string &dst_marker) -> int {
      if (dst_marker == dst_prefix) {
        if (has_src_marker) {
          return copy_single_key(src_prefix, dst_marker,
                                 /*replace_metadata=*/false, {}, nullptr,
                                 nullptr, src_marker_etag);
        }
        DriveItem marker_out;
        return create_folder(target_parent, new_name, &marker_out);
      }
      auto nit = nested_dst_to_src.find(dst_marker);
      if (nit != nested_dst_to_src.end()) {
        return copy_single_key(nit->second.first, dst_marker,
                               /*replace_metadata=*/false, {}, nullptr,
                               nullptr, nit->second.second);
      }
      return 0;
    };

    auto move_child = [&](const std::string &sk, const std::string &dk) -> int {
      uint64_t sz = 0;
      std::string etag;
      auto it = child_info.find(sk);
      if (it != child_info.end()) {
        sz = it->second.first;
        etag = it->second.second;
      }
      if (sz > multipart_copy_threshold_) {
        std::string_view leaf(dk);
        size_t sl = leaf.rfind('/');
        if (sl != std::string_view::npos) leaf.remove_prefix(sl + 1);
        return copy_key_multipart(sk, dk, sz, leaf, nullptr, nullptr, nullptr,
                                  etag);
      }
      return copy_single_key(sk, dk, /*replace_metadata=*/false, {}, nullptr,
                             nullptr, etag);
    };

    bool children_deleted = false;
    const uint64_t rename_del_deadline_us =
        steady_now_us() +
        std::max<uint64_t>(kDefaultDeleteDeadlineCapUs,
                           kDefaultDeleteDeadlineCapUs * 4ULL);
    auto delete_src_marker = [&](const std::string &marker_key) -> int {
      int first_err = 0;
      if (!children_deleted) {
        children_deleted = true;
        if (!child_src_keys.empty()) {
          int dr = delete_keys_batch(child_src_keys, rename_del_deadline_us);
          if (dr < 0) {
            LOG_WARN("s3 dir move: failed to delete some source child keys under `: `",
                     src_prefix, dr);
            first_err = dr;
          }
        }
      }
      if (marker_key == src_prefix && !has_src_marker) {
        return first_err;
      }
      if (!marker_key.empty()) {
        int mr = delete_single_key(marker_key, rename_del_deadline_us);
        if (mr < 0 && mr != -ENOENT) {
          LOG_WARN("s3 dir move: failed to delete source marker `: `",
                   marker_key, mr);
          if (first_err == 0) first_err = mr;
        }
      }
      return first_err;
    };

    DirectoryRenameScheduler::ParallelRunFn parallel_run;
    if (photon::CURRENT != nullptr) {
      const int caller_slot = InflightOpTracker::current_thread_slot();
      parallel_run = [caller_slot](size_t worker_count,
                                   const std::function<void()> &fn) {
        std::vector<photon::join_handle *> jhs;
        jhs.reserve(worker_count);
        for (size_t w = 0; w < worker_count; ++w) {
          jhs.push_back(photon::thread_enable_join(
              photon::thread_create11([caller_slot, &fn]() {
                ScopedSlotAttach attach(caller_slot, false);
                fn();
              })));
        }
        for (auto *jh : jhs) {
          if (jh) photon::thread_join(jh);
        }
      };
    }

    const size_t total_workers =
        std::clamp<size_t>(cfg_.upload_concurrency, 1, 64);
    const bool has_live_open =
        DirectoryRenamePool::global().has_live_open_prefix(norm_src_id) ||
        DirectoryRenamePool::global().has_live_open_prefix("/" + norm_src_id);
    auto sched_res = DirectoryRenameScheduler::execute_with_nested_barriers(
        src_prefix, dst_prefix, nested_dir_markers, child_moves, total_workers,
        has_live_open, create_dst_marker, move_child, delete_src_marker,
        &DirectoryRenamePool::global(), parallel_run);
    {
      RenameCopyEvidence dir_ev;
      dir_ev.src_key = src_prefix;
      dir_ev.dst_key = dst_prefix;
      dir_ev.conditional_guard = no_replace;
      if (sched_res.err < 0) {
        dir_ev.outcome = RenameCopyEvidence::Outcome::kCopyFailed;
        dir_ev.copy_err = sched_res.err;
      } else {
        dir_ev.outcome = RenameCopyEvidence::Outcome::kPublishedAndDeleted;
      }
      publish_ev(dir_ev);
    }
    if (sched_res.err < 0) return sched_res.err;
    if (!child_moves.empty()) {
      OpAmplificationRecorder::global().record_rename_dir(child_moves.size());
    }
    if (out) {
      DriveItem moved = item;
      moved.id = dst_id;
      moved.parent_id = target_parent;
      moved.name = std::string(new_name);
      moved.is_dir = true;
      moved.mtime = timespec{time(nullptr), 0};
      *out = std::move(moved);
    }
    return 0;
  }



int S3Api::set_mtime(const DriveItem &item, struct timespec mtime,
                DriveItem *out) {
    std::string norm_id = normalize_item_id(item.id);
    // P75 (G71-P1-03): Allow set_mtime on prefix-mounted root `/` when
    // `s3_prefix` is configured (consistent with update_metadata).
    if (norm_id == "/" && cfg_.s3_prefix.empty()) return -EINVAL;
    if (item.is_dir || norm_id == "/") {
      // P29 (P0-6): Persist directory mtime onto the S3 directory marker key
      // (`key + "/"`) preserving existing POSIX mode/owner/xattrs instead of
      // silently no-op'ing!
      std::string dir_key = item_id_to_key(norm_id);
      if (!dir_key.empty() && dir_key.back() != '/') dir_key.push_back('/');
      std::vector<HttpHeader> meta;
      bool marker_exists = false;
      int phr = fetch_preserved_http_headers(dir_key, nullptr, &meta, {},
                                             /*keep_mtime=*/true,
                                             /*bypass_cache=*/true,
                                             &marker_exists);
      if (phr < 0 && phr != -ENOENT) return phr;
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-mtime") ||
                                         ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-mtime-ns") ||
                                         ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-ctime") ||
                                         ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-ctime-ns");
                                }),
                 meta.end());
      if (!has_header_ci(meta, "Content-Type")) {
        meta.push_back({"Content-Type", "application/x-directory"});
      }
      struct timespec cnow {};
      clock_gettime(CLOCK_REALTIME, &cnow);
      meta.push_back({"x-amz-meta-mtime", std::to_string(mtime.tv_sec)});
      meta.push_back({"x-amz-meta-mtime-ns", std::to_string(mtime.tv_nsec)});
      meta.push_back({"x-amz-meta-ctime", std::to_string(cnow.tv_sec)});
      meta.push_back({"x-amz-meta-ctime-ns", std::to_string(cnow.tv_nsec)});
      std::string new_etag;
      int dr = 0;
      if (marker_exists) {
        dr = copy_single_key(dir_key, dir_key, /*replace_metadata=*/true, meta,
                             &new_etag, nullptr);
      } else {
        HttpResponse put_resp;
        dr = send_s3(HttpMethod::kPut, dir_key, /*bucket_only=*/false, {},
                     meta, {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                     /*allow_unsigned=*/false, nullptr, &put_resp, 0, 0,
                     nullptr, 0, S3SseScope::kWriteOrInit);
        if (dr == 0 && !put_resp.ok()) {
          dr = map_s3_error("PUT", dir_key, put_resp);
        }
        if (dr == 0) new_etag = strip_etag_quotes(put_resp.header("ETag"));
      }
      if (dr < 0) {
        if (dr == -ESTALE) invalidate_early_props(dir_key);
        return dr;
      }
      record_early_props(dir_key, new_etag, extract_preserved_pairs(meta),
                         EarlyPropOrigin::kPut);
      if (out) {
        *out = item;
        out->mtime = mtime;
        if (!new_etag.empty()) {
          out->version = new_etag;
          out->etag = quote_etag(new_etag);
        }
      }
      return 0;
    }
    // P17 (P0-1): Preserve all existing user.* xattrs, hardlink headers, and
    // HTTP properties (Content-Type, Cache-Control, Storage-Class, redirect,
    // etc.), and automatically use UploadPartCopy multipart rewrite for objects
    // > multipart_copy_threshold_ (>5 GiB) with source ETag pinning.
    const std::string key = item_id_to_key(norm_id);
    std::vector<HttpHeader> meta;
    int phr = fetch_preserved_http_headers(key, nullptr, &meta, {},
                                           /*keep_mtime=*/true,
                                           /*bypass_cache=*/true);
    if (phr < 0) return phr;
    meta.erase(std::remove_if(meta.begin(), meta.end(),
                              [](const HttpHeader &h) {
                                return ascii_equals_ignore_case(
                                           h.name, "x-amz-meta-mtime") ||
                                       ascii_equals_ignore_case(
                                           h.name, "x-amz-meta-mtime-ns") ||
                                       ascii_equals_ignore_case(
                                           h.name, "x-amz-meta-ctime") ||
                                       ascii_equals_ignore_case(
                                           h.name, "x-amz-meta-ctime-ns");
                              }),
               meta.end());
    if (!has_header_ci(meta, "Content-Type")) {
      meta.push_back({"Content-Type", infer_mime_type(item.name)});
    }
    struct timespec cnow {};
    clock_gettime(CLOCK_REALTIME, &cnow);
    meta.push_back({"x-amz-meta-mtime", std::to_string(mtime.tv_sec)});
    meta.push_back({"x-amz-meta-mtime-ns", std::to_string(mtime.tv_nsec)});
    meta.push_back({"x-amz-meta-ctime", std::to_string(cnow.tv_sec)});
    meta.push_back({"x-amz-meta-ctime-ns", std::to_string(cnow.tv_nsec)});
    if (item.btime.tv_sec > 0 && !has_header_ci(meta, "x-amz-meta-btime")) {
      meta.push_back({"x-amz-meta-btime", std::to_string(item.btime.tv_sec)});
    }
    std::string new_etag;
    int r = (item.size > multipart_copy_threshold_)
                ? copy_key_multipart(key, key, item.size, item.name, &new_etag,
                                     nullptr, &meta, item.version)
                : copy_single_key(key, key, /*replace_metadata=*/true, meta,
                                  &new_etag, nullptr, item.version);
    if (r < 0) {
      if (r == -ESTALE) invalidate_early_props(key);
      return r;
    }
    record_early_props(key, new_etag, extract_preserved_pairs(meta),
                       EarlyPropOrigin::kPut);
    if (out) {
      *out = item;
      out->mtime = mtime;
      if (!new_etag.empty()) {
        out->version = new_etag;
        out->etag = quote_etag(new_etag);
        if (is_hex_md5(new_etag)) {
          out->content_hash = to_lower_ascii(new_etag);
        }
      }
    }
    return 0;
  }



int S3Api::update_metadata(const DriveItem &item, const DriveMetadataPatch &patch,
                      DriveItem *out) {
    if (patch.set_user_xattrs.empty() && patch.remove_user_xattrs.empty() &&
        !patch.has_posix_mode && !patch.has_posix_owner && !patch.has_mtime &&
        !patch.has_atime && !patch.has_posix_rdev &&
        !patch.has_posix_acl_access && !patch.has_posix_acl_default) {
      return -EOPNOTSUPP;
    }
    std::string norm_id = normalize_item_id(item.id);
    // P52 (P1-04): Allow persisting POSIX metadata onto prefix-mounted root
    // `<prefix>/` when `s3_prefix` is configured; full-bucket root `/` with
    // empty prefix remains unsupported (-EOPNOTSUPP).
    if (norm_id == "/" && cfg_.s3_prefix.empty()) return -EOPNOTSUPP;
    const std::string key =
        (norm_id == "/")
            ? item_id_to_key("/")
            : (item.is_dir ? (item_id_to_key(norm_id) + "/")
                           : item_id_to_key(norm_id));

    auto normalize_user_xattr_key = [](std::string_view raw,
                                       std::string *canon_out,
                                       std::string *suffix_out) -> bool {
      if (raw.size() <= 5 || raw.compare(0, 5, "user.") != 0) return false;
      std::string_view suf = raw.substr(5);
      if (suf.empty() || suf.size() > 128) return false;
      std::string low;
      low.reserve(suf.size());
      for (char c : suf) {
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||
            c == '_' || c == '-') {
          low.push_back(c);
        } else {
          // Mixed-case or non-ASCII / special characters use lossless JSON+B64 header.
          return false;
        }
      }
      if (suffix_out) *suffix_out = low;
      if (canon_out) *canon_out = "user." + low;
      return true;
    };
    auto encode_ext_xattrs_b64 =
        [](const std::map<std::string, std::string> &m) -> std::string {
      std::string json = "{";
      bool first = true;
      for (const auto &[k, v] : m) {
        if (!first) json.push_back(',');
        first = false;
        json.push_back('"');
        json += PosixAclHelper::base64_encode(k);
        json += "\":\"";
        json += PosixAclHelper::base64_encode(v);
        json.push_back('"');
      }
      json.push_back('}');
      return PosixAclHelper::base64_encode(json);
    };
    auto decode_ext_xattrs_b64 =
        [](std::string_view hdr_val,
           std::map<std::string, std::string> *out_map) {
      if (!out_map || hdr_val.empty()) return;
      std::string json;
      if (!PosixAclHelper::base64_decode(hdr_val, &json)) return;
      size_t pos = 0;
      while (pos < json.size()) {
        size_t q1 = json.find('"', pos);
        if (q1 == std::string::npos) break;
        size_t q2 = json.find('"', q1 + 1);
        if (q2 == std::string::npos) break;
        size_t col = json.find(':', q2 + 1);
        if (col == std::string::npos) break;
        size_t q3 = json.find('"', col + 1);
        if (q3 == std::string::npos) break;
        size_t q4 = json.find('"', q3 + 1);
        if (q4 == std::string::npos) break;
        std::string dk, dv;
        if (PosixAclHelper::base64_decode(
                std::string_view(json).substr(q1 + 1, q2 - q1 - 1), &dk) &&
            PosixAclHelper::base64_decode(
                std::string_view(json).substr(q3 + 1, q4 - q3 - 1), &dv) &&
            !dk.empty()) {
          (*out_map)[std::move(dk)] = std::move(dv);
        }
        pos = q4 + 1;
      }
    };

    // P47-7 + P60 (N-P1-10) + P75 (G71-P1-01/G71-P1-03): TryPatchObjectMeta
    // fast path — only trust cached `EarlyHttpPropertiesCache` baselines when:
    //   1. SSE / SSE-C is inactive (never skip fresh HEAD under encryption),
    //   2. bucket/object is unversioned, and
    //   3. the cached baseline originated from an authoritative `kHead`
    //      (never from a `kPut` or `kSynthetic` entry).
    std::vector<HttpHeader> meta;
    bool target_exists = false;
    const bool sse_active =
        !cfg_.s3_sse_mode.empty() &&
        !ascii_equals_ignore_case(cfg_.s3_sse_mode, "none");
    const bool bucket_unversioned =
        (versioning_check_result_.load(std::memory_order_acquire) >= 0);
    const bool try_cached_baseline =
        (!item.is_dir && !sse_active && bucket_unversioned &&
         item.user_xattrs_loaded && !item.version.empty() &&
         item.version.compare(0, 6, "local:") != 0 &&
         is_early_props_head_origin(key) &&
         patch.set_user_xattrs.empty() && patch.remove_user_xattrs.empty());
    int phr = fetch_preserved_http_headers(
        key, nullptr, &meta,
        try_cached_baseline ? item.version : std::string{},
        /*keep_mtime=*/true,
        /*bypass_cache=*/!try_cached_baseline,
        &target_exists);
    if (phr < 0) return phr;
    if (!has_header_ci(meta, "Content-Type")) {
      meta.push_back({"Content-Type", item.is_dir ? "application/x-directory"
                                                  : infer_mime_type(item.name)});
    }
    // Initialize `merged_xattrs` strictly from the fresh HEAD (never stale
    // `item.user_xattrs`), supporting BOTH legacy `x-amz-meta-user-*` headers
    // and lossless JSON+Base64 `x-amz-meta-ossfs-xattrs-b64` (P60 N-P1-10).
    std::map<std::string, std::string> merged_xattrs;
    std::map<std::string, std::string> ext_xattrs;
    for (const auto &h : meta) {
      std::string low = to_lower_ascii(h.name);
      if (low.size() > 16 && low.compare(0, 16, "x-amz-meta-user-") == 0) {
        std::string xname = "user." + low.substr(16);
        merged_xattrs[xname] = s3_url_decode(h.value, false);
      } else if (low == "x-amz-meta-ossfs-xattrs-b64") {
        decode_ext_xattrs_b64(h.value, &ext_xattrs);
        for (const auto &[ek, ev] : ext_xattrs) {
          merged_xattrs[ek] = ev;
        }
      } else if (low == "x-amz-meta-ossfs-acl-access") {
        // P41-8: Preserve existing remote POSIX ACLs when updating other attrs
        // on a cold object so out->user_xattrs_loaded=true never drops ACLs!
        std::string dec;
        if (PosixAclHelper::base64_decode(h.value, &dec) && !dec.empty()) {
          merged_xattrs["system.posix_acl_access"] = std::move(dec);
        }
      } else if (low == "x-amz-meta-ossfs-acl-default") {
        std::string dec;
        if (PosixAclHelper::base64_decode(h.value, &dec) && !dec.empty()) {
          merged_xattrs["system.posix_acl_default"] = std::move(dec);
        }
      }
    }
    std::unordered_set<std::string> touched_user_hdrs;
    bool ext_xattrs_dirty = false;
    for (const auto &rm : patch.remove_user_xattrs) {
      std::string canon, suf;
      if (normalize_user_xattr_key(rm, &canon, &suf)) {
        auto it = merged_xattrs.find(canon);
        if (it == merged_xattrs.end()) {
          if (patch.ignore_missing_xattr_removes) continue;
          return -ENODATA;
        }
        merged_xattrs.erase(it);
        touched_user_hdrs.insert("x-amz-meta-user-" + suf);
        if (ext_xattrs.erase(canon) > 0) ext_xattrs_dirty = true;
      } else {
        if (rm.empty() || rm.size() > 255) {
          if (patch.ignore_missing_xattr_removes) continue;
          return -EINVAL;
        }
        auto it = merged_xattrs.find(rm);
        if (it == merged_xattrs.end()) {
          if (patch.ignore_missing_xattr_removes) continue;
          return -ENODATA;
        }
        merged_xattrs.erase(it);
        if (ext_xattrs.erase(rm) > 0) ext_xattrs_dirty = true;
      }
    }
    std::map<std::string, std::string> updated_user_hdrs;
    for (const auto &[k, v] : patch.set_user_xattrs) {
      if (k.empty() || k.size() > 255) return -EINVAL;
      std::string canon, suf;
      if (normalize_user_xattr_key(k, &canon, &suf)) {
        merged_xattrs[canon] = v;
        std::string hdr_name = "x-amz-meta-user-" + suf;
        touched_user_hdrs.insert(hdr_name);
        updated_user_hdrs[std::move(hdr_name)] =
            url_encode(v, /*keep_slash=*/false);
      } else {
        // Lossless storage for mixed-case / special-char / trusted.* / security.*
        merged_xattrs[k] = v;
        ext_xattrs[k] = v;
        ext_xattrs_dirty = true;
      }
    }

    // P47-7 + P60 (N-P1-10): Erase ONLY modified/removed `x-amz-meta-user-*`
    // headers and update `x-amz-meta-ossfs-xattrs-b64` if extended keys changed.
    if (!touched_user_hdrs.empty() || ext_xattrs_dirty) {
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [&](const HttpHeader &h) {
                                  std::string low = to_lower_ascii(h.name);
                                  if (touched_user_hdrs.count(low) > 0) return true;
                                  if (ext_xattrs_dirty &&
                                      low == "x-amz-meta-ossfs-xattrs-b64") {
                                    return true;
                                  }
                                  return false;
                                }),
                 meta.end());
      for (const auto &[hk, hv] : updated_user_hdrs) {
        meta.push_back(HttpHeader{hk, hv});
      }
      if (ext_xattrs_dirty && !ext_xattrs.empty()) {
        meta.push_back(HttpHeader{"x-amz-meta-ossfs-xattrs-b64",
                                  encode_ext_xattrs_b64(ext_xattrs)});
      }
    }
    if (patch.has_posix_mode) {
      uint32_t eff_mode = patch.posix_mode;
      if ((eff_mode & S_IFMT) == 0 && item.has_posix_mode &&
          (item.posix_mode & S_IFMT) != 0) {
        eff_mode |= (item.posix_mode & S_IFMT);
      }
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                      h.name, "x-amz-meta-ossfs-mode");
                                }),
                 meta.end());
      meta.push_back({"x-amz-meta-ossfs-mode",
                      std::to_string(eff_mode & (S_IFMT | 07777))});
    }
    if (patch.has_posix_owner) {
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-ossfs-uid") ||
                                         ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-ossfs-gid");
                                }),
                 meta.end());
      meta.push_back({"x-amz-meta-ossfs-uid", std::to_string(patch.posix_uid)});
      meta.push_back({"x-amz-meta-ossfs-gid", std::to_string(patch.posix_gid)});
    }
    if (patch.has_mtime) {
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-mtime") ||
                                         ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-mtime-ns");
                                }),
                 meta.end());
      meta.push_back({"x-amz-meta-mtime", std::to_string(patch.mtime.tv_sec)});
      meta.push_back(
          {"x-amz-meta-mtime-ns", std::to_string(patch.mtime.tv_nsec)});
    } else if (!item.is_dir && item.mtime.tv_sec > 0 &&
               !has_header_ci(meta, "x-amz-meta-mtime")) {
      meta.push_back({"x-amz-meta-mtime", std::to_string(item.mtime.tv_sec)});
      if (item.mtime.tv_nsec > 0) {
        meta.push_back(
            {"x-amz-meta-mtime-ns", std::to_string(item.mtime.tv_nsec)});
      }
    }
    if (patch.has_atime) {
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-atime") ||
                                         ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-atime-ns");
                                }),
                 meta.end());
      meta.push_back({"x-amz-meta-atime", std::to_string(patch.atime.tv_sec)});
      meta.push_back(
          {"x-amz-meta-atime-ns", std::to_string(patch.atime.tv_nsec)});
    }
    // P38-7 + P41-8: Always persist nanosecond-precision ctime on POSIX
    // metadata updates and propagate it back onto `*out`.
    struct timespec updated_ctime {};
    {
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-ctime") ||
                                         ascii_equals_ignore_case(
                                             h.name, "x-amz-meta-ctime-ns");
                                }),
                 meta.end());
      clock_gettime(CLOCK_REALTIME, &updated_ctime);
      meta.push_back(
          {"x-amz-meta-ctime", std::to_string(updated_ctime.tv_sec)});
      meta.push_back(
          {"x-amz-meta-ctime-ns", std::to_string(updated_ctime.tv_nsec)});
    }
    if (patch.has_posix_rdev) {
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                      h.name, "x-amz-meta-ossfs-rdev");
                                }),
                 meta.end());
      meta.push_back(
          {"x-amz-meta-ossfs-rdev", std::to_string(patch.posix_rdev)});
    }
    if (patch.has_posix_acl_access) {
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                      h.name, "x-amz-meta-ossfs-acl-access");
                                }),
                 meta.end());
      if (patch.posix_acl_access.empty()) {
        merged_xattrs.erase("system.posix_acl_access");
      } else {
        meta.push_back({"x-amz-meta-ossfs-acl-access",
                        PosixAclHelper::base64_encode(patch.posix_acl_access)});
        merged_xattrs["system.posix_acl_access"] = patch.posix_acl_access;
      }
    }
    if (patch.has_posix_acl_default) {
      meta.erase(std::remove_if(meta.begin(), meta.end(),
                                [](const HttpHeader &h) {
                                  return ascii_equals_ignore_case(
                                      h.name, "x-amz-meta-ossfs-acl-default");
                                }),
                 meta.end());
      if (patch.posix_acl_default.empty()) {
        merged_xattrs.erase("system.posix_acl_default");
      } else {
        meta.push_back(
            {"x-amz-meta-ossfs-acl-default",
             PosixAclHelper::base64_encode(patch.posix_acl_default)});
        merged_xattrs["system.posix_acl_default"] = patch.posix_acl_default;
      }
    }

    // Enforce exact URL-encoded 8 KiB wire-header budget before S3 CopyObject.
    {
      std::vector<std::pair<std::string, std::string>> wire_meta;
      wire_meta.reserve(meta.size());
      for (const auto &h : meta) {
        if (to_lower_ascii(h.name).compare(0, 11, "x-amz-meta-") == 0) {
          wire_meta.emplace_back(h.name, h.value);
        }
      }
      if (!HardlinkRegistry::validate_wire_header_budget(wire_meta)) {
        // P64 (G63-P0-13): Oversized xattr/metadata wire headers return -E2BIG.
        return -E2BIG;
      }
    }

    std::string new_etag;
    int r = 0;
    if (item.is_dir && !target_exists) {
      // P49 (P1-03): Skip doomed CopyObject 404 on implicit directory markers
      // and materialize the `/` marker directly via PUT with updated metadata!
      r = -ENOENT;
    } else {
      // P67 (G63-P1-02) + P75 (G71-P1-03): Prefer in-place `POST ?metadata` on
      // HNS and TOS FNS buckets (one-time probe, negative-cached on 400/405/501)
      // with If-Match guard, avoiding full-object CopyObject rewrite.
      bool did_inplace = false;
      const bool is_tos_endpoint =
          cfg_.s3_endpoint.find("tos-") != std::string::npos ||
          cfg_.s3_endpoint.find("volces.com") != std::string::npos;
      const bool try_inplace =
          is_hns_bucket() || is_tos_endpoint ||
          inplace_metadata_support_.load(std::memory_order_acquire) > 0;
      if (try_inplace &&
          inplace_metadata_support_.load(std::memory_order_acquire) >= 0) {
        int pr = patch_object_metadata(key, meta, &new_etag, item.version);
        if (pr == 0) {
          did_inplace = true;
          if (new_etag.empty()) new_etag = item.version;
          r = 0;
        } else if (pr != -EOPNOTSUPP && pr != -ENOTSUP) {
          r = pr;
          did_inplace = true;
        }
      }
      if (!did_inplace) {
        r = (!item.is_dir && item.size > multipart_copy_threshold_)
                ? copy_key_multipart(key, key, item.size, item.name, &new_etag,
                                     nullptr, &meta, item.version)
                : copy_single_key(key, key, /*replace_metadata=*/true, meta,
                                  &new_etag, nullptr, item.version);
      }
    }
    // P20 (P0-11): Implicit S3 directories have no zero-byte `/` marker yet so
    // CopyObject returns -ENOENT. Materialize the `/` marker object via PUT
    // carrying the updated metadata headers!
    if (r == -ENOENT && item.is_dir) {
      HttpResponse put_resp;
      maybe_add_storage_class(meta);
      std::vector<HttpHeader> put_meta = meta;
      if (cfg_.s3_conditional_create) {
        put_meta.push_back({"If-None-Match", "*"});
      }
      r = send_s3(HttpMethod::kPut, key, /*bucket_only=*/false, {}, put_meta, {},
                  nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                  /*allow_unsigned=*/false, nullptr, &put_resp, 0, 0, nullptr,
                  0, S3SseScope::kWriteOrInit);
      if (r == 0) {
        if (!put_resp.ok()) {
          if (put_resp.status == 412 && cfg_.s3_conditional_create) {
            r = copy_single_key(key, key, /*replace_metadata=*/true, meta,
                                &new_etag, nullptr);
          } else {
            r = map_s3_error("PUT", key, put_resp);
          }
        } else {
          new_etag = strip_etag_quotes(put_resp.header("ETag"));
        }
      }
    }
    if (r < 0) {
      if (r == -ESTALE) invalidate_early_props(key);
      return r;
    }
    record_early_props(key, new_etag, extract_preserved_pairs(meta),
                       EarlyPropOrigin::kPut);

    if (out) {
      *out = item;
      apply_preserved_headers_to_item(meta, out, /*fill_only_missing=*/true);
      out->user_xattrs = std::move(merged_xattrs);
      out->user_xattrs_loaded = true;
      if (patch.has_posix_mode) {
        out->has_posix_mode = true;
        uint32_t eff_mode = patch.posix_mode;
        if ((eff_mode & S_IFMT) == 0 && item.has_posix_mode &&
            (item.posix_mode & S_IFMT) != 0) {
          eff_mode |= (item.posix_mode & S_IFMT);
        }
        out->posix_mode = eff_mode & (S_IFMT | 07777);
      }
      if (patch.has_posix_owner) {
        out->has_posix_uid = true;
        out->posix_uid = patch.posix_uid;
        out->has_posix_gid = true;
        out->posix_gid = patch.posix_gid;
      }
      if (patch.has_mtime) {
        out->mtime = patch.mtime;
      }
      if (patch.has_atime) {
        out->has_posix_atime = true;
        out->posix_atime = patch.atime;
      }
      if (patch.has_posix_rdev) {
        out->has_posix_rdev = true;
        out->posix_rdev = patch.posix_rdev;
      }
      out->has_posix_ctime = true;
      out->posix_ctime = updated_ctime;
      if (!new_etag.empty()) {
        out->version = new_etag;
        out->etag = quote_etag(new_etag);
        if (is_hex_md5(new_etag)) {
          out->content_hash = to_lower_ascii(new_etag);
        }
      }
    }
    return 0;
  }



  // Returns a cached daily AWS SigV4 derived signing key (32 bytes) using a
  // lock-free thread-local fast path (zero mutex contention on hot path).
bool S3Api::get_signing_key(std::string_view date_stamp,
                       std::string_view secret_key, uint8_t out[32]) {
    struct TlsSigKey {
      const S3Api *owner = nullptr;
      uint64_t cred_hash = 0;
      char date[8] = {};
      uint8_t key[32] = {};
      bool valid = false;
    };
    auto hash_creds = [&]() -> uint64_t {
      uint64_t h = 14695981039346656037ULL;
      for (unsigned char c : secret_key) {
        h ^= c;
        h *= 1099511628211ULL;
      }
      h ^= 0xFF;
      for (unsigned char c : cfg_.s3_region) {
        h ^= c;
        h *= 1099511628211ULL;
      }
      return h;
    };
    const uint64_t ch = hash_creds();
    thread_local TlsSigKey tls;
    if (date_stamp.size() == 8 && tls.valid && tls.owner == this &&
        tls.cred_hash == ch && std::memcmp(tls.date, date_stamp.data(), 8) == 0) {
      std::memcpy(out, tls.key, 32);
      return true;
    }
    uint8_t derived[32];
    bool have = false;
    {
      std::lock_guard<std::mutex> lk(key_mu_);
      if (cached_date_stamp_ == date_stamp && cached_key_valid_ &&
          cached_cred_hash_ == ch) {
        std::memcpy(derived, cached_signing_key_, 32);
        have = true;
      }
    }
    if (!have) {
      if (!s3_derive_signing_key(secret_key, date_stamp, cfg_.s3_region,
                                 "s3", derived)) {
        return false;
      }
      std::lock_guard<std::mutex> lk(key_mu_);
      cached_date_stamp_.assign(date_stamp.data(), date_stamp.size());
      cached_cred_hash_ = ch;
      std::memcpy(cached_signing_key_, derived, 32);
      cached_key_valid_ = true;
    }
    if (date_stamp.size() == 8) {
      tls.owner = this;
      tls.cred_hash = ch;
      std::memcpy(tls.date, date_stamp.data(), 8);
      std::memcpy(tls.key, derived, 32);
      tls.valid = true;
    }
    std::memcpy(out, derived, 32);
    return true;
  }



void S3Api::build_endpoint_target(const S3ParsedEndpoint &ep,
                             std::string_view object_key, bool bucket_only,
                             std::string *base_url_out,
                             std::string *host_hdr_out,
                             std::string *canonical_uri_out) const {
    if (cfg_.s3_path_style) {
      *base_url_out = ep.base_url;
      *host_hdr_out = ep.host_hdr;
      std::string uri = "/" + url_encode(cfg_.s3_bucket, false);
      if (!bucket_only) {
        uri.push_back('/');
        uri += url_encode(object_key, /*keep_slash=*/true);
      }
      *canonical_uri_out = std::move(uri);
    } else {
      // Virtual-hosted style: <bucket>.<host>[:port]/<key>
      std::string vh_host = cfg_.s3_bucket + "." + ep.host_hdr;
      *host_hdr_out = vh_host;
      *base_url_out = ep.scheme + "://" + vh_host;
      std::string uri = "/";
      if (!bucket_only) {
        uri += url_encode(object_key, /*keep_slash=*/true);
      }
      *canonical_uri_out = std::move(uri);
    }
  }



int S3Api::send_s3(HttpMethod method, std::string_view object_key, bool bucket_only,
              const std::vector<std::pair<std::string, std::string>> &query,
              const std::vector<HttpHeader> &extra_headers,
              const std::string &inline_body, UploadSource *body_source,
              uint64_t body_offset, uint64_t body_size, ResponseSink *sink,
              bool allow_retry, bool allow_unsigned_payload,
              const CancelTokenPtr &cancel_token, HttpResponse *resp_out,
              uint64_t timeout_override_us,
              uint64_t connect_timeout_override_us,
              const std::string *precomputed_payload_sha,
              uint64_t shared_deadline_steady_us,
              S3SseScope sse_scope,
              const S3SseSnapshot *frozen_sse) {
    if (endpoints_.empty()) return -EINVAL;
    // P47-6 (SsecRecovery): Fail fast with -EIO on concurrent object data
    // requests while an async SSE-C recovery probe is in flight (avoiding
    // thundering herd against expired/bad SSE-C keys).
    if (!bucket_only && sse_scope != S3SseScope::kNone && sse_mgr_ &&
        sse_mgr_->is_recovering()) {
      return -EIO;
    }
    // P29 (NEW-P0-7) + P37-13 + P47-6: Fail-closed whenever SSE encryption was
    // requested but failed initialization — while allowing throttled key-file
    // self-recovery or bounded 4s async HeadBucket verification.
    if (sse_mgr_ && sse_mgr_->is_failed_closed()) {
      if (!cfg_.s3_sse_c_key_file.empty()) {
        std::string rec_err;
        (void)sse_mgr_->maybe_reload_if_changed(&rec_err);
      }
      if (sse_mgr_->is_failed_closed()) {
        if (!bucket_only && !cfg_.s3_sse_c_key_file.empty()) {
          const bool started = trigger_ssec_async_recovery();
          if (started || sse_mgr_->is_recovering() ||
              sse_mgr_->recovery().in_backoff()) {
            return -EIO;
          }
        }
        std::string s_err;
        (void)sse_mgr_->is_failed_closed(&s_err);
        LOG_ERROR("s3 request blocked (SSE fail-closed): `", s_err);
        return -EINVAL;
      }
    }
    // P18 (P1-10) / P20 (P0-2): RAII HalfOpenProbeGuard guarantees the
    // half-open probe flag is ALWAYS released on 5xx, non-trip errors,
    // cancellation, or early return so the breaker can never deadlock open.
    // P25 (P2-1): Track real backend RPC counts & 38-stage timing in send_s3().
    OpRpcCounterScope::record_backend_rpc(1);
    RequestStageTraceGuard stage_guard(RequestStage38::kRemoteFastFailCheck);
    int ff_err = 0;
    auto ff_guard = fast_fail().acquire_probe_guard(&ff_err);
    if (ff_err < 0) {
      return ff_err;
    }
    stage_guard.transition(RequestStage38::kCredsAcquire);
    const uint64_t rpc_t0_us = steady_now_us();
    auto record_http_outcome = [&](const HttpResponse &resp) {
      const uint64_t elapsed_us = steady_now_us() - rpc_t0_us;
      Metric::record_qos_exec_latency_us(elapsed_us);
      if (RemoteFastFail::is_success_status(resp.status)) {
        fast_fail().record_success();
        ff_guard.disarm();
        return;
      }
      std::string err_code = s3_extract_error_code(resp.body);
      Metric::record_cd_api_error(
          http_method_name(method), resp.status,
          err_code.empty() ? "http_error" : err_code.c_str(),
          cfg_.s3_bucket.c_str());
      if (RemoteFastFail::is_auth_failure_status(
              resp.status, err_code, /*is_head=*/method == HttpMethod::kHead)) {
        std::string_view req_id = resp.header("x-amz-request-id");
        if (req_id.empty()) req_id = resp.header("x-oss-request-id");
        std::string_view host_id = resp.header("x-amz-id-2");
        fast_fail().record_hard_failure(-EACCES, req_id, host_id, err_code);
        ff_guard.disarm();
      }
      // 5xx / 429 / other 4xx leave ff_guard armed so ~HalfOpenProbeGuard()
      // releases half_open_probe_ without falsely calling record_success().
    };
    // P7-1 + P26 (P0-11): Foreground S3 RPC takes strict priority over idle
    // pre-upload, EXCEPT when invoked by an IdlePreuploadScheduler worker
    // itself (otherwise worker #1 pauses workers #2..N!).
    IdlePreuploadScheduler::ScopedOrdinaryOp fg_preupload_guard;

    // Pre-compute payload SHA-256 once so retries across endpoints reuse it.
    std::string payload_sha;
    if (precomputed_payload_sha != nullptr &&
        !precomputed_payload_sha->empty()) {
      payload_sha = *precomputed_payload_sha;
    } else if (body_source != nullptr && body_size > 0) {
      if (allow_unsigned_payload && cfg_.s3_unsigned_payload) {
        payload_sha = kUnsignedPayload;
      } else {
        int hr =
            compute_sha256_hex(body_source, body_offset, body_size, &payload_sha);
        if (hr < 0) return hr;
      }
    } else if (!inline_body.empty()) {
      if (allow_unsigned_payload && cfg_.s3_unsigned_payload) {
        payload_sha = kUnsignedPayload;
      } else {
        payload_sha = s3_sha256_hex(inline_body);
      }
    } else {
      payload_sha = kEmptySha256Hex;
    }

    const uint64_t start_ep = pick_start_endpoint_index();
    const bool multi_ep = endpoints_.size() > 1;
    // P37-16 + P42-3 + P46-7: Enforce a strict bounded cumulative deadline on
    // DELETE and deadline-bounded requests: disable retries, clamp both total
    // and connect timeouts to exact remaining deadline (no 100ms overshoot),
    // and set `req.strict_deadline = true` so transport strips +10s tail pad.
    const bool has_strict_deadline =
        (shared_deadline_steady_us > 0) || (method == HttpMethod::kDelete);
    const bool eff_allow_retry = allow_retry && !has_strict_deadline;
    const int outer_max =
        eff_allow_retry ? std::max(1, retry_.effective_max_attempts(false)) : 1;
    const uint64_t delete_deadline_us =
        (shared_deadline_steady_us > 0)
            ? shared_deadline_steady_us
            : ((method == HttpMethod::kDelete)
                   ? (steady_now_us() +
                      ((timeout_override_us > 0)
                           ? std::min<uint64_t>(timeout_override_us,
                                                kDefaultDeleteDeadlineCapUs)
                           : kDefaultDeleteDeadlineCapUs))
                   : 0ULL);
    if (delete_deadline_us > 0 && steady_now_us() >= delete_deadline_us) {
      return -ETIMEDOUT;
    }
    // P16-D + P75 (G71-P1-01): Freeze immutable SSE snapshot across retries.
    // When `frozen_sse` is supplied (e.g., bound at CreateMultipartUpload),
    // never reload or overwrite it mid-retry so every UploadPart/UploadPartCopy
    // in the upload session uses the exact same encryption key.
    std::shared_ptr<const S3SseSnapshot> sse_snap_owned;
    const S3SseSnapshot *sse_snap = frozen_sse;
    if (sse_snap == nullptr && sse_mgr_) {
      sse_snap_owned = sse_mgr_->freeze_snapshot();
      sse_snap = sse_snap_owned.get();
    }
    bool ssec_reloaded = false;
    bool cred_refreshed = false;
    bool skew_retried = false;
    bool pre_send_retried = false;

    for (int attempt = 1;; attempt++) {
      if (cancel_token && cancel_token->is_cancelled()) return -ECANCELED;

      // P17 (P0-7) + P46-6: Ensure dynamic credentials (OIDC / IMDSv2 / file)
      // are initialized and proactively refreshed via shared state before signing.
      if (has_dynamic_creds()) {
        auto pre_g = creds_->acquire();
        const bool missing =
            (!pre_g || pre_g->access_key.empty() || pre_g->secret_key.empty());
        const time_t due =
            dyn_cred_state_
                ? dyn_cred_state_->next_refresh_at.load(std::memory_order_acquire)
                : 0;
        if (missing || (due > 0 && ::time(nullptr) >= due)) {
          std::string cerr;
          (void)refresh_dynamic_credentials(/*force=*/missing, &cerr,
                                            cancel_token);
        }
      }

      const S3ParsedEndpoint &ep =
          endpoints_[(start_ep + static_cast<uint64_t>(attempt - 1)) %
                     endpoints_.size()];
      std::string base_url, host_hdr, canonical_uri;
      build_endpoint_target(ep, object_key, bucket_only, &base_url, &host_hdr,
                            &canonical_uri);

      // P37-13 + P46-2: Defense-in-depth refusal of plaintext http:// for SSE-C
      // whenever SSE-C headers would be transmitted.
      if (!bucket_only && sse_scope != S3SseScope::kNone && sse_snap &&
          sse_snap->mode == S3SseMode::kSseC && ep.scheme != "https" &&
          !cfg_.s3_allow_insecure_ssec_http) {
        LOG_ERROR("s3 refusing SSE-C request over plaintext http:// endpoint `",
                  ep.host_hdr);
        return -EACCES;
      }

      // P46-2: Apply SSE/SSE-C headers strictly according to explicit S3SseScope
      // (never leaking SSE-C customer keys or SSE-S3/KMS headers onto DeleteObject,
      // AbortMultipartUpload, CompleteMultipartUpload, List, or POST ?rename).
      std::vector<HttpHeader> eff_headers = extra_headers;
      if (!bucket_only && sse_scope != S3SseScope::kNone && sse_snap &&
          sse_snap->mode != S3SseMode::kNone) {
        apply_s3_sse_headers(*sse_snap, sse_scope,
                             [&](const std::string &k, const std::string &v) {
                               if (!has_header_ci(eff_headers, k)) {
                                 eff_headers.push_back(HttpHeader{k, v});
                               }
                             });
      }

      auto cred_guard = creds_->acquire();
      const std::string &cur_ak = cred_guard->access_key;
      const std::string &cur_sk = cred_guard->secret_key;
      const std::string &cur_st = cred_guard->session_token;

      // P37-12: Apply auto-calibrated server clock skew and re-sign SigV4 on
      // every retry attempt (even in single-endpoint mode) so retries across
      // Retry-After or UTC midnight never replay stale signatures.
      const time_t eff_now =
          time(nullptr) + clock_skew_atomic().load(std::memory_order_relaxed);
      const std::string amz_date = format_amz_date_utc(eff_now);
      uint8_t signing_key[32];
      const uint8_t *key_ptr =
          get_signing_key(std::string_view(amz_date).substr(0, 8), cur_sk,
                          signing_key)
              ? signing_key
              : nullptr;

      S3SigV4Input sin;
      sin.method = http_method_name(method);
      sin.host_hdr = host_hdr;
      sin.canonical_uri = canonical_uri;
      sin.query_params = query;
      sin.extra_headers = eff_headers;
      sin.payload_sha256 = payload_sha;
      sin.access_key = cur_ak;
      sin.secret_key = cur_sk;
      sin.session_token = cur_st;
      sin.region = cfg_.s3_region;
      sin.amz_date = amz_date;

      S3SigV4Output sout;
      {
        SdkStageGuard sign_stage(SdkRequestStage::kHttpSign);
        RequestStageTraceGuard sig_st(RequestStage38::kSigV4Sign);
        if (!s3_sign_v4(sin, &sout, key_ptr)) {
          return -EIO;
        }
      }

      HttpRequest req;
      req.method = method;
      req.url = base_url + canonical_uri;
      if (!sout.canonical_query.empty()) {
        req.url.push_back('?');
        req.url += sout.canonical_query;
      }
      req.headers = eff_headers;
      req.add_header("x-amz-date", sout.amz_date);
      req.add_header("x-amz-content-sha256", sout.payload_sha256);
      if (!cur_st.empty()) {
        req.add_header("x-amz-security-token", cur_st);
      }
      req.add_header("Authorization", sout.authorization);
      if (!has_header_ci(req.headers, "User-Agent")) {
        req.add_header("User-Agent",
                       build_structured_user_agent("ossfs2", cfg_.s3_bucket,
                                                   cfg_.s3_region));
      }
      req.authenticated = false;
      req.follow_redirects = false;
      req.cancel_token = cancel_token;
      req.sink = sink;
      if (timeout_override_us > 0) req.timeout_us = timeout_override_us;
      if (connect_timeout_override_us > 0) {
        req.connect_timeout_us = connect_timeout_override_us;
      }
      if (delete_deadline_us > 0) {
        const uint64_t now_us = steady_now_us();
        if (now_us >= delete_deadline_us) return -ETIMEDOUT;
        const uint64_t rem_us = delete_deadline_us - now_us;
        const uint64_t clamped_us =
            (req.timeout_us > 0) ? std::min<uint64_t>(req.timeout_us, rem_us)
                                 : rem_us;
        req.timeout_us = std::max<uint64_t>(clamped_us, 1000ULL);
        req.connect_timeout_us =
            (req.connect_timeout_us > 0)
                ? std::min<uint64_t>(req.connect_timeout_us, req.timeout_us)
                : req.timeout_us;
        req.strict_deadline = true;
      }
      // Zero-copy large inline bodies (>= 4 KiB) via stack IovecUploadSource
      // so 5-64 MiB S3 upload chunks are never copied into req.body.
      struct iovec inline_iov {};
      std::unique_ptr<IovecUploadSource> inline_src;
      if (body_source != nullptr && body_size > 0) {
        req.body_source = body_source;
        req.body_offset = body_offset;
        req.body_size = body_size;
      } else if (!inline_body.empty()) {
        if (inline_body.size() >= 4096) {
          inline_iov.iov_base = const_cast<char *>(inline_body.data());
          inline_iov.iov_len = inline_body.size();
          inline_src = std::make_unique<IovecUploadSource>(&inline_iov, 1);
          req.body_source = inline_src.get();
          req.body_offset = 0;
          req.body_size = inline_body.size();
        } else {
          req.body = inline_body;
        }
      } else if (method == HttpMethod::kPut || method == HttpMethod::kPost) {
        req.send_empty_body = true;
      }

      resp_out->clear();
      // P37-12 + P41-7: Always disable inner retries in execute() so send_s3()
      // owns retry/failover and re-signs SigV4 with a fresh x-amz-date on every
      // retry (eliminating stale-SigV4 inner retries & outer*inner amplification).
      req.disable_inner_retries = true;
      int r = 0;
      {
        SdkStageGuard io_stage(SdkRequestStage::kHttpSend);
        RequestStageTraceGuard io_st(RequestStage38::kHttpSendBody);
        r = execute(req, *resp_out, /*allow_retry=*/false);
      }
      // P41-7 + P46-7: Allow one-shot SigV4-resigned retry on unambiguous
      // pre-send transport failures ONLY when no strict deadline is active.
      if (r < 0 && !has_strict_deadline && resp_out->transport_pre_send_error &&
          !pre_send_retried && is_retryable_s3_errno(r)) {
        pre_send_retried = true;
        --attempt;
        continue;
      }
      // P37-12 + P41-7: Auto-calibrate server clock skew once on
      // RequestTimeTooSkewed/RequestExpired or bodyless HEAD 403, comparing
      // against current calibrated `cur_skew` so skewed hosts never trigger
      // perpetual duplicate HEAD retries on legitimate 403 AccessDenied!
      if (r == 0 && !skew_retried &&
          (!has_strict_deadline ||
           (delete_deadline_us > 0 && steady_now_us() < delete_deadline_us)) &&
          (resp_out->status == 403 || resp_out->status == 400)) {
        std::string err_code = s3_extract_error_code(resp_out->body);
        const bool xml_skew = (err_code == "RequestTimeTooSkewed" ||
                               err_code == "RequestExpired");
        const bool head_403_no_body =
            (method == HttpMethod::kHead && resp_out->status == 403 &&
             resp_out->body.empty());
        if (xml_skew || head_403_no_body) {
          struct timespec srv_ts {};
          bool got_srv_time = false;
          std::string_view date_hdr = resp_out->header("Date");
          if (!date_hdr.empty() && s3_parse_http_date(date_hdr, &srv_ts)) {
            got_srv_time = true;
          } else if (xml_skew) {
            std::string srv_xml =
                s3_extract_xml_tag(resp_out->body, "ServerTime");
            if (!srv_xml.empty() && s3_parse_http_date(srv_xml, &srv_ts)) {
              got_srv_time = true;
            }
          }
          if (got_srv_time) {
            const int64_t delta =
                static_cast<int64_t>(srv_ts.tv_sec) -
                static_cast<int64_t>(time(nullptr));
            const int64_t cur_skew =
                clock_skew_atomic().load(std::memory_order_relaxed);
            const int64_t residual = std::llabs(delta - cur_skew);
            const bool skew_significant =
                (xml_skew && residual >= 5) ||
                (!xml_skew && (delta >= 300 || delta <= -300) && residual >= 60);
            if (skew_significant && delta >= -86400 && delta <= 86400) {
              clock_skew_atomic().store(delta, std::memory_order_relaxed);
              LOG_WARN("s3 calibrated clock skew delta=`s after ` for `", delta,
                       xml_skew ? err_code : std::string("HEAD-403-DateSkew"),
                       object_key);
              skew_retried = true;
              --attempt;
              continue;
            }
          }
        }
      }
      // P17 (P0-7) + P41-7: One-shot pre-commit reactive refresh & re-sign on
      // explicit ExpiredToken/TokenRefreshRequired (safe even when allow_retry
      // is false, e.g. CompleteMultipartUpload, because auth failed pre-commit!).
      if (r == 0 && !cred_refreshed && has_dynamic_creds() &&
          (!has_strict_deadline ||
           (delete_deadline_us > 0 && steady_now_us() < delete_deadline_us)) &&
          is_expired_cred_error(*resp_out)) {
        std::string cerr;
        if (refresh_dynamic_credentials(/*force=*/true, &cerr, cancel_token)) {
          LOG_INFO("s3 refreshed dynamic credentials after HTTP ` for `",
                   resp_out->status, object_key);
          cred_refreshed = true;
          --attempt;
          continue;
        }
      }
      // P16-D (SsecRecovery) + P41-7 + P46-2 + P47-6 + P75 (G71-P1-01):
      // Reload rotated file-backed SSE-C key once on pre-commit HTTP 400/403
      // key-mismatch ONLY when no immutable session snapshot (`frozen_sse`) is
      // bound; never switch keys mid-multipart upload.
      if (r == 0 && frozen_sse == nullptr && !ssec_reloaded &&
          !has_strict_deadline &&
          sse_scope != S3SseScope::kNone && sse_snap &&
          sse_snap->mode == S3SseMode::kSseC &&
          !cfg_.s3_sse_c_key_file.empty() &&
          (resp_out->status == 400 || resp_out->status == 403)) {
        std::string reload_err;
        if (sse_mgr_->maybe_reload_if_changed(&reload_err)) {
          LOG_INFO("s3 SsecRecovery reloaded rotated SSE-C key file for `",
                   object_key);
          sse_snap_owned = sse_mgr_->freeze_snapshot();
          sse_snap = sse_snap_owned.get();
          ssec_reloaded = true;
          --attempt;
          continue;
        }
        (void)trigger_ssec_async_recovery();
      }
      if (!eff_allow_retry) {
        if (r == 0) {
          record_http_outcome(*resp_out);
        } else if (RemoteFastFail::is_trip_worthy_errno(r)) {
          fast_fail().record_hard_failure(r);
          ff_guard.disarm();
        }
        return r;
      }

      if (r < 0) {
        if (attempt >= outer_max || !is_retryable_s3_errno(r)) {
          if (RemoteFastFail::is_trip_worthy_errno(r)) {
            fast_fail().record_hard_failure(r);
            ff_guard.disarm();
          }
          return r;
        }
        if (delete_deadline_us > 0) {
          uint64_t now_us = steady_now_us();
          if (now_us + 100000ULL >= delete_deadline_us) return r;
        }
        LOG_WARN("s3 ` ` on ` failed with errno `, retrying (attempt `/`)",
                 http_method_name(method), redact_url(req.url), ep.host_hdr, -r,
                 attempt, outer_max);
        if (!multi_ep || static_cast<size_t>(attempt) >= endpoints_.size()) {
          uint64_t delay = jitter_us(retry_.delay_us(attempt));
          if (delete_deadline_us > 0) {
            uint64_t now_us = steady_now_us();
            if (now_us >= delete_deadline_us) return r;
            delay = std::min<uint64_t>(delay, delete_deadline_us - now_us);
          }
          if (!sleep_us_cancelable(delay, cancel_token)) {
            return -ECANCELED;
          }
        }
        continue;
      }

      const bool rl = is_rate_limited(*resp_out);
      const int eff_max = retry_.effective_max_attempts(rl);
      if (attempt < eff_max && (rl || is_retryable(*resp_out))) {
        if (delete_deadline_us > 0) {
          uint64_t now_us = steady_now_us();
          if (now_us + 100000ULL >= delete_deadline_us) {
            record_http_outcome(*resp_out);
            return 0;
          }
        }
        LOG_WARN("s3 ` ` on ` got HTTP `, retrying (attempt `/`)",
                 http_method_name(method), redact_url(req.url), ep.host_hdr,
                 resp_out->status, attempt, eff_max);
        if (!multi_ep || rl ||
            static_cast<size_t>(attempt) >= endpoints_.size()) {
          uint64_t delay =
              jitter_us(retry_.delay_us(attempt, resp_out->header("Retry-After")));
          if (delete_deadline_us > 0) {
            uint64_t now_us = steady_now_us();
            if (now_us >= delete_deadline_us) {
              record_http_outcome(*resp_out);
              return 0;
            }
            delay = std::min<uint64_t>(delay, delete_deadline_us - now_us);
          }
          if (!sleep_us_cancelable(delay, cancel_token)) {
            return -ECANCELED;
          }
        }
        continue;
      }
      record_http_outcome(*resp_out);
      return 0;
    }
  }



DriveItem S3Api::item_from_head(const std::string &id, const std::string &parent_id,
                           const std::string &name,
                           const HttpResponse &resp,
                           bool *hdr_err_out,
                           bool allow_missing_dir_cl) const {
    if (hdr_err_out) *hdr_err_out = false;
    DriveItem it;
    it.id = id;
    it.parent_id = parent_id;
    it.name = name;
    it.is_dir = false;
    std::string_view cl_sv, etag_sv;
    if (!resp.singleton_header("Content-Length", &cl_sv) ||
        !resp.singleton_header("ETag", &etag_sv)) {
      LOG_ERROR("s3 HEAD duplicate Content-Length/ETag header for `", id);
      if (hdr_err_out) *hdr_err_out = true;
      return it;
    }
    // P24 (P1-11, TosFuse): Recognize 0-byte non-slash directory markers with
    // Content-Type: application/x-directory or httpd/unix-directory.
    std::string_view ct = resp.header("Content-Type");
    size_t semi = ct.find(';');
    if (semi != std::string_view::npos) ct = ct.substr(0, semi);
    while (!ct.empty() && (ct.back() == ' ' || ct.back() == '\t')) {
      ct.remove_suffix(1);
    }
    const bool is_dir_ct =
        ascii_equals_ignore_case(ct, "application/x-directory") ||
        ascii_equals_ignore_case(ct, "httpd/unix-directory");

    // P46-5: Require a valid, single-valued, non-negative decimal
    // Content-Length <= INT64_MAX for non-directory objects (fail closed
    // instead of silently fabricating size = 0).
    const bool has_cl_hdr = has_header_ci(resp.headers, "Content-Length");
    if (has_cl_hdr) {
      uint64_t cl = 0;
      if (!parse_u64_sv(cl_sv, &cl) ||
          cl > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
        LOG_ERROR("s3 HEAD invalid Content-Length '`' for `",
                  std::string(cl_sv), id);
        if (hdr_err_out) *hdr_err_out = true;
        return it;
      }
      it.size = cl;
    } else if (allow_missing_dir_cl || is_dir_ct) {
      it.size = 0;
    } else {
      LOG_ERROR("s3 HEAD missing Content-Length header for `", id);
      if (hdr_err_out) *hdr_err_out = true;
      return it;
    }
    if (it.size == 0 && is_dir_ct) {
      it.is_dir = true;
    }
    std::string raw_etag = strip_etag_quotes(etag_sv);
    it.version = raw_etag;
    it.etag = quote_etag(raw_etag);
    if (is_hex_md5(raw_etag)) {
      it.content_hash = to_lower_ascii(raw_etag);
    }

    struct timespec mt {};
    uint64_t meta_mtime = 0;
    if (parse_u64_sv(resp.header("x-amz-meta-mtime"), &meta_mtime) &&
        meta_mtime > 0) {
      mt.tv_sec = static_cast<time_t>(meta_mtime);
      uint64_t meta_mtime_ns = 0;
      if (parse_u64_sv(resp.header("x-amz-meta-mtime-ns"), &meta_mtime_ns) &&
          meta_mtime_ns < 1000000000ULL) {
        mt.tv_nsec = static_cast<long>(meta_mtime_ns);
      }
    } else {
      std::string_view lm = resp.header("Last-Modified");
      if (!lm.empty()) (void)s3_parse_http_date(lm, &mt);
    }
    it.mtime = mt;

    uint64_t meta_btime = 0;
    if (parse_u64_sv(resp.header("x-amz-meta-btime"), &meta_btime) &&
        meta_btime > 0) {
      it.btime = timespec{static_cast<time_t>(meta_btime), 0};
    } else {
      it.btime = mt;
    }

    // P6-2 / P16-C1: Parse POSIX object hardlink metadata (including
    // zero-copy Anchor/Alias role, anchor key, and logical size).
    std::string_view hl_group = resp.header(HardlinkRegistry::kHdrGroup);
    std::string_view hl_refs = resp.header(HardlinkRegistry::kHdrRefs);
    std::string_view hl_role = resp.header(HardlinkRegistry::kHdrRole);
    std::string_view hl_anchor = resp.header(HardlinkRegistry::kHdrAnchor);
    if (!hl_group.empty() && !hl_refs.empty() && hl_role != "plain") {
      it.hardlink_group.assign(hl_group.data(), hl_group.size());
      it.hardlink_role.assign(hl_role.data(), hl_role.size());
      it.hardlink_anchor.assign(hl_anchor.data(), hl_anchor.size());
      it.hardlink_refs = HardlinkRegistry::decode_refs(hl_refs);
      if (it.hardlink_role == "alias" && it.size == 0) {
        uint64_t alias_sz = 0;
        if (parse_u64_sv(resp.header("x-amz-meta-ossfs-hardlink-size"),
                         &alias_sz)) {
          it.size = alias_sz;
        }
        std::string_view hl_etag = resp.header("x-amz-meta-ossfs-hardlink-etag");
        if (!hl_etag.empty()) {
          it.version.assign(hl_etag.data(), hl_etag.size());
          it.etag = quote_etag(it.version);
          if (is_hex_md5(it.version)) {
            it.content_hash = to_lower_ascii(it.version);
          }
        }
      }
    }
    // P16-D: Parse persisted arbitrary `user.*` xattrs from `x-amz-meta-user-*`.
    it.user_xattrs_loaded = true;
    for (const auto &h : resp.headers) {
      std::string low = to_lower_ascii(h.name);
      if (low.size() > 16 && low.compare(0, 16, "x-amz-meta-user-") == 0) {
        it.user_xattrs["user." + low.substr(16)] =
            s3_url_decode(h.value, /*plus_as_space=*/false);
      } else if (low == "x-amz-meta-ossfs-xattrs-b64" && !h.value.empty()) {
        std::string json;
        if (PosixAclHelper::base64_decode(h.value, &json)) {
          size_t pos = 0;
          while (pos < json.size()) {
            size_t q1 = json.find('"', pos);
            if (q1 == std::string::npos) break;
            size_t q2 = json.find('"', q1 + 1);
            if (q2 == std::string::npos) break;
            size_t col = json.find(':', q2 + 1);
            if (col == std::string::npos) break;
            size_t q3 = json.find('"', col + 1);
            if (q3 == std::string::npos) break;
            size_t q4 = json.find('"', q3 + 1);
            if (q4 == std::string::npos) break;
            std::string dk, dv;
            if (PosixAclHelper::base64_decode(
                    std::string_view(json).substr(q1 + 1, q2 - q1 - 1), &dk) &&
                PosixAclHelper::base64_decode(
                    std::string_view(json).substr(q3 + 1, q4 - q3 - 1), &dv) &&
                !dk.empty()) {
              it.user_xattrs[std::move(dk)] = std::move(dv);
            }
            pos = q4 + 1;
          }
        }
      }
    }
    // P17 / P18 (P1-1): Parse optional persisted POSIX mode (with full S_IFMT),
    // uid/gid/atime/rdev, symlink target, storage class, and POSIX.1e ACLs.
    uint64_t parsed_posix = 0;
    if (parse_u64_sv(resp.header("x-amz-meta-ossfs-mode"), &parsed_posix)) {
      const uint32_t candidate =
          static_cast<uint32_t>(parsed_posix & (S_IFMT | 07777ULL));
      if (is_valid_st_mode(candidate)) {
        it.has_posix_mode = true;
        it.posix_mode = candidate;
      }
    }
    if (parse_u64_sv(resp.header("x-amz-meta-ossfs-uid"), &parsed_posix)) {
      it.has_posix_uid = true;
      it.posix_uid = static_cast<uint32_t>(parsed_posix);
    }
    if (parse_u64_sv(resp.header("x-amz-meta-ossfs-gid"), &parsed_posix)) {
      it.has_posix_gid = true;
      it.posix_gid = static_cast<uint32_t>(parsed_posix);
    }
    if (parse_u64_sv(resp.header("x-amz-meta-atime"), &parsed_posix) &&
        parsed_posix > 0) {
      it.has_posix_atime = true;
      long at_ns = 0;
      uint64_t parsed_ns = 0;
      if (parse_u64_sv(resp.header("x-amz-meta-atime-ns"), &parsed_ns) &&
          parsed_ns < 1000000000ULL) {
        at_ns = static_cast<long>(parsed_ns);
      }
      it.posix_atime = timespec{static_cast<time_t>(parsed_posix), at_ns};
    }
    if (parse_u64_sv(resp.header("x-amz-meta-ctime"), &parsed_posix) &&
        parsed_posix > 0) {
      it.has_posix_ctime = true;
      long ct_ns = 0;
      uint64_t parsed_ns = 0;
      if (parse_u64_sv(resp.header("x-amz-meta-ctime-ns"), &parsed_ns) &&
          parsed_ns < 1000000000ULL) {
        ct_ns = static_cast<long>(parsed_ns);
      }
      it.posix_ctime = timespec{static_cast<time_t>(parsed_posix), ct_ns};
    }
    if (parse_u64_sv(resp.header("x-amz-meta-ossfs-rdev"), &parsed_posix)) {
      it.has_posix_rdev = true;
      it.posix_rdev = parsed_posix;
    }
    std::string_view sym_flag = resp.header("x-amz-meta-ossfs-symlink");
    std::string_view sym_target =
        resp.header("x-amz-meta-ossfs-symlink-target");
    if (sym_flag == "1" || !sym_target.empty() ||
        (it.has_posix_mode && S_ISLNK(it.posix_mode))) {
      it.is_symlink = true;
      if (!sym_target.empty()) {
        it.symlink_target =
            s3_url_decode(sym_target, /*plus_as_space=*/false);
        if (it.size == 0) it.size = it.symlink_target.size();
      }
    }
    std::string_view sc = resp.header("x-amz-storage-class");
    if (!sc.empty()) {
      it.storage_class.assign(sc.data(), sc.size());
    }
    std::string_view acl_acc_b64 = resp.header("x-amz-meta-ossfs-acl-access");
    if (!acl_acc_b64.empty()) {
      std::string raw_acl;
      if (PosixAclHelper::base64_decode(acl_acc_b64, &raw_acl) &&
          !raw_acl.empty()) {
        it.user_xattrs["system.posix_acl_access"] = std::move(raw_acl);
      }
    }
    std::string_view acl_def_b64 = resp.header("x-amz-meta-ossfs-acl-default");
    if (!acl_def_b64.empty()) {
      std::string raw_acl;
      if (PosixAclHelper::base64_decode(acl_def_b64, &raw_acl) &&
          !raw_acl.empty()) {
        it.user_xattrs["system.posix_acl_default"] = std::move(raw_acl);
      }
    }
    return it;
  }



int S3Api::probe_folder(const std::string &norm_id, const std::string &parent_id,
                   const std::string &name, const std::string &dir_prefix,
                   DriveItem *out) {
    HttpResponse resp;
    int r = send_s3(HttpMethod::kGet, "", /*bucket_only=*/true,
                    {{"list-type", "2"},
                     {"prefix", dir_prefix},
                     {"max-keys", "1"},
                     {"encoding-type", "url"}},
                    {}, {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                    /*allow_unsigned=*/false, nullptr, &resp, 0, 0, nullptr, 0,
                    S3SseScope::kNone);
    if (r < 0) return r;
    if (!resp.ok()) return map_s3_error("GET", dir_prefix, resp);

    S3ListV2Result parsed;
    if (!s3_parse_list_v2_xml(resp.body, &parsed)) return -EIO;
    if (parsed.objects.empty() && parsed.common_prefixes.empty()) {
      return -ENOENT;
    }
    // P52 (P1-02): If ListObjectsV2 returned the explicit directory marker
    // `dir_prefix`, issue `HEAD dir_prefix` so full POSIX attributes (mode,
    // uid, gid, mtime, xattrs) are never lost on cold stat/lookup!
    if (!parsed.objects.empty() && parsed.objects[0].key == dir_prefix) {
      HttpResponse hresp;
      int hr = send_s3(HttpMethod::kHead, dir_prefix, /*bucket_only=*/false, {},
                       {}, {}, nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                       /*allow_unsigned=*/false, nullptr, &hresp, 0, 0, nullptr,
                       0, S3SseScope::kObjectData);
      if (hr == 0 && hresp.ok()) {
        bool hdr_err = false;
        DriveItem explicit_dir =
            item_from_head(norm_id, parent_id, name, hresp, &hdr_err,
                           /*allow_missing_dir_cl=*/true);
        if (!hdr_err) {
          explicit_dir.is_dir = true;
          explicit_dir.size = 0;
          *out = std::move(explicit_dir);
          return 0;
        }
      }
    }
    // Implicit directory (no explicit `/` marker): never pollute mtime with a
    // child file's timestamp or jump to `time(nullptr)` on every call.
    static const time_t kImplicitDirStableSec = time(nullptr);
    DriveItem d;
    d.id = norm_id;
    d.parent_id = parent_id;
    d.name = name;
    d.is_dir = true;
    d.size = 0;
    d.mtime = timespec{kImplicitDirStableSec, 0};
    d.btime = d.mtime;
    *out = std::move(d);
    return 0;
  }



std::string S3Api::next_upload_token() {
    uint64_t seq = provider_shared_
                       ? (provider_shared_->s3_upload_token_seq.fetch_add(
                              1, std::memory_order_relaxed) +
                          1)
                       : (local_token_seq_.fetch_add(
                              1, std::memory_order_relaxed) +
                          1);
    uint64_t ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    return "ossfs2-" + std::to_string(::getpid()) + "-" + std::to_string(ns) +
           "-" + std::to_string(seq);
  }



std::vector<EarlyHttpPropertiesCache::HeaderPair> S3Api::extract_preserved_pairs(const std::vector<HttpHeader> &hdrs) {
    std::vector<EarlyHttpPropertiesCache::HeaderPair> out;
    for (const auto &h : hdrs) {
      std::string low = to_lower_ascii(h.name);
      if (low == "content-type" || low == "cache-control" ||
          low == "content-disposition" || low == "content-encoding" ||
          low == "content-language" || low == "expires" ||
          low == "x-amz-storage-class" ||
          low == "x-amz-website-redirect-location") {
        if (!h.value.empty()) out.emplace_back(h.name, h.value);
      } else if (low.compare(0, 11, "x-amz-meta-") == 0) {
        if (low == "x-amz-meta-ossfs-upload-token") {
          continue;
        }
        out.emplace_back(h.name, h.value);
      }
    }
    return out;
  }

bool S3Api::verify_ambiguous_complete(const std::string &key, uint64_t expected_size,
                                 const std::string &upload_token,
                                 const std::vector<std::string> &part_etags,
                                 const CancelTokenPtr &cancel_token,
                                 std::string *final_etag_out,
                                 const std::string &previous_etag) {
    SdkStageGuard stage(SdkRequestStage::kUploadVerifyComplete);
    HttpResponse head_resp;
    int hr = send_s3(HttpMethod::kHead, key, /*bucket_only=*/false, {}, {}, {},
                     nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                     /*allow_unsigned=*/false, cancel_token, &head_resp, 0, 0,
                     nullptr, 0, S3SseScope::kObjectData);
    if (hr < 0 || !head_resp.ok()) return false;
    // P52 (P2-21): Reject versioned delete-marker HEADs during ambiguous
    // CompleteMultipartUpload verification.
    if (ascii_equals_ignore_case(head_resp.header("x-amz-delete-marker"),
                                 "true")) {
      return false;
    }
    // P28 (P2-5) + P37-4: Reject directory markers, symlinks, hardlink aliases,
    // and special files if a concurrent writer replaced the key with a
    // non-regular object.
    const std::string_view ctype = head_resp.header("Content-Type");
    if (ascii_equals_ignore_case(ctype, "application/x-directory") ||
        ascii_equals_ignore_case(ctype, "application/x-symlink") ||
        ascii_equals_ignore_case(ctype, "application/x-fifo") ||
        ascii_equals_ignore_case(ctype, "application/x-chardev") ||
        ascii_equals_ignore_case(ctype, "application/x-blockdev") ||
        ascii_equals_ignore_case(ctype, "application/x-socket") ||
        head_resp.header("x-amz-meta-ossfs-symlink") == "1" ||
        head_resp.header(HardlinkRegistry::kHdrRole) == "alias" ||
        head_resp.header(HardlinkRegistry::kHdrRole) == "anchor") {
      return false;
    }
    {
      const std::string_view mode_sv =
          head_resp.header("x-amz-meta-ossfs-mode");
      uint64_t parsed_mode = 0;
      if (!mode_sv.empty() && parse_u64_sv(mode_sv, &parsed_mode)) {
        const uint64_t ftype = parsed_mode & S_IFMT;
        if (ftype != 0 && ftype != S_IFREG) return false;
      }
    }
    std::string_view cl_sv, etag_sv, remote_token;
    if (!head_resp.singleton_header("Content-Length", &cl_sv) ||
        !head_resp.singleton_header("ETag", &etag_sv) ||
        !head_resp.singleton_header("x-amz-meta-ossfs-upload-token",
                                    &remote_token)) {
      return false;
    }
    uint64_t remote_size = 0;
    if (!parse_u64_sv(cl_sv, &remote_size) || remote_size != expected_size) {
      return false;
    }
    const std::string remote_etag = strip_etag_quotes(etag_sv);
    if (!previous_etag.empty() && remote_etag == previous_etag) {
      return false;
    }
    const bool token_match =
        !upload_token.empty() && remote_token == upload_token;
    const std::string expected_mp_etag = s3_compute_multipart_etag(part_etags);
    const bool etag_match =
        !expected_mp_etag.empty() && remote_etag == expected_mp_etag;
    // P37-4: When an upload_token was stamped onto CreateMultipartUpload,
    // REQUIRE an exact token match — NEVER allow an identical-content ETag to
    // override a conflicting or absent upload token!
    if (!upload_token.empty()) {
      if (!token_match) return false;
    } else {
      if (!etag_match) return false;
    }

    if (final_etag_out) *final_etag_out = remote_etag;
    if (provider_shared_) {
      provider_shared_->s3_ambiguous_complete_verified.fetch_add(
          1, std::memory_order_relaxed);
    }
    LOG_WARN(
        "s3: verified ambiguous CompleteMultipartUpload via HEAD for ` "
        "(size=`, etag=`, match=`)",
        key, remote_size, remote_etag, token_match ? "upload-token" : "etag");
    return true;
  }



int S3Api::delete_single_key(const std::string &key,
                        uint64_t shared_deadline_steady_us) {
    SdkStageGuard stage(SdkRequestStage::kRemoteDelete);
    if (shared_deadline_steady_us > 0 &&
        steady_now_us() >= shared_deadline_steady_us) {
      return -ETIMEDOUT;
    }
    HttpResponse resp;
    // P37-16 + P42-3 + P46-7: Strict deadline-bounded DELETE (no retry, no
    // SSE/SSE-C headers, exact deadline clamped without +10s tail padding).
    int r = send_s3(HttpMethod::kDelete, key, /*bucket_only=*/false, {}, {}, {},
                    nullptr, 0, 0, nullptr, /*allow_retry=*/false,
                    /*allow_unsigned=*/false, nullptr, &resp,
                    /*timeout_override_us=*/kDefaultDeleteDeadlineCapUs, 0,
                    nullptr, shared_deadline_steady_us, S3SseScope::kNone);
    if (r < 0) return r;
    if (resp.ok() || resp.status == 404) {
      invalidate_early_props(key);
      return 0;
    }
    return map_s3_error("DELETE", key, resp);
  }



int S3Api::delete_keys_batch(const std::vector<std::string> &keys,
                        uint64_t shared_deadline_steady_us) {
    for (const auto &k : keys) {
      invalidate_early_props(k);
    }
    // P42-3: Share a single cumulative deadline across all 1000-key batches.
    const uint64_t eff_deadline =
        shared_deadline_steady_us > 0
            ? shared_deadline_steady_us
            : (steady_now_us() +
               std::max<uint64_t>(kDefaultDeleteDeadlineCapUs,
                                  kDefaultDeleteDeadlineCapUs *
                                      std::min<uint64_t>(
                                          (keys.size() + kS3DeleteBatchMax - 1) /
                                              kS3DeleteBatchMax,
                                          4ULL)));
    size_t pos = 0;
    while (pos < keys.size()) {
      const uint64_t now = steady_now_us();
      if (now >= eff_deadline) {
        LOG_WARN("s3 delete_keys_batch cumulative deadline exceeded at `/` keys",
                 pos, keys.size());
        return -ETIMEDOUT;
      }
      size_t end = std::min(keys.size(), pos + kS3DeleteBatchMax);
      std::string xml = "<Delete><Quiet>true</Quiet>";
      for (size_t i = pos; i < end; i++) {
        xml += "<Object><Key>";
        xml += s3_xml_escape(keys[i]);
        xml += "</Key></Object>";
      }
      xml += "</Delete>";

      std::vector<HttpHeader> hdrs = {
          {"Content-Type", "application/xml"},
          {"Content-MD5", s3_md5_base64(xml)},
      };
      HttpResponse resp;
      int r = send_s3(HttpMethod::kPost, "", /*bucket_only=*/true,
                      {{"delete", ""}}, hdrs, xml, nullptr, 0, 0, nullptr,
                      /*allow_retry=*/false, /*allow_unsigned=*/false, nullptr,
                      &resp, eff_deadline - now, 0, nullptr, eff_deadline,
                      S3SseScope::kNone);
      if (r < 0) return r;
      if (!resp.ok()) return map_s3_error("POST", "?delete", resp);

      std::vector<S3DeleteError> errs;
      s3_parse_delete_errors_xml(resp.body, &errs);
      for (const auto &e : errs) {
        if (e.code == "NoSuchKey") continue;
        LOG_ERROR("s3 delete_batch failed for key `: ` (`)", e.key, e.code,
                  e.message);
        return map_s3_error_code(e.code, 500);
      }
      pos = end;
    }
    return 0;
  }



int S3Api::list_all_objects_under_prefix(const std::string &prefix,
                                    std::vector<S3ListObjectEntry> *objs_out) {
    objs_out->clear();
    // P67 (G63-P1-03): Use a BFS prefix queue so HNS buckets that return
    // `<CommonPrefixes>` even when delimiter is omitted recursively expand
    // every subdirectory without losing descendants.
    std::deque<std::string> pending_prefixes;
    std::unordered_set<std::string> seen_prefixes;
    pending_prefixes.push_back(prefix);
    seen_prefixes.insert(prefix);
    while (!pending_prefixes.empty()) {
      const std::string cur_prefix = std::move(pending_prefixes.front());
      pending_prefixes.pop_front();
      std::string token;
      std::unordered_set<std::string> seen_tokens;
      while (true) {
        std::vector<std::pair<std::string, std::string>> query = {
            {"list-type", "2"},
            {"encoding-type", "url"},
            {"max-keys", "1000"},
            {"prefix", cur_prefix},
        };
        if (!token.empty()) {
          query.emplace_back("continuation-token", token);
        }
        HttpResponse resp;
        int r = send_s3(HttpMethod::kGet, "", /*bucket_only=*/true, query, {}, {},
                        nullptr, 0, 0, nullptr, /*allow_retry=*/true,
                        /*allow_unsigned=*/false, nullptr, &resp, 0, 0, nullptr,
                        0, S3SseScope::kNone);
        if (r < 0) return r;
        if (!resp.ok()) return map_s3_error("GET", cur_prefix, resp);

        S3ListV2Result parsed;
        if (!s3_parse_list_v2_xml(resp.body, &parsed)) return -EIO;
        for (auto &obj : parsed.objects) {
          objs_out->push_back(std::move(obj));
        }
        for (const auto &cp : parsed.common_prefixes) {
          if (!cp.empty() && cp != cur_prefix &&
              seen_prefixes.insert(cp).second) {
            pending_prefixes.push_back(cp);
          }
        }
        if (!parsed.is_truncated || parsed.next_continuation_token.empty()) {
          break;
        }
        // P29 (NEW-P0-9): Detect stalled/cyclic S3 pagination token to prevent
        // infinite RPC loop and unbounded memory exhaustion (OOM).
        if (!seen_tokens.insert(parsed.next_continuation_token).second) {
          LOG_ERROR("s3 list_all_objects_under_prefix detected cyclic "
                    "continuation-token '`' under prefix '`'",
                    parsed.next_continuation_token, cur_prefix);
          return -EIO;
        }
        token = std::move(parsed.next_continuation_token);
      }
    }
    return 0;
  }

// P67 (G63-P0-19 / G63-P1-02): Native TOS/S3 AppendObject (`POST ?append=&position=`).
ssize_t S3Api::append_object(const std::string &id, uint64_t position,
                             UploadSource *src, uint64_t *next_position_out,
                             uint64_t *crc64_out, std::string *etag_out) {
  if (!src) return -EINVAL;
  const std::string norm_id = normalize_item_id(id);
  if (norm_id == "/") return -EISDIR;
  const std::string key = item_id_to_key(norm_id);
  const uint64_t len = src->size();
  std::vector<HttpHeader> hdrs;
  maybe_add_storage_class(hdrs);
  HttpResponse resp;
  int r = send_s3(HttpMethod::kPost, key, /*bucket_only=*/false,
                  {{"append", ""}, {"position", std::to_string(position)}},
                  hdrs, {}, src, 0, len, nullptr, /*allow_retry=*/false,
                  /*allow_unsigned=*/true, nullptr, &resp, 0, 0, nullptr, 0,
                  S3SseScope::kWriteOrInit);
  if (r < 0) return r;
  if (!resp.ok()) {
    if (resp.status == 405 || resp.status == 501) return -ENOTSUP;
    if (resp.status == 409) return -ESTALE;
    return map_s3_error("POST", key, resp);
  }
  if (next_position_out) {
    uint64_t next_pos = position + len;
    std::string_view np_sv = resp.header("x-tos-next-append-position");
    if (np_sv.empty()) np_sv = resp.header("x-oss-next-append-position");
    if (np_sv.empty()) np_sv = resp.header("x-amz-next-append-position");
    if (!np_sv.empty()) (void)parse_u64_sv(np_sv, &next_pos);
    *next_position_out = next_pos;
  }
  if (crc64_out) {
    uint64_t srv_crc = 0;
    std::string_view crc_sv = resp.header("x-tos-hash-crc64ecma");
    if (crc_sv.empty()) crc_sv = resp.header("x-oss-hash-crc64ecma");
    if (!crc_sv.empty() && parse_u64_sv(crc_sv, &srv_crc)) {
      *crc64_out = srv_crc;
    }
  }
  if (etag_out) {
    *etag_out = strip_etag_quotes(resp.header("ETag"));
  }
  invalidate_early_props(key);
  return static_cast<ssize_t>(len);
}

int S3Api::get_symlink_target_native(const std::string &id,
                                     std::string *target_out) {
  if (!target_out) return -EINVAL;
  target_out->clear();
  if (native_symlink_support_.load(std::memory_order_acquire) < 0) {
    return -EOPNOTSUPP;
  }
  const std::string norm_id = normalize_item_id(id);
  if (norm_id == "/") return -EISDIR;
  const std::string key = item_id_to_key(norm_id);
  HttpResponse resp;
  int r = send_s3(HttpMethod::kGet, key, /*bucket_only=*/false,
                  {{"symlink", ""}}, {}, {}, nullptr, 0, 0, nullptr,
                  /*allow_retry=*/true, /*allow_unsigned=*/false, nullptr,
                  &resp, 0, 0, nullptr, 0, S3SseScope::kObjectData);
  if (r < 0) return r;
  if (!resp.ok()) {
    if (resp.status == 400 || resp.status == 405 || resp.status == 501) {
      native_symlink_support_.store(-1, std::memory_order_release);
      return -EOPNOTSUPP;
    }
    return map_s3_error("GET", key, resp);
  }
  std::string_view tgt = resp.header("x-tos-symlink-target");
  if (tgt.empty()) tgt = resp.header("x-oss-symlink-target");
  if (tgt.empty()) tgt = resp.header("x-amz-meta-ossfs-symlink-target");
  if (tgt.empty()) return -EINVAL;
  native_symlink_support_.store(1, std::memory_order_release);
  *target_out = s3_url_decode(tgt, /*plus_as_space=*/false);
  return 0;
}

int S3Api::patch_object_metadata(const std::string &key,
                                 const std::vector<HttpHeader> &meta,
                                 std::string *etag_out,
                                 std::string_view expected_etag) {
  if (inplace_metadata_support_.load(std::memory_order_acquire) < 0) {
    return -EOPNOTSUPP;
  }
  std::vector<HttpHeader> req_hdrs = meta;
  if (!expected_etag.empty() &&
      expected_etag.compare(0, 6, "local:") != 0 &&
      !has_header_ci(req_hdrs, "If-Match")) {
    req_hdrs.push_back({"If-Match", quote_etag(expected_etag)});
  }
  HttpResponse resp;
  int r = send_s3(HttpMethod::kPost, key, /*bucket_only=*/false,
                  {{"metadata", ""}}, req_hdrs, {}, nullptr, 0, 0, nullptr,
                  /*allow_retry=*/true, /*allow_unsigned=*/false, nullptr,
                  &resp, 0, 0, nullptr, 0, S3SseScope::kObjectData);
  if (r < 0) return r;
  if (!resp.ok()) {
    if (resp.status == 412) {
      invalidate_early_props(key);
      return -ESTALE;
    }
    if (resp.status == 405 || resp.status == 501) {
      inplace_metadata_support_.store(-1, std::memory_order_release);
      return -EOPNOTSUPP;
    }
    if (resp.status == 400) {
      std::string ec = s3_extract_error_code(resp.body);
      const bool is_ssec_err =
          (ec == "InvalidCustomerAlgorithm" || ec == "InvalidCustomerKey" ||
           ec == "InvalidCustomerKeyMD5");
      if (!is_ssec_err) {
        inplace_metadata_support_.store(-1, std::memory_order_release);
        return -EOPNOTSUPP;
      }
    }
    return map_s3_error("POST", key, resp);
  }
  inplace_metadata_support_.store(1, std::memory_order_release);
  if (etag_out) *etag_out = strip_etag_quotes(resp.header("ETag"));
  return 0;
}

int S3Api::delete_directory_native(const std::string &dir_id, bool recursive) {
  if (!is_hns_bucket()) return -EOPNOTSUPP;
  const std::string norm_id = normalize_item_id(dir_id);
  if (norm_id == "/") return -EBUSY;
  const std::string key = item_id_to_key(norm_id) + "/";
  std::vector<std::pair<std::string, std::string>> q;
  if (recursive) q.emplace_back("recursive", "true");
  HttpResponse resp;
  int r = send_s3(HttpMethod::kDelete, key, /*bucket_only=*/false, q, {}, {},
                  nullptr, 0, 0, nullptr, /*allow_retry=*/false,
                  /*allow_unsigned=*/false, nullptr, &resp,
                  kDefaultDeleteDeadlineCapUs, 0, nullptr, 0,
                  S3SseScope::kNone);
  if (r < 0) return r;
  if (resp.ok() || resp.status == 404) {
    invalidate_early_props(key);
    return 0;
  }
  if (resp.status == 405 || resp.status == 501) return -EOPNOTSUPP;
  return map_s3_error("DELETE", key, resp);
}

int S3Api::get_file_status_native(const std::string &id, DriveItem *out) {
  if (!out || !is_hns_bucket()) return -EOPNOTSUPP;
  const std::string norm_id = normalize_item_id(id);
  if (norm_id == "/") return get_root(out);
  std::string_view parent_sv, name_sv;
  split_path(norm_id, &parent_sv, &name_sv);
  const std::string key = item_id_to_key(norm_id);
  HttpResponse resp;
  int r = send_s3(HttpMethod::kGet, key, /*bucket_only=*/false,
                  {{"stat", ""}}, {}, {}, nullptr, 0, 0, nullptr,
                  /*allow_retry=*/true, /*allow_unsigned=*/false, nullptr,
                  &resp, 0, 0, nullptr, 0, S3SseScope::kNone);
  if (r < 0) return r;
  if (!resp.ok()) {
    if (resp.status == 405 || resp.status == 501) return -EOPNOTSUPP;
    return map_s3_error("GET", key, resp);
  }
  // P75 (G71-P1-04): Reject duplicate JSON keys fail-closed.
  if (CredentialsParser::validate_json_unique_keys(resp.body) != 0) {
    LOG_ERROR("s3 HNS ?stat returned malformed/duplicate-key JSON for `", key);
    return -EIO;
  }
  auto doc = parse_json(resp.body);
  if (!doc) return -EIO;
  DriveItem it;
  it.id = norm_id;
  it.parent_id = std::string(parent_sv);
  it.name = std::string(name_sv);
  std::string fkey = json_str(doc["Key"]);
  std::string ftype = json_str(doc["Type"]);
  if (ftype.empty()) ftype = json_str(doc["FileType"]);
  it.is_dir = (!fkey.empty() && fkey.back() == '/') ||
              ascii_equals_ignore_case(ftype, "Directory") ||
              ascii_equals_ignore_case(ftype, "Dir");
  if (ascii_equals_ignore_case(ftype, "Symlink") ||
      ascii_equals_ignore_case(ftype, "SymbolicLink")) {
    it.is_symlink = true;
  }
  if (!it.is_dir && doc["Size"]) {
    int64_t sz_i = json_int(doc["Size"], -1);
    if (sz_i >= 0) {
      it.size = static_cast<uint64_t>(sz_i);
    } else {
      uint64_t sz_u = 0;
      if (parse_u64_sv(json_str(doc["Size"]), &sz_u)) {
        it.size = sz_u;
      }
    }
  }
  std::string raw_etag = strip_etag_quotes(json_str(doc["ETag"]));
  if (raw_etag.empty()) {
    raw_etag = strip_etag_quotes(resp.header("ETag"));
  }
  if (!raw_etag.empty()) {
    it.version = raw_etag;
    it.etag = quote_etag(raw_etag);
    if (is_hex_md5(raw_etag)) {
      it.content_hash = to_lower_ascii(raw_etag);
    }
  }
  std::string lm = json_str(doc["LastModified"]);
  if (!lm.empty()) (void)s3_parse_http_date(lm, &it.mtime);
  it.btime = it.mtime;
  *out = std::move(it);
  return 0;
}



int S3Api::map_s3_error_code(std::string_view code, int http_status) const {
    if (code == "NoSuchKey" || code == "NoSuchBucket" || code == "NotFound" ||
        code == "NoSuchUpload") {
      return -ENOENT;
    }
    if (code == "DirectoryNotEmpty" || code == "DirNotEmpty") {
      return -ENOTEMPTY;
    }
    if (code == "AccessDenied" || code == "InvalidAccessKeyId" ||
        code == "SignatureDoesNotMatch" || code == "AccountProblem" ||
        code == "ExpiredToken") {
      return -EACCES;
    }
    if (code == "EntityTooLarge" || code == "ObjectSizeLimitExceeded") {
      return -EFBIG;
    }
    if (code == "KeyTooLongError") {
      return -ENAMETOOLONG;
    }
    if (code == "PreconditionFailed" || code == "MismatchObject" ||
        code == "ConditionalRequestConflict" || code == "ConditionNotMet") {
      return -ESTALE;
    }
    if (code == "SlowDown" || code == "ServiceUnavailable" ||
        code == "Throttling" || code == "UpdateConflict" ||
        code == "AppendNotCommitted" || code == "TemporarilyPaused") {
      return -EAGAIN;
    }
    if (code == "InvalidArgument" || code == "InvalidPart" ||
        code == "EntityTooSmall" || code == "MalformedXML") {
      return -EINVAL;
    }
    return http_status_to_errno(http_status);
  }



int S3Api::map_s3_error(const char *verb, std::string_view key,
                   const HttpResponse &resp) const {
    std::string code = s3_extract_error_code(resp.body);
    std::string raw_msg = s3_extract_xml_tag(resp.body, "Message");
    std::string safe_msg = diagnostic_log::sanitize(raw_msg, 256);
    // P18 (P1-10): Extract x-amz-request-id / x-amz-id-2 (plus OSS/TOS/XML
    // fallbacks) for structured logging & RemoteFastFail diagnostics.
    std::string_view req_id_sv = resp.header("x-amz-request-id");
    if (req_id_sv.empty()) req_id_sv = resp.header("x-oss-request-id");
    if (req_id_sv.empty()) req_id_sv = resp.header("x-tos-request-id");
    std::string req_id =
        req_id_sv.empty() ? s3_extract_xml_tag(resp.body, "RequestId")
                          : std::string(req_id_sv);
    std::string_view host_id_sv = resp.header("x-amz-id-2");
    std::string host_id =
        host_id_sv.empty() ? s3_extract_xml_tag(resp.body, "HostId")
                           : std::string(host_id_sv);
    std::string_view ec_sv = resp.header("x-tos-ec");
    std::string ec =
        ec_sv.empty() ? s3_extract_xml_tag(resp.body, "EC")
                      : std::string(ec_sv);
    if (ec.empty() && !resp.body.empty() && resp.body[0] == '{') {
      auto jdoc = parse_json(resp.body);
      if (jdoc) ec = json_str(jdoc["EC"]);
    }
    int err = (resp.status == 431) ? -E2BIG
                                   : map_s3_error_code(code, resp.status);
    if (!req_id.empty() || !host_id.empty() || !code.empty()) {
      fast_fail().record_request_diagnostics(req_id, host_id, code);
    }
    if (err != -ENOENT) {
      // P78 (G71-P2-18): Include structured TOS inner-code + FSXERR_V1 envelope
      // in backend error logs.
      const TosInnerCode inner =
          classify_tos_inner_code(resp.status, code, ec);
      const InitErrorCode init_code =
          classify_s3_xml_init_error(code, resp.status);
      const std::string fsxerr = format_fsxerr_v1(init_code, -err, inner);
      LOG_WARN(
          "s3 ` `/` failed: HTTP ` code='`' ec='`' req_id='`' host_id='`' "
          "msg='`' ` (errno=`)",
          verb, cfg_.s3_bucket, key, resp.status, code, ec, req_id, host_id,
          safe_msg, fsxerr, -err);
    }
    return err;
  }


std::unique_ptr<ICloudDriveApi> new_s3_api(
    const CloudDriveConfig &cfg, std::shared_ptr<OAuthTokenManager> tokens,
    std::unique_ptr<IHttpTransport> transport,
    std::shared_ptr<CloudProviderShared> provider_shared) {
  return std::make_unique<S3Api>(cfg, std::move(tokens), std::move(transport),
                                 std::move(provider_shared));
}

void set_s3_min_part_size_for_test(ICloudDriveApi *api, uint64_t bytes) {
  if (!api) return;
  auto *s3 = dynamic_cast<S3Api *>(api);
  if (s3) s3->set_min_part_size_for_test(bytes);
}

void set_s3_multipart_copy_threshold_for_test(ICloudDriveApi *api,
                                              uint64_t bytes) {
  if (!api) return;
  auto *s3 = dynamic_cast<S3Api *>(api);
  if (s3) s3->set_multipart_copy_threshold_for_test(bytes);
}

bool refresh_s3_credentials_for_test(ICloudDriveApi *api,
                                     std::string *err_out) {
  if (!api) return false;
  auto *s3 = dynamic_cast<S3Api *>(api);
  if (!s3) return false;
  return s3->refresh_dynamic_credentials(/*force=*/true, err_out);
}

}  // namespace clouddrive
}  // namespace OssFileSystem

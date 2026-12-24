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

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string_view>

#include "oss/obj_store.h"

namespace OssFileSystem {

class CredentialsParser {
 public:
  using Result = std::map<std::string, std::string>;

  static inline constexpr char kAccessKeyId[] = "AccessKeyId";
  static inline constexpr char kAccessKeySecret[] = "AccessKeySecret";
  static inline constexpr char kSecurityToken[] = "SecurityToken";
  static inline constexpr char kExpiration[] = "Expiration";

  static int from_json(const std::string &body, Result &out);

  // P47-7: Strict RFC 8259 JSON unique-key validator rejecting duplicate keys
  // in any JSON object (including Unicode-escaped duplicate keys like \u004b).
  static bool has_duplicate_json_keys(std::string_view body);
  static int validate_json_unique_keys(std::string_view body);

  static time_t expiration_to_time(std::string_view expiration);

  // P21 (P1-14, TosFuse credentials.cc): Safe credential file reader using
  // O_NONBLOCK + fstat() to reject FIFOs/sockets/devices/oversize files before
  // blocking read() can hang mount startup or background reload.
  static int read_file_safe(const std::string &path, std::string *body_out,
                            std::string *err_out = nullptr,
                            size_t max_bytes = 1024ULL * 1024);
};

// P21 (P1-14): Edge-triggered credential reload log deduplicator (emits logs
// only on OK -> FAIL, FAIL -> OK, or error-reason transitions).
class CredReloadLogDedup {
 public:
  bool should_log_failure(const std::string &reason) {
    if (!in_failure_ || reason != last_reason_) {
      in_failure_ = true;
      last_reason_ = reason;
      suppressed_ = 0;
      return true;
    }
    suppressed_++;
    return false;
  }

  bool should_log_recovery(uint64_t *suppressed_out = nullptr) {
    if (!in_failure_) return false;
    if (suppressed_out) *suppressed_out = suppressed_;
    in_failure_ = false;
    last_reason_.clear();
    suppressed_ = 0;
    return true;
  }

  uint64_t suppressed_count() const { return suppressed_; }

 private:
  bool in_failure_ = false;
  std::string last_reason_;
  uint64_t suppressed_ = 0;
};

// Decides when the refresh loop should retry after a failed credential
// refresh. New STS retry policies plug in by implementing this interface and
// supplying it via make_refresh_retry_strategy() or the strategy-injection
// constructor.
class RefreshRetryStrategy {
 public:
  static constexpr int64_t kRetryIntervalInUsec = 15ULL * 1000000;

  virtual ~RefreshRetryStrategy() = default;

  // Interval (usec) to wait before the next attempt following a failure.
  virtual int64_t next_failure_interval_usec() = 0;

  // Reset any accumulated state after a successful refresh.
  virtual void on_success() = 0;

  // HTTP providers report a 429/503 Retry-After hint (delta-seconds) here so
  // the strategy can defer the next attempt accordingly.
  virtual void set_retry_after(uint64_t seconds) = 0;
};

// Historical behavior: retry after a fixed interval, ignore Retry-After.
class FixedIntervalRetryStrategy : public RefreshRetryStrategy {
 public:
  int64_t next_failure_interval_usec() override;
  void on_success() override {}
  void set_retry_after(uint64_t) override {}
};

// Exponential backoff with jitter, honoring Retry-After deadlines.
class BackoffRetryStrategy : public RefreshRetryStrategy {
 public:
  static constexpr int64_t kMaxBackoffInUsec = 300ULL * 1000000;
  static constexpr int64_t kMaxRetryAfterInUsec = 3600ULL * 1000000;

  int64_t next_failure_interval_usec() override;
  void on_success() override;
  void set_retry_after(uint64_t seconds) override;

  // Deterministic exponential backoff for the n-th consecutive failure
  // (1-based): 15s, 30s, 60s, 120s, 240s, capped at kMaxBackoffInUsec.
  static int64_t failure_backoff_usec(uint32_t n);

 private:
  uint32_t consecutive_failures_ = 0;
  // Monotonic deadline (usec) from Retry-After, 0 means none.
  int64_t retry_after_deadline_us_ = 0;
};

// Selects fixed-interval or backoff retry based on the backoff flag.
std::unique_ptr<RefreshRetryStrategy> make_refresh_retry_strategy(
    bool backoff_enabled);

class CredentialsProvider : public Object {
 public:
  struct CredentialsInfo {
    std::shared_ptr<ObjCredentials> creds;
    int64_t next_refresh_interval_us = 0;
    CredsMeta meta;
  };

  using CredentialsValidator = std::function<bool(const ObjCredentials &)>;

  CredentialsProvider() : CredentialsProvider(false) {}
  // Enables exponential backoff with jitter (and Retry-After handling) on
  // refresh failures. Disabled by default: failures retry after a fixed
  // interval, matching the historical behavior.
  explicit CredentialsProvider(bool backoff_enabled)
      : CredentialsProvider(0, make_refresh_retry_strategy(backoff_enabled)) {}
  CredentialsProvider(uint64_t refresh_interval_sec,
                      bool backoff_enabled = false)
      : CredentialsProvider(refresh_interval_sec,
                            make_refresh_retry_strategy(backoff_enabled)) {}
  // Direct strategy injection for future custom STS retry policies.
  CredentialsProvider(uint64_t refresh_interval_sec,
                      std::unique_ptr<RefreshRetryStrategy> strategy)
      : refresh_interval_sec_(refresh_interval_sec),
        retry_strategy_(std::move(strategy)) {}
  virtual ~CredentialsProvider() = default;

  virtual CredentialsInfo refresh_credentials(CredentialsValidator validator,
                                              bool force = false);

  uint64_t generation() const {
    return generation_;
  }

  int force_refresh(uint64_t observed_gen, CredentialsValidator validator,
                    CredentialsInfo *info);

  // P30 (P1): Proportional early-refresh margin (`clamp(lifetime/3, 30, 1200)`)
  // so 15-minute STS tokens refresh at 5 minutes remaining instead of entering
  // a continuous 15-second refresh storm caused by a hardcoded 1200s margin.
  static time_t compute_proportional_refresh_margin_sec(time_t lifetime_sec) {
    if (lifetime_sec <= 0) return 60 * 20;
    time_t third = lifetime_sec / 3;
    if (third < 30) return 30;
    if (third > 1200) return 1200;
    return third;
  }

 protected:
  virtual int get_credentials(ObjCredentials &out_creds, time_t &expiration) {
    return -ENOSYS;
  }

  CredentialsInfo refresh_with_fixed_interval(CredentialsValidator validator,
                                              bool force);

  bool fetch_creds_with_retry(ObjCredentials &out_creds,
                              time_t &out_expiration);

  // HTTP providers call this when the server answers 429/503 with a
  // Retry-After header (delta-seconds form); forwards to the strategy.
  void set_retry_after(uint64_t seconds);

  // 0 means use default expiration-based strategy.
  const uint64_t refresh_interval_sec_ = 0;

  // Unsynchronized: callers must serialize refreshes.
  ObjCredentials current_creds_;
  time_t current_expiration_ = 0;
  time_t current_issued_time_ = 0;
  time_t last_refresh_time_ = 0;
  uint64_t generation_ = 0;

  static constexpr int64_t kForceRefreshCooldownUSec = 5LL * 1000 * 1000;
  int64_t force_refresh_not_before_us_ = 0;

  std::unique_ptr<RefreshRetryStrategy> retry_strategy_;
  CredReloadLogDedup log_dedup_;
};

CredentialsProvider *new_ram_role_creds_provider(std::string_view ram_role,
                                                 bool backoff_enabled = false);
CredentialsProvider *new_process_creds_provider(
    std::string_view process_cmd, uint64_t refresh_interval_sec = 0,
    bool backoff_enabled = false);

// P30 (P1): Native OIDC / Kubernetes IRSA / RRSA web-identity credentials
// provider (reads projected JWT token file safely via O_NONBLOCK + S_ISREG,
// exchanges via pluggable STS transport callback, and caches token/creds).
namespace clouddrive {
class IHttpTransport;
}

struct OidcIrsaConfig {
  std::string token_file;         // e.g. $AWS_WEB_IDENTITY_TOKEN_FILE
  std::string role_arn;           // e.g. $AWS_ROLE_ARN / $ALIBABA_CLOUD_ROLE_ARN
  std::string oidc_provider_arn;  // optional ($ALIBABA_CLOUD_OIDC_PROVIDER_ARN)
  std::string role_session_name = "ossfs2-oidc";
  std::string sts_endpoint;
  // Pluggable exchange hook `(jwt_token, cfg, &response_body_out) -> 0/-errno`.
  // Enables deterministic hermetic testing and custom STS HTTP callers.
  std::function<int(const std::string &, const OidcIrsaConfig &, std::string *)>
      sts_exchange_fn;
};

class OidcIrsaCredentialsProvider : public CredentialsProvider {
 public:
  OidcIrsaCredentialsProvider(OidcIrsaConfig cfg,
                              bool backoff_enabled = false);
  ~OidcIrsaCredentialsProvider() override;

  static OidcIrsaConfig from_environment();
  static int parse_sts_response(const std::string &body,
                                ObjCredentials *out_creds,
                                time_t *out_expiration);

 protected:
  int get_credentials(ObjCredentials &out_creds, time_t &expiration) override;

 private:
  OidcIrsaConfig cfg_;
  std::mutex transport_mu_;
  std::shared_ptr<clouddrive::IHttpTransport> transport_;
  std::string transport_endpoint_;
};

CredentialsProvider *new_oidc_irsa_creds_provider(
    const OidcIrsaConfig &cfg, bool backoff_enabled = false);

};  // namespace OssFileSystem

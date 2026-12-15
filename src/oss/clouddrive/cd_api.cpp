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

#include "cd_api.h"

#include <errno.h>
#include <openssl/evp.h>
#include <photon/thread/thread.h>
#include <strings.h>
#include <zlib.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <random>

#include "common/logger.h"
#include "metric/metrics.h"

namespace OssFileSystem {
namespace clouddrive {

DownloadUrlCache::DownloadUrlCache(uint64_t ttl_us, size_t max_entries)
    : ttl_us_(ttl_us), max_entries_(max_entries) {}

uint64_t DownloadUrlCache::now_us() {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

bool DownloadUrlCache::get(const std::string &id, const std::string &version,
                           std::string *url) {
  std::lock_guard<std::mutex> l(mu_);
  auto it = map_.find(id);
  if (it == map_.end()) return false;
  if (it->second.expire_at_us <= now_us() || it->second.version != version) {
    map_.erase(it);
    return false;
  }
  if (url) *url = it->second.url;
  return true;
}

void DownloadUrlCache::put(const std::string &id, const std::string &version,
                           std::string url, uint64_t custom_ttl_us) {
  uint64_t ttl = custom_ttl_us > 0 ? custom_ttl_us : ttl_us_;
  if (ttl == 0 || id.empty() || url.empty()) return;
  uint64_t now = now_us();
  std::lock_guard<std::mutex> l(mu_);
  if (map_.size() >= max_entries_ && map_.find(id) == map_.end()) {
    for (auto it = map_.begin(); it != map_.end();) {
      it = it->second.expire_at_us <= now ? map_.erase(it) : std::next(it);
    }
    if (map_.size() >= max_entries_) {
      // Progressive eviction: drop the oldest ~20% entries by expiration time
      // instead of clearing the whole cache.
      std::vector<std::pair<uint64_t, std::string>> victims;
      victims.reserve(map_.size());
      for (const auto &kv : map_) {
        victims.emplace_back(kv.second.expire_at_us, kv.first);
      }
      size_t drop_n = std::max<size_t>(1, victims.size() / 5);
      std::nth_element(victims.begin(), victims.begin() + drop_n, victims.end(),
                       [](const auto &a, const auto &b) {
                         return a.first < b.first;
                       });
      for (size_t i = 0; i < drop_n; i++) {
        map_.erase(victims[i].second);
      }
    }
  }
  map_[id] = Entry{std::move(url), version, now + ttl};
}

void DownloadUrlCache::erase(const std::string &id) {
  std::lock_guard<std::mutex> l(mu_);
  map_.erase(id);
}

void DownloadUrlCache::erase_prefix(const std::string &prefix) {
  if (prefix.empty()) return;
  std::string base = prefix;
  while (base.size() > 1 && base.back() == '/') base.pop_back();
  std::string slash_pfx = (base == "/") ? "/" : (base + "/");
  std::string raw_exact = "raw:" + base;
  std::string raw_slash = "raw:" + slash_pfx;
  std::lock_guard<std::mutex> l(mu_);
  for (auto it = map_.begin(); it != map_.end();) {
    const std::string &k = it->first;
    bool match =
        (k == base) || (k == raw_exact) ||
        (k.size() >= slash_pfx.size() &&
         k.compare(0, slash_pfx.size(), slash_pfx) == 0) ||
        (k.size() >= raw_slash.size() &&
         k.compare(0, raw_slash.size(), raw_slash) == 0);
    if (match) {
      it = map_.erase(it);
    } else {
      ++it;
    }
  }
}

void DownloadUrlCache::erase_if_version(const std::string &id,
                                        const std::string &version) {
  std::lock_guard<std::mutex> l(mu_);
  auto it = map_.find(id);
  if (it != map_.end() && it->second.version == version) {
    map_.erase(it);
  }
}

bool DownloadUrlCache::try_begin_resolve(const std::string &id) {
  std::lock_guard<std::mutex> l(mu_);
  return resolving_.insert(id).second;
}

void DownloadUrlCache::end_resolve(const std::string &id) {
  std::lock_guard<std::mutex> l(mu_);
  resolving_.erase(id);
}

void DownloadUrlCache::clear() {
  std::lock_guard<std::mutex> l(mu_);
  map_.clear();
  resolving_.clear();
}

size_t DownloadUrlCache::size() {
  std::lock_guard<std::mutex> l(mu_);
  return map_.size();
}

static uint64_t pacer_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

TpsPacer::TpsPacer(uint64_t rate_per_sec, uint64_t burst)
    : rate_per_sec_(rate_per_sec),
      burst_(burst > 0 ? burst : std::max<uint64_t>(1, rate_per_sec)),
      tokens_(static_cast<double>(burst_)) {}

void TpsPacer::notify_throttle(uint64_t cooldown_us) {
  if (cooldown_us == 0) return;
  constexpr uint64_t kMaxCooldownUs = 120ULL * 1000 * 1000;
  if (cooldown_us > kMaxCooldownUs) cooldown_us = kMaxCooldownUs;
  uint64_t now = pacer_now_us();
  uint64_t target = now + cooldown_us;
  uint64_t cur = cooldown_until_us_.load(std::memory_order_relaxed);
  while (target > cur &&
         !cooldown_until_us_.compare_exchange_weak(
             cur, target, std::memory_order_release,
             std::memory_order_relaxed)) {
  }
  // Brief AIMD ramp-up window after cooldown expiry so concurrent callers
  // stagger smoothly instead of triggering a thundering-herd 31034/429 wave.
  uint64_t ramp_target = target + std::min<uint64_t>(cooldown_us, 1500ULL * 1000);
  uint64_t cur_ramp = cooldown_ramp_until_us_.load(std::memory_order_relaxed);
  while (ramp_target > cur_ramp &&
         !cooldown_ramp_until_us_.compare_exchange_weak(
             cur_ramp, ramp_target, std::memory_order_release,
             std::memory_order_relaxed)) {
  }
  cooldown_events_.fetch_add(1, std::memory_order_relaxed);
  DECLARE_METRIC_VALUE(cd_pacer_cooldown, Metric::kOssMetrics, cooldown_us, 0,
                       1);
}

bool TpsPacer::acquire(const CancelTokenPtr &cancel, bool is_background,
                       uint32_t cost) {
  const double req_cost = static_cast<double>(std::max<uint32_t>(1, cost));
  struct FgGuard {
    std::atomic<uint32_t> *cnt;
    bool active;
    ~FgGuard() {
      if (active) cnt->fetch_sub(1, std::memory_order_release);
    }
  } fg{&fg_waiters_, !is_background};
  if (!is_background) {
    fg_waiters_.fetch_add(1, std::memory_order_acquire);
  }
  bool waited_for_cooldown = false;
  while (true) {
    if (cancel && cancel->is_cancelled()) return false;
    uint64_t now = pacer_now_us();
    uint64_t cd = cooldown_until_us_.load(std::memory_order_acquire);
    if (now < cd) {
      waited_for_cooldown = true;
      if (!sleep_us_cancelable(cd - now, cancel)) return false;
      continue;
    }
    if (waited_for_cooldown) {
      waited_for_cooldown = false;
      uint64_t ramp = cooldown_ramp_until_us_.load(std::memory_order_acquire);
      if (now < ramp) {
        // Stagger waking coroutines across 25..200 ms to avoid burst storms.
        uint32_t slot = stagger_seq_.fetch_add(1, std::memory_order_relaxed) % 8;
        if (slot > 0) {
          uint64_t stagger_us = static_cast<uint64_t>(slot) * 25000ULL;
          if (!sleep_us_cancelable(stagger_us, cancel)) return false;
        }
      }
    }
    if (rate_per_sec_ == 0) return true;
    if (is_background && fg_waiters_.load(std::memory_order_acquire) > 0) {
      if (!sleep_us_cancelable(5000, cancel)) return false;
      continue;
    }
    uint64_t wait_us = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      now = pacer_now_us();
      if (last_us_ == 0) {
        last_us_ = now;
        tokens_ = static_cast<double>(burst_);
      } else if (now > last_us_) {
        double elapsed_sec = static_cast<double>(now - last_us_) / 1e6;
        tokens_ = std::min(
            static_cast<double>(burst_),
            tokens_ + elapsed_sec * static_cast<double>(rate_per_sec_));
        last_us_ = now;
      }
      const double eff_cost =
          std::min(req_cost, static_cast<double>(burst_));
      const double min_needed =
          (is_background && burst_ >= 2) ? std::max(eff_cost, 2.0) : eff_cost;
      if (tokens_ >= min_needed) {
        tokens_ -= eff_cost;
        return true;
      }
      double need = min_needed - tokens_;
      wait_us = static_cast<uint64_t>(
          (need / static_cast<double>(rate_per_sec_)) * 1e6);
      if (wait_us < 1000) wait_us = 1000;
    }
    if (!sleep_us_cancelable(wait_us, cancel)) return false;
  }
}

bool HttpConcurrencyLimiter::acquire(const std::string &host,
                                     const CancelTokenPtr &cancel,
                                     Guard *guard_out) {
  if (max_global_ == 0 && max_per_host_ == 0) {
    if (guard_out) *guard_out = Guard();
    return true;
  }
  while (true) {
    if (cancel && cancel->is_cancelled()) return false;
    {
      std::unique_lock<std::mutex> lk(mu_);
      const uint64_t host_cur = cur_per_host_[host];
      if ((max_global_ == 0 || cur_global_ < max_global_) &&
          (max_per_host_ == 0 || host_cur < max_per_host_)) {
        cur_global_++;
        cur_per_host_[host] = host_cur + 1;
        uint64_t prev = peak_global_.load(std::memory_order_relaxed);
        while (cur_global_ > prev &&
               !peak_global_.compare_exchange_weak(
                   prev, cur_global_, std::memory_order_relaxed)) {
        }
        if (guard_out) *guard_out = Guard(this, host);
        return true;
      }
      if (photon::CURRENT == nullptr) {
        cv_.wait_for(lk, std::chrono::milliseconds(5));
        continue;
      }
    }
    if (!sleep_us_cancelable(1000, cancel)) return false;
  }
}

void HttpConcurrencyLimiter::release(const std::string &host) {
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (cur_global_ > 0) cur_global_--;
    auto it = cur_per_host_.find(host);
    if (it != cur_per_host_.end()) {
      if (it->second <= 1) {
        cur_per_host_.erase(it);
      } else {
        it->second--;
      }
    }
  }
  cv_.notify_all();
}

int ICloudDriveApi::set_mtime_batch(
    const std::vector<std::pair<DriveItem, struct timespec>> &updates,
    std::vector<DriveItem> *out) {
  if (out) {
    out->clear();
    out->resize(updates.size());
  }
  int first_err = 0;
  for (size_t i = 0; i < updates.size(); i++) {
    DriveItem updated;
    int r = set_mtime(updates[i].first, updates[i].second, &updated);
    if (r == 0) {
      if (out) (*out)[i] = std::move(updated);
    } else if (first_err == 0) {
      first_err = r;
    }
  }
  return first_err;
}

int ICloudDriveApi::create_folder_batch(const std::string &parent_id,
                                        const std::vector<std::string> &names,
                                        std::vector<DriveItem> *out) {
  if (out) {
    out->clear();
    out->resize(names.size());
  }
  int first_err = 0;
  for (size_t i = 0; i < names.size(); i++) {
    DriveItem created;
    int r = create_folder(parent_id, names[i], &created);
    if (r == 0) {
      if (out) (*out)[i] = std::move(created);
    } else if (first_err == 0) {
      first_err = r;
    }
  }
  return first_err;
}

int ICloudDriveApi::get_permissions_batch(const std::vector<DriveItem> &items,
                                          std::vector<std::string> *out) {
  if (out) {
    out->clear();
    out->resize(items.size());
  }
  int first_err = 0;
  for (size_t i = 0; i < items.size(); i++) {
    std::string perms;
    int r = get_item_permissions(items[i], &perms);
    if (r == 0) {
      if (out) (*out)[i] = std::move(perms);
    } else if (r != -ENODATA && first_err == 0) {
      first_err = r;
    }
  }
  return first_err;
}

CloudApiBase::CloudApiBase(const CloudDriveConfig &cfg,
                           std::shared_ptr<OAuthTokenManager> tokens,
                           std::unique_ptr<IHttpTransport> transport)
    : cfg_(cfg), tokens_(std::move(tokens)), transport_(std::move(transport)) {}

int ICloudDriveApi::revalidate_batch(const std::vector<DriveItem> &items,
                                     std::vector<RevalidateResult> *out) {
  out->clear();
  out->resize(items.size());
  for (size_t i = 0; i < items.size(); i++) {
    int r = revalidate_item(items[i], &(*out)[i].item);
    (*out)[i].err = r;
  }
  return 0;
}

int ICloudDriveApi::remove_batch(const std::vector<DriveItem> &items) {
  for (const auto &it : items) {
    int r = remove(it);
    if (r < 0 && r != -ENOENT) return r;
  }
  return 0;
}

static void set_header(HttpRequest &req, std::string_view name,
                       std::string value) {
  for (auto &h : req.headers) {
    if (h.name.size() == name.size() &&
        strncasecmp(h.name.data(), name.data(), name.size()) == 0) {
      h.value = std::move(value);
      return;
    }
  }
  req.add_header(std::string(name), std::move(value));
}

static bool is_retryable_errno(int r) {
  return r != -ENOMEM && r != -ENOBUFS && r != -EINVAL && r != -ECANCELED;
}

// +/-20% jitter so that per-vCPU stores retrying after the same throttling
// response do not hit the server in lockstep.
static uint64_t with_jitter(uint64_t us) {
  thread_local std::minstd_rand rng(std::random_device{}());
  if (us < 10) return us;
  uint64_t span = us / 5;
  return us - span + rng() % (2 * span + 1);
}

std::string CloudApiBase::redact_url(std::string_view url) {
  return redact_http_url(url);
}

void CloudApiBase::apply_auth(HttpRequest &req,
                              const std::string &token) const {
  set_header(req, "Authorization", "Bearer " + token);
}

bool CloudApiBase::is_auth_error(const HttpResponse &resp) const {
  return resp.status == 401;
}

bool CloudApiBase::is_retryable(const HttpResponse &resp) const {
  return RetryPolicy::is_retryable_status(resp.status);
}

bool CloudApiBase::is_rate_limited(const HttpResponse &resp) const {
  return resp.status == 429;
}

int CloudApiBase::execute(HttpRequest &req, HttpResponse &resp,
                          bool allow_retry) {
  int auth_refreshes = 0;
  size_t sa_rotations = 0;
  const size_t max_sa_rotations =
      (tokens_ && tokens_->service_account_pool_size() > 1)
          ? std::min<size_t>(
                tokens_->service_account_pool_size() - 1,
                static_cast<size_t>(retry_.effective_max_attempts(true)))
          : 0;
  auto upsert_header = [&](const char *name, std::string val) {
    for (auto &h : req.headers) {
      if (ascii_equals_ignore_case(h.name, name)) {
        h.value = std::move(val);
        return;
      }
    }
    req.add_header(name, std::move(val));
  };
  auto generate_uuid_v4 = []() -> std::string {
    thread_local std::mt19937_64 rng([]() {
      std::random_device rd;
      return (static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd());
    }());
    uint64_t a = rng();
    uint64_t b = rng();
    // RFC 4122 version 4, variant 1.
    a = (a & 0xFFFFFFFFFFFF0FFFULL) | 0x0000000000004000ULL;
    b = (b & 0x3FFFFFFFFFFFFFFFULL) | 0x8000000000000000ULL;
    char buf[40];
    std::snprintf(buf, sizeof(buf),
                  "%08x-%04x-%04x-%04x-%012llx",
                  static_cast<uint32_t>(a >> 32),
                  static_cast<uint32_t>((a >> 16) & 0xFFFF),
                  static_cast<uint32_t>(a & 0xFFFF),
                  static_cast<uint32_t>((b >> 48) & 0xFFFF),
                  static_cast<unsigned long long>(b & 0xFFFFFFFFFFFFULL));
    return std::string(buf);
  };
  if (provider() == Provider::kOneDrive && req.authenticated) {
    bool has_cid = false;
    for (const auto &h : req.headers) {
      if (ascii_equals_ignore_case(h.name, "client-request-id")) {
        has_cid = true;
        break;
      }
    }
    if (!has_cid) {
      req.add_header("client-request-id", generate_uuid_v4());
    }
  }
  for (int attempt = 1;; attempt++) {
    if (req.cancel_token && req.cancel_token->is_cancelled()) {
      return -ECANCELED;
    }
    if (provider() == Provider::kOneDrive && attempt > 1) {
      upsert_header("Retry-Attempt", std::to_string(attempt - 1));
    }
    uint64_t generation = 0;
    if (req.authenticated) {
      std::string token;
      int r = tokens_->get_access_token(transport_.get(), &token, &generation);
      if (r < 0) return r;
      apply_auth(req, token);
    }

    if (pacer_ &&
        !pacer_->acquire(req.cancel_token, req.is_background, req.batch_cost)) {
      return -ECANCELED;
    }
    if (bw_limiter_) {
      uint64_t up_bytes = req.body_size + req.body.size();
      if (up_bytes > 0 && !bw_limiter_->consume_up(up_bytes, req.cancel_token)) {
        return -ECANCELED;
      }
    }
    HttpConcurrencyLimiter::Guard conc_guard;
    if (concurrency_limiter_) {
      std::string host;
      size_t scheme = req.url.find("://");
      if (scheme != std::string::npos) {
        size_t hs = scheme + 3;
        size_t he = req.url.find_first_of("/?#", hs);
        host = req.url.substr(hs, he == std::string::npos ? std::string::npos
                                                          : he - hs);
      }
      if (!concurrency_limiter_->acquire(host, req.cancel_token, &conc_guard)) {
        return -ECANCELED;
      }
    }
    auto req_start = std::chrono::steady_clock::now();
    int r = transport_->send(req, resp);
    conc_guard.release();
    if (r == 0 && bw_limiter_) {
      uint64_t down_bytes = resp.body.size() + resp.sink_bytes;
      if (down_bytes > 0 &&
          !bw_limiter_->consume_down(down_bytes, req.cancel_token)) {
        return -ECANCELED;
      }
    }
    uint64_t elapsed_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - req_start)
            .count());
    uint64_t xfer_bytes = req.body_size + req.body.size() + resp.body.size() +
                          resp.sink_bytes;
    {
      DECLARE_METRIC_VALUE(cd_api_request, Metric::kOssMetrics, elapsed_us,
                           xfer_bytes, 1);
    }
    switch (provider()) {
      case Provider::kOneDrive: {
        DECLARE_METRIC_VALUE(cd_onedrive_api, Metric::kOssMetrics, elapsed_us,
                             xfer_bytes, 1);
        break;
      }
      case Provider::kGoogleDrive: {
        DECLARE_METRIC_VALUE(cd_gdrive_api, Metric::kOssMetrics, elapsed_us,
                             xfer_bytes, 1);
        break;
      }
      case Provider::kBaidu: {
        DECLARE_METRIC_VALUE(cd_baidu_api, Metric::kOssMetrics, elapsed_us,
                             xfer_bytes, 1);
        break;
      }
      default:
        break;
    }

    if (r < 0) {
      if (allow_retry && attempt < retry_.max_attempts &&
          is_retryable_errno(r)) {
        uint64_t delay = retry_.delay_us(attempt);
        {
          DECLARE_METRIC_VALUE(cd_api_retry, Metric::kOssMetrics, delay, 0, 1);
        }
        LOG_WARN("` ` failed with errno `, retrying (attempt `)",
                 http_method_name(req.method), redact_url(req.url), -r,
                 attempt);
        if (!sleep_us_cancelable(with_jitter(delay), req.cancel_token)) {
          return -ECANCELED;
        }
        continue;
      }
      {
        DECLARE_METRIC_VALUE(cd_api_error, Metric::kOssMetrics, elapsed_us, 0,
                             1);
      }
      return r;
    }

    if (req.authenticated && req.allow_auth_refresh && auth_refreshes < 2 &&
        is_auth_error(resp)) {
      // The token may have been revoked or rotated concurrently; force refresh.
      auth_refreshes++;
      {
        DECLARE_METRIC_VALUE(cd_api_auth_refresh, Metric::kOssMetrics, 0, 0, 1);
      }
      std::string token;
      uint64_t new_gen = 0;
      int tr = tokens_->get_access_token(transport_.get(), &token, &new_gen,
                                         true, generation);
      if (tr < 0) {
        DECLARE_METRIC_VALUE(cd_api_error, Metric::kOssMetrics, elapsed_us, 0,
                             1);
        return tr;
      }
      attempt--;  // the refresh retry does not count against the budget
      continue;
    }

    on_response(req, resp);

    if (allow_retry && req.authenticated && req.allow_sa_rotation && tokens_ &&
        sa_rotations < max_sa_rotations &&
        should_rotate_service_account(req, resp) &&
        tokens_->rotate_service_account(generation)) {
      sa_rotations++;
      uint64_t rot_delay = with_jitter(200ULL * 1000);
      if (!sleep_us_cancelable(rot_delay, req.cancel_token)) {
        return -ECANCELED;
      }
      std::string token;
      uint64_t new_gen = 0;
      if (tokens_->get_access_token(transport_.get(), &token, &new_gen, true,
                                    generation) == 0) {
        continue;
      }
    }

    if (should_abort_retry(req, resp)) {
      if (resp.status >= 400) {
        DECLARE_METRIC_VALUE(cd_api_error, Metric::kOssMetrics, elapsed_us, 0,
                             1);
      }
      return 0;
    }

    const bool rate_limited = is_rate_limited(resp);
    if (rate_limited) {
      DECLARE_METRIC_VALUE(cd_api_rate_limit, Metric::kOssMetrics, 0, 0, 1);
    }
    if (resp.status == 423) {
      DECLARE_METRIC_VALUE(cd_api_locked_retry, Metric::kOssMetrics, 0, 0, 1);
    }
    const bool broadcast_throttle = rate_limited || resp.status == 429 ||
                                    resp.status == 503 || resp.status == 509;
    uint64_t throttle_delay_us = 0;
    if (broadcast_throttle) {
      throttle_delay_us = retry_.delay_us(attempt, resp.header("Retry-After"));
      if (pacer_) {
        pacer_->notify_throttle(throttle_delay_us);
      }
    }
    const int max_attempts = retry_.effective_max_attempts(rate_limited);
    // Explicit rate-limit rejections (HTTP 429 or provider quota-gate 403)
    // guarantee zero server-side side effects, so retrying is safe even for
    // non-idempotent POST requests where allow_retry is false.
    const bool can_retry_resp =
        rate_limited || (allow_retry && is_retryable(resp));
    if (attempt < max_attempts && can_retry_resp) {
      uint64_t delay =
          broadcast_throttle
              ? throttle_delay_us
              : retry_.delay_us(attempt, resp.header("Retry-After"));
      {
        DECLARE_METRIC_VALUE(cd_api_retry, Metric::kOssMetrics, delay, 0, 1);
      }
      LOG_WARN("` ` got HTTP `, retrying in ` ms (attempt `/`)",
               http_method_name(req.method), redact_url(req.url), resp.status,
               delay / 1000, attempt, max_attempts);
      if (!sleep_us_cancelable(with_jitter(delay), req.cancel_token)) {
        return -ECANCELED;
      }
      continue;
    }
    if (resp.status >= 400) {
      DECLARE_METRIC_VALUE(cd_api_error, Metric::kOssMetrics, elapsed_us, 0, 1);
    }
    return 0;
  }
}

uint64_t parse_committed_range(std::string_view h) {
  // "bytes=0-1234"
  size_t dash = h.rfind('-');
  if (dash == std::string_view::npos || dash + 1 >= h.size()) return 0;
  uint64_t end = 0;
  for (size_t i = dash + 1; i < h.size(); i++) {
    if (h[i] < '0' || h[i] > '9') return 0;
    end = end * 10 + (h[i] - '0');
  }
  return end + 1;
}

bool parse_next_expected_range(std::string_view range, uint64_t *start,
                               uint64_t *end) {
  size_t dash = range.find('-');
  if (dash == 0 || dash == std::string_view::npos) return false;
  uint64_t v = 0;
  for (size_t i = 0; i < dash; i++) {
    if (range[i] < '0' || range[i] > '9') return false;
    v = v * 10 + (range[i] - '0');
  }
  *start = v;
  if (end) {
    if (dash + 1 >= range.size()) {
      *end = UINT64_MAX;
    } else {
      uint64_t e = 0;
      for (size_t i = dash + 1; i < range.size(); i++) {
        if (range[i] < '0' || range[i] > '9') return false;
        e = e * 10 + (range[i] - '0');
      }
      *end = e;
    }
  }
  return true;
}

StreamingMd5Hasher::StreamingMd5Hasher() {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (ctx && EVP_DigestInit_ex(ctx, EVP_md5(), nullptr) == 1) {
    ctx_ = ctx;
  } else if (ctx) {
    EVP_MD_CTX_free(ctx);
  }
}

StreamingMd5Hasher::~StreamingMd5Hasher() {
  if (ctx_) {
    EVP_MD_CTX_free(static_cast<EVP_MD_CTX *>(ctx_));
    ctx_ = nullptr;
  }
}

bool StreamingMd5Hasher::update(const void *data, size_t len) {
  if (!ctx_ || finalized_) return false;
  if (len == 0) return true;
  return EVP_DigestUpdate(static_cast<EVP_MD_CTX *>(ctx_), data, len) == 1;
}

std::string StreamingMd5Hasher::final_hex() {
  if (!ctx_ || finalized_) return {};
  finalized_ = true;
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int dlen = 0;
  if (EVP_DigestFinal_ex(static_cast<EVP_MD_CTX *>(ctx_), digest, &dlen) != 1) {
    return {};
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(dlen * 2);
  for (unsigned int i = 0; i < dlen; i++) {
    out += kHex[(digest[i] >> 4) & 0xf];
    out += kHex[digest[i] & 0xf];
  }
  return out;
}

static int compute_evp_hash_hex(const EVP_MD *md, UploadSource *src,
                                uint64_t offset, uint64_t len,
                                std::string *out) {
  if (!md || !src || !out) return -EINVAL;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (!ctx) return -ENOMEM;
  if (EVP_DigestInit_ex(ctx, md, nullptr) != 1) {
    EVP_MD_CTX_free(ctx);
    return -EIO;
  }

  constexpr uint64_t kChunk = 256 * 1024;
  std::unique_ptr<char[]> buf(len > 0 ? new char[std::min<uint64_t>(len, kChunk)]
                                      : nullptr);
  uint64_t done = 0;
  while (done < len) {
    size_t step = std::min<uint64_t>(kChunk, len - done);
    ssize_t r = src->pread(buf.get(), step, offset + done);
    if (r != static_cast<ssize_t>(step)) {
      EVP_MD_CTX_free(ctx);
      return r < 0 ? static_cast<int>(r) : -EIO;
    }
    if (EVP_DigestUpdate(ctx, buf.get(), step) != 1) {
      EVP_MD_CTX_free(ctx);
      return -EIO;
    }
    done += step;
  }

  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int dlen = 0;
  if (EVP_DigestFinal_ex(ctx, digest, &dlen) != 1) {
    EVP_MD_CTX_free(ctx);
    return -EIO;
  }
  EVP_MD_CTX_free(ctx);

  static constexpr char kHex[] = "0123456789abcdef";
  out->clear();
  out->reserve(dlen * 2);
  for (unsigned int i = 0; i < dlen; i++) {
    *out += kHex[(digest[i] >> 4) & 0xf];
    *out += kHex[digest[i] & 0xf];
  }
  return 0;
}

int compute_md5_hex(UploadSource *src, uint64_t offset, uint64_t len,
                    std::string *out) {
  return compute_evp_hash_hex(EVP_md5(), src, offset, len, out);
}

int compute_sha1_hex(UploadSource *src, uint64_t offset, uint64_t len,
                     std::string *out) {
  return compute_evp_hash_hex(EVP_sha1(), src, offset, len, out);
}

int compute_sha256_hex(UploadSource *src, uint64_t offset, uint64_t len,
                       std::string *out) {
  return compute_evp_hash_hex(EVP_sha256(), src, offset, len, out);
}

int compute_crc32_hex(UploadSource *src, uint64_t offset, uint64_t len,
                      std::string *out) {
  if (!src || !out) return -EINVAL;
  uLong crc = ::crc32(0L, Z_NULL, 0);
  constexpr uint64_t kChunk = 256 * 1024;
  std::unique_ptr<char[]> buf(
      len > 0 ? new char[std::min<uint64_t>(len, kChunk)] : nullptr);
  uint64_t done = 0;
  while (done < len) {
    size_t step = std::min<uint64_t>(kChunk, len - done);
    ssize_t r = src->pread(buf.get(), step, offset + done);
    if (r != static_cast<ssize_t>(step)) {
      return r < 0 ? static_cast<int>(r) : -EIO;
    }
    crc = ::crc32(crc, reinterpret_cast<const Bytef *>(buf.get()),
                  static_cast<uInt>(step));
    done += step;
  }
  char hex[9];
  snprintf(hex, sizeof(hex), "%08x", static_cast<uint32_t>(crc & 0xFFFFFFFFu));
  *out = hex;
  return 0;
}

bool BandwidthLimiter::consume_bucket(std::mutex &mu, uint64_t &next_allowed_us,
                                      uint64_t bps, uint64_t bytes,
                                      std::atomic<uint64_t> &counter,
                                      const CancelTokenPtr &cancel) {
  if (bps == 0 || bytes == 0) return true;
  counter.fetch_add(bytes, std::memory_order_relaxed);
  uint64_t wait_us = 0;
  {
    std::lock_guard<std::mutex> lk(mu);
    uint64_t now = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    uint64_t start = std::max(now, next_allowed_us);
    uint64_t cost_us = static_cast<uint64_t>(
        (static_cast<double>(bytes) * 1000000.0) / static_cast<double>(bps));
    next_allowed_us = start + std::max<uint64_t>(1, cost_us);
    if (start > now) wait_us = start - now;
  }
  if (wait_us > 0) {
    constexpr uint64_t kMaxSingleSleepUs = 5000000ULL;
    uint64_t remain = std::min(wait_us, kMaxSingleSleepUs);
    while (remain > 0) {
      if (cancel && cancel->is_cancelled()) return false;
      uint64_t step = std::min<uint64_t>(remain, 50000ULL);
      sleep_us(step);
      remain -= step;
    }
  }
  return !(cancel && cancel->is_cancelled());
}

bool BandwidthLimiter::consume_up(uint64_t bytes,
                                  const CancelTokenPtr &cancel) {
  return consume_bucket(up_mu_, up_next_us_, up_bps_, bytes, total_up_, cancel);
}

bool BandwidthLimiter::consume_down(uint64_t bytes,
                                    const CancelTokenPtr &cancel) {
  return consume_bucket(down_mu_, down_next_us_, down_bps_, bytes, total_down_,
                        cancel);
}

int compute_quick_xor_hash(UploadSource *src, std::string *out) {
  if (!src || !out) return -EINVAL;
  QuickXorHasher h;
  const uint64_t total = src->size();
  constexpr uint64_t kChunk = 256 * 1024;
  std::unique_ptr<char[]> buf(
      total > 0 ? new char[std::min<uint64_t>(total, kChunk)] : nullptr);
  uint64_t done = 0;
  while (done < total) {
    size_t step = std::min<uint64_t>(kChunk, total - done);
    ssize_t r = src->pread(buf.get(), step, done);
    if (r != static_cast<ssize_t>(step)) {
      return r < 0 ? static_cast<int>(r) : -EIO;
    }
    h.update(buf.get(), step);
    done += step;
  }
  *out = h.final_base64();
  return 0;
}

}  // namespace clouddrive
}  // namespace OssFileSystem

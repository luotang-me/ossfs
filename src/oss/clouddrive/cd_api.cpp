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
#include <photon/thread/thread11.h>
#include <strings.h>
#include <zlib.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <random>
#include <thread>

#include "common/io_priority.h"
#include "common/logger.h"
#include "metric/metrics_server.h"
#include "common/utils.h"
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
  if (it == map_.end()) {
    misses_.fetch_add(1, std::memory_order_relaxed);
    return false;
  }
  if (it->second.expire_at_us <= now_us() || it->second.version != version) {
    map_.erase(it);
    misses_.fetch_add(1, std::memory_order_relaxed);
    invalidations_.fetch_add(1, std::memory_order_relaxed);
    return false;
  }
  if (url) *url = it->second.url;
  hits_.fetch_add(1, std::memory_order_relaxed);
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
  refreshes_.fetch_add(1, std::memory_order_relaxed);
}

void DownloadUrlCache::erase(const std::string &id) {
  std::lock_guard<std::mutex> l(mu_);
  if (map_.erase(id) > 0) {
    invalidations_.fetch_add(1, std::memory_order_relaxed);
  }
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
    invalidations_.fetch_add(1, std::memory_order_relaxed);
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

bool TpsPacer::in_cooldown() const {
  uint64_t cd = cooldown_until_us_.load(std::memory_order_acquire);
  if (cd == 0) return false;
  return pacer_now_us() < cd;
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
      uint64_t wait_dur = cd - now;
      record_rate_limit_wait_us(wait_dur);
      if (!sleep_us_cancelable(wait_dur, cancel)) return false;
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
                                     Guard *guard_out, bool is_background,
                                     bool is_meta) {
  if (max_global_ == 0 && max_per_host_ == 0) {
    if (guard_out) *guard_out = Guard();
    return true;
  }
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
  while (true) {
    if (cancel && cancel->is_cancelled()) return false;
    if (is_background && fg_waiters_.load(std::memory_order_acquire) > 0) {
      if (!sleep_us_cancelable(1000, cancel)) return false;
      continue;
    }
    {
      std::unique_lock<std::mutex> lk(mu_);
      const uint64_t host_cur = cur_per_host_[host];
      uint64_t eff_global = max_global_;
      uint64_t eff_host = max_per_host_;
      if (is_background) {
        if (eff_global >= 2) {
          uint64_t reserve = std::min<uint64_t>(2, eff_global / 2);
          eff_global = std::max<uint64_t>(1, eff_global - reserve);
        }
        if (eff_host >= 2) {
          eff_host = std::max<uint64_t>(1, eff_host - 1);
        }
      } else if (is_meta) {
        if (eff_global > 0) eff_global += 2;
        if (eff_host > 0) eff_host += 2;
      }
      if ((eff_global == 0 || cur_global_ < eff_global) &&
          (eff_host == 0 || host_cur < eff_host)) {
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

HedgedReadCoordinator::HedgedReadCoordinator(uint64_t delay_ms,
                                             double max_ratio)
    : delay_ms_(delay_ms),
      max_ratio_(std::clamp(max_ratio, 0.0, 0.5)),
      max_burst_(std::max(1.0, std::clamp(max_ratio, 0.0, 0.5) * 20.0)),
      tokens_(max_ratio > 0.0 ? 1.0 : 0.0) {}

uint64_t HedgedReadCoordinator::hedge_delay_us(const std::string &host) {
  if (delay_ms_ > 0) return delay_ms_ * 1000ULL;
  constexpr uint64_t kDefaultDelayUs = 800ULL * 1000;
  constexpr uint64_t kMinAutoDelayUs = 200ULL * 1000;
  constexpr uint64_t kMaxAutoDelayUs = 5000ULL * 1000;
  std::lock_guard<std::mutex> lk(mu_);
  auto it = hosts_.find(host);
  if (it == hosts_.end() || it->second.samples.size() < 4) {
    return kDefaultDelayUs;
  }
  std::vector<uint64_t> copy = it->second.samples;
  size_t p90_idx = (copy.size() * 9) / 10;
  if (p90_idx >= copy.size()) p90_idx = copy.size() - 1;
  std::nth_element(copy.begin(), copy.begin() + p90_idx, copy.end());
  uint64_t target = copy[p90_idx] * 2ULL;
  return std::clamp(target, kMinAutoDelayUs, kMaxAutoDelayUs);
}

void HedgedReadCoordinator::record_latency(const std::string &host,
                                           uint64_t rtt_us) {
  if (host.empty() || rtt_us == 0) return;
  uint64_t now = pacer_now_us();
  std::lock_guard<std::mutex> lk(mu_);
  auto it = hosts_.find(host);
  if (it == hosts_.end()) {
    if (hosts_.size() >= kMaxHosts) {
      auto oldest = hosts_.begin();
      for (auto j = hosts_.begin(); j != hosts_.end(); ++j) {
        if (j->second.last_seen_us < oldest->second.last_seen_us) oldest = j;
      }
      hosts_.erase(oldest);
    }
    it = hosts_.emplace(host, HostWindow{}).first;
  }
  HostWindow &w = it->second;
  w.last_seen_us = now;
  if (w.samples.size() < kWindowSize) {
    w.samples.push_back(rtt_us);
  } else {
    w.samples[w.cursor] = rtt_us;
    w.cursor = (w.cursor + 1) % kWindowSize;
  }
}

void HedgedReadCoordinator::record_eligible() {
  total_eligible_.fetch_add(1, std::memory_order_relaxed);
  if (max_ratio_ <= 0.0) return;
  std::lock_guard<std::mutex> lk(mu_);
  tokens_ = std::min(max_burst_, tokens_ + max_ratio_);
}

bool HedgedReadCoordinator::try_acquire_hedge_slot(const TpsPacer *pacer) {
  if (max_ratio_ <= 0.0) return false;
  if (pacer && pacer->in_cooldown()) return false;
  std::lock_guard<std::mutex> lk(mu_);
  if (tokens_ < 1.0) return false;
  tokens_ -= 1.0;
  hedges_fired_.fetch_add(1, std::memory_order_relaxed);
  return true;
}

AdaptiveConcurrencyController::AdaptiveConcurrencyController(
    size_t min_limit, size_t max_limit, size_t initial_limit)
    : min_limit_(std::max<size_t>(1, min_limit)),
      max_limit_(std::max<size_t>(std::max<size_t>(1, min_limit), max_limit)) {
  size_t init = initial_limit > 0
                    ? std::clamp(initial_limit, min_limit_, max_limit_)
                    : std::clamp<size_t>(4, min_limit_, max_limit_);
  cwnd_ = static_cast<double>(init);
  cached_limit_.store(init, std::memory_order_release);
}

size_t AdaptiveConcurrencyController::current_limit() const {
  return cached_limit_.load(std::memory_order_acquire);
}

bool AdaptiveConcurrencyController::acquire(const CancelTokenPtr &cancel,
                                            Guard *guard_out,
                                            bool is_background, bool is_meta) {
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
  while (true) {
    if (cancel && cancel->is_cancelled()) return false;
    if (is_background && fg_waiters_.load(std::memory_order_acquire) > 0) {
      if (!sleep_us_cancelable(1000, cancel)) return false;
      continue;
    }
    {
      std::unique_lock<std::mutex> lk(mu_);
      size_t lim = cached_limit_.load(std::memory_order_acquire);
      size_t eff_lim = lim;
      if (is_background && lim >= 2) {
        size_t reserve = std::min<size_t>(2, lim / 2);
        eff_lim = std::max<size_t>(1, lim - reserve);
      } else if (!is_background && is_meta) {
        eff_lim = lim + 2;
      }
      if (in_flight_ < eff_lim) {
        in_flight_++;
        if (guard_out) *guard_out = Guard(this);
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

void AdaptiveConcurrencyController::release() {
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (in_flight_ > 0) in_flight_--;
  }
  cv_.notify_all();
}

void AdaptiveConcurrencyController::on_success(uint64_t rtt_us,
                                               bool sample_vegas_rtt) {
  uint64_t now = pacer_now_us();
  double rtt = static_cast<double>(std::max<uint64_t>(rtt_us, 1));
  std::lock_guard<std::mutex> lk(mu_);
  bool vegas_backed_off = false;
  if (sample_vegas_rtt) {
    rtt_samples_++;
    if (min_rtt_us_ <= 0.0 || rtt < min_rtt_us_) {
      min_rtt_us_ = rtt;
    } else if (rtt_samples_ % 100 == 0) {
      // Gently relax stale historical min_rtt so route changes adapt cleanly.
      min_rtt_us_ = min_rtt_us_ * 1.02;
    }
    if (ewma_rtt_us_ <= 0.0) {
      ewma_rtt_us_ = rtt;
    } else {
      ewma_rtt_us_ = 0.8 * ewma_rtt_us_ + 0.2 * rtt;
    }

    // Vegas queueing delay check: require a measurable baseline (>= 500 us) so
    // sub-millisecond loopback jitter does not trigger spurious backoffs.
    if (rtt_samples_ >= 4 && min_rtt_us_ >= 500.0 &&
        rtt > min_rtt_us_ * 2.5 && ewma_rtt_us_ > min_rtt_us_ * 2.0 &&
        (last_decrease_us_ == 0 ||
         (now >= last_decrease_us_ &&
          now - last_decrease_us_ >= decrease_debounce_us_))) {
      cwnd_ = std::max<double>(static_cast<double>(min_limit_), cwnd_ * 0.85);
      last_decrease_us_ = now;
      vegas_decreases_.fetch_add(1, std::memory_order_relaxed);
      vegas_backed_off = true;
    }
  }
  if (!vegas_backed_off) {
    // AIMD additive increase: fast ramp below 4, +1 per full window above 4.
    double inc = (cwnd_ < 4.0) ? 0.5 : (1.0 / cwnd_);
    cwnd_ = std::min<double>(static_cast<double>(max_limit_), cwnd_ + inc);
  }
  size_t lim = std::clamp<size_t>(static_cast<size_t>(std::floor(cwnd_)),
                                  min_limit_, max_limit_);
  cached_limit_.store(lim, std::memory_order_release);
  successes_.fetch_add(1, std::memory_order_relaxed);
}

void AdaptiveConcurrencyController::on_throttle() {
  uint64_t now = pacer_now_us();
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (last_decrease_us_ == 0 ||
        (now >= last_decrease_us_ &&
         now - last_decrease_us_ >= decrease_debounce_us_)) {
      cwnd_ = std::max<double>(static_cast<double>(min_limit_), cwnd_ * 0.5);
      last_decrease_us_ = now;
      size_t lim = std::clamp<size_t>(static_cast<size_t>(std::floor(cwnd_)),
                                      min_limit_, max_limit_);
      cached_limit_.store(lim, std::memory_order_release);
    }
  }
  throttles_.fetch_add(1, std::memory_order_relaxed);
  cv_.notify_all();
}

void AdaptiveConcurrencyController::on_error() {
  uint64_t now = pacer_now_us();
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (last_decrease_us_ == 0 ||
        (now >= last_decrease_us_ &&
         now - last_decrease_us_ >= decrease_debounce_us_)) {
      cwnd_ = std::max<double>(static_cast<double>(min_limit_), cwnd_ * 0.75);
      last_decrease_us_ = now;
      size_t lim = std::clamp<size_t>(static_cast<size_t>(std::floor(cwnd_)),
                                      min_limit_, max_limit_);
      cached_limit_.store(lim, std::memory_order_release);
    }
  }
  cv_.notify_all();
}

static bool parse_u64_strict(std::string_view sv, uint64_t *out) {
  if (sv.empty() || !out) return false;
  uint64_t v = 0;
  for (char c : sv) {
    if (c < '0' || c > '9') return false;
    uint64_t d = static_cast<uint64_t>(c - '0');
    if (v > (std::numeric_limits<uint64_t>::max() - d) / 10) return false;
    v = v * 10 + d;
  }
  *out = v;
  return true;
}

bool parse_content_range(std::string_view hdr, ContentRangeSpec *out) {
  if (!out) return false;
  while (!hdr.empty() && (hdr.front() == ' ' || hdr.front() == '\t')) {
    hdr.remove_prefix(1);
  }
  while (!hdr.empty() && (hdr.back() == ' ' || hdr.back() == '\t')) {
    hdr.remove_suffix(1);
  }
  if (hdr.size() < 7) return false;
  if (::strncasecmp(hdr.data(), "bytes", 5) != 0 ||
      (hdr[5] != ' ' && hdr[5] != '\t')) {
    return false;
  }
  hdr.remove_prefix(6);
  while (!hdr.empty() && (hdr.front() == ' ' || hdr.front() == '\t')) {
    hdr.remove_prefix(1);
  }
  size_t dash = hdr.find('-');
  size_t slash = hdr.find('/');
  if (dash == std::string_view::npos || slash == std::string_view::npos ||
      dash == 0 || slash <= dash + 1 || slash + 1 >= hdr.size()) {
    return false;
  }
  ContentRangeSpec spec;
  if (!parse_u64_strict(hdr.substr(0, dash), &spec.start) ||
      !parse_u64_strict(hdr.substr(dash + 1, slash - dash - 1), &spec.end)) {
    return false;
  }
  std::string_view tot = hdr.substr(slash + 1);
  if (tot == "*") {
    spec.has_total = false;
    spec.total = 0;
  } else {
    if (!parse_u64_strict(tot, &spec.total)) return false;
    spec.has_total = true;
  }
  *out = spec;
  return true;
}

int validate_range_response(const HttpResponse &resp, uint64_t offset,
                            uint64_t size, uint64_t expected_item_size,
                            uint64_t *size_drift_total_out,
                            std::string *reason_out,
                            bool require_content_range_on_206) {
  if (size_drift_total_out) *size_drift_total_out = 0;
  auto fail = [&](const char *msg) -> int {
    if (reason_out) *reason_out = msg;
    return -EIO;
  };
  if (resp.status == 200) {
    if (offset > 0) {
      return fail("HTTP 200 returned for non-zero Range offset");
    }
    std::string_view cl_hdr;
    if (!resp.singleton_header("Content-Length", &cl_hdr)) {
      return fail("duplicate HTTP 200 Content-Length header");
    }
    uint64_t cl = 0;
    const bool has_cl = !cl_hdr.empty();
    if (has_cl && !parse_u64_strict(cl_hdr, &cl)) {
      return fail("malformed HTTP 200 Content-Length header");
    }
    if (expected_item_size > 0 && size < expected_item_size) {
      if (has_cl && cl > size) {
        return fail("HTTP 200 Content-Length exceeds partial Range request");
      }
      if (resp.sink_bytes > size) {
        return fail("HTTP 200 payload exceeds partial Range request");
      }
    }
    // P33-18: Reject truncated HTTP 200 responses where sink_bytes < Content-Length.
    if (has_cl && resp.sink_bytes != cl) {
      return fail("HTTP 200 payload truncated relative to Content-Length");
    }
    return 0;
  }
  if (resp.status == 206) {
    std::string_view cr;
    if (!resp.singleton_header("Content-Range", &cr)) {
      return fail("duplicate HTTP 206 Content-Range header");
    }
    std::string_view cl_hdr;
    if (!resp.singleton_header("Content-Length", &cl_hdr)) {
      return fail("duplicate HTTP 206 Content-Length header");
    }
    uint64_t cl = 0;
    const bool has_cl = !cl_hdr.empty();
    if (has_cl && !parse_u64_strict(cl_hdr, &cl)) {
      return fail("malformed HTTP 206 Content-Length header");
    }
    if (cr.empty()) {
      if (require_content_range_on_206) {
        return fail("missing HTTP 206 Content-Range header");
      }
      if (has_cl && resp.sink_bytes != cl) {
        return fail("HTTP 206 payload truncated relative to Content-Length");
      }
    } else {
      ContentRangeSpec spec;
      if (!parse_content_range(cr, &spec)) {
        return fail("malformed HTTP 206 Content-Range header");
      }
      if (spec.start != offset) {
        return fail("HTTP 206 Content-Range start != requested offset");
      }
      if (spec.end < spec.start) {
        return fail("HTTP 206 Content-Range end < start");
      }
      const uint64_t span = spec.end - spec.start + 1;
      if (span > size) {
        return fail("HTTP 206 Content-Range span exceeds requested size");
      }
      if (spec.has_total && spec.end >= spec.total) {
        return fail("HTTP 206 Content-Range end >= total");
      }
      if (has_cl && cl != span) {
        return fail("HTTP 206 Content-Length disagrees with Content-Range span");
      }
      if (resp.sink_bytes != span) {
        return fail("HTTP 206 payload length mismatches Content-Range span");
      }
      if (spec.has_total && expected_item_size > 0 &&
          spec.total != expected_item_size) {
        if (size_drift_total_out) *size_drift_total_out = spec.total;
      }
    }
    if (resp.sink_bytes > size) {
      return fail("HTTP 206 payload exceeds requested size");
    }
    return 0;
  }
  return 0;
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
  return r != -ENOMEM && r != -ENOBUFS && r != -EINVAL && r != -ECANCELED &&
         r != -EFBIG && r != -EMSGSIZE;
}

// +/-20% jitter so that per-vCPU stores retrying after the same throttling
// response do not hit the server in lockstep.
static uint64_t with_jitter(uint64_t us) {
  // P29 (NEW-P0-8): Avoid raw std::random_device (throws std::system_error on EMFILE).
  thread_local std::minstd_rand rng(static_cast<uint32_t>(safe_random_seed()));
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

static std::string extract_host_from_url(std::string_view url) {
  size_t scheme = url.find("://");
  if (scheme == std::string_view::npos) return {};
  size_t hs = scheme + 3;
  size_t he = url.find_first_of("/?#", hs);
  std::string_view auth =
      (he == std::string_view::npos) ? url.substr(hs) : url.substr(hs, he - hs);
  size_t at = auth.rfind('@');
  if (at != std::string_view::npos) auth.remove_prefix(at + 1);
  return std::string(auth);
}

static uint64_t parse_range_header_bytes(const HttpRequest &req) {
  for (const auto &h : req.headers) {
    if (h.name.size() == 5 && strncasecmp(h.name.data(), "Range", 5) == 0) {
      std::string_view v = h.value;
      if (v.size() > 6 && strncasecmp(v.data(), "bytes=", 6) == 0) {
        v.remove_prefix(6);
        size_t dash = v.find('-');
        if (dash == 0 || dash == std::string_view::npos ||
            dash + 1 >= v.size()) {
          return 0;
        }
        uint64_t s = 0, e = 0;
        for (size_t i = 0; i < dash; ++i) {
          if (v[i] < '0' || v[i] > '9') return 0;
          s = s * 10 + (v[i] - '0');
        }
        for (size_t i = dash + 1; i < v.size(); ++i) {
          if (v[i] < '0' || v[i] > '9') return 0;
          e = e * 10 + (v[i] - '0');
        }
        if (e >= s) return (e - s) + 1;
      }
    }
  }
  return 0;
}

class HedgeMemorySink : public ResponseSink {
 public:
  explicit HedgeMemorySink(size_t max_bytes, size_t reserve_hint = 0)
      : max_bytes_(max_bytes) {
    if (reserve_hint > 0) {
      buf_.reserve(std::min(reserve_hint, max_bytes_));
    }
  }
  void reset() override {
    buf_.clear();
  }
  ssize_t write(const void *data, size_t n) override {
    if (buf_.size() + n > max_bytes_) return -EFBIG;
    buf_.append(static_cast<const char *>(data), n);
    return static_cast<ssize_t>(n);
  }
  const std::string &data() const {
    return buf_;
  }

 private:
  size_t max_bytes_;
  std::string buf_;
};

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
    thread_local std::mt19937_64 rng(safe_random_seed());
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
  const bool is_bg =
      req.is_background || OssFileSystem::is_current_background_io();
  if (!req.cancel_token) {
    req.cancel_token = current_scoped_cancel_token();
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

    const bool is_meta =
        (!is_bg && req.sink == nullptr && req.body_size == 0 &&
         req.body.size() <= 16384);

    if (pacer_ && !pacer_->acquire(req.cancel_token, is_bg, req.batch_cost)) {
      return -ECANCELED;
    }
    if (bw_limiter_) {
      uint64_t up_bytes = req.body_size + req.body.size();
      if (up_bytes > 0 && !bw_limiter_->consume_up(up_bytes, req.cancel_token)) {
        return -ECANCELED;
      }
    }
    const std::string req_host = extract_host_from_url(req.url);
    HttpConcurrencyLimiter::Guard conc_guard;
    if (concurrency_limiter_) {
      if (!concurrency_limiter_->acquire(req_host, req.cancel_token,
                                         &conc_guard, is_bg, is_meta)) {
        return -ECANCELED;
      }
    }
    AdaptiveConcurrencyController::Guard adaptive_guard;
    if (adaptive_conc_) {
      if (!adaptive_conc_->acquire(req.cancel_token, &adaptive_guard, is_bg,
                                   is_meta)) {
        return -ECANCELED;
      }
    }
    auto req_start = std::chrono::steady_clock::now();
    int r = 0;

    // P0-2 Tail-Latency Hedged GET Read: on attempt 1 of an idempotent
    // foreground GET (buffered or bounded <= 8 MiB sink), race a speculative
    // second GET if the primary exceeds hedge_delay_us() and budget allows.
    constexpr uint64_t kMaxHedgedSinkBytes = 8ULL * 1024 * 1024;
    uint64_t bounded_sink_bytes = 0;
    if (req.sink != nullptr) {
      bounded_sink_bytes = parse_range_header_bytes(req);
      if (bounded_sink_bytes == 0 && req.sink->remaining_capacity() > 0 &&
          req.sink->remaining_capacity() <= kMaxHedgedSinkBytes) {
        bounded_sink_bytes = req.sink->remaining_capacity();
      }
    }
    const bool on_photon_cur = (photon::CURRENT != nullptr);
    const bool transport_can_hedge =
        on_photon_cur || (transport_ && transport_->is_thread_safe_for_hedging());
    const bool hedge_eligible =
        (hedged_reads_ != nullptr && transport_can_hedge && allow_retry &&
         attempt == 1 && req.method == HttpMethod::kGet && !is_bg &&
         (req.sink == nullptr ||
          (bounded_sink_bytes > 0 &&
           bounded_sink_bytes <= kMaxHedgedSinkBytes)));

    if (!hedge_eligible) {
      r = transport_->send(req, resp);
    } else {
      hedged_reads_->record_eligible();
      const uint64_t delay_us = hedged_reads_->hedge_delay_us(req_host);
      const bool use_buf_sink = (req.sink != nullptr);
      const size_t max_sink_cap = static_cast<size_t>(
          std::min<uint64_t>(kMaxHedgedSinkBytes,
                             std::max<uint64_t>(bounded_sink_bytes, 64 * 1024)));
      const size_t reserve_hint =
          use_buf_sink
              ? static_cast<size_t>(
                    std::min<uint64_t>(bounded_sink_bytes, 1024ULL * 1024))
              : 0u;

      struct AttemptCtx {
        HttpRequest req;
        HttpResponse resp;
        HedgeMemorySink mem_sink;
        CancelTokenPtr cancel;
        int rc = -EIO;
        uint64_t elapsed_us = 0;
        bool done = false;
        photon::thread *pth = nullptr;
        explicit AttemptCtx(size_t cap, size_t hint)
            : mem_sink(cap, hint), cancel(std::make_shared<CancelToken>()) {}
      };
      struct RaceCtx {
        std::mutex mu;
        std::condition_variable cv;
        photon::semaphore sem{0};
      };
      auto race = std::make_shared<RaceCtx>();
      auto primary = std::make_shared<AttemptCtx>(max_sink_cap, reserve_hint);
      primary->req = req;
      primary->req.cancel_token = primary->cancel;
      if (use_buf_sink) primary->req.sink = &primary->mem_sink;

      // Capture shared_ptrs by value (never `this` or stack locals) so if a
      // non-Photon OS thread loses the race and is detached on a hung peer,
      // it can never UAF CloudApiBase or execute()'s stack frame (H21).
      std::shared_ptr<IHttpTransport> tr_hold = transport_;
      auto run_attempt_fn = [](std::shared_ptr<IHttpTransport> tr,
                               std::shared_ptr<RaceCtx> rctx,
                               std::shared_ptr<AttemptCtx> ctx) {
        if (photon::CURRENT != nullptr) {
          std::lock_guard<std::mutex> lk(rctx->mu);
          ctx->pth = photon::CURRENT;
        }
        auto t0 = std::chrono::steady_clock::now();
        int rc = tr->send(ctx->req, ctx->resp);
        uint64_t el = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - t0)
                .count());
        {
          std::lock_guard<std::mutex> lk(rctx->mu);
          ctx->rc = rc;
          ctx->elapsed_us = el;
          ctx->done = true;
          ctx->pth = nullptr;
        }
        if (photon::CURRENT != nullptr) {
          rctx->sem.signal(1);
        } else {
          rctx->cv.notify_all();
        }
      };

      const bool on_photon = on_photon_cur;
      photon::join_handle *p_jh = nullptr;
      std::thread p_th;
      if (on_photon) {
        p_jh = photon::thread_enable_join(
            photon::thread_create11(
                [run_attempt_fn, tr_hold, race, primary]() {
                  run_attempt_fn(tr_hold, race, primary);
                }));
      } else {
        p_th = std::thread([run_attempt_fn, tr_hold, race, primary]() {
          run_attempt_fn(tr_hold, race, primary);
        });
      }

      auto cancel_attempt = [&](const std::shared_ptr<AttemptCtx> &ctx) {
        if (!ctx) return;
        ctx->cancel->cancel();
        if (on_photon) {
          std::lock_guard<std::mutex> lk(race->mu);
          if (!ctx->done && ctx->pth) {
            photon::thread_interrupt(ctx->pth, ECANCELED);
          }
        }
      };

      auto wait_slice = [&](uint64_t us) {
        if (on_photon) {
          (void)race->sem.wait(1, us);
        } else {
          std::unique_lock<std::mutex> lk(race->mu);
          race->cv.wait_for(lk, std::chrono::microseconds(us));
        }
      };

      // Phase 1: Wait up to delay_us for primary to complete before hedging.
      uint64_t wait_start_us = pacer_now_us();
      bool primary_done = false;
      while (true) {
        if (req.cancel_token && req.cancel_token->is_cancelled()) {
          cancel_attempt(primary);
          break;
        }
        {
          std::lock_guard<std::mutex> lk(race->mu);
          if (primary->done) {
            primary_done = true;
            break;
          }
        }
        uint64_t elapsed = pacer_now_us() - wait_start_us;
        if (elapsed >= delay_us) break;
        uint64_t rem = delay_us - elapsed;
        uint64_t slice = std::min<uint64_t>(rem, 10000ULL);
        wait_slice(slice);
      }

      std::shared_ptr<AttemptCtx> hedge;
      photon::join_handle *h_jh = nullptr;
      std::thread h_th;
      bool hedge_launched = false;

      if (!primary_done &&
          !(req.cancel_token && req.cancel_token->is_cancelled()) &&
          hedged_reads_->try_acquire_hedge_slot(pacer_.get())) {
        hedge_launched = true;
        {
          DECLARE_METRIC_VALUE(cd_hedged_read_fired, Metric::kOssMetrics,
                               delay_us, 0, 1);
        }
        hedge = std::make_shared<AttemptCtx>(max_sink_cap, reserve_hint);
        hedge->req = req;
        hedge->req.cancel_token = hedge->cancel;
        if (use_buf_sink) hedge->req.sink = &hedge->mem_sink;
        if (on_photon) {
          h_jh = photon::thread_enable_join(
              photon::thread_create11([run_attempt_fn, tr_hold, race, hedge]() {
                run_attempt_fn(tr_hold, race, hedge);
              }));
        } else {
          h_th = std::thread([run_attempt_fn, tr_hold, race, hedge]() {
            run_attempt_fn(tr_hold, race, hedge);
          });
        }
      }

      // Phase 2: Wait for first healthy winner (or both to finish).
      int winner = 0;  // 1 = primary, 2 = hedge
      while (true) {
        if (req.cancel_token && req.cancel_token->is_cancelled()) {
          cancel_attempt(primary);
          if (hedge_launched) cancel_attempt(hedge);
          break;
        }
        {
          std::lock_guard<std::mutex> lk(race->mu);
          bool p_ok = primary->done && primary->rc == 0 && primary->resp.ok();
          bool h_ok =
              hedge_launched && hedge->done && hedge->rc == 0 && hedge->resp.ok();
          if (p_ok) {
            winner = 1;
            break;
          }
          if (h_ok) {
            winner = 2;
            break;
          }
          if (primary->done && (!hedge_launched || hedge->done)) {
            winner = 1;
            break;
          }
        }
        wait_slice(10000ULL);
      }

      if (winner == 1 && hedge_launched) {
        cancel_attempt(hedge);
      } else if (winner == 2) {
        cancel_attempt(primary);
      }

      if (on_photon) {
        if (p_jh) photon::thread_join(p_jh);
        if (h_jh) photon::thread_join(h_jh);
      } else {
        // On non-Photon threads, join the winning attempt immediately and give
        // the cancelled loser a short grace window before detaching so a stuck
        // slow primary does not defeat hedging tail-latency gains (H21).
        auto finish_os_thread = [&](std::thread &th,
                                    const std::shared_ptr<AttemptCtx> &ctx,
                                    bool is_winner) {
          if (!th.joinable()) return;
          if (is_winner) {
            th.join();
            return;
          }
          bool done_soon = false;
          {
            std::unique_lock<std::mutex> lk(race->mu);
            done_soon = race->cv.wait_for(
                lk, std::chrono::milliseconds(50),
                [&]() { return ctx && ctx->done; });
          }
          if (done_soon) {
            th.join();
          } else {
            th.detach();
          }
        };
        finish_os_thread(p_th, primary, winner == 1);
        finish_os_thread(h_th, hedge, winner == 2);
      }

      if (req.cancel_token && req.cancel_token->is_cancelled()) {
        conc_guard.release();
        adaptive_guard.release();
        return -ECANCELED;
      }

      std::shared_ptr<AttemptCtx> chosen = (winner == 2) ? hedge : primary;
      if (winner == 2) {
        hedged_reads_->record_hedge_won();
        DECLARE_METRIC_VALUE(cd_hedged_read_won, Metric::kOssMetrics,
                             chosen->elapsed_us, 0, 1);
      }
      r = chosen->rc;
      resp = std::move(chosen->resp);
      if (r == 0 && resp.ok()) {
        hedged_reads_->record_latency(req_host, chosen->elapsed_us);
        if (use_buf_sink) {
          req.sink->reset();
          const std::string &payload = chosen->mem_sink.data();
          if (!payload.empty()) {
            ssize_t w = req.sink->write(payload.data(), payload.size());
            if (w != static_cast<ssize_t>(payload.size())) {
              r = w < 0 ? static_cast<int>(w) : -EIO;
            }
          }
          resp.sink_bytes = payload.size();
        }
      }
    }

    conc_guard.release();
    adaptive_guard.release();
    if (r == 0 && pacer_) {
      if (resp.redirects_followed > 0) {
        pacer_->record_redirects(resp.redirects_followed);
      }
      if (!req.follow_redirects &&
          (resp.status == 301 || resp.status == 302 || resp.status == 303 ||
           resp.status == 307 || resp.status == 308)) {
        pacer_->record_redirects(1);
      }
      if (req.method == HttpMethod::kGet && resp.ok()) {
        if (req.sink != nullptr) {
          pacer_->record_http_download(resp.sink_bytes);
        } else {
          pacer_->record_http_meta_request();
        }
      }
    }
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
      case Provider::kS3: {
        DECLARE_METRIC_VALUE(cd_s3_api, Metric::kOssMetrics, elapsed_us,
                             xfer_bytes, 1);
        break;
      }
      default:
        break;
    }

    if (r < 0) {
      if (adaptive_conc_ && r != -ECANCELED) {
        adaptive_conc_->on_error();
      }
      // Unambiguous pre-send transport failures (e.g., stale/draining pooled
      // QUIC/HTTP2/TCP connection rejected before committing on the wire)
      // guarantee zero server-side side effects, symmetric with HTTP 429
      // rate-limit rejections, so retrying is safe even for non-idempotent POSTs.
      const bool pre_send_safe = resp.transport_pre_send_error;
      const bool post_ambiguous_net_err =
          !pre_send_safe &&
          (req.method == HttpMethod::kPost && !req.idempotent_post &&
           (!req.body.empty() || req.body_size > 0 ||
            req.body_source != nullptr));
      // P41-7: Honor req.disable_inner_retries strictly (e.g. S3Api::send_s3()
      // owns outer retries + SigV4 re-signing) while preserving safe pre-send
      // retries for non-idempotent POSTs when inner retries are enabled.
      const bool can_retry_net =
          !req.disable_inner_retries &&
          (pre_send_safe || (allow_retry && !post_ambiguous_net_err));
      if (can_retry_net && attempt < retry_.max_attempts &&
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
        Metric::record_cd_api_error(http_method_name(req.method), 0,
                                    "transport_errno");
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
        Metric::record_cd_api_error(http_method_name(req.method), resp.status,
                                    "http_error");
      }
      return 0;
    }

    const bool rate_limited = is_rate_limited(resp);
    if (pacer_) {
      if (resp.status == 429 || (rate_limited && resp.status != 403)) {
        pacer_->record_err_http_429();
      } else if (resp.status >= 500) {
        pacer_->record_err_http_5xx();
      }
    }
    if (rate_limited) {
      DECLARE_METRIC_VALUE(cd_api_rate_limit, Metric::kOssMetrics, 0, 0, 1);
    }
    if (resp.status == 423) {
      DECLARE_METRIC_VALUE(cd_api_locked_retry, Metric::kOssMetrics, 0, 0, 1);
    }
    const bool broadcast_throttle = rate_limited || resp.status == 429 ||
                                    resp.status == 503 || resp.status == 509;
    if (adaptive_conc_) {
      if (broadcast_throttle) {
        adaptive_conc_->on_throttle();
      } else if (resp.ok()) {
        // Only feed small read-only metadata RPCs (GET/HEAD) into Vegas RTT
        // delay throttling so healthy multi-MiB downloads/uploads and
        // inherently slower mutating/commit endpoints (POST/PUT/PATCH/DELETE,
        // e.g. Google Drive upload/mkdir at 500-1100ms vs 80ms GET) do not
        // falsely shrink cwnd when there are zero 403/429/5xx throttles (H9).
        const bool is_bulk_transfer =
            (req.sink != nullptr) || (req.body_source != nullptr) ||
            (req.body.size() >= 64U * 1024U) ||
            (resp.body.size() >= 64U * 1024U);
        const bool is_mutating_rpc =
            (req.method != HttpMethod::kGet && req.method != HttpMethod::kHead);
        adaptive_conc_->on_success(
            elapsed_us,
            /*sample_vegas_rtt=*/!is_bulk_transfer && !is_mutating_rpc);
      }
    }
    uint64_t throttle_delay_us = 0;
    if (broadcast_throttle) {
      throttle_delay_us = retry_.delay_us(attempt, resp.header("Retry-After"));
      if (pacer_) {
        pacer_->notify_throttle(throttle_delay_us);
      }
    }
    const int max_attempts = retry_.effective_max_attempts(rate_limited);
    // P37-4 + P41-7: Strictly honor `req.disable_inner_retries` (caller owns
    // outer retry/re-sign loop, e.g., S3Api::send_s3 / CompleteMultipartUpload)
    // while keeping HTTP 429 rate-limit retries symmetric with pre_send_safe
    // for CloudDrive APIs and blocking ambiguous 5xx retries on non-idempotent
    // POSTs.
    const bool post_ambiguous_5xx =
        (req.method == HttpMethod::kPost && !req.idempotent_post &&
         (!req.body.empty() || req.body_size > 0 || req.body_source != nullptr) &&
         resp.status >= 500 && !rate_limited);
    const bool can_retry_resp =
        !req.disable_inner_retries &&
        (rate_limited || (allow_retry && is_retryable(resp) && !post_ambiguous_5xx));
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
      uint64_t sleep_dur = with_jitter(delay);
      if (broadcast_throttle && pacer_) {
        pacer_->record_rate_limit_retry();
        pacer_->record_rate_limit_wait_us(sleep_dur);
      }
      if (!sleep_us_cancelable(sleep_dur, req.cancel_token)) {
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

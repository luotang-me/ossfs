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

#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iterator>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace OssFileSystem {

// P16-D: Native S3 Server-Side Encryption (SSE-S3 / SSE-KMS / SSE-C):
//   - Inline or file-backed 256-bit AES customer key (`SSE-C`) with strict
//     32-byte decode check and MD5 Base64 validation.
//   - Frozen immutable retry key snapshots (`S3SseSnapshot`) so in-flight
//     retries and multipart uploads never mix rotated keys mid-flight.
//   - `SsecRecoveryWatcher` reloads key files atomically on mtime/content
//     change and zeroizes superseded keys via OPENSSL_cleanse().
//   - Header scrubber (`scrub_sse_secret_headers`) strips raw customer keys
//     from diagnostic logs, error snapshots, and admin dumps.
enum class S3SseMode : uint8_t {
  kNone = 0,
  kSseS3 = 1,
  kSseKms = 2,
  kSseC = 3,
};

// P46-2: Explicit per-operation SSE header scope so non-data operations
// (DeleteObject, DeleteObjects, AbortMultipartUpload, CompleteMultipartUpload,
// ListObjects*, HeadBucket, GetBucketVersioning, POST ?rename) NEVER carry
// SSE-C customer keys or SSE-S3/KMS headers.
enum class S3SseScope : uint8_t {
  kNone = 0,            // Bucket/listing/delete/abort/complete/rename ops
  kObjectData = 1,      // GetObject, HeadObject, UploadPart (SSE-C only)
  kWriteOrInit = 2,     // PutObject, CreateMultipartUpload (SSE-S3/KMS or SSE-C)
  kCopyWithSource = 3,  // CopyObject, UploadPartCopy (dest SSE + copy-source SSE-C)
};

inline void secure_zeroize_string(std::string &s) {
  if (!s.empty()) {
    OPENSSL_cleanse(&s[0], s.size());
    s.clear();
    s.shrink_to_fit();
  }
}

inline S3SseMode parse_s3_sse_mode(std::string_view s) {
  auto eq_ci = [](std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
      char ca = a[i], cb = b[i];
      if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca - 'A' + 'a');
      if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb - 'A' + 'a');
      if (ca != cb) return false;
    }
    return true;
  };
  if (eq_ci(s, "sse-s3") || eq_ci(s, "aes256")) return S3SseMode::kSseS3;
  if (eq_ci(s, "sse-kms") || eq_ci(s, "aws:kms") || eq_ci(s, "kms")) {
    return S3SseMode::kSseKms;
  }
  if (eq_ci(s, "sse-c") || eq_ci(s, "ssec")) return S3SseMode::kSseC;
  return S3SseMode::kNone;
}

inline const char *s3_sse_mode_name(S3SseMode m) {
  switch (m) {
    case S3SseMode::kSseS3:
      return "sse-s3";
    case S3SseMode::kSseKms:
      return "sse-kms";
    case S3SseMode::kSseC:
      return "sse-c";
    default:
      return "none";
  }
}

namespace sse_detail {

inline bool base64_decode_bytes(std::string_view in, std::string *out) {
  if (!out) return false;
  out->clear();
  std::string clean;
  clean.reserve(in.size());
  for (char c : in) {
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
    clean.push_back(c);
  }
  if (clean.empty() || (clean.size() % 4) != 0) return false;
  std::vector<unsigned char> buf((clean.size() / 4) * 3 + 4, 0);
  int dec = EVP_DecodeBlock(
      buf.data(), reinterpret_cast<const unsigned char *>(clean.data()),
      static_cast<int>(clean.size()));
  if (dec < 0) return false;
  size_t len = static_cast<size_t>(dec);
  if (!clean.empty() && clean.back() == '=') len--;
  if (clean.size() >= 2 && clean[clean.size() - 2] == '=') len--;
  out->assign(reinterpret_cast<const char *>(buf.data()), len);
  OPENSSL_cleanse(buf.data(), buf.size());
  return true;
}

inline std::string base64_encode_bytes(const unsigned char *data, size_t len) {
  std::vector<unsigned char> out(((len + 2) / 3) * 4 + 4, 0);
  int n = EVP_EncodeBlock(out.data(), data, static_cast<int>(len));
  if (n <= 0) return {};
  return std::string(reinterpret_cast<const char *>(out.data()),
                     static_cast<size_t>(n));
}

inline std::string compute_md5_base64(std::string_view raw) {
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int md_len = 0;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (!ctx) return {};
  bool ok = (EVP_DigestInit_ex(ctx, EVP_md5(), nullptr) == 1) &&
            (EVP_DigestUpdate(ctx, raw.data(), raw.size()) == 1) &&
            (EVP_DigestFinal_ex(ctx, md, &md_len) == 1);
  EVP_MD_CTX_free(ctx);
  if (!ok || md_len != 16) return {};
  std::string b64 = base64_encode_bytes(md, 16);
  OPENSSL_cleanse(md, sizeof(md));
  return b64;
}

inline bool is_sse_secret_header_name(std::string_view name) {
  auto eq_ci = [](std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
      char ca = a[i], cb = b[i];
      if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca - 'A' + 'a');
      if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb - 'A' + 'a');
      if (ca != cb) return false;
    }
    return true;
  };
  return eq_ci(name, "x-amz-server-side-encryption-customer-key") ||
         eq_ci(name, "x-amz-copy-source-server-side-encryption-customer-key");
}

}  // namespace sse_detail

// Immutable frozen SSE key snapshot used across retries & multipart uploads.
// Zeroizes its sensitive customer key buffer automatically on destruction.
struct S3SseSnapshot {
  S3SseMode mode = S3SseMode::kNone;
  uint64_t version = 0;
  std::string kms_key_id;
  std::string sse_c_key_b64;
  std::string sse_c_key_md5_b64;

  ~S3SseSnapshot() {
    secure_zeroize_string(sse_c_key_b64);
    secure_zeroize_string(sse_c_key_md5_b64);
  }

  // Builds standard S3 SSE headers (for GET/HEAD/PUT/POST) or copy-source SSE-C
  // headers (when `for_copy_source == true`).
  std::vector<std::pair<std::string, std::string>> build_headers(
      bool for_write_or_init, bool for_copy_source = false) const {
    std::vector<std::pair<std::string, std::string>> out;
    if (mode == S3SseMode::kNone) return out;
    if (mode == S3SseMode::kSseS3) {
      if (for_write_or_init && !for_copy_source) {
        out.emplace_back("x-amz-server-side-encryption", "AES256");
      }
      return out;
    }
    if (mode == S3SseMode::kSseKms) {
      if (for_write_or_init && !for_copy_source) {
        out.emplace_back("x-amz-server-side-encryption", "aws:kms");
        if (!kms_key_id.empty()) {
          out.emplace_back("x-amz-server-side-encryption-aws-kms-key-id",
                           kms_key_id);
        }
      }
      return out;
    }
    if (mode == S3SseMode::kSseC && !sse_c_key_b64.empty()) {
      if (for_copy_source) {
        out.emplace_back(
            "x-amz-copy-source-server-side-encryption-customer-algorithm",
            "AES256");
        out.emplace_back(
            "x-amz-copy-source-server-side-encryption-customer-key",
            sse_c_key_b64);
        out.emplace_back(
            "x-amz-copy-source-server-side-encryption-customer-key-MD5",
            sse_c_key_md5_b64);
      } else {
        out.emplace_back("x-amz-server-side-encryption-customer-algorithm",
                         "AES256");
        out.emplace_back("x-amz-server-side-encryption-customer-key",
                         sse_c_key_b64);
        out.emplace_back("x-amz-server-side-encryption-customer-key-MD5",
                         sse_c_key_md5_b64);
      }
    }
    return out;
  }

  // P46-2: Builds exact SSE headers allowed for an explicit S3SseScope:
  //  - kNone: no headers (Delete/Abort/Complete/List/HeadBucket/Versioning/Rename)
  //  - kObjectData: SSE-C headers only (GetObject/HeadObject/UploadPart)
  //  - kWriteOrInit: SSE-S3/KMS or SSE-C headers (PutObject/CreateMultipartUpload)
  //  - kCopyWithSource: destination SSE headers + copy-source SSE-C headers
  std::vector<std::pair<std::string, std::string>> build_headers_for_scope(
      S3SseScope scope) const {
    if (scope == S3SseScope::kNone || mode == S3SseMode::kNone) {
      return {};
    }
    if (scope == S3SseScope::kObjectData) {
      return build_headers(/*for_write_or_init=*/false,
                           /*for_copy_source=*/false);
    }
    if (scope == S3SseScope::kWriteOrInit) {
      return build_headers(/*for_write_or_init=*/true,
                           /*for_copy_source=*/false);
    }
    // kCopyWithSource: destination SSE headers + SSE-C copy-source headers.
    auto out = build_headers(/*for_write_or_init=*/true,
                             /*for_copy_source=*/false);
    auto src = build_headers(/*for_write_or_init=*/false,
                             /*for_copy_source=*/true);
    out.insert(out.end(), std::make_move_iterator(src.begin()),
               std::make_move_iterator(src.end()));
    return out;
  }
};

// P46-2: Applies explicit-scope S3 SSE headers via caller-supplied callback.
template <typename AppendHeaderFn>
inline void apply_s3_sse_headers(const S3SseSnapshot &snap, S3SseScope scope,
                                 AppendHeaderFn &&append_header) {
  if (scope == S3SseScope::kNone || snap.mode == S3SseMode::kNone) return;
  for (const auto &kv : snap.build_headers_for_scope(scope)) {
    append_header(kv.first, kv.second);
  }
}

inline std::vector<std::pair<std::string, std::string>> apply_s3_sse_headers(
    const S3SseSnapshot &snap, S3SseScope scope) {
  return snap.build_headers_for_scope(scope);
}

// Scrubs SSE-C customer keys from diagnostic header lists before logging/dump.
inline std::vector<std::pair<std::string, std::string>>
scrub_sse_secret_headers(
    const std::vector<std::pair<std::string, std::string>> &hdrs) {
  std::vector<std::pair<std::string, std::string>> out;
  out.reserve(hdrs.size());
  for (const auto &kv : hdrs) {
    if (sse_detail::is_sse_secret_header_name(kv.first)) {
      out.emplace_back(kv.first, "<REDACTED-SSE-C-KEY>");
    } else {
      out.push_back(kv);
    }
  }
  return out;
}

// P47-6 (TosFuse SsecRecovery): Asynchronous bounded SSE-C recovery probe with
// 5-second backoff cooldown, 4-second bounded HeadBucket verification ceiling,
// and weak-handle (`std::weak_ptr`) lifecycle so destructor/unmount NEVER
// blocks waiting on a stuck network probe!
//
// Contract:
//  - While recovery is in progress (`is_recovering() == true`), concurrent
//    object data requests fail fast with `-EIO` (avoiding thundering herd on
//    expired/bad SSE-C keys).
//  - On probe success (`rc == 0`), transitions back to healthy (`is_healthy()
//    == true`), clears backoff, and releases `recovering`.
//  - On probe failure (`rc != 0`) or bounded 4s probe timeout, records a 5s
//    backoff cooldown and releases `recovering` cleanly.
//  - On `stop()` / destructor, marks state closed, signals cancellation, wakes
//    and joins the fast coordinator thread immediately (< 1ms), and detaches
//    any stuck probe whose `std::weak_ptr` safely discards late completions.
class SsecRecovery {
 public:
  static constexpr uint64_t kDefaultRetryIntervalMs = 5000;  // 5s backoff
  static constexpr uint64_t kDefaultProbeTimeoutMs = 4000;   // 4s bounded probe

  using ProbeFn = std::function<int()>;
  using CancelableProbeFn =
      std::function<int(const std::shared_ptr<std::atomic<bool>> &cancelled,
                        uint64_t probe_timeout_ms)>;

  struct Stats {
    uint64_t attempts = 0;
    uint64_t successes = 0;
    uint64_t failures = 0;
    uint64_t probe_timeouts = 0;
    bool recovering = false;
    bool healthy = true;
  };

  explicit SsecRecovery(uint64_t probe_timeout_ms = kDefaultProbeTimeoutMs,
                        uint64_t retry_interval_ms = kDefaultRetryIntervalMs)
      : state_(std::make_shared<State>()) {
    state_->probe_timeout_ms =
        probe_timeout_ms > 0 ? probe_timeout_ms : kDefaultProbeTimeoutMs;
    state_->retry_interval_ms = retry_interval_ms;
  }

  ~SsecRecovery() { stop(); }

  SsecRecovery(const SsecRecovery &) = delete;
  SsecRecovery &operator=(const SsecRecovery &) = delete;

  void configure_timeouts(uint64_t probe_timeout_ms,
                          uint64_t retry_interval_ms) {
    std::lock_guard<std::mutex> lk(state_->mu);
    state_->probe_timeout_ms =
        probe_timeout_ms > 0 ? probe_timeout_ms : kDefaultProbeTimeoutMs;
    state_->retry_interval_ms = retry_interval_ms;
  }

  void reset_backoff_for_test() {
    std::lock_guard<std::mutex> lk(state_->mu);
    state_->backoff_until_ms = 0;
  }

  bool is_recovering() const {
    return state_->recovering_fast.load(std::memory_order_acquire);
  }

  bool is_healthy() const {
    return state_->healthy_fast.load(std::memory_order_acquire);
  }

  bool in_backoff() const {
    std::lock_guard<std::mutex> lk(state_->mu);
    return state_->backoff_until_ms > 0 &&
           steady_now_ms() < state_->backoff_until_ms;
  }

  bool start_async_recovery(ProbeFn probe_fn,
                            std::function<void(int)> on_complete = nullptr) {
    if (!probe_fn) return false;
    return start_async_recovery_cancelable(
        [fn = std::move(probe_fn)](
            const std::shared_ptr<std::atomic<bool>> &cancelled,
            uint64_t /*timeout_ms*/) -> int {
          if (cancelled && cancelled->load(std::memory_order_acquire)) {
            return -ECANCELED;
          }
          return fn();
        },
        std::move(on_complete));
  }

  bool start_async_recovery_cancelable(
      CancelableProbeFn probe_fn,
      std::function<void(int)> on_complete = nullptr) {
    if (!probe_fn) return false;
    std::thread prev_th;
    uint64_t timeout_ms = kDefaultProbeTimeoutMs;
    uint64_t retry_ms = kDefaultRetryIntervalMs;
    uint64_t gen = 0;
    std::shared_ptr<std::atomic<bool>> probe_cancel;
    {
      std::lock_guard<std::mutex> llk(lifecycle_mu_);
      {
        std::lock_guard<std::mutex> lk(state_->mu);
        if (state_->closed || state_->recovering) return false;
        const uint64_t now = steady_now_ms();
        if (state_->backoff_until_ms > 0 && now < state_->backoff_until_ms) {
          return false;
        }
        state_->recovering = true;
        state_->recovering_fast.store(true, std::memory_order_release);
        state_->healthy = false;
        state_->healthy_fast.store(false, std::memory_order_release);
        gen = ++state_->active_gen;
        probe_cancel = std::make_shared<std::atomic<bool>>(false);
        state_->active_cancel = probe_cancel;
        timeout_ms = state_->probe_timeout_ms;
        retry_ms = state_->retry_interval_ms;
      }
      prev_th = std::move(coord_thread_);
      std::shared_ptr<State> state = state_;
      coord_thread_ = std::thread([state, probe_cancel, gen, timeout_ms,
                                   retry_ms, fn = std::move(probe_fn),
                                   cb = std::move(on_complete)]() mutable {
        auto attempt = std::make_shared<AttemptResult>();
        // Run the actual HeadBucket/key probe on a detached worker holding
        // ONLY a weak_ptr<State> so stop()/destructor never waits for a stuck
        // 4s RPC and late completions are safely discarded.
        std::thread([weak_state = std::weak_ptr<State>(state), attempt,
                     probe_cancel, timeout_ms, fn = std::move(fn)]() mutable {
          int rc = -EIO;
          if (!probe_cancel->load(std::memory_order_acquire)) {
            rc = fn(probe_cancel, timeout_ms);
          } else {
            rc = -ECANCELED;
          }
          {
            std::lock_guard<std::mutex> alk(attempt->mu);
            attempt->rc = rc;
            attempt->done = true;
          }
          if (auto st = weak_state.lock()) {
            {
              std::lock_guard<std::mutex> slk(st->mu);
              // Lock/unlock synchronizes with coord_thread_'s cv predicate.
            }
            st->cv.notify_all();
          }
        }).detach();

        state->attempts.fetch_add(1, std::memory_order_relaxed);
        int final_rc = -ETIMEDOUT;
        bool aborted_by_close = false;
        {
          std::unique_lock<std::mutex> lk(state->mu);
          state->cv.wait_for(
              lk, std::chrono::milliseconds(timeout_ms), [&]() {
                if (state->closed || state->active_gen != gen ||
                    probe_cancel->load(std::memory_order_acquire)) {
                  return true;
                }
                std::lock_guard<std::mutex> alk(attempt->mu);
                return attempt->done;
              });
          if (state->closed || state->active_gen != gen ||
              probe_cancel->load(std::memory_order_acquire)) {
            probe_cancel->store(true, std::memory_order_release);
            aborted_by_close = true;
            if (state->active_gen == gen) {
              state->recovering = false;
              state->recovering_fast.store(false, std::memory_order_release);
            }
            final_rc = -ECANCELED;
          } else {
            bool done = false;
            int rc = -ETIMEDOUT;
            {
              std::lock_guard<std::mutex> alk(attempt->mu);
              done = attempt->done;
              rc = attempt->rc;
            }
            if (!done) {
              probe_cancel->store(true, std::memory_order_release);
              state->probe_timeouts.fetch_add(1, std::memory_order_relaxed);
              rc = -ETIMEDOUT;
            }
            final_rc = rc;
            if (rc == 0) {
              state->healthy = true;
              state->healthy_fast.store(true, std::memory_order_release);
              state->consecutive_failures = 0;
              state->backoff_until_ms = 0;
              state->successes.fetch_add(1, std::memory_order_relaxed);
            } else {
              state->healthy = false;
              state->healthy_fast.store(false, std::memory_order_release);
              state->consecutive_failures++;
              state->backoff_until_ms = steady_now_ms() + retry_ms;
              state->failures.fetch_add(1, std::memory_order_relaxed);
            }
            state->recovering = false;
            state->recovering_fast.store(false, std::memory_order_release);
          }
        }
        if (!aborted_by_close && cb) {
          cb(final_rc);
        }
      });
    }
    if (prev_th.joinable()) {
      if (prev_th.get_id() != std::this_thread::get_id()) {
        prev_th.join();
      } else {
        prev_th.detach();
      }
    }
    return true;
  }

  // Cancels any in-flight recovery attempt without permanently closing
  // `SsecRecovery` (useful when one per-vCPU S3Api shuts down while peers
  // sharing `S3SseManager` remain active). Never blocks on a stuck probe.
  void cancel_current() {
    std::thread th;
    {
      std::lock_guard<std::mutex> llk(lifecycle_mu_);
      std::shared_ptr<std::atomic<bool>> cancel_to_trip;
      {
        std::lock_guard<std::mutex> lk(state_->mu);
        cancel_to_trip = state_->active_cancel;
        state_->active_gen++;
        state_->recovering = false;
        state_->recovering_fast.store(false, std::memory_order_release);
      }
      if (cancel_to_trip) {
        cancel_to_trip->store(true, std::memory_order_release);
      }
      state_->cv.notify_all();
      th = std::move(coord_thread_);
    }
    if (th.joinable()) {
      if (th.get_id() != std::this_thread::get_id()) {
        th.join();
      } else {
        th.detach();
      }
    }
  }

  // Permanently closes publication, signals cancellation, wakes and joins the
  // fast coordinator immediately (< 1ms), and detaches any stuck probe.
  void stop() {
    std::thread th;
    {
      std::lock_guard<std::mutex> llk(lifecycle_mu_);
      std::shared_ptr<std::atomic<bool>> cancel_to_trip;
      {
        std::lock_guard<std::mutex> lk(state_->mu);
        state_->closed = true;
        state_->active_gen++;
        state_->recovering = false;
        state_->recovering_fast.store(false, std::memory_order_release);
        cancel_to_trip = state_->active_cancel;
      }
      if (cancel_to_trip) {
        cancel_to_trip->store(true, std::memory_order_release);
      }
      state_->cv.notify_all();
      th = std::move(coord_thread_);
    }
    if (th.joinable()) {
      if (th.get_id() != std::this_thread::get_id()) {
        th.join();
      } else {
        th.detach();
      }
    }
  }

  Stats stats() const {
    Stats s;
    s.attempts = state_->attempts.load(std::memory_order_relaxed);
    s.successes = state_->successes.load(std::memory_order_relaxed);
    s.failures = state_->failures.load(std::memory_order_relaxed);
    s.probe_timeouts = state_->probe_timeouts.load(std::memory_order_relaxed);
    s.recovering = state_->recovering_fast.load(std::memory_order_acquire);
    s.healthy = state_->healthy_fast.load(std::memory_order_acquire);
    return s;
  }

 private:
  struct AttemptResult {
    std::mutex mu;
    bool done = false;
    int rc = -ETIMEDOUT;
  };

  struct State {
    std::mutex mu;
    std::condition_variable cv;
    bool closed = false;
    bool recovering = false;
    bool healthy = true;
    uint64_t active_gen = 0;
    uint64_t backoff_until_ms = 0;
    uint64_t probe_timeout_ms = kDefaultProbeTimeoutMs;
    uint64_t retry_interval_ms = kDefaultRetryIntervalMs;
    uint32_t consecutive_failures = 0;
    std::shared_ptr<std::atomic<bool>> active_cancel;
    std::atomic<bool> recovering_fast{false};
    std::atomic<bool> healthy_fast{true};
    std::atomic<uint64_t> attempts{0};
    std::atomic<uint64_t> successes{0};
    std::atomic<uint64_t> failures{0};
    std::atomic<uint64_t> probe_timeouts{0};
  };

  static uint64_t steady_now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  std::shared_ptr<State> state_;
  std::mutex lifecycle_mu_;
  std::thread coord_thread_;
};

// Manages active S3 SSE configuration, SSE-C key MD5 validation, frozen
// per-request snapshots, and file-backed SsecRecovery hot key reload.
class S3SseManager {
 public:
  S3SseManager() = default;
  ~S3SseManager() {
    recovery_.stop();
    std::lock_guard<std::mutex> lk(mu_);
    current_.reset();
  }

  // Validates an SSE-C key (either Base64-encoded 32-byte key OR raw 32 bytes)
  // and verifies optional expected MD5 Base64.
  static bool validate_and_normalize_ssec_key(std::string_view input_key,
                                              std::string_view expected_md5_b64,
                                              std::string *key_b64_out,
                                              std::string *md5_b64_out,
                                              std::string *err_out) {
    std::string raw;
    if (input_key.size() == 32) {
      raw.assign(input_key.data(), input_key.size());
    } else if (!sse_detail::base64_decode_bytes(input_key, &raw) ||
               raw.size() != 32) {
      secure_zeroize_string(raw);
      if (err_out) {
        *err_out = "SSE-C key must be exactly 32 raw bytes or Base64(32 bytes)";
      }
      return false;
    }
    std::string calc_md5 = sse_detail::compute_md5_base64(raw);
    std::string norm_b64 = sse_detail::base64_encode_bytes(
        reinterpret_cast<const unsigned char *>(raw.data()), raw.size());
    secure_zeroize_string(raw);
    if (calc_md5.empty()) {
      if (err_out) *err_out = "failed to compute SSE-C key MD5";
      return false;
    }
    if (!expected_md5_b64.empty() && expected_md5_b64 != calc_md5) {
      secure_zeroize_string(norm_b64);
      if (err_out) *err_out = "SSE-C key MD5 mismatch";
      return false;
    }
    if (key_b64_out) *key_b64_out = std::move(norm_b64);
    if (md5_b64_out) *md5_b64_out = std::move(calc_md5);
    return true;
  }

  bool configure(S3SseMode mode, const std::string &kms_key_id,
                 const std::string &inline_key, const std::string &key_file,
                 const std::string &expected_md5_b64,
                 std::string *err_out = nullptr) {
    if (mode == S3SseMode::kNone) {
      std::lock_guard<std::mutex> lk(mu_);
      current_ = std::make_shared<S3SseSnapshot>();
      key_file_.clear();
      fail_closed_ = false;
      config_error_.clear();
      return true;
    }
    if (mode == S3SseMode::kSseS3 || mode == S3SseMode::kSseKms) {
      auto snap = std::make_shared<S3SseSnapshot>();
      snap->mode = mode;
      snap->kms_key_id = kms_key_id;
      snap->version = next_version_.fetch_add(1, std::memory_order_relaxed);
      std::lock_guard<std::mutex> lk(mu_);
      current_ = std::move(snap);
      key_file_.clear();
      fail_closed_ = false;
      config_error_.clear();
      return true;
    }
    if (!key_file.empty()) {
      {
        std::lock_guard<std::mutex> lk(mu_);
        key_file_ = key_file;
        expected_md5_ = expected_md5_b64;
      }
      if (!reload_key_file(err_out)) {
        // P29 (NEW-P0-7): Fail-closed on SSE-C key load failure so requests
        // NEVER silently downgrade to plaintext writes!
        std::lock_guard<std::mutex> lk(mu_);
        fail_closed_ = true;
        config_error_ = err_out ? *err_out : "SSE-C key file load failed";
        current_.reset();
        return false;
      }
      std::lock_guard<std::mutex> lk(mu_);
      fail_closed_ = false;
      config_error_.clear();
      return true;
    }
    std::string b64, md5;
    if (!validate_and_normalize_ssec_key(inline_key, expected_md5_b64, &b64,
                                         &md5, err_out)) {
      std::lock_guard<std::mutex> lk(mu_);
      fail_closed_ = true;
      config_error_ = err_out ? *err_out : "invalid inline SSE-C key";
      current_.reset();
      return false;
    }
    auto snap = std::make_shared<S3SseSnapshot>();
    snap->mode = S3SseMode::kSseC;
    snap->sse_c_key_b64 = std::move(b64);
    snap->sse_c_key_md5_b64 = std::move(md5);
    snap->version = next_version_.fetch_add(1, std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(mu_);
    current_ = std::move(snap);
    fail_closed_ = false;
    config_error_.clear();
    return true;
  }

  // P29 (NEW-P0-7): Returns true when encryption was requested but failed to
  // configure; callers MUST reject all object I/O instead of falling back to
  // plaintext!
  bool is_failed_closed(std::string *err_out = nullptr) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (fail_closed_ && err_out) *err_out = config_error_;
    return fail_closed_;
  }

  // SsecRecovery file reloader: re-reads `key_file_` atomically, validates 32B
  // key + MD5, publishes a new frozen S3SseSnapshot, and drops the old one
  // (which auto-zeroizes once all in-flight retries finish).
  bool reload_key_file(std::string *err_out = nullptr) {
    std::string path, exp_md5;
    {
      std::lock_guard<std::mutex> lk(mu_);
      path = key_file_;
      exp_md5 = expected_md5_;
    }
    if (path.empty()) {
      if (err_out) *err_out = "no SSE-C key file configured";
      reloads_failed_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    // P29 (NEW-P0-7): Open with O_NONBLOCK to prevent FIFO/named-pipe hangs,
    // verify S_ISREG, and loop ::read() across EINTR / short reads.
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
      if (err_out) *err_out = "cannot open SSE-C key file: " + path;
      reloads_failed_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        st.st_size > 256) {
      ::close(fd);
      if (err_out) {
        *err_out = "invalid SSE-C key file (must be regular file <=256B): " +
                   path;
      }
      reloads_failed_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    std::string buf;
    buf.reserve(static_cast<size_t>(st.st_size));
    char tmp[260];
    size_t total_read = 0;
    bool read_err = false;
    while (true) {
      ssize_t rn = ::read(fd, tmp, sizeof(tmp));
      if (rn < 0) {
        if (errno == EINTR) continue;
        read_err = true;
        break;
      }
      if (rn == 0) break;
      total_read += static_cast<size_t>(rn);
      if (total_read > 256) {
        read_err = true;
        break;
      }
      buf.append(tmp, static_cast<size_t>(rn));
    }
    ::close(fd);
    OPENSSL_cleanse(tmp, sizeof(tmp));
    if (read_err || buf.empty()) {
      secure_zeroize_string(buf);
      if (err_out) *err_out = "failed reading SSE-C key file";
      reloads_failed_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    // Strip trailing newline if text Base64 (preserve exact 32-byte binary key).
    if (buf.size() != 32) {
      while (!buf.empty() && (buf.back() == '\n' || buf.back() == '\r')) {
        buf.pop_back();
      }
    }
    std::string b64, md5;
    bool ok = validate_and_normalize_ssec_key(buf, exp_md5, &b64, &md5, err_out);
    secure_zeroize_string(buf);
    if (!ok) {
      reloads_failed_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    auto snap = std::make_shared<S3SseSnapshot>();
    snap->mode = S3SseMode::kSseC;
    snap->sse_c_key_b64 = std::move(b64);
    snap->sse_c_key_md5_b64 = std::move(md5);
    snap->version = next_version_.fetch_add(1, std::memory_order_relaxed);
    {
      std::lock_guard<std::mutex> lk(mu_);
      current_ = std::move(snap);
      last_file_dev_ = st.st_dev;
      last_file_ino_ = st.st_ino;
      last_file_mtime_ = st.st_mtim;
      last_file_ctime_ = st.st_ctim;
      last_file_size_ = st.st_size;
      // P37-13: Clear fail-closed state on successful key reload so a
      // recovered/restored key file unblocks requests without restart!
      fail_closed_ = false;
      config_error_.clear();
    }
    reloads_ok_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  // Checks key file mtime and reloads if modified (usable by background watcher
  // or SsecRecovery on HTTP 400/403 key-mismatch errors).
  bool maybe_reload_if_changed(std::string *err_out = nullptr) {
    std::string path;
    dev_t prev_dev = 0;
    ino_t prev_ino = 0;
    struct timespec prev_mt {};
    struct timespec prev_ct {};
    off_t prev_sz = 0;
    bool was_fail_closed = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (key_file_.empty()) return false;
      path = key_file_;
      prev_dev = last_file_dev_;
      prev_ino = last_file_ino_;
      prev_mt = last_file_mtime_;
      prev_ct = last_file_ctime_;
      prev_sz = last_file_size_;
      was_fail_closed = fail_closed_;
    }
    if (was_fail_closed) {
      // P37-13: Throttled recovery probe while fail-closed (at most 1/sec) so
      // a restored key file automatically heals the mount without restart.
      const uint64_t now_us = static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::microseconds>(
              std::chrono::steady_clock::now().time_since_epoch())
              .count());
      uint64_t prev_us =
          last_fail_closed_probe_us_.load(std::memory_order_relaxed);
      if (prev_us != 0 && now_us >= prev_us &&
          (now_us - prev_us) < 1000000ULL) {
        return false;
      }
      if (!last_fail_closed_probe_us_.compare_exchange_strong(
              prev_us, now_us, std::memory_order_acq_rel)) {
        return false;
      }
      return reload_key_file(err_out);
    }
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0) return false;
    if (st.st_dev == prev_dev && st.st_ino == prev_ino &&
        st.st_mtim.tv_sec == prev_mt.tv_sec &&
        st.st_mtim.tv_nsec == prev_mt.tv_nsec &&
        st.st_ctim.tv_sec == prev_ct.tv_sec &&
        st.st_ctim.tv_nsec == prev_ct.tv_nsec &&
        st.st_size == prev_sz) {
      return false;
    }
    return reload_key_file(err_out);
  }

  // Captures an immutable frozen snapshot for one request / multipart upload.
  std::shared_ptr<const S3SseSnapshot> freeze_snapshot() const {
    std::lock_guard<std::mutex> lk(mu_);
    return current_;
  }

  uint64_t reloads_ok() const {
    return reloads_ok_.load(std::memory_order_relaxed);
  }
  uint64_t reloads_failed() const {
    return reloads_failed_.load(std::memory_order_relaxed);
  }

  // P47-6: Asynchronous bounded SSE-C recovery coordinator (non-blocking stop).
  bool is_recovering() const { return recovery_.is_recovering(); }
  bool start_async_recovery(SsecRecovery::ProbeFn probe_fn,
                            std::function<void(int)> on_complete = nullptr) {
    return recovery_.start_async_recovery(std::move(probe_fn),
                                          std::move(on_complete));
  }
  bool start_async_recovery_cancelable(
      SsecRecovery::CancelableProbeFn probe_fn,
      std::function<void(int)> on_complete = nullptr) {
    return recovery_.start_async_recovery_cancelable(std::move(probe_fn),
                                                     std::move(on_complete));
  }
  void stop_async_recovery() { recovery_.stop(); }
  SsecRecovery &recovery() { return recovery_; }
  const SsecRecovery &recovery() const { return recovery_; }

 private:
  mutable std::mutex mu_;
  std::shared_ptr<S3SseSnapshot> current_;
  std::string key_file_;
  std::string expected_md5_;
  bool fail_closed_ = false;
  std::string config_error_;
  dev_t last_file_dev_ = 0;
  ino_t last_file_ino_ = 0;
  struct timespec last_file_mtime_ = {};
  struct timespec last_file_ctime_ = {};
  off_t last_file_size_ = 0;
  std::atomic<uint64_t> next_version_{1};
  std::atomic<uint64_t> reloads_ok_{0};
  std::atomic<uint64_t> reloads_failed_{0};
  std::atomic<uint64_t> last_fail_closed_probe_us_{0};
  SsecRecovery recovery_;
};

}  // namespace OssFileSystem

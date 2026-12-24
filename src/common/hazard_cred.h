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
#include <photon/thread/thread.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <functional>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "common/logger.h"

namespace OssFileSystem {

struct S3CredentialsSnapshot {
  std::string access_key;
  std::string secret_key;
  std::string session_token;
  uint64_t version = 1;

  // P43-7: Scrub secret material from heap on snapshot retirement/destruction.
  ~S3CredentialsSnapshot() {
    if (!access_key.empty()) {
      OPENSSL_cleanse(access_key.data(), access_key.size());
    }
    if (!secret_key.empty()) {
      OPENSSL_cleanse(secret_key.data(), secret_key.size());
    }
    if (!session_token.empty()) {
      OPENSSL_cleanse(session_token.data(), session_token.size());
    }
  }
};

// 128-slot lock-free Hazard-Pointer credential store (inspired by TosFuse
// JsonConfAuthenticator in fuse/src/credentials.{h,cc}).
//
// Fast path (every S3 request): publishes snapshot pointer into a thread-local
// hazard slot with a seq_cst fence and reads credentials with ZERO mutexes.
// Overflow (>128 concurrent reader threads): falls back safely to shared_mutex.
// Update path: atomically swaps snapshot pointer and defers deletion of retired
// snapshots until no hazard slot references them. Retains last-good snapshot on
// malformed reload files or transient I/O errors.
class HazardCredentialStore {
 public:
  static constexpr size_t kNumHazardSlots = 128;
  static constexpr size_t kMaxCredFileBytes = 1024ULL * 1024ULL;  // 1 MiB cap

  class ReadGuard {
   public:
    ReadGuard() = default;
    ReadGuard(const S3CredentialsSnapshot *ptr, std::atomic<const void *> *slot,
              std::shared_lock<std::shared_mutex> overflow_lk)
        : ptr_(ptr), slot_(slot), overflow_lk_(std::move(overflow_lk)) {}

    ~ReadGuard() {
      release();
    }

    ReadGuard(const ReadGuard &) = delete;
    ReadGuard &operator=(const ReadGuard &) = delete;

    ReadGuard(ReadGuard &&o) noexcept
        : ptr_(o.ptr_),
          slot_(o.slot_),
          overflow_lk_(std::move(o.overflow_lk_)) {
      o.ptr_ = nullptr;
      o.slot_ = nullptr;
    }

    ReadGuard &operator=(ReadGuard &&o) noexcept {
      if (this != &o) {
        release();
        ptr_ = o.ptr_;
        slot_ = o.slot_;
        overflow_lk_ = std::move(o.overflow_lk_);
        o.ptr_ = nullptr;
        o.slot_ = nullptr;
      }
      return *this;
    }

    const S3CredentialsSnapshot *get() const {
      return ptr_;
    }
    const S3CredentialsSnapshot *operator->() const {
      return ptr_;
    }
    explicit operator bool() const {
      return ptr_ != nullptr;
    }

   private:
    void release() {
      if (slot_ != nullptr) {
        slot_->store(nullptr, std::memory_order_release);
        slot_ = nullptr;
      }
      if (overflow_lk_.owns_lock()) {
        overflow_lk_.unlock();
      }
      ptr_ = nullptr;
    }

    const S3CredentialsSnapshot *ptr_ = nullptr;
    std::atomic<const void *> *slot_ = nullptr;
    std::shared_lock<std::shared_mutex> overflow_lk_;
  };

  explicit HazardCredentialStore(S3CredentialsSnapshot initial = {}) {
    initial.version = 1;
    auto *p = new S3CredentialsSnapshot(std::move(initial));
    current_.store(p, std::memory_order_release);
  }

  ~HazardCredentialStore() {
    stop_auto_reload();
    std::unique_lock<std::shared_mutex> ul(overflow_mu_);
    std::lock_guard<std::mutex> rl(retire_mu_);
    for (auto *old : retired_) {
      delete old;
    }
    retired_.clear();
    delete current_.exchange(nullptr, std::memory_order_acq_rel);
  }

  HazardCredentialStore(const HazardCredentialStore &) = delete;
  HazardCredentialStore &operator=(const HazardCredentialStore &) = delete;

  // Lock-free reader acquisition (falls back to shared_mutex only when all 128
  // hazard slots are simultaneously occupied).
  ReadGuard acquire() const {
    auto *slot = try_acquire_hazard_slot();
    if (slot != nullptr) {
      while (true) {
        const S3CredentialsSnapshot *p =
            current_.load(std::memory_order_acquire);
        slot->store(p, std::memory_order_release);
        std::atomic_thread_fence(std::memory_order_seq_cst);
        const S3CredentialsSnapshot *verify =
            current_.load(std::memory_order_acquire);
        if (p == verify) {
          return ReadGuard(p, slot, std::shared_lock<std::shared_mutex>());
        }
      }
    }
    // P24 (P1-10): When a publisher is waiting for overflow_mu_, serialize
    // incoming overflow readers briefly behind publisher_intent_ so >128
    // continuous readers cannot starve credential refresh writes.
    while (publisher_intent_.load(std::memory_order_acquire) > 0) {
      if (photon::CURRENT != nullptr) {
        photon::thread_yield();
      } else {
        std::this_thread::yield();
      }
    }
    std::shared_lock<std::shared_mutex> lk(overflow_mu_);
    return ReadGuard(current_.load(std::memory_order_acquire), nullptr,
                     std::move(lk));
  }

  // Atomically publishes a new credential snapshot and reclaims any retired
  // snapshots no longer protected by active hazard pointers.
  uint64_t publish(std::string access_key, std::string secret_key,
                   std::string session_token = {}) {
    std::lock_guard<std::mutex> rl(retire_mu_);
    uint64_t next_ver = version_.fetch_add(1, std::memory_order_relaxed) + 1;
    auto *next = new S3CredentialsSnapshot{std::move(access_key),
                                           std::move(secret_key),
                                           std::move(session_token), next_ver};
    S3CredentialsSnapshot *old = nullptr;
    {
      publisher_intent_.fetch_add(1, std::memory_order_acq_rel);
      std::unique_lock<std::shared_mutex> ul(overflow_mu_);
      old = current_.exchange(next, std::memory_order_acq_rel);
      publisher_intent_.fetch_sub(1, std::memory_order_acq_rel);
    }
    std::atomic_thread_fence(std::memory_order_seq_cst);
    if (old != nullptr) {
      retired_.push_back(old);
    }
    reclaim_retired_locked();
    reloads_ok_.fetch_add(1, std::memory_order_relaxed);
    return next_ver;
  }

  // P17 (P0-7): Safe non-blocking regular-file reader with hard size cap
  // (protects against FIFO/pipe/device hangs and multi-GB DoS files).
  static bool read_regular_file_bounded(const std::string &path,
                                        std::string *body_out,
                                        std::string *err_out = nullptr,
                                        size_t max_bytes = kMaxCredFileBytes) {
    if (path.empty() || !body_out) {
      if (err_out) *err_out = "empty file path";
      return false;
    }
    int fd = ::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
      int e = errno;
      if (err_out) {
        *err_out = "failed to open credentials file (errno=" +
                   std::to_string(e) + ")";
      }
      return false;
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0) {
      int e = errno;
      ::close(fd);
      if (err_out) {
        *err_out = "failed to stat credentials file (errno=" +
                   std::to_string(e) + ")";
      }
      return false;
    }
    if (!S_ISREG(st.st_mode)) {
      ::close(fd);
      if (err_out) {
        *err_out = "credentials file must be a regular file";
      }
      return false;
    }
    if (st.st_size > 0 && static_cast<uint64_t>(st.st_size) > max_bytes) {
      ::close(fd);
      if (err_out) {
        *err_out = "credentials file exceeds maximum allowed size";
      }
      return false;
    }
    std::string buf;
    if (st.st_size > 0) {
      buf.reserve(static_cast<size_t>(st.st_size));
    }
    char chunk[8192];
    while (true) {
      ssize_t n = ::read(fd, chunk, sizeof(chunk));
      if (n < 0) {
        if (errno == EINTR) continue;
        int e = errno;
        ::close(fd);
        if (err_out) {
          *err_out = "failed to read credentials file (errno=" +
                     std::to_string(e) + ")";
        }
        return false;
      }
      if (n == 0) break;
      if (buf.size() + static_cast<size_t>(n) > max_bytes) {
        ::close(fd);
        if (err_out) {
          *err_out = "credentials file exceeds maximum allowed size";
        }
        return false;
      }
      buf.append(chunk, static_cast<size_t>(n));
    }
    ::close(fd);
    *body_out = std::move(buf);
    return true;
  }

  // Parses a JSON credentials file supporting both ossfs2 keys
  // ("access_key"/"secret_key"/"session_token") and AWS STS keys
  // ("AccessKeyId"/"SecretAccessKey"/"SessionToken"). Retains last-good
  // credentials on any I/O or format error, rejects non-regular/oversized
  // files, and never echoes secret payloads into err_out.
  bool reload_from_json_file(const std::string &path,
                             std::string *err_out = nullptr) {
    auto note_failure = [&](const std::string &reason) {
      reloads_failed_.fetch_add(1, std::memory_order_relaxed);
      if (err_out) *err_out = reason;
      if (!reload_failing_.exchange(true, std::memory_order_acq_rel)) {
        LOG_WARN("HazardCredentialStore reload failed for `: ` (retaining last-good credentials)",
                 log_escaped(path), log_escaped(reason));
      }
      return false;
    };
    if (path.empty()) {
      return note_failure("empty credentials file path");
    }
    std::string body;
    std::string io_err;
    if (!read_regular_file_bounded(path, &body, &io_err, kMaxCredFileBytes)) {
      return note_failure(io_err);
    }

    // P24 (P1-10): Strict RFC-8259 JSON object parser reporting exact byte
    // offset on malformed syntax and rejecting non-string credential fields.
    std::unordered_map<std::string, std::pair<bool, std::string>> fields;
    std::string parse_err;
    if (!parse_json_object_strict(body, &fields, &parse_err)) {
      if (!body.empty()) OPENSSL_cleanse(body.data(), body.size());
      return note_failure(parse_err);
    }
    if (!body.empty()) OPENSSL_cleanse(body.data(), body.size());

    std::string alias_err;
    auto take_string_field = [&](std::initializer_list<const char *> keys,
                                 std::string *out,
                                 bool *bad_type) -> bool {
      // P33-18: Inspect ALL key aliases and reject conflicting values instead
      // of silently picking the first alias.
      bool found = false;
      std::string first_val;
      const char *first_key = nullptr;
      for (const char *k : keys) {
        auto it = fields.find(k);
        if (it == fields.end()) continue;
        if (!it->second.first) {
          if (bad_type) *bad_type = true;
          alias_err = std::string("credentials JSON field '") + k +
                      "' must be a string";
          return false;
        }
        if (!found) {
          found = true;
          first_val = it->second.second;
          first_key = k;
        } else if (it->second.second != first_val) {
          if (bad_type) *bad_type = true;
          alias_err = std::string("conflicting credential aliases '") +
                      first_key + "' and '" + k + "'";
          return false;
        }
      }
      if (found && out) *out = std::move(first_val);
      return found;
    };

    std::string ak, sk, st;
    bool bad_type = false;
    (void)take_string_field({"access_key", "AccessKeyId", "s3_access_key"}, &ak,
                            &bad_type);
    if (bad_type) return note_failure(alias_err);
    (void)take_string_field({"secret_key", "SecretAccessKey", "s3_secret_key"},
                            &sk, &bad_type);
    if (bad_type) return note_failure(alias_err);
    (void)take_string_field(
        {"session_token", "SessionToken", "Token", "s3_session_token"}, &st,
        &bad_type);
    if (bad_type) return note_failure(alias_err);

    if (ak.empty() || sk.empty()) {
      return note_failure(
          "credentials JSON missing required access_key/secret_key fields");
    }
    publish(std::move(ak), std::move(sk), std::move(st));
    if (reload_failing_.exchange(false, std::memory_order_acq_rel)) {
      LOG_INFO("HazardCredentialStore reload recovered for `",
               log_escaped(path));
    }
    return true;
  }

  // P17 (P0-7): Start background periodic file-backed credential auto-reload.
  void start_auto_reload(std::string file_path, uint32_t interval_sec) {
    if (file_path.empty() || interval_sec == 0) return;
    start_auto_refresh(
        [this, path = std::move(file_path)](std::string *err) {
          return reload_from_json_file(path, err);
        },
        interval_sec);
  }

  // P17 (P0-7): Start background periodic refresh with a thread-safe provider.
  void start_auto_refresh(std::function<bool(std::string *)> refresh_fn,
                          uint32_t interval_sec) {
    stop_auto_reload();
    if (!refresh_fn || interval_sec == 0) return;
    std::lock_guard<std::mutex> lk(poll_mu_);
    poll_stop_ = false;
    uint32_t eff_sec = std::max<uint32_t>(1, interval_sec);
    poll_th_ = std::thread([this, fn = std::move(refresh_fn), eff_sec]() {
      std::unique_lock<std::mutex> ul(poll_mu_);
      while (!poll_stop_) {
        poll_cv_.wait_for(ul, std::chrono::seconds(eff_sec),
                          [this]() { return poll_stop_; });
        if (poll_stop_) break;
        ul.unlock();
        std::string err;
        (void)fn(&err);
        ul.lock();
      }
    });
  }

  void stop_auto_reload() {
    std::thread to_join;
    {
      std::lock_guard<std::mutex> lk(poll_mu_);
      poll_stop_ = true;
      poll_cv_.notify_all();
      to_join = std::move(poll_th_);
    }
    if (to_join.joinable()) {
      to_join.join();
    }
  }

  uint64_t current_version() const {
    return version_.load(std::memory_order_relaxed);
  }
  uint64_t reloads_ok() const {
    return reloads_ok_.load(std::memory_order_relaxed);
  }
  uint64_t reloads_failed() const {
    return reloads_failed_.load(std::memory_order_relaxed);
  }
  size_t retired_pending() const {
    std::lock_guard<std::mutex> rl(retire_mu_);
    return retired_.size();
  }

 private:
  struct alignas(64) HazardSlot {
    std::atomic<const void *> ptr{nullptr};
  };

  // P24 (P1-10): Strict RFC-8259 JSON object parser (supports escapes,
  // nested arrays/objects, numbers/booleans/null, and exact error byte offset).
  static bool parse_json_object_strict(
      std::string_view s,
      std::unordered_map<std::string, std::pair<bool, std::string>> *fields_out,
      std::string *err_out) {
    size_t pos = 0;
    auto skip_ws = [&]() {
      while (pos < s.size() &&
             (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' ||
              s[pos] == '\n')) {
        ++pos;
      }
    };
    auto fail = [&](const char *msg) -> bool {
      if (err_out) {
        *err_out = std::string("invalid credentials JSON at byte ") +
                   std::to_string(pos) + ": " + msg;
      }
      return false;
    };
    auto parse_str = [&](std::string *out) -> bool {
      if (pos >= s.size() || s[pos] != '"') return fail("expected '\"'");
      ++pos;
      if (out) out->clear();
      while (pos < s.size()) {
        unsigned char c = static_cast<unsigned char>(s[pos]);
        if (c == '"') {
          ++pos;
          return true;
        }
        if (c < 0x20) return fail("unescaped control character in string");
        if (c == '\\') {
          ++pos;
          if (pos >= s.size()) return fail("truncated escape sequence");
          char esc = s[pos++];
          switch (esc) {
            case '"': if (out) out->push_back('"'); break;
            case '\\': if (out) out->push_back('\\'); break;
            case '/': if (out) out->push_back('/'); break;
            case 'b': if (out) out->push_back('\b'); break;
            case 'f': if (out) out->push_back('\f'); break;
            case 'n': if (out) out->push_back('\n'); break;
            case 'r': if (out) out->push_back('\r'); break;
            case 't': if (out) out->push_back('\t'); break;
            case 'u': {
              if (pos + 4 > s.size()) return fail("truncated \\u escape");
              uint32_t cp = 0;
              for (int i = 0; i < 4; ++i) {
                char h = s[pos++];
                cp <<= 4;
                if (h >= '0' && h <= '9') cp |= static_cast<uint32_t>(h - '0');
                else if (h >= 'a' && h <= 'f') cp |= static_cast<uint32_t>(h - 'a' + 10);
                else if (h >= 'A' && h <= 'F') cp |= static_cast<uint32_t>(h - 'A' + 10);
                else return fail("invalid hex digit in \\u escape");
              }
              if (out) {
                if (cp < 0x80) {
                  out->push_back(static_cast<char>(cp));
                } else if (cp < 0x800) {
                  out->push_back(static_cast<char>(0xC0 | (cp >> 6)));
                  out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                } else {
                  out->push_back(static_cast<char>(0xE0 | (cp >> 12)));
                  out->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                  out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                }
              }
              break;
            }
            default:
              return fail("invalid escape character");
          }
        } else {
          if (out) out->push_back(static_cast<char>(c));
          ++pos;
        }
      }
      return fail("unterminated string");
    };
    std::function<bool(int)> skip_val = [&](int depth) -> bool {
      if (depth > 32) return fail("JSON nesting depth exceeded");
      skip_ws();
      if (pos >= s.size()) return fail("unexpected end of JSON value");
      char c = s[pos];
      if (c == '"') return parse_str(nullptr);
      if (c == '{') {
        ++pos;
        skip_ws();
        if (pos < s.size() && s[pos] == '}') {
          ++pos;
          return true;
        }
        std::unordered_set<std::string> nested_keys;
        while (true) {
          skip_ws();
          std::string nk;
          if (!parse_str(&nk)) return false;
          if (!nested_keys.insert(nk).second) {
            return fail("duplicate JSON key in nested object");
          }
          skip_ws();
          if (pos >= s.size() || s[pos] != ':') return fail("expected ':'");
          ++pos;
          if (!skip_val(depth + 1)) return false;
          skip_ws();
          if (pos < s.size() && s[pos] == ',') {
            ++pos;
            continue;
          }
          if (pos < s.size() && s[pos] == '}') {
            ++pos;
            return true;
          }
          return fail("expected ',' or '}'");
        }
      }
      if (c == '[') {
        ++pos;
        skip_ws();
        if (pos < s.size() && s[pos] == ']') {
          ++pos;
          return true;
        }
        while (true) {
          if (!skip_val(depth + 1)) return false;
          skip_ws();
          if (pos < s.size() && s[pos] == ',') {
            ++pos;
            continue;
          }
          if (pos < s.size() && s[pos] == ']') {
            ++pos;
            return true;
          }
          return fail("expected ',' or ']'");
        }
      }
      if (s.compare(pos, 4, "true") == 0) {
        pos += 4;
        return true;
      }
      if (s.compare(pos, 5, "false") == 0) {
        pos += 5;
        return true;
      }
      if (s.compare(pos, 4, "null") == 0) {
        pos += 4;
        return true;
      }
      if (c == '-' || (c >= '0' && c <= '9')) {
        if (s[pos] == '-') ++pos;
        if (pos >= s.size() || s[pos] < '0' || s[pos] > '9') {
          return fail("invalid number");
        }
        while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') ++pos;
        if (pos < s.size() && s[pos] == '.') {
          ++pos;
          if (pos >= s.size() || s[pos] < '0' || s[pos] > '9') {
            return fail("invalid fractional number");
          }
          while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') ++pos;
        }
        if (pos < s.size() && (s[pos] == 'e' || s[pos] == 'E')) {
          ++pos;
          if (pos < s.size() && (s[pos] == '+' || s[pos] == '-')) ++pos;
          if (pos >= s.size() || s[pos] < '0' || s[pos] > '9') {
            return fail("invalid exponent");
          }
          while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') ++pos;
        }
        return true;
      }
      return fail("unexpected token");
    };

    skip_ws();
    if (pos >= s.size() || s[pos] != '{') return fail("expected '{'");
    ++pos;
    skip_ws();
    if (pos < s.size() && s[pos] == '}') {
      ++pos;
      skip_ws();
      return (pos == s.size()) ? true : fail("trailing tokens after '}'");
    }
    std::unordered_set<std::string> seen_keys;
    while (true) {
      skip_ws();
      std::string k;
      if (!parse_str(&k)) return false;
      // P33-18 (TosFuse CheckDuplicateKeys): Reject duplicate JSON keys so
      // malformed/tampered credential JSON cannot silently shadow earlier keys.
      if (!seen_keys.insert(k).second) {
        return fail("duplicate JSON key");
      }
      skip_ws();
      if (pos >= s.size() || s[pos] != ':') return fail("expected ':'");
      ++pos;
      skip_ws();
      if (pos >= s.size()) return fail("missing field value");
      if (s[pos] == '"') {
        std::string v;
        if (!parse_str(&v)) return false;
        if (fields_out) (*fields_out)[std::move(k)] = {true, std::move(v)};
      } else {
        if (!skip_val(1)) return false;
        if (fields_out) (*fields_out)[std::move(k)] = {false, std::string()};
      }
      skip_ws();
      if (pos < s.size() && s[pos] == ',') {
        ++pos;
        continue;
      }
      if (pos < s.size() && s[pos] == '}') {
        ++pos;
        break;
      }
      return fail("expected ',' or '}'");
    }
    skip_ws();
    if (pos != s.size()) return fail("trailing tokens after JSON object");
    return true;
  }

  std::atomic<const void *> *try_acquire_hazard_slot() const {
    static const char kClaimedTag = 0;
    const void *const kClaimedSentinel = &kClaimedTag;
    thread_local size_t hint =
        std::hash<std::thread::id>{}(std::this_thread::get_id()) %
        kNumHazardSlots;
    for (size_t i = 0; i < kNumHazardSlots; ++i) {
      size_t idx = (hint + i) % kNumHazardSlots;
      const void *expected = nullptr;
      if (hazards_[idx].ptr.compare_exchange_strong(
              expected, kClaimedSentinel, std::memory_order_acq_rel,
              std::memory_order_relaxed)) {
        hint = idx;
        return &hazards_[idx].ptr;
      }
    }
    return nullptr;
  }

  bool is_protected(const void *p) const {
    for (size_t i = 0; i < kNumHazardSlots; ++i) {
      if (hazards_[i].ptr.load(std::memory_order_acquire) == p) {
        return true;
      }
    }
    return false;
  }

  void reclaim_retired_locked() {
    std::vector<S3CredentialsSnapshot *> kept;
    kept.reserve(retired_.size());
    for (auto *old : retired_) {
      if (is_protected(old)) {
        kept.push_back(old);
      } else {
        delete old;
      }
    }
    retired_.swap(kept);
  }

  alignas(64) std::atomic<S3CredentialsSnapshot *> current_{nullptr};
  mutable HazardSlot hazards_[kNumHazardSlots];
  mutable std::atomic<uint32_t> publisher_intent_{0};
  mutable std::shared_mutex overflow_mu_;
  mutable std::mutex retire_mu_;
  std::vector<S3CredentialsSnapshot *> retired_;
  std::atomic<uint64_t> version_{1};
  std::atomic<uint64_t> reloads_ok_{0};
  std::atomic<uint64_t> reloads_failed_{0};
  std::atomic<bool> reload_failing_{false};
  std::mutex poll_mu_;
  std::condition_variable poll_cv_;
  bool poll_stop_ = false;
  std::thread poll_th_;
};

}  // namespace OssFileSystem

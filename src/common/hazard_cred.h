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

#include <atomic>
#include <cstdint>
#include <fstream>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace OssFileSystem {

struct S3CredentialsSnapshot {
  std::string access_key;
  std::string secret_key;
  std::string session_token;
  uint64_t version = 1;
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
      std::unique_lock<std::shared_mutex> ul(overflow_mu_);
      old = current_.exchange(next, std::memory_order_acq_rel);
    }
    std::atomic_thread_fence(std::memory_order_seq_cst);
    if (old != nullptr) {
      retired_.push_back(old);
    }
    reclaim_retired_locked();
    reloads_ok_.fetch_add(1, std::memory_order_relaxed);
    return next_ver;
  }

  // Parses a JSON credentials file supporting both ossfs2 keys
  // ("access_key"/"secret_key"/"session_token") and AWS STS keys
  // ("AccessKeyId"/"SecretAccessKey"/"SessionToken"). Retains last-good
  // credentials on any I/O or format error.
  bool reload_from_json_file(const std::string &path,
                             std::string *err_out = nullptr) {
    if (path.empty()) {
      if (err_out) *err_out = "empty credentials file path";
      reloads_failed_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    std::ifstream ifs(path);
    if (!ifs.is_open()) {
      if (err_out) *err_out = "failed to open credentials file: " + path;
      reloads_failed_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    std::string body = oss.str();

    std::string ak = extract_json_str(body, "access_key");
    if (ak.empty()) ak = extract_json_str(body, "AccessKeyId");
    if (ak.empty()) ak = extract_json_str(body, "s3_access_key");

    std::string sk = extract_json_str(body, "secret_key");
    if (sk.empty()) sk = extract_json_str(body, "SecretAccessKey");
    if (sk.empty()) sk = extract_json_str(body, "s3_secret_key");

    std::string st = extract_json_str(body, "session_token");
    if (st.empty()) st = extract_json_str(body, "SessionToken");
    if (st.empty()) st = extract_json_str(body, "s3_session_token");

    if (ak.empty() || sk.empty()) {
      if (err_out) {
        *err_out =
            "credentials JSON missing required access_key/secret_key fields";
      }
      reloads_failed_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    publish(std::move(ak), std::move(sk), std::move(st));
    return true;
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

  // Minimal strict JSON string extractor for flat credentials objects.
  static std::string extract_json_str(std::string_view json,
                                      std::string_view key) {
    std::string needle = "\"" + std::string(key) + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string_view::npos) return {};
    pos += needle.size();
    while (pos < json.size() &&
           (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' ||
            json[pos] == '\n')) {
      ++pos;
    }
    if (pos >= json.size() || json[pos] != ':') return {};
    ++pos;
    while (pos < json.size() &&
           (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' ||
            json[pos] == '\n')) {
      ++pos;
    }
    if (pos >= json.size() || json[pos] != '"') return {};
    ++pos;
    std::string out;
    while (pos < json.size() && json[pos] != '"') {
      if (json[pos] == '\\' && pos + 1 < json.size()) {
        ++pos;
      }
      out.push_back(json[pos++]);
    }
    if (pos >= json.size() || json[pos] != '"') return {};
    return out;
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
  mutable std::shared_mutex overflow_mu_;
  mutable std::mutex retire_mu_;
  std::vector<S3CredentialsSnapshot *> retired_;
  std::atomic<uint64_t> version_{1};
  std::atomic<uint64_t> reloads_ok_{0};
  std::atomic<uint64_t> reloads_failed_{0};
};

}  // namespace OssFileSystem

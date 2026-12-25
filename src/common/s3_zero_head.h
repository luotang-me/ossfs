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
#include <chrono>
#include <cstdint>
#include <list>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace OssFileSystem {
namespace clouddrive {

// End-to-End Zero-HEAD S3 Acceleration Primitives (inspired by ByteFuse /
// TosFuse Zero-HEAD pipelines):
//   1. ImmediateCreateBaseline: bounded 256-entry 10s Create->Open receipt
//      eliminating the redundant HEAD immediately after PutObject/Create.
//   2. SingleLinkEvidenceCache: tracks keys known to have link_count == 1
//      so unlink/rename can bypass redundant pre-mutation hardlink HEAD probes.
//   3. EarlyMultipartHttpPropertiesCache: caches the 6 preserved HTTP headers
//      (Content-Type, Cache-Control, Content-Disposition, Content-Encoding,
//      Content-Language, Expires + Storage-Class / user x-amz-meta-*) captured
//      at CreateMultipartUpload / PutObject / HEAD to avoid post-MPU or
//      pre-replace HEAD round-trips.
struct ImmediateCreateReceipt {
  std::string path;
  std::string etag;
  uint64_t size = 0;
  struct timespec mtime = {};
  uint64_t created_ms = 0;
  bool known_single_link = true;
  uint64_t req_id = 0;
  bool has_posix_mode = false;
  mode_t posix_mode = 0;
  bool has_posix_uid = false;
  uid_t posix_uid = 0;
  bool has_posix_gid = false;
  gid_t posix_gid = 0;
};

class ImmediateCreateBaseline {
 public:
  static constexpr size_t kDefaultCapacity = 256;
  static constexpr uint64_t kDefaultTtlMs = 10000;  // 10s

  explicit ImmediateCreateBaseline(size_t cap = kDefaultCapacity,
                                   uint64_t ttl_ms = kDefaultTtlMs)
      : cap_(cap > 0 ? cap : kDefaultCapacity), ttl_ms_(ttl_ms) {}

  void disable_on_multiwriter_conflict() {
    disabled_.store(true, std::memory_order_release);
    clear();
  }

  bool is_disabled() const {
    return disabled_.load(std::memory_order_acquire);
  }

  void record(const ImmediateCreateReceipt &rec) {
    if (rec.path.empty() || disabled_.load(std::memory_order_acquire)) return;
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(rec.path);
    if (it != index_.end()) {
      *(it->second) = rec;
      it->second->created_ms = now_ms();
      lru_.splice(lru_.begin(), lru_, it->second);
      return;
    }
    while (lru_.size() >= cap_) {
      index_.erase(lru_.back().path);
      lru_.pop_back();
    }
    ImmediateCreateReceipt copy = rec;
    copy.created_ms = now_ms();
    lru_.push_front(std::move(copy));
    index_[lru_.front().path] = lru_.begin();
  }

  // P33-2 (TosFuse 483e6b955): Single-use receipt consumption strictly for the
  // immediate Create->Open transition.
  bool take(std::string_view path, ImmediateCreateReceipt *out,
            uint64_t expected_req_id = 0) {
    if (disabled_.load(std::memory_order_acquire)) return false;
    const uint64_t now = now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(std::string(path));
    if (it == index_.end()) return false;
    const bool expired = (now > it->second->created_ms + ttl_ms_);
    const bool req_mismatch =
        (expected_req_id != 0 && it->second->req_id != 0 &&
         it->second->req_id != expected_req_id);
    ImmediateCreateReceipt rec = std::move(*(it->second));
    lru_.erase(it->second);
    index_.erase(it);
    if (expired || req_mismatch) return false;
    if (out) *out = std::move(rec);
    hits_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  bool lookup(std::string_view path, ImmediateCreateReceipt *out) {
    if (disabled_.load(std::memory_order_acquire)) return false;
    const uint64_t now = now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(std::string(path));
    if (it == index_.end()) return false;
    if (now > it->second->created_ms + ttl_ms_) {
      lru_.erase(it->second);
      index_.erase(it);
      return false;
    }
    lru_.splice(lru_.begin(), lru_, it->second);
    if (out) *out = *(it->second);
    hits_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  void invalidate(std::string_view path) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(std::string(path));
    if (it != index_.end()) {
      lru_.erase(it->second);
      index_.erase(it);
    }
  }

  void invalidate_prefix(std::string_view prefix) {
    if (prefix.empty() || prefix == "/") {
      clear();
      return;
    }
    std::string pfx(prefix);
    while (pfx.size() > 1 && pfx.back() == '/') pfx.pop_back();
    std::string pfx_slash = pfx + "/";
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = lru_.begin(); it != lru_.end();) {
      if (it->path == pfx ||
          (it->path.size() >= pfx_slash.size() &&
           it->path.compare(0, pfx_slash.size(), pfx_slash) == 0)) {
        index_.erase(it->path);
        it = lru_.erase(it);
      } else {
        ++it;
      }
    }
  }

  void clear() {
    std::lock_guard<std::mutex> lk(mu_);
    lru_.clear();
    index_.clear();
  }

  uint64_t hits() const { return hits_.load(std::memory_order_relaxed); }
  size_t size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return lru_.size();
  }

 private:
  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  size_t cap_;
  uint64_t ttl_ms_;
  mutable std::mutex mu_;
  std::list<ImmediateCreateReceipt> lru_;
  std::unordered_map<std::string, std::list<ImmediateCreateReceipt>::iterator>
      index_;
  std::atomic<uint64_t> hits_{0};
  std::atomic<bool> disabled_{false};
};

// Tracks paths with authoritative single-link (nlink == 1) evidence so
// delete_object / rename_object skip redundant pre-mutation hardlink HEADs.
class SingleLinkEvidenceCache {
 public:
  static constexpr size_t kDefaultCapacity = 4096;
  static constexpr uint64_t kDefaultTtlMs = 60000;

  explicit SingleLinkEvidenceCache(size_t cap = kDefaultCapacity,
                                   uint64_t ttl_ms = kDefaultTtlMs)
      : cap_(cap > 0 ? cap : kDefaultCapacity), ttl_ms_(ttl_ms) {}

  void mark_single_link(std::string_view path) {
    if (path.empty()) return;
    const uint64_t exp = now_ms() + ttl_ms_;
    std::lock_guard<std::mutex> lk(mu_);
    std::string key(path);
    auto it = index_.find(key);
    if (it != index_.end()) {
      it->second->expire_ms = exp;
      lru_.splice(lru_.begin(), lru_, it->second);
      return;
    }
    while (lru_.size() >= cap_) {
      index_.erase(lru_.back().path);
      lru_.pop_back();
    }
    lru_.push_front(Entry{key, exp});
    index_[std::move(key)] = lru_.begin();
  }

  bool is_known_single_link(std::string_view path) {
    const uint64_t now = now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(std::string(path));
    if (it == index_.end()) return false;
    if (now > it->second->expire_ms) {
      lru_.erase(it->second);
      index_.erase(it);
      return false;
    }
    lru_.splice(lru_.begin(), lru_, it->second);
    hits_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  void invalidate(std::string_view path) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(std::string(path));
    if (it != index_.end()) {
      lru_.erase(it->second);
      index_.erase(it);
    }
  }

  void clear() {
    std::lock_guard<std::mutex> lk(mu_);
    lru_.clear();
    index_.clear();
  }

  uint64_t hits() const { return hits_.load(std::memory_order_relaxed); }

 private:
  struct Entry {
    std::string path;
    uint64_t expire_ms = 0;
  };
  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  size_t cap_;
  uint64_t ttl_ms_;
  mutable std::mutex mu_;
  std::list<Entry> lru_;
  std::unordered_map<std::string, std::list<Entry>::iterator> index_;
  std::atomic<uint64_t> hits_{0};
};

// Caches preserved HTTP object properties (Content-Type, Cache-Control,
// Content-Disposition, Content-Encoding, Content-Language, Expires,
// StorageClass, user x-amz-meta-*) captured at CreateMultipartUpload /
// PutObject / HEAD to avoid post-MPU or pre-replace HEAD RPCs.
class EarlyHttpPropertiesCache {
 public:
  using HeaderPair = std::pair<std::string, std::string>;
  static constexpr size_t kDefaultCapacity = 1024;
  static constexpr uint64_t kDefaultTtlMs = 300000;  // 5 min

  explicit EarlyHttpPropertiesCache(size_t cap = kDefaultCapacity,
                                    uint64_t ttl_ms = kDefaultTtlMs)
      : cap_(cap > 0 ? cap : kDefaultCapacity), ttl_ms_(ttl_ms) {}

  void put(std::string_view key, std::string_view etag,
           std::vector<HeaderPair> headers) {
    // P33-1 (TosFuse 58c97957e / 75ddc33b0): Reject unconfirmed empty ETags so
    // an empty cached ETag can never wildcard-match arbitrary expected_etag.
    if (key.empty() || etag.empty()) return;
    const uint64_t exp = now_ms() + ttl_ms_;
    std::lock_guard<std::mutex> lk(mu_);
    put_confirmed_locked(key, etag, std::move(headers), exp);
  }

  void put_pending(std::string_view upload_id, std::string_view key,
                   std::vector<HeaderPair> headers) {
    if (upload_id.empty() || key.empty()) return;
    const uint64_t exp = now_ms() + ttl_ms_;
    std::lock_guard<std::mutex> lk(mu_);
    if (pending_.size() >= cap_) {
      pending_.erase(pending_.begin());
    }
    pending_[std::string(upload_id)] =
        PendingEntry{std::string(key), std::move(headers), exp};
  }

  void confirm_upload(std::string_view upload_id, std::string_view key,
                      std::string_view final_etag) {
    std::lock_guard<std::mutex> lk(mu_);
    auto pit = pending_.find(std::string(upload_id));
    if (pit == pending_.end()) {
      if (!key.empty()) invalidate_locked(key);
      return;
    }
    PendingEntry pe = std::move(pit->second);
    pending_.erase(pit);
    if (final_etag.empty() || (!key.empty() && pe.key != key)) {
      if (!key.empty()) invalidate_locked(key);
      return;
    }
    put_confirmed_locked(pe.key, final_etag, std::move(pe.headers),
                         now_ms() + ttl_ms_);
  }

  void abort_upload(std::string_view upload_id, std::string_view key) {
    std::lock_guard<std::mutex> lk(mu_);
    pending_.erase(std::string(upload_id));
    if (!key.empty()) invalidate_locked(key);
  }

  // Returns cached HTTP headers if key is present, unexpired, has a confirmed
  // non-empty ETag, and matches `expected_etag` (when non-empty).
  bool get(std::string_view key, std::string_view expected_etag,
           std::vector<HeaderPair> *headers_out) {
    const uint64_t now = now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(std::string(key));
    if (it == index_.end()) return false;
    if (now > it->second->expire_ms || it->second->etag.empty()) {
      lru_.erase(it->second);
      index_.erase(it);
      return false;
    }
    if (expected_etag.empty() || it->second->etag != expected_etag) {
      return false;
    }
    lru_.splice(lru_.begin(), lru_, it->second);
    if (headers_out) *headers_out = it->second->headers;
    hits_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  // P60 (N-P1-12): Lookup the last known confirmed ETag for `key` so
  // ambiguous CompleteMultipartUpload verification rejects pre-existing ETags.
  bool try_get_etag(std::string_view key, std::string *etag_out) {
    const uint64_t now = now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(std::string(key));
    if (it == index_.end()) return false;
    if (now > it->second->expire_ms || it->second->etag.empty()) {
      return false;
    }
    if (etag_out) *etag_out = it->second->etag;
    return true;
  }

  void invalidate(std::string_view key) {
    std::lock_guard<std::mutex> lk(mu_);
    invalidate_locked(key);
  }

  void clear() {
    std::lock_guard<std::mutex> lk(mu_);
    lru_.clear();
    index_.clear();
    pending_.clear();
  }

  uint64_t hits() const { return hits_.load(std::memory_order_relaxed); }

 private:
  struct Entry {
    std::string key;
    std::string etag;
    std::vector<HeaderPair> headers;
    uint64_t expire_ms = 0;
  };
  struct PendingEntry {
    std::string key;
    std::vector<HeaderPair> headers;
    uint64_t expire_ms = 0;
  };
  void invalidate_locked(std::string_view key) {
    auto it = index_.find(std::string(key));
    if (it != index_.end()) {
      lru_.erase(it->second);
      index_.erase(it);
    }
  }
  void put_confirmed_locked(std::string_view key, std::string_view etag,
                            std::vector<HeaderPair> headers, uint64_t exp) {
    std::string kstr(key);
    auto it = index_.find(kstr);
    if (it != index_.end()) {
      it->second->etag = std::string(etag);
      it->second->headers = std::move(headers);
      it->second->expire_ms = exp;
      lru_.splice(lru_.begin(), lru_, it->second);
      return;
    }
    while (lru_.size() >= cap_) {
      index_.erase(lru_.back().key);
      lru_.pop_back();
    }
    lru_.push_front(Entry{kstr, std::string(etag), std::move(headers), exp});
    index_[std::move(kstr)] = lru_.begin();
  }
  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  size_t cap_;
  uint64_t ttl_ms_;
  mutable std::mutex mu_;
  std::list<Entry> lru_;
  std::unordered_map<std::string, std::list<Entry>::iterator> index_;
  std::unordered_map<std::string, PendingEntry> pending_;
  std::atomic<uint64_t> hits_{0};
};

// P20 (P0-11): 9-property TruncateRewriteContext (inspired by TosFuse
// TruncateRewriteContext). Captures all 9 HTTP object metadata properties
// across truncate()/replace rewrites so Content-Type, Cache-Control,
// Content-Disposition, Content-Encoding, Content-Language, Expires,
// x-amz-website-redirect-location, x-amz-storage-class, and all x-amz-meta-*
// headers are never silently dropped on size change.
struct TruncateRewriteContext {
  std::string content_type;
  std::string cache_control;
  std::string content_disposition;
  std::string content_encoding;
  std::string content_language;
  std::string expires;
  std::string website_redirect_location;
  std::string storage_class;
  std::vector<EarlyHttpPropertiesCache::HeaderPair> user_meta;

  static std::string to_lower_ascii(std::string_view s) {
    std::string out(s);
    for (char &c : out) {
      if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
  }

  static TruncateRewriteContext from_headers(
      const std::vector<EarlyHttpPropertiesCache::HeaderPair> &hdrs) {
    TruncateRewriteContext ctx;
    for (const auto &kv : hdrs) {
      std::string low = to_lower_ascii(kv.first);
      if (low.compare(0, 11, "x-amz-meta-") == 0 &&
          low != "x-amz-meta-ossfs-upload-token") {
        // P37-11: Preserve empty-valued user xattrs (x-amz-meta-*) across
        // truncate/replace rewrites.
        ctx.user_meta.push_back(kv);
        continue;
      }
      if (kv.second.empty()) continue;
      if (low == "content-type") {
        ctx.content_type = kv.second;
      } else if (low == "cache-control") {
        ctx.cache_control = kv.second;
      } else if (low == "content-disposition") {
        ctx.content_disposition = kv.second;
      } else if (low == "content-encoding") {
        ctx.content_encoding = kv.second;
      } else if (low == "content-language") {
        ctx.content_language = kv.second;
      } else if (low == "expires") {
        ctx.expires = kv.second;
      } else if (low == "x-amz-website-redirect-location") {
        ctx.website_redirect_location = kv.second;
      } else if (low == "x-amz-storage-class") {
        ctx.storage_class = kv.second;
      }
    }
    return ctx;
  }

  std::vector<EarlyHttpPropertiesCache::HeaderPair> to_headers(
      bool keep_mtime = false) const {
    std::vector<EarlyHttpPropertiesCache::HeaderPair> out;
    if (!content_type.empty()) out.emplace_back("Content-Type", content_type);
    if (!cache_control.empty()) {
      out.emplace_back("Cache-Control", cache_control);
    }
    if (!content_disposition.empty()) {
      out.emplace_back("Content-Disposition", content_disposition);
    }
    if (!content_encoding.empty()) {
      out.emplace_back("Content-Encoding", content_encoding);
    }
    if (!content_language.empty()) {
      out.emplace_back("Content-Language", content_language);
    }
    if (!expires.empty()) out.emplace_back("Expires", expires);
    if (!website_redirect_location.empty()) {
      out.emplace_back("x-amz-website-redirect-location",
                       website_redirect_location);
    }
    if (!storage_class.empty()) {
      out.emplace_back("x-amz-storage-class", storage_class);
    }
    for (const auto &kv : user_meta) {
      if (!keep_mtime) {
        std::string low = to_lower_ascii(kv.first);
        if (low == "x-amz-meta-mtime" || low == "x-amz-meta-mtime-ns" ||
            low == "x-amz-meta-ctime" || low == "x-amz-meta-ctime-ns") {
          continue;
        }
      }
      out.push_back(kv);
    }
    return out;
  }

  bool empty() const {
    return content_type.empty() && cache_control.empty() &&
           content_disposition.empty() && content_encoding.empty() &&
           content_language.empty() && expires.empty() &&
           website_redirect_location.empty() && storage_class.empty() &&
           user_meta.empty();
  }
};

}  // namespace clouddrive
}  // namespace OssFileSystem

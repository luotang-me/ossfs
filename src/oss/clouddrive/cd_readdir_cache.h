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

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {
namespace clouddrive {

// P7-2 (ByteFuse Tiered ReadDirSessionCache + ReadDirSessionLimiter):
// Bounds memory consumption for 100k+ entry directories and massive concurrent
// `find` / `ls -R` scans using a 3-tier cache hierarchy:
//   - Tier 1 (thicky_cache_): full entry window around active read offset
//   - Tier 2 (sparse_cache_): strided (1-in-16) checkpoint index enabling
//     O(stride) seekdir() across 100k+ entries with ~16x less RAM
//   - Tier 3 (token_cache_): page-boundary remote continuation tokens
// Plus `ReadDirSessionLimiter` which automatically degrades excess concurrent
// directory handles from `kFull` to `kLatestEntryOnly` once active sessions
// exceed `max_full_sessions` (default 64).

struct ReadDirCachedEntry {
  uint64_t offset = 0;
  std::string name;
  uint64_t size = 0;
  int64_t mtime_sec = 0;
  bool is_dir = false;
  std::string etag;
};

struct ReadDirSparseAnchor {
  uint64_t offset = 0;
  std::string name;
  std::string page_token;
};

enum class ReadDirCacheMode : uint8_t {
  kFull = 0,
  kLatestEntryOnly = 1,
};

class ReadDirSessionLimiter {
 public:
  explicit ReadDirSessionLimiter(size_t max_full_sessions = 64)
      : max_full_sessions_(max_full_sessions) {}

  static ReadDirSessionLimiter &global() {
    static ReadDirSessionLimiter inst(64);
    return inst;
  }

  ReadDirCacheMode acquire_session() {
    size_t prev = active_sessions_.fetch_add(1, std::memory_order_acq_rel);
    if (prev >= max_full_sessions_) {
      degraded_total_.fetch_add(1, std::memory_order_relaxed);
      return ReadDirCacheMode::kLatestEntryOnly;
    }
    full_sessions_.fetch_add(1, std::memory_order_acq_rel);
    return ReadDirCacheMode::kFull;
  }

  void release_session(ReadDirCacheMode mode) {
    active_sessions_.fetch_sub(1, std::memory_order_acq_rel);
    if (mode == ReadDirCacheMode::kFull) {
      full_sessions_.fetch_sub(1, std::memory_order_acq_rel);
    }
  }

  size_t active_sessions() const {
    return active_sessions_.load(std::memory_order_acquire);
  }
  size_t full_sessions() const {
    return full_sessions_.load(std::memory_order_acquire);
  }
  uint64_t degraded_total() const {
    return degraded_total_.load(std::memory_order_relaxed);
  }
  size_t max_full_sessions() const { return max_full_sessions_; }

 private:
  const size_t max_full_sessions_;
  std::atomic<size_t> active_sessions_{0};
  std::atomic<size_t> full_sessions_{0};
  std::atomic<uint64_t> degraded_total_{0};
};

class ReadDirSessionCache {
 public:
  static constexpr size_t kDefaultThickyCap = 1024;
  static constexpr uint64_t kDefaultSparseStride = 16;

  explicit ReadDirSessionCache(
      ReadDirSessionLimiter *limiter = nullptr,
      size_t thicky_cap = kDefaultThickyCap,
      uint64_t sparse_stride = kDefaultSparseStride)
      : limiter_(limiter),
        thicky_cap_(std::max<size_t>(1, thicky_cap)),
        sparse_stride_(std::max<uint64_t>(1, sparse_stride)) {
    if (limiter_) {
      mode_ = limiter_->acquire_session();
    }
  }

  ~ReadDirSessionCache() {
    if (limiter_) {
      limiter_->release_session(mode_);
    }
  }

  ReadDirSessionCache(const ReadDirSessionCache &) = delete;
  ReadDirSessionCache &operator=(const ReadDirSessionCache &) = delete;

  ReadDirCacheMode mode() const { return mode_; }

  // Records a page-boundary continuation token at `start_offset`.
  void record_page_token(uint64_t start_offset, const std::string &token) {
    std::lock_guard<std::mutex> lk(mu_);
    if (mode_ == ReadDirCacheMode::kLatestEntryOnly) {
      latest_page_offset_ = start_offset;
      latest_page_token_ = token;
      return;
    }
    token_cache_[start_offset] = token;
    if (token_offsets_.empty() || token_offsets_.back() < start_offset) {
      token_offsets_.push_back(start_offset);
    } else if (std::find(token_offsets_.begin(), token_offsets_.end(),
                         start_offset) == token_offsets_.end()) {
      token_offsets_.push_back(start_offset);
      std::sort(token_offsets_.begin(), token_offsets_.end());
    }
  }

  // Appends a directory entry discovered during pagination.
  void append_entry(const ReadDirCachedEntry &entry,
                    const std::string &current_page_token = "") {
    std::lock_guard<std::mutex> lk(mu_);
    total_ingested_++;
    if (mode_ == ReadDirCacheMode::kLatestEntryOnly) {
      latest_entry_ = entry;
      has_latest_entry_ = true;
      if (!current_page_token.empty()) {
        latest_page_token_ = current_page_token;
      }
      return;
    }

    // Tier 1: Bounded rolling window of full entries.
    thicky_cache_.push_back(entry);
    if (thicky_cache_.size() > thicky_cap_) {
      thicky_cache_.pop_front();
    }

    // Tier 2: Strided sparse checkpoint every sparse_stride_ entries.
    if (entry.offset % sparse_stride_ == 0) {
      if (sparse_cache_.empty() || sparse_cache_.back().offset < entry.offset) {
        sparse_cache_.push_back(
            ReadDirSparseAnchor{entry.offset, entry.name, current_page_token});
      }
    }
  }

  // Fast Tier 1 lookup for exact `offset`.
  bool get_thicky(uint64_t offset, ReadDirCachedEntry *out) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (mode_ == ReadDirCacheMode::kLatestEntryOnly) {
      if (has_latest_entry_ && latest_entry_.offset == offset) {
        if (out) *out = latest_entry_;
        return true;
      }
      return false;
    }
    if (thicky_cache_.empty()) return false;
    uint64_t first = thicky_cache_.front().offset;
    uint64_t last = thicky_cache_.back().offset;
    if (offset < first || offset > last) return false;
    auto it = std::lower_bound(
        thicky_cache_.begin(), thicky_cache_.end(), offset,
        [](const ReadDirCachedEntry &e, uint64_t off) {
          return e.offset < off;
        });
    if (it != thicky_cache_.end() && it->offset == offset) {
      if (out) *out = *it;
      return true;
    }
    return false;
  }

  // Tier 2 seek helper: finds the highest sparse anchor with anchor.offset <= target_offset.
  // Distance (target_offset - anchor.offset) is guaranteed < sparse_stride_.
  bool find_sparse_anchor(uint64_t target_offset,
                          ReadDirSparseAnchor *anchor_out) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (mode_ == ReadDirCacheMode::kLatestEntryOnly || sparse_cache_.empty()) {
      return false;
    }
    auto it = std::upper_bound(
        sparse_cache_.begin(), sparse_cache_.end(), target_offset,
        [](uint64_t off, const ReadDirSparseAnchor &a) {
          return off < a.offset;
        });
    if (it == sparse_cache_.begin()) return false;
    --it;
    if (anchor_out) *anchor_out = *it;
    return true;
  }

  // Tier 3 seek helper: finds the closest page continuation token at or before target_offset.
  bool find_page_token(uint64_t target_offset, uint64_t *page_offset_out,
                       std::string *token_out) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (mode_ == ReadDirCacheMode::kLatestEntryOnly) {
      if (!latest_page_token_.empty() && latest_page_offset_ <= target_offset) {
        if (page_offset_out) *page_offset_out = latest_page_offset_;
        if (token_out) *token_out = latest_page_token_;
        return true;
      }
      return false;
    }
    if (token_offsets_.empty()) return false;
    auto it = std::upper_bound(token_offsets_.begin(), token_offsets_.end(),
                               target_offset);
    if (it == token_offsets_.begin()) return false;
    --it;
    uint64_t poff = *it;
    auto tit = token_cache_.find(poff);
    if (tit == token_cache_.end()) return false;
    if (page_offset_out) *page_offset_out = poff;
    if (token_out) *token_out = tit->second;
    return true;
  }

  size_t thicky_size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return mode_ == ReadDirCacheMode::kLatestEntryOnly
               ? (has_latest_entry_ ? 1u : 0u)
               : thicky_cache_.size();
  }
  size_t sparse_size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return sparse_cache_.size();
  }
  size_t token_size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return token_cache_.size();
  }
  uint64_t total_ingested() const {
    std::lock_guard<std::mutex> lk(mu_);
    return total_ingested_;
  }

 private:
  ReadDirSessionLimiter *limiter_ = nullptr;
  ReadDirCacheMode mode_ = ReadDirCacheMode::kFull;
  const size_t thicky_cap_;
  const uint64_t sparse_stride_;

  mutable std::mutex mu_;
  uint64_t total_ingested_ = 0;
  std::deque<ReadDirCachedEntry> thicky_cache_;
  std::vector<ReadDirSparseAnchor> sparse_cache_;
  std::unordered_map<uint64_t, std::string> token_cache_;
  std::vector<uint64_t> token_offsets_;

  bool has_latest_entry_ = false;
  ReadDirCachedEntry latest_entry_;
  uint64_t latest_page_offset_ = 0;
  std::string latest_page_token_;
};

}  // namespace clouddrive
}  // namespace OssFileSystem

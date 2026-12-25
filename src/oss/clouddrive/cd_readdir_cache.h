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
  uint64_t page_start_offset = 0;
};

enum class ReadDirCacheMode : uint8_t {
  kFull = 0,
  kLatestEntryOnly = 1,
};

class ReadDirSessionLimiter {
 public:
  static constexpr size_t kHighWaterGlobalEntries = 800000;
  static constexpr size_t kLowWaterGlobalEntries = 700000;

  explicit ReadDirSessionLimiter(size_t max_full_sessions = 64,
                                 size_t high_water_entries = kHighWaterGlobalEntries,
                                 size_t low_water_entries = kLowWaterGlobalEntries)
      : max_full_sessions_(max_full_sessions),
        high_water_entries_(high_water_entries),
        low_water_entries_(std::min(low_water_entries, high_water_entries)) {}

  // P70 (G63-P2-02) + P71 (G71-P0-04): Lock-free CAS global entry hysteresis
  // budget (800k high / 700k low) preventing overflow, over-reservation, or
  // unsigned underflow wrap to SIZE_MAX under concurrent releases.
  bool try_reserve_entries(size_t n = 1) {
    if (n == 0) return true;
    size_t cur = global_entries_.load(std::memory_order_acquire);
    while (true) {
      if (pressure_active_.load(std::memory_order_acquire) &&
          cur >= low_water_entries_) {
        return false;
      }
      if (cur >= high_water_entries_ || n > high_water_entries_ - cur) {
        pressure_active_.store(true, std::memory_order_release);
        return false;
      }
      const size_t next = cur + n;
      if (global_entries_.compare_exchange_weak(
              cur, next, std::memory_order_acq_rel,
              std::memory_order_acquire)) {
        return true;
      }
    }
  }

  void release_entries(size_t n) {
    if (n == 0) return;
    size_t cur = global_entries_.load(std::memory_order_acquire);
    while (true) {
      const size_t next = (cur > n) ? (cur - n) : 0;
      if (global_entries_.compare_exchange_weak(
              cur, next, std::memory_order_acq_rel,
              std::memory_order_acquire)) {
        if (next <= low_water_entries_) {
          pressure_active_.store(false, std::memory_order_release);
        }
        return;
      }
    }
  }

  size_t global_entries() const {
    return global_entries_.load(std::memory_order_acquire);
  }
  bool global_pressure_active() const {
    return pressure_active_.load(std::memory_order_acquire);
  }

  static ReadDirSessionLimiter &global() {
    static ReadDirSessionLimiter inst(64);
    return inst;
  }

  ReadDirCacheMode acquire_session() {
    // P26 (P0-16): CAS directly against `full_sessions_` rather than total
    // `active_sessions_` so degraded kLatestEntryOnly sessions can NEVER
    // permanently starve future kFull readdir sessions!
    active_sessions_.fetch_add(1, std::memory_order_acq_rel);
    size_t cur_full = full_sessions_.load(std::memory_order_acquire);
    while (cur_full < max_full_sessions_) {
      if (full_sessions_.compare_exchange_weak(
              cur_full, cur_full + 1, std::memory_order_acq_rel,
              std::memory_order_acquire)) {
        return ReadDirCacheMode::kFull;
      }
    }
    degraded_total_.fetch_add(1, std::memory_order_relaxed);
    return ReadDirCacheMode::kLatestEntryOnly;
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
  const size_t high_water_entries_;
  const size_t low_water_entries_;
  std::atomic<size_t> active_sessions_{0};
  std::atomic<size_t> full_sessions_{0};
  std::atomic<uint64_t> degraded_total_{0};
  std::atomic<size_t> global_entries_{0};
  std::atomic<bool> pressure_active_{false};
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
    // P70 (G63-P2-02): Swap containers out under lock so heap deallocation
    // runs strictly lock-free outside `mu_` and releases global entry budget!
    std::deque<ReadDirCachedEntry> drop_thicky;
    std::vector<ReadDirSparseAnchor> drop_sparse;
    std::unordered_map<uint64_t, std::string> drop_tokens;
    size_t held_entries = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      held_entries = thicky_cache_.size() + sparse_cache_.size();
      drop_thicky.swap(thicky_cache_);
      drop_sparse.swap(sparse_cache_);
      drop_tokens.swap(token_cache_);
    }
    if (limiter_) {
      limiter_->release_entries(held_entries);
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
                    const std::string &current_page_token = "",
                    uint64_t page_start_offset = 0) {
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

    // Tier 1: Bounded rolling window of full entries (respecting global budget).
    // P71 (G71-P0-04): At local capacity or under global pressure, evict the
    // oldest cached entry in-place (zero net budget delta) so active directory
    // scans keep a live sliding window without stalling.
    if (thicky_cache_.size() >= thicky_cap_) {
      thicky_cache_.pop_front();
      thicky_cache_.push_back(entry);
    } else if (!limiter_ || limiter_->try_reserve_entries(1)) {
      thicky_cache_.push_back(entry);
    } else if (!thicky_cache_.empty()) {
      thicky_cache_.pop_front();
      thicky_cache_.push_back(entry);
    }

    // Tier 2: Strided sparse checkpoint every sparse_stride_ entries.
    if (entry.offset % sparse_stride_ == 0) {
      if (sparse_cache_.empty() || sparse_cache_.back().offset < entry.offset) {
        if (!limiter_ || limiter_->try_reserve_entries(1)) {
          sparse_cache_.push_back(ReadDirSparseAnchor{
              entry.offset, entry.name, current_page_token, page_start_offset});
        }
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

  // P21 (P1-12): Attribute-only invalidation clears cached stat metadata
  // (size/mtime/etag) while preserving entry names, offsets, sparse anchors,
  // and page continuation tokens so active readdir streams never break.
  size_t invalidate_attributes_only() {
    std::lock_guard<std::mutex> lk(mu_);
    size_t n = 0;
    for (auto &e : thicky_cache_) {
      e.size = 0;
      e.mtime_sec = 0;
      e.etag.clear();
      n++;
    }
    if (has_latest_entry_) {
      latest_entry_.size = 0;
      latest_entry_.mtime_sec = 0;
      latest_entry_.etag.clear();
      n++;
    }
    attr_invalidations_.fetch_add(1, std::memory_order_relaxed);
    return n;
  }

  uint64_t attr_invalidations() const {
    return attr_invalidations_.load(std::memory_order_relaxed);
  }

  // P21 (P1-12): Serializes page-boundary continuation cookies into a compact
  // persistent flatmap snapshot (`RDCOOK1\n<offset> <hex_token>\n...`) so
  // seekdir/readdir cursors survive daemon crash recovery.
  std::string serialize_cookies() const {
    static constexpr char kHex[] = "0123456789abcdef";
    auto hex_enc = [](const std::string &s) {
      std::string out;
      out.reserve(s.size() * 2);
      for (unsigned char c : s) {
        out.push_back(kHex[(c >> 4) & 0xF]);
        out.push_back(kHex[c & 0xF]);
      }
      return out;
    };
    std::lock_guard<std::mutex> lk(mu_);
    std::string out = "RDCOOK1\n";
    if (mode_ == ReadDirCacheMode::kLatestEntryOnly) {
      if (!latest_page_token_.empty()) {
        out += std::to_string(latest_page_offset_) + " " +
               hex_enc(latest_page_token_) + "\n";
      }
      return out;
    }
    for (uint64_t off : token_offsets_) {
      auto it = token_cache_.find(off);
      if (it != token_cache_.end() && !it->second.empty()) {
        out += std::to_string(off) + " " + hex_enc(it->second) + "\n";
      }
    }
    return out;
  }

  size_t restore_cookies(std::string_view snapshot) {
    if (snapshot.compare(0, 8, "RDCOOK1\n") != 0) return 0;
    auto nib = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return -1;
    };
    size_t restored = 0;
    size_t pos = 8;
    while (pos < snapshot.size()) {
      size_t nl = snapshot.find('\n', pos);
      std::string_view line = (nl == std::string_view::npos)
                                  ? snapshot.substr(pos)
                                  : snapshot.substr(pos, nl - pos);
      pos = (nl == std::string_view::npos) ? snapshot.size() : (nl + 1);
      size_t sp = line.find(' ');
      if (sp == std::string_view::npos || sp == 0 || sp + 1 >= line.size()) {
        continue;
      }
      uint64_t off = 0;
      bool valid_off = true;
      for (char c : line.substr(0, sp)) {
        if (c < '0' || c > '9') {
          valid_off = false;
          break;
        }
        off = off * 10 + static_cast<uint64_t>(c - '0');
      }
      std::string_view hex = line.substr(sp + 1);
      if (!valid_off || (hex.size() & 1u) != 0) continue;
      std::string tok;
      tok.reserve(hex.size() / 2);
      bool ok_hex = true;
      for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = nib(hex[i]);
        int lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) {
          ok_hex = false;
          break;
        }
        tok.push_back(static_cast<char>((hi << 4) | lo));
      }
      if (ok_hex && !tok.empty()) {
        record_page_token(off, tok);
        restored++;
      }
    }
    return restored;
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
  std::atomic<uint64_t> attr_invalidations_{0};
};

}  // namespace clouddrive
}  // namespace OssFileSystem

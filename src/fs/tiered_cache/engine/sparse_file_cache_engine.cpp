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

#include "sparse_file_cache_engine.h"

#include <sys/uio.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <sstream>

#include "common/logger.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace engine {

namespace {

clouddrive::SlidingCacheBypass::Config make_sparse_bypass_cfg(
    uint64_t slow_ms) {
  clouddrive::SlidingCacheBypass::Config c;
  c.slow_threshold_us = (slow_ms > 0 ? slow_ms : 250) * 1000ULL;
  c.min_samples = 8;
  c.cooldown_ms = 10000;
  return c;
}

uint64_t mix_key_hash(const TierCacheKey &k) {
  auto ph = k.path_hash128();
  uint64_t h = ph.first ^ (ph.second * 0x9E3779B97F4A7C15ULL) ^
               (k.block_index * 0xBF58476D1CE4E5B9ULL);
  return h ^ (h >> 33);
}

}  // namespace

SparseFileCacheEngine::SparseFileCacheEngine(
    std::shared_ptr<clouddrive::SparseReadCache> existing, bool verify_crc32c,
    size_t max_crc_entries, uint64_t bypass_slow_ms,
    AdmissionPolicyKind admission)
    : owns_cache_(false),
      cache_(std::move(existing)),
      verify_crc32c_(verify_crc32c),
      max_crc_entries_(std::max<size_t>(max_crc_entries, 1024)),
      bypass_(make_sparse_bypass_cfg(bypass_slow_ms)),
      admission_(create_admission_policy(admission)) {}

SparseFileCacheEngine::SparseFileCacheEngine(Options opts)
    : opts_(std::move(opts)),
      owns_cache_(true),
      verify_crc32c_(opts_.verify_crc32c),
      max_crc_entries_(std::max<size_t>(opts_.max_crc_entries, 1024)),
      bypass_(make_sparse_bypass_cfg(opts_.bypass_slow_ms)),
      admission_(create_admission_policy(opts_.admission_policy,
                                         opts_.admission_warmup_ratio)) {}

int SparseFileCacheEngine::init() {
  if (cache_) return 0;
  if (opts_.dir.empty()) return -EINVAL;
  auto sc = std::make_shared<clouddrive::SparseReadCache>(
      opts_.dir, opts_.max_bytes, opts_.block_size, opts_.min_free_bytes,
      opts_.fsync_writes, opts_.compress_mode, opts_.account_scope);
  int rc = sc->init();
  if (rc != 0) return rc;
  cache_ = std::move(sc);
  return 0;
}

std::string SparseFileCacheEngine::make_item_id(std::string_view scope,
                                                std::string_view path) {
  std::string out;
  out.reserve(scope.size() + path.size() + 1);
  out.append(scope);
  out.push_back('|');
  out.append(path);
  return out;
}

std::string SparseFileCacheEngine::make_crc_key(const std::string &file_key,
                                                uint64_t block_index) {
  return file_key + "#" + std::to_string(block_index);
}

void SparseFileCacheEngine::record_block_crc(const std::string &item_id,
                                             const std::string &file_key,
                                             uint64_t block_index, uint32_t crc,
                                             uint32_t block_len) {
  if (!verify_crc32c_) return;
  const std::string ck = make_crc_key(file_key, block_index);
  std::lock_guard<std::mutex> lk(crc_mu_);
  item_fkeys_[item_id].insert(file_key);
  auto it = crc_map_.find(ck);
  if (it != crc_map_.end()) {
    it->second.crc32c = crc;
    it->second.block_len = block_len;
    crc_lru_.splice(crc_lru_.begin(), crc_lru_, it->second.lru_it);
    return;
  }
  while (crc_map_.size() >= max_crc_entries_ && !crc_lru_.empty()) {
    crc_map_.erase(crc_lru_.back());
    crc_lru_.pop_back();
  }
  crc_lru_.push_front(ck);
  crc_map_.emplace(ck, CrcEntry{crc, block_len, crc_lru_.begin()});
}

bool SparseFileCacheEngine::lookup_block_crc(const std::string &file_key,
                                             uint64_t block_index,
                                             uint32_t *crc_out,
                                             uint32_t *len_out) {
  if (!verify_crc32c_) return false;
  const std::string ck = make_crc_key(file_key, block_index);
  std::lock_guard<std::mutex> lk(crc_mu_);
  auto it = crc_map_.find(ck);
  if (it == crc_map_.end()) return false;
  crc_lru_.splice(crc_lru_.begin(), crc_lru_, it->second.lru_it);
  if (crc_out) *crc_out = it->second.crc32c;
  if (len_out) *len_out = it->second.block_len;
  return true;
}

void SparseFileCacheEngine::erase_file_crcs(const std::string &file_key) {
  std::lock_guard<std::mutex> lk(crc_mu_);
  const std::string prefix = file_key + "#";
  for (auto it = crc_map_.begin(); it != crc_map_.end();) {
    if (it->first.compare(0, prefix.size(), prefix) == 0) {
      crc_lru_.erase(it->second.lru_it);
      it = crc_map_.erase(it);
    } else {
      ++it;
    }
  }
}

void SparseFileCacheEngine::erase_item_crcs(const std::string &item_id) {
  std::lock_guard<std::mutex> lk(crc_mu_);
  auto iit = item_fkeys_.find(item_id);
  if (iit == item_fkeys_.end()) return;
  for (const auto &fk : iit->second) {
    const std::string prefix = fk + "#";
    for (auto it = crc_map_.begin(); it != crc_map_.end();) {
      if (it->first.compare(0, prefix.size(), prefix) == 0) {
        crc_lru_.erase(it->second.lru_it);
        it = crc_map_.erase(it);
      } else {
        ++it;
      }
    }
  }
  item_fkeys_.erase(iit);
}

ssize_t SparseFileCacheEngine::read_block(const TierCacheKey &key,
                                          uint64_t off_in_blk, void *dst,
                                          size_t len, TierReadContext *ctx) {
  if (!cache_ || !dst) return -ENOENT;
  if (len == 0) return 0;
  if (ctx && ctx->bypass_local_ssd) return -ENOENT;

  if (admission_) admission_->record_access(mix_key_hash(key));

  const std::string fkey = key.file_key();
  if (bypass_.should_bypass(fkey)) {
    misses_.fetch_add(1, std::memory_order_relaxed);
    return -ENOENT;
  }

  const uint64_t bs = cache_->block_size();
  const uint64_t blk_start = key.block_index * bs;
  const uint64_t abs_off = blk_start + off_in_blk;
  if (abs_off >= key.file_size) {
    misses_.fetch_add(1, std::memory_order_relaxed);
    return -ENOENT;
  }
  const size_t want = static_cast<size_t>(
      std::min<uint64_t>(len, key.file_size - abs_off));

  auto t0 = std::chrono::steady_clock::now();

  uint32_t expected_crc = 0;
  uint32_t expected_blk_len = 0;
  const bool have_crc = verify_crc32c_ &&
                        lookup_block_crc(fkey, key.block_index, &expected_crc,
                                         &expected_blk_len) &&
                        expected_blk_len > 0 &&
                        off_in_blk + want <= expected_blk_len;

  if (have_crc) {
    std::string full_blk(expected_blk_len, '\0');
    struct iovec iov {
      full_blk.data(), full_blk.size()
    };
    ssize_t rn =
        cache_->read_to_iov(fkey, key.file_size, blk_start, &iov, 1, true);
    const uint64_t elapsed_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - t0)
            .count());
    if (rn == static_cast<ssize_t>(expected_blk_len)) {
      const uint32_t actual_crc =
          tiered_crc32c(full_blk.data(), full_blk.size());
      if (actual_crc != expected_crc) {
        crc_errors_.fetch_add(1, std::memory_order_relaxed);
        LOG_WARN(
            "SparseFileCacheEngine CRC32C mismatch on ` blk=` (exp=` got=`), "
            "evicting corrupted SSD entry",
            key.path, key.block_index, expected_crc, actual_crc);
        cache_->invalidate_key(fkey);
        erase_file_crcs(fkey);
        bypass_.record(false, elapsed_us);
        misses_.fetch_add(1, std::memory_order_relaxed);
        return -ENOENT;
      }
      std::memcpy(dst, full_blk.data() + off_in_blk, want);
      bypass_.record(true, elapsed_us);
      hits_.fetch_add(1, std::memory_order_relaxed);
      bytes_read_.fetch_add(want, std::memory_order_relaxed);
      if (ctx) {
        ctx->hit_tier = CacheTierKind::kLocalSsdFile;
        ctx->resolved_version = key.version;
      }
      return static_cast<ssize_t>(want);
    }
    misses_.fetch_add(1, std::memory_order_relaxed);
    return -ENOENT;
  }

  struct iovec iov {
    dst, want
  };
  ssize_t n = cache_->read_to_iov(fkey, key.file_size, abs_off, &iov, 1, true);
  const uint64_t elapsed_us = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - t0)
          .count());
  if (n >= 0) {
    bypass_.record(true, elapsed_us);
    hits_.fetch_add(1, std::memory_order_relaxed);
    bytes_read_.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
    if (ctx) {
      ctx->hit_tier = CacheTierKind::kLocalSsdFile;
      ctx->resolved_version = key.version;
    }
    return n;
  }
  misses_.fetch_add(1, std::memory_order_relaxed);
  return -ENOENT;
}

int SparseFileCacheEngine::put_block(const TierCacheKey &key, const void *data,
                                     size_t len, const TierReadContext *ctx) {
  if (!cache_ || !data || len == 0) return 0;
  if (ctx && ctx->sse_c_no_disk_persist) return 0;

  if (admission_) {
    const uint64_t used = cache_->total_present_bytes();
    const double fill =
        cache_->max_bytes() > 0
            ? static_cast<double>(used) /
                  static_cast<double>(cache_->max_bytes())
            : 0.0;
    if (!admission_->should_admit(mix_key_hash(key), fill)) {
      return 0;
    }
  }

  const std::string fkey = key.file_key();
  if (bypass_.should_bypass(fkey)) return 0;

  const uint64_t bs = cache_->block_size();
  const uint64_t aligned_off = key.block_index * bs;
  const std::string item_id = make_item_id(key.scope, key.path);

  auto t0 = std::chrono::steady_clock::now();
  int rc = cache_->write_aligned_blocks(fkey, item_id, key.file_size,
                                        aligned_off, data, len);
  const uint64_t elapsed_us = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - t0)
          .count());
  if (rc == 0) {
    bypass_.record(true, elapsed_us);
    record_block_crc(item_id, fkey, key.block_index, tiered_crc32c(data, len),
                     static_cast<uint32_t>(len));
    puts_.fetch_add(1, std::memory_order_relaxed);
    bytes_written_.fetch_add(len, std::memory_order_relaxed);
  } else {
    bypass_.record(false, elapsed_us);
    errors_.fetch_add(1, std::memory_order_relaxed);
  }
  return rc;
}

bool SparseFileCacheEngine::contains_block(const TierCacheKey &key) const {
  if (!cache_) return false;
  const uint64_t bs = cache_->block_size();
  const uint64_t off = key.block_index * bs;
  const uint64_t want = key.expected_block_len();
  if (want == 0) return false;
  return cache_->has_range(key.file_key(), key.file_size, off, want);
}

void SparseFileCacheEngine::invalidate_file(std::string_view scope,
                                            std::string_view path,
                                            std::string_view version) {
  if (!cache_) return;
  if (!version.empty()) {
    const std::string fkey = TierCacheKey::make_file_key(scope, path, version);
    cache_->invalidate_key(fkey);
    erase_file_crcs(fkey);
  } else {
    const std::string item_id = make_item_id(scope, path);
    cache_->invalidate_item(item_id);
    erase_item_crcs(item_id);
  }
}

void SparseFileCacheEngine::clear() {
  if (cache_) cache_->clear();
  std::lock_guard<std::mutex> lk(crc_mu_);
  crc_map_.clear();
  crc_lru_.clear();
  item_fkeys_.clear();
  if (admission_) admission_->reset();
}

ssize_t SparseFileCacheEngine::open_cached_range_fd(const TierCacheKey &key,
                                                    uint64_t offset,
                                                    size_t count, int *fd_out,
                                                    off_t *fd_off_out) {
  if (!cache_) return -ENOENT;
  return cache_->open_cached_range_fd(key.file_key(), key.file_size, offset,
                                      count, fd_out, fd_off_out);
}

int SparseFileCacheEngine::open_fully_cached_fd(const TierCacheKey &key,
                                                int *fd_out) {
  if (!cache_) return -ENOENT;
  return cache_->open_fully_cached_fd(key.file_key(), key.file_size, fd_out);
}

bool SparseFileCacheEngine::get_fully_cached_file_path(const TierCacheKey &key,
                                                       std::string *path_out) {
  if (!cache_ || !path_out) return false;
  return cache_->get_fully_cached_file_path(key.file_key(), key.file_size,
                                            path_out, true);
}

bool SparseFileCacheEngine::lookup_cached_block_crc(const TierCacheKey &key,
                                                    uint32_t *crc_out,
                                                    uint32_t *len_out) {
  return lookup_block_crc(key.file_key(), key.block_index, crc_out, len_out);
}

CacheEngineStats SparseFileCacheEngine::engine_stats() const {
  CacheEngineStats st;
  if (cache_) {
    st.capacity_bytes = cache_->max_bytes();
    st.used_bytes = cache_->total_present_bytes();
    st.item_count = cache_->entry_count();
  }
  st.hits = hits_.load(std::memory_order_relaxed);
  st.misses = misses_.load(std::memory_order_relaxed);
  st.puts = puts_.load(std::memory_order_relaxed);
  st.errors = errors_.load(std::memory_order_relaxed);
  st.crc_errors = crc_errors_.load(std::memory_order_relaxed);
  st.admission_rejected = admission_ ? admission_->rejected() : 0;
  st.bytes_read = bytes_read_.load(std::memory_order_relaxed);
  st.bytes_written = bytes_written_.load(std::memory_order_relaxed);
  return st;
}

std::string SparseFileCacheEngine::stats_json() const {
  const auto st = engine_stats();
  std::ostringstream os;
  os << "{\"engine\":\"sparse_file\""
     << ",\"io_engine\":\"posix\""
     << ",\"admission\":\""
     << admission_policy_kind_name(opts_.admission_policy) << "\""
     << ",\"capacity_bytes\":" << st.capacity_bytes
     << ",\"used_bytes\":" << st.used_bytes
     << ",\"items\":" << st.item_count
     << ",\"hits\":" << st.hits
     << ",\"misses\":" << st.misses
     << ",\"puts\":" << st.puts
     << ",\"crc_errors\":" << st.crc_errors
     << ",\"admission_rejected\":" << st.admission_rejected << "}";
  return os.str();
}

void SparseFileCacheEngine::append_prometheus_metrics(
    std::string &out, const std::string &prefix) const {
  const auto st = engine_stats();
  std::ostringstream os;
  os << prefix << "_ssd_engine_capacity_bytes{engine=\"sparse_file\"} "
     << st.capacity_bytes << "\n"
     << prefix << "_ssd_engine_used_bytes{engine=\"sparse_file\"} "
     << st.used_bytes << "\n"
     << prefix << "_ssd_engine_items{engine=\"sparse_file\"} " << st.item_count
     << "\n"
     << prefix
     << "_ssd_engine_admission_rejected_total{engine=\"sparse_file\"} "
     << st.admission_rejected << "\n";
  out.append(os.str());
}

}  // namespace engine
}  // namespace tiered_cache
}  // namespace OssFileSystem

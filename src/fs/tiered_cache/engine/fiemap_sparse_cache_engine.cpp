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

#include "fiemap_sparse_cache_engine.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fiemap.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <sstream>

#include "common/logger.h"

#ifndef SEEK_DATA
#define SEEK_DATA 3
#endif
#ifndef SEEK_HOLE
#define SEEK_HOLE 4
#endif

namespace OssFileSystem {
namespace tiered_cache {
namespace engine {

namespace {

uint64_t steady_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

std::string hex128(std::pair<uint64_t, uint64_t> h) {
  char buf[33];
  std::snprintf(buf, sizeof(buf), "%016llx%016llx",
                static_cast<unsigned long long>(h.first),
                static_cast<unsigned long long>(h.second));
  return std::string(buf, 32);
}

int ensure_dir_recursive_fiemap(const std::string &path) {
  if (path.empty()) return -EINVAL;
  std::string cur;
  size_t pos = 0;
  if (path[0] == '/') {
    cur = "/";
    pos = 1;
  }
  while (pos <= path.size()) {
    size_t slash = path.find('/', pos);
    std::string part = (slash == std::string::npos)
                           ? path.substr(pos)
                           : path.substr(pos, slash - pos);
    if (!part.empty()) {
      if (!cur.empty() && cur.back() != '/') cur.push_back('/');
      cur.append(part);
      if (::mkdir(cur.c_str(), 0700) != 0 && errno != EEXIST) {
        return -errno;
      }
    }
    if (slash == std::string::npos) break;
    pos = slash + 1;
  }
  return 0;
}

ssize_t pread_all_fd(int fd, void *dst, size_t len, uint64_t off) {
  size_t done = 0;
  while (done < len) {
    ssize_t n = ::pread(fd, static_cast<char *>(dst) + done, len - done,
                        static_cast<off_t>(off + done));
    if (n < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    if (n == 0) break;
    done += static_cast<size_t>(n);
  }
  return static_cast<ssize_t>(done);
}

ssize_t pwrite_all_fd(int fd, const void *src, size_t len, uint64_t off) {
  size_t done = 0;
  while (done < len) {
    ssize_t n = ::pwrite(fd, static_cast<const char *>(src) + done, len - done,
                         static_cast<off_t>(off + done));
    if (n < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    done += static_cast<size_t>(n);
  }
  return static_cast<ssize_t>(done);
}

}  // namespace

// ==================== RangeSet ====================

void FiemapSparseCacheEngine::RangeSet::add(uint64_t start, uint64_t end) {
  if (end <= start) return;
  auto it = intervals.lower_bound(start);
  if (it != intervals.begin()) {
    auto prev = std::prev(it);
    if (prev->second >= start) {
      start = prev->first;
      end = std::max(end, prev->second);
      intervals.erase(prev);
    }
  }
  while (it != intervals.end() && it->first <= end) {
    end = std::max(end, it->second);
    it = intervals.erase(it);
  }
  intervals[start] = end;
}

void FiemapSparseCacheEngine::RangeSet::remove(uint64_t start, uint64_t end) {
  if (end <= start) return;
  auto it = intervals.lower_bound(start);
  if (it != intervals.begin()) {
    auto prev = std::prev(it);
    if (prev->second > start) {
      uint64_t orig_end = prev->second;
      prev->second = start;
      if (orig_end > end) {
        intervals[end] = orig_end;
        return;
      }
    }
  }
  while (it != intervals.end() && it->first < end) {
    if (it->second <= end) {
      it = intervals.erase(it);
    } else {
      uint64_t rem_end = it->second;
      intervals.erase(it);
      intervals[end] = rem_end;
      break;
    }
  }
}

bool FiemapSparseCacheEngine::RangeSet::covers(uint64_t start,
                                               uint64_t end) const {
  if (end <= start) return true;
  auto it = intervals.upper_bound(start);
  if (it == intervals.begin()) return false;
  --it;
  return it->first <= start && it->second >= end;
}

clouddrive::SlidingCacheBypass::Config make_fiemap_bypass_cfg(
    uint64_t slow_ms) {
  clouddrive::SlidingCacheBypass::Config c;
  c.slow_threshold_us = (slow_ms > 0 ? slow_ms : 250) * 1000ULL;
  c.min_samples = 8;
  c.cooldown_ms = 10000;
  return c;
}

// ==================== FiemapSparseCacheEngine ====================

FiemapSparseCacheEngine::FiemapSparseCacheEngine(Options opts)
    : opts_(std::move(opts)),
      bypass_(make_fiemap_bypass_cfg(opts_.bypass_slow_ms)),
      admission_(create_admission_policy(opts_.admission_policy,
                                         opts_.admission_warmup_ratio)) {
  block_size_ = std::clamp<uint64_t>(opts_.block_size, 4096ULL,
                                     16ULL * 1024 * 1024);
  if (opts_.max_open_fds < 8) opts_.max_open_fds = 8;
}

FiemapSparseCacheEngine::~FiemapSparseCacheEngine() { shutdown(); }

std::string FiemapSparseCacheEngine::make_scope_path_prefix(
    std::string_view scope, std::string_view path) {
  return hex128(TierCacheKey::hash_scope_path(scope, path));
}

std::string FiemapSparseCacheEngine::make_file_id(const TierCacheKey &key) {
  std::string p = hex128(key.path_hash128());
  if (!key.version.empty()) {
    p.push_back('_');
    p.append(hex128(key.version_hash128()));
  }
  return p;
}

std::string FiemapSparseCacheEngine::file_path_for_id(
    const std::string &file_id) const {
  return opts_.dir + "/" + file_id + ".fblob";
}

bool FiemapSparseCacheEngine::probe_fiemap_support() {
  const std::string probe_path =
      opts_.dir + "/.fiemap_probe_" + std::to_string(::getpid());
  int fd = ::open(probe_path.c_str(),
                  O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) return false;
  char page[4096];
  std::memset(page, 0x5A, sizeof(page));
  bool supported = false;
  if (pwrite_all_fd(fd, page, sizeof(page), 0) ==
      static_cast<ssize_t>(sizeof(page))) {
    (void)::fdatasync(fd);
    std::vector<uint8_t> raw(sizeof(struct fiemap) +
                             4 * sizeof(struct fiemap_extent));
    auto *fm = reinterpret_cast<struct fiemap *>(raw.data());
    fm->fm_start = 0;
    fm->fm_length = sizeof(page);
    fm->fm_flags = FIEMAP_FLAG_SYNC;
    fm->fm_extent_count = 4;
    if (::ioctl(fd, FS_IOC_FIEMAP, fm) == 0 && fm->fm_mapped_extents >= 1) {
      const auto &fe = fm->fm_extents[0];
      if ((fe.fe_flags & (FIEMAP_EXTENT_UNWRITTEN | FIEMAP_EXTENT_UNKNOWN)) ==
              0 &&
          fe.fe_logical == 0 && fe.fe_length >= sizeof(page)) {
        supported = true;
      }
    }
  }
  ::close(fd);
  ::unlink(probe_path.c_str());
  return supported;
}

void FiemapSparseCacheEngine::scan_existing_blobs() {
  DIR *d = ::opendir(opts_.dir.c_str());
  if (!d) return;
  const std::string suffix = ".fblob";
  struct dirent *de = nullptr;
  while ((de = ::readdir(d)) != nullptr) {
    std::string name(de->d_name);
    if (name.size() <= suffix.size() ||
        name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) {
      continue;
    }
    const std::string fid = name.substr(0, name.size() - suffix.size());
    const std::string full = opts_.dir + "/" + name;
    struct stat st {};
    if (::stat(full.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) continue;

    auto ent = std::make_unique<FileEntry>();
    ent->file_id = fid;
    size_t us = fid.find('_');
    ent->scope_path_prefix = (us == std::string::npos) ? fid : fid.substr(0, us);
    ent->abs_path = full;
    ent->logical_size = static_cast<uint64_t>(st.st_size);
    ent->alloc_bytes = static_cast<uint64_t>(st.st_blocks) * 512ULL;
    lru_.push_front(fid);
    ent->lru_it = lru_.begin();
    total_alloc_bytes_ += ent->alloc_bytes;
    entries_.emplace(fid, std::move(ent));
  }
  ::closedir(d);
}

int FiemapSparseCacheEngine::init() {
  if (initialized_.load(std::memory_order_acquire)) return 0;
  if (opts_.dir.empty()) return -EINVAL;
  int rc = ensure_dir_recursive_fiemap(opts_.dir);
  if (rc != 0) return rc;

  const bool native_fiemap = probe_fiemap_support();
  fiemap_supported_.store(native_fiemap, std::memory_order_relaxed);
  {
    std::lock_guard<std::mutex> lk(mu_);
    scan_existing_blobs();
  }
  initialized_.store(true, std::memory_order_release);
  LOG_INFO(
      "FiemapSparseCacheEngine initialized at ` (native_fiemap=`, recovered_blobs=`, alloc_bytes=`)",
      opts_.dir, native_fiemap ? "true" : "false", entries_.size(),
      total_alloc_bytes_);
  return 0;
}

void FiemapSparseCacheEngine::shutdown() {
  if (!initialized_.exchange(false, std::memory_order_acq_rel)) return;
  std::lock_guard<std::mutex> lk(mu_);
  for (auto &kv : entries_) {
    if (kv.second->fd >= 0) {
      ::close(kv.second->fd);
      kv.second->fd = -1;
    }
  }
  open_fd_count_ = 0;
}

bool FiemapSparseCacheEngine::is_range_allocated_fiemap(int fd, uint64_t off,
                                                        size_t len) const {
  if (len == 0) return true;
  uint64_t cursor = off;
  const uint64_t end = off + len;

  // Multi-batch FS_IOC_FIEMAP loop (fixes DADI's single-call kFieExtentSize cap).
  static constexpr uint32_t kBatchExtents = 128;
  std::vector<uint8_t> raw(sizeof(struct fiemap) +
                           kBatchExtents * sizeof(struct fiemap_extent));

  while (cursor < end) {
    std::memset(raw.data(), 0, raw.size());
    auto *fm = reinterpret_cast<struct fiemap *>(raw.data());
    fm->fm_start = cursor;
    fm->fm_length = end - cursor;
    fm->fm_flags = FIEMAP_FLAG_SYNC;
    fm->fm_extent_count = kBatchExtents;
    fiemap_ioctls_.fetch_add(1, std::memory_order_relaxed);
    if (::ioctl(fd, FS_IOC_FIEMAP, fm) != 0) {
      return false;
    }
    if (fm->fm_mapped_extents == 0) return false;

    bool advanced = false;
    for (uint32_t i = 0; i < fm->fm_mapped_extents && cursor < end; ++i) {
      const auto &fe = fm->fm_extents[i];
      if (fe.fe_flags & (FIEMAP_EXTENT_UNWRITTEN | FIEMAP_EXTENT_UNKNOWN)) {
        continue;
      }
      if (fe.fe_logical > cursor) {
        // Hole detected between [cursor, fe.fe_logical)!
        return false;
      }
      const uint64_t ext_end = fe.fe_logical + fe.fe_length;
      if (ext_end > cursor) {
        cursor = ext_end;
        advanced = true;
      }
    }
    if (!advanced) return false;
  }
  return cursor >= end;
}

void FiemapSparseCacheEngine::rebuild_ranges_seek_data(FileEntry &ent) const {
  ent.filled_ranges.clear();
  ent.ranges_rebuilt = true;
  if (ent.fd < 0) return;
  struct stat st {};
  if (::fstat(ent.fd, &st) != 0 || st.st_size <= 0) return;
  const off_t fsz = st.st_size;
  off_t cur = 0;
  while (cur < fsz) {
    off_t data_off = ::lseek(ent.fd, cur, SEEK_DATA);
    if (data_off < 0) {
      if (errno == ENXIO) break;
      // Fallback: if SEEK_DATA unsupported, conservatively assume unpopulated.
      break;
    }
    off_t hole_off = ::lseek(ent.fd, data_off, SEEK_HOLE);
    if (hole_off < 0 || hole_off <= data_off) {
      ent.filled_ranges.add(static_cast<uint64_t>(data_off),
                            static_cast<uint64_t>(fsz));
      break;
    }
    ent.filled_ranges.add(static_cast<uint64_t>(data_off),
                          static_cast<uint64_t>(hole_off));
    cur = hole_off;
  }
}

bool FiemapSparseCacheEngine::is_range_allocated(FileEntry &ent, uint64_t off,
                                                 size_t len) const {
  if (ent.fd < 0 || len == 0) return false;
  if (fiemap_supported_.load(std::memory_order_relaxed)) {
    return is_range_allocated_fiemap(ent.fd, off, len);
  }
  if (!ent.ranges_rebuilt) {
    rebuild_ranges_seek_data(ent);
  }
  return ent.filled_ranges.covers(off, off + len);
}

void FiemapSparseCacheEngine::close_lru_fds_locked() {
  if (open_fd_count_ < opts_.max_open_fds) return;
  for (auto rit = lru_.rbegin();
       rit != lru_.rend() && open_fd_count_ >= opts_.max_open_fds; ++rit) {
    auto it = entries_.find(*rit);
    if (it != entries_.end() && it->second->fd >= 0) {
      ::close(it->second->fd);
      it->second->fd = -1;
      if (open_fd_count_ > 0) --open_fd_count_;
    }
  }
}

void FiemapSparseCacheEngine::refresh_entry_alloc_locked(FileEntry &ent) {
  if (ent.fd < 0) return;
  struct stat st {};
  if (::fstat(ent.fd, &st) != 0) return;
  const uint64_t new_alloc = static_cast<uint64_t>(st.st_blocks) * 512ULL;
  if (total_alloc_bytes_ >= ent.alloc_bytes) {
    total_alloc_bytes_ -= ent.alloc_bytes;
  } else {
    total_alloc_bytes_ = 0;
  }
  ent.alloc_bytes = new_alloc;
  ent.logical_size = static_cast<uint64_t>(st.st_size);
  total_alloc_bytes_ += new_alloc;
}

void FiemapSparseCacheEngine::evict_to_budget_locked(
    uint64_t reserve_bytes, const std::string &keep_id) {
  if (opts_.max_bytes == 0) return;
  while (total_alloc_bytes_ + reserve_bytes > opts_.max_bytes && !lru_.empty()) {
    std::string victim;
    for (auto rit = lru_.rbegin(); rit != lru_.rend(); ++rit) {
      if (*rit != keep_id) {
        victim = *rit;
        break;
      }
    }
    if (victim.empty()) break;
    auto it = entries_.find(victim);
    if (it == entries_.end()) {
      lru_.remove(victim);
      continue;
    }
    if (it->second->fd >= 0) {
      ::close(it->second->fd);
      it->second->fd = -1;
      if (open_fd_count_ > 0) --open_fd_count_;
    }
    ::unlink(it->second->abs_path.c_str());
    if (total_alloc_bytes_ >= it->second->alloc_bytes) {
      total_alloc_bytes_ -= it->second->alloc_bytes;
    } else {
      total_alloc_bytes_ = 0;
    }
    lru_.erase(it->second->lru_it);
    entries_.erase(it);
    evictions_.fetch_add(1, std::memory_order_relaxed);
  }
}

FiemapSparseCacheEngine::FileEntry *
FiemapSparseCacheEngine::get_or_open_entry_locked(const TierCacheKey &key,
                                                  bool create) {
  const std::string fid = make_file_id(key);
  auto it = entries_.find(fid);
  if (it != entries_.end()) {
    FileEntry *ent = it->second.get();
    lru_.splice(lru_.begin(), lru_, ent->lru_it);
    if (ent->fd < 0) {
      close_lru_fds_locked();
      int fd = ::open(ent->abs_path.c_str(), O_RDWR | O_CLOEXEC);
      if (fd < 0) {
        if (!create) return nullptr;
        fd = ::open(ent->abs_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (fd < 0) return nullptr;
      }
      ent->fd = fd;
      ++open_fd_count_;
    }
    return ent;
  }

  const std::string fpath = file_path_for_id(fid);
  close_lru_fds_locked();
  int flags = create ? (O_RDWR | O_CREAT | O_CLOEXEC) : (O_RDWR | O_CLOEXEC);
  int fd = ::open(fpath.c_str(), flags, 0600);
  if (fd < 0) return nullptr;

  auto ent = std::make_unique<FileEntry>();
  ent->file_id = fid;
  ent->scope_path_prefix = make_scope_path_prefix(key.scope, key.path);
  ent->abs_path = fpath;
  ent->fd = fd;
  ++open_fd_count_;
  struct stat st {};
  if (::fstat(fd, &st) == 0) {
    ent->logical_size = static_cast<uint64_t>(st.st_size);
    ent->alloc_bytes = static_cast<uint64_t>(st.st_blocks) * 512ULL;
    total_alloc_bytes_ += ent->alloc_bytes;
  }
  if (create && key.file_size > ent->logical_size) {
    if (::ftruncate(fd, static_cast<off_t>(key.file_size)) == 0) {
      ent->logical_size = key.file_size;
    }
  }
  lru_.push_front(fid);
  ent->lru_it = lru_.begin();
  FileEntry *ptr = ent.get();
  entries_.emplace(fid, std::move(ent));
  return ptr;
}

ssize_t FiemapSparseCacheEngine::read_block(const TierCacheKey &key,
                                            uint64_t off_in_blk, void *dst,
                                            size_t len, TierReadContext *ctx) {
  if (!is_healthy() || !dst) return -ENOENT;
  if (ctx && ctx->bypass_local_ssd) return -ENOENT;
  if (len == 0) return 0;
  if (bypass_.should_bypass(key.path)) return -ENOENT;

  const uint64_t blk_sz = key.block_size > 0 ? key.block_size : block_size_;
  const uint64_t expected_blk_len = key.expected_block_len();
  if (expected_blk_len == 0 || off_in_blk >= expected_blk_len) return -ENOENT;
  const size_t want = std::min<size_t>(
      len, static_cast<size_t>(expected_blk_len - off_in_blk));
  const uint64_t blk_off = key.block_index * blk_sz;
  const uint64_t abs_off = blk_off + off_in_blk;

  if (admission_) {
    const auto ph = key.path_hash128();
    admission_->record_access(ph.first ^ (ph.second * 0x9E3779B97F4A7C15ULL) ^
                              key.block_index);
  }

  const uint64_t t0 = steady_now_us();
  std::lock_guard<std::mutex> lk(mu_);
  FileEntry *ent = get_or_open_entry_locked(key, /*create=*/false);
  if (!ent || !is_range_allocated(*ent, blk_off,
                                  static_cast<size_t>(expected_blk_len))) {
    misses_.fetch_add(1, std::memory_order_relaxed);
    return -ENOENT;
  }

  if (opts_.verify_crc32c) {
    const std::string ckey =
        ent->file_id + "#" + std::to_string(key.block_index);
    auto cit = crc_map_.find(ckey);
    if (cit != crc_map_.end()) {
      std::string full(static_cast<size_t>(expected_blk_len), '\0');
      ssize_t rn = pread_all_fd(ent->fd, full.data(), full.size(), blk_off);
      if (rn < static_cast<ssize_t>(expected_blk_len)) {
        errors_.fetch_add(1, std::memory_order_relaxed);
        return -EIO;
      }
      if (tiered_crc32c(full.data(), full.size()) != cit->second.first) {
        crc_errors_.fetch_add(1, std::memory_order_relaxed);
        crc_map_.erase(cit);
#ifdef FALLOC_FL_PUNCH_HOLE
        (void)::fallocate(ent->fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                          static_cast<off_t>(blk_off),
                          static_cast<off_t>(expected_blk_len));
#endif
        ent->filled_ranges.remove(blk_off, blk_off + expected_blk_len);
        misses_.fetch_add(1, std::memory_order_relaxed);
        return -ENOENT;
      }
      std::memcpy(dst, full.data() + off_in_blk, want);
    } else {
      ssize_t rn = pread_all_fd(ent->fd, dst, want, abs_off);
      if (rn < static_cast<ssize_t>(want)) {
        errors_.fetch_add(1, std::memory_order_relaxed);
        return -EIO;
      }
    }
  } else {
    ssize_t rn = pread_all_fd(ent->fd, dst, want, abs_off);
    if (rn < static_cast<ssize_t>(want)) {
      errors_.fetch_add(1, std::memory_order_relaxed);
      return -EIO;
    }
  }

  bypass_.record(true, steady_now_us() - t0);
  hits_.fetch_add(1, std::memory_order_relaxed);
  bytes_read_.fetch_add(want, std::memory_order_relaxed);
  if (ctx) {
    ctx->hit_tier = CacheTierKind::kLocalSsdFile;
    if (!key.version.empty()) ctx->resolved_version = key.version;
  }
  return static_cast<ssize_t>(want);
}

int FiemapSparseCacheEngine::put_block(const TierCacheKey &key,
                                       const void *data, size_t len,
                                       const TierReadContext *ctx) {
  if (!is_healthy() || !data || len == 0) return -EINVAL;
  if (ctx && ctx->sse_c_no_disk_persist) return 0;
  if (bypass_.should_bypass(key.path)) return 0;

  const uint64_t blk_sz = key.block_size > 0 ? key.block_size : block_size_;
  const uint64_t blk_off = key.block_index * blk_sz;

  std::lock_guard<std::mutex> lk(mu_);
  if (admission_ && opts_.max_bytes > 0) {
    const auto ph = key.path_hash128();
    const double fill = static_cast<double>(total_alloc_bytes_) /
                        static_cast<double>(opts_.max_bytes);
    if (!admission_->should_admit(
            ph.first ^ (ph.second * 0x9E3779B97F4A7C15ULL) ^ key.block_index,
            fill)) {
      return 0;
    }
  }

  const std::string fid = make_file_id(key);
  evict_to_budget_locked(len, fid);

  FileEntry *ent = get_or_open_entry_locked(key, /*create=*/true);
  if (!ent) {
    errors_.fetch_add(1, std::memory_order_relaxed);
    return -EIO;
  }

  ssize_t wn = pwrite_all_fd(ent->fd, data, len, blk_off);
  if (wn != static_cast<ssize_t>(len)) {
    errors_.fetch_add(1, std::memory_order_relaxed);
    return wn < 0 ? static_cast<int>(wn) : -EIO;
  }
  if (opts_.fsync_writes) {
    (void)::fdatasync(ent->fd);
  }
  if (!fiemap_supported_.load(std::memory_order_relaxed)) {
    if (!ent->ranges_rebuilt) rebuild_ranges_seek_data(*ent);
    ent->filled_ranges.add(blk_off, blk_off + len);
  }
  if (opts_.verify_crc32c) {
    const std::string ckey =
        ent->file_id + "#" + std::to_string(key.block_index);
    crc_map_[ckey] = {tiered_crc32c(data, len), static_cast<uint32_t>(len)};
  }
  refresh_entry_alloc_locked(*ent);
  puts_.fetch_add(1, std::memory_order_relaxed);
  bytes_written_.fetch_add(len, std::memory_order_relaxed);
  return 0;
}

bool FiemapSparseCacheEngine::contains_block(const TierCacheKey &key) const {
  if (!is_healthy()) return false;
  const uint64_t blk_sz = key.block_size > 0 ? key.block_size : block_size_;
  const uint64_t expected_len = key.expected_block_len();
  if (expected_len == 0) return false;

  std::lock_guard<std::mutex> lk(mu_);
  const std::string fid = make_file_id(key);
  auto it = entries_.find(fid);
  if (it == entries_.end()) return false;
  FileEntry &ent = *it->second;
  bool temp_open = false;
  int fd = ent.fd;
  if (fd < 0) {
    fd = ::open(ent.abs_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    temp_open = true;
  }
  bool ok = false;
  if (fiemap_supported_.load(std::memory_order_relaxed)) {
    ok = is_range_allocated_fiemap(fd, key.block_index * blk_sz,
                                   static_cast<size_t>(expected_len));
  } else {
    int saved_fd = ent.fd;
    ent.fd = fd;
    if (!ent.ranges_rebuilt) rebuild_ranges_seek_data(ent);
    ok = ent.filled_ranges.covers(key.block_index * blk_sz,
                                  key.block_index * blk_sz + expected_len);
    ent.fd = saved_fd;
  }
  if (temp_open) ::close(fd);
  return ok;
}

int FiemapSparseCacheEngine::punch_block_hole(const TierCacheKey &key) {
  if (!is_healthy()) return -EINVAL;
  const uint64_t blk_sz = key.block_size > 0 ? key.block_size : block_size_;
  const uint64_t expected_len = key.expected_block_len();
  if (expected_len == 0) return -EINVAL;
  const uint64_t blk_off = key.block_index * blk_sz;

  std::lock_guard<std::mutex> lk(mu_);
  FileEntry *ent = get_or_open_entry_locked(key, /*create=*/false);
  if (!ent) return -ENOENT;
#ifdef FALLOC_FL_PUNCH_HOLE
  int rc = ::fallocate(ent->fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                       static_cast<off_t>(blk_off),
                       static_cast<off_t>(expected_len));
  if (rc != 0) return -errno;
#else
  return -EOPNOTSUPP;
#endif
  ent->filled_ranges.remove(blk_off, blk_off + expected_len);
  refresh_entry_alloc_locked(*ent);
  hole_punches_.fetch_add(1, std::memory_order_relaxed);
  discards_.fetch_add(1, std::memory_order_relaxed);
  return 0;
}

void FiemapSparseCacheEngine::invalidate_file(std::string_view scope,
                                              std::string_view path,
                                              std::string_view version) {
  if (!is_healthy()) return;
  const std::string pfx = make_scope_path_prefix(scope, path);
  std::string exact_fid;
  if (!version.empty()) {
    exact_fid = pfx + "_" + hex128(TierCacheKey::hash_version(version));
  }

  std::lock_guard<std::mutex> lk(mu_);
  std::vector<std::string> to_remove;
  for (const auto &kv : entries_) {
    if (!exact_fid.empty()) {
      if (kv.first == exact_fid) to_remove.push_back(kv.first);
    } else if (kv.second->scope_path_prefix == pfx) {
      to_remove.push_back(kv.first);
    }
  }
  for (const auto &fid : to_remove) {
    auto it = entries_.find(fid);
    if (it == entries_.end()) continue;
    if (it->second->fd >= 0) {
      ::close(it->second->fd);
      it->second->fd = -1;
      if (open_fd_count_ > 0) --open_fd_count_;
    }
    ::unlink(it->second->abs_path.c_str());
    if (total_alloc_bytes_ >= it->second->alloc_bytes) {
      total_alloc_bytes_ -= it->second->alloc_bytes;
    } else {
      total_alloc_bytes_ = 0;
    }
    lru_.erase(it->second->lru_it);
    entries_.erase(it);
  }
  if (opts_.verify_crc32c) {
    for (auto it = crc_map_.begin(); it != crc_map_.end();) {
      if (it->first.rfind(pfx, 0) == 0) {
        it = crc_map_.erase(it);
      } else {
        ++it;
      }
    }
  }
}

void FiemapSparseCacheEngine::clear() {
  if (!is_healthy()) return;
  std::lock_guard<std::mutex> lk(mu_);
  for (auto &kv : entries_) {
    if (kv.second->fd >= 0) {
      ::close(kv.second->fd);
      kv.second->fd = -1;
    }
    ::unlink(kv.second->abs_path.c_str());
  }
  entries_.clear();
  lru_.clear();
  crc_map_.clear();
  open_fd_count_ = 0;
  total_alloc_bytes_ = 0;
  if (admission_) admission_->reset();
}

ssize_t FiemapSparseCacheEngine::open_cached_range_fd(const TierCacheKey &key,
                                                      uint64_t offset,
                                                      size_t count, int *fd_out,
                                                      off_t *fd_off_out) {
  if (!is_healthy() || !fd_out || !fd_off_out || count == 0) return -EINVAL;
  std::lock_guard<std::mutex> lk(mu_);
  FileEntry *ent = get_or_open_entry_locked(key, /*create=*/false);
  if (!ent || !is_range_allocated(*ent, offset, count)) return -ENOENT;
  int dup_fd = ::open(ent->abs_path.c_str(), O_RDONLY | O_CLOEXEC);
  if (dup_fd < 0) return -errno;
  *fd_out = dup_fd;
  *fd_off_out = static_cast<off_t>(offset);
  return static_cast<ssize_t>(count);
}

int FiemapSparseCacheEngine::open_fully_cached_fd(const TierCacheKey &key,
                                                  int *fd_out) {
  if (!is_healthy() || !fd_out || key.file_size == 0) return -ENOENT;
  std::lock_guard<std::mutex> lk(mu_);
  FileEntry *ent = get_or_open_entry_locked(key, /*create=*/false);
  if (!ent || !is_range_allocated(*ent, 0, static_cast<size_t>(key.file_size))) {
    return -ENOENT;
  }
  int dup_fd = ::open(ent->abs_path.c_str(), O_RDONLY | O_CLOEXEC);
  if (dup_fd < 0) return -errno;
  *fd_out = dup_fd;
  return 0;
}

bool FiemapSparseCacheEngine::get_fully_cached_file_path(
    const TierCacheKey &key, std::string *path_out) {
  if (!is_healthy() || !path_out || key.file_size == 0) return false;
  std::lock_guard<std::mutex> lk(mu_);
  FileEntry *ent = get_or_open_entry_locked(key, /*create=*/false);
  if (!ent || !is_range_allocated(*ent, 0, static_cast<size_t>(key.file_size))) {
    return false;
  }
  *path_out = ent->abs_path;
  return true;
}

bool FiemapSparseCacheEngine::lookup_cached_block_crc(const TierCacheKey &key,
                                                      uint32_t *crc_out,
                                                      uint32_t *len_out) {
  if (!opts_.verify_crc32c) return false;
  std::lock_guard<std::mutex> lk(mu_);
  const std::string ckey =
      make_file_id(key) + "#" + std::to_string(key.block_index);
  auto it = crc_map_.find(ckey);
  if (it == crc_map_.end()) return false;
  if (crc_out) *crc_out = it->second.first;
  if (len_out) *len_out = it->second.second;
  return true;
}

size_t FiemapSparseCacheEngine::reclaim_bytes(uint64_t target_bytes) {
  if (!is_healthy() || target_bytes == 0) return 0;
  std::lock_guard<std::mutex> lk(mu_);
  size_t reclaimed = 0;
  while (reclaimed < target_bytes && !lru_.empty()) {
    const std::string fid = lru_.back();
    auto it = entries_.find(fid);
    if (it == entries_.end()) {
      lru_.pop_back();
      continue;
    }
    if (it->second->fd >= 0) {
      ::close(it->second->fd);
      it->second->fd = -1;
      if (open_fd_count_ > 0) --open_fd_count_;
    }
    ::unlink(it->second->abs_path.c_str());
    reclaimed += static_cast<size_t>(it->second->alloc_bytes);
    if (total_alloc_bytes_ >= it->second->alloc_bytes) {
      total_alloc_bytes_ -= it->second->alloc_bytes;
    } else {
      total_alloc_bytes_ = 0;
    }
    lru_.erase(it->second->lru_it);
    entries_.erase(it);
    evictions_.fetch_add(1, std::memory_order_relaxed);
  }
  return reclaimed;
}

CacheEngineStats FiemapSparseCacheEngine::engine_stats() const {
  CacheEngineStats st;
  {
    std::lock_guard<std::mutex> lk(mu_);
    st.capacity_bytes = opts_.max_bytes;
    st.used_bytes = total_alloc_bytes_;
    st.item_count = entries_.size();
  }
  st.hits = hits_.load(std::memory_order_relaxed);
  st.misses = misses_.load(std::memory_order_relaxed);
  st.puts = puts_.load(std::memory_order_relaxed);
  st.evictions = evictions_.load(std::memory_order_relaxed);
  st.discards = discards_.load(std::memory_order_relaxed);
  st.errors = errors_.load(std::memory_order_relaxed);
  st.crc_errors = crc_errors_.load(std::memory_order_relaxed);
  st.admission_rejected = admission_ ? admission_->rejected() : 0;
  st.bytes_read = bytes_read_.load(std::memory_order_relaxed);
  st.bytes_written = bytes_written_.load(std::memory_order_relaxed);
  return st;
}

std::string FiemapSparseCacheEngine::stats_json() const {
  const auto st = engine_stats();
  std::ostringstream os;
  os << "{\"engine\":\"fiemap\""
     << ",\"zero_meta\":true"
     << ",\"native_fiemap\":"
     << (fiemap_native_supported() ? "true" : "false")
     << ",\"block_size\":" << block_size_
     << ",\"capacity_bytes\":" << st.capacity_bytes
     << ",\"used_bytes\":" << st.used_bytes
     << ",\"items\":" << st.item_count
     << ",\"hits\":" << st.hits
     << ",\"misses\":" << st.misses
     << ",\"puts\":" << st.puts
     << ",\"evictions\":" << st.evictions
     << ",\"fiemap_ioctls\":" << fiemap_ioctls()
     << ",\"hole_punches\":" << hole_punches()
     << ",\"crc_errors\":" << st.crc_errors << "}";
  return os.str();
}

void FiemapSparseCacheEngine::append_prometheus_metrics(
    std::string &out, const std::string &prefix) const {
  const auto st = engine_stats();
  std::ostringstream os;
  os << prefix << "_ssd_engine_capacity_bytes{engine=\"fiemap\"} "
     << st.capacity_bytes << "\n"
     << prefix << "_ssd_engine_used_bytes{engine=\"fiemap\"} " << st.used_bytes
     << "\n"
     << prefix << "_ssd_engine_items{engine=\"fiemap\"} " << st.item_count
     << "\n"
     << prefix << "_ssd_engine_fiemap_ioctls_total{engine=\"fiemap\"} "
     << fiemap_ioctls() << "\n"
     << prefix << "_ssd_engine_hole_punches_total{engine=\"fiemap\"} "
     << hole_punches() << "\n"
     << prefix << "_ssd_engine_evictions_total{engine=\"fiemap\"} "
     << st.evictions << "\n";
  out.append(os.str());
}

}  // namespace engine
}  // namespace tiered_cache
}  // namespace OssFileSystem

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

#include <photon/fs/cache/cache.h>
#include <photon/fs/filesystem.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <list>
#include <mutex>
#include <string>
#include <string_view>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#include "bg_vcpu_env.h"
#include "cache.h"
#include "mem_pool.h"

namespace OssFileSystem {

// P19 (P2-1): Native DiskCache per-page Header + Data dual-CRC32C integrity
// engine (Castagnoli 0x82F63B78). Detects silent NVMe/tmpfs corruption on both
// page header metadata and payload bytes before serving cached data.
struct DiskCachePageHeader {
  static constexpr uint32_t kMagic = 0x4F444350u;  // "ODCP"
  uint32_t magic = kMagic;
  uint32_t page_idx = 0;
  uint32_t data_len = 0;
  uint32_t data_crc32c = 0;
  uint32_t header_crc32c = 0;
};
static_assert(sizeof(DiskCachePageHeader) == 20,
              "DiskCachePageHeader must be 20 bytes");

class DiskCachePageCrcVerifier {
 public:
  static constexpr size_t kDefaultPageSize = 4096;

  static uint32_t crc32c(const void *data, size_t len, uint32_t seed = 0) {
    static const std::array<uint32_t, 256> kTab = []() {
      std::array<uint32_t, 256> t{};
      for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k) {
          c = (c & 1u) ? (0x82F63B78u ^ (c >> 1)) : (c >> 1);
        }
        t[i] = c;
      }
      return t;
    }();
    uint32_t crc = ~seed;
    const auto *p = static_cast<const uint8_t *>(data);
    for (size_t i = 0; i < len; ++i) {
      crc = kTab[(crc ^ p[i]) & 0xFFu] ^ (crc >> 8);
    }
    return ~crc;
  }

  static uint32_t compute_header_crc(const DiskCachePageHeader &h) {
    return crc32c(&h, offsetof(DiskCachePageHeader, header_crc32c));
  }

  static DiskCachePageHeader build_header(uint32_t page_idx, const void *data,
                                          uint32_t len) {
    DiskCachePageHeader h;
    h.magic = DiskCachePageHeader::kMagic;
    h.page_idx = page_idx;
    h.data_len = len;
    h.data_crc32c = (data && len > 0) ? crc32c(data, len) : 0u;
    h.header_crc32c = compute_header_crc(h);
    return h;
  }

  enum class VerifyResult : uint8_t {
    kOk = 0,
    kBadMagic = 1,
    kBadHeaderCrc = 2,
    kBadPageIdx = 3,
    kBadLength = 4,
    kBadDataCrc = 5,
  };

  static VerifyResult verify_page(const DiskCachePageHeader &h,
                                  uint32_t expected_page_idx, const void *data,
                                  uint32_t len) {
    if (h.magic != DiskCachePageHeader::kMagic) return VerifyResult::kBadMagic;
    if (compute_header_crc(h) != h.header_crc32c) {
      return VerifyResult::kBadHeaderCrc;
    }
    if (h.page_idx != expected_page_idx) return VerifyResult::kBadPageIdx;
    if (h.data_len != len) return VerifyResult::kBadLength;
    uint32_t calc_data = (data && len > 0) ? crc32c(data, len) : 0u;
    if (calc_data != h.data_crc32c) return VerifyResult::kBadDataCrc;
    return VerifyResult::kOk;
  }

  static std::string serialize_framed_page(uint32_t page_idx, const void *data,
                                           uint32_t len) {
    DiskCachePageHeader h = build_header(page_idx, data, len);
    std::string out;
    out.resize(sizeof(DiskCachePageHeader) + len);
    std::memcpy(&out[0], &h, sizeof(h));
    if (data && len > 0) {
      std::memcpy(&out[sizeof(h)], data, len);
    }
    return out;
  }

  static VerifyResult verify_framed_page(std::string_view frame,
                                         uint32_t expected_page_idx,
                                         std::string_view *payload_out = nullptr) {
    if (frame.size() < sizeof(DiskCachePageHeader)) {
      return VerifyResult::kBadLength;
    }
    DiskCachePageHeader h{};
    std::memcpy(&h, frame.data(), sizeof(h));
    const size_t body_len = frame.size() - sizeof(DiskCachePageHeader);
    auto r = verify_page(h, expected_page_idx,
                         frame.data() + sizeof(DiskCachePageHeader),
                         static_cast<uint32_t>(body_len));
    if (r == VerifyResult::kOk && payload_out) {
      *payload_out = frame.substr(sizeof(DiskCachePageHeader));
    }
    return r;
  }

  struct Stats {
    uint64_t pages_hashed = 0;
    uint64_t pages_verified = 0;
    uint64_t corruptions_detected = 0;
    uint64_t corrupt_blocks_evicted = 0;
  };

  static std::atomic<uint64_t> &global_pages_hashed() {
    static std::atomic<uint64_t> c{0};
    return c;
  }
  static std::atomic<uint64_t> &global_pages_verified() {
    static std::atomic<uint64_t> c{0};
    return c;
  }
  static std::atomic<uint64_t> &global_corruptions_detected() {
    static std::atomic<uint64_t> c{0};
    return c;
  }
  static std::atomic<uint64_t> &global_corrupt_blocks_evicted() {
    static std::atomic<uint64_t> c{0};
    return c;
  }
  static Stats global_stats() {
    return Stats{
        global_pages_hashed().load(std::memory_order_relaxed),
        global_pages_verified().load(std::memory_order_relaxed),
        global_corruptions_detected().load(std::memory_order_relaxed),
        global_corrupt_blocks_evicted().load(std::memory_order_relaxed)};
  }

  static constexpr const char *kCrcSidecarSubDir = "cache-crc";
  static constexpr const char *kCrcSidecarSuffix = ".odcp_crc";
  static constexpr uint32_t kSidecarMagic = 0x43524353u;  // "SRCC"

  static std::string crc_sidecar_path(std::string_view cache_dir,
                                      std::string_view store_key) {
    if (cache_dir.empty() || store_key.empty()) return {};
    std::string out(cache_dir);
    if (!out.empty() && out.back() != '/') out.push_back('/');
    out.append(kCrcSidecarSubDir);
    if (store_key.front() != '/') out.push_back('/');
    out.append(store_key.data(), store_key.size());
    out.append(kCrcSidecarSuffix);
    return out;
  }
};

// P20 (P0-6): Bounded-LRU per-page dual-CRC32C index with durable on-disk
// `.odcp_crc` sidecar persistence so CRC verification survives restarts and
// never grows RAM unboundedly.
class DiskCacheCrcIndex {
 public:
  static constexpr size_t kDefaultMaxEntries = 65536;  // ~2 MiB max RAM

  explicit DiskCacheCrcIndex(size_t max_entries = kDefaultMaxEntries)
      : max_entries_(max_entries > 0 ? max_entries : kDefaultMaxEntries) {}

  void set_sidecar_path(std::string path) {
    std::lock_guard<std::mutex> lk(mu_);
    sidecar_path_ = std::move(path);
  }

  size_t load_from_sidecar() {
    std::lock_guard<std::mutex> lk(mu_);
    if (sidecar_path_.empty()) return 0;
    int fd = ::open(sidecar_path_.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    size_t loaded = 0;
    // P23 (P0-12): Loop cleanly on EINTR and handle arbitrary short reads by
    // preserving partial-header carry bytes across read() boundaries.
    constexpr size_t kHdrSz = sizeof(DiskCachePageHeader);
    uint8_t buf[kHdrSz * 128];
    size_t carry = 0;
    for (;;) {
      ssize_t rn = ::read(fd, buf + carry, sizeof(buf) - carry);
      if (rn < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (rn == 0) break;
      size_t total = carry + static_cast<size_t>(rn);
      size_t count = total / kHdrSz;
      for (size_t i = 0; i < count; ++i) {
        DiskCachePageHeader h{};
        std::memcpy(&h, buf + i * kHdrSz, kHdrSz);
        if (h.magic != DiskCachePageHeader::kMagic ||
            DiskCachePageCrcVerifier::compute_header_crc(h) !=
                h.header_crc32c) {
          continue;
        }
        if (h.data_len == 0) {
          // Tombstone persisted on partial overwrite: erase stale page CRC so
          // it never resurrects across restarts!
          erase_locked(h.page_idx);
          continue;
        }
        put_locked(h.page_idx, h);
        ++loaded;
      }
      carry = total % kHdrSz;
      if (carry > 0) {
        std::memmove(buf, buf + count * kHdrSz, carry);
      }
    }
    ::close(fd);
    return loaded;
  }

  void put(uint32_t page_idx, const DiskCachePageHeader &hdr,
           bool persist = true) {
    // P26 (P0-14): Serialize all sidecar file I/O (append + atomic compact)
    // under sidecar_io_mu_ before snapshotting `lru_` so concurrent erase()
    // tombstones or put_batch() appends can never be overwritten by an older
    // compaction rename!
    std::lock_guard<std::mutex> io_lk(sidecar_io_mu_);
    std::string spath;
    std::vector<DiskCachePageHeader> compact_snapshot;
    bool need_compact = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      put_locked(page_idx, hdr);
      if (persist) {
        spath = sidecar_path_;
        sidecar_appends_++;
        if (sidecar_appends_ >= kSidecarCompactThreshold) {
          sidecar_appends_ = 0;
          need_compact = true;
          compact_snapshot = snapshot_locked();
        }
      }
    }
    if (!spath.empty()) {
      if (need_compact) {
        rewrite_sidecar_atomic(spath, compact_snapshot);
      } else {
        append_headers_to_sidecar(spath, &hdr, 1);
      }
    }
  }

  void put_batch(const std::vector<DiskCachePageHeader> &hdrs,
                 bool persist = true) {
    if (hdrs.empty()) return;
    std::lock_guard<std::mutex> io_lk(sidecar_io_mu_);
    std::string spath;
    std::vector<DiskCachePageHeader> compact_snapshot;
    bool need_compact = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      for (const auto &h : hdrs) {
        put_locked(h.page_idx, h);
      }
      if (persist) {
        spath = sidecar_path_;
        sidecar_appends_ += hdrs.size();
        if (sidecar_appends_ >= kSidecarCompactThreshold) {
          sidecar_appends_ = 0;
          need_compact = true;
          compact_snapshot = snapshot_locked();
        }
      }
    }
    if (!spath.empty()) {
      if (need_compact) {
        rewrite_sidecar_atomic(spath, compact_snapshot);
      } else {
        append_headers_to_sidecar(spath, hdrs.data(), hdrs.size());
      }
    }
  }

  bool get(uint32_t page_idx, DiskCachePageHeader *out) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = map_.find(page_idx);
    if (it == map_.end()) return false;
    lru_.splice(lru_.begin(), lru_, it->second);
    if (out) *out = it->second->second;
    return true;
  }

  void erase(uint32_t page_idx, bool persist_tombstone = true) {
    std::lock_guard<std::mutex> io_lk(sidecar_io_mu_);
    std::string spath;
    {
      std::lock_guard<std::mutex> lk(mu_);
      erase_locked(page_idx);
      if (persist_tombstone) spath = sidecar_path_;
    }
    if (!spath.empty()) {
      // Persist an explicit tombstone record (len == 0, valid CRC) so a
      // partially overwritten page never replays its stale pre-overwrite CRC
      // after daemon restart.
      DiskCachePageHeader tomb{};
      tomb.magic = DiskCachePageHeader::kMagic;
      tomb.page_idx = page_idx;
      tomb.data_len = 0;
      tomb.data_crc32c = 0;
      tomb.header_crc32c = DiskCachePageCrcVerifier::compute_header_crc(tomb);
      append_headers_to_sidecar(spath, &tomb, 1);
    }
  }

  void clear_and_unlink_sidecar() {
    std::lock_guard<std::mutex> io_lk(sidecar_io_mu_);
    std::string spath;
    {
      std::lock_guard<std::mutex> lk(mu_);
      lru_.clear();
      map_.clear();
      sidecar_appends_ = 0;
      spath = sidecar_path_;
    }
    if (!spath.empty()) {
      (void)::unlink(spath.c_str());
    }
  }

  size_t size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return map_.size();
  }

  size_t max_entries() const { return max_entries_; }

 private:
  static constexpr size_t kSidecarCompactThreshold = 32768;

  void erase_locked(uint32_t page_idx) {
    auto it = map_.find(page_idx);
    if (it != map_.end()) {
      lru_.erase(it->second);
      map_.erase(it);
    }
  }

  std::vector<DiskCachePageHeader> snapshot_locked() const {
    std::vector<DiskCachePageHeader> out;
    out.reserve(lru_.size());
    for (const auto &kv : lru_) out.push_back(kv.second);
    return out;
  }

  static void rewrite_sidecar_atomic(
      const std::string &path, const std::vector<DiskCachePageHeader> &hdrs) {
    if (path.empty()) return;
    static std::atomic<uint64_t> compact_seq{1};
    std::string tmp =
        path + ".compact." + std::to_string(::getpid()) + "." +
        std::to_string(compact_seq.fetch_add(1, std::memory_order_relaxed));
    int fd = ::open(tmp.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    const char *p = reinterpret_cast<const char *>(hdrs.data());
    size_t rem = hdrs.size() * sizeof(DiskCachePageHeader);
    bool ok = true;
    while (rem > 0) {
      ssize_t wn = ::write(fd, p, rem);
      if (wn < 0) {
        if (errno == EINTR) continue;
        ok = false;
        break;
      }
      if (wn == 0) {
        ok = false;
        break;
      }
      p += wn;
      rem -= static_cast<size_t>(wn);
    }
    ::close(fd);
    if (ok) {
      (void)::rename(tmp.c_str(), path.c_str());
    } else {
      (void)::unlink(tmp.c_str());
    }
  }

  void put_locked(uint32_t page_idx, const DiskCachePageHeader &hdr) {
    auto it = map_.find(page_idx);
    if (it != map_.end()) {
      it->second->second = hdr;
      lru_.splice(lru_.begin(), lru_, it->second);
      return;
    }
    while (map_.size() >= max_entries_ && !lru_.empty()) {
      auto last = std::prev(lru_.end());
      map_.erase(last->first);
      lru_.erase(last);
    }
    lru_.emplace_front(page_idx, hdr);
    map_[page_idx] = lru_.begin();
  }

  static void append_headers_to_sidecar(const std::string &path,
                                        const DiskCachePageHeader *hdrs,
                                        size_t count) {
    if (path.empty() || !hdrs || count == 0) return;
    int fd = ::open(path.c_str(), O_CREAT | O_WRONLY | O_APPEND | O_CLOEXEC,
                    0644);
    if (fd < 0 && errno == ENOENT) {
      std::error_code ec;
      auto parent = std::filesystem::path(path).parent_path();
      if (!parent.empty()) {
        std::filesystem::create_directories(parent, ec);
      }
      fd = ::open(path.c_str(), O_CREAT | O_WRONLY | O_APPEND | O_CLOEXEC,
                  0644);
    }
    if (fd < 0) return;
    const char *p = reinterpret_cast<const char *>(hdrs);
    size_t rem = count * sizeof(DiskCachePageHeader);
    while (rem > 0) {
      ssize_t wn = ::write(fd, p, rem);
      if (wn < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (wn == 0) break;
      p += wn;
      rem -= static_cast<size_t>(wn);
    }
    ::close(fd);
  }

  const size_t max_entries_;
  mutable std::mutex sidecar_io_mu_;
  mutable std::mutex mu_;
  std::string sidecar_path_;
  size_t sidecar_appends_ = 0;
  std::list<std::pair<uint32_t, DiskCachePageHeader>> lru_;
  std::unordered_map<uint32_t,
                     std::list<std::pair<uint32_t, DiskCachePageHeader>>::iterator>
      map_;
};

class DiskCacheStore;

class DiskCache : public ICache {
 public:
  DiskCache(BGVCpuDiskCacheEnv *env,
            std::shared_ptr<FixedBlockMemoryPool> memory_pool)
      : env_(env),
        memory_pool_(std::move(memory_pool)),
        dispatch_to_bg_vcpu_(env->io_engine_type_ !=
                             photon::fs::ioengine_psync) {}

  ~DiskCache();

  size_t block_size() const override {
    return memory_pool_->block_size();
  }

  CacheHandle *get(const CacheKey &key) override;
  bool drop(const CacheKey &key) override;
  void release(CacheHandle *h, uint64_t count) override;

  size_t capacity() override {
    return std::numeric_limits<size_t>::max();
  }

  size_t try_expand_blocks(uint64_t count, uint64_t max_capacity,
                           bool ignore_limit) override {
    return count;
  }

 private:
  std::mutex mtx_;

  BGVCpuDiskCacheEnv *env_ = nullptr;
  std::shared_ptr<FixedBlockMemoryPool> memory_pool_ = nullptr;

  // True when disk cache requests are dispatched to a background executor
  // (libaio); false when they run inline on the caller vCPU (psync).
  bool dispatch_to_bg_vcpu_ = false;

  int ref_cnt_ = 0;
  DiskCacheStore *cache_store_ = nullptr;
  RangeLock range_lock_;

  friend class DiskCacheStore;
};

}  // namespace OssFileSystem

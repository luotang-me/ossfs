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
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <list>
#include <mutex>
#include <string>
#include <string_view>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#include "bg_vcpu_env.h"
#include "cache.h"
#include "mem_pool.h"
#include "oss/clouddrive/cd_cache_bypass.h"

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

  // P41-14: Sweep orphan `.odcp_crc` sidecars in `<cache_dir>/cache-crc/`
  // whose backing file in `<cache_dir>/cache-data/` was evicted by Photon LRU.
  static size_t sweep_orphan_sidecars(const std::string &cache_dir,
                                      size_t max_delete = 4096) {
    if (cache_dir.empty() || max_delete == 0) return 0;
    std::string crc_root = cache_dir;
    if (!crc_root.empty() && crc_root.back() != '/') crc_root.push_back('/');
    std::string data_root = crc_root + "cache-data";
    crc_root += kCrcSidecarSubDir;
    std::error_code ec;
    if (!std::filesystem::exists(crc_root, ec)) return 0;
    const size_t suffix_len = std::strlen(kCrcSidecarSuffix);
    size_t deleted = 0;
    std::filesystem::recursive_directory_iterator it(
        crc_root, std::filesystem::directory_options::skip_permission_denied, ec);
    std::filesystem::recursive_directory_iterator end;
    for (; !ec && it != end && deleted < max_delete; it.increment(ec)) {
      if (!it->is_regular_file(ec)) continue;
      std::string full = it->path().string();
      if (full.size() <= crc_root.size() + suffix_len) continue;
      if (full.compare(full.size() - suffix_len, suffix_len, kCrcSidecarSuffix) != 0) {
        continue;
      }
      std::string rel = full.substr(crc_root.size(),
                                    full.size() - crc_root.size() - suffix_len);
      std::string data_file = data_root + rel;
      std::error_code dec;
      if (!std::filesystem::exists(data_file, dec)) {
        if (::unlink(full.c_str()) == 0) {
          deleted++;
        }
      }
    }
    return deleted;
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

  ~DiskCacheCrcIndex() { stop_compactor(); }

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
    std::lock_guard<std::mutex> io_lk(sidecar_io_mu_);
    std::string spath;
    bool schedule_compact = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      put_locked(page_idx, hdr);
      if (persist) {
        spath = sidecar_path_;
        sidecar_appends_++;
        sidecar_epoch_++;
        if (compact_in_progress_) {
          compact_delta_journal_.push_back(hdr);
        }
        if (sidecar_appends_ >= kSidecarCompactThreshold &&
            !compact_in_progress_) {
          schedule_compact = true;
        }
      }
    }
    if (!spath.empty()) {
      append_headers_to_sidecar(spath, &hdr, 1);
      if (schedule_compact) {
        // P29 (P0-15): Offload multi-MB `.odcp_crc` compaction to a background
        // OS thread so Photon worker fibers never block on full sidecar rewrite!
        trigger_async_compact();
      }
    }
  }

  void put_batch(const std::vector<DiskCachePageHeader> &hdrs,
                 bool persist = true) {
    if (hdrs.empty()) return;
    std::lock_guard<std::mutex> io_lk(sidecar_io_mu_);
    std::string spath;
    bool schedule_compact = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      for (const auto &h : hdrs) {
        put_locked(h.page_idx, h);
      }
      if (persist) {
        spath = sidecar_path_;
        sidecar_appends_ += hdrs.size();
        sidecar_epoch_++;
        if (compact_in_progress_) {
          compact_delta_journal_.insert(compact_delta_journal_.end(),
                                        hdrs.begin(), hdrs.end());
        }
        if (sidecar_appends_ >= kSidecarCompactThreshold &&
            !compact_in_progress_) {
          schedule_compact = true;
        }
      }
    }
    if (!spath.empty()) {
      append_headers_to_sidecar(spath, hdrs.data(), hdrs.size());
      if (schedule_compact) {
        trigger_async_compact();
      }
    }
  }

  bool get(uint32_t page_idx, DiskCachePageHeader *out) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = map_.find(page_idx);
    if (it != map_.end()) {
      lru_.splice(lru_.begin(), lru_, it->second);
      if (out) *out = it->second->second;
      return true;
    }
    // P60 (N-P0-09): Consult compact overflow CRC index (>256 MiB files) so
    // hot-LRU evictions NEVER silently bypass data-integrity verification!
    auto oit = overflow_crcs_.find(page_idx);
    if (oit != overflow_crcs_.end()) {
      overflow_hits_++;
      if (out) {
        DiskCachePageHeader h{};
        h.magic = DiskCachePageHeader::kMagic;
        h.page_idx = page_idx;
        h.data_len = oit->second.first;
        h.data_crc32c = oit->second.second;
        h.header_crc32c = DiskCachePageCrcVerifier::compute_header_crc(h);
        *out = h;
      }
      return true;
    }
    return false;
  }

  bool has_untracked_evictions() const {
    std::lock_guard<std::mutex> lk(mu_);
    return untracked_evictions_ > 0;
  }

  uint64_t overflow_hits() const {
    std::lock_guard<std::mutex> lk(mu_);
    return overflow_hits_;
  }

  size_t total_tracked_pages() const {
    std::lock_guard<std::mutex> lk(mu_);
    return map_.size() + overflow_crcs_.size();
  }

  void erase(uint32_t page_idx, bool persist_tombstone = true) {
    erase_range(page_idx, page_idx, persist_tombstone);
  }

  // P64 (G63-P0-10): Batch range invalidation into a single sidecar append and
  // count tombstone appends toward kSidecarCompactThreshold so repeated writes
  // never trigger 4 KiB open/write/close storms or unbounded sidecar growth.
  void erase_range(uint32_t first_pg, uint32_t last_pg,
                   bool persist_tombstone = true) {
    if (first_pg > last_pg) return;
    std::lock_guard<std::mutex> io_lk(sidecar_io_mu_);
    std::string spath;
    bool schedule_compact = false;
    std::vector<DiskCachePageHeader> tombs;
    {
      std::lock_guard<std::mutex> lk(mu_);
      for (uint64_t pg = first_pg; pg <= last_pg; ++pg) {
        const uint32_t pidx = static_cast<uint32_t>(pg);
        if (erase_locked(pidx) && persist_tombstone && !sidecar_path_.empty()) {
          DiskCachePageHeader tomb{};
          tomb.magic = DiskCachePageHeader::kMagic;
          tomb.page_idx = pidx;
          tomb.data_len = 0;
          tomb.data_crc32c = 0;
          tomb.header_crc32c =
              DiskCachePageCrcVerifier::compute_header_crc(tomb);
          tombs.push_back(tomb);
        }
      }
      if (!tombs.empty()) {
        spath = sidecar_path_;
        sidecar_appends_ += tombs.size();
        sidecar_epoch_++;
        if (compact_in_progress_) {
          compact_delta_journal_.insert(compact_delta_journal_.end(),
                                        tombs.begin(), tombs.end());
        }
        if (sidecar_appends_ >= kSidecarCompactThreshold &&
            !compact_in_progress_) {
          schedule_compact = true;
        }
      } else {
        sidecar_epoch_++;
      }
    }
    if (!spath.empty() && !tombs.empty()) {
      append_headers_to_sidecar(spath, tombs.data(), tombs.size());
      if (schedule_compact) {
        trigger_async_compact();
      }
    }
  }

  void clear_and_unlink_sidecar() {
    drain_async_compact();
    std::lock_guard<std::mutex> io_lk(sidecar_io_mu_);
    std::string spath;
    {
      std::lock_guard<std::mutex> lk(mu_);
      lru_.clear();
      map_.clear();
      overflow_crcs_.clear();
      untracked_evictions_ = 0;
      sidecar_appends_ = 0;
      sidecar_epoch_++;
      clear_gen_++;
      compact_in_progress_ = false;
      compact_delta_journal_.clear();
      spath = sidecar_path_;
    }
    if (!spath.empty()) {
      (void)::unlink(spath.c_str());
    }
  }

  void drain_async_compact() {
    std::unique_lock<std::mutex> lk(compact_mu_);
    compact_done_cv_.wait(lk, [this]() {
      return !compact_requested_ && !compact_running_;
    });
  }

  size_t size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return map_.size();
  }

  size_t max_entries() const { return max_entries_; }

 private:
  static constexpr size_t kSidecarCompactThreshold = 32768;

  bool erase_locked(uint32_t page_idx) {
    bool erased = false;
    auto it = map_.find(page_idx);
    if (it != map_.end()) {
      lru_.erase(it->second);
      map_.erase(it);
      erased = true;
    }
    if (overflow_crcs_.erase(page_idx) > 0) {
      erased = true;
    }
    return erased;
  }

  std::vector<DiskCachePageHeader> snapshot_locked() const {
    std::vector<DiskCachePageHeader> out;
    out.reserve(lru_.size() + overflow_crcs_.size());
    for (const auto &kv : lru_) out.push_back(kv.second);
    // P64 (G63-P0-10): Include overflow_crcs_ (>256 MiB files) in sidecar
    // compaction snapshots so compacting never permanently discards CRC
    // tracking for older pages!
    for (const auto &okv : overflow_crcs_) {
      DiskCachePageHeader h{};
      h.magic = DiskCachePageHeader::kMagic;
      h.page_idx = okv.first;
      h.data_len = okv.second.first;
      h.data_crc32c = okv.second.second;
      h.header_crc32c = DiskCachePageCrcVerifier::compute_header_crc(h);
      out.push_back(h);
    }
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
    overflow_crcs_.erase(page_idx);
    auto it = map_.find(page_idx);
    if (it != map_.end()) {
      it->second->second = hdr;
      lru_.splice(lru_.begin(), lru_, it->second);
      return;
    }
    while (map_.size() >= max_entries_ && !lru_.empty()) {
      auto last = std::prev(lru_.end());
      // P60 (N-P0-09): Demote evicted hot-LRU page header into compact
      // overflow map (up to kMaxOverflowEntries = 2M pages = 8 GiB/file)
      // instead of dropping CRC tracking at 256 MiB!
      if (overflow_crcs_.size() < kMaxOverflowEntries) {
        overflow_crcs_[last->first] = {last->second.data_len,
                                       last->second.data_crc32c};
      } else {
        untracked_evictions_++;
      }
      map_.erase(last->first);
      lru_.erase(last);
    }
    lru_.emplace_front(page_idx, hdr);
    map_[page_idx] = lru_.begin();
  }

  static bool append_headers_to_sidecar(const std::string &path,
                                        const DiskCachePageHeader *hdrs,
                                        size_t count) {
    if (path.empty() || !hdrs || count == 0) return true;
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
    if (fd < 0) return false;
    const char *p = reinterpret_cast<const char *>(hdrs);
    size_t rem = count * sizeof(DiskCachePageHeader);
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
    if (::close(fd) != 0) ok = false;
    return ok;
  }

  void trigger_async_compact() {
    std::lock_guard<std::mutex> lk(compact_mu_);
    if (compact_stop_) return;
    compact_requested_ = true;
    if (!compact_thread_.joinable()) {
      try {
        compact_thread_ = std::thread([this]() { compactor_loop(); });
      } catch (const std::system_error &) {
        compact_requested_ = false;
        return;
      }
    }
    compact_cv_.notify_one();
  }

  void stop_compactor() {
    std::thread th;
    {
      std::lock_guard<std::mutex> lk(compact_mu_);
      compact_stop_ = true;
      compact_cv_.notify_all();
      th = std::move(compact_thread_);
    }
    if (th.joinable()) th.join();
  }

  void compactor_loop() {
    while (true) {
      {
        std::unique_lock<std::mutex> lk(compact_mu_);
        compact_cv_.wait(lk, [this]() {
          return compact_stop_ || compact_requested_;
        });
        if (compact_stop_ && !compact_requested_) break;
        compact_requested_ = false;
        compact_running_ = true;
      }
      // G71-P1-12: Snapshot under mu_ and enable the in-flight delta journal so
      // concurrent puts/erases during compaction are merged into the compacted
      // temp file before atomic rename, resetting sidecar_appends_ ONLY on
      // commit (zero starvation under continuous writes!).
      std::string spath;
      std::vector<DiskCachePageHeader> snap;
      uint64_t snap_clear_gen = 0;
      {
        std::lock_guard<std::mutex> lk(mu_);
        spath = sidecar_path_;
        snap_clear_gen = clear_gen_;
        compact_delta_journal_.clear();
        if (!spath.empty()) {
          compact_in_progress_ = true;
          snap = snapshot_locked();
        }
      }
      if (!spath.empty()) {
        static std::atomic<uint64_t> compact_seq{1};
        std::string tmp =
            spath + ".compact." + std::to_string(::getpid()) + "." +
            std::to_string(compact_seq.fetch_add(1, std::memory_order_relaxed));
        bool ok = write_headers_to_new_file(tmp, snap);
        if (ok) {
          std::lock_guard<std::mutex> io_lk(sidecar_io_mu_);
          std::vector<DiskCachePageHeader> delta;
          bool valid_to_commit = false;
          {
            std::lock_guard<std::mutex> lk(mu_);
            if (clear_gen_ == snap_clear_gen && sidecar_path_ == spath) {
              valid_to_commit = true;
              delta.swap(compact_delta_journal_);
            } else {
              compact_in_progress_ = false;
              compact_delta_journal_.clear();
            }
          }
          if (valid_to_commit) {
            bool delta_ok = delta.empty() ||
                            append_headers_to_sidecar(tmp, delta.data(),
                                                      delta.size());
            bool committed =
                delta_ok && (::rename(tmp.c_str(), spath.c_str()) == 0);
            if (!committed) {
              (void)::unlink(tmp.c_str());
            }
            {
              std::lock_guard<std::mutex> lk(mu_);
              compact_in_progress_ = false;
              compact_delta_journal_.clear();
              if (committed && clear_gen_ == snap_clear_gen) {
                sidecar_appends_ = 0;
              }
            }
          } else {
            (void)::unlink(tmp.c_str());
          }
        } else {
          std::lock_guard<std::mutex> lk(mu_);
          compact_in_progress_ = false;
          compact_delta_journal_.clear();
        }
      }
      {
        std::lock_guard<std::mutex> lk(compact_mu_);
        compact_running_ = false;
        compact_done_cv_.notify_all();
      }
    }
  }

  static bool write_headers_to_new_file(
      const std::string &tmp, const std::vector<DiskCachePageHeader> &hdrs) {
    int fd = ::open(tmp.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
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
    if (!ok) (void)::unlink(tmp.c_str());
    return ok;
  }

  static constexpr size_t kMaxOverflowEntries = 2ULL * 1024 * 1024;
  const size_t max_entries_;
  mutable std::mutex sidecar_io_mu_;
  mutable std::mutex mu_;
  std::string sidecar_path_;
  size_t sidecar_appends_ = 0;
  uint64_t sidecar_epoch_ = 0;
  uint64_t clear_gen_ = 0;
  bool compact_in_progress_ = false;
  std::vector<DiskCachePageHeader> compact_delta_journal_;
  uint64_t overflow_hits_ = 0;
  uint64_t untracked_evictions_ = 0;
  std::list<std::pair<uint32_t, DiskCachePageHeader>> lru_;
  std::unordered_map<uint32_t,
                     std::list<std::pair<uint32_t, DiskCachePageHeader>>::iterator>
      map_;
  std::unordered_map<uint32_t, std::pair<uint32_t, uint32_t>> overflow_crcs_;

  std::mutex compact_mu_;
  std::condition_variable compact_cv_;
  std::condition_variable compact_done_cv_;
  bool compact_requested_ = false;
  bool compact_running_ = false;
  bool compact_stop_ = false;
  std::thread compact_thread_;
};

class DiskCacheStore;

// P30 (P1): Page-aligned memfd prefetch buffer pool (with anonymous mmap
// fallback when memfd_create is unavailable) for zero-copy O_DIRECT / DMA
// aligned prefetch staging without polluting malloc arenas.
class MemfdAlignedPool {
 public:
  struct Buffer {
    void *ptr = nullptr;
    size_t size = 0;
    int memfd = -1;
  };

  struct Stats {
    size_t block_size = 0;
    size_t max_blocks = 0;
    size_t allocated_blocks = 0;
    size_t free_blocks = 0;
    uint64_t acquires = 0;
    uint64_t hits = 0;
    uint64_t misses = 0;
  };

  explicit MemfdAlignedPool(size_t block_size = 1024ULL * 1024,
                            size_t max_blocks = 64)
      : max_blocks_(std::max<size_t>(1, max_blocks)) {
    long ps = ::sysconf(_SC_PAGESIZE);
    size_t page_sz = (ps > 0) ? static_cast<size_t>(ps) : 4096ULL;
    block_size_ = ((std::max<size_t>(block_size, page_sz) + page_sz - 1) /
                   page_sz) *
                  page_sz;
  }

  ~MemfdAlignedPool() { trim_idle(0); }

  MemfdAlignedPool(const MemfdAlignedPool &) = delete;
  MemfdAlignedPool &operator=(const MemfdAlignedPool &) = delete;

  bool acquire(Buffer *out) {
    if (!out) return false;
    *out = Buffer{};
    acquires_.fetch_add(1, std::memory_order_relaxed);
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!free_list_.empty()) {
        *out = free_list_.back();
        free_list_.pop_back();
        hits_.fetch_add(1, std::memory_order_relaxed);
        return true;
      }
      if (allocated_ >= max_blocks_) return false;
      allocated_++;
    }
    misses_.fetch_add(1, std::memory_order_relaxed);
    Buffer buf{};
    buf.size = block_size_;
    int fd = -1;
#ifdef __NR_memfd_create
    fd = static_cast<int>(::syscall(__NR_memfd_create, "ossfs-prefetch", 1u));
#endif
    void *p = MAP_FAILED;
    if (fd >= 0) {
      if (::ftruncate(fd, static_cast<off_t>(block_size_)) == 0) {
        p = ::mmap(nullptr, block_size_, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
                   0);
      }
      if (p == MAP_FAILED) {
        ::close(fd);
        fd = -1;
      }
    }
    if (p == MAP_FAILED) {
      p = ::mmap(nullptr, block_size_, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }
    if (p == MAP_FAILED) {
      std::lock_guard<std::mutex> lk(mu_);
      if (allocated_ > 0) allocated_--;
      return false;
    }
    buf.ptr = p;
    buf.memfd = fd;
    *out = buf;
    return true;
  }

  void release(Buffer buf) {
    if (!buf.ptr) return;
    bool keep = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (free_list_.size() < max_blocks_) {
        free_list_.push_back(buf);
        keep = true;
      } else if (allocated_ > 0) {
        allocated_--;
      }
    }
    if (!keep) {
      destroy_buffer(buf);
    }
  }

  size_t trim_idle(size_t keep_blocks = 0) {
    std::vector<Buffer> to_free;
    {
      std::lock_guard<std::mutex> lk(mu_);
      while (free_list_.size() > keep_blocks) {
        to_free.push_back(free_list_.back());
        free_list_.pop_back();
        if (allocated_ > 0) allocated_--;
      }
    }
    for (const auto &b : to_free) destroy_buffer(b);
    return to_free.size() * block_size_;
  }

  Stats stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    return Stats{block_size_,
                 max_blocks_,
                 allocated_,
                 free_list_.size(),
                 acquires_.load(std::memory_order_relaxed),
                 hits_.load(std::memory_order_relaxed),
                 misses_.load(std::memory_order_relaxed)};
  }

 private:
  static void destroy_buffer(const Buffer &b) {
    if (b.ptr && b.size > 0) (void)::munmap(b.ptr, b.size);
    if (b.memfd >= 0) ::close(b.memfd);
  }

  size_t block_size_ = 0;
  size_t max_blocks_ = 0;
  mutable std::mutex mu_;
  std::vector<Buffer> free_list_;
  size_t allocated_ = 0;
  std::atomic<uint64_t> acquires_{0};
  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> misses_{0};
};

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

  clouddrive::LayeredCacheBypass &cache_bypass() { return cache_bypass_; }
  MemfdAlignedPool &prefetch_memfd_pool() { return memfd_pool_; }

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
  clouddrive::LayeredCacheBypass cache_bypass_;
  MemfdAlignedPool memfd_pool_{1024ULL * 1024, 32};

  friend class DiskCacheStore;
};

}  // namespace OssFileSystem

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

#include "disk_cache.h"

#include <photon/thread/thread.h>
#include <sys/xattr.h>

#include <mutex>
#include <unordered_map>

#include "common/diagnostic_log.h"
#include "common/fault_injector.h"
#include "common/macros.h"
#include "common/op_amplification.h"
#include "common/op_hang_monitor.h"
#include "common/utils.h"
#include "error_codes.h"
#include "inode.h"

// psync: run the request inline on the caller vCPU. libaio: dispatch to the
// executor pool where the libaio contexts live.
#define DO_DISKCACHE_REQUEST(__store, __func, ...)             \
  ({                                                           \
    auto *__s = (__store);                                     \
    auto __call = [&] { return __func(__VA_ARGS__); };         \
    __s->dispatch_to_bg_vcpu()                                 \
        ? __s->get_env()->get_executor_next()->perform(__call) \
        : __call();                                            \
  })

namespace OssFileSystem {

// Composes the on-disk identity of the cached source. The byte layout must
// stay stable: it feeds cityhash128 for the cache file name and is persisted
// verbatim in the trusted.ossfs2.source_key xattr.
static std::string make_source_key(const CacheKey &key) {
  // Fallback version signal for backends without ETag (e.g. OSS-HDFS).
  if (key.etag == nullptr || key.etag->empty()) {
    return std::string(key.object_key) + "/" + std::to_string(key.size) + "@" +
           std::to_string(key.mtime.tv_sec) + "." +
           std::to_string(key.mtime.tv_nsec);
  }
  std::string result;
  result.reserve(key.object_key.size() + 1 + key.etag->size());
  result.append(key.object_key.data(), key.object_key.size());
  result.push_back('/');
  key.etag->append_to(&result);
  return result;
}

class DiskCacheStore : public ICacheStore {
 public:
  explicit DiskCacheStore(DiskCache *cache) : cache_(cache) {
    serialize_writes_ = !cache_->dispatch_to_bg_vcpu_;
  }
  ~DiskCacheStore();

  int init(const CacheKey &key);

  ssize_t pin(off_t offset, size_t count, void **buf) override {
    return -ENOTSUP;
  }

  void unpin(off_t offset) override {
    RELEASE_ASSERT_WITH_MSG(false, "unpin is not supported for disk cache");
  }

  ssize_t pread(char *buf, off_t offset, size_t count) override;
  std::pair<off_t, size_t> query_refill_range(off_t offset,
                                              size_t count) override;
  void drop(const CacheKey &key, bool force = true) override;

  int acquire_write_buffer(RangeBuffer &range_buffer) override;
  void release_write_buffer(const RangeBuffer &range_buffer,
                            bool evict = false) override;

 private:
  BGVCpuDiskCacheEnv *get_env() const {
    return cache_->env_;
  }

  bool dispatch_to_bg_vcpu() const {
    return cache_->dispatch_to_bg_vcpu_;
  }

  int open_and_validate(std::string_view key, std::string_view source_key);
  int validate_source_key(std::string_view source_key) const;

  void release_store();

  DiskCache *cache_ = nullptr;

  photon::fs::ICacheStore *local_store_ = nullptr;
  photon::rwlock store_lock_;

  photon::mutex write_mutex_;
  bool serialize_writes_ = false;
  // P19 (P2-1) / P20 (P0-6): Bounded-LRU per-4KiB-page dual-CRC32C index with
  // durable `.odcp_crc` sidecar persistence across daemon restarts.
  DiskCacheCrcIndex page_crcs_;
  uint64_t actual_size_ = 0;
  // P41-14: Save CacheKey components so corruption eviction can reopen
  // local_store_ cleanly instead of wedging acquire_write_buffer() at -ENOSPC.
  std::string saved_object_key_;
  uint64_t saved_size_ = 0;
  struct timespec saved_mtime_ = {};
  CompactEtag saved_etag_;
  bool has_saved_key_ = false;
  // P64 (G63-P0-12): Monotonic generation bumped on every drop/evict-reopen so
  // in-flight writes cannot commit into a reopened store sharing store_key.
  uint64_t store_generation_ = 1;
  // P64 (G63-P0-10): Track concurrent in-flight libaio write ranges so
  // overlapping writers never commit a stale CRC over newer data.
  struct ActiveWriteRange {
    uint64_t id = 0;
    uint64_t start = 0;
    uint64_t end = 0;
    bool overlapped = false;
  };
  std::mutex active_writes_mu_;
  uint64_t next_active_write_id_ = 1;
  std::vector<ActiveWriteRange> active_writes_;
  bool reopen_after_evict_locked();
};

bool DiskCacheStore::reopen_after_evict_locked() {
  ++store_generation_;
  if (!has_saved_key_) return false;
  CacheKey k{saved_object_key_,
             saved_etag_.empty() ? nullptr : &saved_etag_,
             saved_mtime_, saved_size_};
  return init(k) == 0;
}

int DiskCacheStore::init(const CacheKey &key) {
  saved_object_key_.assign(key.object_key.data(), key.object_key.size());
  saved_size_ = key.size;
  saved_mtime_ = key.mtime;
  if (key.etag) {
    saved_etag_ = *key.etag;
  } else {
    saved_etag_.clear();
  }
  has_saved_key_ = true;
  auto source_key = make_source_key(key);
  auto cache_key = "/" + cityhash128_base64url(source_key);
  // Split the first 3 characters to construct the prefix directory,
  // to avoid flat directory structure.
  cache_key.insert(4, "/");

  FAULT_INJECTION(FI_DiskCache_Key_Collision, [&]() {
    auto hash = std::hash<std::string_view>{}(source_key);
    cache_key = "/" + std::to_string(hash % 5);
  });

  int ret = 0;
  FAULT_INJECTION(FI_DiskCache_Init_Failure, [&]() { ret = -1; });
  if (unlikely(ret != 0)) return ret;

  // Maximum retry attempts when cache key collision is detected.
  static constexpr int kMaxCollisionAttempts = 5;
  for (int attempt = 0; attempt < kMaxCollisionAttempts; ++attempt) {
    ret = open_and_validate(cache_key, source_key);
    if (ret == -E_DISK_CACHE_COLLISION) {
      // '+' will not appear in the cache key (base64url).
      cache_key += "+";
    } else {
      break;
    }
  }
  if (unlikely(ret != 0)) {
    LOG_ERROR("Failed to init disk cache for `, key: `, ret: `", key.object_key,
              cache_key, ret);
  } else {
    actual_size_ = key.size;
    local_store_->set_actual_size(key.size);
    if (get_env() && get_env()->disk_cache_env) {
      std::string spath = DiskCachePageCrcVerifier::crc_sidecar_path(
          get_env()->disk_cache_env->options.cache_dir,
          local_store_->get_store_key());
      page_crcs_.set_sidecar_path(std::move(spath));
      (void)page_crcs_.load_from_sidecar();
    }
    LOG_DEBUG("Init disk cache for `, key: `", key.object_key, cache_key);
  }
  return ret;
}

int DiskCacheStore::open_and_validate(std::string_view key,
                                      std::string_view source_key) {
  auto cache_pool = get_env()->get_disk_cache_pool();
  local_store_ = DO_DISKCACHE_REQUEST(this, cache_pool->open, key,
                                      O_CREAT | O_RDWR | O_CACHE_ONLY, 0644);
  if (local_store_ == nullptr) {
    LOG_ERRNO_RETURN(0, -EIO, "Failed to open cache key: `", key);
  }

  auto ret = validate_source_key(source_key);
  if (ret != 0) {
    release_store();
  }
  return ret;
}

int DiskCacheStore::validate_source_key(std::string_view source_key) const {
  static constexpr const char *kXattrSourceKey = "trusted.ossfs2.source_key";
  static constexpr int kXattrSourceKeyMaxLen = 2048;
  RELEASE_ASSERT(source_key.size() < kXattrSourceKeyMaxLen);
  auto xattr_fs = get_env()->get_disk_cache_xattr_fs();
  auto store_key = local_store_->get_store_key();
  char xattr_buf[kXattrSourceKeyMaxLen] = {0};
  auto xattr_len = xattr_fs->getxattr(store_key.data(), kXattrSourceKey,
                                      xattr_buf, kXattrSourceKeyMaxLen - 1);

  if (xattr_len > 0) {
    // Xattr exists, check for collision.
    if (std::string_view(xattr_buf, xattr_len) != source_key) {
      LOG_WARN("Cache key collision, key: `. Expected: `, cached: `", store_key,
               source_key, std::string_view(xattr_buf, xattr_len));
      return -E_DISK_CACHE_COLLISION;
    }
  } else {
    // Xattr not set, try to claim this cache file atomically.
    auto ret =
        xattr_fs->setxattr(store_key.data(), kXattrSourceKey, source_key.data(),
                           source_key.size(), XATTR_CREATE);
    if (ret != 0) {
      auto saved_errno = errno;
      if (saved_errno == EEXIST) {
        // Race: another inode claimed it between getxattr and setxattr.
        return -E_DISK_CACHE_COLLISION;
      }

      LOG_ERROR("Failed to claim cache key, errno: `", saved_errno);
      return -EIO;
    }
  }
  return 0;
}

DiskCacheStore::~DiskCacheStore() {
  release_store();
}

void DiskCacheStore::release_store() {
  if (local_store_ != nullptr) {
    DO_DISKCACHE_REQUEST(this, local_store_->release);
    local_store_ = nullptr;
  }
}

ssize_t DiskCacheStore::pread(char *buf, off_t offset, size_t count) {
  bool corrupt_detected = false;
  std::string corrupt_store_key;
  ssize_t result_size = 0;
  {
    photon::scoped_rwlock l(store_lock_, photon::RLOCK);
    if (unlikely(local_store_ == nullptr)) return -ENOENT;
    const std::string store_key(local_store_->get_store_key());
    // P35-4 + P37-6: Consult 10-level LayeredCacheBypass (Read lane) before
    // touching local SSD. When cooldown expires (`should_run_canary`), allow a
    // single opportunistic canary probe and report outcome via
    // `record_canary_result()` so level-10 bypass recovers automatically!
    bool is_read_canary = false;
    if (cache_ &&
        cache_->cache_bypass_.should_bypass(
            clouddrive::LayeredCacheBypass::Lane::kRead, store_key)) {
      if (cache_->cache_bypass_.should_run_canary(
              clouddrive::LayeredCacheBypass::Lane::kRead)) {
        is_read_canary = true;
      } else {
        return -ENOENT;
      }
    }

    const auto io_t0 = std::chrono::steady_clock::now();
    RequestStageTraceGuard dc_st(RequestStage38::kDiskCacheRead);
    iovec iov{buf, count};
    auto ret = DO_DISKCACHE_REQUEST(this, local_store_->try_preadv2, &iov, 1,
                                    offset, RW_V2_CACHE_ONLY);
    const uint64_t io_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - io_t0)
            .count());
    if (ret.refill_size != 0) {
      if (cache_) {
        if (is_read_canary) {
          cache_->cache_bypass_.record_canary_result(
              clouddrive::LayeredCacheBypass::Lane::kRead, true, io_us);
        } else {
          cache_->cache_bypass_.record(
              clouddrive::LayeredCacheBypass::Lane::kRead, true, io_us);
        }
      }
      return -ENOENT;
    }
    if (cache_) {
      if (is_read_canary) {
        cache_->cache_bypass_.record_canary_result(
            clouddrive::LayeredCacheBypass::Lane::kRead, ret.size >= 0, io_us);
      } else {
        cache_->cache_bypass_.record(
            clouddrive::LayeredCacheBypass::Lane::kRead, ret.size >= 0, io_us);
      }
    }
    result_size = ret.size;
    if (ret.size > 0 && count > 0) {
      constexpr size_t kPg = DiskCachePageCrcVerifier::kDefaultPageSize;
      const uint64_t start = static_cast<uint64_t>(offset);
      const uint64_t end = start + static_cast<uint64_t>(ret.size);
      const uint64_t first_pg = start / kPg;
      const uint64_t last_pg = (end - 1) / kPg;
      // P37-6: Verify EVERY touched 4 KiB page (including sub-4KiB and
      // unaligned reads!) using direct buffer slice for full in-buffer pages
      // and a bounded stack 4 KiB read for straddling boundary pages.
      char page_scratch[kPg];
      for (uint64_t pidx64 = first_pg; pidx64 <= last_pg; ++pidx64) {
        // P64 (G63-P0-10): Guard against 32-bit page index wrap above 16 TiB.
        if (pidx64 > std::numeric_limits<uint32_t>::max()) {
          return -ENOENT;
        }
        const uint32_t pidx = static_cast<uint32_t>(pidx64);
        DiskCachePageHeader hdr{};
        if (!page_crcs_.get(pidx, &hdr)) {
          // P60 (N-P0-09) + G71-P1-12: Always fail closed on missing CRC entry
          // (treat as cache miss -> clean remote refetch) instead of serving
          // unverified local disk bytes.
          return -ENOENT;
        }
        const uint64_t pg_off = pidx64 * kPg;
        const char *verify_ptr = nullptr;
        uint32_t verify_len = hdr.data_len;
        if (pg_off >= start && pg_off + hdr.data_len <= end) {
          verify_ptr = buf + (pg_off - start);
        } else if (hdr.data_len > 0 && hdr.data_len <= kPg) {
          iovec piov{page_scratch, hdr.data_len};
          auto pret = DO_DISKCACHE_REQUEST(
              this, local_store_->try_preadv2, &piov, 1,
              static_cast<off_t>(pg_off), RW_V2_CACHE_ONLY);
          if (pret.refill_size == 0 &&
              pret.size == static_cast<ssize_t>(hdr.data_len)) {
            verify_ptr = page_scratch;
          }
        }
        // P64 (G63-P0-10): Fail closed (cache miss -> clean remote refetch)
        // when a straddling boundary page cannot be read for CRC verification
        // instead of silently returning unverified disk bytes!
        if (!verify_ptr) return -ENOENT;
        auto vr = DiskCachePageCrcVerifier::verify_page(hdr, pidx, verify_ptr,
                                                        verify_len);
        if (vr != DiskCachePageCrcVerifier::VerifyResult::kOk) {
          DiskCachePageCrcVerifier::global_corruptions_detected().fetch_add(
              1, std::memory_order_relaxed);
          corrupt_detected = true;
          corrupt_store_key = local_store_->get_store_key();
          LOG_ERROR(
              "DiskCacheStore dual-CRC32C corruption detected on page ` "
              "(len=`, err=`); evicting corrupt cache file for clean remote refetch",
              pidx, verify_len, static_cast<int>(vr));
          break;
        }
        DiskCachePageCrcVerifier::global_pages_verified().fetch_add(
            1, std::memory_order_relaxed);
      }
    }
  }
  if (corrupt_detected) {
    // P20 (P0-6) + P41-14: Evict the corrupted local backing file under WLOCK
    // and immediately reopen a fresh store so subsequent refills heal cleanly
    // instead of wedging acquire_write_buffer() on -ENOSPC.
    photon::scoped_rwlock wl(store_lock_, photon::WLOCK);
    page_crcs_.clear_and_unlink_sidecar();
    if (local_store_ != nullptr &&
        local_store_->get_store_key() == corrupt_store_key) {
      auto cache_pool = get_env()->get_disk_cache_pool();
      DO_DISKCACHE_REQUEST(this, cache_pool->evict, corrupt_store_key);
      release_store();
      DiskCachePageCrcVerifier::global_corrupt_blocks_evicted().fetch_add(
          1, std::memory_order_relaxed);
      (void)reopen_after_evict_locked();
    }
    return -ENOENT;
  }
  return result_size;
}

std::pair<off_t, size_t> DiskCacheStore::query_refill_range(off_t offset,
                                                            size_t count) {
  photon::scoped_rwlock l(store_lock_, photon::RLOCK);
  if (unlikely(local_store_ == nullptr)) return {offset, count};

  return DO_DISKCACHE_REQUEST(this, local_store_->queryRefillRange, offset,
                              count);
}

void DiskCacheStore::drop(const CacheKey &key, bool /* force */) {
  photon::scoped_rwlock l(store_lock_, photon::WLOCK);
  ++store_generation_;
  page_crcs_.clear_and_unlink_sidecar();
  if (likely(local_store_ != nullptr)) {
    auto cache_pool = get_env()->get_disk_cache_pool();
    DO_DISKCACHE_REQUEST(this, cache_pool->evict,
                         local_store_->get_store_key());
    release_store();
  }

  auto ret = init(key);
  if (unlikely(ret != 0)) {
    LOG_ERROR("Failed to reopen disk cache for `, ret `", key.object_key, ret);
    return;
  }
  LOG_DEBUG("Reopen disk cache for `", key.object_key);
}

int DiskCacheStore::acquire_write_buffer(RangeBuffer &range_buffer) {
  bool need_reopen = false;
  {
    photon::scoped_rwlock l(store_lock_, photon::RLOCK);
    if (likely(local_store_ != nullptr)) {
      range_buffer.token = local_store_->get_store_key();
      range_buffer.store_generation = store_generation_;
    } else {
      need_reopen = true;
    }
  }
  if (unlikely(need_reopen)) {
    photon::scoped_rwlock wl(store_lock_, photon::WLOCK);
    if (local_store_ == nullptr && !reopen_after_evict_locked()) {
      return -ENOSPC;
    }
    range_buffer.token = local_store_->get_store_key();
    range_buffer.store_generation = store_generation_;
  }
  auto pool = cache_->memory_pool_;
  auto block_size = cache_->block_size();
  auto block_num = (range_buffer.count + block_size - 1) / block_size;
  if (unlikely(block_num == 0)) return 0;
  auto alloc_ptrs = pool->allocate(block_num);
  if (unlikely(alloc_ptrs.size() != block_num)) {
    pool->deallocate(alloc_ptrs);
    // P35-4: Fall back to page-aligned MemfdAlignedPool for single-block writes
    // under FixedBlockMemoryPool saturation without polluting malloc arenas.
    MemfdAlignedPool::Buffer mbuf;
    if (block_num == 1 && range_buffer.count <= cache_->memfd_pool_.stats().block_size &&
        cache_->memfd_pool_.acquire(&mbuf) && mbuf.ptr != nullptr) {
      range_buffer.from_memfd_pool = true;
      range_buffer.memfd_fd = mbuf.memfd;
      range_buffer.memfd_size = mbuf.size;
      range_buffer.buffer.resize(1);
      range_buffer.buffer[0] = {mbuf.ptr, range_buffer.count};
      return 0;
    }
    return -ENOSPC;
  }

  range_buffer.from_memfd_pool = false;
  range_buffer.memfd_fd = -1;
  range_buffer.memfd_size = 0;
  range_buffer.buffer.resize(block_num);
  for (size_t i = 0; i < block_num; ++i) {
    range_buffer.buffer[i] = {alloc_ptrs[i], block_size};
  }
  size_t last_iov_len = range_buffer.count - (block_num - 1) * block_size;
  range_buffer.buffer.back().iov_len = last_iov_len;
  return 0;
}

void DiskCacheStore::release_write_buffer(const RangeBuffer &range_buffer,
                                          bool evict) {
  auto &buffer = range_buffer.buffer;
  DEFER({
    if (range_buffer.from_memfd_pool && buffer.iovcnt() == 1) {
      MemfdAlignedPool::Buffer mbuf;
      mbuf.ptr = buffer[0].iov_base;
      mbuf.size = range_buffer.memfd_size;
      mbuf.memfd = range_buffer.memfd_fd;
      cache_->memfd_pool_.release(mbuf);
    } else {
      std::vector<char *> free_ptrs;
      free_ptrs.reserve(buffer.iovcnt());
      for (size_t i = 0; i < buffer.iovcnt(); ++i) {
        free_ptrs.push_back(static_cast<char *>(buffer[i].iov_base));
      }
      cache_->memory_pool_->deallocate(free_ptrs);
    }
  });

  if (evict) return;
  bool is_write_canary = false;
  if (cache_ &&
      cache_->cache_bypass_.should_bypass(
          clouddrive::LayeredCacheBypass::Lane::kWrite, range_buffer.token)) {
    // P37-6: Opportunistic write canary probe so level-10 bypass recovers
    // cleanly once local NVMe/SSD health returns.
    if (cache_->cache_bypass_.should_run_canary(
            clouddrive::LayeredCacheBypass::Lane::kWrite)) {
      is_write_canary = true;
    } else {
      return;
    }
  }

  if (serialize_writes_) write_mutex_.lock();
  DEFER(if (serialize_writes_) write_mutex_.unlock());

  photon::scoped_rwlock l(store_lock_, photon::RLOCK);
  if (unlikely(local_store_ == nullptr) ||
      range_buffer.token != local_store_->get_store_key() ||
      range_buffer.store_generation != store_generation_) {
    LOG_DEBUG("Skip stale disk cache write, offset: `, count: `",
              range_buffer.offset, range_buffer.count);
    return;
  }

  // P41-14 + P64 (G63-P0-10): Batch-invalidate touched page_crcs_ in ONE
  // sidecar append BEFORE issuing do_pwritev2() and track concurrent libaio
  // write ranges so overlapping writers cannot commit stale CRCs over newer
  // bytes.
  const uint64_t start_off = static_cast<uint64_t>(range_buffer.offset);
  const size_t total_len = buffer.sum();
  uint64_t my_write_id = 0;
  if (total_len > 0) {
    constexpr uint64_t kPg = DiskCachePageCrcVerifier::kDefaultPageSize;
    const uint64_t first_pg = start_off / kPg;
    const uint64_t last_pg = (start_off + total_len - 1ULL) / kPg;
    const uint64_t end_off = start_off + total_len;
    {
      std::lock_guard<std::mutex> awk(active_writes_mu_);
      my_write_id = next_active_write_id_++;
      bool ov = false;
      for (auto &aw : active_writes_) {
        if (aw.start < end_off && start_off < aw.end) {
          aw.overlapped = true;
          ov = true;
        }
      }
      active_writes_.push_back(ActiveWriteRange{my_write_id, start_off, end_off,
                                                ov});
    }
    if (first_pg <= std::numeric_limits<uint32_t>::max()) {
      const uint32_t capped_last = static_cast<uint32_t>(
          std::min<uint64_t>(last_pg, std::numeric_limits<uint32_t>::max()));
      page_crcs_.erase_range(static_cast<uint32_t>(first_pg), capped_last);
    }
  }
  auto finish_active_write = [&]() -> bool {
    if (my_write_id == 0) return false;
    std::lock_guard<std::mutex> awk(active_writes_mu_);
    bool ov = false;
    for (auto it = active_writes_.begin(); it != active_writes_.end(); ++it) {
      if (it->id == my_write_id) {
        ov = it->overlapped;
        active_writes_.erase(it);
        break;
      }
    }
    return ov;
  };
  bool write_finished = false;
  DEFER({
    if (!write_finished) (void)finish_active_write();
  });

  const auto wr_t0 = std::chrono::steady_clock::now();
  // P64 (G63-P0-10): Capture errno on the exact executing vCPU thread inside
  // DO_DISKCACHE_REQUEST (previously read caller thread's stale errno under libaio).
  int saved_errno = 0;
  auto do_wr_fn = [&]() {
    auto r = local_store_->do_pwritev2(buffer.iovec(), buffer.iovcnt(),
                                       range_buffer.offset, 0);
    if (r != static_cast<ssize_t>(total_len)) {
      saved_errno = errno;
    }
    return r;
  };
  auto ret = DO_DISKCACHE_REQUEST(this, do_wr_fn);
  const bool had_overlap = finish_active_write();
  write_finished = true;
  const uint64_t wr_us = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - wr_t0)
          .count());
  if (cache_) {
    const bool wr_ok = (ret == static_cast<ssize_t>(buffer.sum()));
    if (is_write_canary) {
      cache_->cache_bypass_.record_canary_result(
          clouddrive::LayeredCacheBypass::Lane::kWrite, wr_ok, wr_us);
    } else {
      cache_->cache_bypass_.record(
          clouddrive::LayeredCacheBypass::Lane::kWrite, wr_ok, wr_us);
    }
  }
  if (ret != static_cast<ssize_t>(buffer.sum())) {
    static diagnostic_log::ThrottledErrorGate s_disk_wr_gate(10000, 256);
    uint64_t occ = 0;
    if (s_disk_wr_gate.should_log(&occ)) {
      LOG_WARN("Failed to write buffer, offset: `, count: `, ret: `, errno: `, occ: `",
               range_buffer.offset, range_buffer.count, ret, saved_errno, occ);
    }
  } else if (ret > 0 && had_overlap) {
    // Concurrent overlapping libaio writer raced with this write: re-erase the
    // touched range rather than risking publishing a stale CRC over newer data.
    constexpr uint64_t kPg = DiskCachePageCrcVerifier::kDefaultPageSize;
    const uint64_t first_pg = start_off / kPg;
    const uint64_t last_pg = (start_off + total_len - 1ULL) / kPg;
    if (first_pg <= std::numeric_limits<uint32_t>::max()) {
      const uint32_t capped_last = static_cast<uint32_t>(
          std::min<uint64_t>(last_pg, std::numeric_limits<uint32_t>::max()));
      page_crcs_.erase_range(static_cast<uint32_t>(first_pg), capped_last);
    }
  } else if (ret > 0) {
    // P19 (P2-1) / P20 (P0-6) / P55 (P3-13): Guard 64-bit page index against
    // uint32_t wrap on >16 TiB sparse files.
    constexpr size_t kPg = DiskCachePageCrcVerifier::kDefaultPageSize;
    uint64_t cur_off = static_cast<uint64_t>(range_buffer.offset);
    std::vector<DiskCachePageHeader> batch;
    for (size_t i = 0; i < buffer.iovcnt(); ++i) {
      const char *base = static_cast<const char *>(buffer[i].iov_base);
      size_t len = buffer[i].iov_len;
      size_t p = 0;
      if ((cur_off % kPg) != 0) {
        uint64_t pg64 = cur_off / kPg;
        if (pg64 <= std::numeric_limits<uint32_t>::max()) {
          page_crcs_.erase(static_cast<uint32_t>(pg64));
        }
        size_t skip = kPg - (cur_off % kPg);
        if (skip >= len) {
          cur_off += len;
          continue;
        }
        p += skip;
        cur_off += skip;
      }
      while (p + kPg <= len) {
        uint64_t pg64 = cur_off / kPg;
        if (pg64 <= std::numeric_limits<uint32_t>::max()) {
          uint32_t pidx = static_cast<uint32_t>(pg64);
          batch.push_back(DiskCachePageCrcVerifier::build_header(
              pidx, base + p, static_cast<uint32_t>(kPg)));
          DiskCachePageCrcVerifier::global_pages_hashed().fetch_add(
              1, std::memory_order_relaxed);
        }
        p += kPg;
        cur_off += kPg;
      }
      if (p < len) {
        const size_t tail_len = len - p;
        const uint64_t pg64 = cur_off / kPg;
        if (pg64 <= std::numeric_limits<uint32_t>::max()) {
          const uint32_t pidx = static_cast<uint32_t>(pg64);
          if (actual_size_ > 0 && cur_off + tail_len == actual_size_) {
            batch.push_back(DiskCachePageCrcVerifier::build_header(
                pidx, base + p, static_cast<uint32_t>(tail_len)));
            DiskCachePageCrcVerifier::global_pages_hashed().fetch_add(
                1, std::memory_order_relaxed);
          } else {
            page_crcs_.erase(pidx);
          }
        }
        cur_off += tail_len;
      }
    }
    if (!batch.empty()) {
      page_crcs_.put_batch(batch, /*persist=*/true);
    }
  }
}

DiskCache::~DiskCache() {
  RELEASE_ASSERT(ref_cnt_ == 0);
  RELEASE_ASSERT(cache_store_ == nullptr);
}

CacheHandle *DiskCache::get(const CacheKey &key) {
  std::lock_guard<std::mutex> l(mtx_);
  if (cache_store_ == nullptr) {
    cache_store_ = new DiskCacheStore(this);
    auto ret = cache_store_->init(key);

    if (unlikely(ret != 0)) {
      LOG_ERROR("Failed to init disk cache for `, ret: `", key.object_key, ret);
      delete cache_store_;
      cache_store_ = nullptr;
      return nullptr;
    }
  }
  ++ref_cnt_;
  return new CacheHandle(cache_store_, &range_lock_);
}

bool DiskCache::drop(const CacheKey &key) {
  std::lock_guard<std::mutex> l(mtx_);
  if (cache_store_ == nullptr) return false;
  cache_store_->drop(key);
  return true;
}

void DiskCache::release(CacheHandle *h, uint64_t count) {
  delete h;
  DiskCacheStore *cache_ptr = nullptr;
  {
    std::lock_guard<std::mutex> l(mtx_);
    if (cache_store_ != nullptr) {
      RELEASE_ASSERT(ref_cnt_ > 0);
      if (--ref_cnt_ == 0) {
        // Transfer pointer ownership to local variable for destruction
        // outside the lock.
        cache_ptr = cache_store_;
        cache_store_ = nullptr;
      }
    }
  }

  if (cache_ptr != nullptr) {
    delete cache_ptr;
  }
}

}  // namespace OssFileSystem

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

#include "local_fs_tier.h"

#include <errno.h>

#include <algorithm>
#include <cstring>

#include "common/logger.h"

namespace OssFileSystem {
namespace tiered_cache {

LocalFsTier::LocalFsTier(Options opts)
    : opts_(std::move(opts)), owns_media_(true) {
  reset_access_sketch();
}

LocalFsTier::LocalFsTier(std::shared_ptr<ShmFileCache> mem,
                         std::shared_ptr<LocalSsdTier> ssd,
                         bool promote_ssd_to_mem,
                         bool demote_mem_to_ssd_on_evict, uint64_t block_size,
                         bool async_ssd_writeback,
                         uint32_t ssd_admit_min_hits,
                         uint32_t ssd_backpressure_high_watermark_pct)
    : owns_media_(false), mem_(std::move(mem)), ssd_(std::move(ssd)) {
  opts_.enable_mem = (mem_ != nullptr);
  opts_.enable_ssd = (ssd_ != nullptr);
  opts_.promote_ssd_to_mem = promote_ssd_to_mem;
  opts_.demote_mem_to_ssd_on_evict = demote_mem_to_ssd_on_evict;
  opts_.async_ssd_writeback = async_ssd_writeback;
  opts_.ssd_admit_min_hits = ssd_admit_min_hits > 0 ? ssd_admit_min_hits : 1u;
  opts_.ssd_backpressure_high_watermark_pct =
      std::min<uint32_t>(100u, ssd_backpressure_high_watermark_pct);
  opts_.block_size = block_size > 0 ? block_size : 1024ULL * 1024;
  reset_access_sketch();
}

LocalFsTier::~LocalFsTier() { stop_async_ssd_writer(/*drain=*/true); }

std::string LocalFsTier::make_path_key(std::string_view scope,
                                       std::string_view path) {
  std::string out;
  out.reserve(scope.size() + 1 + path.size());
  out.append(scope);
  out.push_back('|');
  out.append(path);
  return out;
}

uint8_t LocalFsTier::record_access_sketch(const TierCacheKey &key) {
  const uint64_t ops = ssd_admit_ops_.fetch_add(1, std::memory_order_relaxed);
  if (ops > 0 && (ops % 32768ULL) == 0) {
    for (auto &slot : ssd_admit_sketch_) {
      uint8_t v = slot.load(std::memory_order_relaxed);
      if (v > 0) slot.store(static_cast<uint8_t>(v >> 1), std::memory_order_relaxed);
    }
  }
  const auto ph = key.path_hash128();
  uint64_t h = ph.first ^ (ph.second * 0x9E3779B97F4A7C15ULL) ^
               (key.block_index * 0xBF58476D1CE4E5B9ULL);
  h ^= h >> 33;
  h *= 0xFF51AFD7ED558CCDULL;
  h ^= h >> 33;
  const size_t b0 = static_cast<size_t>(h & (kAdmitSketchBuckets - 1));
  const size_t b1 = static_cast<size_t>((h >> 17) & (kAdmitSketchBuckets - 1));
  auto bump = [](std::atomic<uint8_t> &s) -> uint8_t {
    uint8_t cur = s.load(std::memory_order_relaxed);
    if (cur >= 3) return 3;
    uint8_t next = static_cast<uint8_t>(cur + 1);
    (void)s.compare_exchange_weak(cur, next, std::memory_order_relaxed);
    return next;
  };
  const uint8_t c0 = bump(ssd_admit_sketch_[b0]);
  const uint8_t c1 = bump(ssd_admit_sketch_[b1]);
  return std::min(c0, c1);
}

void LocalFsTier::reset_access_sketch() {
  for (auto &slot : ssd_admit_sketch_) {
    slot.store(0, std::memory_order_relaxed);
  }
  ssd_admit_ops_.store(0, std::memory_order_relaxed);
}

void LocalFsTier::enqueue_async_ssd_write(const TierCacheKey &key,
                                          const void *data, size_t len,
                                          uint8_t sketch_hits) {
  if (!ssd_enabled() || !data || len == 0) return;
  const std::string pkey = make_path_key(key.scope, key.path);
  {
    std::lock_guard<std::mutex> lk(ssd_wb_mu_);
    if (ssd_wb_stopping_) return;
    // Soft high-watermark backpressure: when queue utilization crosses the
    // high watermark (default 75%), skip single-pass cold scan blocks
    // (sketch_hits < 2) so revisited hot blocks retain the upper 25% headroom
    // and NVMe write amplification stays bounded.
    if (opts_.ssd_backpressure_high_watermark_pct < 100 &&
        opts_.async_ssd_max_queued_bytes > 0 && sketch_hits < 2) {
      const size_t high_wm =
          (opts_.async_ssd_max_queued_bytes / 100ULL) *
              opts_.ssd_backpressure_high_watermark_pct +
          ((opts_.async_ssd_max_queued_bytes % 100ULL) *
           opts_.ssd_backpressure_high_watermark_pct) /
              100ULL;
      if (ssd_wb_queued_bytes_ >= high_wm) {
        ssd_backpressure_skips_.fetch_add(1, std::memory_order_relaxed);
        ssd_admission_skips_.fetch_add(1, std::memory_order_relaxed);
        return;
      }
    }
    if (ssd_wb_queued_bytes_ + len > opts_.async_ssd_max_queued_bytes) {
      ssd_async_writes_dropped_.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    SsdWriteTask task;
    task.key = key;
    task.payload.assign(static_cast<const char *>(data), len);
    task.clear_epoch = ssd_wb_clear_epoch_;
    auto it = ssd_wb_path_epochs_.find(pkey);
    task.path_epoch = (it != ssd_wb_path_epochs_.end()) ? it->second : 0;
    task.path_key = pkey;
    ssd_wb_queued_bytes_ += len;
    ssd_wb_queue_.push_back(std::move(task));
    ssd_async_writes_queued_.fetch_add(1, std::memory_order_relaxed);
    if (!ssd_wb_started_) {
      ssd_wb_started_ = true;
      ssd_wb_thread_ = std::thread(&LocalFsTier::ssd_wb_worker_loop, this);
    }
  }
  ssd_wb_cv_.notify_one();
}

void LocalFsTier::ssd_wb_worker_loop() {
  static constexpr size_t kMaxBatchItems = 8;
  while (true) {
    std::vector<SsdWriteTask> batch;
    batch.reserve(kMaxBatchItems);
    {
      std::unique_lock<std::mutex> lk(ssd_wb_mu_);
      ssd_wb_cv_.wait(lk, [this]() {
        return ssd_wb_stopping_ || !ssd_wb_queue_.empty();
      });
      if (ssd_wb_queue_.empty()) {
        if (ssd_wb_stopping_) break;
        continue;
      }
      while (!ssd_wb_queue_.empty() && batch.size() < kMaxBatchItems) {
        SsdWriteTask task = std::move(ssd_wb_queue_.front());
        ssd_wb_queue_.pop_front();
        if (ssd_wb_queued_bytes_ >= task.payload.size()) {
          ssd_wb_queued_bytes_ -= task.payload.size();
        } else {
          ssd_wb_queued_bytes_ = 0;
        }
        auto pit = ssd_wb_path_epochs_.find(task.path_key);
        const uint64_t cur_pe =
            (pit != ssd_wb_path_epochs_.end()) ? pit->second : 0;
        if (task.clear_epoch != ssd_wb_clear_epoch_ ||
            task.path_epoch != cur_pe) {
          continue;  // stale item superseded by clear/invalidate
        }
        ssd_wb_inflight_path_keys_.insert(task.path_key);
        batch.push_back(std::move(task));
      }
      if (!batch.empty()) {
        ssd_wb_busy_ = true;
      }
    }
    if (!batch.empty() && ssd_) {
      if (batch.size() == 1) {
        (void)ssd_->put_block(batch[0].key, batch[0].payload.data(),
                              batch[0].payload.size(), nullptr);
      } else {
        std::vector<engine::BlockWriteItem> items;
        items.reserve(batch.size());
        for (const auto &t : batch) {
          engine::BlockWriteItem it;
          it.key = t.key;
          it.data = t.payload.data();
          it.len = t.payload.size();
          it.ctx = nullptr;
          items.push_back(std::move(it));
        }
        (void)ssd_->put_blocks_batch(items);
      }
      ssd_async_writes_completed_.fetch_add(batch.size(),
                                            std::memory_order_relaxed);
    }
    {
      std::lock_guard<std::mutex> lk(ssd_wb_mu_);
      ssd_wb_busy_ = false;
      ssd_wb_inflight_path_keys_.clear();
    }
    ssd_wb_done_cv_.notify_all();
  }
}

void LocalFsTier::flush_async_ssd() {
  std::unique_lock<std::mutex> lk(ssd_wb_mu_);
  ssd_wb_done_cv_.wait(lk, [this]() {
    return ssd_wb_queue_.empty() && !ssd_wb_busy_;
  });
}

void LocalFsTier::stop_async_ssd_writer(bool drain) {
  std::thread th;
  {
    std::lock_guard<std::mutex> lk(ssd_wb_mu_);
    if (!drain) {
      ssd_wb_queue_.clear();
      ssd_wb_queued_bytes_ = 0;
      ++ssd_wb_clear_epoch_;
    }
    ssd_wb_stopping_ = true;
    if (ssd_wb_started_) {
      th = std::move(ssd_wb_thread_);
      ssd_wb_started_ = false;
    }
  }
  ssd_wb_cv_.notify_all();
  if (th.joinable()) th.join();
}

int LocalFsTier::init() {
  if (owns_media_) {
    if (opts_.enable_mem && !mem_) {
      auto mopts = opts_.mem_opts;
      if (mopts.block_size == 0) mopts.block_size = opts_.block_size;
      auto shm = std::make_shared<ShmFileCache>(std::move(mopts));
      int rc = shm->init();
      if (rc == 0) {
        mem_ = std::move(shm);
      } else {
        LOG_WARN("LocalFsTier mem (SHM) failed to init (rc=`)", rc);
        if (!opts_.enable_ssd) return rc;
      }
    }
    if (opts_.enable_ssd && !ssd_ &&
        (!opts_.ssd_opts.dir.empty() || !opts_.ssd_opts.device_path.empty() ||
         opts_.ssd_opts.io_engine == storage::StorageIoEngineKind::kMemory)) {
      auto dopts = opts_.ssd_opts;
      if (dopts.block_size == 0) dopts.block_size = opts_.block_size;
      auto ssd = std::make_shared<LocalSsdTier>(std::move(dopts));
      int rc = ssd->init();
      if (rc == 0) {
        ssd_ = std::move(ssd);
      } else {
        LOG_WARN("LocalFsTier ssd/file failed to init at ` (rc=`)",
                 opts_.ssd_opts.dir, rc);
        if (!mem_) return rc;
      }
    }
  }
  if (opts_.demote_mem_to_ssd_on_evict) {
    wire_mem_to_ssd_demotion();
  }
  return 0;
}

void LocalFsTier::wire_mem_to_ssd_demotion() {
  if (!mem_ || !ssd_) return;
  std::weak_ptr<LocalSsdTier> weak_ssd = ssd_;
  const uint64_t bs =
      opts_.block_size > 0 ? opts_.block_size : mem_->block_size();
  mem_->set_evict_demote_callback(
      [weak_ssd, bs](const ShmFileCache::EvictedBlock &ev) {
        auto ssd = weak_ssd.lock();
        if (!ssd || ev.path.empty() || ev.payload.empty()) return;
        TierCacheKey k;
        k.scope = ev.scope;
        k.path = ev.path;
        k.version = ev.version;
        k.file_size = ev.file_size;
        k.block_size = bs;
        k.block_index = ev.block_index;
        if (!ssd->contains_block(k)) {
          (void)ssd->put_block(k, ev.payload.data(), ev.payload.size());
        }
      });
}

ssize_t LocalFsTier::open_cached_range_fd(const TierCacheKey &key,
                                          uint64_t offset, size_t count,
                                          int *fd_out, off_t *fd_off_out) {
  if (!ssd_) return -ENOENT;
  return ssd_->open_cached_range_fd(key, offset, count, fd_out, fd_off_out);
}

int LocalFsTier::open_fully_cached_fd(const TierCacheKey &key, int *fd_out) {
  if (!ssd_) return -ENOENT;
  return ssd_->open_fully_cached_fd(key, fd_out);
}

std::string LocalFsTier::mode_description() const {
  const bool m = mem_enabled();
  const bool s = ssd_enabled();
  if (m && s) return "local(mem,ssd)";
  if (m) return "local(mem)";
  if (s) return "local(ssd)";
  return "local(off)";
}

ssize_t LocalFsTier::read_block(const TierCacheKey &key,
                                uint64_t offset_in_block, void *dst, size_t len,
                                TierReadContext *ctx) {
  if (!dst) return -EINVAL;
  if (len == 0) return 0;

  if (ssd_enabled() && (opts_.ssd_admit_min_hits > 1 ||
                        opts_.ssd_backpressure_high_watermark_pct < 100)) {
    (void)record_access_sketch(key);
  }

  // 1. Probe Local Mem (SHM) first unless bypassed — works for both
  // read-write owner instances and lock-free cross-process read-only
  // ShortCircuit attachments (`--shm_cache_read_only`).
  if (mem_enabled() && (!ctx || !ctx->bypass_local_mem)) {
    TierReadContext mctx = ctx ? *ctx : TierReadContext{};
    ssize_t n = mem_->read_block(key, offset_in_block, dst, len, &mctx);
    if (n >= 0) {
      if (ctx) {
        ctx->hit_tier = CacheTierKind::kLocalShmMem;
        ctx->resolved_version =
            !mctx.resolved_version.empty() ? mctx.resolved_version : key.version;
      }
      return n;
    }
  }

  // 2. Probe Local SSD/File second unless bypassed; promote full block into
  // Local Mem on SSD hit when configured.
  if (ssd_enabled() && (!ctx || !ctx->bypass_local_ssd)) {
    const uint64_t full_blk_len = key.expected_block_len();
    const bool want_promote =
        mem_enabled() && mem_->is_writable_cache() && opts_.promote_ssd_to_mem &&
        (!ctx || (!ctx->bypass_local_mem && ctx->populate_on_miss));

    if (want_promote && full_blk_len > 0 &&
        (offset_in_block != 0 || len < full_blk_len)) {
      std::string full_buf(static_cast<size_t>(full_blk_len), '\0');
      TierReadContext sctx = ctx ? *ctx : TierReadContext{};
      ssize_t n =
          ssd_->read_block(key, 0, full_buf.data(), full_buf.size(), &sctx);
      if (n >= static_cast<ssize_t>(offset_in_block)) {
        size_t avail = std::min<size_t>(
            len, static_cast<size_t>(n) - static_cast<size_t>(offset_in_block));
        std::memcpy(dst, full_buf.data() + offset_in_block, avail);
        (void)mem_->put_block(key, full_buf.data(), static_cast<size_t>(n), ctx);
        if (ctx) {
          ctx->hit_tier = CacheTierKind::kLocalSsdFile;
          ctx->resolved_version =
              !sctx.resolved_version.empty() ? sctx.resolved_version : key.version;
        }
        return static_cast<ssize_t>(avail);
      }
      return -ENOENT;
    }

    TierReadContext sctx = ctx ? *ctx : TierReadContext{};
    ssize_t n = ssd_->read_block(key, offset_in_block, dst, len, &sctx);
    if (n < 0) {
      // Linearizable read-your-own-writes when L2 SSD write-behind is still
      // queued in flight (e.g. caller immediately switched to local(ssd) or
      // bypassed L1 SHM right after a cold backfill!).
      bool has_pending = false;
      {
        std::lock_guard<std::mutex> lk(ssd_wb_mu_);
        has_pending = (!ssd_wb_queue_.empty() || ssd_wb_busy_);
      }
      if (has_pending) {
        flush_async_ssd();
        n = ssd_->read_block(key, offset_in_block, dst, len, &sctx);
      }
    }
    if (n >= 0) {
      if (want_promote && offset_in_block == 0 &&
          static_cast<uint64_t>(n) == full_blk_len) {
        (void)mem_->put_block(key, dst, static_cast<size_t>(n), ctx);
      }
      if (ctx) {
        ctx->hit_tier = CacheTierKind::kLocalSsdFile;
        ctx->resolved_version =
            !sctx.resolved_version.empty() ? sctx.resolved_version : key.version;
      }
      return n;
    }
  }

  return -ENOENT;
}

int LocalFsTier::put_block(const TierCacheKey &key, const void *data,
                           size_t len, const TierReadContext *ctx) {
  if (!data || len == 0) return -EINVAL;
  bool any_ok = false;
  bool mem_ok = false;
  int last_err = -ENOENT;

  // 1. Write L1 SHM first (sub-millisecond in-memory path).
  if (mem_enabled() && mem_->is_writable_cache() &&
      (!ctx || !ctx->bypass_local_mem)) {
    int rc = mem_->put_block(key, data, len, ctx);
    if (rc == 0) {
      any_ok = true;
      mem_ok = true;
    } else {
      last_err = rc;
    }
  }

  // 2. Write L2 Local SSD/File: when L1 SHM already absorbed the block, apply
  //    optional 2Q/2-hit L2 admission control and async write-behind with
  //    high-watermark backpressure so cold single-pass scans never cause NVMe
  //    write amplification or stall foreground FUSE reads!
  if (ssd_enabled() && (!ctx || (!ctx->bypass_local_ssd &&
                                 !ctx->sse_c_no_disk_persist))) {
    const uint8_t hits =
        (mem_ok && (opts_.ssd_admit_min_hits > 1 ||
                    opts_.ssd_backpressure_high_watermark_pct < 100))
            ? record_access_sketch(key)
            : static_cast<uint8_t>(opts_.ssd_admit_min_hits);
    if (mem_ok && opts_.ssd_admit_min_hits > 1 &&
        hits < opts_.ssd_admit_min_hits) {
      ssd_admission_skips_.fetch_add(1, std::memory_order_relaxed);
      any_ok = true;
    } else if (mem_ok && opts_.async_ssd_writeback) {
      enqueue_async_ssd_write(key, data, len, hits);
      any_ok = true;
    } else {
      int rc = ssd_->put_block(key, data, len, ctx);
      if (rc == 0) {
        any_ok = true;
      } else {
        last_err = rc;
      }
    }
  }
  return any_ok ? 0 : last_err;
}

bool LocalFsTier::contains_block(const TierCacheKey &key) const {
  if (mem_enabled() && mem_->contains_block(key)) return true;
  if (ssd_enabled() && ssd_->contains_block(key)) return true;
  return false;
}

void LocalFsTier::invalidate_file(std::string_view scope, std::string_view path,
                                  std::string_view version) {
  const std::string pkey = make_path_key(scope, path);
  {
    std::unique_lock<std::mutex> lk(ssd_wb_mu_);
    ssd_wb_path_epochs_[pkey] += 1;
    if (ssd_wb_path_epochs_.size() > 4096) ssd_wb_path_epochs_.clear();
    // Drop any queued async SSD writes for this file before invalidating SSD.
    for (auto it = ssd_wb_queue_.begin(); it != ssd_wb_queue_.end();) {
      if (it->path_key == pkey) {
        if (ssd_wb_queued_bytes_ >= it->payload.size()) {
          ssd_wb_queued_bytes_ -= it->payload.size();
        } else {
          ssd_wb_queued_bytes_ = 0;
        }
        it = ssd_wb_queue_.erase(it);
      } else {
        ++it;
      }
    }
    // Wait for any in-flight SSD write on this exact file to finish so it
    // cannot resurrect stale bytes after ssd_->invalidate_file().
    ssd_wb_done_cv_.wait(lk, [this, &pkey]() {
      return !ssd_wb_busy_ || ssd_wb_inflight_path_keys_.count(pkey) == 0;
    });
  }
  if (mem_) mem_->invalidate_file(scope, path, version);
  if (ssd_) ssd_->invalidate_file(scope, path, version);
}

void LocalFsTier::clear() {
  {
    std::unique_lock<std::mutex> lk(ssd_wb_mu_);
    ssd_wb_queue_.clear();
    ssd_wb_queued_bytes_ = 0;
    ++ssd_wb_clear_epoch_;
    ssd_wb_done_cv_.wait(lk, [this]() { return !ssd_wb_busy_; });
  }
  reset_access_sketch();
  if (mem_) mem_->clear();
  if (ssd_) ssd_->clear();
}

std::vector<TierStatsSnapshot> LocalFsTier::sub_tier_stats() const {
  std::vector<TierStatsSnapshot> out;
  if (mem_) out.push_back(mem_->stats());
  if (ssd_) out.push_back(ssd_->stats());
  return out;
}

TierStatsSnapshot LocalFsTier::stats() const {
  TierStatsSnapshot agg;
  agg.kind = CacheTierKind::kLocalFs;
  agg.name = mode_description();
  agg.healthy = is_healthy();
  auto subs = sub_tier_stats();
  for (const auto &s : subs) {
    agg.capacity_bytes += s.capacity_bytes;
    agg.used_bytes += s.used_bytes;
    agg.entries += s.entries;
    agg.hits += s.hits;
    agg.misses += s.misses;
    agg.puts += s.puts;
    agg.evictions += s.evictions;
    agg.ttl_evictions += s.ttl_evictions;
    agg.errors += s.errors;
    agg.bypass_skips += s.bypass_skips;
    agg.bytes_read += s.bytes_read;
    agg.bytes_written += s.bytes_written;
    agg.crc_errors += s.crc_errors;
  }
  return agg;
}

}  // namespace tiered_cache
}  // namespace OssFileSystem

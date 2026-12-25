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

#include "file_reader.h"

#include <photon/common/callback.h>
#include <photon/common/iovector.h>

#include <cstring>
#include <limits>

#include "common/io_priority.h"
#include "error_codes.h"
#include "file.h"
#include "fs.h"
#include "mem_cache.h"
#include "metric/metrics.h"
#include "random_write_context.h"
#include "common/access_log.h"
#include "common/bandwidth_governor.h"
#include "common/op_amplification.h"
#include "smart_prefetch.h"

namespace OssFileSystem {

// Shared helper: reads a byte range directly from OSS via background request.
// Used by OssDirectReader and read_chunks_randwrite.
static ssize_t read_range_from_oss(OssFs *fs, std::string_view path, void *buf,
                                   size_t count, off_t offset) {
  iovec iov{buf, count};
  IOVector input(&iov, 1);
  ssize_t ret = PERFORM_BACKGROUND_OBJ_REQUEST(
      fs, get_object_range, path, input.iovec(), input.iovcnt(), offset);
  if (ret < 0) {
    LOG_ERROR("fail to read ` from oss, offset:`, size:`, ret: `", path, offset,
              count, ret);
  } else if (ret > 0) {
    const uint64_t mid = SharedPrefetchPool::mount_id_for_ptr(fs);
    BandwidthGovernor::global().account_foreground_for_mount(
        mid, static_cast<uint64_t>(ret));
  }
  return ret;
}

// Shared per-chunk read routing for files with an active random-write
// context. Dirty chunks are served from the writer's staging file; clean
// chunks are read directly from OSS using upload_path; holes beyond
// remote_size are zero-filled.
// Caller must hold the inode rlock.
static ssize_t read_chunks_randwrite(OssFs *fs, FileInode *inode, char *buf,
                                     size_t count, off_t offset,
                                     const std::string &upload_path) {
  // G71-P1-13: Guard negative offset and offset + count overflow.
  if (unlikely(offset < 0)) return -EINVAL;
  if (unlikely(count == 0)) return 0;
  if (unlikely(static_cast<uint64_t>(offset) >
               static_cast<uint64_t>(std::numeric_limits<off_t>::max()) -
                   count)) {
    return -EINVAL;
  }
  const uint64_t file_size = inode->attr.size;
  if (unlikely(offset >= static_cast<off_t>(file_size))) return 0;
  count = std::min(count, static_cast<size_t>(file_size - offset));

  auto *ctx = inode->rw_ctx;
  RELEASE_ASSERT(ctx);
  if (ctx->stream_eligible) {
    if (ctx->stream_ctx != nullptr) {
      // Streaming upload already flushed earlier chunks directly to remote;
      // cannot read back uncommitted stream until flush/close completes.
      return -EBUSY;
    }
    uint64_t pos_u = static_cast<uint64_t>(offset);
    size_t from_buf = 0;
    if (pos_u < ctx->stream_buf.size()) {
      from_buf = std::min<size_t>(
          count, static_cast<size_t>(ctx->stream_buf.size() - pos_u));
      memcpy(buf, ctx->stream_buf.data() + pos_u, from_buf);
    }
    if (from_buf < count) {
      memset(buf + from_buf, 0, count - from_buf);
    }
    return static_cast<ssize_t>(count);
  }
  const uint64_t chunk_size = ctx->chunks.chunk_size();
  uint64_t pos = static_cast<uint64_t>(offset);
  const uint64_t end = pos + count;
  size_t total_read = 0;

  auto advance_read_off = [&](size_t n) {
    buf += n;
    pos += n;
    total_read += n;
  };

  while (pos < end) {
    uint64_t cid = pos / chunk_size;
    uint64_t chunk_end = std::min((cid + 1) * chunk_size, end);
    size_t len = static_cast<size_t>(chunk_end - pos);

    if (ctx->chunks.is_dirty(cid)) {
      // DIRTY: read from staging file.
      ssize_t r;
      do {
        r = ::pread(ctx->staging_fd, buf, len, pos);
      } while (r < 0 && errno == EINTR);
      if (r < 0) {
        r = -errno;
        LOG_ERROR("read staging failed, nodeid `, off `, r `", inode->nodeid,
                  pos, r);
        return r;
      }
      if (static_cast<size_t>(r) != len) {
        LOG_ERROR("read staging short read, nodeid `, off `, count `, r `",
                  inode->nodeid, pos, len, r);
        return -EIO;
      }
      advance_read_off(static_cast<size_t>(r));  // r == len
    } else {
      // CLEAN: read the remote-backed part straight from OSS.
      uint64_t remote_end = std::min(chunk_end, ctx->remote_size);
      if (pos < remote_end) {
        size_t remote_len = static_cast<size_t>(remote_end - pos);
        ssize_t r = read_range_from_oss(fs, upload_path, buf, remote_len,
                                        static_cast<off_t>(pos));
        if (r < 0) {
          LOG_ERROR("read clean chunk from oss failed, nodeid `, off `, r `",
                    inode->nodeid, pos, r);
          return r;
        }
        // P37-9: Guard against remote truncation (r == 0 or short read) to
        // prevent infinite loop while holding inode_lock!
        if (r == 0) {
          LOG_WARN("read clean chunk hit unexpected EOF (remote truncated), "
                   "nodeid `, off `, want `",
                   inode->nodeid, pos, remote_len);
          return -ESTALE;
        }
        advance_read_off(static_cast<size_t>(r));
        if (static_cast<size_t>(r) < remote_len) {
          // Short remote read before expected remote_end: treat as remote
          // size shrinkage / stale metadata instead of silent zero-fill.
          return -ESTALE;
        }
      }
      // HOLE: beyond remote_size, zero-fill. e.g. remote_size == 10 MB, and
      // attr.size == 25 MB due to random_write (range 20-25 MB is dirty). Hole
      // range is 10-20 MB. Now read from 15 MB (pos), hole_start is 15 MB.
      uint64_t hole_start = std::max(pos, remote_end);
      if (hole_start < chunk_end) {
        size_t hole_len = static_cast<size_t>(chunk_end - hole_start);
        std::memset(buf, 0, hole_len);
        advance_read_off(hole_len);
      }
    }
  }
  return static_cast<ssize_t>(total_read);
}

OssReader::OssReader(FileInode *inode, std::string_view path)
    : inode_(inode), path_(path) {}

OssCachedReader::OssCachedReader(OssFs *fs, std::string_view path,
                                 FileInode *inode,
                                 std::shared_ptr<ICache> cache,
                                 CacheHandle *cache_handle)
    : OssReader(inode, path),
      EnableFilePrefetching<OssCachedReader>::EnableFilePrefetching(fs),
      remote_size_(inode->attr.size),
      mtime_(inode->attr.mtime),
      etag_(inode->etag),
      cache_(std::move(cache)),
      cache_handle_(cache_handle) {
  const size_t block_size = cache_->block_size();
  init_num_blocks_ =
      (fs_->options_.cache_refill_unit + block_size - 1) / block_size;

  // Defer reserving min_reserved_buffer_size_per_file until the first actual
  // do_pread() cache miss so O_WRONLY, FUSE_PASSTHROUGH, and scanner handles
  // consume zero SharedDataBufferPool blocks (H7).
  if (fs_->active_file_handles_.fetch_add(1) <
      fs_->options_.max_total_reserved_buffer_count) {
    if (fs_->options_.min_reserved_buffer_size_per_file > 0) {
      eligible_for_reserved_blocks_ = true;
    }
  }

  if (fs_->is_cloud_drive_mode() && fs_->bg_vcpu_env_.bg_obj_store_env &&
      fs_->bg_vcpu_env_.bg_obj_store_env->vcpu_num > 0 &&
      fs_->bg_vcpu_env_.bg_obj_store_env->obj_stores[0]) {
    size_t pref = fs_->bg_vcpu_env_.bg_obj_store_env->obj_stores[0]
                      ->preferred_random_refill_unit();
    if (pref > 0 && pref < fs_->options_.cache_refill_unit) {
      cloud_random_refill_unit_ = pref;
    }
  }
}

OssCachedReader::~OssCachedReader() {
  cancel_in_flight_prefetch(/*create_fresh=*/false);
  wait_prefetch_done();

  cache_->release(cache_handle_, total_blocks_);

  fs_->active_file_handles_.fetch_sub(1);
}

off_t OssCachedReader::get_remote_size() {
  SCOPED_LOCK(attr_lock_);
  return remote_size_;
}

bool OssCachedReader::refresh_attr_if_needed_and_drop_cache(off_t clean_size) {
  bool dropped = false;
  off_t new_remote_size = 0;
  {
    SCOPED_LOCK(attr_lock_);
    if (clean_size == -1) clean_size = inode_->attr.size;

    // The appendable clean boundary advances in lockstep with the ETag, so a
    // size advance implies a moved identity.
    if (unlikely(clean_size != remote_size_ ||
                 inode_->attr.mtime.tv_sec != mtime_.tv_sec ||
                 inode_->attr.mtime.tv_nsec != mtime_.tv_nsec ||
                 !inode_->etag.equals(etag_))) {
      remote_size_ = clean_size;
      mtime_ = inode_->attr.mtime;
      etag_ = inode_->etag;
      has_prev_pread_ = false;
      last_pread_end_ = 0;
      seq_pread_streak_ = 0;
      read_prefix_end_.store(0, std::memory_order_release);
      drop_cache();
      dropped = true;
      new_remote_size = clean_size;
    }
  }
  if (dropped) {
    // P64 (G63-P0-12): Cancel stale in-flight prefetch, bump prefetch_gen_,
    // and reset next_prefetch_off_ OUTSIDE attr_lock_ (reset_prefetch calls
    // get_path() which acquires attr_lock_) so concurrent pre-overwrite
    // prefetch cannot poison the refreshed cache!
    SCOPED_LOCK(prefetch_mutex_);
    seq_read_cnt_ = 0;
    next_read_off_ = 0;
    reset_prefetch(new_remote_size, 0);
    prefetch_feedback_.reset();
  }
  return dropped;
}

ssize_t OssCachedReader::do_pread(void *buf, size_t count, off_t offset,
                                  size_t refill_unit) {
  // G71-P0-18 + G71-P1-14: Capture feedback epoch once and record at most ONE
  // prefetch outcome per logical do_pread() call. Waiting on an in-flight
  // background fill (-EAGAIN) that resolves into a cache hit counts as a hit,
  // never polluting BandwidthGovernor with spurious misses!
  const uint64_t fb_epoch = prefetch_feedback_.current_epoch();
  bool outcome_recorded = false;
  uint64_t eagain_sleep_us = 100;
  const uint64_t fg_start_us = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
  auto record_once = [&](bool hit) {
    if (!outcome_recorded) {
      outcome_recorded = true;
      (void)prefetch_feedback_.record_outcome_if_epoch(fb_epoch, hit);
      BandwidthGovernor::global().record_prefetch_outcome(hit);
    }
  };
  auto sleep_on_eagain = [&]() {
    const uint64_t wait_start_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    {
      RequestStageTraceGuard qos_st(RequestStage38::kQosAdmission);
      AUTO_USLEEP(eagain_sleep_us);
    }
    const uint64_t wait_end_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    if (AccessLogStageAccumulator::is_active()) {
      const uint64_t overlap_us = compute_interval_overlap_us(
          fg_start_us, wait_end_us, wait_start_us, wait_end_us);
      AccessLogStageAccumulator::add(AccessLogStageAccumulator::Stage::kPrefetch,
                                     overlap_us);
    }
    eagain_sleep_us = std::min<uint64_t>(eagain_sleep_us * 2, 2000);
  };
again:
  ssize_t r = 0;
  {
    AccessLogStageAccumulator::ScopedTimer cache_t(
        AccessLogStageAccumulator::Stage::kCache);
    RequestStageTraceGuard blk_st(RequestStage38::kBlockCacheRead);
    ScopedRangeLock rl(*range_lock(), offset, count);
    r = cache_handle_->pread(static_cast<char *>(buf), offset, count);
  }

  if (r > 0) {
    RELEASE_ASSERT((size_t)r == count);
    record_once(true);
    return r;
  }
  if (r == -EAGAIN) {
    // Block write-lock held by an in-flight prefetch/refill: wait without
    // recording a miss or triggering eviction reset.
    sleep_on_eagain();
    goto again;
  }

  // P49 (P0-A18): Never read decrypted plaintext from cross-mount
  // SharedPrefetchPool when SSE-C encryption is active.
  const auto refill_offset = align_down(offset, refill_unit);
  if (!fs_->is_ssec_encrypted()) {
    AccessLogStageAccumulator::ScopedTimer pf_t(
        AccessLogStageAccumulator::Stage::kPrefetch);
    RequestStageTraceGuard pf_st(RequestStage38::kPrefetchPoolRead);
    const uint64_t mid = SharedPrefetchPool::mount_id_for_ptr(fs_);
    const uint64_t epoch =
        inode_->object_epoch.load(std::memory_order_acquire);
    if (SharedPrefetchPool::global().read_range(
            mid, get_path(), static_cast<uint64_t>(offset), buf, count,
            static_cast<uint64_t>(refill_offset), epoch)) {
      record_once(true);
      return static_cast<ssize_t>(count);
    }
  }

  ensure_initial_cache_blocks();

  auto refill_end = align_up(offset + count, refill_unit);
  auto refill_size =
      std::min(get_remote_size() - refill_offset, refill_end - refill_offset);
  ensure_cache_blocks_for_refill(refill_offset, refill_size);
  r = GET_BACKGROUND_OBJ_STORE_AND_PERFORM(
      fs_, do_refill_range, refill_offset, refill_size, count,
      static_cast<char *>(buf), offset, false);
  if (r == -EAGAIN) {
    // P34-4 + P58 (N-P1-05) + G71-P0-18: Wait on in-flight background fill
    // without polluting prefetch hit ratio or triggering eviction reset.
    sleep_on_eagain();
    goto again;
  }
  // True cache miss (foreground refill or fallback required): record once.
  record_once(false);
  detect_eviction_on_cache_miss(get_remote_size(), offset);
  if (is_refill_verify_error(r)) {
    // Verified GET found a stale path or a replaced object version.
    // Propagate as-is to OssFileHandle::pread, which owns the
    // path-refresh retry.
    return r;
  } else if (r == -ENOSPC) {
    // Cache unavailable: fall back to a direct GET through the same
    // verification hook as refill. Verification errors propagate to
    // OssFileHandle::pread exactly like the refill case.
    iovec iov{buf, count};
    auto direct_get = [&](IObjStore *store, int) {
      return do_verified_refill_get(store, &iov, 1,
                                    static_cast<uint64_t>(offset));
    };
    r = GET_BACKGROUND_OBJ_STORE_AND_PERFORM(fs_, direct_get, 0);
    if (r > 0) {
      const uint64_t mid = SharedPrefetchPool::mount_id_for_ptr(fs_);
      BandwidthGovernor::global().account_foreground_for_mount(
          mid, static_cast<uint64_t>(r));
    }
    if (r >= 0 && static_cast<size_t>(r) != count) {
      LOG_ERROR(
          "direct GET short read for file: `, nodeid: `, offset: `, expected: `, got: `",
          get_path(), inode_->nodeid, offset, count, r);
      r = -EIO;
    } else if (!is_refill_verify_error(r) && r < 0) {
      LOG_ERROR("fail to read file: `, nodeid: `, offset: `, count: `, r: `",
                get_path(), inode_->nodeid, offset, count, r);
    }
  } else if (r < 0) {
    // P38-3: Cancel speculative cold offset-0 prefetch when the foreground
    // offset-0 read itself fails so background workers don't waste bandwidth.
    if (offset == 0) {
      cancel_in_flight_prefetch(/*create_fresh=*/true);
    }
    LOG_ERROR("fail to read file: `, nodeid: `, offset: `, count: `, r: `",
              get_path(), inode_->nodeid, offset, count, r);
  }

  return r;
}

ssize_t OssCachedReader::pread_rlocked(void *buf, size_t count, off_t offset) {
  // P41-11: Refresh reader etag_/remote_size_ and drop stale cache when the
  // inode was refreshed after a mid-read ETag mismatch in WriteMode::Streaming
  // (previously returned -E_CONTINUE_READ without syncing, causing permanent -EIO).
  refresh_attr_if_needed_and_drop_cache();
  return -E_CONTINUE_READ;
}

ssize_t OssAppendableCachedReader::pread_rlocked(void *buf, size_t count,
                                                 off_t offset) {
  if (inode_->is_dirty) {
    auto r = read_from_appendable_dirty_inode(buf, count, offset);
    if (r != -E_NO_DIRTY_DATA) return r;
  } else {
    refresh_attr_if_needed_and_drop_cache();
  }
  return -E_CONTINUE_READ;
}

ssize_t OssRandWriterCachedReader::pread_rlocked(void *buf, size_t count,
                                                 off_t offset) {
  if (inode_->rw_ctx && inode_->is_dirty) {
    return read_chunks_randwrite(fs_, inode_, static_cast<char *>(buf), count,
                                 offset, inode_->rw_ctx->upload_path);
  }
  // File is not dirty; sync the anchor under inode rlock and return
  // -E_CONTINUE_READ so OssFileHandle::pread() performs the WAN download after
  // releasing inode_lock (avoiding blocking concurrent readdirplus/lookup/
  // invalidation on the same inode) (H4).
  refresh_attr_if_needed_and_drop_cache();
  return -E_CONTINUE_READ;
}

size_t OssCachedReader::select_refill_unit(off_t offset, size_t count) {
  const size_t base_unit = fs_->options_.cache_refill_unit;
  if (cloud_random_refill_unit_ == 0 ||
      cloud_random_refill_unit_ >= base_unit) {
    return base_unit;
  }
  SCOPED_LOCK(attr_lock_);
  const bool is_seq =
      has_prev_pread_ && offset >= last_pread_end_ &&
      static_cast<uint64_t>(offset - last_pread_end_) <=
          cloud_random_refill_unit_;
  if (is_seq) {
    if (seq_pread_streak_ < 4) seq_pread_streak_++;
  } else {
    seq_pread_streak_ = 0;
  }
  has_prev_pread_ = true;
  last_pread_end_ = offset + static_cast<off_t>(count);
  if (seq_pread_streak_ == 0) {
    return cloud_random_refill_unit_;
  }
  if (seq_pread_streak_ == 1) {
    return std::min(base_unit, cloud_random_refill_unit_ * 2);
  }
  return base_unit;
}

ssize_t OssCachedReader::pread(void *buf, size_t count, off_t offset) {
  // G71-P1-13: Guard negative offset and offset + count overflow.
  if (unlikely(offset < 0)) return -EINVAL;
  if (unlikely(count == 0)) return 0;
  if (unlikely(static_cast<uint64_t>(offset) >
               static_cast<uint64_t>(std::numeric_limits<off_t>::max()) -
                   count)) {
    return -EINVAL;
  }
  off_t remote_size = get_remote_size();
  if (unlikely(offset >= (int64_t)remote_size)) {
    return 0;
  }

  count = std::min(count, (size_t)remote_size - offset);
  // P64 (G63-P1-08): Consult per-handle CompatiblePrefetchFeedback gate.
  if (prefetch_feedback_.prefetch_enabled()) {
    do_prefetch(remote_size, offset, count);
  }

  const size_t refill_unit = select_refill_unit(offset, count);
  const bool non_seq = advance_read_prefix_and_is_nonseq(offset, count);
  auto ret = do_pread(buf, count, offset, refill_unit);
  if (ret > 0) {
    // G71-P1-14: Track sequential read pattern ONLY after the read succeeds so
    // failed reads never pollute seek/sequential detection.
    (void)prefetch_feedback_.track_configured_read(
        static_cast<uint64_t>(offset), static_cast<uint64_t>(ret));
    const double pool_use =
        fs_->data_buffers_ ? fs_->data_buffers_->get_usage_ratio() : 1.0;
    const bool retain_nonseq = non_seq && (pool_use < 0.85);
    cache_handle_->on_read_success(
        offset, get_prefetch_buffer_size(prefetch_window_size_), retain_nonseq);
  }
  return ret;
}

ssize_t OssCachedReader::pin_rlocked(off_t offset, size_t count, void **buf) {
  // Fallback to pread().
  if (inode_->is_dirty) return -ENOTSUP;
  if (refresh_attr_if_needed_and_drop_cache()) {
    return -ENOENT;
  }
  return -E_CONTINUE_PIN;
}

ssize_t OssCachedReader::pin(off_t offset, size_t count, void **buf) {
  // G71-P1-13: Guard negative offset, null output pointer, and overflow.
  if (unlikely(offset < 0 || !buf)) return -EINVAL;
  if (unlikely(count == 0)) {
    *buf = nullptr;
    return 0;
  }
  if (unlikely(static_cast<uint64_t>(offset) >
               static_cast<uint64_t>(std::numeric_limits<off_t>::max()) -
                   count)) {
    return -EINVAL;
  }
  off_t remote_size = get_remote_size();
  if (unlikely(offset >= remote_size)) {
    return 0;
  }

  count = std::min(count, (size_t)remote_size - offset);
  // P64 (G63-P1-08): Consult per-handle CompatiblePrefetchFeedback gate.
  if (prefetch_feedback_.prefetch_enabled()) {
    do_prefetch(remote_size, offset, count);
  }

  const uint64_t fb_epoch = prefetch_feedback_.current_epoch();
  const bool non_seq = advance_read_prefix_and_is_nonseq(offset, count);
  ssize_t ret = cache_handle_->pin(offset, count, buf);
  if (ret > 0) {
    // G71-P1-14: Track sequential reads and hit outcomes on zero-copy pin()
    // hits too so sequential pin() traffic recovers/maintains prefetching.
    (void)prefetch_feedback_.record_outcome_if_epoch(fb_epoch, true);
    BandwidthGovernor::global().record_prefetch_outcome(true);
    (void)prefetch_feedback_.track_configured_read(
        static_cast<uint64_t>(offset), static_cast<uint64_t>(ret));
    const double pool_use =
        fs_->data_buffers_ ? fs_->data_buffers_->get_usage_ratio() : 1.0;
    const bool retain_nonseq = non_seq && (pool_use < 0.85);
    cache_handle_->on_read_success(
        offset, get_prefetch_buffer_size(prefetch_window_size_), retain_nonseq);
  } else if (ret == -EAGAIN) {
    // In-flight write lock: fall back cleanly to pread() without counting miss.
    return -ENOENT;
  }

  return ret;
}

void OssCachedReader::unpin(off_t offset) {
  cache_handle_->unpin(offset);
}

ssize_t OssCachedReader::bg_try_refill_range(IObjStore *obj_store, off_t offset,
                                             size_t count) {
  ScopedBackgroundIo bg_scope(fs_->is_cloud_drive_mode());
  auto remote_size = get_remote_size();
  if (offset >= remote_size) return 0;
  if (offset + static_cast<off_t>(count) > remote_size) {
    count = remote_size - offset;
  }

  uint64_t bg_eagain_sleep_us = 100;
again:
  // G71-P0-19: Respect cancellation token inside the -EAGAIN retry loop.
  if (auto ctok = clouddrive::current_scoped_cancel_token();
      ctok && ctok->is_cancelled()) {
    return -ECANCELED;
  }
  auto res = cache_handle_->query_refill_range(offset, count);
  if (0 == res.second) return count;

  ssize_t ret = do_refill_range(obj_store, res.first, res.second, count,
                                nullptr, 0, true);
  if (ret == -EAGAIN) {
    if (auto ctok = clouddrive::current_scoped_cancel_token();
        ctok && ctok->is_cancelled()) {
      return -ECANCELED;
    }
    AUTO_USLEEP(bg_eagain_sleep_us);
    bg_eagain_sleep_us = std::min<uint64_t>(bg_eagain_sleep_us * 2, 5000);
    goto again;
  }

  if (ret == -ECANCELED) {
    LOG_DEBUG(
        "[file=`] bg_try_refill_range ` cancelled, count : `, offset : `",
        this, get_path(), count, offset);
  } else if (ret < 0) {
    LOG_WARN(
        "[file=`] bg_try_refill_range ` failed, ret : `, count : `, offset : `",
        this, get_path(), ret, count, offset);
  }
  return ret;
}

ssize_t OssCachedReader::do_refill_range(IObjStore *obj_store,
                                         uint64_t refill_off,
                                         uint64_t refill_size, size_t count,
                                         char *input, off_t offset,
                                         bool from_bg_prefetch) {
  ssize_t ret = 0;
  FAULT_INJECTION(FaultInjectionId::FI_Do_Refill_Range_Delay,
                  []() { AUTO_USLEEP(1'000'000); });
  off_t remote_size = get_remote_size();
  if (refill_off >= static_cast<uint64_t>(remote_size)) {
    LOG_DEBUG("refill_off(`) >= remote_size(`), skip refill", refill_off,
              remote_size);
    return 0;
  } else if (refill_off + refill_size > static_cast<uint64_t>(remote_size)) {
    refill_size = remote_size - refill_off;
  }

  if (!from_bg_prefetch) fs_->prefetch_sem_->wait(1);
  DEFER({
    if (!from_bg_prefetch) fs_->prefetch_sem_->signal(1);
  });

  ret = range_lock()->try_lock_wait(refill_off, refill_size);
  if (ret < 0) return -EAGAIN;

  DEFER({ range_lock()->unlock(refill_off, refill_size); });

  bool filler_invoked = false;
  auto start_time = std::chrono::steady_clock::now();
  DEFER(if (filler_invoked) {
    auto end_time = std::chrono::steady_clock::now();
    uint64_t lat = std::chrono::duration_cast<std::chrono::microseconds>(
                       end_time - start_time)
                       .count();
    fs_->update_max_refill_range_lat(lat);
    DECLARE_METRIC_VALUE(refill_range, Metric::kInternalMetrics, lat, 0, 1);
  });

  // Fills the write buffer with a verified range GET and copies out the
  // requested tail while the buffer is still populated.
  auto filler = [&](RangeBuffer &rb) -> ssize_t {
    filler_invoked = true;
    // P18 (P1-11) + P30 (P1) + G71-P0-19: Debit virtual bandwidth timeline ONCE
    // per background prefetch chunk, and ONLY sleep when the per-mount
    // PrefetchConcurrencyLimiter has stepped down to min concurrency (`== 1`).
    if (from_bg_prefetch) {
      const uint64_t mid = SharedPrefetchPool::mount_id_for_ptr(fs_);
      auto &gov = BandwidthGovernor::global();
      if (gov.limit_bps() > 0 || gov.mount_limit_bps(mid) > 0) {
        auto lim = gov.concurrency_limiter_for_mount(
            mid, static_cast<uint32_t>(std::max<int>(
                     1, fs_->options_.prefetch_concurrency_per_file)));
        const double live_hit_ratio = gov.current_prefetch_hit_ratio();
        const uint64_t anchor = gov.begin_transfer_anchor_us();
        uint64_t delay_us = gov.throttle_background_for_mount_us(
            mid, refill_size, live_hit_ratio, anchor);
        if (delay_us > 0 && (!lim || lim->should_sleep_on_throttle())) {
          auto ctok = clouddrive::current_scoped_cancel_token();
          if (!BandwidthGovernor::wait_throttle_cancellable_us(
                  delay_us,
                  ctok ? std::function<bool()>([ctok]() {
                    return ctok->is_cancelled();
                  })
                       : std::function<bool()>())) {
            return -ECANCELED;
          }
        }
      }
    }
    auto &buffer = rb.buffer;
    // P26 (P0-10): Sample inode object_epoch BEFORE the remote GET so any
    // concurrent overwrite/refresh while the GET is in flight prevents stale
    // pre-overwrite bytes from poisoning SharedPrefetchPool under the new epoch.
    const uint64_t pre_get_epoch =
        inode_->object_epoch.load(std::memory_order_acquire);
    ssize_t got = 0;
    {
      AccessLogStageAccumulator::ScopedTimer rpc_t(
          AccessLogStageAccumulator::Stage::kRpc);
      got = do_verified_refill_get(obj_store, buffer.iovec(),
                                   buffer.iovcnt(), refill_off);
    }
    if (got < 0) return got;
    // P41-11: Never copy uninitialized pool bytes into caller buffer on short GET.
    if (static_cast<size_t>(got) != refill_size) {
      LOG_ERROR("short refill GET for `, off `, expected `, got `", get_path(),
                refill_off, refill_size, got);
      return -EIO;
    }
    if (!from_bg_prefetch && got > 0) {
      const uint64_t mid = SharedPrefetchPool::mount_id_for_ptr(fs_);
      BandwidthGovernor::global().account_foreground_for_mount(
          mid, static_cast<uint64_t>(got));
    }

    if (input) {
      RELEASE_ASSERT(offset >= static_cast<off_t>(refill_off));

      iovector_view tail_buffer;
      tail_buffer.iovcnt = 0;
      size_t tail_size = refill_size - (offset - refill_off);
      buffer.slice(tail_size, offset - refill_off, &tail_buffer);
      auto copied = tail_buffer.memcpy_to(input, count);
      RELEASE_ASSERT(copied == static_cast<size_t>(count));
    }

    // P17 (P0-3) + P26 (P0-10) + P27 (P1-2) + P30 (P1): Populate
    // SharedPrefetchPool for background prefetches, CloudDrive reads, AND
    // non-sequential reads (read_prefix_end_) when pool headroom exists so
    // revisited random chunks hit RAM cleanly.
    const bool nonseq_retain =
        (!from_bg_prefetch &&
         static_cast<off_t>(refill_off) >
             read_prefix_end_.load(std::memory_order_acquire));
    // P37-9 + P38-3 + G71-P1-14: Never poison SharedPrefetchPool with a short
    // GET, and skip redundant full-chunk heap std::string copies when the pool
    // budget is 0, when the block is already present in SharedPrefetchPool, or
    // for sequential non-CloudDrive non-Random prefetch already held in local
    // BlockCache.
    const bool complete_refill =
        (got > 0 && static_cast<size_t>(got) == refill_size);
    const uint64_t pool_budget = SharedPrefetchPool::global().budget_bytes();
    const bool want_shared_pool =
        nonseq_retain || fs_->is_cloud_drive_mode() ||
        (from_bg_prefetch && fs_->write_mode() == WriteMode::Random);
    if (complete_refill && !fs_->is_ssec_encrypted() && want_shared_pool &&
        pool_budget > 0 && static_cast<uint64_t>(got) <= pool_budget &&
        inode_->object_epoch.load(std::memory_order_acquire) == pre_get_epoch) {
      const uint64_t mid = SharedPrefetchPool::mount_id_for_ptr(fs_);
      const std::string cur_path = get_path();
      if (!SharedPrefetchPool::global().lookup(mid, cur_path, refill_off,
                                               pre_get_epoch)) {
        const struct iovec *vi = buffer.iovec();
        int vc = buffer.iovcnt();
        std::shared_ptr<std::string> pf_shared;
        if (vc == 1 && vi[0].iov_len >= static_cast<size_t>(got)) {
          pf_shared = std::make_shared<std::string>(
              static_cast<const char *>(vi[0].iov_base),
              static_cast<size_t>(got));
        } else {
          pf_shared = std::make_shared<std::string>();
          pf_shared->reserve(static_cast<size_t>(got));
          for (int idx = 0;
               idx < vc && pf_shared->size() < static_cast<size_t>(got);
               ++idx) {
            size_t take = std::min(
                vi[idx].iov_len, static_cast<size_t>(got) - pf_shared->size());
            if (take > 0) {
              pf_shared->append(static_cast<const char *>(vi[idx].iov_base),
                                take);
            }
          }
        }
        if (pf_shared && pf_shared->size() == static_cast<size_t>(got) &&
            inode_->object_epoch.load(std::memory_order_acquire) ==
                pre_get_epoch) {
          const auto tier = (nonseq_retain && !from_bg_prefetch)
                                ? PrefetchRetentionTier::kRevisitOnly
                                : PrefetchRetentionTier::kActiveWindow;
          SharedPrefetchPool::global().insert_shared(
              mid, cur_path, refill_off, std::move(pf_shared), tier, 0,
              pre_get_epoch,
              /*protect_active=*/(tier == PrefetchRetentionTier::kRevisitOnly));
        }
      }
    }

    FAULT_INJECTION(FaultInjectionId::FI_Do_Refill_Range_Delay_Before_Release,
                    []() { AUTO_USLEEP(2'000'000); });

    return got;
  };

  ret = cache_handle_->fill_range(refill_off, refill_size, filler);
  if (ret < 0) {
    if (is_refill_verify_error(ret)) {
      if (!from_bg_prefetch) {
        return ret;
      }
      // Background prefetch has no path-refresh mechanism, just discard data.
      LOG_WARN("bg prefetch verification failed, discard refill data, path `",
               get_path());
      return -EIO;
    }
    if (ret == -EAGAIN) {
      // Transient block-lock contention with a concurrent refill of the same
      // cache block; caller retries with backoff.
      return ret;
    }
    if (ret == -ECANCELED && from_bg_prefetch) {
      LOG_DEBUG("bg prefetch cancelled for `, offset : `, size : `", get_path(),
                refill_off, refill_size);
      return ret;
    }
    if (ret == -ENOSPC && !from_bg_prefetch) {
      LOG_WARN(
          "src file ` cache refill full (-ENOSPC), falling back to direct GET, expectRead : `, offset : `",
          get_path(), refill_size, refill_off);
      return ret;
    }
    // clang-format off
    LOG_ERROR(
        "src file ` read failed, read : `, expectRead : `, remote_size : `, offset : `, r: `",
        get_path(), ret, refill_size, remote_size, refill_off, ret);
    // clang-format on
    return ret;
  }

  return count;
}

std::string OssCachedReader::get_path() {
  SCOPED_LOCK(attr_lock_);
  return path_;
}

void OssCachedReader::set_path(std::string_view new_path) {
  SCOPED_LOCK(attr_lock_);
  if (path_ == new_path) return;
  path_.assign(new_path.data(), new_path.size());
  // Rename never changes the data; keep the blocks when the etag is unchanged.
  drop_cache(false);
}

ssize_t OssCachedReader::do_verified_refill_get(IObjStore *obj_store,
                                                const struct iovec *iov,
                                                int iovcnt,
                                                uint64_t refill_off) {
  // P26 (P0-10): Verify response ETag against expected ETag in non-random
  // modes as well so mid-read concurrent object replacement is detected and
  // rejected before populating read caches.
  CompactEtag expected_etag;
  std::string path_snap;
  {
    SCOPED_LOCK(attr_lock_);
    expected_etag = etag_;
    path_snap = path_;
  }
  std::string response_etag;
  ssize_t ret = obj_store->get_object_range(
      path_snap, iov, iovcnt, refill_off,
      expected_etag.empty() ? nullptr : &response_etag);
  if (ret == -ENOENT) {
    LOG_WARN("verified refill got -ENOENT, anchored path may be stale, path `",
             path_snap);
    return -E_REFILL_PATH_ENOENT;
  }
  if (ret == -ESTALE) {
    LOG_WARN("verified refill got -ESTALE, triggering clean inode refresh, path `",
             path_snap);
    return -E_REFILL_ETAG_MISMATCH;
  }
  if (ret >= 0 && !expected_etag.empty()) {
    if (response_etag.empty()) {
      // P64 (G63-P0-12): Fail closed when an ETag-capable backend omits ETag
      // on a verified range GET instead of silently bypassing verification.
      if (obj_store->get_backend_type() != IObjStore::StorageBackend::kHDFS) {
        LOG_WARN("verified refill missing response etag, path `, expected `",
                 path_snap, expected_etag.to_string());
        return -E_REFILL_ETAG_MISMATCH;
      }
    } else {
      CompactEtag got_etag;
      got_etag.assign(response_etag);
      if (got_etag.to_string() != expected_etag.to_string()) {
        // P29 (P0-11): Return -E_REFILL_ETAG_MISMATCH (not -ESTALE) so
        // OssFileHandle::pread()'s `is_refill_verify_error()` self-refresh &
        // retry path engages cleanly instead of propagating raw -ESTALE!
        LOG_WARN("verified refill etag mismatch, path `, expected `, got `",
                 path_snap, expected_etag.to_string(), response_etag);
        return -E_REFILL_ETAG_MISMATCH;
      }
    }
  }
  return ret;
}

ssize_t OssRandWriterCachedReader::do_verified_refill_get(
    IObjStore *obj_store, const struct iovec *iov, int iovcnt,
    uint64_t refill_off) {
  RELEASE_ASSERT(obj_store != nullptr);
  CompactEtag expected_etag;
  std::string path_snap;
  {
    SCOPED_LOCK(attr_lock_);
    expected_etag = etag_;
    path_snap = path_;
  }

  std::string response_etag;
  ssize_t ret = obj_store->get_object_range(path_snap, iov, iovcnt, refill_off,
                                            &response_etag);
  if (ret == -ENOENT) {
    // clang-format off
    LOG_WARN("verified refill got -ENOENT, anchored path may be stale, path `, nodeid `",
             path_snap, inode_->nodeid);
    // clang-format on
    return -E_REFILL_PATH_ENOENT;
  }
  if (ret == -ESTALE) {
    LOG_WARN("verified refill got -ESTALE, triggering clean inode refresh, path `, nodeid `",
             path_snap, inode_->nodeid);
    return -E_REFILL_ETAG_MISMATCH;
  }
  if (ret < 0) return ret;

  if (!expected_etag.empty()) {
    if (response_etag.empty()) {
      if (obj_store->get_backend_type() != IObjStore::StorageBackend::kHDFS) {
        LOG_WARN("verified refill missing response etag, path `, nodeid `, expected `",
                 path_snap, inode_->nodeid, expected_etag.to_string());
        return -E_REFILL_ETAG_MISMATCH;
      }
    } else if (!expected_etag.equals(response_etag)) {
      // clang-format off
      LOG_WARN("verified refill etag mismatch, path `, expected etag `, response etag `",
               path_snap, expected_etag.to_string(), response_etag);
      // clang-format on
      return -E_REFILL_ETAG_MISMATCH;
    }
  }
  return ret;
}

bool OssCachedReader::has_enough_space(size_t size) {
  size_t block_size = cache_->block_size();
  return cache_->capacity() >= (size + block_size - 1) / block_size;
}

// Memory-aware prefetch control based on pool usage.
// Layer 1 (0 - low):    Full window, aggressive expansion (2x)
// Layer 2 (low - high): Reduced window, moderate expansion (1.5x)
// Layer 3 (high+):      Minimum window, conservative expansion (1.25x)
size_t OssCachedReader::get_dynamic_max_window(size_t configured_max,
                                               double pool_usage) const {
  if (pool_usage < kPoolUsageLowThreshold) {
    return configured_max;
  } else if (pool_usage < kPoolUsageHighThreshold) {
    // Linear reduction: low -> 100%, high -> kMinWindowRatio
    double ratio =
        1.0 - (pool_usage - kPoolUsageLowThreshold) /
                  (kPoolUsageHighThreshold - kPoolUsageLowThreshold) *
                  (1.0 - kMinWindowRatio);
    return static_cast<size_t>(configured_max * ratio);
  } else {
    return std::min(configured_max, prefetch_chunk_size_ * 4);
  }
}

void OssCachedReader::ensure_initial_cache_blocks() {
  if (init_blocks_checked_.load(std::memory_order_acquire)) return;
  if (!eligible_for_reserved_blocks_ || init_num_blocks_ == 0) {
    init_blocks_checked_.store(true, std::memory_order_release);
    return;
  }
  photon::scoped_lock lock(prefetch_mutex_);
  if (init_blocks_checked_.load(std::memory_order_relaxed)) return;
  if (get_remote_size() > 0 && total_blocks_ < init_num_blocks_) {
    try_realloc_cache_blocks(init_num_blocks_);
  }
  init_blocks_checked_.store(true, std::memory_order_release);
}

void OssCachedReader::ensure_cache_blocks_for_refill(uint64_t refill_off,
                                                     uint64_t refill_size) {
  if (refill_size == 0) return;
  const size_t block_size = cache_->block_size();
  if (block_size == 0) return;
  const uint64_t first_blk = refill_off / block_size;
  const uint64_t last_blk = (refill_off + refill_size - 1) / block_size;
  const uint64_t span_blocks = last_blk - first_blk + 1;
  uint64_t desired = span_blocks;
  // On large cloud-drive files, reserve at least 4 blocks on first refill miss
  // so 2+ concurrent kernel FUSE readahead threads on a newly opened handle do
  // not contend on a tiny 1–2 block store and fall back to uncached direct GET.
  if (eligible_for_reserved_blocks_ && fs_->is_cloud_drive_mode() &&
      static_cast<uint64_t>(get_remote_size()) >= 4ULL * block_size) {
    desired = std::max<uint64_t>(desired, 4ULL);
  }
  // Cap synchronous refill expansion so a single huge pread cannot starve the
  // shared pool; oversized reads still fall back cleanly to direct_get.
  const uint64_t needed = std::min<uint64_t>(desired, 16ULL);
  if (total_blocks_hint_.load(std::memory_order_acquire) >= needed) return;
  photon::scoped_lock lock(prefetch_mutex_);
  if (get_remote_size() > 0 && total_blocks_ < needed) {
    try_realloc_cache_blocks(needed, /*from_bg_prefetch=*/false);
  }
}

double OssCachedReader::get_dynamic_expansion_factor(double pool_usage) const {
  if (pool_usage < kPoolUsageLowThreshold) {
    return kExpansionFactorAtLowUsage;
  } else if (pool_usage < kPoolUsageHighThreshold) {
    return kExpansionFactorAtMedUsage;
  } else {
    return kExpansionFactorAtHighUsage;
  }
}

// By default, each file handle attempts to allocate prefetch chunk memory from
// global memory pool before generating prefetch tasks if the current allocation
// is insufficient. This allocated memory is released when the file handle is
// closed. File handles that cannot obtain sufficient prefetch chunk memory will
// experience degraded performance due to the lack of prefetching capabilities.
void OssCachedReader::try_expand_prefetch_window(off_t remain_prefetch_size) {
  if (is_prefetch_too_far_ahead()) return;

  const size_t block_size = cache_->block_size();

  auto pool_usage = fs_->data_buffers_->read_usage_ratio();
  auto configured_max_window =
      std::min(fs_->max_prefetch_window_size_per_handle_,
               static_cast<size_t>(remain_prefetch_size));
  auto max_prefetch_window_size = align_up(
      get_dynamic_max_window(configured_max_window, pool_usage), block_size);

  if (prefetch_window_size_ < max_prefetch_window_size) {
    double expansion_factor = get_dynamic_expansion_factor(pool_usage);

    auto target_prefetch_windows_size = align_up(
        std::min(static_cast<size_t>(prefetch_window_size_ * expansion_factor),
                 max_prefetch_window_size),
        block_size);
    if (target_prefetch_windows_size == 0) {
      target_prefetch_windows_size =
          std::min(prefetch_chunk_size_ * 4, max_prefetch_window_size);
    }

    size_t target_total_buffer_size =
        get_prefetch_buffer_size(target_prefetch_windows_size);
    target_total_buffer_size = std::min(
        target_total_buffer_size, static_cast<size_t>(remain_prefetch_size));
    size_t target_total_blocks =
        (target_total_buffer_size + block_size - 1) / block_size;
    target_total_blocks = std::max(target_total_blocks, total_blocks_);

    auto allocated_blocks = try_realloc_cache_blocks(target_total_blocks, true);
    if (allocated_blocks > 0) {
      auto old = prefetch_window_size_.load();
      prefetch_window_size_ =
          std::min(get_prefetch_window_size(total_blocks_ * block_size),
                   max_prefetch_window_size);
      LOG_DEBUG("[file=`] ` expand prefetch_window_size: ` to `", this,
                get_path(), old, prefetch_window_size_.load());
    }
  }
}

size_t OssCachedReader::try_realloc_cache_blocks(uint64_t new_total_blocks,
                                                 bool from_bg_prefetch) {
  RELEASE_ASSERT(new_total_blocks >= total_blocks_);
  const size_t block_size = cache_->block_size();
  uint64_t new_num_blocks = new_total_blocks - total_blocks_;
  if (new_num_blocks == 0) return 0;

  uint64_t max_blocks = (get_remote_size() + block_size - 1) / block_size;
  size_t allocated_blocks =
      cache_->try_expand_blocks(new_num_blocks, max_blocks, !from_bg_prefetch);
  total_blocks_ += allocated_blocks;
  total_blocks_hint_.store(total_blocks_, std::memory_order_release);
  return allocated_blocks;
}

namespace {

// Serves a read that spans the clean (already-uploaded) and dirty (buffered
// locally, not yet uploaded) regions of an appendable file. `note_clean_size`
// records the current clean size before any clean read (the cached reader
// relies on this to clamp its refill range). `read_clean` reads the clean
// prefix. Returns -E_NO_DIRTY_DATA when the range is fully clean so the caller
// can fall back to the normal read path.
ssize_t serve_appendable_dirty_read(
    OssFs *fs, FileInode *inode, std::string_view path, void *buf, size_t count,
    off_t offset, Delegate<void, off_t> note_clean_size,
    Delegate<ssize_t, void *, size_t, off_t> read_clean) {
  if (unlikely(offset < 0)) return -EINVAL;
  if (unlikely(count == 0)) return 0;
  if (unlikely(static_cast<uint64_t>(offset) >
               static_cast<uint64_t>(std::numeric_limits<off_t>::max()) -
                   count)) {
    return -EINVAL;
  }
  const size_t buffer_size = fs->get_options().upload_buffer_size;

  auto dirty_fh = inode->dirty_fh;
  RELEASE_ASSERT(dirty_fh);

  if (dirty_fh->get_is_immutable()) {
    return -E_NO_DIRTY_DATA;
  }

  // Update the size of the clean part of this file.
  off_t remote_size = dirty_fh->calc_remote_size();
  note_clean_size(remote_size);

  const size_t real_size = inode->attr.size;
  if (unlikely(offset >= (int64_t)real_size)) {
    return 0;
  }

  count = std::min(count, (size_t)real_size - offset);

  // No dirty data, fall back to reading from OSS.
  if (offset + count <= static_cast<size_t>(remote_size))
    return -E_NO_DIRTY_DATA;

  size_t dirty_buffer_index = real_size / buffer_size;
  size_t buffer_index = offset / buffer_size;
  off_t buffer_offset = offset % buffer_size;

  size_t read = 0;
  for (; buffer_index <= dirty_buffer_index; buffer_index++) {
    ssize_t r = 0;
    off_t read_off = buffer_index * buffer_size + buffer_offset;
    size_t read_size = std::min(count - read, buffer_size - buffer_offset);

    if (dirty_buffer_index == buffer_index) {
      if (remote_size > read_off) {
        size_t remote_read_size = remote_size - read_off;
        r = read_clean(static_cast<char *>(buf) + read, remote_read_size,
                       read_off);
        if (r < 0) {
          // clang-format off
          LOG_ERROR(
              "read ` clean range failed, read : `, expectRead : `, remote_size : `, offset : `",
              path, r, remote_read_size, remote_size, read_off);
          // clang-format on
          return r;
        }
        read += r;
        read_off += r;
        read_size -= r;
      }

      RELEASE_ASSERT(read_size == count - read);
      r = dirty_fh->pread_from_local(static_cast<char *>(buf) + read, read_size,
                                     read_off);
      RELEASE_ASSERT(r == static_cast<ssize_t>(read_size));
    } else {
      r = read_clean(static_cast<char *>(buf) + read, read_size, read_off);
      if (r < 0) {
        // clang-format off
        LOG_ERROR(
            "read ` clean range failed, read : `, expectRead : `, remote_size : `, offset : `",
            path, r, read_size, remote_size, read_off);
        // clang-format on
        return r;
      }
    }

    read += r;
    if (buffer_offset != 0) buffer_offset = 0;
  }

  return read;
}
}  // namespace

void OssAppendableCachedReader::note_clean_size(off_t size) {
  refresh_attr_if_needed_and_drop_cache(size);
}

ssize_t OssAppendableCachedReader::read_clean_range(void *buf, size_t count,
                                                    off_t offset) {
  return do_pread(buf, count, offset, fs_->get_options().cache_block_size);
}

ssize_t OssAppendableCachedReader::read_from_appendable_dirty_inode(
    void *buf, size_t count, off_t offset) {
  return serve_appendable_dirty_read(
      fs_, inode_, get_path(), buf, count, offset,
      {this, &OssAppendableCachedReader::note_clean_size},
      {this, &OssAppendableCachedReader::read_clean_range});
}

int OssCachedReader::close() {
  cancel_in_flight_prefetch(/*create_fresh=*/false);
  wait_prefetch_done();
  return 0;
}

uint64_t OssCachedReader::get_prefetch_alignment() {
  return fs_->options_.cache_block_size;
}

OssDirectReader::OssDirectReader(OssFs *fs, std::string_view path,
                                 FileInode *inode)
    : OssReader(inode, path),
      fs_(fs),
      direct_expected_etag_(inode ? inode->etag : CompactEtag{}) {}

void OssDirectReader::refresh_direct_expected_etag() {
  std::lock_guard<std::mutex> lk(direct_etag_mu_);
  direct_expected_etag_ = inode_->etag;
}

ssize_t OssDirectReader::pread_rlocked(void *buf, size_t count, off_t offset) {
  file_size_ = inode_->attr.size;
  refresh_direct_expected_etag();
  return -E_CONTINUE_READ;
}

ssize_t OssDirectReader::read_range_from_oss(void *buf, size_t count,
                                             off_t offset) {
  CompactEtag expected_etag;
  {
    std::lock_guard<std::mutex> lk(direct_etag_mu_);
    expected_etag = direct_expected_etag_;
  }
  const uint64_t mid = SharedPrefetchPool::mount_id_for_ptr(fs_);
  // P58 (N-P1-03): Foreground direct reads MUST NEVER sleep on
  // BandwidthGovernor (zero-sleep foreground guarantee); they only account
  // bytes after completion to pace background prefetch.
  std::string response_etag;
  iovec iov{buf, count};
  bool is_hdfs = false;
  std::string path_snap = get_path();
  auto do_direct_get = [&](IObjStore *store, int) -> ssize_t {
    is_hdfs = (store->get_backend_type() == IObjStore::StorageBackend::kHDFS);
    return store->get_object_range(
        path_snap, &iov, 1, offset,
        expected_etag.empty() ? nullptr : &response_etag);
  };
  ssize_t r = GET_BACKGROUND_OBJ_STORE_AND_PERFORM(fs_, do_direct_get, 0);
  // P46-10: Map -ENOENT / -ESTALE identically to OssCachedReader so
  // OssFileHandle::pread()'s path/ETag auto-refresh retry works for O_DIRECT
  // reads too (rename + external overwrite self-refresh).
  if (r == -ENOENT) {
    LOG_WARN("OssDirectReader got -ENOENT, anchored path may be stale, path `",
             path_snap);
    return -E_REFILL_PATH_ENOENT;
  }
  if (r == -ESTALE) {
    LOG_WARN(
        "OssDirectReader got -ESTALE, triggering clean inode refresh, path `",
        path_snap);
    return -E_REFILL_ETAG_MISMATCH;
  }
  if (r < 0) return r;
  // P46-10: Report foreground O_DIRECT read bytes into per-mount + global
  // BandwidthGovernor so direct bursts properly pace concurrent background
  // prefetch without sleeping foreground reads.
  if (r > 0) {
    BandwidthGovernor::global().account_foreground_for_mount(
        mid, static_cast<uint64_t>(r));
  }
  // G71-P1-13: Mirror fail-closed empty-ETag verification on ETag-capable
  // backends (matching OssCachedReader::do_verified_refill_get).
  if (!expected_etag.empty()) {
    if (response_etag.empty()) {
      if (!is_hdfs) {
        LOG_WARN("OssDirectReader missing response etag, path `, expected `",
                 path_snap, expected_etag.to_string());
        return -E_REFILL_ETAG_MISMATCH;
      }
    } else if (!expected_etag.equals(response_etag)) {
      LOG_WARN("OssDirectReader etag mismatch, path `, expected `, got `",
               path_snap, expected_etag.to_string(), response_etag);
      return -E_REFILL_ETAG_MISMATCH;
    }
  }
  if (static_cast<size_t>(r) != count) {
    LOG_ERROR("OssDirectReader short read for `, off `, expected `, got `",
              path_snap, offset, count, r);
    return -EIO;
  }
  return r;
}

ssize_t OssDirectReader::pread(void *buf, size_t count, off_t offset) {
  // G71-P1-13: Guard negative offset and offset + count overflow.
  if (unlikely(offset < 0)) return -EINVAL;
  if (unlikely(count == 0)) return 0;
  if (unlikely(static_cast<uint64_t>(offset) >
               static_cast<uint64_t>(std::numeric_limits<off_t>::max()) -
                   count)) {
    return -EINVAL;
  }
  auto file_size = file_size_.load();
  if (unlikely(offset >= file_size)) {
    return 0;
  }

  count = std::min(count, (size_t)file_size - offset);
  return read_range_from_oss(buf, count, offset);
}

ssize_t OssAppendableDirectReader::pread_rlocked(void *buf, size_t count,
                                                 off_t offset) {
  file_size_ = inode_->attr.size;
  refresh_direct_expected_etag();
  if (inode_->is_dirty) {
    auto r = read_from_appendable_dirty_inode(buf, count, offset);
    if (r != -E_NO_DIRTY_DATA) return r;
  }
  return -E_CONTINUE_READ;
}

void OssAppendableDirectReader::note_clean_size(off_t) {
  // Direct reads fetch the exact requested range from OSS; unlike the cached
  // reader, no stored clean size is needed to clamp anything.
}

ssize_t OssAppendableDirectReader::read_clean_range(void *buf, size_t count,
                                                    off_t offset) {
  return read_range_from_oss(buf, count, offset);
}

ssize_t OssAppendableDirectReader::read_from_appendable_dirty_inode(
    void *buf, size_t count, off_t offset) {
  return serve_appendable_dirty_read(
      fs_, inode_, get_path(), buf, count, offset,
      {this, &OssAppendableDirectReader::note_clean_size},
      {this, &OssAppendableDirectReader::read_clean_range});
}

ssize_t OssRandWriterDirectReader::pread_rlocked(void *buf, size_t count,
                                                 off_t offset) {
  if (inode_->rw_ctx && inode_->is_dirty) {
    return read_chunks_randwrite(fs_, inode_, static_cast<char *>(buf), count,
                                 offset, inode_->rw_ctx->upload_path);
  }
  file_size_ = inode_->attr.size;
  refresh_direct_expected_etag();
  return -E_CONTINUE_READ;
}

std::unique_ptr<IReader> create_oss_reader(OssFs *fs, std::string_view path,
                                           FileInode *inode,
                                           bool cache_enabled) {
  if (cache_enabled) {
    auto cache = inode->cache;
    if (cache == nullptr) {
      cache = std::make_shared<BlockCache>(fs->get_data_buffers());
    }
    CacheKey key{path, &inode->etag, inode->attr.mtime, inode->attr.size};
    auto cache_handle = cache->get(key);
    if (cache_handle) {
      switch (fs->write_mode()) {
        case WriteMode::Random:
          return std::make_unique<OssRandWriterCachedReader>(
              fs, path, inode, std::move(cache), cache_handle);
        case WriteMode::Appendable:
          return std::make_unique<OssAppendableCachedReader>(
              fs, path, inode, std::move(cache), cache_handle);
        case WriteMode::Streaming:
          return std::make_unique<OssCachedReader>(
              fs, path, inode, std::move(cache), cache_handle);
      }
    }
  }

  switch (fs->write_mode()) {
    case WriteMode::Random:
      return std::make_unique<OssRandWriterDirectReader>(fs, path, inode);
    case WriteMode::Appendable:
      return std::make_unique<OssAppendableDirectReader>(fs, path, inode);
    case WriteMode::Streaming:
      return std::make_unique<OssDirectReader>(fs, path, inode);
  }
  return nullptr;
}

}  // namespace OssFileSystem

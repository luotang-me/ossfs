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

#include "file_prefetching.h"

#include "common/bandwidth_governor.h"
#include "common/io_priority.h"

#include "file.h"
#include "fs.h"
#include "smart_prefetch.h"

namespace OssFileSystem {

namespace {
// G71-P2-04: Generation-tagged in-flight deduplication keys so cancelled old
// waves still count toward wait_prefetch_done() drain without blocking new
// waves on overlapping chunks/ranges.
inline uint64_t encode_inflight_chunk_key(uint64_t gen, uint64_t chunk_idx) {
  return ((gen & 0xFFFFFFULL) << 40) | (chunk_idx & 0xFFFFFFFFFFULL);
}

inline off_t encode_inflight_small_key(uint64_t gen, off_t off) {
  return static_cast<off_t>(
      ((gen & 0xFFFFULL) << 47) |
      (static_cast<uint64_t>(off) & ((1ULL << 47) - 1ULL)));
}

// G71-P0-19: Single throughput feedback reporter shared by all background
// prefetch task types (do_prefetch_tsk, do_range_prefetch_tsk,
// do_adaptive_prefetch_tsk). BandwidthGovernor virtual-timeline debit and
// conditional sleep already occur ONCE inside do_refill_range().
inline void report_bg_prefetch_throughput(OssFs *fs, ssize_t pr) {
  if (!fs || pr <= 0) return;
  const uint64_t mid = SharedPrefetchPool::mount_id_for_ptr(fs);
  auto &gov = BandwidthGovernor::global();
  auto lim = gov.concurrency_limiter_for_mount(
      mid, static_cast<uint32_t>(std::max<int>(
               1, fs->get_options().prefetch_concurrency_per_file)));
  if (!lim) return;
  const uint64_t mbps = gov.mount_limit_bps(mid);
  const uint64_t gbps = gov.limit_bps();
  const uint64_t tbps =
      (mbps > 0 && gbps > 0) ? std::min(mbps, gbps) : std::max(mbps, gbps);
  (void)lim->on_throughput_sample(static_cast<uint64_t>(pr), tbps);
}
}  // namespace

template <typename Derived>
EnableFilePrefetching<Derived>::EnableFilePrefetching(OssFs *fs)
    : fs_(fs),
      prefetch_chunk_size_(fs_->options_.prefetch_chunk_size),
      next_prefetch_size_(fs_->options_.prefetch_chunk_size) {
  auto *env = fs_ ? fs_->bg_vcpu_env_.bg_obj_store_env : nullptr;
  if (env && env->vcpu_num > 0 && env->obj_stores[0]) {
    auto opt = env->obj_stores[0]->adaptive_prefetch_options();
    if (opt.enabled) {
      size_t unit = std::max<size_t>(1, fs_->options_.cache_refill_unit);
      size_t init_sz =
          opt.initial_chunk_size > 0
              ? align_down(opt.initial_chunk_size, unit)
              : std::min<size_t>(prefetch_chunk_size_, 2ULL * 1024 * 1024);
      if (init_sz < unit) init_sz = unit;
      size_t max_sz =
          opt.max_chunk_size > 0
              ? align_down(opt.max_chunk_size, unit)
              : std::max<size_t>(prefetch_chunk_size_, 64ULL * 1024 * 1024);
      if (max_sz < init_sz) max_sz = init_sz;
      adaptive_enabled_ = true;
      adaptive_initial_chunk_size_ = init_sz;
      adaptive_max_chunk_size_ = max_sz;
      adaptive_cur_chunk_size_ = init_sz;
    }
  }
}

template <typename Derived>
EnableFilePrefetching<Derived>::~EnableFilePrefetching() {
  cancel_in_flight_prefetch(/*create_fresh=*/false);
  wait_prefetch_done();
}

template <typename Derived>
void EnableFilePrefetching<Derived>::do_prefetch(size_t remote_size,
                                                 off_t offset, size_t count) {
  bool locked = true;
  // P27 (P1-3): Fast-path skip prefetch_mutex_ on interior hits inside an
  // already-notified refill block when prefetch is already active.
  const size_t fast_unit =
      std::max<size_t>(1, fs_->options_.cache_refill_unit);
  const int64_t start_blk = static_cast<int64_t>(offset / fast_unit);
  const int64_t end_blk =
      count > 0 ? static_cast<int64_t>((offset + count - 1) / fast_unit)
                : start_blk;
  if (offset > 0 && start_blk == end_blk &&
      fast_skip_scheduled_.load(std::memory_order_acquire) &&
      last_prefetch_blk_idx_.load(std::memory_order_relaxed) == start_blk) {
    const off_t end_off = offset + static_cast<off_t>(count);
    off_t cur = fast_next_read_off_.load(std::memory_order_relaxed);
    while (end_off > cur &&
           !fast_next_read_off_.compare_exchange_weak(
               cur, end_off, std::memory_order_release,
               std::memory_order_relaxed)) {
    }
    return;
  }

  prefetch_mutex_.lock();
  DEFER({
    if (locked) prefetch_mutex_.unlock();
  });

  // Fold any lock-free fast-skip progress into next_read_off_ before checking
  // sequential deviation so sequential sub-block reads never trigger false seeks.
  {
    const off_t fast_off = fast_next_read_off_.load(std::memory_order_acquire);
    if (fast_off > next_read_off_ &&
        fast_off <= offset + static_cast<off_t>(kOffsetDeviation)) {
      next_read_off_ = fast_off;
    }
  }

  // Avoid prefetching when reading data in the same range.
  if (static_cast<size_t>(next_read_off_) == offset + count) {
    return;
  }

  // For a file with a small size, always prefetch all data.
  if (static_cast<size_t>(remote_size) <= prefetch_chunk_size_) {
    // Track next_read_off_ even on the small-file path so repeated reads or
    // pin() fallbacks do not redundantly re-trigger full-file downloads (H7).
    next_read_off_ = offset + count;
    if (offset == 0) {
      derived()->try_expand_prefetch_window(remote_size);
      if (derived()->has_enough_space(remote_size)) {
        size_t streams = 1;
        auto *env = fs_->bg_vcpu_env_.bg_obj_store_env;
        if (env && env->vcpu_num > 0 && env->obj_stores[0]) {
          streams =
              env->obj_stores[0]->preferred_small_file_prefetch_streams();
        }
        const size_t refill_unit = fs_->options_.cache_refill_unit;
        if (streams > 1 && fs_->options_.prefetch_concurrency >= 2 &&
            refill_unit > 0 && remote_size > refill_unit) {
          // Leave [0, refill_unit) for foreground do_pread() to cut TTFB, and
          // fan out the remaining tail across parallel background streams.
          size_t remain = remote_size - refill_unit;
          size_t max_bg = streams - 1;
          size_t units = (remain + refill_unit - 1) / refill_unit;
          size_t bg_tasks = std::min(max_bg, units);
          size_t stride_units = (units + bg_tasks - 1) / bg_tasks;
          size_t stride = stride_units * refill_unit;
          const uint64_t gen = prefetch_gen_.load(std::memory_order_acquire);
          for (size_t off = refill_unit; off < remote_size; off += stride) {
            size_t len = std::min(stride, remote_size - off);
            bool inserted = false;
            {
              SCOPED_LOCK(in_flight_lock_);
              inserted =
                  in_flight_small_offsets_
                      .insert(
                          encode_inflight_small_key(gen, static_cast<off_t>(off)))
                      .second;
            }
            if (!inserted) continue;
            auto ctx = new RangePrefetchContext{
                this, static_cast<off_t>(off), len, gen,
                current_prefetch_cancel()};
            auto th = photon::thread_create(do_range_prefetch_tsk, ctx);
            photon::thread_migrate(th, env->get_vcpu_next());
          }
        } else {
          // Release prefetch_mutex_ before executing the small-file WAN
          // download so concurrent readers aren't serialized; prefetch_sem_ is
          // acquired inside the Photon executor thread (do_small_file_prefetch)
          // so concurrency limits are enforced without touching photon::CURRENT
          // on a potentially non-Photon caller thread (H7).
          locked = false;
          prefetch_mutex_.unlock();
          GET_BACKGROUND_OBJ_STORE_AND_PERFORM(fs_, do_small_file_prefetch, 0,
                                               remote_size);
        }
      }
    }
    return;
  }

  if (unlikely(next_read_off_ + kOffsetDeviation < offset ||
               offset + kOffsetDeviation < next_read_off_)) {
    seq_read_cnt_ = 0;
    fast_skip_scheduled_.store(false, std::memory_order_release);
    reset_prefetch(remote_size, offset);
  } else {
    seq_read_cnt_++;
  }

  next_read_off_ = offset + count;
  fast_next_read_off_.store(next_read_off_, std::memory_order_release);
  last_prefetch_blk_idx_.store(end_blk, std::memory_order_relaxed);

  // P27 (P1-3, TosFuse 73ea1ad35): Cold offset-0 overlap on large non-adaptive
  // files when executing on a Photon vCPU — kick off immediate lookahead
  // without waiting 3 full RTTs (adaptive CloudDrive preview reads remain gated
  // by seq_read_detect_count to preserve low random-preview read amplification).
  const bool cold_zero_overlap =
      (!adaptive_enabled_ && photon::CURRENT != nullptr && offset == 0 &&
       !is_prefetching_scheduled_ &&
       static_cast<size_t>(remote_size) > prefetch_chunk_size_);
  if (cold_zero_overlap ||
      seq_read_cnt_ >= fs_->options_.seq_read_detect_count) {
    adjust_next_prefetch_off(remote_size, offset);
    schedule_prefetch(remote_size);
    fast_skip_scheduled_.store(
        is_prefetching_scheduled_ &&
            seq_read_cnt_ >= fs_->options_.seq_read_detect_count,
        std::memory_order_release);
  }
}

template <typename Derived>
void EnableFilePrefetching<Derived>::adjust_next_prefetch_off(off_t remote_size,
                                                              off_t offset) {
  const size_t min_unit = std::max<size_t>(1, fs_->options_.cache_refill_unit);
  bool has_window = adaptive_enabled_ ? (prefetch_window_size_ >= 2 * min_unit)
                                      : (estimate_tasks_by_window_size() > 0);
  bool left = has_window &&
              static_cast<size_t>(offset) +
                      get_prefetch_buffer_size(prefetch_window_size_) <
                  static_cast<size_t>(next_prefetch_off_);
  bool right = is_prefetching_scheduled_ && offset > next_prefetch_off_;
  if (unlikely(left || right)) {
    reset_prefetch(remote_size, offset);
  }
}

template <typename Derived>
void EnableFilePrefetching<Derived>::reset_prefetch(off_t remote_size,
                                                    off_t offset) {
  is_prefetching_scheduled_ = false;
  fast_skip_scheduled_.store(false, std::memory_order_release);
  fast_next_read_off_.store(0, std::memory_order_release);
  prefetch_gen_.fetch_add(1, std::memory_order_acq_rel);
  cancel_in_flight_prefetch(/*create_fresh=*/true);
  // G71-P2-04: Detach cancelled adaptive ranges from overlap deduplication
  // while preserving in_flight_ranges_.size() so wait_prefetch_done() drains
  // all unwinding tasks cleanly.
  {
    SCOPED_LOCK(in_flight_lock_);
    for (auto &rg : in_flight_ranges_) {
      rg.second = 0;
    }
  }
  last_reset_prefetch_chunk_idx_ =
      (offset > 0 && prefetch_chunk_size_ > 0)
          ? (static_cast<uint64_t>(offset) / prefetch_chunk_size_)
          : 0;
  last_reset_prefetch_off_ = offset;
  auto alignment = adaptive_enabled_
                       ? std::max<size_t>(1, fs_->options_.cache_refill_unit)
                       : prefetch_chunk_size_;
  next_prefetch_off_ =
      std::min(align_up(offset, alignment), (uint64_t)remote_size);
  next_prefetch_size_ = prefetch_chunk_size_;
  // P16-B2: Demote out-of-window blocks to kRevisitOnly instead of hard-drop
  // so shuffled AI DataLoader seeks still hit RAM (while evicting before active).
  const uint64_t keep_start = static_cast<uint64_t>(std::max<off_t>(0, offset));
  const uint64_t keep_end =
      keep_start + std::max<size_t>(prefetch_window_size_, prefetch_chunk_size_);
  SharedPrefetchPool::global().demote_to_revisit_on_seek(
      SharedPrefetchPool::mount_id_for_ptr(fs_),
      std::string(static_cast<Derived *>(this)->get_path()), keep_start,
      keep_end);
  if (adaptive_enabled_) {
    adaptive_cur_chunk_size_ = adaptive_initial_chunk_size_;
    adaptive_last_chunk_size_ = 0;
  }
  LOG_DEBUG("prefetching reset file: `, next_prefetch_off: `, offset: `",
            static_cast<Derived *>(this)->get_path(), next_prefetch_off_,
            offset);
}

//
//  Prefetching algorithm:
//  +--------------------+---------------------+---------------------+
//  |        prefetch window(prefetching)      | next prefetch range |
//  +--------------------+---------------------+---------------------+
//   ^
//   |
//  read offset
//
//  next prefetch range = min(prefetch chunk size * prefetch concurrency,
//                            prefetch window / 2)
//
//  New prefetching tasks will be generated when we have less data than
//  prefetch window. After prefetching tasks generated, the prefetch window will
//  slide to next like this:
//  +--------------------+---------------------+---------------------+
//  |                    |         prefetch window(prefetching)      |
//  +--------------------+---------------------+---------------------+
//            ^
//            |
//       read offset
//
//  So we need at least prefetch window size / 2 * 3 memory buffer.
//

template <typename Derived>
bool EnableFilePrefetching<Derived>::is_prefetch_too_far_ahead() const {
  if (prefetch_window_size_ == 0) return false;
  if (next_prefetch_off_ <= next_read_off_) return false;

  size_t distance = next_prefetch_off_ - next_read_off_;
  return distance >= prefetch_window_size_;
}

template <typename Derived>
void EnableFilePrefetching<Derived>::schedule_prefetch(off_t remote_size) {
  if (photon::CURRENT == nullptr) return;
  if (adaptive_enabled_) {
    const size_t unit = std::max<size_t>(1, fs_->options_.cache_refill_unit);
    if (!is_prefetching_scheduled_ && next_prefetch_off_ < next_read_off_) {
      next_prefetch_off_ =
          std::min(align_up(next_read_off_, unit), (uint64_t)remote_size);
    }
    if (remote_size <= next_prefetch_off_) return;
    size_t remain_prefetch_size = remote_size - next_prefetch_off_;

    derived()->try_expand_prefetch_window(remain_prefetch_size);
    size_t half_win = prefetch_window_size_ / 2;
    if (half_win < unit) return;

    if (is_prefetching_scheduled_) {
      if (is_prefetch_too_far_ahead()) return;
      // Gate Wave 2 until the reader consumes past the first refill unit so
      // short/random reads only amplify by adaptive_initial_chunk_size_. Once
      // sustained streaming ramps past Wave 2 (adaptive_cur_chunk_size_ >= 4x
      // initial), allow up to 2 overlapped doubling waves (ahead < cur_chunk)
      // to hide per-stream RTT/throttling on cloud drives.
      const size_t gate =
          (adaptive_cur_chunk_size_ >= adaptive_initial_chunk_size_ * 4)
              ? adaptive_cur_chunk_size_
              : adaptive_last_chunk_size_;
      if (gate > 0 && next_prefetch_off_ > next_read_off_ &&
          static_cast<size_t>(next_prefetch_off_ - next_read_off_) >= gate) {
        return;
      }
    }

    auto running_tsks = in_flight_count();
    // P35-5 + P68 (G63-P1-07): Dynamically cap per-file prefetch concurrency
    // via per-mount BandwidthGovernor::concurrency_limiter_for_mount().
    const uint64_t pf_mid = SharedPrefetchPool::mount_id_for_ptr(fs_);
    auto mount_lim = BandwidthGovernor::global().concurrency_limiter_for_mount(
        pf_mid, static_cast<uint32_t>(std::max<int>(
                    1, fs_->options_.prefetch_concurrency_per_file)));
    const size_t dyn_conc = std::min<size_t>(
        static_cast<size_t>(fs_->options_.prefetch_concurrency_per_file),
        std::max<size_t>(1, mount_lim ? mount_lim->current()
                                      : BandwidthGovernor::global()
                                            .concurrency_limiter()
                                            .current()));
    if (running_tsks >= dyn_conc) {
      return;
    }

    size_t req_cap = std::min<size_t>(
        adaptive_max_chunk_size_, 128ULL * derived()->get_prefetch_alignment());
    size_t target = std::min({adaptive_cur_chunk_size_, half_win, req_cap,
                              remain_prefetch_size});
    if (target < remain_prefetch_size) {
      target = align_down(target, unit);
    }
    if (target == 0) return;

    off_t start = next_prefetch_off_;
    const uint64_t gen = prefetch_gen_.load(std::memory_order_acquire);
    bool overlaps = false;
    {
      SCOPED_LOCK(in_flight_lock_);
      for (const auto &rg : in_flight_ranges_) {
        if (rg.second == 0) continue;  // detached cancelled wave
        if (start < rg.first + static_cast<off_t>(rg.second) &&
            rg.first < start + static_cast<off_t>(target)) {
          overlaps = true;
          break;
        }
      }
      if (!overlaps) {
        in_flight_ranges_.emplace_back(start, target);
      }
    }

    is_prefetching_scheduled_ = true;
    next_prefetch_off_ += target;
    adaptive_last_chunk_size_ = target;
    adaptive_cur_chunk_size_ =
        std::min(adaptive_cur_chunk_size_ * 2, adaptive_max_chunk_size_);

    if (overlaps) return;

    LOG_DEBUG("adaptive prefetch scheduled file: `, off: `, size: `",
              static_cast<Derived *>(this)->get_path(), start, target);

    auto ctx = new RangePrefetchContext{this, start, target, gen,
                                        current_prefetch_cancel()};
    auto th = photon::thread_create(do_adaptive_prefetch_tsk, ctx);
    photon::thread_migrate(
        th, fs_->bg_vcpu_env_.bg_obj_store_env->get_vcpu_next());
    return;
  }

  if (remote_size <= next_prefetch_off_) return;
  size_t remain_prefetch_size = remote_size - next_prefetch_off_;

  derived()->try_expand_prefetch_window(remain_prefetch_size);
  auto expected_task_count = estimate_tasks_by_window_size();
  if (expected_task_count == 0) return;

  if (is_prefetching_scheduled_ && is_prefetch_too_far_ahead()) {
    return;
  }

  is_prefetching_scheduled_ = true;
  auto start = next_prefetch_off_;

  auto running_tsks = in_flight_count();
  const uint64_t pf_mid2 = SharedPrefetchPool::mount_id_for_ptr(fs_);
  auto mount_lim2 = BandwidthGovernor::global().concurrency_limiter_for_mount(
      pf_mid2, static_cast<uint32_t>(std::max<int>(
                   1, fs_->options_.prefetch_concurrency_per_file)));
  const uint64_t dyn_conc = std::min<uint64_t>(
      static_cast<uint64_t>(fs_->options_.prefetch_concurrency_per_file),
      std::max<uint64_t>(1, mount_lim2 ? mount_lim2->current()
                                       : BandwidthGovernor::global()
                                             .concurrency_limiter()
                                             .current()));
  uint64_t max_tsks = std::min(dyn_conc, expected_task_count);
  if (max_tsks <= running_tsks) return;

  max_tsks = max_tsks - running_tsks;

  size_t prefetch_size =
      std::min(next_prefetch_size_, max_tsks * prefetch_chunk_size_);
  prefetch_size = std::min(prefetch_window_size_ / 2, prefetch_size);
  prefetch_size = std::min(prefetch_size, remain_prefetch_size);
  if (prefetch_size == 0 || prefetch_chunk_size_ == 0) return;
  next_prefetch_off_ += prefetch_size;
  // P46-9: Ceiling division ensures the tail chunk of non-chunk-aligned files
  // is never dropped; widen chunk indices to uint64_t to avoid 32-bit wrap.
  const uint64_t num =
      (prefetch_size + prefetch_chunk_size_ - 1) / prefetch_chunk_size_;

  const uint64_t start_chunk =
      static_cast<uint64_t>(start) / prefetch_chunk_size_;
  const uint64_t gen = prefetch_gen_.load(std::memory_order_acquire);
  std::vector<uint64_t> to_download;
  to_download.reserve(num);
  {
    SCOPED_LOCK(in_flight_lock_);
    for (uint64_t i = 0; i < num; i++) {
      if (in_flight_chunks_.insert(encode_inflight_chunk_key(gen, start_chunk + i))
              .second) {
        to_download.push_back(start_chunk + i);
      }
    }
  }

  next_prefetch_size_ =
      std::min(next_prefetch_size_ * 2, fs_->max_prefetch_size_per_handle_);

  if (to_download.empty()) return;

  auto ctx = new PrefetchContext;
  ctx->prefetcher = this;
  ctx->chunk_indices = std::move(to_download);
  ctx->remote_size = remote_size;
  ctx->generation = gen;
  ctx->cancel = current_prefetch_cancel();

  auto th = photon::thread_create(prefetch_tsk, ctx);
  photon::thread_migrate(
      th, ctx->prefetcher->fs_->bg_vcpu_env_.bg_obj_store_env->get_vcpu_next());
}

template <typename Derived>
void *EnableFilePrefetching<Derived>::prefetch_tsk(void *args) {
  auto ctx = (PrefetchContext *)args;
  FAULT_INJECTION(FI_First_Prefetch_Delay, [&]() {
    if (!ctx->chunk_indices.empty() && ctx->chunk_indices.front() == 0)
      photon::thread_sleep(1);
  });
  for (auto index : ctx->chunk_indices) {
    if (ctx->generation !=
            ctx->prefetcher->prefetch_gen_.load(std::memory_order_acquire) ||
        (ctx->cancel && ctx->cancel->is_cancelled())) {
      SharedPrefetchPool::global().record_cold_lookahead_cancellation();
      SCOPED_LOCK(ctx->prefetcher->in_flight_lock_);
      ctx->prefetcher->in_flight_chunks_.erase(
          encode_inflight_chunk_key(ctx->generation, index));
      continue;
    }
    ctx->prefetcher->fs_->prefetch_sem_->wait(1);
    if (ctx->generation !=
            ctx->prefetcher->prefetch_gen_.load(std::memory_order_acquire) ||
        (ctx->cancel && ctx->cancel->is_cancelled())) {
      ctx->prefetcher->fs_->prefetch_sem_->signal(1);
      SharedPrefetchPool::global().record_cold_lookahead_cancellation();
      SCOPED_LOCK(ctx->prefetcher->in_flight_lock_);
      ctx->prefetcher->in_flight_chunks_.erase(
          encode_inflight_chunk_key(ctx->generation, index));
      continue;
    }
    auto sub_ctx = new PrefetchContext;
    sub_ctx->prefetcher = ctx->prefetcher;
    sub_ctx->chunk_indices = {index};
    sub_ctx->remote_size = ctx->remote_size;
    sub_ctx->generation = ctx->generation;
    sub_ctx->cancel = ctx->cancel;

    // TODO: use photon::threadpool with pooled_stack_allocator
    auto th = photon::thread_create(do_prefetch_tsk, sub_ctx);
    photon::thread_migrate(
        th,
        ctx->prefetcher->fs_->bg_vcpu_env_.bg_obj_store_env->get_vcpu_next());
  }

  delete ctx;
  return nullptr;
}

template <typename Derived>
void *EnableFilePrefetching<Derived>::do_prefetch_tsk(void *args) {
  auto ctx = (PrefetchContext *)args;
  auto prefetcher = ctx->prefetcher;
  const uint64_t chunk_size = prefetcher->prefetch_chunk_size_;
  const uint64_t chunk_index = ctx->chunk_indices.front();
  const uint64_t chunk_off = chunk_index * chunk_size;
  uint64_t req_len = chunk_size;
  if (ctx->remote_size > 0) {
    const uint64_t file_size = static_cast<uint64_t>(ctx->remote_size);
    if (chunk_off >= file_size) {
      req_len = 0;
    } else {
      req_len = std::min<uint64_t>(chunk_size, file_size - chunk_off);
    }
  }
  uint64_t gen = ctx->generation;
  auto cancel = ctx->cancel;
  if ((gen != 0 &&
       gen != prefetcher->prefetch_gen_.load(std::memory_order_acquire)) ||
      (cancel && cancel->is_cancelled())) {
    SharedPrefetchPool::global().record_cold_lookahead_cancellation();
  } else if (req_len > 0) {
    clouddrive::ScopedCancelToken cancel_scope(cancel);
    // P63 (G63-P0-03): Never cache per-mount IObjStore* in thread_local on
    // shared Photon vCPU threads (prevents UAF & cross-mount data leakage).
    auto back_fs =
        prefetcher->fs_->bg_vcpu_env_.bg_obj_store_env->get_obj_store();
    ssize_t pr = prefetcher->do_prefetch_range(
        back_fs, static_cast<off_t>(chunk_off), static_cast<size_t>(req_len));
    if (pr > 0) {
      // G71-P0-19: Feed per-mount measured throughput sample without double
      // debiting or double sleeping (do_refill_range already throttled once).
      report_bg_prefetch_throughput(prefetcher->fs_, pr);
    }
    if (pr < 0) {
      if (pr != -ECANCELED && gen != 0) {
        // Cold-lookahead failure cancellation: abort remaining queued tasks in
        // this speculative wave without clobbering a newer generation.
        uint64_t expected = gen;
        prefetcher->prefetch_gen_.compare_exchange_strong(
            expected, gen + 1, std::memory_order_acq_rel);
      }
      SharedPrefetchPool::global().record_cold_lookahead_cancellation();
    }
  }

  prefetcher->fs_->prefetch_sem_->signal(1);

  {
    SCOPED_LOCK(prefetcher->in_flight_lock_);
    prefetcher->in_flight_chunks_.erase(
        encode_inflight_chunk_key(gen, chunk_index));
  }

  delete ctx;
  return nullptr;
}

template <typename Derived>
void *EnableFilePrefetching<Derived>::do_range_prefetch_tsk(void *args) {
  auto ctx = static_cast<RangePrefetchContext *>(args);
  auto prefetcher = ctx->prefetcher;
  off_t off = ctx->offset;
  size_t sz = ctx->size;
  uint64_t gen = ctx->generation;
  auto cancel = ctx->cancel;
  delete ctx;

  if ((gen != 0 &&
       gen != prefetcher->prefetch_gen_.load(std::memory_order_acquire)) ||
      (cancel && cancel->is_cancelled())) {
    SharedPrefetchPool::global().record_cold_lookahead_cancellation();
  } else {
    prefetcher->fs_->prefetch_sem_->wait(1);
    if ((gen != 0 &&
         gen != prefetcher->prefetch_gen_.load(std::memory_order_acquire)) ||
        (cancel && cancel->is_cancelled())) {
      prefetcher->fs_->prefetch_sem_->signal(1);
      SharedPrefetchPool::global().record_cold_lookahead_cancellation();
    } else {
      clouddrive::ScopedCancelToken cancel_scope(cancel);
      auto back_fs =
          prefetcher->fs_->bg_vcpu_env_.bg_obj_store_env->get_obj_store();
      ssize_t pr = prefetcher->do_prefetch_range(back_fs, off, sz);
      prefetcher->fs_->prefetch_sem_->signal(1);
      if (pr > 0) {
        report_bg_prefetch_throughput(prefetcher->fs_, pr);
      }
      if (pr < 0) {
        if (pr != -ECANCELED && gen != 0) {
          uint64_t expected = gen;
          prefetcher->prefetch_gen_.compare_exchange_strong(
              expected, gen + 1, std::memory_order_acq_rel);
        }
        SharedPrefetchPool::global().record_cold_lookahead_cancellation();
      }
    }
  }

  {
    SCOPED_LOCK(prefetcher->in_flight_lock_);
    prefetcher->in_flight_small_offsets_.erase(
        encode_inflight_small_key(gen, off));
  }
  return nullptr;
}

template <typename Derived>
void *EnableFilePrefetching<Derived>::do_adaptive_prefetch_tsk(void *args) {
  auto ctx = static_cast<RangePrefetchContext *>(args);
  auto prefetcher = ctx->prefetcher;
  off_t off = ctx->offset;
  size_t sz = ctx->size;
  uint64_t gen = ctx->generation;
  auto cancel = ctx->cancel;
  delete ctx;

  if ((gen != 0 &&
       gen != prefetcher->prefetch_gen_.load(std::memory_order_acquire)) ||
      (cancel && cancel->is_cancelled())) {
    SharedPrefetchPool::global().record_cold_lookahead_cancellation();
  } else {
    prefetcher->fs_->prefetch_sem_->wait(1);
    if ((gen != 0 &&
         gen != prefetcher->prefetch_gen_.load(std::memory_order_acquire)) ||
        (cancel && cancel->is_cancelled())) {
      prefetcher->fs_->prefetch_sem_->signal(1);
      SharedPrefetchPool::global().record_cold_lookahead_cancellation();
    } else {
      clouddrive::ScopedCancelToken cancel_scope(cancel);
      auto back_fs =
          prefetcher->fs_->bg_vcpu_env_.bg_obj_store_env->get_obj_store();
      ssize_t pr = prefetcher->do_prefetch_range(back_fs, off, sz);
      prefetcher->fs_->prefetch_sem_->signal(1);
      if (pr > 0) {
        report_bg_prefetch_throughput(prefetcher->fs_, pr);
      }
      if (pr < 0) {
        if (pr != -ECANCELED && gen != 0) {
          uint64_t expected = gen;
          prefetcher->prefetch_gen_.compare_exchange_strong(
              expected, gen + 1, std::memory_order_acq_rel);
        }
        SharedPrefetchPool::global().record_cold_lookahead_cancellation();
      }
    }
  }

  {
    SCOPED_LOCK(prefetcher->in_flight_lock_);
    const bool is_stale_gen =
        (gen != prefetcher->prefetch_gen_.load(std::memory_order_acquire));
    auto erase_match = [&](size_t target_sz) -> bool {
      for (auto it = prefetcher->in_flight_ranges_.begin();
           it != prefetcher->in_flight_ranges_.end(); ++it) {
        if (it->first == off && it->second == target_sz) {
          prefetcher->in_flight_ranges_.erase(it);
          return true;
        }
      }
      return false;
    };
    if (is_stale_gen) {
      if (!erase_match(0)) (void)erase_match(sz);
    } else {
      if (!erase_match(sz)) (void)erase_match(0);
    }
  }
  return nullptr;
}

template <typename Derived>
ssize_t EnableFilePrefetching<Derived>::do_small_file_prefetch(
    IObjStore *obj_store, off_t offset, size_t count) {
  bool acquired_sem = false;
  if (photon::CURRENT != nullptr) {
    fs_->prefetch_sem_->wait(1);
    acquired_sem = true;
  }
  DEFER({
    if (acquired_sem) fs_->prefetch_sem_->signal(1);
  });
  return do_prefetch_range(obj_store, offset, count);
}

template <typename Derived>
ssize_t EnableFilePrefetching<Derived>::do_prefetch_range(IObjStore *obj_store,
                                                          off_t offset,
                                                          size_t count) {
  ScopedBackgroundIo bg_io;
  uint64_t end = photon::sat_add(offset, count);
  auto alignment = derived()->get_prefetch_alignment();

  if (offset % alignment != 0) {
    offset = offset / alignment * alignment;
  }

  if (end % alignment != 0) {
    end = photon::sat_add(end, alignment - 1) / alignment * alignment;
  }

  uint64_t max_req = kMaxPrefetchSizePerRequest;
  if (adaptive_enabled_ && obj_store &&
      obj_store->get_backend_type() == IObjStore::StorageBackend::kCloudDrive) {
    uint64_t buf_cap = 128ULL * alignment;
    max_req = std::min<uint64_t>(
        std::max<uint64_t>(kMaxPrefetchSizePerRequest, adaptive_max_chunk_size_),
        buf_cap);
  }

  uint64_t remain = end - offset;
  ssize_t read = 0;
  while (remain > 0) {
    off_t min = std::min(max_req, remain);
    remain -= min;
    auto ret = derived()->bg_try_refill_range(obj_store, offset,
                                              static_cast<size_t>(min));
    if (ret < 0) {
      return ret;
    }
    read += ret;
    // Reach the end of the file.
    if (ret < min) {
      return read;
    }
    offset += ret;
  }
  return read;
}

template <typename Derived>
void EnableFilePrefetching<Derived>::wait_prefetch_done() {
  // P53 (P1-20): Emit periodic 60s stuck-drain diagnostic warning instead of
  // spinning silently forever if a prefetch coroutine hangs.
  const auto start_tp = std::chrono::steady_clock::now();
  uint64_t next_warn_sec = 60;
  while (in_flight_count() > 0) {
    AUTO_USLEEP(3000);
    auto elapsed_sec = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - start_tp)
            .count());
    if (elapsed_sec >= next_warn_sec) {
      LOG_WARN("wait_prefetch_done stuck for `s (in_flight=`)", elapsed_sec,
               in_flight_count());
      next_warn_sec += 60;
    }
  }
}

template <typename Derived>
void EnableFilePrefetching<Derived>::detect_eviction_on_cache_miss(
    off_t remote_size, off_t offset) {
  photon::scoped_lock lock(prefetch_mutex_);
  if (offset >= next_prefetch_off_) return;

  if (adaptive_enabled_) {
    const size_t unit = std::max<size_t>(1, fs_->options_.cache_refill_unit);
    if (last_reset_prefetch_off_ >= 0 &&
        static_cast<uint64_t>(offset) / unit ==
            static_cast<uint64_t>(last_reset_prefetch_off_) / unit) {
      return;
    }
    bool in_flight = false;
    {
      SCOPED_LOCK(in_flight_lock_);
      for (const auto &rg : in_flight_ranges_) {
        if (offset >= rg.first &&
            offset < rg.first + static_cast<off_t>(rg.second)) {
          in_flight = true;
          break;
        }
      }
    }
    if (!in_flight) {
      LOG_DEBUG("eviction detected at offset `, next_prefetch_off: `", offset,
                next_prefetch_off_);
      reset_prefetch(remote_size, offset);
    }
    return;
  }

  const uint64_t chunk_idx =
      (offset > 0 && prefetch_chunk_size_ > 0)
          ? (static_cast<uint64_t>(offset) / prefetch_chunk_size_)
          : 0;
  // Suppress redundant detections.
  if (chunk_idx == last_reset_prefetch_chunk_idx_) return;
  // Data should have been cached (offset < next_prefetch_off_) but is not
  // currently being downloaded (not in-flight) -> eviction detected.
  bool in_flight = false;
  {
    const uint64_t cur_gen = prefetch_gen_.load(std::memory_order_acquire);
    SCOPED_LOCK(in_flight_lock_);
    in_flight =
        in_flight_chunks_.find(encode_inflight_chunk_key(cur_gen, chunk_idx)) !=
        in_flight_chunks_.end();
  }
  if (!in_flight) {
    LOG_DEBUG("eviction detected at offset `, next_prefetch_off: `", offset,
              next_prefetch_off_);
    reset_prefetch(remote_size, offset);
  }
}

template class EnableFilePrefetching<OssCachedReader>;

};  // namespace OssFileSystem

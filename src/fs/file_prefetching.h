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

#include <photon/photon.h>
#include <photon/thread/thread.h>
#include <sys/types.h>

#include <atomic>
#include <unordered_set>
#include <utility>
#include <vector>

#include "oss/clouddrive/cd_cancel_token.h"

namespace OssFileSystem {

// photon::http_client only supports less than 28(32 - 4) iovcnt in 0.8 version.
// Our block_size is 1MB, so we limit the max prefetch size to 16MB
// to avoid potential stack overflow.
static const uint64_t kMaxPrefetchSizePerRequest = 16 * 1024 * 1024;

class OssFs;
class FileInode;
class IObjStore;

// Derived Must be a subclass of Reader and provide:
//  - size_t get_prefetch_alignment();
//  - bool has_enough_space(size_t);
//  - void try_expand_prefetch_window(size_t);
//  - ssize_t bg_try_refill_range(IObjStore*, off_t, size_t);
template <typename Derived>
class EnableFilePrefetching {
 public:
  struct PrefetchContext {
    EnableFilePrefetching *prefetcher;
    std::vector<uint64_t> chunk_indices;
    off_t remote_size = 0;
    uint64_t generation = 0;
    clouddrive::CancelTokenPtr cancel;
  };

  struct RangePrefetchContext {
    EnableFilePrefetching *prefetcher;
    off_t offset;
    size_t size;
    uint64_t generation = 0;
    clouddrive::CancelTokenPtr cancel;
  };

  EnableFilePrefetching(OssFs *fs);
  ~EnableFilePrefetching();

  void do_prefetch(size_t remote_size, off_t offset, size_t count);

  void wait_prefetch_done();

  inline static size_t get_prefetch_buffer_size(size_t prefetch_window_size) {
    return prefetch_window_size / 2 * 3;
  }
  inline static size_t get_prefetch_window_size(size_t prefetch_buffer_size) {
    return prefetch_buffer_size / 3 * 2;
  }

  // Called from read path on cache miss to detect and handle eviction.
  void detect_eviction_on_cache_miss(off_t remote_size, off_t offset);

 protected:
  Derived *derived() {
    return static_cast<Derived *>(this);
  }

  ssize_t do_prefetch_range(IObjStore *obj_store, off_t offset, size_t count);
  ssize_t do_small_file_prefetch(IObjStore *obj_store, off_t offset,
                                 size_t count);

  void reset_prefetch(off_t remote_size, off_t offset);
  void adjust_next_prefetch_off(off_t remote_size, off_t offset);
  void schedule_prefetch(off_t remote_size);

  uint64_t estimate_tasks_by_window_size() const {
    return prefetch_chunk_size_ > 0
               ? (prefetch_window_size_ / 2 / prefetch_chunk_size_)
               : 0;
  }

  bool is_prefetch_too_far_ahead() const;

  // Returns the number of chunks currently being downloaded.
  size_t in_flight_count() {
    SCOPED_LOCK(in_flight_lock_);
    return in_flight_chunks_.size() + in_flight_small_offsets_.size() +
           in_flight_ranges_.size();
  }

  clouddrive::CancelTokenPtr current_prefetch_cancel() {
    SCOPED_LOCK(in_flight_lock_);
    return prefetch_cancel_;
  }

  void cancel_in_flight_prefetch(bool create_fresh) {
    clouddrive::CancelTokenPtr old_tok;
    {
      SCOPED_LOCK(in_flight_lock_);
      old_tok = std::move(prefetch_cancel_);
      prefetch_cancel_ =
          create_fresh ? std::make_shared<clouddrive::CancelToken>() : old_tok;
    }
    if (old_tok) old_tok->cancel();
  }

  static void *prefetch_tsk(void *args);
  static void *do_prefetch_tsk(void *args);
  static void *do_range_prefetch_tsk(void *args);
  static void *do_adaptive_prefetch_tsk(void *args);

  OssFs *fs_ = nullptr;

  photon::mutex prefetch_mutex_;

  // For sequential read detection.
  static const uint32_t kOffsetDeviation = 2 * 1024 * 1024;
  off_t next_read_off_ = 0;
  int seq_read_cnt_ = 0;
  // P27 (P1-3, TosFuse ba9165a46): Lock-free fast-skip state avoiding
  // prefetch_mutex_ contention on repeated interior reads within the same
  // already-scheduled refill block.
  std::atomic<int64_t> last_prefetch_blk_idx_{-1};
  std::atomic<bool> fast_skip_scheduled_{false};
  std::atomic<off_t> fast_next_read_off_{0};

  // For prefetching tasks.
  bool is_prefetching_scheduled_ = false;
  std::atomic<size_t> prefetch_window_size_ = {0};
  size_t prefetch_chunk_size_ = 0;
  off_t next_prefetch_off_ = 0;
  size_t next_prefetch_size_ = 0;

  // Adaptive doubling prefetch chunk sizing (when enabled by backend).
  bool adaptive_enabled_ = false;
  size_t adaptive_initial_chunk_size_ = 0;
  size_t adaptive_max_chunk_size_ = 0;
  size_t adaptive_cur_chunk_size_ = 0;
  size_t adaptive_last_chunk_size_ = 0;
  off_t last_reset_prefetch_off_ = -1;

  // Tracks chunk indices / byte ranges currently being downloaded.
  photon::spinlock in_flight_lock_;
  std::unordered_set<uint64_t> in_flight_chunks_;
  std::unordered_set<off_t> in_flight_small_offsets_;
  std::vector<std::pair<off_t, size_t>> in_flight_ranges_;
  uint64_t last_reset_prefetch_chunk_idx_ = 0;
  // P16-B2: Cold-lookahead cancellation generation (bumped on seek or cold
  // prefetch error so superseded lookahead tasks abort without wasted GETs).
  std::atomic<uint64_t> prefetch_gen_{1};
  // Cooperative HTTP cancellation token for the current prefetch generation
  // (protected by in_flight_lock_); cancelled on seek reset and handle close so
  // superseded in-flight downloads abort promptly instead of hogging bandwidth.
  clouddrive::CancelTokenPtr prefetch_cancel_ =
      std::make_shared<clouddrive::CancelToken>();
};

};  // namespace OssFileSystem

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

#include "shared_data_pool.h"

#include <photon/common/utility.h>
#include <photon/thread/thread.h>

#include "common/logger.h"
#include "common/macros.h"

namespace OssFileSystem {
SharedDataBufferPool::SharedDataBufferPool(size_t block_size,
                                           size_t pool_capacity,
                                           size_t max_cached_blocks,
                                           uint64_t purge_interval_ms,
                                           size_t read_quota_blocks)
    : FixedBlockMemoryPool(block_size, pool_capacity, max_cached_blocks,
                           purge_interval_ms),
      read_quota_blocks_(read_quota_blocks) {}

std::vector<char *> SharedDataBufferPool::try_allocate(size_t count,
                                                       bool ignore_limit) {
  SCOPED_LOCK(lock_);
  // Unlimited read (read_quota_blocks_ == SIZE_MAX) plus held write buffers
  // would wrap the bounded-read limit around to a tiny value and starve reads;
  // sat_add saturates to SIZE_MAX instead of overflowing.
  const size_t limit = ignore_limit
                           ? std::numeric_limits<size_t>::max()
                           : photon::sat_add(read_quota_blocks_, write_used_);
  return take_blocks_locked(count, limit);
}

std::vector<char *> SharedDataBufferPool::allocate_write(size_t count) {
  if (count == 0) return {};
  std::vector<char *> addresses;
  size_t used_snapshot = 0;
  size_t write_snapshot = 0;
  const auto deadline =
      std::chrono::steady_clock::now() +
      std::chrono::milliseconds(write_wait_timeout_ms_);
  while (true) {
    bool over_hard_limit = false;
    {
      SCOPED_LOCK(lock_);
      if (write_hard_limit_blocks_ != std::numeric_limits<size_t>::max()) {
        if (count > write_hard_limit_blocks_) {
          LOG_WARN(
              "write buffer pool request ` blocks exceeds hard limit ` blocks",
              count, write_hard_limit_blocks_);
          return {};
        }
        if (write_used_ > write_hard_limit_blocks_ ||
            count > write_hard_limit_blocks_ - write_used_) {
          over_hard_limit = true;
        }
      }
      if (!over_hard_limit) {
        addresses =
            take_blocks_locked(count, std::numeric_limits<size_t>::max());
        write_used_ += addresses.size();
        used_snapshot = used_;
        write_snapshot = write_used_;
      }
    }
    if (!over_hard_limit) break;
    if (std::chrono::steady_clock::now() >= deadline) {
      LOG_WARN("write buffer pool hard limit ` reached for request ` blocks",
               write_hard_limit_blocks_, count);
      return {};
    }
    if (photon::CURRENT != nullptr) {
      photon::thread_usleep(1000);
    } else {
      std::unique_lock<std::mutex> wl(write_wait_mu_);
      write_wait_cv_.wait_for(wl, std::chrono::milliseconds(2));
    }
  }

  if (pool_capacity_ != std::numeric_limits<size_t>::max() &&
      used_snapshot > pool_capacity_) {
    // clang-format off
    LOG_EVERY_N(100, ALOG_WARN,
        "write path holds ` blocks, pool used ` exceeds capacity `, memory is over budget",
        write_snapshot, used_snapshot, pool_capacity_);
    // clang-format on
  }
  return addresses;
}

// write_used_ and the block return must happen under one lock.
void SharedDataBufferPool::deallocate_write(
    const std::vector<char *> &addresses) {
  size_t free_cnt = 0;
  {
    SCOPED_LOCK(lock_);
    RELEASE_ASSERT(write_used_ >= addresses.size());
    write_used_ -= addresses.size();
    free_cnt = return_blocks_locked(addresses);
  }
  free_excess(addresses, free_cnt);
  write_wait_cv_.notify_all();
}

size_t SharedDataBufferPool::write_used_blocks() {
  SCOPED_LOCK(lock_);
  return write_used_;
}

double SharedDataBufferPool::read_usage_ratio() {
  if (read_quota_blocks_ == 0 ||
      read_quota_blocks_ == std::numeric_limits<size_t>::max()) {
    return 0.0;
  }
  SCOPED_LOCK(lock_);
  return static_cast<double>(used_ - write_used_) / read_quota_blocks_;
}

};  // namespace OssFileSystem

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

#include <unistd.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_set>

#include "common/idle_preupload.h"
#include "common/macros.h"

namespace photon {
class Executor;
}  // namespace photon

namespace OssFileSystem {

class IObjStore;

// All callers hold the owning inode's wlock externally.
class ChunkMap {
 public:
  explicit ChunkMap(uint64_t chunk_size) : chunk_size_(chunk_size) {}

  uint64_t chunk_size() const {
    return chunk_size_;
  }

  bool is_dirty(uint64_t cid) const {
    return dirty_chunks_.count(cid) != 0;
  }

  // Range: [begin, end). Returns true if any dirty chunk overlaps the range.
  bool is_range_dirty(uint64_t begin, uint64_t end) const {
    auto start_chunk = begin / chunk_size_;
    auto end_chunk = (end + chunk_size_ - 1) / chunk_size_;
    for (auto cid = start_chunk; cid < end_chunk; ++cid) {
      if (is_dirty(cid)) return true;
    }
    return false;
  }

  void mark_dirty(uint64_t cid) {
    dirty_chunks_.insert(cid);
    loaded_chunks_.insert(cid);
  }

  bool is_loaded(uint64_t cid) const {
    return loaded_chunks_.count(cid) != 0 || dirty_chunks_.count(cid) != 0;
  }

  void mark_loaded(uint64_t cid) { loaded_chunks_.insert(cid); }

  // Returns true if every chunk overlapping [range_begin, range_end) is dirty.
  bool is_range_fully_dirty(uint64_t begin, uint64_t end) const {
    if (end <= begin) return false;
    auto start_chunk = begin / chunk_size_;
    auto end_chunk = (end + chunk_size_ - 1) / chunk_size_;
    for (auto cid = start_chunk; cid < end_chunk; ++cid) {
      if (!is_dirty(cid)) return false;
    }
    return true;
  }

  size_t dirty_chunk_count() const {
    return dirty_chunks_.size();
  }

  void erase_above_chunk(uint64_t new_size) {
    const uint64_t threshold = (new_size + chunk_size_ - 1) / chunk_size_;
    for (auto it = dirty_chunks_.begin(); it != dirty_chunks_.end();) {
      it = (*it >= threshold) ? dirty_chunks_.erase(it) : std::next(it);
    }
    for (auto it = loaded_chunks_.begin(); it != loaded_chunks_.end();) {
      it = (*it >= threshold) ? loaded_chunks_.erase(it) : std::next(it);
    }
  }

  void clear() {
    dirty_chunks_.clear();
    loaded_chunks_.clear();
  }

 private:
  const uint64_t chunk_size_;
  std::unordered_set<uint64_t> dirty_chunks_;
  std::unordered_set<uint64_t> loaded_chunks_;
};

// All access to RandomWriteContext is serialized by the owning inode's
// lock; no internal synchronization needed.
struct RandomWriteContext {
  explicit RandomWriteContext(uint64_t chunk_size) : chunks(chunk_size) {}
  RandomWriteContext(const RandomWriteContext &) = delete;
  RandomWriteContext &operator=(const RandomWriteContext &) = delete;
  ~RandomWriteContext() {
    if (staging_fd >= 0) ::close(staging_fd);
  }

  int staging_fd = -1;
  ChunkMap chunks;
  uint64_t remote_size = 0;
  std::string upload_path;  // refreshed on first dirty write after rename
  int ref_count = 0;
  // Cached st_blocks bytes of the staging file. Every site that mutates the
  // staging file (under the inode wlock) refreshes it, so "old" values for
  // disk-usage accounting read the cache instead of issuing an extra fstat.
  int64_t staging_disk_bytes = 0;

  // Linux 6.9+ write-path FUSE_PASSTHROUGH state: when active, kernel writes
  // land directly in staging_fd without FUSE_WRITE callbacks; getattr/setattr/
  // flush reconcile live size & mtime via fstat(staging_fd).
  // write_passthrough_owner points to the specific IWriter instance that owns
  // the attached passthrough handle so transient internal writers (periodic
  // sync, ftruncate, rename dirty-flush) never prematurely clear the flag on
  // close().
  bool write_passthrough_active = false;
  bool write_pt_marked_dirty = false;
  bool write_pt_seeded_existing = false;
  void *write_passthrough_owner = nullptr;
  uint64_t passthrough_synced_size = 0;
  struct timespec passthrough_synced_mtime = {};

  // Optional zero-disk sequential streaming upload state (CloudDrive mode when
  // streaming_upload = true). All fields are serialized by the inode wlock.
  bool stream_eligible = false;
  int stream_error = 0;
  uint64_t stream_written = 0;
  uint64_t stream_known_total = 0;
  uint64_t stream_chunk_size = 0;
  uint64_t stream_write_wait_ms = 0;
  std::string stream_buf;
  void *stream_ctx = nullptr;
  photon::Executor *stream_executor = nullptr;
  IObjStore *stream_store = nullptr;

  // P16-B2: Idle pre-upload & part version tracking for OssRandomWriter
  // (3-full-part threshold background pre-upload + partial-rewrite invalidation).
  std::shared_ptr<PartVersionTracker> part_versions =
      std::make_shared<PartVersionTracker>();
  std::unordered_set<uint32_t> preupload_submitted_parts;
  uint64_t clean_chunk_cache_reuses = 0;

  // Coordination for out-of-order concurrent pwrite() threads waiting up to
  // stream_write_wait_ms for preceding sequential chunks to advance
  // stream_written (avoids spurious -ESPIPE or disk staging fallback).
  std::mutex stream_wait_mu;
  std::condition_variable stream_wait_cv;
  std::atomic<bool> stream_eligible_atomic{false};
  std::atomic<uint64_t> stream_written_atomic{0};

  void notify_stream_progress() {
    {
      std::lock_guard<std::mutex> lk(stream_wait_mu);
      stream_eligible_atomic.store(stream_eligible && stream_error == 0,
                                   std::memory_order_release);
      stream_written_atomic.store(stream_written, std::memory_order_release);
    }
    stream_wait_cv.notify_all();
  }
};

}  // namespace OssFileSystem

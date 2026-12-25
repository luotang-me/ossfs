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
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_set>

#include <photon/thread/thread.h>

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

// P17 (P0-3): Ref-counted background pre-upload MPU session shared between
// RandomWriteContext and in-flight IdlePreuploadScheduler tasks so tasks never
// dangle after truncate/close and flush_multipart() can claim the live upload
// context and skip re-uploading unchanged pre-uploaded parts.
struct PreuploadSession {
  std::mutex mu;
  void *mpu_ctx = nullptr;
  // P26 (P0-11): Single shared dup'd staging FD per session (eliminates
  // per-task F_DUPFD_CLOEXEC EMFILE exhaustion) and lazy off-inode-lock MPU
  // initializer executed by the idle pre-upload worker.
  int shared_dup_fd = -1;
  bool init_attempted = false;
  uint64_t part_size = 0;
  std::string upload_path;
  // P60 (N-P1-13): Snapshot metadata/hardlink version when preupload begins so
  // concurrent chmod/chown/setxattr/link invalidates adoption before Complete.
  uint64_t snapshot_attr_pub_version = 0;
  uint32_t snapshot_nlink = 1;
  std::atomic<bool> cancelled{false};
  std::atomic<uint32_t> inflight{0};
  std::condition_variable inflight_cv;
  std::function<int(void **)> init_fn;
  std::function<void(void *)> abort_fn;

  // P33-6 (TosFuse BeginRewrite / FinishRewriteBarrier): Per-part in-flight
  // barrier serializing local staging_fd rewrites against concurrent
  // IdlePreuploadScheduler part uploads.
  std::unordered_map<uint32_t, uint32_t> part_inflight;
  std::condition_variable part_cv;

  void enter_part_inflight(uint32_t part_num) {
    std::lock_guard<std::mutex> lk(mu);
    part_inflight[part_num]++;
  }

  void leave_part_inflight(uint32_t part_num) {
    std::lock_guard<std::mutex> lk(mu);
    auto it = part_inflight.find(part_num);
    if (it != part_inflight.end()) {
      if (it->second <= 1) {
        part_inflight.erase(it);
      } else {
        it->second--;
      }
      part_cv.notify_all();
    }
  }

  bool wait_parts_range_inflight(uint32_t first_p, uint32_t last_p,
                                 uint64_t max_wait_ms = 5000) {
    if (first_p > last_p) return true;
    auto has_overlap = [&]() -> bool {
      for (const auto &kv : part_inflight) {
        if (kv.first >= first_p && kv.first <= last_p && kv.second > 0) {
          return true;
        }
      }
      return false;
    };
    const bool unbounded = (max_wait_ms == 0);
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(max_wait_ms);
    if (photon::CURRENT != nullptr) {
      while (unbounded || std::chrono::steady_clock::now() < deadline) {
        {
          std::lock_guard<std::mutex> lk(mu);
          if (!has_overlap()) return true;
        }
        photon::thread_usleep(2000);
      }
      std::lock_guard<std::mutex> lk(mu);
      return !has_overlap();
    }
    std::unique_lock<std::mutex> lk(mu);
    if (unbounded) {
      part_cv.wait(lk, [&]() { return !has_overlap(); });
      return true;
    }
    return part_cv.wait_until(lk, deadline, [&]() { return !has_overlap(); });
  }

  void enter_inflight() {
    inflight.fetch_add(1, std::memory_order_acq_rel);
  }

  void leave_inflight() {
    if (inflight.fetch_sub(1, std::memory_order_acq_rel) == 1) {
      std::lock_guard<std::mutex> lk(mu);
      inflight_cv.notify_all();
    }
  }

  // P29 (NEW-P0-11) + P37-1: Cancel session and wait for all in-flight
  // pre-upload readers using `shared_dup_fd` to exit BEFORE truncating/mutating/
  // closing the underlying staging FD. `max_wait_ms == 0` waits cooperatively
  // until all active readers finish.
  bool cancel_and_wait_inflight(uint64_t max_wait_ms = 5000) {
    cancelled.store(true, std::memory_order_release);
    if (inflight.load(std::memory_order_acquire) == 0) return true;
    const bool unbounded = (max_wait_ms == 0);
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(max_wait_ms);
    if (photon::CURRENT != nullptr) {
      while (inflight.load(std::memory_order_acquire) > 0 &&
             (unbounded || std::chrono::steady_clock::now() < deadline)) {
        photon::thread_usleep(2000);
      }
      return inflight.load(std::memory_order_acquire) == 0;
    }
    std::unique_lock<std::mutex> lk(mu);
    if (unbounded) {
      inflight_cv.wait(lk, [this]() {
        return inflight.load(std::memory_order_acquire) == 0;
      });
      return true;
    }
    return inflight_cv.wait_until(lk, deadline, [this]() {
      return inflight.load(std::memory_order_acquire) == 0;
    });
  }

  ~PreuploadSession() {
    void *ctx = nullptr;
    int fd_to_close = -1;
    {
      std::lock_guard<std::mutex> lk(mu);
      ctx = mpu_ctx;
      mpu_ctx = nullptr;
      fd_to_close = shared_dup_fd;
      shared_dup_fd = -1;
    }
    if (fd_to_close >= 0) {
      ::close(fd_to_close);
    }
    if (ctx && abort_fn) {
      abort_fn(ctx);
    }
  }

  void *claim_mpu_ctx() {
    std::lock_guard<std::mutex> lk(mu);
    void *ctx = mpu_ctx;
    mpu_ctx = nullptr;
    return ctx;
  }
};

// All access to RandomWriteContext is serialized by the owning inode's
// lock; no internal synchronization needed.
struct RandomWriteContext {
  explicit RandomWriteContext(uint64_t chunk_size) : chunks(chunk_size) {}
  RandomWriteContext(const RandomWriteContext &) = delete;
  RandomWriteContext &operator=(const RandomWriteContext &) = delete;
  ~RandomWriteContext() {
    if (preupload_session) {
      (void)preupload_session->cancel_and_wait_inflight(/*max_wait_ms=*/0);
      preupload_session.reset();
    }
    if (staging_fd >= 0) ::close(staging_fd);
  }

  // P37-1: Unified pre-upload cancellation & drain barrier. Returns true iff
  // all in-flight staging_fd readers exited cleanly; never mutates staging_fd
  // underneath active readers on timeout!
  bool reset_preupload_session(uint64_t max_wait_ms = 30000) {
    if (part_versions) {
      part_versions->bump_upload_generation();
    }
    preupload_submitted_parts.clear();
    if (!preupload_session) return true;
    if (!preupload_session->cancel_and_wait_inflight(max_wait_ms)) {
      return false;
    }
    preupload_session.reset();
    return true;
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

  // P16-B2 / P17 (P0-3): Idle pre-upload & part version tracking for
  // OssRandomWriter (3-full-part threshold real background UploadPart +
  // partial-rewrite invalidation + flush_multipart() ETag reuse).
  std::shared_ptr<PartVersionTracker> part_versions =
      std::make_shared<PartVersionTracker>();
  std::unordered_set<uint32_t> preupload_submitted_parts;
  std::shared_ptr<PreuploadSession> preupload_session;
  uint64_t preupload_reused_parts = 0;
  uint64_t clean_chunk_cache_reuses = 0;
  // P19 (P2-4): Staging WRITE_THROUGH page-cache capping tracker.
  uint64_t wt_unflushed_bytes = 0;
  off_t wt_window_start = 0;
  uint64_t wt_flushes = 0;
  // P68 (G63-P1-10 / G63-P1-12): Per-4 KiB staging page CRC64 anti-bitrot map,
  // 4 KiB dirty page bitmap count, and sparse hole tracking for SEEK_HOLE/DATA.
  bool has_punched_holes = false;
  std::unordered_map<uint64_t, uint64_t> staging_page_crc64;
  std::unordered_set<uint64_t> dirty_4k_pages;
  uint64_t dirty_4k_bytes() const {
    return static_cast<uint64_t>(dirty_4k_pages.size()) * 4096ULL;
  }

  // Coordination for out-of-order concurrent pwrite() threads waiting up to
  // stream_write_wait_ms for preceding sequential chunks to advance
  // stream_written (avoids spurious -ESPIPE or disk staging fallback).
  std::mutex stream_wait_mu;
  std::condition_variable stream_wait_cv;
  std::atomic<bool> stream_eligible_atomic{false};
  std::atomic<uint64_t> stream_written_atomic{0};

  // P34-3: Coalesced fdatasync/flush coordination so concurrent fdatasync()
  // callers wait on the active flush generation without executing redundant
  // serial WAN uploads or stalling clean readers on exclusive inode_lock.
  std::mutex flush_mu;
  std::condition_variable flush_cv;
  bool flush_in_progress = false;
  uint64_t flush_gen = 0;
  int last_flush_err = 0;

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

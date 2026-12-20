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

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

namespace OssFileSystem {
namespace clouddrive {

// Coalescing async metadata writeback cache for setattr/utimens (inspired by
// TosFuse MetadataWritebackCache).
//
// Features:
//   - Coalesces repeated mtime/atime updates for the same path in RAM so S3
//     CopyObject metadata mutations do not stall foreground setattr/touch.
//   - 80% active entry / 20% in-flight snapshot memory budget guard.
//   - Strict namespace barriers: drain_path() waits for pending/inflight deltas
//     before fsync/rename/close; retire_path() cancels pending deltas on unlink.
class MetadataWritebackCache {
 public:
  using FlushFn = std::function<int(const std::string &path, int64_t mtime_ms,
                                    int64_t atime_ms)>;
  using ThreadWrapFn = std::function<void(std::function<void()>)>;

  struct Stats {
    uint64_t enqueued = 0;
    uint64_t coalesced = 0;
    uint64_t flushed = 0;
    uint64_t flush_errors = 0;
    uint64_t retired = 0;
    size_t pending_entries = 0;
    uint64_t entry_bytes = 0;
  };

  MetadataWritebackCache(FlushFn flush_fn, uint64_t flush_delay_ms = 200,
                         uint64_t max_memory_bytes = 16ULL * 1024 * 1024,
                         ThreadWrapFn thread_wrap = nullptr);
  ~MetadataWritebackCache();

  MetadataWritebackCache(const MetadataWritebackCache &) = delete;
  MetadataWritebackCache &operator=(const MetadataWritebackCache &) = delete;

  // Enqueues or coalesces a metadata timestamp delta for `path`.
  // Returns true if accepted asynchronously, false if memory budget is full
  // (caller should fall back to synchronous flush).
  bool enqueue_times(const std::string &path, int64_t mtime_ms,
                     int64_t atime_ms);

  // Namespace barrier: forces immediate flush of `path` (and waits if an async
  // snapshot is currently in-flight for `path`). Returns 0 or last flush error.
  int drain_path(const std::string &path);

  // Namespace retirement (unlink / delete): drops any unsent pending delta and
  // waits for any in-flight flush of `path` to settle so deleted paths are
  // never resurrected.
  void retire_path(const std::string &path);

  // Drains all pending entries (used on unmount / clean shutdown).
  void drain_all();

  Stats stats() const;

 private:
  struct PendingDelta {
    int64_t mtime_ms = 0;
    int64_t atime_ms = 0;
    uint64_t generation = 0;
    uint64_t due_ms = 0;
    uint64_t est_bytes = 0;
  };

  static uint64_t steady_now_ms();
  void worker_loop();

  FlushFn flush_fn_;
  uint64_t flush_delay_ms_;
  uint64_t entry_budget_bytes_;

  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::condition_variable done_cv_;
  std::unordered_map<std::string, PendingDelta> pending_;
  std::unordered_map<std::string, uint64_t> inflight_gen_;
  std::unordered_map<std::string, int> last_error_;
  uint64_t entry_bytes_ = 0;
  uint64_t next_gen_ = 1;
  bool stopping_ = false;
  std::thread worker_;

  std::atomic<uint64_t> enqueued_{0};
  std::atomic<uint64_t> coalesced_{0};
  std::atomic<uint64_t> flushed_{0};
  std::atomic<uint64_t> flush_errors_{0};
  std::atomic<uint64_t> retired_{0};
};

}  // namespace clouddrive
}  // namespace OssFileSystem

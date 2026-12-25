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
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

namespace OssFileSystem {

struct DiskProbeResult {
  uint64_t total_bytes = 0;
  uint64_t avail_bytes = 0;
  uint64_t total_inodes = 0;
  uint64_t avail_inodes = 0;
  uint64_t dev_id = 0;
  unsigned long fs_magic = 0;
  bool is_fuse_fs = false;
  bool is_tmpfs = false;
  bool abnormal = false;
  bool from_cache = false;
  bool mount_drifted = false;
};

// Isolated single-thread local disk space probe service (inspired by TosFuse
// DiskQuotaProbeService). Holds an O_DIRECTORY fd to prevent mount-point drift,
// caches results for cache_ttl_ms (default 3s), supports concurrent multi-path
// probing via a FIFO queue, and bounds caller wait + destructor join so a hung
// local filesystem can never freeze FUSE workers or unmount teardown.
class DiskQuotaProbeService {
 public:
  // P49 (P0-A19, TosFuse utils/disk_quota.h:33): Fail CLOSED (0 bytes) when
  // probing fails or times out so missing samples NEVER bypass headroom checks!
  static constexpr uint64_t kConservativeFallbackAvailBytes = 0ULL;

  using ProbeFn = std::function<bool(const std::string &path, uint64_t *total,
                                     uint64_t *avail)>;

  explicit DiskQuotaProbeService(uint64_t cache_ttl_ms = 3000,
                                 uint64_t timeout_ms = 5000,
                                 ProbeFn custom_probe = nullptr);
  ~DiskQuotaProbeService();

  DiskQuotaProbeService(const DiskQuotaProbeService &) = delete;
  DiskQuotaProbeService &operator=(const DiskQuotaProbeService &) = delete;

  static DiskQuotaProbeService &global();

  // Returns cached or freshly probed disk space for dir_path within timeout_ms.
  // Set force_refresh=true right after local eviction to bypass the TTL cache
  // while still remaining isolated from hung disks.
  DiskProbeResult probe(const std::string &dir_path,
                        bool force_refresh = false);

  // P49 (P0-A19): Optional container/cgroup storage ceiling clamped onto both
  // normal and fallback DiskProbeResult budgets (0 = unlimited).
  void set_storage_limit_bytes(uint64_t limit_bytes) {
    state_->storage_limit_bytes.store(limit_bytes, std::memory_order_release);
  }
  uint64_t storage_limit_bytes() const {
    return state_->storage_limit_bytes.load(std::memory_order_acquire);
  }

  // P30 (P1): Closes pinned O_DIRECTORY fds that have been idle longer than
  // `max_idle_ms` (off-lock) so long-running daemons don't pin unmounted dirs.
  size_t release_idle_fds(uint64_t max_idle_ms = 60000);

  uint64_t abnormal_count() const {
    return state_->abnormal_count.load(std::memory_order_relaxed);
  }
  uint64_t cache_hits() const {
    return state_->cache_hits.load(std::memory_order_relaxed);
  }
  uint64_t probe_runs() const {
    return state_->probe_runs.load(std::memory_order_relaxed);
  }

 private:
  struct CachedEntry {
    uint64_t total_bytes = 0;
    uint64_t avail_bytes = 0;
    uint64_t total_inodes = 0;
    uint64_t avail_inodes = 0;
    uint64_t updated_ms = 0;
    uint64_t io_started_ms = 0;
    uint64_t generation = 0;
    bool valid = false;
    bool last_ok = false;
    bool inflight = false;
    bool mount_drifted = false;
    uint64_t dev_id = 0;
    unsigned long fs_magic = 0;
    int dir_fd = -1;
  };

  struct PendingReq {
    std::string cache_key;
    std::string dir_path;
  };

  struct State {
    uint64_t cache_ttl_ms = 3000;
    uint64_t timeout_ms = 5000;
    ProbeFn probe_fn;
    bool using_custom_probe = false;

    std::mutex mu;
    std::condition_variable req_cv;
    std::condition_variable done_cv;
    std::condition_variable exit_cv;
    std::unordered_map<std::string, CachedEntry> cache;
    std::unordered_map<uint64_t, std::string> dev_to_primary_key;
    std::deque<PendingReq> pending_queue;
    std::vector<int> pending_close_fds;
    bool worker_busy = false;
    uint64_t worker_busy_since_ms = 0;
    std::string worker_busy_key;
    bool stopping = false;
    bool worker_exited = false;

    static constexpr uint32_t kMaxEscapeThreads = 2;
    std::atomic<uint32_t> active_escape_threads{0};
    std::atomic<uint64_t> abnormal_count{0};
    std::atomic<uint64_t> cache_hits{0};
    std::atomic<uint64_t> probe_runs{0};
    std::atomic<uint64_t> storage_limit_bytes{0};
  };

  static bool is_abnormal_locked(const CachedEntry &e, uint64_t now_ms,
                                 uint64_t timeout_ms);
  static uint64_t steady_now_ms();
  static bool probe_with_pinned_fd(const std::string &path, int *pinned_fd,
                                   uint64_t *dev_id_out,
                                   unsigned long *fs_magic_out, uint64_t *total,
                                   uint64_t *avail,
                                   uint64_t *total_inodes_out = nullptr,
                                   uint64_t *avail_inodes_out = nullptr,
                                   bool *mount_drifted_out = nullptr);
  static void run_single_probe(const std::shared_ptr<State> &st,
                               const PendingReq &target, bool on_main_worker);
  static void worker_loop(std::shared_ptr<State> st);

  std::shared_ptr<State> state_;
  std::thread worker_;
};

}  // namespace OssFileSystem

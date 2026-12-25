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

#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {

// P7-1 (TosFuse Idle Pre-Upload Scheduler):
// Opportunistically pre-uploads staged multipart chunks ONLY when foreground
// S3/FUSE traffic is idle (`ordinary_pending_ == 0`), using:
//   - Lock-free Linux `SYS_futex` signaling (`FUTEX_WAIT_PRIVATE` /
//     `FUTEX_WAKE_PRIVATE`) when foreground drains to 0 or new tasks arrive.
//   - Strict foreground priority: any active `ScopedOrdinaryOp` pauses idle
//     dispatch immediately so tail latency is never impacted.
//   - Capped idle worker concurrency (`max(1, total_concurrency / 4)`).
//   - `PartVersionTracker` (`upload_generation_` + per-part `part_generation_`):
//     if a part is overwritten or the upload is truncated/aborted while a
//     background pre-upload is in-flight, the stale ETag is discarded safely.

class PartVersionTracker {
 public:
  uint64_t upload_generation() const {
    return upload_gen_.load(std::memory_order_acquire);
  }

  // Bumps global upload generation (e.g. truncate / reset / abort), invalidating
  // all previously submitted pre-upload tasks in O(1).
  uint64_t bump_upload_generation() {
    std::lock_guard<std::mutex> lk(mu_);
    committed_etags_.clear();
    return upload_gen_.fetch_add(1, std::memory_order_acq_rel) + 1;
  }

  // Bumps a single part's generation when bytes in that part are rewritten,
  // invalidating any in-flight or cached pre-upload ETag for that part.
  uint64_t bump_part_generation(uint32_t part_num) {
    std::lock_guard<std::mutex> lk(mu_);
    committed_etags_.erase(part_num);
    return ++part_gens_[part_num];
  }

  // Snapshots (upload_gen, part_gen) before dispatching a background pre-upload.
  std::pair<uint64_t, uint64_t> snapshot_part(uint32_t part_num) const {
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t ug = upload_gen_.load(std::memory_order_acquire);
    auto it = part_gens_.find(part_num);
    uint64_t pg = (it == part_gens_.end()) ? 0 : it->second;
    return {ug, pg};
  }

  bool is_current(uint32_t part_num, uint64_t snap_ug, uint64_t snap_pg) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (upload_gen_.load(std::memory_order_acquire) != snap_ug) return false;
    auto it = part_gens_.find(part_num);
    uint64_t cur_pg = (it == part_gens_.end()) ? 0 : it->second;
    return cur_pg == snap_pg;
  }

  // Atomically commits `etag` ONLY if neither `upload_gen_` nor `part_num`'s
  // generation changed since submission. Returns false on stale discard.
  bool try_commit_part(uint32_t part_num, uint64_t snap_ug, uint64_t snap_pg,
                       std::string etag) {
    std::lock_guard<std::mutex> lk(mu_);
    if (upload_gen_.load(std::memory_order_acquire) != snap_ug) return false;
    auto it = part_gens_.find(part_num);
    uint64_t cur_pg = (it == part_gens_.end()) ? 0 : it->second;
    if (cur_pg != snap_pg) return false;
    committed_etags_[part_num] = std::move(etag);
    return true;
  }

  bool get_committed_etag(uint32_t part_num, std::string *etag_out) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = committed_etags_.find(part_num);
    if (it == committed_etags_.end()) return false;
    if (etag_out) *etag_out = it->second;
    return true;
  }

  size_t committed_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return committed_etags_.size();
  }

 private:
  mutable std::mutex mu_;
  std::atomic<uint64_t> upload_gen_{1};
  std::unordered_map<uint32_t, uint64_t> part_gens_;
  std::unordered_map<uint32_t, std::string> committed_etags_;
};

class IdlePreuploadScheduler {
 public:
  struct Task {
    uint64_t mount_id = 0;
    uint32_t part_num = 0;
    uint64_t snap_upload_gen = 0;
    uint64_t snap_part_gen = 0;
    std::shared_ptr<PartVersionTracker> tracker;
    std::function<int(std::string *etag_out)> execute;
  };

  static uint64_t next_mount_id() {
    static std::atomic<uint64_t> seq{1};
    return seq.fetch_add(1, std::memory_order_relaxed);
  }

  struct Stats {
    uint32_t ordinary_pending = 0;
    uint32_t max_idle_workers = 0;
    uint32_t active_idle_workers = 0;
    uint64_t submitted = 0;
    uint64_t completed = 0;
    uint64_t failed = 0;
    uint64_t stale_discards = 0;
    uint64_t skipped_before_io = 0;
    uint64_t paused_by_foreground = 0;
    uint64_t futex_wakeups = 0;
  };

  // P26 (P0-11): Thread-local marker set while executing inside an idle
  // pre-upload worker so S3 RPCs issued by idle workers do NOT self-pause
  // sibling idle workers via ScopedOrdinaryOp.
  static bool &tls_in_idle_worker() {
    thread_local bool v = false;
    return v;
  }
  static bool in_idle_worker() { return tls_in_idle_worker(); }

  class ScopedIdleWorker {
   public:
    ScopedIdleWorker() : prev_(tls_in_idle_worker()) {
      tls_in_idle_worker() = true;
    }
    ~ScopedIdleWorker() { tls_in_idle_worker() = prev_; }
    ScopedIdleWorker(const ScopedIdleWorker &) = delete;
    ScopedIdleWorker &operator=(const ScopedIdleWorker &) = delete;

   private:
    bool prev_ = false;
  };

  // RAII guard marking a foreground S3/FUSE request active. While any ordinary
  // op is active (`ordinary_pending_ > 0`), idle pre-upload workers yield.
  class ScopedOrdinaryOp {
   public:
    explicit ScopedOrdinaryOp(IdlePreuploadScheduler *sched = nullptr)
        : sched_(in_idle_worker()
                     ? nullptr
                     : (sched ? sched : &IdlePreuploadScheduler::global())) {
      if (sched_) sched_->enter_ordinary_op();
    }
    ~ScopedOrdinaryOp() {
      if (sched_) sched_->leave_ordinary_op();
    }
    ScopedOrdinaryOp(const ScopedOrdinaryOp &) = delete;
    ScopedOrdinaryOp &operator=(const ScopedOrdinaryOp &) = delete;

   private:
    IdlePreuploadScheduler *sched_;
  };

  explicit IdlePreuploadScheduler(uint32_t total_concurrency = 8)
      : max_idle_workers_(compute_idle_cap(total_concurrency)) {}

  ~IdlePreuploadScheduler() { stop(); }

  IdlePreuploadScheduler(const IdlePreuploadScheduler &) = delete;
  IdlePreuploadScheduler &operator=(const IdlePreuploadScheduler &) = delete;

  static IdlePreuploadScheduler &global() {
    static IdlePreuploadScheduler inst(8);
    return inst;
  }

  static uint32_t compute_idle_cap(uint32_t total_concurrency) {
    return std::max<uint32_t>(1u, total_concurrency / 4u);
  }

  void configure_concurrency(uint32_t total_concurrency) {
    max_idle_workers_.store(compute_idle_cap(total_concurrency),
                            std::memory_order_release);
  }

  void start(uint32_t num_threads = 0) {
    std::lock_guard<std::mutex> lk(mu_);
    if (running_.load(std::memory_order_acquire)) return;
    running_.store(true, std::memory_order_release);
    uint32_t n =
        num_threads > 0 ? num_threads : max_idle_workers_.load(std::memory_order_relaxed);
    n = std::clamp<uint32_t>(n, 1u, 16u);
    workers_.reserve(n);
    try {
      for (uint32_t i = 0; i < n; ++i) {
        workers_.emplace_back([this]() { worker_loop(); });
      }
    } catch (const std::system_error &) {
      if (workers_.empty()) {
        running_.store(false, std::memory_order_release);
      }
    }
  }

  void stop() {
    std::vector<std::thread> to_join;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!running_.exchange(false, std::memory_order_acq_rel)) return;
      to_join.swap(workers_);
    }
    wake_futex();
    for (auto &t : to_join) {
      if (t.joinable()) t.join();
    }
  }

  void enter_ordinary_op() {
    ordinary_pending_.fetch_add(1, std::memory_order_acq_rel);
  }

  void leave_ordinary_op() {
    uint32_t prev = ordinary_pending_.fetch_sub(1, std::memory_order_acq_rel);
    if (prev == 1) {
      // Transitioned from foreground-busy -> idle: wake futex sleepers!
      if (queued_count_.load(std::memory_order_acquire) > 0) {
        wake_futex();
      }
    }
  }

  static constexpr size_t kMaxQueuedTasks = 256;

  bool submit(Task task) {
    if (!task.execute) return false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!running_.load(std::memory_order_acquire)) {
        // Auto-start bounded idle pool on first task submission.
        running_.store(true, std::memory_order_release);
        uint32_t n = std::clamp<uint32_t>(
            max_idle_workers_.load(std::memory_order_relaxed), 1u, 16u);
        workers_.reserve(n);
        try {
          for (uint32_t i = 0; i < n; ++i) {
            workers_.emplace_back([this]() { worker_loop(); });
          }
        } catch (const std::system_error &) {
          if (workers_.empty()) {
            running_.store(false, std::memory_order_release);
            skipped_before_io_.fetch_add(1, std::memory_order_relaxed);
            return false;
          }
        }
      }
      // P26 (P0-11): Coalesce duplicate queued tasks for the same
      // `(tracker, part_num)` and bound total queue depth so repeated random
      // rewrites can never grow the queue unboundedly.
      if (task.tracker) {
        for (auto &existing : queue_) {
          if (existing.tracker.get() == task.tracker.get() &&
              existing.part_num == task.part_num) {
            existing = std::move(task);
            submitted_.fetch_add(1, std::memory_order_relaxed);
            return true;
          }
        }
      }
      if (queue_.size() >= kMaxQueuedTasks) {
        skipped_before_io_.fetch_add(1, std::memory_order_relaxed);
        return false;
      }
      queue_.push_back(std::move(task));
      queued_count_.fetch_add(1, std::memory_order_release);
    }
    submitted_.fetch_add(1, std::memory_order_relaxed);
    if (ordinary_pending_.load(std::memory_order_acquire) == 0) {
      wake_futex();
    }
    return true;
  }

  // P29 (P0-12): Cancel all queued pre-upload tasks belonging to `mount_id`
  // and wait until every in-flight worker executing a task for `mount_id` has
  // exited before `~OssFs()` destroys `bg_vcpu_env_` / `upload_sem_`!
  bool cancel_and_drain_mount(uint64_t mount_id, uint64_t timeout_ms = 5000) {
    if (mount_id == 0) return true;
    std::unique_lock<std::mutex> lk(mu_);
    for (auto it = queue_.begin(); it != queue_.end();) {
      if (it->mount_id == mount_id) {
        it = queue_.erase(it);
        queued_count_.fetch_sub(1, std::memory_order_release);
        skipped_before_io_.fetch_add(1, std::memory_order_relaxed);
      } else {
        ++it;
      }
    }
    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(timeout_ms);
    return drain_cv_.wait_until(lk, deadline, [&]() {
      auto it = active_per_mount_.find(mount_id);
      return it == active_per_mount_.end() || it->second == 0;
    });
  }

  // Blocks until all queued & in-flight tasks finish or timeout_ms elapses.
  bool drain_for_test(uint64_t timeout_ms = 5000) {
    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
      if (queued_count_.load(std::memory_order_acquire) == 0 &&
          active_idle_workers_.load(std::memory_order_acquire) == 0) {
        return true;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return queued_count_.load(std::memory_order_acquire) == 0 &&
           active_idle_workers_.load(std::memory_order_acquire) == 0;
  }

  Stats snapshot() const {
    Stats s;
    s.ordinary_pending = ordinary_pending_.load(std::memory_order_acquire);
    s.max_idle_workers = max_idle_workers_.load(std::memory_order_acquire);
    s.active_idle_workers = active_idle_workers_.load(std::memory_order_acquire);
    s.submitted = submitted_.load(std::memory_order_relaxed);
    s.completed = completed_.load(std::memory_order_relaxed);
    s.failed = failed_.load(std::memory_order_relaxed);
    s.stale_discards = stale_discards_.load(std::memory_order_relaxed);
    s.skipped_before_io = skipped_before_io_.load(std::memory_order_relaxed);
    s.paused_by_foreground =
        paused_by_foreground_.load(std::memory_order_relaxed);
    s.futex_wakeups = futex_wakeups_.load(std::memory_order_relaxed);
    return s;
  }

 private:
  void wake_futex() {
    signal_seq_.fetch_add(1, std::memory_order_acq_rel);
    futex_wakeups_.fetch_add(1, std::memory_order_relaxed);
    (void)::syscall(SYS_futex, reinterpret_cast<uint32_t *>(&signal_seq_),
                    FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
  }

  void wait_futex(uint32_t expected_seq, uint64_t timeout_ms) {
    struct timespec ts {};
    ts.tv_sec = static_cast<time_t>(timeout_ms / 1000ULL);
    ts.tv_nsec = static_cast<long>((timeout_ms % 1000ULL) * 1000000ULL);
    (void)::syscall(SYS_futex, reinterpret_cast<uint32_t *>(&signal_seq_),
                    FUTEX_WAIT_PRIVATE, expected_seq, &ts, nullptr, 0);
  }

  void worker_loop() {
#ifdef __linux__
    (void)::pthread_setname_np(::pthread_self(), "ossfs2-preupl");
#endif
    ScopedIdleWorker idle_scope;
    while (running_.load(std::memory_order_acquire)) {
      uint32_t seq = signal_seq_.load(std::memory_order_acquire);
      if (ordinary_pending_.load(std::memory_order_acquire) > 0) {
        if (queued_count_.load(std::memory_order_acquire) > 0) {
          paused_by_foreground_.fetch_add(1, std::memory_order_relaxed);
        }
        wait_futex(seq, 50);
        continue;
      }

      Task task;
      bool got = false;
      {
        std::lock_guard<std::mutex> lk(mu_);
        if (!queue_.empty() &&
            ordinary_pending_.load(std::memory_order_acquire) == 0 &&
            active_idle_workers_.load(std::memory_order_acquire) <
                max_idle_workers_.load(std::memory_order_acquire)) {
          task = std::move(queue_.front());
          queue_.pop_front();
          queued_count_.fetch_sub(1, std::memory_order_release);
          active_idle_workers_.fetch_add(1, std::memory_order_acq_rel);
          if (task.mount_id != 0) {
            active_per_mount_[task.mount_id]++;
          }
          got = true;
        }
      }

      if (!got) {
        if (!running_.load(std::memory_order_acquire)) break;
        wait_futex(seq, 50);
        continue;
      }

      // Guard 1: Skip stale task BEFORE issuing any network upload I/O.
      bool skip = task.tracker &&
                  !task.tracker->is_current(task.part_num, task.snap_upload_gen,
                                            task.snap_part_gen);
      if (skip) {
        skipped_before_io_.fetch_add(1, std::memory_order_relaxed);
        stale_discards_.fetch_add(1, std::memory_order_relaxed);
      } else {
        std::string etag;
        int rc = task.execute(&etag);
        if (rc == 0) {
          // Guard 2: Verify upload_gen & part_gen did NOT change during I/O!
          if (!task.tracker ||
              task.tracker->try_commit_part(task.part_num, task.snap_upload_gen,
                                            task.snap_part_gen,
                                            std::move(etag))) {
            completed_.fetch_add(1, std::memory_order_relaxed);
          } else {
            stale_discards_.fetch_add(1, std::memory_order_relaxed);
          }
        } else {
          failed_.fetch_add(1, std::memory_order_relaxed);
        }
      }
      active_idle_workers_.fetch_sub(1, std::memory_order_acq_rel);
      if (task.mount_id != 0) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = active_per_mount_.find(task.mount_id);
        if (it != active_per_mount_.end()) {
          if (it->second <= 1) {
            active_per_mount_.erase(it);
            drain_cv_.notify_all();
          } else {
            it->second--;
          }
        }
      }
    }
  }

  std::mutex mu_;
  std::condition_variable drain_cv_;
  std::unordered_map<uint64_t, uint32_t> active_per_mount_;
  std::deque<Task> queue_;
  std::vector<std::thread> workers_;
  std::atomic<bool> running_{false};
  std::atomic<uint32_t> ordinary_pending_{0};
  std::atomic<uint32_t> max_idle_workers_{1};
  std::atomic<uint32_t> active_idle_workers_{0};
  std::atomic<uint32_t> queued_count_{0};
  std::atomic<uint32_t> signal_seq_{0};
  static_assert(sizeof(std::atomic<uint32_t>) == sizeof(uint32_t),
                "SYS_futex requires lock-free 32-bit atomic word");

  std::atomic<uint64_t> submitted_{0};
  std::atomic<uint64_t> completed_{0};
  std::atomic<uint64_t> failed_{0};
  std::atomic<uint64_t> stale_discards_{0};
  std::atomic<uint64_t> skipped_before_io_{0};
  std::atomic<uint64_t> paused_by_foreground_{0};
  std::atomic<uint64_t> futex_wakeups_{0};
};

}  // namespace OssFileSystem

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
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

#include "common/intrusive_mpsc.h"
#include "common/pool_monitor.h"

namespace OssFileSystem {

// Bounded, drainable worker pool for offloading slow/blocking FUSE-over-io_uring
// callbacks (cache-miss remote reads, staged/streaming writes, flush/fsync
// commits) off libfuse 3.18+'s per-CPU ring threads.
//
// P16 Upgrade:
//   - Handle-local idle worker affinity (`try_submit_with_affinity(fh_key, ...)`):
//     hashes file handle / inode onto a preferred worker's lock-free local MPSC
//     lane when idle to maximize L1/L2 + TLS cache locality, while remaining
//     100% work-conserving via work-stealing from global/sibling lanes.
//   - Uncontended same-worker inline fast path: when opted in and already on
//     the affine worker (or uncontended with 0 in-flight), runs inline with
//     zero queue/futex overhead.
//   - Submits per-lane arrival timestamps into PoolHealthMonitor for accurate
//     interval-delta submit vs consume Jain fairness & pending stall tracking.
//
// Shutdown invariant: stop_and_drain() MUST complete BEFORE fuse_session_exit()
// triggers fuse_uring_stop(), guaranteeing in_flight == 0 before libfuse frees
// ring->queues (which embed struct fuse_req).
class FuseUringAsyncPool {
 public:
  struct Stats {
    uint64_t offloaded = 0;
    uint64_t affinity_hits = 0;
    uint64_t inline_fast_path_hits = 0;
    uint64_t inline_fallbacks = 0;
    uint64_t cancelled_on_stop = 0;
    size_t workers = 0;
    size_t in_flight = 0;
  };

  FuseUringAsyncPool() = default;
  ~FuseUringAsyncPool() { stop_and_drain(); }

  FuseUringAsyncPool(const FuseUringAsyncPool &) = delete;
  FuseUringAsyncPool &operator=(const FuseUringAsyncPool &) = delete;

  void start(size_t num_workers, std::function<void()> on_worker_start = {},
             std::function<void()> on_worker_exit = {}) {
    stop_and_drain();
    if (num_workers == 0) return;

    {
      std::lock_guard<std::mutex> lk(mu_);
      stopping_.store(false, std::memory_order_release);
      running_.store(true, std::memory_order_release);
      in_flight_.store(0, std::memory_order_release);
      sleeping_workers_.store(0, std::memory_order_release);
      ready_head_ = nullptr;
      ready_tail_ = nullptr;
      offloaded_.store(0, std::memory_order_relaxed);
      affinity_hits_.store(0, std::memory_order_relaxed);
      inline_fast_path_hits_.store(0, std::memory_order_relaxed);
      inline_fallbacks_.store(0, std::memory_order_relaxed);
      cancelled_on_stop_.store(0, std::memory_order_relaxed);
      lanes_.clear();
      lanes_.reserve(num_workers);
      for (size_t i = 0; i < num_workers; ++i) {
        lanes_.push_back(std::make_unique<WorkerLane>());
      }
      num_lanes_.store(num_workers, std::memory_order_release);
    }

    PoolHealthMonitor::global().configure_lanes(num_workers);
    workers_.reserve(num_workers);
    for (size_t i = 0; i < num_workers; ++i) {
      workers_.emplace_back([this, i, on_worker_start, on_worker_exit]() {
        tls_pool_owner() = this;
        tls_worker_lane() = static_cast<int64_t>(i);
        if (on_worker_start) on_worker_start();
        worker_loop(i);
        if (on_worker_exit) on_worker_exit();
        tls_pool_owner() = nullptr;
        tls_worker_lane() = -1;
      });
    }
  }

  bool is_active() const { return running_.load(std::memory_order_acquire); }

  // Selects preferred worker lane for an affinity key (e.g. file handle or ino).
  size_t preferred_lane_for(uint64_t affinity_key) const {
    size_t n = num_lanes_.load(std::memory_order_acquire);
    if (n == 0) return 0;
    uint64_t h = (affinity_key * 11400714819323198485ULL) >> 32;
    return static_cast<size_t>(h % n);
  }

  // Handle-local affinity submission with optional uncontended inline fast path.
  // When `allow_inline_fast_path` is true and either:
  //   (a) caller is already executing on the affine worker thread, OR
  //   (b) pool is completely uncontended (in_flight == 0),
  // executes `task()` synchronously inline and returns true with zero queue/
  // wakeup overhead. Note: libfuse io_uring ring callbacks pass
  // `allow_inline_fast_path = false` so slow backend I/O never blocks ring
  // threads, while still benefiting from handle-local idle worker affinity!
  bool try_submit_with_affinity(uint64_t affinity_key,
                                std::function<void()> task,
                                std::function<void()> on_cancel = {},
                                bool allow_inline_fast_path = false) {
    if (!running_.load(std::memory_order_acquire)) {
      inline_fallbacks_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }

    if (allow_inline_fast_path && !stopping_.load(std::memory_order_acquire)) {
      const bool on_same_worker =
          (tls_pool_owner() == this && tls_worker_lane() >= 0 &&
           (affinity_key == 0 ||
            static_cast<size_t>(tls_worker_lane()) ==
                preferred_lane_for(affinity_key)));
      const bool uncontended =
          (in_flight_.load(std::memory_order_acquire) == 0);
      if (on_same_worker || uncontended) {
        inline_fast_path_hits_.fetch_add(1, std::memory_order_relaxed);
        task();
        return true;
      }
    }

    in_flight_.fetch_add(1, std::memory_order_acq_rel);
    if (stopping_.load(std::memory_order_acquire) ||
        !running_.load(std::memory_order_acquire)) {
      if (in_flight_.fetch_sub(1, std::memory_order_acq_rel) == 1 &&
          stopping_.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> lk(mu_);
        drain_cv_.notify_all();
      }
      inline_fallbacks_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }

    auto *node = new TaskNode{nullptr, std::move(task), std::move(on_cancel)};
    const size_t n = num_lanes_.load(std::memory_order_acquire);
    bool routed_local = false;
    if (affinity_key != 0 && n > 0) {
      size_t pref = preferred_lane_for(affinity_key);
      if (pref < lanes_.size() &&
          lanes_[pref]->idle.load(std::memory_order_acquire)) {
        lanes_[pref]->local_q.push(node);
        PoolHealthMonitor::global().mark_submitted(pref);
        affinity_hits_.fetch_add(1, std::memory_order_relaxed);
        routed_local = true;
      }
    }
    if (!routed_local) {
      incoming_.push(node);
      if (n > 0) {
        size_t lane = (affinity_key != 0)
                          ? preferred_lane_for(affinity_key)
                          : (submit_rr_.fetch_add(1, std::memory_order_relaxed) %
                             n);
        PoolHealthMonitor::global().mark_submitted(lane);
      }
    }

    offloaded_.fetch_add(1, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_seq_cst);

    if (routed_local) {
      size_t pref = preferred_lane_for(affinity_key);
      if (pref < lanes_.size()) {
        (void)lanes_[pref]->signal.signal_if_sleeping();
      }
    }
    if (sleeping_workers_.load(std::memory_order_acquire) > 0) {
      std::lock_guard<std::mutex> lk(mu_);
      if (routed_local) {
        cv_.notify_all();
      } else {
        cv_.notify_one();
      }
    }
    return true;
  }

  // Backward-compatible lock-free multi-producer enqueue.
  bool try_submit(std::function<void()> task,
                  std::function<void()> on_cancel = {}) {
    return try_submit_with_affinity(0, std::move(task), std::move(on_cancel),
                                    /*allow_inline_fast_path=*/false);
  }

  bool stop_and_drain(uint64_t timeout_ms = 0,
                      const std::function<bool()> &force_abort_fn = {}) {
    std::vector<std::thread> to_join;
    bool drained = true;
    {
      std::unique_lock<std::mutex> lk(mu_);
      if (!running_.load(std::memory_order_relaxed) && workers_.empty()) {
        return true;
      }
      stopping_.store(true, std::memory_order_release);
      running_.store(false, std::memory_order_release);
      cv_.notify_all();
      auto is_drained = [this]() {
        if (in_flight_.load(std::memory_order_acquire) != 0 ||
            ready_head_ != nullptr || !incoming_.empty()) {
          return false;
        }
        for (const auto &lane : lanes_) {
          if (lane && !lane->local_q.empty()) return false;
        }
        return true;
      };
      if (timeout_ms == 0 && !force_abort_fn) {
        drain_cv_.wait(lk, is_drained);
      } else {
        const auto deadline =
            timeout_ms > 0
                ? (std::chrono::steady_clock::now() +
                   std::chrono::milliseconds(timeout_ms))
                : std::chrono::steady_clock::time_point::max();
        while (!is_drained()) {
          if (force_abort_fn && force_abort_fn()) {
            drained = false;
            break;
          }
          if (timeout_ms > 0 && std::chrono::steady_clock::now() >= deadline) {
            drained = false;
            break;
          }
          drain_cv_.wait_for(lk, std::chrono::milliseconds(50), is_drained);
        }
      }
      if (drained) {
        to_join.swap(workers_);
      }
    }
    cv_.notify_all();
    if (!drained) {
      return false;
    }
    for (auto &th : to_join) {
      if (th.joinable()) th.join();
    }
    {
      std::lock_guard<std::mutex> lk(mu_);
      lanes_.clear();
      num_lanes_.store(0, std::memory_order_release);
    }
    return true;
  }

  Stats stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    return Stats{
        offloaded_.load(std::memory_order_relaxed),
        affinity_hits_.load(std::memory_order_relaxed),
        inline_fast_path_hits_.load(std::memory_order_relaxed),
        inline_fallbacks_.load(std::memory_order_relaxed),
        cancelled_on_stop_.load(std::memory_order_relaxed),
        workers_.size(),
        in_flight_.load(std::memory_order_relaxed),
    };
  }

 private:
  struct TaskNode {
    TaskNode *mpsc_next = nullptr;
    std::function<void()> task;
    std::function<void()> on_cancel;
  };

  struct alignas(64) WorkerLane {
    IntrusiveMpscQueue<TaskNode> local_q;
    PairedMpscSignal signal;
    std::atomic<bool> idle{false};
  };

  static FuseUringAsyncPool *&tls_pool_owner() {
    thread_local FuseUringAsyncPool *owner = nullptr;
    return owner;
  }
  static int64_t &tls_worker_lane() {
    thread_local int64_t idx = -1;
    return idx;
  }

  void append_batch_locked(TaskNode *batch) {
    if (!batch) return;
    TaskNode *tail = batch;
    while (tail->mpsc_next != nullptr) {
      tail = tail->mpsc_next;
    }
    if (ready_tail_ == nullptr) {
      ready_head_ = batch;
      ready_tail_ = tail;
    } else {
      ready_tail_->mpsc_next = batch;
      ready_tail_ = tail;
    }
  }

  bool any_work_pending_locked() const {
    if (ready_head_ != nullptr || !incoming_.empty()) return true;
    for (const auto &lane : lanes_) {
      if (lane && !lane->local_q.empty()) return true;
    }
    return false;
  }

  void steal_incoming_locked(size_t self_idx) {
    // 1. Prioritize this worker's own handle-affine local queue!
    if (self_idx < lanes_.size() && !lanes_[self_idx]->local_q.empty()) {
      append_batch_locked(lanes_[self_idx]->local_q.steal_all_fifo());
    }
    // 2. Drain global incoming queue.
    if (!incoming_.empty()) {
      append_batch_locked(incoming_.steal_all_fifo());
    }
    // 3. Work-conserving steal from sibling local queues if still empty.
    if (ready_head_ == nullptr) {
      const size_t n = lanes_.size();
      for (size_t off = 1; off < n; ++off) {
        size_t victim = (self_idx + off) % n;
        if (!lanes_[victim]->local_q.empty()) {
          append_batch_locked(lanes_[victim]->local_q.steal_all_fifo());
          if (ready_head_ != nullptr) break;
        }
      }
    }
  }

  void worker_loop(size_t worker_idx) {
    while (true) {
      TaskNode *node = nullptr;
      {
        std::unique_lock<std::mutex> lk(mu_);
        while (true) {
          // Always check own local handle-affine queue first for L1/TLS heat!
          if (worker_idx < lanes_.size() &&
              !lanes_[worker_idx]->local_q.empty()) {
            TaskNode *local_batch =
                lanes_[worker_idx]->local_q.steal_all_fifo();
            if (local_batch) {
              node = local_batch;
              TaskNode *rest = local_batch->mpsc_next;
              node->mpsc_next = nullptr;
              if (rest) append_batch_locked(rest);
              break;
            }
          }
          if (ready_head_ == nullptr) {
            steal_incoming_locked(worker_idx);
          }
          if (ready_head_ != nullptr) {
            node = ready_head_;
            ready_head_ = ready_head_->mpsc_next;
            if (ready_head_ == nullptr) ready_tail_ = nullptr;
            node->mpsc_next = nullptr;
            break;
          }
          if (stopping_.load(std::memory_order_acquire) &&
              in_flight_.load(std::memory_order_acquire) == 0) {
            break;
          }
          if (worker_idx < lanes_.size()) {
            lanes_[worker_idx]->idle.store(true, std::memory_order_release);
            lanes_[worker_idx]->signal.prepare_sleep();
          }
          sleeping_workers_.fetch_add(1, std::memory_order_seq_cst);
          std::atomic_thread_fence(std::memory_order_seq_cst);
          steal_incoming_locked(worker_idx);
          if (ready_head_ != nullptr) {
            sleeping_workers_.fetch_sub(1, std::memory_order_acq_rel);
            if (worker_idx < lanes_.size()) {
              (void)lanes_[worker_idx]->signal.cancel_sleep();
              lanes_[worker_idx]->idle.store(false, std::memory_order_release);
            }
            continue;
          }
          cv_.wait(lk, [this]() {
            return any_work_pending_locked() ||
                   (stopping_.load(std::memory_order_acquire) &&
                    in_flight_.load(std::memory_order_acquire) == 0);
          });
          sleeping_workers_.fetch_sub(1, std::memory_order_acq_rel);
          if (worker_idx < lanes_.size()) {
            (void)lanes_[worker_idx]->signal.cancel_sleep();
            lanes_[worker_idx]->idle.store(false, std::memory_order_release);
          }
        }
      }

      if (node == nullptr) break;

      PoolHealthMonitor::global().mark_busy(worker_idx);
      if (stopping_.load(std::memory_order_acquire) && node->on_cancel) {
        cancelled_on_stop_.fetch_add(1, std::memory_order_relaxed);
        node->on_cancel();
      } else {
        node->task();
      }
      PoolHealthMonitor::global().mark_done(worker_idx);
      delete node;

      size_t rem = in_flight_.fetch_sub(1, std::memory_order_acq_rel) - 1;
      if (rem == 0 && stopping_.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> lk(mu_);
        drain_cv_.notify_all();
        cv_.notify_all();
      }
    }
  }

  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::condition_variable drain_cv_;
  IntrusiveMpscQueue<TaskNode> incoming_;
  TaskNode *ready_head_ = nullptr;
  TaskNode *ready_tail_ = nullptr;
  std::vector<std::unique_ptr<WorkerLane>> lanes_;
  std::atomic<size_t> num_lanes_{0};
  std::vector<std::thread> workers_;
  std::atomic<bool> stopping_{false};
  std::atomic<bool> running_{false};
  std::atomic<size_t> in_flight_{0};
  std::atomic<uint32_t> sleeping_workers_{0};
  std::atomic<uint64_t> submit_rr_{0};
  std::atomic<uint64_t> offloaded_{0};
  std::atomic<uint64_t> affinity_hits_{0};
  std::atomic<uint64_t> inline_fast_path_hits_{0};
  std::atomic<uint64_t> inline_fallbacks_{0};
  std::atomic<uint64_t> cancelled_on_stop_{0};
};

}  // namespace OssFileSystem

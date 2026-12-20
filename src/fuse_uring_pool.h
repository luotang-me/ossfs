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
// P3 Upgrade: Uses lock-free IntrusiveMpscQueue on the submission path and
// atomic in_flight_ accounting on completion, eliminating 2 of 3 mutex
// acquisitions per offloaded FUSE op.
//
// Shutdown invariant: stop_and_drain() MUST complete BEFORE fuse_session_exit()
// triggers fuse_uring_stop(), guaranteeing in_flight == 0 before libfuse frees
// ring->queues (which embed struct fuse_req).
class FuseUringAsyncPool {
 public:
  struct Stats {
    uint64_t offloaded = 0;
    uint64_t inline_fallbacks = 0;
    uint64_t cancelled_on_stop = 0;
    size_t workers = 0;
    size_t in_flight = 0;
  };

  FuseUringAsyncPool() = default;
  ~FuseUringAsyncPool() {
    stop_and_drain();
  }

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
      inline_fallbacks_.store(0, std::memory_order_relaxed);
      cancelled_on_stop_.store(0, std::memory_order_relaxed);
    }

    PoolHealthMonitor::global().configure_lanes(num_workers);
    workers_.reserve(num_workers);
    for (size_t i = 0; i < num_workers; ++i) {
      workers_.emplace_back([this, i, on_worker_start, on_worker_exit]() {
        if (on_worker_start) on_worker_start();
        worker_loop(i);
        if (on_worker_exit) on_worker_exit();
      });
    }
  }

  bool is_active() const {
    return running_.load(std::memory_order_acquire);
  }

  // Lock-free multi-producer enqueue via IntrusiveMpscQueue.
  // Returns true if accepted (guaranteed to complete before stop_and_drain()
  // returns); returns false if stopped/draining so caller executes inline.
  // If on_cancel is provided and stop_and_drain() begins before the task starts
  // running, workers invoke on_cancel() (e.g. fuse_reply_err(req, EINTR))
  // instead of executing the full slow task (M3).
  bool try_submit(std::function<void()> task,
                  std::function<void()> on_cancel = {}) {
    if (!running_.load(std::memory_order_acquire)) {
      inline_fallbacks_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    // Increment in_flight_ BEFORE checking stopping_ so stop_and_drain()
    // cannot observe in_flight_ == 0 while a submit is still pushing.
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
    incoming_.push(node);
    offloaded_.fetch_add(1, std::memory_order_relaxed);
    // Full barrier pairs with worker's sleeping_workers_ publish so ARM64
    // Store-Load reordering can never miss a wakeup.
    std::atomic_thread_fence(std::memory_order_seq_cst);

    // Only touch mu_/cv_ when at least one worker is asleep.
    if (sleeping_workers_.load(std::memory_order_acquire) > 0) {
      std::lock_guard<std::mutex> lk(mu_);
      cv_.notify_one();
    }
    return true;
  }

  // Stops accepting new tasks, fast-cancels queued cancellable tasks, waits
  // until running tasks finish (up to timeout_ms when > 0, or interrupted early
  // by force_abort_fn returning true), and joins all worker threads cleanly.
  // Returns true if fully drained and joined; false if timed out or aborted.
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
        return in_flight_.load(std::memory_order_acquire) == 0 &&
               ready_head_ == nullptr && incoming_.empty();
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
    return true;
  }

  Stats stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    return Stats{
        offloaded_.load(std::memory_order_relaxed),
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

  void steal_incoming_locked() {
    TaskNode *batch = incoming_.steal_all_fifo();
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

  void worker_loop(size_t worker_idx) {
    while (true) {
      TaskNode *node = nullptr;
      {
        std::unique_lock<std::mutex> lk(mu_);
        while (true) {
          if (ready_head_ == nullptr) {
            steal_incoming_locked();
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
          sleeping_workers_.fetch_add(1, std::memory_order_seq_cst);
          std::atomic_thread_fence(std::memory_order_seq_cst);
          // Re-check incoming_ after publishing sleeping_workers_ so a
          // concurrent producer cannot miss our sleep transition!
          steal_incoming_locked();
          if (ready_head_ != nullptr) {
            sleeping_workers_.fetch_sub(1, std::memory_order_acq_rel);
            continue;
          }
          cv_.wait(lk, [this]() {
            return ready_head_ != nullptr || !incoming_.empty() ||
                   stopping_.load(std::memory_order_acquire);
          });
          sleeping_workers_.fetch_sub(1, std::memory_order_acq_rel);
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
      }
    }
  }

  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::condition_variable drain_cv_;
  IntrusiveMpscQueue<TaskNode> incoming_;
  TaskNode *ready_head_ = nullptr;
  TaskNode *ready_tail_ = nullptr;
  std::vector<std::thread> workers_;
  std::atomic<bool> stopping_{false};
  std::atomic<bool> running_{false};
  std::atomic<size_t> in_flight_{0};
  std::atomic<uint32_t> sleeping_workers_{0};
  std::atomic<uint64_t> offloaded_{0};
  std::atomic<uint64_t> inline_fallbacks_{0};
  std::atomic<uint64_t> cancelled_on_stop_{0};
};

}  // namespace OssFileSystem

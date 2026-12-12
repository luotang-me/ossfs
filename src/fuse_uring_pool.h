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
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace OssFileSystem {

// Bounded, drainable worker pool for offloading slow/blocking FUSE-over-io_uring
// callbacks (cache-miss remote reads, staged/streaming writes, flush/fsync
// commits) off libfuse 3.18+'s per-CPU ring threads.
//
// In libfuse 3.18+, fuse_uring runs exactly 1 ring thread per CPU core. On
// low-core hosts (2-4 vCPUs), blocking ring threads on network or disk I/O
// caps filesystem concurrency to nproc and causes head-of-line blocking for
// all remaining q_depth-1 SQEs on that core. Offloading slow operations to
// this pool keeps ring threads free for high-IOPS batched CQE dispatch while
// libfuse's queue->ring_lock safely serializes cross-thread fuse_reply_*().
//
// Shutdown invariant: stop_and_drain() MUST complete BEFORE fuse_session_exit()
// triggers fuse_uring_stop(), guaranteeing in_flight == 0 before libfuse frees
// ring->queues (which embed struct fuse_req).
class FuseUringAsyncPool {
 public:
  struct Stats {
    uint64_t offloaded = 0;
    uint64_t inline_fallbacks = 0;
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
      stopping_ = false;
      running_ = true;
      in_flight_ = 0;
      queue_.clear();
      offloaded_.store(0, std::memory_order_relaxed);
      inline_fallbacks_.store(0, std::memory_order_relaxed);
    }

    workers_.reserve(num_workers);
    for (size_t i = 0; i < num_workers; ++i) {
      workers_.emplace_back([this, on_worker_start, on_worker_exit]() {
        if (on_worker_start) on_worker_start();
        worker_loop();
        if (on_worker_exit) on_worker_exit();
      });
    }
  }

  bool is_active() const {
    return running_.load(std::memory_order_acquire);
  }

  // Enqueues task for asynchronous execution. Returns true if accepted (task
  // will definitely run and complete before stop_and_drain() returns); returns
  // false if the pool is stopped/draining so the caller can execute inline.
  bool try_submit(std::function<void()> task) {
    if (!running_.load(std::memory_order_acquire)) {
      inline_fallbacks_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (stopping_ || !running_.load(std::memory_order_relaxed)) {
        inline_fallbacks_.fetch_add(1, std::memory_order_relaxed);
        return false;
      }
      queue_.push_back(std::move(task));
      in_flight_++;
    }
    offloaded_.fetch_add(1, std::memory_order_relaxed);
    cv_.notify_one();
    return true;
  }

  // Stops accepting new tasks, waits until every queued and running task has
  // finished, and joins all worker threads cleanly. Safe to call repeatedly.
  void stop_and_drain() {
    std::vector<std::thread> to_join;
    {
      std::unique_lock<std::mutex> lk(mu_);
      if (!running_.load(std::memory_order_relaxed) && workers_.empty()) {
        return;
      }
      stopping_ = true;
      running_.store(false, std::memory_order_release);
      cv_.notify_all();
      drain_cv_.wait(lk, [this]() { return queue_.empty() && in_flight_ == 0; });
      to_join.swap(workers_);
    }
    for (auto &th : to_join) {
      if (th.joinable()) th.join();
    }
  }

  Stats stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    return Stats{
        offloaded_.load(std::memory_order_relaxed),
        inline_fallbacks_.load(std::memory_order_relaxed),
        workers_.size(),
        in_flight_,
    };
  }

 private:
  void worker_loop() {
    while (true) {
      std::function<void()> task;
      {
        std::unique_lock<std::mutex> lk(mu_);
        cv_.wait(lk, [this]() { return !queue_.empty() || stopping_; });
        if (queue_.empty()) {
          if (stopping_) break;
          continue;
        }
        task = std::move(queue_.front());
        queue_.pop_front();
      }

      task();

      {
        std::lock_guard<std::mutex> lk(mu_);
        if (in_flight_ > 0) in_flight_--;
        if (stopping_ && queue_.empty() && in_flight_ == 0) {
          drain_cv_.notify_all();
        }
      }
    }
  }

  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::condition_variable drain_cv_;
  std::deque<std::function<void()>> queue_;
  std::vector<std::thread> workers_;
  bool stopping_ = false;
  size_t in_flight_ = 0;
  std::atomic<bool> running_{false};
  std::atomic<uint64_t> offloaded_{0};
  std::atomic<uint64_t> inline_fallbacks_{0};
};

}  // namespace OssFileSystem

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
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/timerfd.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {

// P21 (P1-11, ByteFuse SharedKeyedExecutor + timerfd MountpointQosWorker):
//   1. SharedKeyedExecutor: fair per-mount round-robin worker pool ensuring a
//      single noisy/throttled mount never starves sibling mounts on a shared
//      multi-mount daemon.
//   2. MountpointQosWorker: non-blocking Linux timerfd+epoll scheduler that
//      parks rate-limited continuations off FUSE worker threads and dispatches
//      them fairly through SharedKeyedExecutor when tokens refill.

class SharedKeyedExecutor {
 public:
  struct Stats {
    uint64_t submitted = 0;
    uint64_t completed = 0;
    size_t pending_tasks = 0;
    size_t active_keys = 0;
  };

  explicit SharedKeyedExecutor(size_t num_workers = 4,
                               size_t max_inflight_per_key = 4)
      : max_inflight_per_key_(std::max<size_t>(1, max_inflight_per_key)) {
    const size_t nw = std::max<size_t>(1, num_workers);
    workers_.reserve(nw);
    for (size_t i = 0; i < nw; ++i) {
      workers_.emplace_back([this]() { worker_loop(); });
    }
  }

  ~SharedKeyedExecutor() { stop(); }

  SharedKeyedExecutor(const SharedKeyedExecutor &) = delete;
  SharedKeyedExecutor &operator=(const SharedKeyedExecutor &) = delete;

  bool submit(const std::string &key, std::function<void()> task) {
    if (!task) return false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (stopping_) return false;
      auto &q = queues_[key];
      q.tasks.push_back(std::move(task));
      if (!q.in_ring) {
        q.in_ring = true;
        rr_ring_.push_back(key);
      }
      pending_tasks_++;
      submitted_.fetch_add(1, std::memory_order_relaxed);
    }
    cv_.notify_one();
    return true;
  }

  void drain_all() {
    std::unique_lock<std::mutex> lk(mu_);
    drain_cv_.wait(lk, [&]() {
      return pending_tasks_ == 0 && total_inflight_ == 0;
    });
  }

  void stop() {
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (stopping_) return;
      stopping_ = true;
    }
    cv_.notify_all();
    for (auto &t : workers_) {
      if (t.joinable()) t.join();
    }
    workers_.clear();
  }

  Stats stats() const {
    Stats s;
    s.submitted = submitted_.load(std::memory_order_relaxed);
    s.completed = completed_.load(std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(mu_);
    s.pending_tasks = pending_tasks_;
    s.active_keys = rr_ring_.size();
    return s;
  }

 private:
  struct KeyQueue {
    std::deque<std::function<void()>> tasks;
    size_t inflight = 0;
    bool in_ring = false;
  };

  void worker_loop() {
    while (true) {
      std::string chosen_key;
      std::function<void()> task;
      {
        std::unique_lock<std::mutex> lk(mu_);
        cv_.wait(lk, [&]() {
          if (stopping_) return true;
          return has_runnable_locked();
        });
        if (stopping_ && !has_runnable_locked()) return;

        // Fair round-robin scan across active mount keys.
        const size_t n = rr_ring_.size();
        for (size_t i = 0; i < n; ++i) {
          std::string k = std::move(rr_ring_.front());
          rr_ring_.pop_front();
          auto it = queues_.find(k);
          if (it == queues_.end()) continue;
          auto &q = it->second;
          if (!q.tasks.empty() && q.inflight < max_inflight_per_key_) {
            task = std::move(q.tasks.front());
            q.tasks.pop_front();
            q.inflight++;
            total_inflight_++;
            pending_tasks_--;
            chosen_key = k;
            if (!q.tasks.empty()) {
              rr_ring_.push_back(std::move(k));
            } else {
              q.in_ring = false;
            }
            break;
          }
          if (!q.tasks.empty()) {
            rr_ring_.push_back(std::move(k));
          } else {
            q.in_ring = false;
          }
        }
      }
      if (!task) continue;
      try {
        task();
      } catch (const std::bad_alloc &) {
      } catch (...) {
      }
      {
        std::lock_guard<std::mutex> lk(mu_);
        completed_.fetch_add(1, std::memory_order_relaxed);
        total_inflight_--;
        auto it = queues_.find(chosen_key);
        if (it != queues_.end()) {
          if (it->second.inflight > 0) it->second.inflight--;
          if (it->second.tasks.empty() && it->second.inflight == 0) {
            queues_.erase(it);
          } else if (!it->second.tasks.empty() && !it->second.in_ring) {
            it->second.in_ring = true;
            rr_ring_.push_back(chosen_key);
          }
        }
        if (pending_tasks_ == 0 && total_inflight_ == 0) {
          drain_cv_.notify_all();
        }
      }
      cv_.notify_one();
    }
  }

  bool has_runnable_locked() const {
    for (const auto &k : rr_ring_) {
      auto it = queues_.find(k);
      if (it != queues_.end() && !it->second.tasks.empty() &&
          it->second.inflight < max_inflight_per_key_) {
        return true;
      }
    }
    return false;
  }

  size_t max_inflight_per_key_;
  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::condition_variable drain_cv_;
  std::unordered_map<std::string, KeyQueue> queues_;
  std::deque<std::string> rr_ring_;
  size_t pending_tasks_ = 0;
  size_t total_inflight_ = 0;
  bool stopping_ = false;
  std::vector<std::thread> workers_;
  std::atomic<uint64_t> submitted_{0};
  std::atomic<uint64_t> completed_{0};
};

// Non-blocking timerfd + epoll QoS delay scheduler: frees FUSE worker threads
// from sleeping inline during mountpoint QoS throttling.
class MountpointQosWorker {
 public:
  struct Stats {
    uint64_t scheduled = 0;
    uint64_t dispatched = 0;
    uint64_t timer_wakeups = 0;
    size_t pending = 0;
  };

  explicit MountpointQosWorker(SharedKeyedExecutor *executor = nullptr)
      : executor_(executor) {
    timer_fd_ = ::timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    wake_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    epfd_ = ::epoll_create1(EPOLL_CLOEXEC);
    if (timer_fd_ >= 0 && wake_fd_ >= 0 && epfd_ >= 0) {
      struct epoll_event ev {};
      ev.events = EPOLLIN;
      ev.data.fd = timer_fd_;
      (void)::epoll_ctl(epfd_, EPOLL_CTL_ADD, timer_fd_, &ev);
      ev.data.fd = wake_fd_;
      (void)::epoll_ctl(epfd_, EPOLL_CTL_ADD, wake_fd_, &ev);
      running_.store(true, std::memory_order_release);
      th_ = std::thread([this]() { event_loop(); });
    }
  }

  ~MountpointQosWorker() { stop(); }

  MountpointQosWorker(const MountpointQosWorker &) = delete;
  MountpointQosWorker &operator=(const MountpointQosWorker &) = delete;

  static MountpointQosWorker &global() {
    static SharedKeyedExecutor shared_exec(4, 4);
    static MountpointQosWorker inst(&shared_exec);
    return inst;
  }

  bool schedule_after_us(uint64_t delay_us, const std::string &mount_key,
                         std::function<void()> cb) {
    if (!cb) return false;
    const uint64_t due_ns = now_ns() + delay_us * 1000ULL;
    bool run_inline = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!running_.load(std::memory_order_acquire) || wake_fd_ < 0) {
        run_inline = true;
      } else {
        const uint64_t prev_top =
            heap_.empty() ? UINT64_MAX : heap_.top().due_ns;
        heap_.push(Item{due_ns, seq_++, mount_key, std::move(cb)});
        scheduled_.fetch_add(1, std::memory_order_relaxed);
        if (due_ns < prev_top) {
          uint64_t one = 1;
          ssize_t wn = ::write(wake_fd_, &one, sizeof(one));
          (void)wn;
        }
      }
    }
    if (run_inline) {
      cb();
    }
    return true;
  }

  // P26 (P0-8): Flush all queued delayed callbacks immediately and drain the
  // underlying SharedKeyedExecutor while keeping the singleton worker reusable
  // (called from ossfs2_destroy() BEFORE fuse_session / fuse_ll_fs teardown so
  // no delayed FUSE callback can ever UAF freed session state).
  void flush_due_now_and_drain() {
    std::vector<Item> pending;
    {
      std::lock_guard<std::mutex> lk(mu_);
      while (!heap_.empty()) {
        pending.push_back(std::move(const_cast<Item &>(heap_.top())));
        heap_.pop();
      }
    }
    for (auto &it : pending) {
      if (!it.cb) continue;
      if (executor_) {
        executor_->submit(it.mount_key, std::move(it.cb));
      } else {
        try {
          it.cb();
        } catch (...) {
        }
      }
    }
    if (executor_) {
      executor_->drain_all();
    }
  }

  void stop() {
    bool was_running = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      was_running = running_.exchange(false, std::memory_order_acq_rel);
      if (was_running && wake_fd_ >= 0) {
        uint64_t one = 1;
        ssize_t wn = ::write(wake_fd_, &one, sizeof(one));
        (void)wn;
      }
    }
    if (was_running && th_.joinable()) {
      th_.join();
    }
    // Drain any residual callbacks queued before stop so no caller hangs.
    std::vector<std::function<void()>> pending_cbs;
    {
      std::lock_guard<std::mutex> lk(mu_);
      while (!heap_.empty()) {
        pending_cbs.push_back(std::move(const_cast<Item &>(heap_.top()).cb));
        heap_.pop();
      }
      if (epfd_ >= 0) {
        ::close(epfd_);
        epfd_ = -1;
      }
      if (timer_fd_ >= 0) {
        ::close(timer_fd_);
        timer_fd_ = -1;
      }
      if (wake_fd_ >= 0) {
        ::close(wake_fd_);
        wake_fd_ = -1;
      }
    }
    for (auto &fn : pending_cbs) {
      if (fn) fn();
    }
    if (executor_) {
      executor_->drain_all();
    }
  }

  Stats stats() const {
    Stats s;
    s.scheduled = scheduled_.load(std::memory_order_relaxed);
    s.dispatched = dispatched_.load(std::memory_order_relaxed);
    s.timer_wakeups = timer_wakeups_.load(std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(mu_);
    s.pending = heap_.size();
    return s;
  }

 private:
  struct Item {
    uint64_t due_ns = 0;
    uint64_t seq = 0;
    std::string mount_key;
    std::function<void()> cb;
    bool operator>(const Item &o) const {
      if (due_ns != o.due_ns) return due_ns > o.due_ns;
      return seq > o.seq;
    }
  };

  static uint64_t now_ns() {
    struct timespec ts {};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
           static_cast<uint64_t>(ts.tv_nsec);
  }

  void arm_timer_locked() {
    if (timer_fd_ < 0) return;
    struct itimerspec its {};
    if (!heap_.empty()) {
      const uint64_t now = now_ns();
      uint64_t delta = (heap_.top().due_ns > now) ? (heap_.top().due_ns - now) : 1000ULL;
      its.it_value.tv_sec = static_cast<time_t>(delta / 1000000000ULL);
      its.it_value.tv_nsec = static_cast<long>(delta % 1000000000ULL);
      if (its.it_value.tv_sec == 0 && its.it_value.tv_nsec == 0) {
        its.it_value.tv_nsec = 1000;
      }
    }
    (void)::timerfd_settime(timer_fd_, 0, &its, nullptr);
  }

  void event_loop() {
    struct epoll_event events[4];
    while (running_.load(std::memory_order_acquire)) {
      std::vector<Item> due;
      {
        std::lock_guard<std::mutex> lk(mu_);
        const uint64_t now = now_ns();
        while (!heap_.empty() && heap_.top().due_ns <= now) {
          due.push_back(std::move(const_cast<Item &>(heap_.top())));
          heap_.pop();
        }
        arm_timer_locked();
      }
      for (auto &it : due) {
        dispatched_.fetch_add(1, std::memory_order_relaxed);
        if (executor_) {
          if (!executor_->submit(it.mount_key, std::move(it.cb))) {
            // Executor stopped; ignore.
          }
        } else if (it.cb) {
          it.cb();
        }
      }
      if (!running_.load(std::memory_order_acquire)) break;
      int n = ::epoll_wait(epfd_, events, 4, 200);
      for (int i = 0; i < n; ++i) {
        int fd = events[i].data.fd;
        uint64_t cnt = 0;
        while (::read(fd, &cnt, sizeof(cnt)) > 0) {
        }
        if (fd == timer_fd_) {
          timer_wakeups_.fetch_add(1, std::memory_order_relaxed);
        }
      }
    }
    // Flush any remaining callbacks on shutdown so waiters never hang.
    std::vector<Item> rem;
    {
      std::lock_guard<std::mutex> lk(mu_);
      while (!heap_.empty()) {
        rem.push_back(std::move(const_cast<Item &>(heap_.top())));
        heap_.pop();
      }
    }
    for (auto &it : rem) {
      if (it.cb) it.cb();
    }
  }

  SharedKeyedExecutor *executor_ = nullptr;
  int timer_fd_ = -1;
  int wake_fd_ = -1;
  int epfd_ = -1;
  mutable std::mutex mu_;
  std::priority_queue<Item, std::vector<Item>, std::greater<Item>> heap_;
  uint64_t seq_ = 1;
  std::atomic<bool> running_{false};
  std::thread th_;
  std::atomic<uint64_t> scheduled_{0};
  std::atomic<uint64_t> dispatched_{0};
  std::atomic<uint64_t> timer_wakeups_{0};
};

}  // namespace OssFileSystem

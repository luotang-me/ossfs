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
#include <list>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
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
                               size_t max_inflight_per_key = 4,
                               std::function<void()> on_worker_start = nullptr,
                               std::function<void()> on_worker_exit = nullptr)
      : max_inflight_per_key_(std::max<size_t>(1, max_inflight_per_key)),
        on_worker_start_(std::move(on_worker_start)),
        on_worker_exit_(std::move(on_worker_exit)) {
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
    try {
      std::lock_guard<std::mutex> lk(mu_);
      if (stopping_) return false;
      if (closed_keys_.count(key) != 0) return false;
      auto &q = queues_[key];
      const bool need_ring = !q.in_ring;
      q.tasks.push_back(std::move(task));
      if (need_ring) {
        try {
          rr_ring_.push_back(key);
          q.in_ring = true;
        } catch (const std::bad_alloc &) {
          // P33-12 (ByteFuse shared_keyed_executor.h): Roll back task & empty
          // queue entry atomically on OOM so close_key_and_wait() never hangs.
          q.tasks.pop_back();
          if (q.tasks.empty() && q.inflight == 0) {
            queues_.erase(key);
          }
          return false;
        }
      }
      pending_tasks_++;
      submitted_.fetch_add(1, std::memory_order_relaxed);
    } catch (const std::bad_alloc &) {
      return false;
    }
    cv_.notify_one();
    return true;
  }

  // P29 (P0-1): Rejects new submissions for `key` and waits until all queued
  // and in-flight tasks for `key` complete (per-mount safe unmount drain).
  void close_key_and_wait(const std::string &key) {
    std::unique_lock<std::mutex> lk(mu_);
    closed_keys_.insert(key);
    drain_cv_.wait(lk, [&]() {
      auto it = queues_.find(key);
      if (it == queues_.end()) return true;
      return it->second.tasks.empty() && it->second.inflight == 0;
    });
  }

  void reopen_key(const std::string &key) {
    std::lock_guard<std::mutex> lk(mu_);
    closed_keys_.erase(key);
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
    if (on_worker_start_) {
      try {
        on_worker_start_();
      } catch (...) {
      }
    }
    struct ExitGuard {
      const std::function<void()> &fn;
      ~ExitGuard() {
        if (fn) {
          try {
            fn();
          } catch (...) {
          }
        }
      }
    } exit_guard{on_worker_exit_};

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

        // P37-22: Fair round-robin scan across active mount keys using
        // zero-allocation noexcept std::list::splice() so OOM can NEVER strand
        // queued tasks or hang drain_all().
        const size_t n = rr_ring_.size();
        for (size_t i = 0; i < n && !rr_ring_.empty(); ++i) {
          auto front_it = rr_ring_.begin();
          const std::string &k = *front_it;
          auto it = queues_.find(k);
          if (it == queues_.end()) {
            rr_ring_.erase(front_it);
            continue;
          }
          auto &q = it->second;
          if (!q.tasks.empty() && q.inflight < max_inflight_per_key_) {
            task = std::move(q.tasks.front());
            q.tasks.pop_front();
            q.inflight++;
            total_inflight_++;
            pending_tasks_--;
            chosen_key = k;
            if (!q.tasks.empty()) {
              rr_ring_.splice(rr_ring_.end(), rr_ring_, front_it);
            } else {
              rr_ring_.erase(front_it);
              q.in_ring = false;
            }
            break;
          }
          if (!q.tasks.empty()) {
            rr_ring_.splice(rr_ring_.end(), rr_ring_, front_it);
          } else {
            rr_ring_.erase(front_it);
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
            drain_cv_.notify_all();
          } else if (!it->second.tasks.empty() && !it->second.in_ring) {
            try {
              rr_ring_.push_back(chosen_key);
              it->second.in_ring = true;
            } catch (const std::bad_alloc &) {
              it->second.in_ring = false;
            }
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
  std::function<void()> on_worker_start_;
  std::function<void()> on_worker_exit_;
  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::condition_variable drain_cv_;
  std::unordered_map<std::string, KeyQueue> queues_;
  std::unordered_set<std::string> closed_keys_;
  std::list<std::string> rr_ring_;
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

  static constexpr size_t kDefaultMaxPending = 8192;

  explicit MountpointQosWorker(SharedKeyedExecutor *executor = nullptr,
                               size_t max_pending = kDefaultMaxPending)
      : executor_(executor), max_pending_(max_pending) {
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

  // Schedules `cb` after `delay_us` and returns a non-zero cancellation handle
  // (or 0 on failure / OOM / capacity exceeded). If `on_fail` is provided and
  // scheduling fails (e.g. OOM or queue cap), `on_fail` is invoked rather than
  // silently dropping the callback.
  uint64_t schedule_after_us_handle(uint64_t delay_us,
                                    const std::string &mount_key,
                                    std::function<void()> cb,
                                    std::function<void()> on_fail = nullptr) {
    if (!cb) return 0;
    const uint64_t due_ns = now_ns() + delay_us * 1000ULL;
    bool run_inline = false;
    uint64_t handle = 0;
    try {
      std::lock_guard<std::mutex> lk(mu_);
      if (!running_.load(std::memory_order_acquire) || wake_fd_ < 0) {
        run_inline = true;
      } else {
        if (max_pending_ > 0 && heap_.size() >= max_pending_) {
          if (on_fail) {
            on_fail();
          } else {
            run_inline = true;
          }
        } else {
          const uint64_t prev_top =
              heap_.empty() ? UINT64_MAX : heap_.top().due_ns;
          handle = seq_++;
          if (handle == 0) handle = seq_++;
          heap_.push(Item{due_ns, handle, mount_key, std::move(cb)});
          scheduled_.fetch_add(1, std::memory_order_relaxed);
          if (due_ns < prev_top) {
            uint64_t one = 1;
            ssize_t wn = ::write(wake_fd_, &one, sizeof(one));
            (void)wn;
          }
        }
      }
    } catch (const std::bad_alloc &) {
      if (on_fail) {
        try {
          on_fail();
        } catch (...) {
        }
      }
      return 0;
    }
    if (run_inline) {
      try {
        cb();
      } catch (...) {
      }
      return 1;
    }
    return handle;
  }

  bool schedule_after_us(uint64_t delay_us, const std::string &mount_key,
                         std::function<void()> cb) {
    return schedule_after_us_handle(delay_us, mount_key, std::move(cb)) != 0;
  }

  bool cancel(uint64_t handle) {
    if (handle == 0) return false;
    std::lock_guard<std::mutex> lk(mu_);
    cancelled_.insert(handle);
    return true;
  }

  // P26 (P0-8) + P29 (P0-1): Flush all queued delayed callbacks immediately,
  // wait for any `due` batch currently being dispatched by `event_loop()`, AND
  // drain the underlying SharedKeyedExecutor while keeping the worker reusable.
  void flush_due_now_and_drain() {
    while (true) {
      std::vector<Item> pending;
      {
        std::unique_lock<std::mutex> lk(mu_);
        // First wait for any in-flight event_loop() `due` dispatch batch to
        // finish submitting to executor_ so no item escapes drain_all().
        dispatch_cv_.wait(lk, [&]() { return event_loop_dispatching_ == 0; });
        while (!heap_.empty()) {
          Item it = std::move(const_cast<Item &>(heap_.top()));
          heap_.pop();
          if (cancelled_.erase(it.seq) > 0) continue;
          pending.push_back(std::move(it));
        }
        if (pending.empty()) break;
        ++event_loop_dispatching_;
      }
      for (auto &it : pending) {
        if (!it.cb) continue;
        if (executor_) {
          if (!executor_->submit(it.mount_key, std::move(it.cb))) {
            try {
              if (it.cb) it.cb();
            } catch (...) {
            }
          }
        } else {
          try {
            it.cb();
          } catch (...) {
          }
        }
      }
      {
        std::lock_guard<std::mutex> lk(mu_);
        --event_loop_dispatching_;
        if (event_loop_dispatching_ == 0) dispatch_cv_.notify_all();
      }
      if (executor_) {
        executor_->drain_all();
      }
    }
    if (executor_) {
      executor_->drain_all();
    }
    {
      std::unique_lock<std::mutex> lk(mu_);
      dispatch_cv_.wait(lk, [&]() { return event_loop_dispatching_ == 0; });
      cancelled_.clear();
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
        Item it = std::move(const_cast<Item &>(heap_.top()));
        heap_.pop();
        // P33-12: Never execute cancelled callbacks during shutdown (prevents
        // UAF and double FUSE replies after FUSE_INTERRUPT / timeout cancel).
        if (cancelled_.erase(it.seq) > 0) continue;
        pending_cbs.push_back(std::move(it.cb));
      }
      cancelled_.clear();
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
      executor_ = nullptr;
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
          Item it = std::move(const_cast<Item &>(heap_.top()));
          heap_.pop();
          if (cancelled_.erase(it.seq) > 0) continue;
          due.push_back(std::move(it));
        }
        if (!due.empty()) {
          ++event_loop_dispatching_;
        }
        arm_timer_locked();
      }
      if (!due.empty()) {
        for (auto &it : due) {
          dispatched_.fetch_add(1, std::memory_order_relaxed);
          if (executor_) {
            if (!executor_->submit(it.mount_key, std::move(it.cb))) {
              try {
                if (it.cb) it.cb();
              } catch (...) {
              }
            }
          } else if (it.cb) {
            try {
              it.cb();
            } catch (...) {
            }
          }
        }
        {
          std::lock_guard<std::mutex> lk(mu_);
          --event_loop_dispatching_;
          if (event_loop_dispatching_ == 0) dispatch_cv_.notify_all();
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
        Item it = std::move(const_cast<Item &>(heap_.top()));
        heap_.pop();
        if (cancelled_.erase(it.seq) > 0) continue;
        rem.push_back(std::move(it));
      }
      cancelled_.clear();
    }
    for (auto &it : rem) {
      if (it.cb) it.cb();
    }
  }

  SharedKeyedExecutor *executor_ = nullptr;
  size_t max_pending_ = kDefaultMaxPending;
  int timer_fd_ = -1;
  int wake_fd_ = -1;
  int epfd_ = -1;
  mutable std::mutex mu_;
  std::condition_variable dispatch_cv_;
  size_t event_loop_dispatching_ = 0;
  std::priority_queue<Item, std::vector<Item>, std::greater<Item>> heap_;
  std::unordered_set<uint64_t> cancelled_;
  uint64_t seq_ = 1;
  std::atomic<bool> running_{false};
  std::thread th_;
  std::atomic<uint64_t> scheduled_{0};
  std::atomic<uint64_t> dispatched_{0};
  std::atomic<uint64_t> timer_wakeups_{0};
};

}  // namespace OssFileSystem

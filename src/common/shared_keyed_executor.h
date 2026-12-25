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
#include <pthread.h>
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
#include <system_error>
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
  // P67 (G63-P1-19) + P71 (G71-P0-05): Fine-grained TrySchedule disposition codes.
  enum class TryScheduleResult : uint8_t {
    kScheduled = 0,
    kStopped = 1,
    kKeyClosed = 2,
    kInvalidTask = 3,
    kOom = 4,
    kSpawnFailed = 5,
  };

  static constexpr size_t kMaxClosedKeyTombstones = 4096;

  struct Stats {
    uint64_t submitted = 0;
    uint64_t completed = 0;
    size_t pending_tasks = 0;
    size_t active_keys = 0;
    size_t spawned_workers = 0;
    size_t num_shards = 1;
  };

  // P67 (G63-P1-19): Sharded per-(group, lane) affinity executor with lazy
  // worker thread creation (zero idle threads until first submission, zero
  // single global mutex contention across independent shards).
  explicit SharedKeyedExecutor(size_t num_workers = 4,
                               size_t max_inflight_per_key = 4,
                               std::function<void()> on_worker_start = nullptr,
                               std::function<void()> on_worker_exit = nullptr,
                               bool lazy_start = true)
      : num_workers_(std::max<size_t>(1, num_workers)),
        max_inflight_per_key_(std::max<size_t>(1, max_inflight_per_key)),
        on_worker_start_(std::move(on_worker_start)),
        on_worker_exit_(std::move(on_worker_exit)) {
    shards_.reserve(num_workers_);
    for (size_t i = 0; i < num_workers_; ++i) {
      shards_.push_back(std::make_unique<Shard>());
    }
    if (!lazy_start) {
      for (size_t i = 0; i < num_workers_; ++i) {
        (void)ensure_shard_worker_started(*shards_[i], i);
      }
    }
  }

  ~SharedKeyedExecutor() { stop(); }

  SharedKeyedExecutor(const SharedKeyedExecutor &) = delete;
  SharedKeyedExecutor &operator=(const SharedKeyedExecutor &) = delete;

  static size_t shard_index_for(const std::string &group, uint32_t lane,
                                size_t num_shards) noexcept {
    if (num_shards <= 1) return 0;
    uint64_t h = 1469598103934665603ULL;
    for (unsigned char c : group) {
      h ^= c;
      h *= 1099511628211ULL;
    }
    h ^= static_cast<uint64_t>(lane) * 0x9e3779b97f4a7c15ULL;
    return static_cast<size_t>(h % num_shards);
  }

  // P71 (G71-P0-05): Keeps `task` intact if admission or worker spawn fails so
  // callers (such as MountpointQosWorker) can safely fall back to inline exec!
  TryScheduleResult try_schedule_keep(const std::string &key,
                                      std::function<void()> &task,
                                      uint32_t lane = 0) {
    if (!task) return TryScheduleResult::kInvalidTask;
    const size_t sid = shard_index_for(key, lane, shards_.size());
    Shard &sh = *shards_[sid];
    const std::string full_key =
        (lane == 0) ? key : (key + "#" + std::to_string(lane));
    try {
      std::lock_guard<std::mutex> lk(sh.mu);
      if (stopping_.load(std::memory_order_acquire) || sh.stopping) {
        return TryScheduleResult::kStopped;
      }
      if (sh.closed_keys.count(key) != 0 ||
          sh.closed_keys.count(full_key) != 0) {
        return TryScheduleResult::kKeyClosed;
      }
      if (!ensure_shard_worker_started_locked(sh, sid)) {
        return sh.stopping ? TryScheduleResult::kStopped
                           : TryScheduleResult::kSpawnFailed;
      }
      auto &q = sh.queues[full_key];
      const bool need_ring = !q.in_ring;
      q.tasks.push_back(std::move(task));
      if (need_ring) {
        try {
          sh.rr_ring.push_back(full_key);
          q.ring_it = std::prev(sh.rr_ring.end());
          q.in_ring = true;
        } catch (const std::bad_alloc &) {
          task = std::move(q.tasks.back());
          q.tasks.pop_back();
          if (q.tasks.empty() && q.inflight == 0) {
            sh.queues.erase(full_key);
          }
          return TryScheduleResult::kOom;
        }
      }
      sh.pending_tasks++;
      submitted_.fetch_add(1, std::memory_order_relaxed);
    } catch (const std::bad_alloc &) {
      return TryScheduleResult::kOom;
    }
    sh.cv.notify_one();
    return TryScheduleResult::kScheduled;
  }

  TryScheduleResult try_schedule(const std::string &key,
                                 std::function<void()> task,
                                 uint32_t lane = 0) {
    return try_schedule_keep(key, task, lane);
  }

  bool submit_or_keep(const std::string &key, std::function<void()> &task) {
    return try_schedule_keep(key, task, 0) == TryScheduleResult::kScheduled;
  }

  bool submit(const std::string &key, std::function<void()> task) {
    return try_schedule_keep(key, task, 0) == TryScheduleResult::kScheduled;
  }

  bool submit_lane(const std::string &group, uint32_t lane,
                   std::function<void()> task) {
    return try_schedule_keep(group, task, lane) ==
           TryScheduleResult::kScheduled;
  }

  // P29 (P0-1) + P67 (G63-P1-19) + P71 (G71-P0-05): Rejects new submissions
  // for `key` across all lanes/shards and waits until all queued and in-flight
  // tasks complete. Bounds closed-key tombstones via O(1) FIFO eviction so
  // ephemeral mount IDs never leak unboundedly.
  void close_key_and_wait(const std::string &key) {
    const std::string lane_prefix = key + "#";
    for (auto &sp : shards_) {
      Shard &sh = *sp;
      std::unique_lock<std::mutex> lk(sh.mu);
      if (sh.closed_keys.find(key) == sh.closed_keys.end()) {
        while (sh.closed_keys.size() >= kMaxClosedKeyTombstones &&
               !sh.closed_keys_order.empty()) {
          sh.closed_keys.erase(sh.closed_keys_order.front());
          sh.closed_keys_order.pop_front();
        }
        sh.closed_keys_order.push_back(key);
        sh.closed_keys.emplace(key, std::prev(sh.closed_keys_order.end()));
      }
      sh.drain_cv.wait(lk, [&]() {
        for (const auto &kv : sh.queues) {
          if (kv.first == key ||
              kv.first.compare(0, lane_prefix.size(), lane_prefix) == 0) {
            if (!kv.second.tasks.empty() || kv.second.inflight > 0) {
              return false;
            }
          }
        }
        return true;
      });
    }
  }

  void reopen_key(const std::string &key) {
    for (auto &sp : shards_) {
      std::lock_guard<std::mutex> lk(sp->mu);
      auto it = sp->closed_keys.find(key);
      if (it != sp->closed_keys.end()) {
        sp->closed_keys_order.erase(it->second);
        sp->closed_keys.erase(it);
      }
    }
  }

  void forget_closed_key(const std::string &key) { reopen_key(key); }

  void drain_all() {
    for (auto &sp : shards_) {
      Shard &sh = *sp;
      std::unique_lock<std::mutex> lk(sh.mu);
      sh.drain_cv.wait(lk, [&]() {
        return sh.pending_tasks == 0 && sh.total_inflight == 0;
      });
    }
  }

  void stop() {
    if (stopping_.exchange(true, std::memory_order_acq_rel)) return;
    for (auto &sp : shards_) {
      {
        std::lock_guard<std::mutex> lk(sp->mu);
        sp->stopping = true;
      }
      sp->cv.notify_all();
    }
    for (auto &sp : shards_) {
      if (sp->worker.joinable()) sp->worker.join();
    }
  }

  Stats stats() const {
    Stats s;
    s.submitted = submitted_.load(std::memory_order_relaxed);
    s.completed = completed_.load(std::memory_order_relaxed);
    s.num_shards = shards_.size();
    for (const auto &sp : shards_) {
      std::lock_guard<std::mutex> lk(sp->mu);
      s.pending_tasks += sp->pending_tasks;
      s.active_keys += sp->rr_ring.size();
      if (sp->worker_started) s.spawned_workers++;
    }
    return s;
  }

 private:
  struct KeyQueue {
    std::deque<std::function<void()>> tasks;
    size_t inflight = 0;
    bool in_ring = false;
    std::list<std::string>::iterator ring_it{};
  };

  struct Shard {
    mutable std::mutex mu;
    std::condition_variable cv;
    std::condition_variable drain_cv;
    std::unordered_map<std::string, KeyQueue> queues;
    std::list<std::string> closed_keys_order;
    std::unordered_map<std::string, std::list<std::string>::iterator>
        closed_keys;
    std::list<std::string> rr_ring;
    size_t pending_tasks = 0;
    size_t total_inflight = 0;
    bool stopping = false;
    bool worker_started = false;
    std::thread worker;
  };

  bool ensure_shard_worker_started(Shard &sh, size_t shard_idx) {
    std::lock_guard<std::mutex> lk(sh.mu);
    return ensure_shard_worker_started_locked(sh, shard_idx);
  }

  bool ensure_shard_worker_started_locked(Shard &sh, size_t shard_idx) {
    if (sh.worker_started) return true;
    if (sh.stopping) return false;
    try {
      std::thread th([this, &sh, shard_idx]() { worker_loop(sh, shard_idx); });
      sh.worker = std::move(th);
      sh.worker_started = true;
      return true;
    } catch (const std::system_error &) {
      return false;
    }
  }

  void worker_loop(Shard &sh, size_t shard_idx) {
#ifdef __linux__
    {
      std::string tname = "ossfs-kexec-" + std::to_string(shard_idx);
      if (tname.size() > 15) tname.resize(15);
      (void)::pthread_setname_np(::pthread_self(), tname.c_str());
    }
#else
    (void)shard_idx;
#endif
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
        std::unique_lock<std::mutex> lk(sh.mu);
        sh.cv.wait(lk, [&]() {
          if (sh.stopping) return true;
          return has_runnable_locked(sh);
        });
        if (sh.stopping && !has_runnable_locked(sh)) return;

        const size_t n = sh.rr_ring.size();
        for (size_t i = 0; i < n && !sh.rr_ring.empty(); ++i) {
          auto front_it = sh.rr_ring.begin();
          const std::string &k = *front_it;
          auto it = sh.queues.find(k);
          if (it == sh.queues.end()) {
            sh.rr_ring.erase(front_it);
            continue;
          }
          auto &q = it->second;
          if (!q.tasks.empty() && q.inflight < max_inflight_per_key_) {
            task = std::move(q.tasks.front());
            q.tasks.pop_front();
            q.inflight++;
            sh.total_inflight++;
            sh.pending_tasks--;
            chosen_key = k;
            sh.rr_ring.splice(sh.rr_ring.end(), sh.rr_ring, front_it);
            break;
          }
          if (!q.tasks.empty() || q.inflight > 0) {
            sh.rr_ring.splice(sh.rr_ring.end(), sh.rr_ring, front_it);
          } else {
            sh.rr_ring.erase(front_it);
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
        std::lock_guard<std::mutex> lk(sh.mu);
        completed_.fetch_add(1, std::memory_order_relaxed);
        sh.total_inflight--;
        auto it = sh.queues.find(chosen_key);
        if (it != sh.queues.end()) {
          if (it->second.inflight > 0) it->second.inflight--;
          if (it->second.tasks.empty() && it->second.inflight == 0) {
            if (it->second.in_ring) {
              sh.rr_ring.erase(it->second.ring_it);
              it->second.in_ring = false;
            }
            sh.queues.erase(it);
            sh.drain_cv.notify_all();
          }
        }
        if (sh.pending_tasks == 0 && sh.total_inflight == 0) {
          sh.drain_cv.notify_all();
        }
      }
      sh.cv.notify_one();
    }
  }

  bool has_runnable_locked(const Shard &sh) const {
    for (const auto &k : sh.rr_ring) {
      auto it = sh.queues.find(k);
      if (it != sh.queues.end() && !it->second.tasks.empty() &&
          it->second.inflight < max_inflight_per_key_) {
        return true;
      }
    }
    return false;
  }

  size_t num_workers_;
  size_t max_inflight_per_key_;
  std::function<void()> on_worker_start_;
  std::function<void()> on_worker_exit_;
  std::atomic<bool> stopping_{false};
  std::vector<std::unique_ptr<Shard>> shards_;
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
      try {
        th_ = std::thread([this]() { event_loop(); });
      } catch (const std::system_error &) {
        running_.store(false, std::memory_order_release);
        ::close(epfd_);
        epfd_ = -1;
        ::close(timer_fd_);
        timer_fd_ = -1;
        ::close(wake_fd_);
        wake_fd_ = -1;
      }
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
    bool overflow_rejected = false;
    uint64_t handle = 0;
    try {
      std::lock_guard<std::mutex> lk(mu_);
      if (!running_.load(std::memory_order_acquire) || wake_fd_ < 0) {
        run_inline = true;
      } else {
        if (max_pending_ > 0 && heap_.size() >= max_pending_ &&
            !cancelled_.empty()) {
          // P58 (N-P1-07): Compact lazily cancelled entries before evaluating
          // max_pending_ so cancelled handles never cause false rejections!
          std::priority_queue<Item, std::vector<Item>, std::greater<Item>>
              compacted;
          while (!heap_.empty()) {
            Item tmp = std::move(const_cast<Item &>(heap_.top()));
            heap_.pop();
            if (cancelled_.erase(tmp.seq) == 0) {
              compacted.push(std::move(tmp));
            } else {
              active_handles_.erase(tmp.seq);
            }
          }
          heap_ = std::move(compacted);
        }
        if (max_pending_ > 0 && heap_.size() >= max_pending_) {
          // P53 (P3-13) + P63 (G63-P0-04): Reject outside mu_ so on_fail()
          // never deadlocks or stalls sibling timers under the queue mutex!
          overflow_rejects_.fetch_add(1, std::memory_order_relaxed);
          overflow_rejected = true;
        } else {
          const uint64_t prev_top =
              heap_.empty() ? UINT64_MAX : heap_.top().due_ns;
          handle = seq_++;
          if (handle == 0) handle = seq_++;
          active_handles_.insert(handle);
          try {
            heap_.push(Item{due_ns, handle, mount_key, std::move(cb)});
          } catch (...) {
            active_handles_.erase(handle);
            throw;
          }
          scheduled_.fetch_add(1, std::memory_order_relaxed);
          if (due_ns < prev_top) {
            uint64_t one = 1;
            ssize_t wn = ::write(wake_fd_, &one, sizeof(one));
            (void)wn;
          }
        }
      }
    } catch (const std::bad_alloc &) {
      overflow_rejected = true;
    }
    if (overflow_rejected) {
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
    // P78 (G71-P2-08): Only record cancellation tombstones for handles that
    // are actually queued so completed/unknown handles never leak cancelled_.
    if (active_handles_.find(handle) == active_handles_.end()) {
      return false;
    }
    cancelled_.insert(handle);
    return true;
  }

  uint64_t overflow_rejects() const {
    return overflow_rejects_.load(std::memory_order_relaxed);
  }

  // P53 (P2-19) + P58 (N-P1-07): Named isolated MountpointQosWorker lanes
  // backed by a real SharedKeyedExecutor so due callbacks dispatch onto worker
  // threads instead of blocking the single timer event loop!
  static MountpointQosWorker &for_lane(const std::string &lane_name) {
    struct LaneBundle {
      std::unique_ptr<SharedKeyedExecutor> exec;
      std::unique_ptr<MountpointQosWorker> worker;
      ~LaneBundle() {
        if (worker) worker->stop();
        if (exec) exec->stop();
      }
    };
    static std::mutex lane_mu;
    static std::unordered_map<std::string, std::unique_ptr<LaneBundle>> lanes;
    std::lock_guard<std::mutex> lk(lane_mu);
    auto &b = lanes[lane_name];
    if (!b) {
      b = std::make_unique<LaneBundle>();
      b->exec = std::make_unique<SharedKeyedExecutor>(2);
      b->worker = std::make_unique<MountpointQosWorker>(b->exec.get());
    }
    return *b->worker;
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
          active_handles_.erase(it.seq);
          if (cancelled_.erase(it.seq) > 0) continue;
          pending.push_back(std::move(it));
        }
        if (pending.empty()) break;
        ++event_loop_dispatching_;
      }
      for (auto &it : pending) {
        if (!it.cb) continue;
        if (executor_) {
          if (!executor_->submit_or_keep(it.mount_key, it.cb)) {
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
      active_handles_.clear();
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
        active_handles_.erase(it.seq);
        // P33-12: Never execute cancelled callbacks during shutdown (prevents
        // UAF and double FUSE replies after FUSE_INTERRUPT / timeout cancel).
        if (cancelled_.erase(it.seq) > 0) continue;
        pending_cbs.push_back(std::move(it.cb));
      }
      cancelled_.clear();
      active_handles_.clear();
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
#ifdef __linux__
    (void)::pthread_setname_np(::pthread_self(), "ossfs-qos-tmr");
#endif
    struct epoll_event events[4];
    while (running_.load(std::memory_order_acquire)) {
      std::vector<Item> due;
      {
        std::lock_guard<std::mutex> lk(mu_);
        const uint64_t now = now_ns();
        while (!heap_.empty() && heap_.top().due_ns <= now) {
          Item it = std::move(const_cast<Item &>(heap_.top()));
          heap_.pop();
          active_handles_.erase(it.seq);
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
            if (!executor_->submit_or_keep(it.mount_key, it.cb)) {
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
        active_handles_.erase(it.seq);
        if (cancelled_.erase(it.seq) > 0) continue;
        rem.push_back(std::move(it));
      }
      cancelled_.clear();
      active_handles_.clear();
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
  std::atomic<uint64_t> overflow_rejects_{0};
  mutable std::mutex mu_;
  std::condition_variable dispatch_cv_;
  size_t event_loop_dispatching_ = 0;
  std::priority_queue<Item, std::vector<Item>, std::greater<Item>> heap_;
  std::unordered_set<uint64_t> active_handles_;
  std::unordered_set<uint64_t> cancelled_;
  uint64_t seq_ = 1;
  std::atomic<bool> running_{false};
  std::thread th_;
  std::atomic<uint64_t> scheduled_{0};
  std::atomic<uint64_t> dispatched_{0};
  std::atomic<uint64_t> timer_wakeups_{0};
};

}  // namespace OssFileSystem

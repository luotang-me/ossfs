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

#include "compute_offload.h"

#include <errno.h>
#include <photon/thread/thread.h>

#include <algorithm>
#include <sstream>

namespace OssFileSystem {

// ==================== WorkThreadBusyAdmission ====================

WorkThreadBusyAdmission::WorkThreadBusyAdmission(const Config &cfg)
    : cfg_(cfg) {
  if (cfg_.window_us == 0) cfg_.window_us = 10000;
  if (cfg_.busy_budget_us == 0) cfg_.busy_budget_us = cfg_.window_us;
  if (cfg_.low_starvation_interval == 0) cfg_.low_starvation_interval = 1;
}

WorkThreadBusyAdmission &WorkThreadBusyAdmission::thread_local_instance() {
  thread_local WorkThreadBusyAdmission inst;
  return inst;
}

void WorkThreadBusyAdmission::advance_window(uint64_t now_us) {
  if (window_start_us_ == 0) {
    window_start_us_ = now_us;
    return;
  }
  if (now_us <= window_start_us_) return;
  const uint64_t elapsed = now_us - window_start_us_;
  if (elapsed < cfg_.window_us) return;

  const uint64_t windows = elapsed / cfg_.window_us;
  window_start_us_ += windows * cfg_.window_us;
  // Carry forward any high-priority debt into the new window's busy usage and
  // decay leftover debt across idle windows.
  const uint64_t total_recovery = windows * cfg_.busy_budget_us;
  if (debt_us_ >= total_recovery) {
    debt_us_ -= total_recovery;
    busy_us_ = cfg_.busy_budget_us;
  } else {
    const uint64_t rem_debt =
        (windows == 1) ? debt_us_ : 0;
    debt_us_ = 0;
    busy_us_ = std::min(rem_debt, cfg_.busy_budget_us);
  }
}

WorkThreadBusyAdmission::Verdict WorkThreadBusyAdmission::try_admit(
    Priority prio, uint64_t est_cost_us, uint64_t deadline_us,
    uint64_t now_override_us) {
  const uint64_t now_us =
      now_override_us > 0 ? now_override_us : steady_clock_now_us();

  // Early expiration pruning BEFORE touching locks, QoS, or busy budget.
  if (deadline_us > 0 && now_us >= deadline_us) {
    ++expired_pruned_;
    return Verdict::kExpired;
  }

  advance_window(now_us);

  const uint64_t cost = std::max<uint64_t>(1, est_cost_us);
  if (busy_us_ + cost <= cfg_.busy_budget_us) {
    busy_us_ += cost;
    ++admitted_;
    if (prio == Priority::kLow) consecutive_low_rejects_ = 0;
    return Verdict::kAdmitted;
  }

  // High-priority foreground requests may borrow bounded debt across window
  // boundaries to protect tail latency against transient bursts.
  if (prio == Priority::kHigh) {
    const uint64_t overflow = (busy_us_ + cost) - cfg_.busy_budget_us;
    if (debt_us_ + overflow <= cfg_.high_debt_limit_us) {
      busy_us_ = cfg_.busy_budget_us;
      debt_us_ += overflow;
      ++debt_admitted_;
      return Verdict::kDebtAdmitted;
    }
  }

  // Guaranteed starvation floor for low-priority background work.
  if (prio == Priority::kLow) {
    if (consecutive_low_rejects_ + 1 >= cfg_.low_starvation_interval) {
      consecutive_low_rejects_ = 0;
      busy_us_ = std::min(cfg_.busy_budget_us, busy_us_ + cost);
      ++floor_admitted_;
      return Verdict::kFloorAdmitted;
    }
    ++consecutive_low_rejects_;
  }

  ++rejected_busy_;
  return Verdict::kRejectedBusy;
}

void WorkThreadBusyAdmission::record_actual_cost_us(uint64_t actual_us,
                                                    uint64_t now_override_us) {
  const uint64_t now_us =
      now_override_us > 0 ? now_override_us : steady_clock_now_us();
  advance_window(now_us);
  busy_us_ = std::min(cfg_.busy_budget_us + cfg_.high_debt_limit_us,
                      busy_us_ + actual_us);
}

void WorkThreadBusyAdmission::reset() {
  window_start_us_ = 0;
  busy_us_ = 0;
  debt_us_ = 0;
  consecutive_low_rejects_ = 0;
  admitted_ = 0;
  debt_admitted_ = 0;
  floor_admitted_ = 0;
  rejected_busy_ = 0;
  expired_pruned_ = 0;
}

WorkThreadBusyAdmission::Stats WorkThreadBusyAdmission::stats() const {
  Stats s;
  s.admitted = admitted_;
  s.debt_admitted = debt_admitted_;
  s.floor_admitted = floor_admitted_;
  s.rejected_busy = rejected_busy_;
  s.expired_pruned = expired_pruned_;
  s.busy_us_in_window = busy_us_;
  s.debt_us = debt_us_;
  return s;
}

// ==================== ComputeOffloadPool ====================

ComputeOffloadPool::ComputeOffloadPool(const Options &opts) : opts_(opts) {
  if (opts_.num_workers == 0) {
    unsigned hc = std::thread::hardware_concurrency();
    opts_.num_workers =
        std::clamp<size_t>(hc > 0 ? (hc / 4) : 2, 2u, 8u);
  }
  if (opts_.max_queue_depth == 0) opts_.max_queue_depth = 64;
}

ComputeOffloadPool::~ComputeOffloadPool() { stop(); }

ComputeOffloadPool &ComputeOffloadPool::global() {
  static ComputeOffloadPool pool;
  if (!pool.running()) {
    pool.start();
  }
  return pool;
}

void ComputeOffloadPool::start() {
  std::lock_guard<std::mutex> lk(mu_);
  if (running_.load(std::memory_order_acquire)) return;
  stopping_.store(false, std::memory_order_release);
  running_.store(true, std::memory_order_release);
  workers_.reserve(opts_.num_workers);
  for (size_t i = 0; i < opts_.num_workers; ++i) {
    workers_.emplace_back([this]() { worker_loop(); });
  }
}

void ComputeOffloadPool::stop() {
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (!running_.load(std::memory_order_acquire) && workers_.empty()) return;
    stopping_.store(true, std::memory_order_release);
    running_.store(false, std::memory_order_release);
    // Cancel any remaining queued tasks so waiters never hang.
    for (int p = 0; p < 3; ++p) {
      while (!queues_[p].empty()) {
        auto t = std::move(queues_[p].front());
        queues_[p].pop_front();
        if (queued_total_ > 0) --queued_total_;
        if (t) {
          std::lock_guard<std::mutex> tlk(t->mu);
          t->rc = -ECANCELED;
          t->done.store(true, std::memory_order_release);
          t->cv.notify_all();
        }
      }
    }
  }
  cv_.notify_all();
  for (auto &w : workers_) {
    if (w.joinable()) w.join();
  }
  workers_.clear();
}

bool ComputeOffloadPool::pop_task_locked(std::shared_ptr<TaskState> *out) {
  for (int p = 0; p < 3; ++p) {
    if (!queues_[p].empty()) {
      *out = std::move(queues_[p].front());
      queues_[p].pop_front();
      if (queued_total_ > 0) --queued_total_;
      return true;
    }
  }
  return false;
}

void ComputeOffloadPool::worker_loop() {
  while (true) {
    std::shared_ptr<TaskState> task;
    {
      std::unique_lock<std::mutex> lk(mu_);
      cv_.wait(lk, [this]() {
        return stopping_.load(std::memory_order_acquire) || queued_total_ > 0;
      });
      if (!pop_task_locked(&task)) {
        if (stopping_.load(std::memory_order_acquire)) break;
        continue;
      }
    }
    if (!task) continue;

    const uint64_t start_us = steady_clock_now_us();
    if (start_us >= task->enqueue_us) {
      total_queue_wait_us_.fetch_add(start_us - task->enqueue_us,
                                     std::memory_order_relaxed);
    }

    int rc = 0;
    if (task->deadline_us > 0 && start_us >= task->deadline_us) {
      expired_before_run_.fetch_add(1, std::memory_order_relaxed);
      rc = -ETIMEDOUT;
    } else if (task->work) {
      task->work();
      const uint64_t end_us = steady_clock_now_us();
      if (end_us >= start_us) {
        total_exec_us_.fetch_add(end_us - start_us, std::memory_order_relaxed);
      }
    }

    {
      std::lock_guard<std::mutex> tlk(task->mu);
      task->rc = rc;
      task->done.store(true, std::memory_order_release);
      task->cv.notify_all();
    }
  }
}

int ComputeOffloadPool::submit_and_wait(Priority prio, uint64_t deadline_us,
                                        std::function<void()> work,
                                        std::function<bool()> revalidate_fn) {
  if (!work) return 0;
  const uint64_t now_us = steady_clock_now_us();
  if (deadline_us > 0 && now_us >= deadline_us) {
    expired_before_run_.fetch_add(1, std::memory_order_relaxed);
    return -ETIMEDOUT;
  }

  auto task = std::make_shared<TaskState>();
  task->work = std::move(work);
  task->enqueue_us = now_us;
  task->deadline_us = deadline_us;

  {
    std::lock_guard<std::mutex> lk(mu_);
    if (!running_.load(std::memory_order_acquire) ||
        stopping_.load(std::memory_order_acquire)) {
      return -ECANCELED;
    }
    if (queued_total_ >= opts_.max_queue_depth) {
      rejected_full_.fetch_add(1, std::memory_order_relaxed);
      return -EAGAIN;
    }
    const size_t qidx = std::min<size_t>(static_cast<size_t>(prio), 2u);
    queues_[qidx].push_back(task);
    ++queued_total_;
  }
  offloaded_total_.fetch_add(1, std::memory_order_relaxed);
  cv_.notify_one();

  // Wait for completion:
  //   - Inside Photon coroutine: yield cooperatively (never block host vCPU!)
  //   - On regular OS thread: condition_variable zero-spin wait.
  if (photon::CURRENT != nullptr) {
    uint32_t spins = 0;
    uint64_t sleep_us = 25;
    while (!task->done.load(std::memory_order_acquire)) {
      if (spins < 4) {
        ++spins;
        photon::thread_yield();
      } else {
        photon::thread_usleep(sleep_us);
        if (sleep_us < 500) sleep_us = std::min<uint64_t>(sleep_us * 2, 500);
      }
    }
  } else {
    std::unique_lock<std::mutex> tlk(task->mu);
    task->cv.wait(tlk, [&]() {
      return task->done.load(std::memory_order_acquire);
    });
  }

  if (task->rc != 0) return task->rc;
  // Post-yield invariant: caller validates generation / handle / cancellation
  // state before committing side effects.
  if (revalidate_fn && !revalidate_fn()) {
    revalidation_cancelled_.fetch_add(1, std::memory_order_relaxed);
    return -ECANCELED;
  }
  return 0;
}

int ComputeOffloadPool::run_or_offload(size_t payload_bytes, Priority prio,
                                       uint64_t deadline_us,
                                       std::function<void()> work,
                                       std::function<bool()> revalidate_fn,
                                       bool fallback_inline_on_full) {
  if (!work) return 0;
  if (deadline_us > 0 && steady_clock_now_us() >= deadline_us) {
    expired_before_run_.fetch_add(1, std::memory_order_relaxed);
    return -ETIMEDOUT;
  }
  if (!running_.load(std::memory_order_acquire) ||
      payload_bytes < opts_.min_offload_bytes) {
    inline_total_.fetch_add(1, std::memory_order_relaxed);
    const uint64_t t0 = steady_clock_now_us();
    work();
    const uint64_t t1 = steady_clock_now_us();
    if (t1 >= t0) {
      total_exec_us_.fetch_add(t1 - t0, std::memory_order_relaxed);
    }
    if (revalidate_fn && !revalidate_fn()) {
      revalidation_cancelled_.fetch_add(1, std::memory_order_relaxed);
      return -ECANCELED;
    }
    return 0;
  }

  int rc = submit_and_wait(prio, deadline_us, work, revalidate_fn);
  if (rc == -EAGAIN && fallback_inline_on_full) {
    inline_total_.fetch_add(1, std::memory_order_relaxed);
    work();
    if (revalidate_fn && !revalidate_fn()) {
      revalidation_cancelled_.fetch_add(1, std::memory_order_relaxed);
      return -ECANCELED;
    }
    return 0;
  }
  return rc;
}

ComputeOffloadPool::Stats ComputeOffloadPool::stats() const {
  Stats s;
  {
    std::lock_guard<std::mutex> lk(mu_);
    s.workers = workers_.size();
    s.queue_depth = queued_total_;
    s.max_queue_depth = opts_.max_queue_depth;
  }
  s.offloaded_total = offloaded_total_.load(std::memory_order_relaxed);
  s.inline_total = inline_total_.load(std::memory_order_relaxed);
  s.rejected_full = rejected_full_.load(std::memory_order_relaxed);
  s.expired_before_run = expired_before_run_.load(std::memory_order_relaxed);
  s.revalidation_cancelled =
      revalidation_cancelled_.load(std::memory_order_relaxed);
  s.total_queue_wait_us = total_queue_wait_us_.load(std::memory_order_relaxed);
  s.total_exec_us = total_exec_us_.load(std::memory_order_relaxed);
  return s;
}

std::string ComputeOffloadPool::stats_json() const {
  auto s = stats();
  std::ostringstream os;
  os << "{"
     << "\"running\":" << (running() ? "true" : "false") << ","
     << "\"workers\":" << s.workers << ","
     << "\"queue_depth\":" << s.queue_depth << ","
     << "\"max_queue_depth\":" << s.max_queue_depth << ","
     << "\"min_offload_bytes\":" << opts_.min_offload_bytes << ","
     << "\"offloaded_total\":" << s.offloaded_total << ","
     << "\"inline_total\":" << s.inline_total << ","
     << "\"rejected_full\":" << s.rejected_full << ","
     << "\"expired_before_run\":" << s.expired_before_run << ","
     << "\"revalidation_cancelled\":" << s.revalidation_cancelled << ","
     << "\"total_queue_wait_us\":" << s.total_queue_wait_us << ","
     << "\"total_exec_us\":" << s.total_exec_us << "}";
  return os.str();
}

}  // namespace OssFileSystem

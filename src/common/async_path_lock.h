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
#include <photon/thread/thread.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>

namespace OssFileSystem {

// P18 (P1-7): FUSE_INTERRUPT cooperative cancellation registry + cancel-safe
// AsyncPathLock (shared atomic WaitState prevents lost wakeups and double
// lock grants when FUSE_INTERRUPT races with unlock()).
class FuseInterruptToken {
 public:
  void cancel() { cancelled_.store(true, std::memory_order_release); }
  bool is_cancelled() const {
    return cancelled_.load(std::memory_order_acquire);
  }

 private:
  std::atomic<bool> cancelled_{false};
};

using FuseInterruptTokenPtr = std::shared_ptr<FuseInterruptToken>;

class FuseInterruptRegistry {
 public:
  static FuseInterruptRegistry &global() {
    static FuseInterruptRegistry inst;
    return inst;
  }

  FuseInterruptTokenPtr register_req(uint64_t unique) {
    auto tok = std::make_shared<FuseInterruptToken>();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = pre_interrupted_.find(unique);
    if (it != pre_interrupted_.end()) {
      tok->cancel();
      pre_interrupted_.erase(it);
    }
    active_[unique] = tok;
    return tok;
  }

  void unregister_req(uint64_t unique) {
    std::lock_guard<std::mutex> lk(mu_);
    active_.erase(unique);
    pre_interrupted_.erase(unique);
  }

  bool interrupt(uint64_t unique) {
    FuseInterruptTokenPtr tok;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = active_.find(unique);
      if (it != active_.end()) {
        tok = it->second;
      } else {
        // Bound pre-interrupted cache to prevent unbounded growth.
        if (pre_interrupted_.size() >= 4096) pre_interrupted_.clear();
        pre_interrupted_[unique] = true;
      }
    }
    interrupts_received_.fetch_add(1, std::memory_order_relaxed);
    if (tok) {
      tok->cancel();
      return true;
    }
    return false;
  }

  uint64_t interrupts_received() const {
    return interrupts_received_.load(std::memory_order_relaxed);
  }

  // P26 (P0-4): Fiber-isolated current interrupt token so multiplexed Photon
  // coroutines on the same VirtioFS worker thread never clobber each other's
  // FUSE_INTERRUPT cancel tokens.
  static FuseInterruptTokenPtr &tls_current_token() {
    thread_local FuseInterruptTokenPtr tok;
    return tok;
  }

  struct FiberTokenShard {
    std::mutex mu;
    std::unordered_map<void *, FuseInterruptTokenPtr> map;
  };

  static FiberTokenShard &fiber_token_shard(void *fiber) {
    static std::array<FiberTokenShard, 16> shards;
    const uintptr_t h = reinterpret_cast<uintptr_t>(fiber);
    return shards[(h >> 6) & 15];
  }

  static FuseInterruptTokenPtr swap_current_token(void *fiber,
                                                  FuseInterruptTokenPtr next) {
    if (fiber == nullptr) {
      FuseInterruptTokenPtr old = std::move(tls_current_token());
      tls_current_token() = std::move(next);
      return old;
    }
    auto &sh = fiber_token_shard(fiber);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto it = sh.map.find(fiber);
    FuseInterruptTokenPtr old =
        (it != sh.map.end()) ? std::move(it->second) : FuseInterruptTokenPtr{};
    if (next) {
      sh.map[fiber] = std::move(next);
    } else if (it != sh.map.end()) {
      sh.map.erase(it);
    }
    return old;
  }

  static FuseInterruptTokenPtr current_token() {
    void *fiber = static_cast<void *>(photon::CURRENT);
    if (fiber == nullptr) return tls_current_token();
    auto &sh = fiber_token_shard(fiber);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto it = sh.map.find(fiber);
    return (it != sh.map.end()) ? it->second : FuseInterruptTokenPtr{};
  }

  class ScopedCurrentToken {
   public:
    explicit ScopedCurrentToken(FuseInterruptTokenPtr tok)
        : fiber_(static_cast<void *>(photon::CURRENT)),
          prev_(swap_current_token(fiber_, std::move(tok))) {}
    ~ScopedCurrentToken() { (void)swap_current_token(fiber_, std::move(prev_)); }
    ScopedCurrentToken(const ScopedCurrentToken &) = delete;
    ScopedCurrentToken &operator=(const ScopedCurrentToken &) = delete;

   private:
    void *fiber_ = nullptr;
    FuseInterruptTokenPtr prev_;
  };

 private:
  std::mutex mu_;
  std::unordered_map<uint64_t, FuseInterruptTokenPtr> active_;
  std::unordered_map<uint64_t, bool> pre_interrupted_;
  std::atomic<uint64_t> interrupts_received_{0};
};

// Cooperative cancel-safe async reader-writer lock using a per-waiter atomic
// state machine (kPending -> kGranted vs kCancelled) so concurrent unlock()
// and FUSE_INTERRUPT cancellation never deadlock or double-grant.
class CancellableAsyncLock {
 public:
  enum class Mode : uint8_t { kShared = 0, kExclusive = 1 };

  // Returns 0 if acquired, -EINTR if cancelled while waiting, -ETIMEDOUT if
  // timeout_ms > 0 elapsed before acquisition.
  int lock(Mode mode, const FuseInterruptTokenPtr &cancel = nullptr,
           uint64_t timeout_ms = 0) {
    if (cancel && cancel->is_cancelled()) return -EINTR;
    auto waiter = std::make_shared<Waiter>(mode);
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (can_grant_immediately_locked(mode)) {
        apply_grant_locked(mode);
        return 0;
      }
      queue_.push_back(waiter);
    }

    const bool has_deadline = (timeout_ms > 0);
    const auto deadline =
        has_deadline ? (std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(timeout_ms))
                     : std::chrono::steady_clock::time_point{};

    uint64_t photon_backoff_us = 250;
    std::unique_lock<std::mutex> wlk(waiter->mu);
    while (true) {
      uint8_t st = waiter->state.load(std::memory_order_acquire);
      if (st == kGranted) return 0;
      if (cancel && cancel->is_cancelled()) {
        uint8_t expected = kPending;
        if (waiter->state.compare_exchange_strong(expected, kCancelled,
                                                  std::memory_order_acq_rel)) {
          wlk.unlock();
          remove_waiter(waiter);
          cancelled_waits_.fetch_add(1, std::memory_order_relaxed);
          return -EINTR;
        }
        // Lost race to unlock(): grant won, so release immediately and hand
        // ownership to the next waiter before returning -EINTR.
        wlk.unlock();
        unlock(mode);
        cancelled_waits_.fetch_add(1, std::memory_order_relaxed);
        return -EINTR;
      }
      if (has_deadline && std::chrono::steady_clock::now() >= deadline) {
        uint8_t expected = kPending;
        if (waiter->state.compare_exchange_strong(expected, kCancelled,
                                                  std::memory_order_acq_rel)) {
          wlk.unlock();
          remove_waiter(waiter);
          return -ETIMEDOUT;
        }
        wlk.unlock();
        unlock(mode);
        return -ETIMEDOUT;
      }
      if (photon::CURRENT != nullptr) {
        uint64_t sleep_us = photon_backoff_us;
        if (has_deadline) {
          auto now = std::chrono::steady_clock::now();
          if (now < deadline) {
            uint64_t rem_us = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(deadline -
                                                                      now)
                    .count());
            if (rem_us < sleep_us) sleep_us = std::max<uint64_t>(1, rem_us);
          }
        }
        photon_backoff_us =
            std::min<uint64_t>(photon_backoff_us * 2ULL, 4000ULL);
        wlk.unlock();
        photon::thread_usleep(sleep_us);
        wlk.lock();
      } else {
        auto poll_until = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(5);
        if (has_deadline && deadline < poll_until) poll_until = deadline;
        waiter->cv.wait_until(wlk, poll_until);
      }
    }
  }

  void unlock(Mode mode) {
    std::deque<std::shared_ptr<Waiter>> to_wake;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (mode == Mode::kExclusive) {
        writer_active_ = false;
      } else if (active_readers_ > 0) {
        active_readers_--;
      }
      drain_waiters_locked(&to_wake);
    }
    for (auto &w : to_wake) {
      std::lock_guard<std::mutex> wlk(w->mu);
      w->cv.notify_one();
    }
  }

  uint64_t cancelled_waits() const {
    return cancelled_waits_.load(std::memory_order_relaxed);
  }

 private:
  static constexpr uint8_t kPending = 0;
  static constexpr uint8_t kGranted = 1;
  static constexpr uint8_t kCancelled = 2;

  struct Waiter {
    explicit Waiter(Mode m) : mode(m) {}
    Mode mode;
    std::atomic<uint8_t> state{kPending};
    std::mutex mu;
    std::condition_variable cv;
  };

  bool can_grant_immediately_locked(Mode mode) const {
    if (!queue_.empty()) return false;
    if (mode == Mode::kExclusive) {
      return !writer_active_ && active_readers_ == 0;
    }
    return !writer_active_;
  }

  void apply_grant_locked(Mode mode) {
    if (mode == Mode::kExclusive) {
      writer_active_ = true;
    } else {
      active_readers_++;
    }
  }

  void drain_waiters_locked(std::deque<std::shared_ptr<Waiter>> *to_wake) {
    while (!queue_.empty()) {
      auto &front = queue_.front();
      if (front->state.load(std::memory_order_acquire) == kCancelled) {
        queue_.pop_front();
        continue;
      }
      if (front->mode == Mode::kExclusive) {
        if (writer_active_ || active_readers_ > 0) break;
        uint8_t expected = kPending;
        if (front->state.compare_exchange_strong(expected, kGranted,
                                                 std::memory_order_acq_rel)) {
          writer_active_ = true;
          to_wake->push_back(front);
          queue_.pop_front();
          break;
        }
        queue_.pop_front();
      } else {
        if (writer_active_) break;
        uint8_t expected = kPending;
        if (front->state.compare_exchange_strong(expected, kGranted,
                                                 std::memory_order_acq_rel)) {
          active_readers_++;
          to_wake->push_back(front);
        }
        queue_.pop_front();
      }
    }
  }

  void remove_waiter(const std::shared_ptr<Waiter> &target) {
    std::deque<std::shared_ptr<Waiter>> to_wake;
    {
      std::lock_guard<std::mutex> lk(mu_);
      for (auto it = queue_.begin(); it != queue_.end(); ++it) {
        if (*it == target) {
          queue_.erase(it);
          break;
        }
      }
      drain_waiters_locked(&to_wake);
    }
    for (auto &w : to_wake) {
      std::lock_guard<std::mutex> wlk(w->mu);
      w->cv.notify_one();
    }
  }

  std::mutex mu_;
  bool writer_active_ = false;
  uint32_t active_readers_ = 0;
  std::deque<std::shared_ptr<Waiter>> queue_;
  std::atomic<uint64_t> cancelled_waits_{0};
};

// Per-path cancel-safe AsyncPathLock table with canonical lexicographical
// ordering for dual-path operations (rename/link) preventing AB-BA deadlocks.
class AsyncPathLockTable {
 public:
  class Guard {
   public:
    Guard() = default;
    Guard(std::shared_ptr<CancellableAsyncLock> l1,
          CancellableAsyncLock::Mode m1,
          std::shared_ptr<CancellableAsyncLock> l2 = nullptr,
          CancellableAsyncLock::Mode m2 = CancellableAsyncLock::Mode::kShared)
        : l1_(std::move(l1)), m1_(m1), l2_(std::move(l2)), m2_(m2) {}
    ~Guard() { release(); }
    Guard(const Guard &) = delete;
    Guard &operator=(const Guard &) = delete;
    Guard(Guard &&o) noexcept
        : l1_(std::move(o.l1_)),
          m1_(o.m1_),
          l2_(std::move(o.l2_)),
          m2_(o.m2_) {}
    Guard &operator=(Guard &&o) noexcept {
      if (this != &o) {
        release();
        l1_ = std::move(o.l1_);
        m1_ = o.m1_;
        l2_ = std::move(o.l2_);
        m2_ = o.m2_;
      }
      return *this;
    }
    void release() {
      if (l2_) {
        l2_->unlock(m2_);
        l2_.reset();
      }
      if (l1_) {
        l1_->unlock(m1_);
        l1_.reset();
      }
    }
    bool locked() const { return l1_ != nullptr; }

   private:
    std::shared_ptr<CancellableAsyncLock> l1_;
    CancellableAsyncLock::Mode m1_ = CancellableAsyncLock::Mode::kShared;
    std::shared_ptr<CancellableAsyncLock> l2_;
    CancellableAsyncLock::Mode m2_ = CancellableAsyncLock::Mode::kShared;
  };

  int lock_path(const std::string &path, CancellableAsyncLock::Mode mode,
                Guard *guard_out,
                const FuseInterruptTokenPtr &cancel = nullptr,
                uint64_t timeout_ms = 0) {
    if (!guard_out) return -EINVAL;
    auto lk = get_or_create(path);
    int r = lk->lock(mode, cancel, timeout_ms);
    if (r != 0) return r;
    *guard_out = Guard(std::move(lk), mode);
    return 0;
  }

  int lock_pair(const std::string &p1, CancellableAsyncLock::Mode m1,
                const std::string &p2, CancellableAsyncLock::Mode m2,
                Guard *guard_out,
                const FuseInterruptTokenPtr &cancel = nullptr,
                uint64_t timeout_ms = 0) {
    if (!guard_out) return -EINVAL;
    if (p1 == p2) {
      auto eff_m = (m1 == CancellableAsyncLock::Mode::kExclusive ||
                    m2 == CancellableAsyncLock::Mode::kExclusive)
                       ? CancellableAsyncLock::Mode::kExclusive
                       : CancellableAsyncLock::Mode::kShared;
      return lock_path(p1, eff_m, guard_out, cancel, timeout_ms);
    }
    const bool flip = (p2 < p1);
    const std::string &first_p = flip ? p2 : p1;
    const std::string &second_p = flip ? p1 : p2;
    auto first_m = flip ? m2 : m1;
    auto second_m = flip ? m1 : m2;
    auto l1 = get_or_create(first_p);
    auto l2 = get_or_create(second_p);
    int r = l1->lock(first_m, cancel, timeout_ms);
    if (r != 0) return r;
    r = l2->lock(second_m, cancel, timeout_ms);
    if (r != 0) {
      l1->unlock(first_m);
      return r;
    }
    if (guard_out) {
      *guard_out = Guard(std::move(l1), first_m, std::move(l2), second_m);
    }
    return 0;
  }

  static FuseInterruptRegistry &global_interrupt_registry() {
    return FuseInterruptRegistry::global();
  }

  size_t prune_expired() {
    std::lock_guard<std::mutex> lk(state_->mu);
    return prune_expired_locked();
  }

  size_t tracked_entries() const {
    std::lock_guard<std::mutex> lk(state_->mu);
    return state_->locks.size();
  }

 private:
  struct TableState {
    mutable std::mutex mu;
    std::unordered_map<std::string, std::weak_ptr<CancellableAsyncLock>> locks;
  };

  size_t prune_expired_locked() {
    size_t removed = 0;
    for (auto it = state_->locks.begin(); it != state_->locks.end();) {
      if (it->second.expired()) {
        it = state_->locks.erase(it);
        ++removed;
      } else {
        ++it;
      }
    }
    return removed;
  }

  // P36-3: O(1) weak_ptr custom deleter removes the map entry immediately when
  // the last shared_ptr holder drops, eliminating periodic O(N) full-table sweeps.
  std::shared_ptr<CancellableAsyncLock> get_or_create(const std::string &path) {
    std::lock_guard<std::mutex> lk(state_->mu);
    auto &wp = state_->locks[path];
    auto sp = wp.lock();
    if (!sp) {
      std::weak_ptr<TableState> weak_state = state_;
      std::string key_copy = path;
      sp = std::shared_ptr<CancellableAsyncLock>(
          new CancellableAsyncLock(),
          [weak_state = std::move(weak_state),
           key_copy = std::move(key_copy)](CancellableAsyncLock *ptr) {
            delete ptr;
            if (auto st = weak_state.lock()) {
              std::lock_guard<std::mutex> dlk(st->mu);
              auto it = st->locks.find(key_copy);
              if (it != st->locks.end() && it->second.expired()) {
                st->locks.erase(it);
              }
            }
          });
      wp = sp;
    }
    return sp;
  }

  std::shared_ptr<TableState> state_ = std::make_shared<TableState>();
};

}  // namespace OssFileSystem

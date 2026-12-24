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

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {

// Zero-allocation lock-free intrusive multi-producer single-consumer FIFO queue
// (inspired by ByteFuse IntrusiveMpscQueue).
//
// Requirements on T:
//   - Must expose a public `T *mpsc_next = nullptr;` pointer field (or inherit
//     from IntrusiveMpscNode<T>).
//
// Algorithm:
//   - Producers atomically push onto a LIFO stack (`head_`) via a single CAS.
//   - The single consumer swaps `head_` with `nullptr` (O(1) batch steal) and
//     reverses the stolen chain in-place to restore strict FIFO order with zero
//     heap allocations and no ABA hazard.
template <typename T>
class IntrusiveMpscQueue {
 public:
  IntrusiveMpscQueue() = default;
  IntrusiveMpscQueue(const IntrusiveMpscQueue &) = delete;
  IntrusiveMpscQueue &operator=(const IntrusiveMpscQueue &) = delete;

  // Lock-free O(1) multi-producer push. Returns true if the queue transitioned
  // from empty to non-empty (caller may wake consumer).
  bool push(T *node) {
    if (!node) return false;
    T *prev = head_.load(std::memory_order_relaxed);
    do {
      node->mpsc_next = prev;
    } while (!head_.compare_exchange_weak(
        prev, node, std::memory_order_release, std::memory_order_relaxed));
    return prev == nullptr;
  }

  // Single-consumer O(1) batch steal returning the head of a FIFO linked list
  // terminated by nullptr (or nullptr if empty).
  T *steal_all_fifo() {
    T *lifo = head_.exchange(nullptr, std::memory_order_acquire);
    if (!lifo) return nullptr;
    T *fifo = nullptr;
    while (lifo) {
      T *next = lifo->mpsc_next;
      lifo->mpsc_next = fifo;
      fifo = lifo;
      lifo = next;
    }
    return fifo;
  }

  // Single-consumer helper: pops one element in FIFO order using an internal
  // consumer-local buffer list.
  T *pop() {
    if (!consumer_head_) {
      consumer_head_ = steal_all_fifo();
    }
    if (!consumer_head_) return nullptr;
    T *n = consumer_head_;
    consumer_head_ = n->mpsc_next;
    n->mpsc_next = nullptr;
    return n;
  }

  bool empty_approx() const {
    return consumer_head_ == nullptr &&
           head_.load(std::memory_order_acquire) == nullptr;
  }

  bool empty() const {
    return empty_approx();
  }

 private:
  alignas(64) std::atomic<T *> head_{nullptr};
  alignas(64) T *consumer_head_{nullptr};
};

// P39-5 (ByteFuse PairedMpscSignal with CancelSleep):
// Binary edge-triggered wakeup primitive for single-consumer MPSC queues that
// prevents unbounded semaphore counter accumulation across bursts.
//   - Consumer calls `prepare_sleep()` before re-checking `queue.empty()`.
//   - If work arrived during re-check, consumer calls `cancel_sleep()` (which
//     clears the sleeping flag atomically without accumulating wakeups).
//   - Producers call `signal()` after pushing; wakes the consumer ONLY when it
//     actually committed to sleeping (state transition kSleeping -> kNotified).
class PairedMpscSignal {
 public:
  enum State : uint8_t {
    kAwake = 0,
    kSleeping = 1,
    kNotified = 2,
  };

  void prepare_sleep() {
    state_.store(kSleeping, std::memory_order_seq_cst);
  }

  // Aborts an impending sleep (e.g. queue became non-empty on re-check).
  // Returns true if a producer already transitioned state to kNotified.
  // P45-6: Strict 1:1 wakeup pairing — when a producer won kSleeping ->
  // kNotified, wait until its paired notification + wake_gen_++ + notify_one()
  // finishes under mu_ so destroying PairedMpscSignal or an associated
  // wake_fd immediately after cancel_sleep() can never UAF.
  bool cancel_sleep() {
    uint8_t prev = state_.exchange(kAwake, std::memory_order_seq_cst);
    if (prev != kNotified) return false;
    const uint64_t expected = consumed_wake_gen_ + 1;
    {
      std::unique_lock<std::mutex> lk(mu_);
      cv_.wait(lk, [&]() { return wake_gen_ >= expected; });
      consumed_wake_gen_ = wake_gen_;
    }
    return true;
  }

  // Producer wakeup with an optional side-effect callback (e.g. writing an
  // eventfd) executed strictly BEFORE publishing wake_gen_++ under mu_ so
  // cancel_sleep() synchronizes-after both the callback and cv_.notify_one().
  template <typename NotifyFn>
  bool signal_if_sleeping_with(NotifyFn &&on_notify) {
    uint8_t expected = kSleeping;
    if (state_.compare_exchange_strong(expected, kNotified,
                                       std::memory_order_seq_cst)) {
      on_notify();
      {
        std::lock_guard<std::mutex> lk(mu_);
        wakeups_.fetch_add(1, std::memory_order_relaxed);
        wake_gen_++;
        cv_.notify_one();
      }
      return true;
    }
    return false;
  }

  // Producer wakeup: only acquires mutex & notifies CV when consumer is sleeping.
  // Returns true iff this call transitioned state from kSleeping -> kNotified.
  bool signal_if_sleeping() {
    return signal_if_sleeping_with([]() {});
  }

  void signal() { (void)signal_if_sleeping(); }

  // Sleeps until signaled or `timeout_us` elapses (0 = wait indefinitely).
  void wait_if_sleeping(uint64_t timeout_us = 0) {
    std::unique_lock<std::mutex> lk(mu_);
    const uint64_t target = consumed_wake_gen_ + 1;
    auto pred = [&]() {
      return wake_gen_ >= target ||
             state_.load(std::memory_order_seq_cst) == kAwake;
    };
    if (timeout_us > 0) {
      cv_.wait_for(lk, std::chrono::microseconds(timeout_us), pred);
    } else {
      cv_.wait(lk, pred);
    }
    uint8_t prev = state_.exchange(kAwake, std::memory_order_seq_cst);
    if (prev == kNotified && wake_gen_ < target) {
      cv_.wait(lk, [&]() { return wake_gen_ >= target; });
    }
    consumed_wake_gen_ = wake_gen_;
  }

  uint64_t wakeup_count() const {
    return wakeups_.load(std::memory_order_relaxed);
  }

 private:
  alignas(64) std::atomic<uint8_t> state_{kAwake};
  std::mutex mu_;
  std::condition_variable cv_;
  uint64_t wake_gen_ = 0;
  uint64_t consumed_wake_gen_ = 0;
  std::atomic<uint64_t> wakeups_{0};
};

// P39-5 + P41-13 + P48-3 (ByteFuse ShardedRcuTable): Optional process-wide
// lock-free RCU reader registry avoiding `PTHREAD_KEYS_MAX` exhaustion while
// guaranteeing strict per-thread epoch isolation (no hash-slot collision UAF or
// writer starvation) and seq_cst reader announcement before entering the read
// critical section. Zero global memory or hot-path overhead when unused; when
// active, ReadGuard caches the thread's ReaderRecord pointer directly and
// local_record() uses a 1-entry inline fast-path cache to avoid TLS hash-map
// lookups on steady-state read paths.
class ShardedRcuTable {
 private:
  struct alignas(64) ReaderRecord {
    std::atomic<uint64_t> epoch{0};
    uint64_t nesting = 0;
    ReaderRecord *next = nullptr;
  };

 public:
  static constexpr size_t kSlots = 100;

  class ReadGuard {
   public:
    explicit ReadGuard(ShardedRcuTable &tbl) : rec_(tbl.enter_fast()) {}
    ~ReadGuard() { ShardedRcuTable::leave_fast(rec_); }
    ReadGuard(const ReadGuard &) = delete;
    ReadGuard &operator=(const ReadGuard &) = delete;

   private:
    ReaderRecord *rec_;
  };

  static size_t thread_slot() {
    thread_local size_t idx =
        std::hash<std::thread::id>{}(std::this_thread::get_id()) % kSlots;
    return idx;
  }

  ShardedRcuTable() : instance_id_(next_instance_id_.fetch_add(1, std::memory_order_relaxed)) {}
  ~ShardedRcuTable() {
    ReaderRecord *cur = head_.load(std::memory_order_acquire);
    while (cur != nullptr) {
      ReaderRecord *next = cur->next;
      delete cur;
      cur = next;
    }
  }

  ShardedRcuTable(const ShardedRcuTable &) = delete;
  ShardedRcuTable &operator=(const ShardedRcuTable &) = delete;

  void enter(size_t /*slot*/) { (void)enter_fast(); }

  void leave(size_t /*slot*/) { leave_fast(local_record()); }

  // Advances global epoch and waits until every active reader that started
  // before this call has exited its read-side critical section.
  void synchronize() {
    uint64_t target = global_epoch_.fetch_add(2, std::memory_order_seq_cst);
    for (ReaderRecord *cur = head_.load(std::memory_order_acquire);
         cur != nullptr; cur = cur->next) {
      while (true) {
        uint64_t e = cur->epoch.load(std::memory_order_seq_cst);
        if ((e & 1ULL) == 0) break;
        // e == 1ULL means the reader just announced itself and hasn't stamped
        // global_epoch_ yet: wait until it finishes stamping or exits.
        if (e != 1ULL && (e & ~1ULL) > target) break;
        std::this_thread::yield();
      }
    }
    sync_count_.fetch_add(1, std::memory_order_relaxed);
  }

  uint64_t sync_count() const {
    return sync_count_.load(std::memory_order_relaxed);
  }

 private:
  ReaderRecord *enter_fast() {
    ReaderRecord *rec = local_record();
    if (rec->nesting++ == 0) {
      // Publish active marker with seq_cst BEFORE loading global_epoch_, then
      // stamp the observed epoch (and re-fence) so synchronize() cannot miss
      // this reader even under preemptions between load and store.
      rec->epoch.store(1ULL, std::memory_order_seq_cst);
      uint64_t g = global_epoch_.load(std::memory_order_seq_cst);
      rec->epoch.store(g | 1ULL, std::memory_order_seq_cst);
    }
    return rec;
  }

  static void leave_fast(ReaderRecord *rec) {
    if (rec->nesting > 0 && --rec->nesting == 0) {
      rec->epoch.store(0ULL, std::memory_order_release);
    }
  }

  ReaderRecord *local_record() {
    struct ThreadCache {
      uint64_t last_id = 0;
      ReaderRecord *last_rec = nullptr;
      std::unordered_map<uint64_t, ReaderRecord *> recs;
    };
    thread_local ThreadCache cache;
    if (cache.last_id == instance_id_) return cache.last_rec;
    auto it = cache.recs.find(instance_id_);
    if (it != cache.recs.end()) {
      cache.last_id = instance_id_;
      cache.last_rec = it->second;
      return it->second;
    }
    auto *rec = new ReaderRecord();
    ReaderRecord *old_head = head_.load(std::memory_order_relaxed);
    do {
      rec->next = old_head;
    } while (!head_.compare_exchange_weak(old_head, rec,
                                          std::memory_order_release,
                                          std::memory_order_relaxed));
    cache.recs.emplace(instance_id_, rec);
    cache.last_id = instance_id_;
    cache.last_rec = rec;
    return rec;
  }

  static inline std::atomic<uint64_t> next_instance_id_{1};
  const uint64_t instance_id_;
  alignas(64) std::atomic<uint64_t> global_epoch_{2};
  std::atomic<ReaderRecord *> head_{nullptr};
  std::atomic<uint64_t> sync_count_{0};
};

}  // namespace OssFileSystem

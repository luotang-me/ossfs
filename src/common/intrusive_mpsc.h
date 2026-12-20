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
#include <cstddef>
#include <cstdint>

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

}  // namespace OssFileSystem

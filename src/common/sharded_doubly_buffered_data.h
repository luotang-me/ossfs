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

#include <pthread.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {

// P55 (P3-11) + P58 (N-P1-08): Lock-free fast-path ShardedDoublyBufferedData
// sharing ONE process-wide `pthread_key_t` across unlimited instances (never
// exhausting PTHREAD_KEYS_MAX=1024), caching per-(thread, instance) slot
// pointers without grabbing global readers_mu_ on every read(), and cleaning
// up dead instance slots on destruction without leaking per-thread entries.
class SharedPthreadTlsRegistry {
 public:
  struct ThreadSlots {
    std::mutex mu;
    std::unordered_map<uint64_t, std::shared_ptr<std::mutex>> locks;
  };

  static SharedPthreadTlsRegistry &instance() {
    // P76 (G71-P1-28): Immortal heap-allocated singleton (never destroyed during
    // static teardown) so detached worker threads exiting after `main()` returns
    // can safely invoke `destroy_thread_slots()` without use-after-free!
    static SharedPthreadTlsRegistry *reg = new SharedPthreadTlsRegistry();
    return *reg;
  }

  static uint64_t allocate_instance_id() {
    static std::atomic<uint64_t> seq{1};
    return seq.fetch_add(1, std::memory_order_relaxed);
  }

  pthread_key_t key() const { return key_; }

  std::shared_ptr<std::mutex> get_thread_lock(uint64_t instance_id,
                                              bool *created_out = nullptr) {
    if (created_out) *created_out = false;
    // P70 (G63-P2-01): True zero-lock TLS inline pointer cache (16 slots) so
    // hot-path read() skips pthread_getspecific + slots->mu + unordered_map!
    struct FastEntry {
      uint64_t id = 0;
      uint64_t gen = 0;
      std::shared_ptr<std::mutex> lk;
    };
    struct FastCache {
      std::array<FastEntry, 16> entries{};
      size_t cursor = 0;
    };
    thread_local FastCache fast;
    const uint64_t cur_gen = erase_gen_.load(std::memory_order_acquire);
    for (auto &fe : fast.entries) {
      if (fe.id == instance_id && fe.gen == cur_gen && fe.lk) {
        return fe.lk;
      }
    }
    auto *slots = static_cast<ThreadSlots *>(::pthread_getspecific(key_));
    if (!slots) {
      slots = new ThreadSlots();
      ::pthread_setspecific(key_, slots);
      std::lock_guard<std::mutex> rlk(all_threads_mu_);
      all_threads_.push_back(slots);
    }
    std::shared_ptr<std::mutex> res;
    {
      std::lock_guard<std::mutex> slk(slots->mu);
      auto it = slots->locks.find(instance_id);
      if (it != slots->locks.end() && it->second) {
        res = it->second;
      } else {
        res = std::make_shared<std::mutex>();
        slots->locks[instance_id] = res;
        if (created_out) *created_out = true;
      }
    }
    auto &slot = fast.entries[fast.cursor++ & 15u];
    slot.id = instance_id;
    slot.gen = cur_gen;
    slot.lk = res;
    return res;
  }

  void erase_instance(uint64_t instance_id) {
    erase_gen_.fetch_add(1, std::memory_order_acq_rel);
    std::lock_guard<std::mutex> rlk(all_threads_mu_);
    for (ThreadSlots *slots : all_threads_) {
      if (!slots) continue;
      std::lock_guard<std::mutex> slk(slots->mu);
      slots->locks.erase(instance_id);
    }
  }

 private:
  SharedPthreadTlsRegistry() {
    ::pthread_key_create(&key_, &destroy_thread_slots);
  }
  static void destroy_thread_slots(void *ptr) {
    auto *slots = static_cast<ThreadSlots *>(ptr);
    if (!slots) return;
    {
      auto &reg = instance();
      std::lock_guard<std::mutex> rlk(reg.all_threads_mu_);
      for (auto it = reg.all_threads_.begin(); it != reg.all_threads_.end();
           ++it) {
        if (*it == slots) {
          reg.all_threads_.erase(it);
          break;
        }
      }
    }
    delete slots;
  }

  pthread_key_t key_{};
  std::atomic<uint64_t> erase_gen_{1};
  std::mutex all_threads_mu_;
  std::vector<ThreadSlots *> all_threads_;
};

template <typename T>
class ShardedDoublyBufferedData {
 public:
  ShardedDoublyBufferedData()
      : instance_id_(SharedPthreadTlsRegistry::allocate_instance_id()) {}
  explicit ShardedDoublyBufferedData(T initial)
      : instance_id_(SharedPthreadTlsRegistry::allocate_instance_id()),
        buffers_{initial, std::move(initial)} {}
  ~ShardedDoublyBufferedData() {
    SharedPthreadTlsRegistry::instance().erase_instance(instance_id_);
  }

  ShardedDoublyBufferedData(const ShardedDoublyBufferedData &) = delete;
  ShardedDoublyBufferedData &operator=(const ShardedDoublyBufferedData &) = delete;

  class ScopedPtr {
   public:
    ScopedPtr() = default;
    ScopedPtr(const T *p, std::shared_ptr<std::mutex> owner,
              std::unique_lock<std::mutex> lk)
        : ptr_(p), owner_(std::move(owner)), lk_(std::move(lk)) {}
    const T *get() const { return ptr_; }
    const T *operator->() const { return ptr_; }
    const T &operator*() const { return *ptr_; }
    explicit operator bool() const { return ptr_ != nullptr; }

   private:
    const T *ptr_ = nullptr;
    std::shared_ptr<std::mutex> owner_;
    std::unique_lock<std::mutex> lk_;
  };

  ScopedPtr read() {
    bool newly_created = false;
    auto tlk = SharedPthreadTlsRegistry::instance().get_thread_lock(
        instance_id_, &newly_created);
    if (__builtin_expect(newly_created, 0)) {
      std::lock_guard<std::mutex> reg_lk(readers_mu_);
      reader_locks_[tlk.get()] = tlk;
    }
    std::unique_lock<std::mutex> lk(*tlk);
    int idx = active_index_.load(std::memory_order_acquire);
    return ScopedPtr(&buffers_[idx], std::move(tlk), std::move(lk));
  }

  template <typename Fn>
  void modify(Fn &&fn) {
    std::lock_guard<std::mutex> wlk(write_mu_);
    int bg = 1 - active_index_.load(std::memory_order_relaxed);
    fn(buffers_[bg]);
    active_index_.store(bg, std::memory_order_release);
    // Synchronize all active reader threads (grace period) before updating the
    // old foreground buffer so both halves stay identical.
    std::vector<std::shared_ptr<std::mutex>> snap;
    {
      std::lock_guard<std::mutex> reg_lk(readers_mu_);
      for (auto it = reader_locks_.begin(); it != reader_locks_.end();) {
        if (auto sp = it->second.lock()) {
          snap.push_back(std::move(sp));
          ++it;
        } else {
          it = reader_locks_.erase(it);
        }
      }
    }
    for (auto &rlk : snap) {
      std::lock_guard<std::mutex> barrier(*rlk);
    }
    fn(buffers_[1 - bg]);
  }

  pthread_key_t shared_pthread_key() const {
    return SharedPthreadTlsRegistry::instance().key();
  }

 private:
  uint64_t instance_id_ = 0;
  std::array<T, 2> buffers_{};
  std::atomic<int> active_index_{0};
  std::mutex write_mu_;
  std::mutex readers_mu_;
  std::unordered_map<std::mutex *, std::weak_ptr<std::mutex>> reader_locks_;
};

}  // namespace OssFileSystem

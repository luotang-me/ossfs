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

#include <photon/thread/thread.h>

#include <atomic>
#include <cstdint>
#include <mutex>
#include <unordered_map>

namespace OssFileSystem {

namespace detail {

inline std::atomic<uint32_t> &bg_io_scope_count() {
  static std::atomic<uint32_t> count{0};
  return count;
}

inline std::mutex &bg_io_coro_mu() {
  static std::mutex mu;
  return mu;
}

inline std::unordered_map<const void *, uint32_t> &bg_io_coros() {
  static std::unordered_map<const void *, uint32_t> map;
  return map;
}

inline uint32_t &bg_io_thread_depth() {
  thread_local uint32_t depth = 0;
  return depth;
}

}  // namespace detail

// Returns true when the calling Photon coroutine (or OS thread when outside
// Photon) is inside a ScopedBackgroundIo guard. Foreground hot paths incur
// only a single relaxed atomic load when no background scopes are active.
inline bool is_current_background_io() {
  if (detail::bg_io_scope_count().load(std::memory_order_relaxed) == 0) {
    return false;
  }
  const void *cur = static_cast<const void *>(photon::CURRENT);
  if (cur != nullptr) {
    std::lock_guard<std::mutex> lk(detail::bg_io_coro_mu());
    auto it = detail::bg_io_coros().find(cur);
    return it != detail::bg_io_coros().end() && it->second > 0;
  }
  return detail::bg_io_thread_depth() > 0;
}

// Marks the current Photon coroutine (or non-Photon thread) as performing
// background I/O (read-ahead, prefetch, async writeback, warmup, delta poll)
// so downstream HTTP concurrency limiters and TPS pacers yield to foreground
// FUSE operations (open/stat/first-read). Supports nesting cleanly.
class ScopedBackgroundIo {
 public:
  explicit ScopedBackgroundIo(bool enabled = true) : enabled_(enabled) {
    if (!enabled_) return;
    coro_ = static_cast<const void *>(photon::CURRENT);
    if (coro_ != nullptr) {
      std::lock_guard<std::mutex> lk(detail::bg_io_coro_mu());
      detail::bg_io_coros()[coro_]++;
    } else {
      detail::bg_io_thread_depth()++;
    }
    detail::bg_io_scope_count().fetch_add(1, std::memory_order_release);
  }

  ~ScopedBackgroundIo() {
    if (!enabled_) return;
    if (coro_ != nullptr) {
      std::lock_guard<std::mutex> lk(detail::bg_io_coro_mu());
      auto it = detail::bg_io_coros().find(coro_);
      if (it != detail::bg_io_coros().end()) {
        if (--(it->second) == 0) detail::bg_io_coros().erase(it);
      }
    } else {
      auto &d = detail::bg_io_thread_depth();
      if (d > 0) --d;
    }
    detail::bg_io_scope_count().fetch_sub(1, std::memory_order_release);
  }

  ScopedBackgroundIo(const ScopedBackgroundIo &) = delete;
  ScopedBackgroundIo &operator=(const ScopedBackgroundIo &) = delete;

 private:
  bool enabled_ = false;
  const void *coro_ = nullptr;
};

}  // namespace OssFileSystem

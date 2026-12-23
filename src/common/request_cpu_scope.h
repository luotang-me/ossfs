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

#include <time.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <string>

namespace OssFileSystem {

// P19 (P2-4): Per-request thread CPU-time attribution scope (inspired by
// ByteFuse RequestCpuScope). Measures exact thread CPU nanoseconds via
// CLOCK_THREAD_CPUTIME_ID across hot FUSE/metadata/IO request handlers.
enum class CpuOpCategory : uint8_t {
  kMeta = 0,
  kRead = 1,
  kWrite = 2,
  kAdmin = 3,
  kCount = 4,
};

struct CpuAttributionStats {
  uint64_t requests = 0;
  uint64_t total_cpu_ns = 0;
  uint64_t max_cpu_ns = 0;
};

class RequestCpuTracker {
 public:
  static RequestCpuTracker &global() {
    static RequestCpuTracker inst;
    return inst;
  }

  void record(CpuOpCategory cat, uint64_t delta_ns) {
    size_t idx = static_cast<size_t>(cat);
    if (idx >= static_cast<size_t>(CpuOpCategory::kCount)) return;
    auto &b = buckets_[idx];
    b.requests.fetch_add(1, std::memory_order_relaxed);
    b.total_cpu_ns.fetch_add(delta_ns, std::memory_order_relaxed);
    uint64_t cur_max = b.max_cpu_ns.load(std::memory_order_relaxed);
    while (delta_ns > cur_max &&
           !b.max_cpu_ns.compare_exchange_weak(cur_max, delta_ns,
                                               std::memory_order_relaxed)) {
    }
  }

  CpuAttributionStats stats(CpuOpCategory cat) const {
    CpuAttributionStats out;
    size_t idx = static_cast<size_t>(cat);
    if (idx >= static_cast<size_t>(CpuOpCategory::kCount)) return out;
    out.requests = buckets_[idx].requests.load(std::memory_order_relaxed);
    out.total_cpu_ns =
        buckets_[idx].total_cpu_ns.load(std::memory_order_relaxed);
    out.max_cpu_ns = buckets_[idx].max_cpu_ns.load(std::memory_order_relaxed);
    return out;
  }

  void reset() {
    for (auto &b : buckets_) {
      b.requests.store(0, std::memory_order_relaxed);
      b.total_cpu_ns.store(0, std::memory_order_relaxed);
      b.max_cpu_ns.store(0, std::memory_order_relaxed);
    }
  }

  static uint64_t thread_cpu_ns() {
    struct timespec ts {};
#ifdef CLOCK_THREAD_CPUTIME_ID
    if (::clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) == 0) {
      return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
             static_cast<uint64_t>(ts.tv_nsec);
    }
#endif
    return 0;
  }

 private:
  struct alignas(64) Bucket {
    std::atomic<uint64_t> requests{0};
    std::atomic<uint64_t> total_cpu_ns{0};
    std::atomic<uint64_t> max_cpu_ns{0};
  };
  std::array<Bucket, static_cast<size_t>(CpuOpCategory::kCount)> buckets_{};
};

class RequestCpuScope {
 public:
  explicit RequestCpuScope(CpuOpCategory cat,
                           RequestCpuTracker *tracker = nullptr)
      : cat_(cat),
        tracker_(tracker ? tracker : &RequestCpuTracker::global()),
        start_ns_(RequestCpuTracker::thread_cpu_ns()) {}

  ~RequestCpuScope() {
    uint64_t end_ns = RequestCpuTracker::thread_cpu_ns();
    uint64_t delta = (end_ns >= start_ns_) ? (end_ns - start_ns_) : 0;
    tracker_->record(cat_, delta);
  }

  RequestCpuScope(const RequestCpuScope &) = delete;
  RequestCpuScope &operator=(const RequestCpuScope &) = delete;

 private:
  CpuOpCategory cat_;
  RequestCpuTracker *tracker_;
  uint64_t start_ns_;
};

}  // namespace OssFileSystem

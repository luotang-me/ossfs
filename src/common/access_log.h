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
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#include "common/op_hang_monitor.h"

namespace OssFileSystem {

// Time-bounded on-demand FUSE access log (inspired by TosFuse AccessLog).
// Zero overhead on the hot path when inactive (a single relaxed atomic load);
// when enabled for a bounded duration via `cd-accesslog <sec>`, captures
// structured FUSE op records into a bounded ring buffer and automatically
// disables itself once the deadline expires.
class FuseAccessLog {
 public:
  static constexpr size_t kRingCapacity = 4096;

  struct Record {
    uint64_t ts_us = 0;
    TrackedFuseOp op = TrackedFuseOp::kUnknown;
    uint64_t ino = 0;
    uint64_t size = 0;
    uint64_t latency_us = 0;
    int32_t err = 0;
  };

  static FuseAccessLog &global() {
    static FuseAccessLog inst;
    return inst;
  }

  void enable_for_seconds(uint64_t seconds) {
    if (seconds == 0) {
      disable();
      return;
    }
    if (seconds > 3600) seconds = 3600;
    const uint64_t deadline = steady_now_ns() + seconds * 1000000000ULL;
    enabled_until_ns_.store(deadline, std::memory_order_release);
  }

  void disable() {
    enabled_until_ns_.store(0, std::memory_order_release);
  }

  bool is_active() const {
    const uint64_t until = enabled_until_ns_.load(std::memory_order_relaxed);
    if (until == 0) return false;
    if (steady_now_ns() >= until) {
      return false;
    }
    return true;
  }

  uint64_t remaining_seconds() const {
    const uint64_t until = enabled_until_ns_.load(std::memory_order_acquire);
    const uint64_t now = steady_now_ns();
    if (until <= now) return 0;
    return (until - now) / 1000000000ULL;
  }

  void record(TrackedFuseOp op, uint64_t ino, uint64_t size,
              uint64_t latency_us, int32_t err) {
    const uint64_t until = enabled_until_ns_.load(std::memory_order_relaxed);
    if (__builtin_expect(until == 0, 1)) return;
    const uint64_t now = steady_now_ns();
    if (now >= until) {
      enabled_until_ns_.store(0, std::memory_order_release);
      return;
    }
    Record rec;
    rec.ts_us = wall_now_us();
    rec.op = op;
    rec.ino = ino;
    rec.size = size;
    rec.latency_us = latency_us;
    rec.err = err;
    std::lock_guard<std::mutex> lk(mu_);
    ring_[write_idx_ % kRingCapacity] = rec;
    write_idx_++;
    total_recorded_.fetch_add(1, std::memory_order_relaxed);
  }

  std::vector<Record> dump_recent(size_t max_entries = 256) const {
    std::lock_guard<std::mutex> lk(mu_);
    const size_t avail = std::min<size_t>(write_idx_, kRingCapacity);
    const size_t n = std::min<size_t>(avail, max_entries);
    std::vector<Record> out;
    out.reserve(n);
    const size_t start = write_idx_ - n;
    for (size_t i = 0; i < n; ++i) {
      out.push_back(ring_[(start + i) % kRingCapacity]);
    }
    return out;
  }

  void clear() {
    std::lock_guard<std::mutex> lk(mu_);
    write_idx_ = 0;
  }

  uint64_t total_recorded() const {
    return total_recorded_.load(std::memory_order_relaxed);
  }

  std::string format_status_json() const {
    std::string out = "{";
    out += "\"active\":" + std::string(is_active() ? "true" : "false");
    out += ",\"remaining_sec\":" + std::to_string(remaining_seconds());
    out += ",\"total_recorded\":" + std::to_string(total_recorded());
    out += ",\"capacity\":" + std::to_string(kRingCapacity);
    out += "}";
    return out;
  }

  std::string format_dump_json(size_t max_entries = 128) const {
    auto recs = dump_recent(max_entries);
    std::string out = "{\"active\":" +
                      std::string(is_active() ? "true" : "false") +
                      ",\"count\":" + std::to_string(recs.size()) +
                      ",\"records\":[";
    for (size_t i = 0; i < recs.size(); ++i) {
      if (i > 0) out += ',';
      out += "{\"ts_us\":" + std::to_string(recs[i].ts_us) + ",\"op\":\"" +
             fuse_op_name(recs[i].op) + "\",\"ino\":" +
             std::to_string(recs[i].ino) + ",\"size\":" +
             std::to_string(recs[i].size) + ",\"latency_us\":" +
             std::to_string(recs[i].latency_us) + ",\"err\":" +
             std::to_string(recs[i].err) + "}";
    }
    out += "]}";
    return out;
  }

 private:
  static uint64_t steady_now_ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }
  static uint64_t wall_now_us() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
  }

  std::atomic<uint64_t> enabled_until_ns_{0};
  std::atomic<uint64_t> total_recorded_{0};
  mutable std::mutex mu_;
  std::vector<Record> ring_{kRingCapacity};
  size_t write_idx_ = 0;
};

}  // namespace OssFileSystem

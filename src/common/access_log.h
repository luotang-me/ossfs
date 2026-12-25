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
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <fcntl.h>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <vector>

#include "common/op_hang_monitor.h"

namespace OssFileSystem {

// Multi-stage latency breakdown for AccessLogTrace JSONL v2 (microseconds).
struct AccessLogStageBreakdown {
  uint64_t queue_us = 0;
  uint64_t cache_us = 0;
  uint64_t prefetch_us = 0;
  uint64_t rpc_us = 0;
  uint64_t callback_us = 0;
};

// P30 (P1): Interval-overlap foreground-wait-on-prefetch attribution helper
// (computes exact overlap in microseconds between [fg_start, fg_end] and
// [pf_start, pf_end] so foreground latency caused by in-flight prefetch is
// cleanly separated from pure cache or backend RPC time).
inline uint64_t compute_interval_overlap_us(uint64_t fg_start_us,
                                            uint64_t fg_end_us,
                                            uint64_t pf_start_us,
                                            uint64_t pf_end_us) {
  if (fg_end_us <= fg_start_us || pf_end_us <= pf_start_us) return 0;
  const uint64_t lo = std::max(fg_start_us, pf_start_us);
  const uint64_t hi = std::min(fg_end_us, pf_end_us);
  return (hi > lo) ? (hi - lo) : 0;
}

// Thread-local zero-overhead stage accumulator active ONLY when AccessLog is
// turned on for the current FUSE callback.
class AccessLogStageAccumulator {
 public:
  enum class Stage : uint8_t {
    kQueue = 0,
    kCache = 1,
    kPrefetch = 2,
    kRpc = 3,
  };

  struct ScopedRoot {
    AccessLogStageBreakdown *prev = nullptr;
    AccessLogStageBreakdown current;
    bool active = false;

    explicit ScopedRoot(bool enable) : active(enable) {
      if (active) {
        prev = tls_slot();
        tls_slot() = &current;
        uint64_t q_us = consume_pending_queue_us();
        if (q_us > 0) {
          current.queue_us += q_us;
        }
      } else {
        (void)consume_pending_queue_us();
      }
    }
    ~ScopedRoot() {
      if (active) {
        tls_slot() = prev;
      }
    }
    ScopedRoot(const ScopedRoot &) = delete;
    ScopedRoot &operator=(const ScopedRoot &) = delete;
  };

  // P34-4: Cross-thread slot propagation (for Photon background executors) so
  // `rpc_us` and nested stage timers accumulate back into the caller's FUSE
  // AccessLog record rather than dropping to zero on background threads.
  static AccessLogStageBreakdown *capture_current_slot() { return tls_slot(); }

  struct InheritedScope {
    AccessLogStageBreakdown *prev = nullptr;
    bool active = false;
    explicit InheritedScope(AccessLogStageBreakdown *inherited)
        : active(inherited != nullptr) {
      if (active) {
        prev = tls_slot();
        tls_slot() = inherited;
      }
    }
    ~InheritedScope() {
      if (active) {
        tls_slot() = prev;
      }
    }
    InheritedScope(const InheritedScope &) = delete;
    InheritedScope &operator=(const InheritedScope &) = delete;
  };

  static void set_pending_queue_us(uint64_t us) { pending_queue_us() = us; }
  static uint64_t consume_pending_queue_us() {
    uint64_t v = pending_queue_us();
    pending_queue_us() = 0;
    return v;
  }

  static void add(Stage st, uint64_t us) {
    AccessLogStageBreakdown *cur = tls_slot();
    if (!cur || us == 0) return;
    switch (st) {
      case Stage::kQueue:
        __atomic_fetch_add(&cur->queue_us, us, __ATOMIC_RELAXED);
        break;
      case Stage::kCache:
        __atomic_fetch_add(&cur->cache_us, us, __ATOMIC_RELAXED);
        break;
      case Stage::kPrefetch:
        __atomic_fetch_add(&cur->prefetch_us, us, __ATOMIC_RELAXED);
        break;
      case Stage::kRpc:
        __atomic_fetch_add(&cur->rpc_us, us, __ATOMIC_RELAXED);
        break;
    }
  }

  static bool is_active() { return tls_slot() != nullptr; }

  class ScopedTimer {
   public:
    explicit ScopedTimer(Stage st) : stage_(st), active_(tls_slot() != nullptr) {
      if (active_) {
        start_ns_ = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count());
      }
    }
    ~ScopedTimer() {
      if (!active_) return;
      uint64_t now_ns = static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::nanoseconds>(
              std::chrono::steady_clock::now().time_since_epoch())
              .count());
      if (now_ns > start_ns_) {
        add(stage_, (now_ns - start_ns_) / 1000ULL);
      }
    }
    ScopedTimer(const ScopedTimer &) = delete;
    ScopedTimer &operator=(const ScopedTimer &) = delete;

   private:
    Stage stage_;
    bool active_ = false;
    uint64_t start_ns_ = 0;
  };

 private:
  static AccessLogStageBreakdown *&tls_slot() {
    thread_local AccessLogStageBreakdown *slot = nullptr;
    return slot;
  }
  static uint64_t &pending_queue_us() {
    thread_local uint64_t q = 0;
    return q;
  }
};

// Time-bounded on-demand FUSE access log & multi-stage AccessLogTrace JSONL v2
// (inspired by TosFuse AccessLog + ByteFuse multi-stage trace).
// Zero overhead on the hot path when inactive (single relaxed atomic load).
class FuseAccessLog {
 public:
  static constexpr size_t kRingCapacity = 4096;
  static constexpr size_t kDefaultAsyncQueueBytes = 64ULL * 1024 * 1024;

  struct Record {
    uint64_t ts_us = 0;
    TrackedFuseOp op = TrackedFuseOp::kUnknown;
    uint64_t ino = 0;
    uint64_t size = 0;
    uint64_t latency_us = 0;
    int32_t err = 0;
    std::string name;  // Optional entry/path name (sanitized for non-UTF8)
    AccessLogStageBreakdown stages;
    // P70 (G63-P2-03): Extended v2 telemetry fields.
    uint64_t req_id = 0;
    uint32_t pid = 0;
    uint32_t uid = 0;
    uint64_t fh = 0;
    uint64_t offset = 0;
    uint64_t cache_hit_bytes = 0;
    uint64_t qos_queue_us = 0;
    int32_t http_status = 0;
    std::string sdk_sub_stage;
    std::string request_id;
  };

  ~FuseAccessLog() { disable_async_file_sink(); }

  static FuseAccessLog &global() {
    static FuseAccessLog inst;
    return inst;
  }

  // P25 (P2-5): Strict UTF-8 validation + hex encoding for non-UTF8 filenames.
  static bool is_valid_utf8(std::string_view s) {
    size_t i = 0;
    while (i < s.size()) {
      unsigned char c = static_cast<unsigned char>(s[i]);
      if (c <= 0x7F) {
        ++i;
      } else if ((c & 0xE0) == 0xC0) {
        if (i + 1 >= s.size() || (static_cast<unsigned char>(s[i + 1]) & 0xC0) != 0x80) {
          return false;
        }
        uint32_t cp = ((c & 0x1Fu) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3Fu);
        if (cp < 0x80) return false;
        i += 2;
      } else if ((c & 0xF0) == 0xE0) {
        if (i + 2 >= s.size() ||
            (static_cast<unsigned char>(s[i + 1]) & 0xC0) != 0x80 ||
            (static_cast<unsigned char>(s[i + 2]) & 0xC0) != 0x80) {
          return false;
        }
        uint32_t cp = ((c & 0x0Fu) << 12) |
                      ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 6) |
                      (static_cast<unsigned char>(s[i + 2]) & 0x3Fu);
        if (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
        i += 3;
      } else if ((c & 0xF8) == 0xF0) {
        if (i + 3 >= s.size() ||
            (static_cast<unsigned char>(s[i + 1]) & 0xC0) != 0x80 ||
            (static_cast<unsigned char>(s[i + 2]) & 0xC0) != 0x80 ||
            (static_cast<unsigned char>(s[i + 3]) & 0xC0) != 0x80) {
          return false;
        }
        uint32_t cp = ((c & 0x07u) << 18) |
                      ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 12) |
                      ((static_cast<unsigned char>(s[i + 2]) & 0x3Fu) << 6) |
                      (static_cast<unsigned char>(s[i + 3]) & 0x3Fu);
        if (cp < 0x10000 || cp > 0x10FFFF) return false;
        i += 4;
      } else {
        return false;
      }
    }
    return true;
  }

  static std::string to_hex_lower(std::string_view s) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(s.size() * 2);
    for (unsigned char c : s) {
      out.push_back(kHex[(c >> 4) & 0xFu]);
      out.push_back(kHex[c & 0xFu]);
    }
    return out;
  }

  // Optional async JSONL file sink with bounded queue (default 64 MiB).
  // P29 (P0-16): Serialize enable/disable lifecycle with `sink_lifecycle_mu_`
  // so concurrent `cd-accesslog file` toggles can never overwrite a joinable
  // `sink_thread_` (std::terminate) or leak FDs!
  bool enable_async_file_sink(const std::string &path,
                              size_t max_queue_bytes = kDefaultAsyncQueueBytes) {
    std::lock_guard<std::mutex> life_lk(sink_lifecycle_mu_);
    disable_async_file_sink_locked();
    if (path.empty()) return false;
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC,
                    0600);
    if (fd < 0) return false;
    std::lock_guard<std::mutex> lk(sink_mu_);
    sink_fd_ = fd;
    sink_max_bytes_ = std::max<size_t>(max_queue_bytes, 4096);
    sink_queued_bytes_ = 0;
    sink_stop_ = false;
    sink_active_.store(true, std::memory_order_release);
    sink_thread_ = std::thread([this]() { sink_loop(); });
    return true;
  }

  void disable_async_file_sink() {
    std::lock_guard<std::mutex> life_lk(sink_lifecycle_mu_);
    disable_async_file_sink_locked();
  }

  bool wait_drained(uint64_t timeout_ms = 2000) {
    std::unique_lock<std::mutex> lk(sink_mu_);
    return sink_drained_cv_.wait_for(
        lk, std::chrono::milliseconds(timeout_ms),
        [this]() { return sink_queue_.empty() && !sink_writing_; });
  }

  uint64_t async_dropped_records() const {
    return sink_dropped_.load(std::memory_order_relaxed);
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

  void disable() { enabled_until_ns_.store(0, std::memory_order_release); }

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
    AccessLogStageBreakdown st;
    st.callback_us = latency_us;
    record_traced(op, ino, size, latency_us, err, st);
  }

  void record_traced(TrackedFuseOp op, uint64_t ino, uint64_t size,
                     uint64_t latency_us, int32_t err,
                     const AccessLogStageBreakdown &stages,
                     std::string_view name = {}) {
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
    if (!name.empty()) rec.name.assign(name.data(), name.size());
    rec.stages = stages;
    {
      std::lock_guard<std::mutex> lk(mu_);
      ring_[write_idx_ % kRingCapacity] = rec;
      write_idx_++;
      total_recorded_.fetch_add(1, std::memory_order_relaxed);
    }
    if (__builtin_expect(sink_active_.load(std::memory_order_acquire), 0)) {
      std::string line = format_record_v2_json(rec);
      line.push_back('\n');
      std::lock_guard<std::mutex> slk(sink_mu_);
      if (!sink_stop_ && sink_fd_ >= 0) {
        if (sink_queued_bytes_ + line.size() <= sink_max_bytes_) {
          sink_queued_bytes_ += line.size();
          sink_queue_.push_back(std::move(line));
          sink_cv_.notify_one();
        } else {
          sink_dropped_.fetch_add(1, std::memory_order_relaxed);
        }
      }
    }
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
    const bool async_active = sink_active_.load(std::memory_order_acquire);
    std::string out = "{";
    out += "\"active\":" + std::string(is_active() ? "true" : "false");
    out += ",\"remaining_sec\":" + std::to_string(remaining_seconds());
    out += ",\"total_recorded\":" + std::to_string(total_recorded());
    out += ",\"capacity\":" + std::to_string(kRingCapacity);
    out += ",\"format_version\":2";
    out += ",\"async_file_active\":" +
           std::string(async_active ? "true" : "false");
    out += ",\"async_dropped\":" + std::to_string(async_dropped_records());
    out += "}";
    return out;
  }

  static std::string format_record_v2_json(const Record &r) {
    std::string name_part;
    if (!r.name.empty()) {
      if (is_valid_utf8(r.name)) {
        std::string esc;
        esc.reserve(r.name.size() + 4);
        for (unsigned char c : r.name) {
          if (c == '"' || c == '\\') {
            esc.push_back('\\');
            esc.push_back(static_cast<char>(c));
          } else if (c < 0x20) {
            char buf[8];
            std::snprintf(buf, sizeof(buf), "\\u%04x", c);
            esc.append(buf);
          } else {
            esc.push_back(static_cast<char>(c));
          }
        }
        name_part = ",\"name\":\"" + esc + "\"";
      } else {
        name_part = ",\"name\":\"<non-UTF8>\",\"name_hex\":\"" +
                    to_hex_lower(r.name) + "\"";
      }
    }
    std::string ext;
    if (r.req_id != 0) ext += ",\"req_id\":" + std::to_string(r.req_id);
    if (r.pid != 0) ext += ",\"pid\":" + std::to_string(r.pid);
    if (r.uid != 0) ext += ",\"uid\":" + std::to_string(r.uid);
    if (r.fh != 0) ext += ",\"fh\":" + std::to_string(r.fh);
    if (r.offset != 0) ext += ",\"offset\":" + std::to_string(r.offset);
    if (r.cache_hit_bytes != 0) {
      ext += ",\"cache_hit_bytes\":" + std::to_string(r.cache_hit_bytes);
    }
    if (r.qos_queue_us != 0) {
      ext += ",\"qos_queue_us\":" + std::to_string(r.qos_queue_us);
    }
    if (r.http_status != 0) {
      ext += ",\"http_status\":" + std::to_string(r.http_status);
    }
    if (!r.sdk_sub_stage.empty()) {
      ext += ",\"sdk_sub_stage\":\"" + r.sdk_sub_stage + "\"";
    }
    if (!r.request_id.empty()) {
      ext += ",\"request_id\":\"" + r.request_id + "\"";
    }
    return "{\"v\":2,\"ts_us\":" + std::to_string(r.ts_us) + ",\"op\":\"" +
           fuse_op_name(r.op) + "\",\"ino\":" + std::to_string(r.ino) +
           name_part + ",\"size\":" + std::to_string(r.size) +
           ",\"latency_us\":" + std::to_string(r.latency_us) + ",\"err\":" +
           std::to_string(r.err) + ext + ",\"stages\":{\"queue_us\":" +
           std::to_string(r.stages.queue_us) + ",\"cache_us\":" +
           std::to_string(r.stages.cache_us) + ",\"prefetch_us\":" +
           std::to_string(r.stages.prefetch_us) + ",\"rpc_us\":" +
           std::to_string(r.stages.rpc_us) + ",\"callback_us\":" +
           std::to_string(r.stages.callback_us) + "}}";
  }

  std::string format_dump_json(size_t max_entries = 128) const {
    auto recs = dump_recent(max_entries);
    std::string out = "{\"v\":2,\"active\":" +
                      std::string(is_active() ? "true" : "false") +
                      ",\"count\":" + std::to_string(recs.size()) +
                      ",\"records\":[";
    for (size_t i = 0; i < recs.size(); ++i) {
      if (i > 0) out += ',';
      out += format_record_v2_json(recs[i]);
    }
    out += "]}";
    return out;
  }

  // Emits newline-delimited AccessLogTrace JSONL v2 (directly consumable by
  // tools/accesslog_analyze.py).
  std::string format_jsonl_v2(size_t max_entries = 1024) const {
    auto recs = dump_recent(max_entries);
    std::string out;
    out.reserve(recs.size() * 160);
    for (const auto &r : recs) {
      out += format_record_v2_json(r);
      out.push_back('\n');
    }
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

  void disable_async_file_sink_locked() {
    std::thread th;
    {
      std::lock_guard<std::mutex> lk(sink_mu_);
      sink_active_.store(false, std::memory_order_release);
      sink_stop_ = true;
      sink_cv_.notify_all();
      th = std::move(sink_thread_);
    }
    if (th.joinable()) th.join();
    std::lock_guard<std::mutex> lk(sink_mu_);
    if (sink_fd_ >= 0) {
      ::close(sink_fd_);
      sink_fd_ = -1;
    }
    sink_queue_.clear();
    sink_queued_bytes_ = 0;
  }

  void sink_loop() {
    while (true) {
      std::string batch;
      int fd = -1;
      {
        std::unique_lock<std::mutex> lk(sink_mu_);
        sink_cv_.wait(lk, [this]() {
          return sink_stop_ || !sink_queue_.empty();
        });
        if (sink_queue_.empty()) {
          if (sink_stop_) break;
          continue;
        }
        sink_writing_ = true;
        fd = sink_fd_;
        while (!sink_queue_.empty() && batch.size() < 262144) {
          sink_queued_bytes_ = (sink_queued_bytes_ > sink_queue_.front().size())
                                   ? (sink_queued_bytes_ -
                                      sink_queue_.front().size())
                                   : 0;
          batch.append(sink_queue_.front());
          sink_queue_.pop_front();
        }
      }
      if (fd >= 0 && !batch.empty()) {
        size_t off = 0;
        while (off < batch.size()) {
          ssize_t w = ::write(fd, batch.data() + off, batch.size() - off);
          if (w < 0 && errno == EINTR) continue;
          if (w <= 0) break;
          off += static_cast<size_t>(w);
        }
      }
      {
        std::lock_guard<std::mutex> lk(sink_mu_);
        sink_writing_ = false;
        if (sink_queue_.empty()) sink_drained_cv_.notify_all();
      }
    }
  }

  std::atomic<uint64_t> enabled_until_ns_{0};
  std::atomic<uint64_t> total_recorded_{0};
  mutable std::mutex mu_;
  std::vector<Record> ring_{kRingCapacity};
  size_t write_idx_ = 0;

  std::atomic<bool> sink_active_{false};
  std::atomic<uint64_t> sink_dropped_{0};
  std::mutex sink_lifecycle_mu_;
  mutable std::mutex sink_mu_;
  std::condition_variable sink_cv_;
  std::condition_variable sink_drained_cv_;
  int sink_fd_ = -1;
  size_t sink_max_bytes_ = kDefaultAsyncQueueBytes;
  size_t sink_queued_bytes_ = 0;
  bool sink_stop_ = false;
  bool sink_writing_ = false;
  std::deque<std::string> sink_queue_;
  std::thread sink_thread_;
};

}  // namespace OssFileSystem

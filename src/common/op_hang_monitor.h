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
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace OssFileSystem {

// Fine-grained FUSE request lifecycle stages packed atomically with opcode
// (inspired by ByteFuse RequestContext::OpStage).
enum class FuseOpStage : uint32_t {
  kIdle = 0,
  kInit = 1,
  kQueuing = 2,
  kQosWait = 3,
  kPathLock = 4,
  kMetaCache = 5,
  kDataCache = 6,
  kPrefetch = 7,
  kSubmitBackend = 8,
  kWaitUpload = 9,
  kWaitComplete = 10,
  kCallback = 11,
  kReply = 12,
};

// 38 fine-grained storage/SDK stages to pinpoint exact internal I/O hang site
// (inspired by TosFuse SdkRequestStage).
enum class SdkRequestStage : uint32_t {
  kNone = 0,
  kInit = 1,
  kResolvePath = 2,
  kIdCacheLookup = 3,
  kNewDirNegCheck = 4,
  kWaitAsyncLock = 5,
  kWaitPartReady = 6,
  kWaitUploadReady = 7,
  kPrefetchQueue = 8,
  kPrefetchDiskCache = 9,
  kPrefetchDownload = 10,
  kPeerCacheFetch = 11,
  kPeerCacheBypassCheck = 12,
  kReadCacheHit = 13,
  kReadCacheFill = 14,
  kReadCacheDirectWrite = 15,
  kHttpSign = 16,
  kHttpConnect = 17,
  kHttpSend = 18,
  kHttpRecv = 19,
  kHttpRetryBackoff = 20,
  kHedgedWait = 21,
  kHedgedRace = 22,
  kRangeCoalesceWait = 23,
  kRemoteOverwriteRefresh = 24,
  kUploadStage = 25,
  kUploadInitiate = 26,
  kUploadPart = 27,
  kUploadComplete = 28,
  kUploadVerifyComplete = 29,
  kUploadAbort = 30,
  kJournalWrite = 31,
  kJournalFsync = 32,
  kMetaWriteback = 33,
  kRemoteHead = 34,
  kRemoteList = 35,
  kRemoteDelete = 36,
  kRemoteRename = 37,
  kReply = 38,
};

// Compact FUSE opcode identifiers for zero-alloc slot tracking.
enum class TrackedFuseOp : uint32_t {
  kUnknown = 0,
  kLookup = 1,
  kGetattr = 2,
  kSetattr = 3,
  kOpen = 4,
  kRead = 5,
  kWrite = 6,
  kFlush = 7,
  kRelease = 8,
  kFsync = 9,
  kCreate = 10,
  kMkdir = 11,
  kUnlink = 12,
  kRmdir = 13,
  kRename = 14,
  kReaddir = 15,
  kStatx = 16,
  kStatfs = 17,
};

const char *fuse_op_name(TrackedFuseOp op);
const char *fuse_stage_name(FuseOpStage stage);
const char *sdk_stage_name(SdkRequestStage stage);

struct HungOpSnapshot {
  uint32_t slot = 0;
  uint64_t req_id = 0;
  TrackedFuseOp op = TrackedFuseOp::kUnknown;
  FuseOpStage fuse_stage = FuseOpStage::kIdle;
  SdkRequestStage sdk_stage = SdkRequestStage::kNone;
  uint64_t total_latency_us = 0;
  uint64_t sdk_stage_age_us = 0;
};

// Fixed-slot lock-free in-flight request tracker with background hang scanner.
// Zero heap allocation on the hot path; each slot is cache-line aligned to
// eliminate false sharing across FUSE/io_uring workers.
class InflightOpTracker {
 public:
  static constexpr size_t kNumSlots = 4096;

  InflightOpTracker();
  ~InflightOpTracker();

  static InflightOpTracker &global();

  // Acquires a free slot (returns -1 if all slots are occupied, never blocks).
  int acquire_slot(TrackedFuseOp op, uint64_t req_id = 0);
  void set_fuse_stage(int slot, FuseOpStage stage);
  void set_sdk_stage(int slot, SdkRequestStage stage);
  void release_slot(int slot);

  // Thread-local active slot helpers so deep storage layers can report
  // SdkRequestStage without threading slot indices through every signature.
  static int current_thread_slot();
  static void set_current_thread_slot(int slot);

  // Lock-free scan of all active slots exceeding threshold_us.
  size_t scan_hung_ops(uint64_t threshold_us,
                       std::vector<HungOpSnapshot> *out) const;

  // Formats active + hung operations as a compact JSON string for admin UDS.
  std::string format_inflight_json(uint64_t slow_threshold_us) const;

  // Background hang watchdog (scans every scan_interval_ms when threshold > 0).
  void start_watchdog(uint64_t threshold_ms, uint64_t scan_interval_ms = 1000);
  void stop_watchdog();

  uint64_t active_count() const {
    return active_count_.load(std::memory_order_relaxed);
  }
  uint64_t total_tracked() const {
    return total_tracked_.load(std::memory_order_relaxed);
  }
  uint64_t total_hang_alerts() const {
    return total_hang_alerts_.load(std::memory_order_relaxed);
  }
  uint64_t slot_exhausted() const {
    return slot_exhausted_.load(std::memory_order_relaxed);
  }
  uint64_t watchdog_threshold_ms() const {
    return watchdog_threshold_ms_.load(std::memory_order_relaxed);
  }

 private:
  struct alignas(64) Slot {
    // Packed: upper 32 bits = TrackedFuseOp, lower 32 bits = FuseOpStage.
    // Value 0 means idle/free.
    std::atomic<uint64_t> op_stage{0};
    std::atomic<uint32_t> sdk_stage{0};
    std::atomic<uint32_t> last_alerted_gen{0};
    std::atomic<uint64_t> req_id{0};
    std::atomic<uint64_t> start_ns{0};
    std::atomic<uint64_t> sdk_stage_ns{0};
    std::atomic<uint32_t> alloc_gen{0};
  };

  static uint64_t steady_now_ns();
  static uint64_t pack_op_stage(TrackedFuseOp op, FuseOpStage st) {
    return (static_cast<uint64_t>(op) << 32) | static_cast<uint64_t>(st);
  }

  Slot slots_[kNumSlots];
  std::atomic<uint64_t> cursor_{0};
  std::atomic<uint64_t> next_req_id_{1};
  std::atomic<uint64_t> active_count_{0};
  std::atomic<uint64_t> total_tracked_{0};
  std::atomic<uint64_t> total_hang_alerts_{0};
  std::atomic<uint64_t> slot_exhausted_{0};

  std::atomic<bool> watchdog_running_{false};
  std::atomic<uint64_t> watchdog_threshold_ms_{0};
  std::thread watchdog_thread_;
};

// RAII guard for tracking a FUSE callback on the current thread.
class InflightOpGuard {
 public:
  explicit InflightOpGuard(TrackedFuseOp op, uint64_t req_id = 0,
                           InflightOpTracker *tracker = nullptr)
      : tracker_(tracker ? tracker : &InflightOpTracker::global()),
        prev_slot_(InflightOpTracker::current_thread_slot()) {
    slot_ = tracker_->acquire_slot(op, req_id);
    if (slot_ >= 0) {
      InflightOpTracker::set_current_thread_slot(slot_);
    }
  }

  ~InflightOpGuard() {
    if (slot_ >= 0) {
      tracker_->release_slot(slot_);
    }
    InflightOpTracker::set_current_thread_slot(prev_slot_);
  }

  InflightOpGuard(const InflightOpGuard &) = delete;
  InflightOpGuard &operator=(const InflightOpGuard &) = delete;

  void set_stage(FuseOpStage st) {
    if (slot_ >= 0) tracker_->set_fuse_stage(slot_, st);
  }

  int slot() const {
    return slot_;
  }

  // Transfers ownership of the tracked slot (e.g., to an async FUSE_IO_URING
  // worker lambda) and restores the calling thread's previous slot.
  int detach_slot() {
    int s = slot_;
    slot_ = -1;
    InflightOpTracker::set_current_thread_slot(prev_slot_);
    return s;
  }

 private:
  InflightOpTracker *tracker_;
  int prev_slot_;
  int slot_ = -1;
};

// Attaches an existing tracked slot to the current thread (used when hopping
// onto background Photon executors or FUSE_IO_URING offload workers).
// When take_ownership=true, releases the slot on destruction.
class ScopedSlotAttach {
 public:
  explicit ScopedSlotAttach(int slot, bool take_ownership = false,
                            InflightOpTracker *tracker = nullptr)
      : tracker_(tracker ? tracker : &InflightOpTracker::global()),
        prev_slot_(InflightOpTracker::current_thread_slot()),
        slot_(slot),
        take_ownership_(take_ownership) {
    if (slot_ >= 0) {
      InflightOpTracker::set_current_thread_slot(slot_);
    }
  }

  ~ScopedSlotAttach() {
    if (take_ownership_ && slot_ >= 0) {
      tracker_->release_slot(slot_);
    }
    InflightOpTracker::set_current_thread_slot(prev_slot_);
  }

  ScopedSlotAttach(const ScopedSlotAttach &) = delete;
  ScopedSlotAttach &operator=(const ScopedSlotAttach &) = delete;

  void set_stage(FuseOpStage st) {
    if (slot_ >= 0) tracker_->set_fuse_stage(slot_, st);
  }

 private:
  InflightOpTracker *tracker_;
  int prev_slot_;
  int slot_ = -1;
  bool take_ownership_ = false;
};

// RAII guard for updating SdkRequestStage on the current thread's active slot.
class SdkStageGuard {
 public:
  SdkStageGuard(SdkRequestStage stage,
                InflightOpTracker *tracker = nullptr)
      : tracker_(tracker ? tracker : &InflightOpTracker::global()),
        slot_(InflightOpTracker::current_thread_slot()) {
    if (slot_ >= 0) {
      tracker_->set_sdk_stage(slot_, stage);
    }
  }

  ~SdkStageGuard() = default;

  void set(SdkRequestStage stage) {
    if (slot_ >= 0) {
      tracker_->set_sdk_stage(slot_, stage);
    }
  }

 private:
  InflightOpTracker *tracker_;
  int slot_;
};

// Worker/Coroutine OS-thread hang watchdog with async-signal-safe native stack
// dump (inspired by UniStore CoThreadHangWatchdog):
//   - Registered worker/Photon host threads periodically touch
//     `update_heartbeat()` (single relaxed atomic store).
//   - When a registered thread stalls beyond `threshold_us`, the background
//     watchdog sends a dedicated real-time signal (`pthread_kill`) so the
//     stalled thread captures up to 64 native stack frames inside an
//     async-signal-safe handler via `::backtrace()` with zero heap allocs or
//     locks.
//   - Symbolization (`dladdr`) happens safely outside the signal handler on
//     the watchdog thread and is logged + exposed in diagnostics JSON.
class WorkerThreadHangWatchdog {
 public:
  static constexpr size_t kNativeStackMaxDepth = 64;
  using NativeStackFrames = std::array<void *, kNativeStackMaxDepth>;

  struct WatchdogEntry {
    std::string name;
    int tid = 0;
    pthread_t pthread_id = 0;
    std::atomic<bool> stopped{false};
    std::atomic<uint64_t> last_heartbeat_us{0};
    std::atomic<uint64_t> last_hang_report_us{0};
    std::atomic<uint64_t> hang_count{0};
    NativeStackFrames native_stack_frames{};
    std::atomic<size_t> native_stack_depth{0};
    std::atomic<uint64_t> native_stack_request_seq{0};
    std::atomic<uint64_t> native_stack_completed_seq{0};
    std::mutex dump_mu;
    std::string last_stack_dump;
  };

  WorkerThreadHangWatchdog() = default;
  ~WorkerThreadHangWatchdog();

  WorkerThreadHangWatchdog(const WorkerThreadHangWatchdog &) = delete;
  WorkerThreadHangWatchdog &operator=(const WorkerThreadHangWatchdog &) = delete;

  static WorkerThreadHangWatchdog &global();

  // Registers the current OS thread (sets thread-local pointer used by the
  // async-signal-safe handler) and returns its WatchdogEntry handle.
  std::shared_ptr<WatchdogEntry> register_current_thread(
      const std::string &name);
  void unregister_thread(const std::shared_ptr<WatchdogEntry> &entry);

  // Fast-path heartbeat touch (single atomic store).
  static void update_heartbeat(const std::shared_ptr<WatchdogEntry> &entry,
                               uint64_t now_us = 0);
  static void mark_stopped(const std::shared_ptr<WatchdogEntry> &entry);

  // Triggers an async-signal-safe native stack capture on `entry->pthread_id`
  // and waits up to `timeout_us` for completion. Returns true on capture.
  bool request_native_stack_dump(const std::shared_ptr<WatchdogEntry> &entry,
                                 uint64_t timeout_us, std::string *dump_out);

  // Checks if `entry` exceeded `threshold_us` since last heartbeat; if so,
  // captures its native stack trace and populates `stalled_us` & `dump_out`.
  bool detect_hang(const std::shared_ptr<WatchdogEntry> &entry, uint64_t now_us,
                   uint64_t threshold_us, uint64_t *stalled_us,
                   std::string *dump_out);

  // Starts/stops background watchdog thread scanning registered workers.
  void start(uint64_t threshold_ms, uint64_t report_interval_ms = 5000,
             uint64_t scan_interval_ms = 500);
  void stop();

  // Formats registered worker threads & last captured hang stacks as JSON.
  std::string format_status_json(uint64_t threshold_us = 0) const;

  uint64_t total_hang_dumps() const {
    return total_hang_dumps_.load(std::memory_order_relaxed);
  }
  static int native_stack_signal();

 private:
  static void install_signal_handler_once();
  static void signal_handler(int signo);
  static std::string symbolize_frames(const void *const *frames, size_t depth);
  static uint64_t steady_now_us();

  mutable std::mutex mu_;
  std::vector<std::shared_ptr<WatchdogEntry>> entries_;
  std::atomic<bool> running_{false};
  std::atomic<uint64_t> total_hang_dumps_{0};
  std::thread thread_;
};

// RAII registration guard for a worker/Photon host thread.
class ScopedThreadWatchdog {
 public:
  explicit ScopedThreadWatchdog(
      const std::string &name,
      WorkerThreadHangWatchdog *wd = nullptr)
      : wd_(wd ? wd : &WorkerThreadHangWatchdog::global()),
        entry_(wd_->register_current_thread(name)) {}

  ~ScopedThreadWatchdog() {
    if (entry_) {
      WorkerThreadHangWatchdog::mark_stopped(entry_);
      wd_->unregister_thread(entry_);
    }
  }

  ScopedThreadWatchdog(const ScopedThreadWatchdog &) = delete;
  ScopedThreadWatchdog &operator=(const ScopedThreadWatchdog &) = delete;

  void heartbeat() { WorkerThreadHangWatchdog::update_heartbeat(entry_); }
  const std::shared_ptr<WorkerThreadHangWatchdog::WatchdogEntry> &entry()
      const {
    return entry_;
  }

 private:
  WorkerThreadHangWatchdog *wd_;
  std::shared_ptr<WorkerThreadHangWatchdog::WatchdogEntry> entry_;
};

}  // namespace OssFileSystem

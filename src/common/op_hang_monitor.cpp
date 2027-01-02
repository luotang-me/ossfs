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

#include "op_hang_monitor.h"

#include <dlfcn.h>
#include <execinfo.h>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <sstream>

#include "logger.h"

namespace OssFileSystem {

namespace {
thread_local int tl_active_slot = -1;
// Raw non-owning thread-local pointer cleared before unregister_thread() drops
// the shared_ptr, safe to dereference inside the async-signal-safe handler.
thread_local WorkerThreadHangWatchdog::WatchdogEntry *tl_watchdog_entry =
    nullptr;
}

const char *fuse_op_name(TrackedFuseOp op) {
  switch (op) {
    case TrackedFuseOp::kLookup:
      return "LOOKUP";
    case TrackedFuseOp::kGetattr:
      return "GETATTR";
    case TrackedFuseOp::kSetattr:
      return "SETATTR";
    case TrackedFuseOp::kOpen:
      return "OPEN";
    case TrackedFuseOp::kRead:
      return "READ";
    case TrackedFuseOp::kWrite:
      return "WRITE";
    case TrackedFuseOp::kFlush:
      return "FLUSH";
    case TrackedFuseOp::kRelease:
      return "RELEASE";
    case TrackedFuseOp::kFsync:
      return "FSYNC";
    case TrackedFuseOp::kCreate:
      return "CREATE";
    case TrackedFuseOp::kMkdir:
      return "MKDIR";
    case TrackedFuseOp::kUnlink:
      return "UNLINK";
    case TrackedFuseOp::kRmdir:
      return "RMDIR";
    case TrackedFuseOp::kRename:
      return "RENAME";
    case TrackedFuseOp::kReaddir:
      return "READDIR";
    case TrackedFuseOp::kStatx:
      return "STATX";
    case TrackedFuseOp::kStatfs:
      return "STATFS";
    default:
      return "UNKNOWN";
  }
}

const char *fuse_stage_name(FuseOpStage stage) {
  switch (stage) {
    case FuseOpStage::kIdle:
      return "IDLE";
    case FuseOpStage::kInit:
      return "INIT";
    case FuseOpStage::kQueuing:
      return "QUEUING";
    case FuseOpStage::kQosWait:
      return "QOS_WAIT";
    case FuseOpStage::kPathLock:
      return "PATH_LOCK";
    case FuseOpStage::kMetaCache:
      return "META_CACHE";
    case FuseOpStage::kDataCache:
      return "DATA_CACHE";
    case FuseOpStage::kPrefetch:
      return "PREFETCH";
    case FuseOpStage::kSubmitBackend:
      return "SUBMIT_BACKEND";
    case FuseOpStage::kWaitUpload:
      return "WAIT_UPLOAD";
    case FuseOpStage::kWaitComplete:
      return "WAIT_COMPLETE";
    case FuseOpStage::kCallback:
      return "CALLBACK";
    case FuseOpStage::kReply:
      return "REPLY";
    default:
      return "UNKNOWN";
  }
}

const char *sdk_stage_name(SdkRequestStage stage) {
  switch (stage) {
    case SdkRequestStage::kNone:
      return "NONE";
    case SdkRequestStage::kInit:
      return "INIT";
    case SdkRequestStage::kResolvePath:
      return "RESOLVE_PATH";
    case SdkRequestStage::kIdCacheLookup:
      return "ID_CACHE_LOOKUP";
    case SdkRequestStage::kNewDirNegCheck:
      return "NEW_DIR_NEG_CHECK";
    case SdkRequestStage::kWaitAsyncLock:
      return "WAIT_ASYNC_LOCK";
    case SdkRequestStage::kWaitPartReady:
      return "WAIT_PART_READY";
    case SdkRequestStage::kWaitUploadReady:
      return "WAIT_UPLOAD_READY";
    case SdkRequestStage::kPrefetchQueue:
      return "PREFETCH_QUEUE";
    case SdkRequestStage::kPrefetchDiskCache:
      return "PREFETCH_DISK_CACHE";
    case SdkRequestStage::kPrefetchDownload:
      return "PREFETCH_DOWNLOAD";
    case SdkRequestStage::kPeerCacheFetch:
      return "PEER_CACHE_FETCH";
    case SdkRequestStage::kPeerCacheBypassCheck:
      return "PEER_CACHE_BYPASS_CHECK";
    case SdkRequestStage::kReadCacheHit:
      return "READ_CACHE_HIT";
    case SdkRequestStage::kReadCacheFill:
      return "READ_CACHE_FILL";
    case SdkRequestStage::kReadCacheDirectWrite:
      return "READ_CACHE_DIRECT_WRITE";
    case SdkRequestStage::kHttpSign:
      return "HTTP_SIGN";
    case SdkRequestStage::kHttpConnect:
      return "HTTP_CONNECT";
    case SdkRequestStage::kHttpSend:
      return "HTTP_SEND";
    case SdkRequestStage::kHttpRecv:
      return "HTTP_RECV";
    case SdkRequestStage::kHttpRetryBackoff:
      return "HTTP_RETRY_BACKOFF";
    case SdkRequestStage::kHedgedWait:
      return "HEDGED_WAIT";
    case SdkRequestStage::kHedgedRace:
      return "HEDGED_RACE";
    case SdkRequestStage::kRangeCoalesceWait:
      return "RANGE_COALESCE_WAIT";
    case SdkRequestStage::kRemoteOverwriteRefresh:
      return "REMOTE_OVERWRITE_REFRESH";
    case SdkRequestStage::kUploadStage:
      return "UPLOAD_STAGE";
    case SdkRequestStage::kUploadInitiate:
      return "UPLOAD_INITIATE";
    case SdkRequestStage::kUploadPart:
      return "UPLOAD_PART";
    case SdkRequestStage::kUploadComplete:
      return "UPLOAD_COMPLETE";
    case SdkRequestStage::kUploadVerifyComplete:
      return "UPLOAD_VERIFY_COMPLETE";
    case SdkRequestStage::kUploadAbort:
      return "UPLOAD_ABORT";
    case SdkRequestStage::kJournalWrite:
      return "JOURNAL_WRITE";
    case SdkRequestStage::kJournalFsync:
      return "JOURNAL_FSYNC";
    case SdkRequestStage::kMetaWriteback:
      return "META_WRITEBACK";
    case SdkRequestStage::kRemoteHead:
      return "REMOTE_HEAD";
    case SdkRequestStage::kRemoteList:
      return "REMOTE_LIST";
    case SdkRequestStage::kRemoteDelete:
      return "REMOTE_DELETE";
    case SdkRequestStage::kRemoteRename:
      return "REMOTE_RENAME";
    case SdkRequestStage::kReply:
      return "REPLY";
    default:
      return "UNKNOWN";
  }
}

InflightOpTracker::InflightOpTracker() = default;

InflightOpTracker::~InflightOpTracker() {
  stop_watchdog();
}

InflightOpTracker &InflightOpTracker::global() {
  static InflightOpTracker instance;
  return instance;
}

uint64_t InflightOpTracker::steady_now_ns() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

int InflightOpTracker::current_thread_slot() {
  return tl_active_slot;
}

void InflightOpTracker::set_current_thread_slot(int slot) {
  tl_active_slot = slot;
}

int InflightOpTracker::acquire_slot(TrackedFuseOp op, uint64_t req_id) {
  const uint64_t start = cursor_.fetch_add(1, std::memory_order_relaxed);
  const uint64_t packed = pack_op_stage(op, FuseOpStage::kInit);
  const uint64_t now = steady_now_ns();
  const uint64_t rid =
      req_id != 0 ? req_id
                  : next_req_id_.fetch_add(1, std::memory_order_relaxed);

  // Bounded linear probe (32 slots) so hot path stays O(1) and wait-free.
  for (size_t probe = 0; probe < 32; ++probe) {
    const size_t idx = (start + probe) & (kNumSlots - 1);
    uint64_t expected = 0;
    if (slots_[idx].op_stage.compare_exchange_strong(
            expected, packed, std::memory_order_acq_rel,
            std::memory_order_relaxed)) {
      slots_[idx].start_ns.store(now, std::memory_order_relaxed);
      slots_[idx].sdk_stage_ns.store(now, std::memory_order_relaxed);
      slots_[idx].sdk_stage.store(
          static_cast<uint32_t>(SdkRequestStage::kInit),
          std::memory_order_relaxed);
      slots_[idx].req_id.store(rid, std::memory_order_relaxed);
      slots_[idx].alloc_gen.fetch_add(1, std::memory_order_release);
      active_count_.fetch_add(1, std::memory_order_relaxed);
      total_tracked_.fetch_add(1, std::memory_order_relaxed);
      return static_cast<int>(idx);
    }
  }
  slot_exhausted_.fetch_add(1, std::memory_order_relaxed);
  return -1;
}

void InflightOpTracker::set_fuse_stage(int slot, FuseOpStage stage) {
  if (slot < 0 || static_cast<size_t>(slot) >= kNumSlots) return;
  uint64_t cur = slots_[slot].op_stage.load(std::memory_order_relaxed);
  if (cur == 0) return;
  uint64_t next = (cur & 0xFFFFFFFF00000000ULL) | static_cast<uint64_t>(stage);
  slots_[slot].op_stage.store(next, std::memory_order_release);
}

void InflightOpTracker::set_sdk_stage(int slot, SdkRequestStage stage) {
  if (slot < 0 || static_cast<size_t>(slot) >= kNumSlots) return;
  slots_[slot].sdk_stage.store(static_cast<uint32_t>(stage),
                               std::memory_order_relaxed);
  slots_[slot].sdk_stage_ns.store(steady_now_ns(), std::memory_order_release);
}

void InflightOpTracker::release_slot(int slot) {
  if (slot < 0 || static_cast<size_t>(slot) >= kNumSlots) return;
  slots_[slot].sdk_stage.store(0, std::memory_order_relaxed);
  slots_[slot].op_stage.store(0, std::memory_order_release);
  active_count_.fetch_sub(1, std::memory_order_relaxed);
}

size_t InflightOpTracker::scan_hung_ops(
    uint64_t threshold_us, std::vector<HungOpSnapshot> *out) const {
  if (out) out->clear();
  const uint64_t now = steady_now_ns();
  const uint64_t thresh_ns = threshold_us * 1000ULL;
  size_t found = 0;

  for (size_t i = 0; i < kNumSlots; ++i) {
    uint64_t packed = slots_[i].op_stage.load(std::memory_order_acquire);
    if (packed == 0) continue;
    uint32_t gen1 = slots_[i].alloc_gen.load(std::memory_order_acquire);
    uint64_t start = slots_[i].start_ns.load(std::memory_order_relaxed);
    uint64_t stage_ns = slots_[i].sdk_stage_ns.load(std::memory_order_relaxed);
    uint32_t sdk = slots_[i].sdk_stage.load(std::memory_order_relaxed);
    uint64_t rid = slots_[i].req_id.load(std::memory_order_relaxed);
    uint64_t packed2 = slots_[i].op_stage.load(std::memory_order_acquire);
    uint32_t gen2 = slots_[i].alloc_gen.load(std::memory_order_acquire);
    if (packed2 == 0 || gen1 != gen2 || start == 0 || now <= start) continue;

    uint64_t elapsed_ns = now - start;
    if (elapsed_ns < thresh_ns) continue;

    found++;
    if (out) {
      HungOpSnapshot snap;
      snap.slot = static_cast<uint32_t>(i);
      snap.req_id = rid;
      snap.op = static_cast<TrackedFuseOp>(packed2 >> 32);
      snap.fuse_stage = static_cast<FuseOpStage>(packed2 & 0xFFFFFFFFULL);
      snap.sdk_stage = static_cast<SdkRequestStage>(sdk);
      snap.total_latency_us = elapsed_ns / 1000ULL;
      snap.sdk_stage_age_us =
          (stage_ns > 0 && now > stage_ns) ? ((now - stage_ns) / 1000ULL) : 0;
      out->push_back(snap);
    }
  }
  return found;
}

std::string InflightOpTracker::format_inflight_json(
    uint64_t slow_threshold_us) const {
  std::vector<HungOpSnapshot> all_active;
  scan_hung_ops(0, &all_active);
  size_t hung_cnt = 0;
  for (const auto &s : all_active) {
    if (slow_threshold_us > 0 && s.total_latency_us >= slow_threshold_us) {
      hung_cnt++;
    }
  }

  std::string out = "{";
  out += "\"active\":" + std::to_string(active_count()) + ",";
  out += "\"total_tracked\":" + std::to_string(total_tracked()) + ",";
  out += "\"total_hang_alerts\":" + std::to_string(total_hang_alerts()) + ",";
  out += "\"slot_exhausted\":" + std::to_string(slot_exhausted()) + ",";
  out += "\"slow_threshold_us\":" + std::to_string(slow_threshold_us) + ",";
  out += "\"hung_now\":" + std::to_string(hung_cnt) + ",";
  out += "\"ops\":[";
  size_t limit = std::min<size_t>(all_active.size(), 64);
  for (size_t i = 0; i < limit; ++i) {
    const auto &s = all_active[i];
    if (i > 0) out += ",";
    out += "{\"slot\":" + std::to_string(s.slot) +
           ",\"req_id\":" + std::to_string(s.req_id) + ",\"op\":\"" +
           fuse_op_name(s.op) + "\",\"fuse_stage\":\"" +
           fuse_stage_name(s.fuse_stage) + "\",\"sdk_stage\":\"" +
           sdk_stage_name(s.sdk_stage) +
           "\",\"latency_us\":" + std::to_string(s.total_latency_us) +
           ",\"sdk_stage_age_us\":" + std::to_string(s.sdk_stage_age_us) + "}";
  }
  out += "],\"thread_watchdog\":" +
         WorkerThreadHangWatchdog::global().format_status_json(
             slow_threshold_us) +
         "}";
  return out;
}

void InflightOpTracker::start_watchdog(uint64_t threshold_ms,
                                       uint64_t scan_interval_ms) {
  stop_watchdog();
  if (threshold_ms == 0) return;
  watchdog_threshold_ms_.store(threshold_ms, std::memory_order_release);
  watchdog_running_.store(true, std::memory_order_release);
  const uint64_t interval = std::max<uint64_t>(20, scan_interval_ms);
  watchdog_thread_ = std::thread([this, threshold_ms, interval]() {
    std::vector<HungOpSnapshot> hung;
    while (watchdog_running_.load(std::memory_order_acquire)) {
      uint64_t slept = 0;
      while (slept < interval &&
             watchdog_running_.load(std::memory_order_acquire)) {
        uint64_t step = std::min<uint64_t>(50, interval - slept);
        std::this_thread::sleep_for(std::chrono::milliseconds(step));
        slept += step;
      }
      if (!watchdog_running_.load(std::memory_order_acquire)) break;
      scan_hung_ops(threshold_ms * 1000ULL, &hung);
      for (const auto &s : hung) {
        uint32_t cur_gen =
            slots_[s.slot].alloc_gen.load(std::memory_order_acquire);
        uint32_t prev =
            slots_[s.slot].last_alerted_gen.exchange(cur_gen,
                                                     std::memory_order_acq_rel);
        if (prev != cur_gen) {
          total_hang_alerts_.fetch_add(1, std::memory_order_relaxed);
          LOG_WARN(
              "OSSFS2_REQUEST_HANG op=` slot=` req_id=` fuse_stage=` "
              "sdk_stage=` latency_us=` sdk_stage_age_us=`",
              fuse_op_name(s.op), s.slot, s.req_id,
              fuse_stage_name(s.fuse_stage), sdk_stage_name(s.sdk_stage),
              s.total_latency_us, s.sdk_stage_age_us);
        }
      }
    }
  });
}

void InflightOpTracker::stop_watchdog() {
  if (!watchdog_running_.exchange(false, std::memory_order_acq_rel)) return;
  if (watchdog_thread_.joinable()) {
    watchdog_thread_.join();
  }
}

// ==================== WorkerThreadHangWatchdog ====================

WorkerThreadHangWatchdog::~WorkerThreadHangWatchdog() { stop(); }

WorkerThreadHangWatchdog &WorkerThreadHangWatchdog::global() {
  static WorkerThreadHangWatchdog inst;
  return inst;
}

uint64_t WorkerThreadHangWatchdog::steady_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

int WorkerThreadHangWatchdog::native_stack_signal() {
#if defined(SIGRTMIN) && defined(SIGRTMAX)
  const int sig = SIGRTMIN + 2;
  if (sig <= SIGRTMAX) return sig;
#endif
  return SIGUSR2;
}

void WorkerThreadHangWatchdog::signal_handler(int /*signo*/) {
  // Strictly async-signal-safe: no locks, no malloc, no logging.
  auto *entry = tl_watchdog_entry;
  if (!entry || entry->stopped.load(std::memory_order_relaxed)) return;
  const uint64_t req =
      entry->native_stack_request_seq.load(std::memory_order_acquire);
  const uint64_t done =
      entry->native_stack_completed_seq.load(std::memory_order_relaxed);
  if (req == 0 || req == done) return;

  int n = ::backtrace(entry->native_stack_frames.data(),
                      static_cast<int>(kNativeStackMaxDepth));
  entry->native_stack_depth.store(n > 0 ? static_cast<size_t>(n) : 0u,
                                  std::memory_order_relaxed);
  entry->native_stack_completed_seq.store(req, std::memory_order_release);
}

void WorkerThreadHangWatchdog::install_signal_handler_once() {
  static std::once_flag once;
  std::call_once(once, []() {
    struct sigaction sa {};
    sa.sa_handler = &WorkerThreadHangWatchdog::signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    (void)::sigaction(native_stack_signal(), &sa, nullptr);
  });
}

std::string WorkerThreadHangWatchdog::symbolize_frames(
    const void *const *frames, size_t depth) {
  std::ostringstream os;
  for (size_t i = 0; i < depth; ++i) {
    if (i > 0) os << " <- ";
    Dl_info info{};
    if (frames[i] && ::dladdr(frames[i], &info) != 0 && info.dli_sname) {
      const auto delta = static_cast<ptrdiff_t>(
          static_cast<const char *>(frames[i]) -
          static_cast<const char *>(info.dli_saddr));
      char offbuf[32];
      std::snprintf(offbuf, sizeof(offbuf), "+0x%tx", delta);
      os << info.dli_sname << offbuf;
    } else {
      char pcbuf[32];
      std::snprintf(pcbuf, sizeof(pcbuf), "%p", frames[i]);
      os << pcbuf;
    }
  }
  return os.str();
}

std::shared_ptr<WorkerThreadHangWatchdog::WatchdogEntry>
WorkerThreadHangWatchdog::register_current_thread(const std::string &name) {
  install_signal_handler_once();
  auto entry = std::make_shared<WatchdogEntry>();
  entry->name = name;
  entry->tid = static_cast<int>(::syscall(SYS_gettid));
  entry->pthread_id = ::pthread_self();
  entry->last_heartbeat_us.store(steady_now_us(), std::memory_order_release);
  tl_watchdog_entry = entry.get();
  {
    std::lock_guard<std::mutex> lk(mu_);
    entries_.push_back(entry);
  }
  return entry;
}

void WorkerThreadHangWatchdog::unregister_thread(
    const std::shared_ptr<WatchdogEntry> &entry) {
  if (!entry) return;
  entry->stopped.store(true, std::memory_order_release);
  if (tl_watchdog_entry == entry.get()) {
    tl_watchdog_entry = nullptr;
  }
  std::lock_guard<std::mutex> lk(mu_);
  entries_.erase(std::remove(entries_.begin(), entries_.end(), entry),
                 entries_.end());
}

void WorkerThreadHangWatchdog::update_heartbeat(
    const std::shared_ptr<WatchdogEntry> &entry, uint64_t now_us) {
  if (!entry) return;
  entry->last_heartbeat_us.store(now_us > 0 ? now_us : steady_now_us(),
                                 std::memory_order_relaxed);
}

void WorkerThreadHangWatchdog::mark_stopped(
    const std::shared_ptr<WatchdogEntry> &entry) {
  if (!entry) return;
  entry->stopped.store(true, std::memory_order_release);
}

bool WorkerThreadHangWatchdog::request_native_stack_dump(
    const std::shared_ptr<WatchdogEntry> &entry, uint64_t timeout_us,
    std::string *dump_out) {
  if (!entry || entry->stopped.load(std::memory_order_acquire)) return false;
  install_signal_handler_once();

  // If targeting self, capture directly without sending a signal.
  if (::pthread_equal(::pthread_self(), entry->pthread_id)) {
    NativeStackFrames frames{};
    int n = ::backtrace(frames.data(), static_cast<int>(kNativeStackMaxDepth));
    std::string sym = symbolize_frames(
        frames.data(), n > 0 ? static_cast<size_t>(n) : 0u);
    {
      std::lock_guard<std::mutex> dlk(entry->dump_mu);
      entry->last_stack_dump = sym;
    }
    if (dump_out) *dump_out = std::move(sym);
    total_hang_dumps_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  const uint64_t seq =
      entry->native_stack_request_seq.fetch_add(1, std::memory_order_acq_rel) +
      1;
  if (::pthread_kill(entry->pthread_id, native_stack_signal()) != 0) {
    return false;
  }

  const uint64_t deadline_us =
      steady_now_us() + std::max<uint64_t>(timeout_us, 1000ULL);
  while (entry->native_stack_completed_seq.load(std::memory_order_acquire) <
         seq) {
    if (entry->stopped.load(std::memory_order_acquire) ||
        steady_now_us() >= deadline_us) {
      return false;
    }
    std::this_thread::sleep_for(std::chrono::microseconds(200));
  }

  const size_t depth = std::min(
      entry->native_stack_depth.load(std::memory_order_relaxed),
      kNativeStackMaxDepth);
  std::string sym = symbolize_frames(entry->native_stack_frames.data(), depth);
  {
    std::lock_guard<std::mutex> dlk(entry->dump_mu);
    entry->last_stack_dump = sym;
  }
  if (dump_out) *dump_out = std::move(sym);
  total_hang_dumps_.fetch_add(1, std::memory_order_relaxed);
  return true;
}

bool WorkerThreadHangWatchdog::detect_hang(
    const std::shared_ptr<WatchdogEntry> &entry, uint64_t now_us,
    uint64_t threshold_us, uint64_t *stalled_us, std::string *dump_out) {
  if (!entry || entry->stopped.load(std::memory_order_acquire) ||
      threshold_us == 0) {
    return false;
  }
  const uint64_t hb = entry->last_heartbeat_us.load(std::memory_order_relaxed);
  if (hb == 0 || now_us <= hb) return false;
  const uint64_t stalled = now_us - hb;
  if (stalled < threshold_us) return false;
  if (stalled_us) *stalled_us = stalled;
  entry->hang_count.fetch_add(1, std::memory_order_relaxed);
  (void)request_native_stack_dump(entry, /*timeout_us=*/200000ULL, dump_out);
  return true;
}

void WorkerThreadHangWatchdog::start(uint64_t threshold_ms,
                                     uint64_t report_interval_ms,
                                     uint64_t scan_interval_ms) {
  stop();
  if (threshold_ms == 0) return;
  install_signal_handler_once();
  running_.store(true, std::memory_order_release);
  const uint64_t thresh_us = threshold_ms * 1000ULL;
  const uint64_t report_us =
      std::max<uint64_t>(100, report_interval_ms) * 1000ULL;
  const uint64_t scan_ms = std::max<uint64_t>(20, scan_interval_ms);

  thread_ = std::thread([this, thresh_us, report_us, scan_ms]() {
    while (running_.load(std::memory_order_acquire)) {
      uint64_t slept = 0;
      while (slept < scan_ms && running_.load(std::memory_order_acquire)) {
        uint64_t step = std::min<uint64_t>(50, scan_ms - slept);
        std::this_thread::sleep_for(std::chrono::milliseconds(step));
        slept += step;
      }
      if (!running_.load(std::memory_order_acquire)) break;

      std::vector<std::shared_ptr<WatchdogEntry>> snapshot;
      {
        std::lock_guard<std::mutex> lk(mu_);
        snapshot = entries_;
      }
      const uint64_t now_us = steady_now_us();
      for (const auto &entry : snapshot) {
        if (!entry || entry->stopped.load(std::memory_order_acquire)) continue;
        const uint64_t last_rep =
            entry->last_hang_report_us.load(std::memory_order_relaxed);
        if (last_rep > 0 && now_us > last_rep &&
            (now_us - last_rep) < report_us) {
          continue;
        }
        uint64_t stalled_us = 0;
        std::string dump;
        if (detect_hang(entry, now_us, thresh_us, &stalled_us, &dump)) {
          entry->last_hang_report_us.store(now_us, std::memory_order_relaxed);
          LOG_WARN(
              "OSSFS2_WORKER_THREAD_HANG name=` tid=` stalled_us=` stack=`",
              entry->name, entry->tid, stalled_us,
              dump.empty() ? "<timeout>" : dump);
        }
      }
    }
  });
}

void WorkerThreadHangWatchdog::stop() {
  if (!running_.exchange(false, std::memory_order_acq_rel)) return;
  if (thread_.joinable()) thread_.join();
}

std::string WorkerThreadHangWatchdog::format_status_json(
    uint64_t threshold_us) const {
  std::vector<std::shared_ptr<WatchdogEntry>> snapshot;
  {
    std::lock_guard<std::mutex> lk(mu_);
    snapshot = entries_;
  }
  const uint64_t now_us = steady_now_us();
  std::ostringstream os;
  os << "{\"registered\":" << snapshot.size()
     << ",\"total_hang_dumps\":" << total_hang_dumps() << ",\"threads\":[";
  bool first = true;
  for (const auto &e : snapshot) {
    if (!e || e->stopped.load(std::memory_order_acquire)) continue;
    if (!first) os << ",";
    first = false;
    const uint64_t hb = e->last_heartbeat_us.load(std::memory_order_relaxed);
    const uint64_t age_us = (hb > 0 && now_us > hb) ? (now_us - hb) : 0;
    std::string dump;
    {
      std::lock_guard<std::mutex> dlk(e->dump_mu);
      dump = e->last_stack_dump;
    }
    os << "{\"name\":\"" << e->name << "\",\"tid\":" << e->tid
       << ",\"heartbeat_age_us\":" << age_us
       << ",\"stalled\":"
       << ((threshold_us > 0 && age_us >= threshold_us) ? "true" : "false")
       << ",\"hang_count\":" << e->hang_count.load(std::memory_order_relaxed)
       << ",\"last_stack\":\"";
    for (char c : dump) {
      if (c == '"' || c == '\\') os << '\\';
      if (static_cast<unsigned char>(c) >= 0x20) os << c;
    }
    os << "\"}";
  }
  os << "]}";
  return os.str();
}

}  // namespace OssFileSystem

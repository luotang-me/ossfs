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

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {

// P22 (P2-3, TosFuse 38-stage RequestStageTraceGuard + 5-min double-buffered
// OpAmplificationRecorder):
//   1. 38 fine-grained request pipeline stages covering FUSE/VirtioFS ingress,
//      caches, locks, QoS, staging, HTTP/TLS/checksum, multipart, readdir,
//      rename, unlink, kernel notifications, and reply serialization.
//   2. Double-buffered 5-minute sliding-window OpAmplificationRecorder
//      computing exact avg/p99/max backend-RPC amplification per high-level op
//      (especially `readdir` and `rename`) without stalling hot paths.

enum class RequestStage38 : uint8_t {
  kFuseIngress = 0,
  kVirtioIngress = 1,
  kInodeLookupCache = 2,
  kNegativeCacheCheck = 3,
  kDirNameCacheCheck = 4,
  kAttrCacheValidate = 5,
  kXattrCacheLookup = 6,
  kPathLockAcquire = 7,
  kInodeLockAcquire = 8,
  kRangeLockAcquire = 9,
  kQosAdmission = 10,
  kNodeBudgetAdmission = 11,
  kPrefetchPoolRead = 12,
  kBlockCacheRead = 13,
  kDiskCacheRead = 14,
  kDiskCacheCrcVerify = 15,
  kStagingBudgetReserve = 16,
  kStagingPwrite = 17,
  kStagingSyncForUpload = 18,
  kStagingPageDrop = 19,
  kRemoteFastFailCheck = 20,
  kCredsAcquire = 21,
  kSigV4Sign = 22,
  kDnsResolve = 23,
  kHttpConnectTls = 24,
  kHttpSendBody = 25,
  kHttpRecvHeaders = 26,
  kHttpRecvBody = 27,
  kChecksumComputeVerify = 28,
  kHttpRetryBackoff = 29,
  kMultipartInit = 30,
  kMultipartUploadPart = 31,
  kMultipartCopyPart = 32,
  kMultipartComplete = 33,
  kReaddirListPage = 34,
  kDirRenameMoveChild = 35,
  kKernelNotifyInval = 36,
  kFuseReplySerialize = 37,
  kStageCount = 38,
};

inline constexpr size_t kNumRequestStages38 =
    static_cast<size_t>(RequestStage38::kStageCount);

inline const char *request_stage38_name(RequestStage38 st) {
  static constexpr const char *kNames[kNumRequestStages38] = {
      "fuse_ingress",          "virtio_ingress",       "inode_lookup_cache",
      "negative_cache_check",  "dir_name_cache_check", "attr_cache_validate",
      "xattr_cache_lookup",    "path_lock_acquire",    "inode_lock_acquire",
      "range_lock_acquire",    "qos_admission",        "node_budget_admission",
      "prefetch_pool_read",    "block_cache_read",     "disk_cache_read",
      "disk_cache_crc_verify", "staging_budget_res",   "staging_pwrite",
      "staging_sync_upload",   "staging_page_drop",    "remote_fast_fail_chk",
      "creds_acquire",         "sigv4_sign",           "dns_resolve",
      "http_connect_tls",      "http_send_body",       "http_recv_headers",
      "http_recv_body",        "checksum_verify",      "http_retry_backoff",
      "multipart_init",        "multipart_upload",     "multipart_copy",
      "multipart_complete",    "readdir_list_page",    "dir_rename_move",
      "kernel_notify_inval",   "fuse_reply_serialize",
  };
  size_t idx = static_cast<size_t>(st);
  return (idx < kNumRequestStages38) ? kNames[idx] : "unknown";
}

class RequestStageStatsTable {
 public:
  struct StageStats {
    uint64_t calls = 0;
    uint64_t total_us = 0;
    uint64_t max_us = 0;
  };

  static RequestStageStatsTable &global() {
    static RequestStageStatsTable inst;
    return inst;
  }

  void record(RequestStage38 stage, uint64_t delta_us) {
    size_t idx = static_cast<size_t>(stage);
    if (idx >= kNumRequestStages38) return;
    auto &b = buckets_[idx];
    b.calls.fetch_add(1, std::memory_order_relaxed);
    b.total_us.fetch_add(delta_us, std::memory_order_relaxed);
    uint64_t cur_max = b.max_us.load(std::memory_order_relaxed);
    while (delta_us > cur_max &&
           !b.max_us.compare_exchange_weak(cur_max, delta_us,
                                           std::memory_order_relaxed)) {
    }
  }

  StageStats stats(RequestStage38 stage) const {
    size_t idx = static_cast<size_t>(stage);
    if (idx >= kNumRequestStages38) return {};
    return StageStats{buckets_[idx].calls.load(std::memory_order_relaxed),
                      buckets_[idx].total_us.load(std::memory_order_relaxed),
                      buckets_[idx].max_us.load(std::memory_order_relaxed)};
  }

  void reset() {
    for (auto &b : buckets_) {
      b.calls.store(0, std::memory_order_relaxed);
      b.total_us.store(0, std::memory_order_relaxed);
      b.max_us.store(0, std::memory_order_relaxed);
    }
  }

 private:
  struct alignas(64) Bucket {
    std::atomic<uint64_t> calls{0};
    std::atomic<uint64_t> total_us{0};
    std::atomic<uint64_t> max_us{0};
  };
  std::array<Bucket, kNumRequestStages38> buckets_{};
};

class RequestStageTraceGuard {
 public:
  explicit RequestStageTraceGuard(RequestStage38 stage,
                                  RequestStageStatsTable *table = nullptr)
      : stage_(stage),
        table_(table ? table : &RequestStageStatsTable::global()),
        start_us_(now_us()) {}

  ~RequestStageTraceGuard() { commit(); }

  void transition(RequestStage38 next_stage) {
    commit();
    stage_ = next_stage;
    start_us_ = now_us();
    committed_ = false;
  }

  RequestStageTraceGuard(const RequestStageTraceGuard &) = delete;
  RequestStageTraceGuard &operator=(const RequestStageTraceGuard &) = delete;

 private:
  void commit() {
    if (committed_) return;
    committed_ = true;
    uint64_t end = now_us();
    uint64_t dur = (end >= start_us_) ? (end - start_us_) : 0;
    table_->record(stage_, dur);
  }

  static uint64_t now_us() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  RequestStage38 stage_;
  RequestStageStatsTable *table_;
  uint64_t start_us_ = 0;
  bool committed_ = false;
};

enum class AmplifiedOpKind : uint8_t {
  kReaddir = 0,
  kRename = 1,
  kUnlink = 2,
  kRead = 3,
  kWrite = 4,
  kCount = 5,
};

inline const char *amplified_op_name(AmplifiedOpKind k) {
  switch (k) {
    case AmplifiedOpKind::kReaddir:
      return "readdir";
    case AmplifiedOpKind::kRename:
      return "rename";
    case AmplifiedOpKind::kUnlink:
      return "unlink";
    case AmplifiedOpKind::kRead:
      return "read";
    case AmplifiedOpKind::kWrite:
      return "write";
    case AmplifiedOpKind::kCount:
      break;
  }
  return "unknown";
}

// P43-6 (TosFuse op_amplification_metrics.cc): Lock-free 257-bucket log-linear
// atomic double-buffered 5-minute window backend-RPC amplification recorder
// (avg / p99 / max per op kind). Zero mutexes, zero 4096-ring truncation, zero
// 2-window mixing when current window has samples, and zero O(N log N) sort on
// /metrics scrapes.
class WindowedOpAmplificationRecorder {
 public:
  static constexpr uint64_t kDefaultWindowSec = 300;  // 5 minutes
  static constexpr size_t kNumBuckets = 257;

  struct Summary {
    uint64_t samples = 0;
    double avg = 0.0;
    uint64_t p99 = 0;
    uint64_t max = 0;
  };

  explicit WindowedOpAmplificationRecorder(
      uint64_t window_sec = kDefaultWindowSec)
      : window_sec_(std::max<uint64_t>(1, window_sec)) {}

  static WindowedOpAmplificationRecorder &global() {
    static WindowedOpAmplificationRecorder inst;
    return inst;
  }

  static size_t value_to_bucket(uint64_t v) {
    if (v < 64ULL) return static_cast<size_t>(v);
    unsigned msb = 63u - static_cast<unsigned>(__builtin_clzll(v));
    if (msb >= 54u) return kNumBuckets - 1;
    // msb in [6..53] => 48 octaves x 4 sub-buckets = 192 buckets [64..255].
    unsigned sub = static_cast<unsigned>((v >> (msb - 2u)) & 3u);
    size_t idx = 64u + static_cast<size_t>(msb - 6u) * 4u + sub;
    return (idx < kNumBuckets - 1) ? idx : (kNumBuckets - 1);
  }

  static uint64_t bucket_lower(size_t b) {
    if (b < 64u) return static_cast<uint64_t>(b);
    if (b >= kNumBuckets - 1) return (1ULL << 54);
    size_t rel = b - 64u;
    unsigned exp = 6u + static_cast<unsigned>(rel >> 2);
    unsigned sub = static_cast<unsigned>(rel & 3u);
    uint64_t base = 1ULL << exp;
    return base + ((base >> 2) * sub);
  }

  static uint64_t bucket_upper(size_t b) {
    if (b + 1 >= kNumBuckets) return UINT64_MAX;
    return bucket_lower(b + 1) - 1ULL;
  }

  void record(AmplifiedOpKind op, uint64_t backend_rpcs,
              uint64_t override_now_sec = 0) {
    size_t idx = static_cast<size_t>(op);
    if (idx >= static_cast<size_t>(AmplifiedOpKind::kCount)) return;
    const uint64_t now_s = override_now_sec > 0 ? override_now_sec : now_sec();
    const uint64_t win_id = (now_s / window_sec_) + 1ULL;  // >= 1 (0 = empty)
    auto &buf = ops_[idx].bufs[win_id & 1u];

    // Rotate window atomically via a per-buffer spin-clear marker (win_id | kResetBit)
    // so concurrent writers never race against clearing old bucket counters.
    constexpr uint64_t kResetBit = (1ULL << 63);
    while (true) {
      uint64_t cur = buf.window_id.load(std::memory_order_acquire);
      if (cur == win_id) break;
      if ((cur & kResetBit) != 0) {
        continue;  // another thread is finishing bucket reset
      }
      if (buf.window_id.compare_exchange_weak(cur, win_id | kResetBit,
                                              std::memory_order_acq_rel,
                                              std::memory_order_acquire)) {
        buf.samples.store(0, std::memory_order_relaxed);
        buf.sum.store(0, std::memory_order_relaxed);
        buf.max_val.store(0, std::memory_order_relaxed);
        for (auto &bk : buf.buckets) {
          bk.store(0, std::memory_order_relaxed);
        }
        buf.window_id.store(win_id, std::memory_order_release);
        break;
      }
    }

    const size_t b = value_to_bucket(backend_rpcs);
    buf.buckets[b].fetch_add(1, std::memory_order_relaxed);
    buf.samples.fetch_add(1, std::memory_order_relaxed);
    buf.sum.fetch_add(backend_rpcs, std::memory_order_relaxed);
    uint64_t prev_max = buf.max_val.load(std::memory_order_relaxed);
    while (backend_rpcs > prev_max &&
           !buf.max_val.compare_exchange_weak(prev_max, backend_rpcs,
                                              std::memory_order_relaxed)) {
    }
  }

  Summary snapshot(AmplifiedOpKind op, uint64_t override_now_sec = 0) const {
    Summary out;
    size_t idx = static_cast<size_t>(op);
    if (idx >= static_cast<size_t>(AmplifiedOpKind::kCount)) return out;
    const uint64_t now_s = override_now_sec > 0 ? override_now_sec : now_sec();
    const uint64_t cur_win = (now_s / window_sec_) + 1ULL;
    const auto &track = ops_[idx];

    auto read_window = [](const WindowBuffer &buf, uint64_t expected_win,
                          Summary *dst) -> bool {
      if (buf.window_id.load(std::memory_order_acquire) != expected_win) {
        return false;
      }
      uint64_t total = 0;
      std::array<uint64_t, kNumBuckets> snap{};
      for (size_t b = 0; b < kNumBuckets; ++b) {
        snap[b] = buf.buckets[b].load(std::memory_order_relaxed);
        total += snap[b];
      }
      const uint64_t sum = buf.sum.load(std::memory_order_relaxed);
      const uint64_t max_v = buf.max_val.load(std::memory_order_relaxed);
      if (buf.window_id.load(std::memory_order_acquire) != expected_win) {
        return false;
      }
      if (total == 0) return false;
      dst->samples = total;
      dst->avg = static_cast<double>(sum) / static_cast<double>(total);
      dst->max = max_v;
      const uint64_t target =
          std::min<uint64_t>(total, ((total * 99ULL) / 100ULL) + 1ULL);
      uint64_t acc = 0;
      for (size_t b = 0; b < kNumBuckets; ++b) {
        acc += snap[b];
        if (acc >= target) {
          dst->p99 = std::min<uint64_t>(max_v, bucket_upper(b));
          if (b < 64u) dst->p99 = static_cast<uint64_t>(b);
          break;
        }
      }
      return true;
    };

    // Active window strictly preferred (eliminates 2-window skew/mixing); fall
    // back to immediate previous window only when current window has no samples.
    if (read_window(track.bufs[cur_win & 1u], cur_win, &out)) {
      return out;
    }
    if (cur_win > 1) {
      (void)read_window(track.bufs[(cur_win - 1ULL) & 1u], cur_win - 1ULL, &out);
    }
    return out;
  }

  void reset() {
    for (auto &t : ops_) {
      for (auto &b : t.bufs) {
        b.window_id.store(0, std::memory_order_release);
        b.samples.store(0, std::memory_order_release);
        b.sum.store(0, std::memory_order_release);
        b.max_val.store(0, std::memory_order_release);
        for (auto &bk : b.buckets) {
          bk.store(0, std::memory_order_relaxed);
        }
      }
    }
  }

 private:
  struct WindowBuffer {
    std::atomic<uint64_t> window_id{0};
    std::atomic<uint64_t> samples{0};
    std::atomic<uint64_t> sum{0};
    std::atomic<uint64_t> max_val{0};
    std::array<std::atomic<uint64_t>, kNumBuckets> buckets{};
  };
  struct OpTrack {
    std::array<WindowBuffer, 2> bufs{};
  };

  static uint64_t now_sec() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  uint64_t window_sec_;
  std::array<OpTrack, static_cast<size_t>(AmplifiedOpKind::kCount)> ops_{};
};

// P25 (P2-1) + P26 (P0-4) + P30 (P1): Lock-free zero-allocation fast-path RPC
// counter scope on OS threads (inline stack atomic + thread_local raw pointer,
// ZERO malloc/mutex on the hot path!). When running inside a multiplexed Photon
// coroutine or when propagating across fiber hops (`capture_current_slot()`),
// promotes cleanly to a fiber-isolated `SlotPtr` so multiplexed coroutines
// never suffer cross-fiber stack UAF.
class OpRpcCounterScope {
 public:
  using SlotPtr = std::shared_ptr<std::atomic<uint64_t>>;

  explicit OpRpcCounterScope(AmplifiedOpKind op,
                             WindowedOpAmplificationRecorder *rec = nullptr,
                             bool record_on_zero = false)
      : op_(op),
        rec_(rec ? rec : &WindowedOpAmplificationRecorder::global()),
        record_on_zero_(record_on_zero),
        fiber_key_(static_cast<void *>(photon::CURRENT)) {
    if (fiber_key_ == nullptr) {
      // Zero-allocation, lock-free OS-thread fast path!
      prev_tls_raw_ = tls_raw_slot();
      prev_tls_owner_ = tls_owner_scope();
      prev_ = tls_slot();
      tls_raw_slot() = &inline_count_;
      tls_owner_scope() = this;
      tls_slot().reset();
      using_tls_fast_ = true;
    } else {
      count_ = std::make_shared<std::atomic<uint64_t>>(0);
      prev_ = swap_slot(fiber_key_, count_);
    }
  }

  ~OpRpcCounterScope() {
    uint64_t n = 0;
    if (using_tls_fast_) {
      tls_raw_slot() = prev_tls_raw_;
      tls_owner_scope() = prev_tls_owner_;
      SlotPtr cur_promoted = std::move(promoted_);
      if (!cur_promoted) cur_promoted = tls_slot();
      tls_slot() = std::move(prev_);
      n = inline_count_.load(std::memory_order_relaxed);
      if (cur_promoted != nullptr) {
        n += cur_promoted->load(std::memory_order_relaxed);
      }
      if (prev_tls_raw_ != nullptr && n > 0) {
        prev_tls_raw_->fetch_add(n, std::memory_order_relaxed);
      } else if (tls_slot() != nullptr && n > 0) {
        tls_slot()->fetch_add(n, std::memory_order_relaxed);
      }
    } else {
      (void)swap_slot(fiber_key_, prev_);
      n = count_->load(std::memory_order_relaxed);
      if (prev_ != nullptr && n > 0) {
        prev_->fetch_add(n, std::memory_order_relaxed);
      }
    }
    if (rec_ != nullptr && (n > 0 || record_on_zero_)) {
      rec_->record(op_, n);
    }
  }

  OpRpcCounterScope(const OpRpcCounterScope &) = delete;
  OpRpcCounterScope &operator=(const OpRpcCounterScope &) = delete;

  static void record_backend_rpc(uint64_t n = 1) {
    void *fiber = static_cast<void *>(photon::CURRENT);
    if (fiber == nullptr) {
      if (auto *raw = tls_raw_slot()) {
        raw->fetch_add(n, std::memory_order_relaxed);
        return;
      }
      if (auto &sp = tls_slot()) {
        sp->fetch_add(n, std::memory_order_relaxed);
      }
      return;
    }
    if (auto slot = load_slot(fiber)) {
      slot->fetch_add(n, std::memory_order_relaxed);
    }
  }

  static SlotPtr capture_current_slot() {
    void *fiber = static_cast<void *>(photon::CURRENT);
    if (fiber == nullptr) {
      if (auto &sp = tls_slot()) return sp;
      if (auto *owner = tls_owner_scope()) {
        // P33-19: Lazily promote to a shared bridge slot and bind BOTH
        // `owner->promoted_` AND `tls_slot()` so ~OpRpcCounterScope() always
        // folds cross-thread background RPC counts AND restores `tls_slot()`!
        auto sp = std::make_shared<std::atomic<uint64_t>>(0);
        owner->promoted_ = sp;
        tls_slot() = sp;
        return sp;
      }
      return {};
    }
    return load_slot(fiber);
  }

  // Propagates a caller's RPC counter slot across executor/fiber hops (e.g.
  // FUSE OS worker -> background Photon vCPU fiber) with zero overhead when
  // no outer OpRpcCounterScope is active.
  class InheritedScope {
   public:
    explicit InheritedScope(SlotPtr slot)
        : active_(slot != nullptr),
          fiber_key_(active_ ? static_cast<void *>(photon::CURRENT) : nullptr) {
      if (active_) {
        prev_ = swap_slot(fiber_key_, std::move(slot));
      }
    }
    ~InheritedScope() {
      if (active_) {
        (void)swap_slot(fiber_key_, prev_);
      }
    }
    InheritedScope(const InheritedScope &) = delete;
    InheritedScope &operator=(const InheritedScope &) = delete;

   private:
    bool active_ = false;
    void *fiber_key_ = nullptr;
    SlotPtr prev_;
  };

  uint64_t rpc_count() const {
    if (using_tls_fast_) {
      uint64_t n = inline_count_.load(std::memory_order_relaxed);
      if (promoted_) n += promoted_->load(std::memory_order_relaxed);
      return n;
    }
    return count_ ? count_->load(std::memory_order_relaxed) : 0;
  }

 private:
  struct FiberShard {
    std::mutex mu;
    std::unordered_map<void *, SlotPtr> map;
  };
  static constexpr size_t kNumFiberShards = 16;

  static FiberShard &shard_for(void *fiber) {
    static std::array<FiberShard, kNumFiberShards> shards;
    const uintptr_t h = reinterpret_cast<uintptr_t>(fiber);
    return shards[(h >> 6) & (kNumFiberShards - 1)];
  }

  static SlotPtr &tls_slot() {
    thread_local SlotPtr cur;
    return cur;
  }

  static std::atomic<uint64_t> *&tls_raw_slot() {
    thread_local std::atomic<uint64_t> *cur = nullptr;
    return cur;
  }

  static OpRpcCounterScope *&tls_owner_scope() {
    thread_local OpRpcCounterScope *cur = nullptr;
    return cur;
  }

  static SlotPtr swap_slot(void *fiber, SlotPtr next) {
    if (fiber == nullptr) {
      SlotPtr old = std::move(tls_slot());
      tls_slot() = std::move(next);
      return old;
    }
    auto &sh = shard_for(fiber);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto it = sh.map.find(fiber);
    SlotPtr old = (it != sh.map.end()) ? std::move(it->second) : SlotPtr{};
    if (next) {
      sh.map[fiber] = std::move(next);
    } else if (it != sh.map.end()) {
      sh.map.erase(it);
    }
    return old;
  }

  static SlotPtr load_slot(void *fiber) {
    if (fiber == nullptr) return tls_slot();
    auto &sh = shard_for(fiber);
    std::lock_guard<std::mutex> lk(sh.mu);
    auto it = sh.map.find(fiber);
    return (it != sh.map.end()) ? it->second : SlotPtr{};
  }

  AmplifiedOpKind op_;
  WindowedOpAmplificationRecorder *rec_;
  bool record_on_zero_ = false;
  bool using_tls_fast_ = false;
  void *fiber_key_ = nullptr;
  std::atomic<uint64_t> inline_count_{0};
  std::atomic<uint64_t> *prev_tls_raw_ = nullptr;
  OpRpcCounterScope *prev_tls_owner_ = nullptr;
  SlotPtr promoted_;
  SlotPtr count_;
  SlotPtr prev_;
};

}  // namespace OssFileSystem

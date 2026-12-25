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
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <string>
#include <thread>
#include <vector>

#include "common/vduse_global_iotlb.h"
#include "common/virtiofs_transport.h"

namespace OssFileSystem {
namespace virtiofs {

// Shared mmap-backed VDUSE reconnect log (v3): persists per-VQ `last_avail_idx`,
// monotonic submission counters (`inflight_counter`), 2-phase commit fence
// (`last_batch_head`/`commit_used_idx`), negotiated FUSE_INIT flags/flags2, and
// header CRC32 across abrupt SIGKILL so a restarted VDUSE daemon replays
// unfinished descriptors in causal submission order without double-executing
// already-published descriptors.
struct alignas(64) VduseReconnectLog {
  static constexpr uint32_t kMagic = 0x56445553u;  // "VDUS"
  static constexpr uint32_t kVersion = 5;
  static constexpr uint32_t kMaxVqs = 64;
  static constexpr uint32_t kMaxInflightHeads = 1024;

  uint32_t magic = 0;
  uint32_t version = 0;
  uint32_t vq_num = 0;
  uint32_t generation = 0;
  uint32_t fuse_initialized = 0;
  uint32_t fuse_init_flags = 0;
  uint32_t fuse_init_flags2 = 0;
  uint32_t header_crc32 = 0;
  uint64_t next_inflight_seq = 0;
  uint16_t last_avail_idx[kMaxVqs] = {};
  uint16_t last_batch_head[kMaxVqs] = {};
  uint16_t commit_used_idx[kMaxVqs] = {};
  uint16_t commit_batch_len[kMaxVqs] = {};
  uint8_t commit_pending[kMaxVqs] = {};
  uint8_t inflight_heads[kMaxVqs][kMaxInflightHeads] = {};
  uint64_t inflight_counter[kMaxVqs][kMaxInflightHeads] = {};
  // P18 (P1-3): Conservative recovery fence recording the lowest active
  // monotonic call_id per VQ so crash recovery never drops in-flight ops.
  uint64_t min_active_call_id[kMaxVqs] = {};
};

// P44-4: ABI layout guards for mmap-persisted VduseReconnectLog v5 so compiler
// or struct-edit drift can never silently corrupt crash-recovery images.
static_assert(alignof(VduseReconnectLog) == 64,
              "VduseReconnectLog must remain 64-byte aligned");
static_assert(offsetof(VduseReconnectLog, magic) == 0,
              "VduseReconnectLog::magic offset drift");
static_assert(offsetof(VduseReconnectLog, header_crc32) == 28,
              "VduseReconnectLog::header_crc32 offset drift");
static_assert(offsetof(VduseReconnectLog, next_inflight_seq) == 32,
              "VduseReconnectLog::next_inflight_seq offset drift");
static_assert(offsetof(VduseReconnectLog, last_avail_idx) == 40,
              "VduseReconnectLog::last_avail_idx offset drift");

// P18 (P1-3): Lock-free ShadowVirtq completion bitmap + active_call_id fence +
// inflight dead-timeout watchdog (inspired by ByteFuse VDUSE ShadowVirtq).
// P54 (P1-30) + P61 (N-P0-13): Exact Linux / ByteFuse VDUSE/VirtioFS/FUSE UAPI
// constants and struct layouts (verified via static_assert against UAPI).
constexpr uint64_t kVirtioFRingPacked = 1ULL << 34;
constexpr uint32_t kFuseFopenInvalAttr = 1u << 31;
constexpr uint32_t kFuseWritebackPerFile = 1u << 26;
constexpr uint32_t kVduseSetVqReady = 4;  // Upstream Linux <linux/vduse.h> VDUSE_SET_VQ_READY = 4
constexpr uint32_t kVduseDevSuspend = 5;
constexpr uint32_t kVduseVdpaDisconnect = 256;
// WARNING (G63-P0-22): ByteFuse out-of-tree kernel custom ioctl number (0x1b)
// collides with upstream Linux 6.14+ VDUSE_IOTLB_GET_FD2; never issue against
// stock upstream kernels.
constexpr unsigned long kIoctlVduseDevGetStatus = 0xc001811bUL;  // _IOWR(0x81, 0x1b, uint8_t)

struct __attribute__((packed)) VirtioFsConfig2Uapi {
  uint32_t version = 2;
  uint8_t tag[256] = {};
  uint32_t num_request_queues = 1;
  uint32_t notify_buf_size = 4096;
  uint32_t reserve0[28] = {};
  uint8_t irq_use_wq : 1;
  uint8_t reserved1 : 7;
  uint8_t reserved2 = 0;
  uint16_t reserved3 = 0;
};
static_assert(sizeof(VirtioFsConfig2Uapi) == 384,
              "VirtioFsConfig2Uapi must match Linux/ByteFuse UAPI (384 bytes)");

struct VduseVqInflightShmUapi {
  uint64_t features = 0;
  uint16_t version = 1;
  uint16_t desc_num = 0;
  uint16_t last_batch_head = 0;
  uint16_t used_idx = 0;
};
static_assert(sizeof(VduseVqInflightShmUapi) == 16,
              "VduseVqInflightShmUapi header must match UAPI (16 bytes)");

struct VduseGiovadUapi {
  uint64_t size = 0;
  uint16_t iovad_cache_log_size = 0;
  uint16_t iovad_cpu_cache_pfns = 0;
  uint32_t iovad_num = 0;
  uint8_t iova_isolation : 1;
  uint8_t reserved2 : 7;
  uint8_t reserved3[7] = {};
  uint64_t reserved[2] = {};
};
static_assert(sizeof(VduseGiovadUapi) == 40,
              "VduseGiovadUapi must match vduse_giovad_init_cfg (40 bytes)");

class ShadowVirtq {
 public:
  static constexpr uint32_t kMaxSlots = VduseReconnectLog::kMaxInflightHeads;
  static constexpr uint32_t kWordCount = kMaxSlots / 64;
  static constexpr uint64_t kDefaultDeadTimeoutMs = 60000;

  ShadowVirtq() { reset(); }

  void reset() {
    for (uint32_t w = 0; w < kWordCount; ++w) {
      done_bitmap_[w].store(0, std::memory_order_relaxed);
      post_cb_bitmap_[w].store(0, std::memory_order_relaxed);
    }
    for (uint32_t i = 0; i < kMaxSlots; ++i) {
      written_len_[i].store(0, std::memory_order_relaxed);
      active_call_id_[i].store(0, std::memory_order_relaxed);
      inflight_start_ms_[i].store(0, std::memory_order_relaxed);
      dead_reported_[i].store(0, std::memory_order_relaxed);
    }
    {
      std::lock_guard<std::mutex> lk(post_cb_mu_);
      for (auto &cb : post_publish_cbs_) cb = nullptr;
    }
    {
      std::lock_guard<std::mutex> alk(active_id_mu_);
      active_call_ids_.clear();
      cached_min_call_id_.store(0, std::memory_order_release);
    }
    next_call_id_.store(0, std::memory_order_release);
  }

  // P45-11: Restores monotonic call_id floor on VDUSE reconnect so newly
  // assigned call_ids never regress below pre-crash min_active_call_id.
  void restore_next_call_id(uint64_t min_call_id) {
    uint64_t cur = next_call_id_.load(std::memory_order_acquire);
    while (cur < min_call_id &&
           !next_call_id_.compare_exchange_weak(cur, min_call_id,
                                                std::memory_order_acq_rel,
                                                std::memory_order_acquire)) {
    }
  }
  uint64_t next_call_id() const {
    return next_call_id_.load(std::memory_order_acquire);
  }

  void set_post_publish_cb(uint16_t head, PostReplyCallback cb) {
    if (head >= kMaxSlots || !cb) return;
    {
      std::lock_guard<std::mutex> lk(post_cb_mu_);
      post_publish_cbs_[head] = std::move(cb);
    }
    const uint64_t bit = 1ULL << (head & 63u);
    post_cb_bitmap_[head >> 6].fetch_or(bit, std::memory_order_release);
  }

  void take_post_publish_cbs(const std::vector<VirtqUsedElem> &batch,
                             std::vector<PostReplyCallback> *out) {
    if (!out) return;
    bool any = false;
    for (const auto &elem : batch) {
      const uint32_t h = elem.id;
      if (h < kMaxSlots &&
          (post_cb_bitmap_[h >> 6].load(std::memory_order_acquire) &
           (1ULL << (h & 63u))) != 0) {
        any = true;
        break;
      }
    }
    if (!any) return;
    std::lock_guard<std::mutex> lk(post_cb_mu_);
    for (const auto &elem : batch) {
      const uint32_t h = elem.id;
      if (h >= kMaxSlots) continue;
      const uint64_t bit = 1ULL << (h & 63u);
      if ((post_cb_bitmap_[h >> 6].fetch_and(~bit, std::memory_order_acq_rel) &
           bit) != 0) {
        if (post_publish_cbs_[h]) {
          out->push_back(std::move(post_publish_cbs_[h]));
          post_publish_cbs_[h] = nullptr;
        }
      }
    }
  }

  void discard_post_publish_cbs(const std::vector<VirtqUsedElem> &batch) {
    std::vector<PostReplyCallback> ignored;
    take_post_publish_cbs(batch, &ignored);
  }

  uint64_t register_inflight(uint16_t head, uint64_t now_ms) {
    uint64_t cid = next_call_id_.fetch_add(1, std::memory_order_acq_rel) + 1;
    if (head < kMaxSlots) {
      inflight_start_ms_[head].store(now_ms, std::memory_order_relaxed);
      dead_reported_[head].store(0, std::memory_order_relaxed);
      // P61 (N-P0-14): Atomically maintain ordered active_call_ids_ under
      // active_id_mu_ and publish the authoritative lowest ID into
      // cached_min_call_id_ (eliminating stale-ID pinning race!).
      std::lock_guard<std::mutex> alk(active_id_mu_);
      uint64_t old = active_call_id_[head].exchange(cid, std::memory_order_acq_rel);
      if (old != 0) active_call_ids_.erase(old);
      active_call_ids_.insert(cid);
      cached_min_call_id_.store(*active_call_ids_.begin(),
                                std::memory_order_release);
    }
    return cid;
  }

  void clear_inflight(uint16_t head) {
    if (head < kMaxSlots) {
      inflight_start_ms_[head].store(0, std::memory_order_relaxed);
      dead_reported_[head].store(0, std::memory_order_relaxed);
      std::lock_guard<std::mutex> alk(active_id_mu_);
      uint64_t prev =
          active_call_id_[head].exchange(0, std::memory_order_acq_rel);
      if (prev != 0) {
        active_call_ids_.erase(prev);
        uint64_t next_min =
            active_call_ids_.empty() ? 0ULL : *active_call_ids_.begin();
        cached_min_call_id_.store(next_min, std::memory_order_release);
      }
    }
  }

  // Lock-free worker completion: stores written byte length and atomically sets
  // the slot bit in `done_bitmap_`. Returns true if the caller should wake
  // `complete_fd` (either first bit in its 64-slot word OR notify flag cleared).
  bool mark_complete(uint16_t head, uint32_t written_len) {
    if (head >= kMaxSlots) return false;
    written_len_[head].store(written_len, std::memory_order_relaxed);
    uint64_t bit = 1ULL << (head & 63u);
    uint64_t prev =
        done_bitmap_[head >> 6].fetch_or(bit, std::memory_order_release);
    bool was_notified =
        complete_notified_.exchange(true, std::memory_order_acq_rel);
    return prev == 0 || !was_notified;
  }

  void clear_complete_notified() {
    complete_notified_.store(false, std::memory_order_release);
  }

  // Drains all pending completions across the bitmap into `out` in one batch so
  // the caller can commit all of them to used_ring with a single IRQ injection.
  // P29 (P0-8): When `clear_inflight_now == false`, active_call_id_ is NOT
  // retired until `retire_inflight_batch()` is called AFTER `used_hdr->idx` is
  // published to guest memory!
  size_t drain_completions(std::vector<VirtqUsedElem> *out,
                           bool clear_inflight_now = true) {
    if (!out) return 0;
    size_t count = 0;
    for (uint32_t w = 0; w < kWordCount; ++w) {
      uint64_t mask = done_bitmap_[w].load(std::memory_order_relaxed);
      if (mask == 0) continue;
      mask = done_bitmap_[w].exchange(0, std::memory_order_acq_rel);
      while (mask != 0) {
        uint32_t bit = static_cast<uint32_t>(__builtin_ctzll(mask));
        uint16_t head = static_cast<uint16_t>((w << 6) | bit);
        uint32_t len = written_len_[head].load(std::memory_order_acquire);
        if (clear_inflight_now) {
          clear_inflight(head);
        }
        out->push_back(VirtqUsedElem{head, len});
        count++;
        mask &= (mask - 1);
      }
    }
    if (count > 1) {
      batched_completions_.fetch_add(count, std::memory_order_relaxed);
    }
    return count;
  }

  bool has_pending_completions() const {
    for (uint32_t w = 0; w < kWordCount; ++w) {
      if (done_bitmap_[w].load(std::memory_order_acquire) != 0) return true;
    }
    return false;
  }

  void retire_inflight_batch(const std::vector<VirtqUsedElem> &batch) {
    for (const auto &elem : batch) {
      clear_inflight(static_cast<uint16_t>(elem.id));
    }
  }

  // Returns the lowest currently active call_id (conservative recovery fence),
  // or `next_call_id_` if no requests are currently in flight.
  // P61 (N-P0-14): Lock-free O(1) read of monotonically published minimum from
  // `active_call_ids_` (never races with clear_inflight!).
  uint64_t min_active_call_id() const {
    uint64_t cached = cached_min_call_id_.load(std::memory_order_acquire);
    if (cached != 0) return cached;
    return next_call_id_.load(std::memory_order_acquire);
  }

  // Watchdog scan: detects in-flight heads exceeding `dead_timeout_ms`.
  size_t scan_dead_timeouts(uint64_t dead_timeout_ms, uint64_t now_ms,
                            std::vector<uint16_t> *stuck_heads_out = nullptr) {
    if (dead_timeout_ms == 0) return 0;
    size_t found = 0;
    for (uint32_t i = 0; i < kMaxSlots; ++i) {
      if (active_call_id_[i].load(std::memory_order_acquire) == 0) continue;
      uint64_t start = inflight_start_ms_[i].load(std::memory_order_relaxed);
      if (start > 0 && now_ms >= start && (now_ms - start) >= dead_timeout_ms) {
        uint8_t expected = 0;
        if (dead_reported_[i].compare_exchange_strong(
                expected, 1, std::memory_order_acq_rel)) {
          dead_timeouts_.fetch_add(1, std::memory_order_relaxed);
          if (stuck_heads_out) stuck_heads_out->push_back(static_cast<uint16_t>(i));
          found++;
        }
      }
    }
    return found;
  }

  uint64_t batched_completions() const {
    return batched_completions_.load(std::memory_order_relaxed);
  }
  uint64_t dead_timeouts() const {
    return dead_timeouts_.load(std::memory_order_relaxed);
  }
  void active_inflight_stats(uint64_t now_ms, uint32_t *count_out,
                             uint64_t *max_age_ms_out) const {
    uint32_t cnt = 0;
    uint64_t max_age = 0;
    for (uint32_t i = 0; i < kMaxSlots; ++i) {
      if (active_call_id_[i].load(std::memory_order_acquire) == 0) continue;
      cnt++;
      uint64_t st = inflight_start_ms_[i].load(std::memory_order_relaxed);
      if (st > 0 && now_ms >= st) {
        uint64_t age = now_ms - st;
        if (age > max_age) max_age = age;
      }
    }
    if (count_out) *count_out = cnt;
    if (max_age_ms_out) *max_age_ms_out = max_age;
  }

 private:
  std::atomic<uint64_t> done_bitmap_[kWordCount];
  std::atomic<uint64_t> post_cb_bitmap_[kWordCount];
  std::atomic<uint32_t> written_len_[kMaxSlots];
  std::atomic<uint64_t> active_call_id_[kMaxSlots];
  std::atomic<uint64_t> inflight_start_ms_[kMaxSlots];
  std::atomic<uint8_t> dead_reported_[kMaxSlots];
  std::mutex post_cb_mu_;
  std::array<PostReplyCallback, kMaxSlots> post_publish_cbs_{};
  std::atomic<uint64_t> next_call_id_{0};
  mutable std::mutex active_id_mu_;
  std::set<uint64_t> active_call_ids_;
  mutable std::atomic<uint64_t> cached_min_call_id_{0};
  std::atomic<uint64_t> batched_completions_{0};
  std::atomic<uint64_t> dead_timeouts_{0};
  std::atomic<bool> complete_notified_{false};
};

// P18 (P1-3): R/W VQ separation selector (isolates read/meta queues from
// write/mutate queues when >= 2 request VQs exist, with NUMA-local modulo).
inline uint32_t select_rw_request_vq(uint32_t num_request_queues,
                                     uint32_t first_req_q, uint32_t fuse_opcode,
                                     uint32_t numa_hint = 0) {
  if (num_request_queues <= 1) return first_req_q;
  const uint32_t read_qs = std::max<uint32_t>(1, num_request_queues / 2);
  const uint32_t write_qs = num_request_queues - read_qs;
  const bool is_write_op =
      (fuse_opcode == kFuseOpWrite || fuse_opcode == kFuseOpFlush ||
       fuse_opcode == 20 /*FSYNC*/ || fuse_opcode == 35 /*CREATE*/ ||
       fuse_opcode == 10 /*UNLINK*/ || fuse_opcode == 12 /*RENAME*/ ||
       fuse_opcode == 45 /*RENAME2*/);
  if (is_write_op && write_qs > 0) {
    return first_req_q + read_qs + (numa_hint % write_qs);
  }
  return first_req_q + (numa_hint % read_qs);
}

class VduseReconnectState {
 public:
  VduseReconnectState() = default;
  ~VduseReconnectState() { close(); }

  VduseReconnectState(const VduseReconnectState &) = delete;
  VduseReconnectState &operator=(const VduseReconnectState &) = delete;

  int open(const std::string &path, uint32_t vq_num, bool expect_existing,
           bool *restored_out = nullptr);
  void close();

  void store_avail_idx(uint32_t qidx, uint16_t idx);
  uint16_t load_avail_idx(uint32_t qidx) const;
  void mark_inflight(uint32_t qidx, uint16_t head);
  void clear_inflight(uint32_t qidx, uint16_t head);
  void pre_commit_used(uint32_t qidx, uint16_t last_head, uint16_t new_used,
                       uint16_t batch_len = 1);
  void post_commit_used(uint32_t qidx);
  void reconcile_committed_used(uint32_t qidx, uint16_t actual_used_idx,
                                const VirtqUsedElem *used_ring, uint32_t num);
  void store_min_active_call_id(uint32_t qidx, uint64_t call_id);
  uint64_t load_min_active_call_id(uint32_t qidx) const;
  std::vector<uint16_t> collect_inflight(uint32_t qidx) const;
  void mark_fuse_initialized(bool v, uint32_t flags = 0, uint32_t flags2 = 0);
  bool fuse_initialized() const;
  void load_fuse_init_flags(uint32_t *flags_out, uint32_t *flags2_out) const;
  void reset_all();
  uint32_t generation() const;
  bool is_open() const { return log_ != nullptr; }

 private:
  static uint32_t compute_header_crc32(const VduseReconnectLog &l);
  void update_header_crc32();
  int fd_ = -1;
  VduseReconnectLog *log_ = nullptr;
  size_t map_len_ = 0;
};

// P11-1 / P12-1 / P13 / P15: Real Linux Kernel VDUSE Virtio-FS Device Server.
// Creates a genuine `/dev/vduse/<dev_name>` Virtio-FS (VIRTIO_ID_FS=26) device
// via VDUSE_CREATE_DEV (or reconnects transparently if `/dev/vduse/<dev_name>`
// survived a daemon crash), attaches it to Linux `virtio_vdpa` via `vdpa dev
// add`, translates kernel DMA IOVA descriptors via process-wide ref-counted
// GlobalIotlb + VDUSE UMEM static bounce-buffer registration, tracks inflight
// descriptors for crash replay, and serves live `mount -t virtiofs` requests
// across multi-VQ epoll threads + concurrent Photon coroutines without
// /dev/fuse.
class VduseVirtioFsServer : public IFuseTransport {
 public:
  using AsyncSubmitFn = std::function<void(std::function<void()>)>;

  struct Stats {
    uint64_t requests_total = 0;
    uint64_t control_msgs = 0;
    uint64_t iotlb_misses = 0;
    uint64_t iotlb_evictions = 0;
    uint64_t umem_regions = 0;
    uint64_t irq_injects = 0;
    uint64_t irq_suppressed = 0;
    uint64_t notify_on_empty_irqs = 0;
    uint64_t indirect_descs = 0;
    uint64_t scatter_zero_copy_ops = 0;
    uint64_t inflight_replays = 0;
    uint64_t notifications_sent = 0;
    uint64_t batched_irq_completions = 0;
    uint64_t dead_timeout_warnings = 0;
    uint64_t rw_vq_aligned_ops = 0;
    uint64_t rw_vq_cross_ops = 0;
    uint64_t suspend_events = 0;
    uint64_t set_vq_ready_events = 0;
    uint64_t bytes_in = 0;
    uint64_t bytes_out = 0;
    uint64_t errors = 0;
    bool reconnected = false;
  };

  VduseVirtioFsServer() = default;
  ~VduseVirtioFsServer() override;

  VduseVirtioFsServer(const VduseVirtioFsServer &) = delete;
  VduseVirtioFsServer &operator=(const VduseVirtioFsServer &) = delete;

  int start(const std::string &dev_name, const std::string &fs_tag,
            uint32_t num_request_queues, FuseOpcodeHandler handler,
            bool auto_attach_vdpa = true, std::string *err_out = nullptr,
            AsyncSubmitFn async_submit = nullptr, bool allow_reconnect = true,
            const std::string &reconnect_state_path = "",
            FuseIovHandler iov_handler = nullptr,
            bool enable_notification_queue = false);

  void set_access_policy(bool allow_other, bool allow_root,
                         uint32_t mount_uid) {
    allow_other_ = allow_other;
    allow_root_ = allow_root;
    mount_uid_ = mount_uid;
    if (dispatcher_) {
      dispatcher_->set_access_policy(allow_other, allow_root, mount_uid);
    }
  }
  void set_default_permissions(bool enabled) {
    default_permissions_ = enabled;
    if (dispatcher_) {
      dispatcher_->set_default_permissions(enabled);
    }
  }
  void set_writeback_cache(bool enabled) {
    writeback_cache_ = enabled;
    if (dispatcher_) {
      dispatcher_->set_writeback_cache(enabled);
    }
  }
  void set_posix_acl_enabled(bool enabled) {
    posix_acl_enabled_ = enabled;
    if (dispatcher_) {
      dispatcher_->set_posix_acl_enabled(enabled);
    }
  }
  void set_handle_killpriv(bool enabled) {
    handle_killpriv_ = enabled;
    if (dispatcher_) {
      dispatcher_->set_handle_killpriv(enabled);
    }
  }
  void set_on_init_negotiated(std::function<void(uint32_t, uint32_t)> cb) {
    on_init_negotiated_ = std::move(cb);
    if (dispatcher_) {
      dispatcher_->set_on_init_negotiated(on_init_negotiated_);
    }
  }
  void set_fuse_init_params(const VirtioFsDispatcher::FuseInitParams &params) {
    fuse_init_params_ = params;
    if (dispatcher_) {
      dispatcher_->set_fuse_init_params(params);
    }
  }

  void stop() override;
  // P50 (P0-A14): Non-destructive detach mode (`preserve_device=true`) leaves
  // `/dev/vduse/<dev>` and `vdpa` intact for zero-downtime restart/reconnect.
  void stop(bool preserve_device);
  bool last_drain_clean() const {
    return last_drain_clean_.load(std::memory_order_acquire);
  }
  bool destroy_requested() const {
    return destroy_requested_.load(std::memory_order_acquire);
  }
  void set_on_destroy_callback(std::function<void()> cb) {
    std::lock_guard<std::mutex> lk(destroy_cb_mu_);
    on_destroy_cb_ = std::move(cb);
  }

  FuseTransportKind transport_kind() const override {
    return FuseTransportKind::kVduse;
  }
  std::string transport_endpoint() const override {
    return dev_name_.empty() ? std::string() : ("/dev/vduse/" + dev_name_);
  }
  bool running() const override {
    return running_.load(std::memory_order_acquire);
  }
  FuseTransportStats transport_stats() const override;
  std::string format_vring_diagnostics_json() const override;

  // Actively invalidates guest kernel page cache / dentry cache via Virtio-FS
  // Notification Queue (VIRTIO_FS_F_NOTIFICATION) when negotiated.
  bool notify_inval_inode(uint64_t nodeid, int64_t off, int64_t len) override;
  bool notify_inval_entry(uint64_t parent, std::string_view name) override;
  bool notify_delete(uint64_t parent, uint64_t child,
                     std::string_view name) override;

  // P47-10: Base Virtio feature mask advertised on VDUSE_CREATE_DEV (includes
  // VIRTIO_F_NOTIFY_ON_EMPTY bit 24 matching Linux libvduse / ByteFuse).
  static constexpr uint64_t advertised_base_features() {
    return kVirtioFVersion1 | (1ULL << 33 /*VIRTIO_F_ACCESS_PLATFORM*/) |
           kVirtioFNotifyOnEmpty | kVirtioRingFIndirectDesc |
           kVirtioRingFEventIdx;
  }

  bool reconnected() const { return reconnected_; }
  bool notification_queue_enabled() const override {
    return notify_q_enabled_.load(std::memory_order_acquire);
  }
  bool notify_on_empty_enabled() const {
    return notify_on_empty_enabled_.load(std::memory_order_acquire);
  }
  const std::string &device_name() const { return dev_name_; }
  const std::string &fs_tag() const { return fs_tag_; }
  void set_dead_timeout_ms(uint64_t ms) {
    dead_timeout_ms_.store(ms, std::memory_order_release);
  }
  uint64_t recovery_inflight_remaining() const {
    return recovery_inflight_remaining_.load(std::memory_order_acquire);
  }
  uint64_t global_min_active_call_id() const {
    if (recovery_inflight_remaining_.load(std::memory_order_acquire) > 0) {
      return 1ULL;
    }
    uint64_t min_id = UINT64_MAX;
    for (const auto &vq : vqs_) {
      if (!vq) continue;
      uint64_t cid = vq->shadow.min_active_call_id();
      if (cid > 0 && cid < min_id) min_id = cid;
    }
    return (min_id == UINT64_MAX) ? 0ULL : min_id;
  }
  Stats stats() const;

 private:
  struct VqRuntime {
    VqRuntime() {
      for (auto &f : recovery_head_flags) {
        f.store(0, std::memory_order_relaxed);
      }
    }
    uint32_t index = 0;
    uint32_t num = 0;
    std::atomic<uint32_t> num_atomic{0};
    uint64_t desc_addr = 0;
    uint64_t driver_addr = 0;
    uint64_t device_addr = 0;
    uint16_t last_avail_idx = 0;
    std::atomic<uint16_t> avail_idx_snapshot{0};
    uint16_t signalled_used = 0;
    bool signalled_used_valid = false;
    std::atomic<uint32_t> inuse{0};
    std::atomic<uint64_t> completed_total{0};
    std::atomic<bool> inuse_cap_blocked{false};
    std::atomic<bool> ready{false};
    std::atomic<bool> quiescing{false};
    int kick_fd = -1;
    int complete_fd = -1;
    mutable std::mutex info_mu;
    std::mutex used_mu;
    ShadowVirtq shadow;
    std::vector<uint16_t> pending_replay_heads;
    std::array<std::atomic<uint8_t>, VduseReconnectLog::kMaxInflightHeads>
        recovery_head_flags{};
    std::thread kick_thread;
  };

  uint64_t effective_min_active_call_id(uint32_t qidx) const;
  void persist_min_active_call_id(uint32_t qidx);
  void finish_recovery_head(VqRuntime &vq, uint16_t head);

  void ctrl_event_loop();
  void vq_event_loop(uint32_t qidx);
  void handle_control_request();
  void handle_vq_kick(uint32_t qidx);
  void flush_shadow_completions(uint32_t qidx);
  void maybe_inject_irq_for_vq(VqRuntime &vq, uint32_t qidx,
                               const VirtqAvailHeader *avail_hdr,
                               const uint16_t *used_event_ptr, bool ev_idx,
                               uint16_t old_used, uint16_t new_used);
  void arm_vq_avail_event(uint32_t qidx);
  void refresh_all_vq_info(bool preserve_avail_idx = false);
  void refresh_negotiated_features();
  void drain_in_flight(int32_t self_qidx = -1);

  // P50 (P0-A15): Independent shared lifetime state so async Photon workers
  // that outlive a 5-second drain timeout NEVER UAF a destroyed server.
  struct AsyncLifecycle {
    std::atomic<bool> alive{true};
    std::atomic<uint64_t> in_flight{0};
    std::mutex cv_mu;
    std::condition_variable cv;
    std::shared_mutex post_mu;
    void dec_inflight(uint64_t n = 1) {
      uint64_t prev = in_flight.fetch_sub(n, std::memory_order_acq_rel);
      if (prev <= n) {
        std::lock_guard<std::mutex> lk(cv_mu);
        cv.notify_all();
      }
    }
  };
  bool send_notification_payload(int32_t notify_code, const void *payload,
                                 size_t payload_len, bool allow_queue = true);
  void drain_pending_notifications();
  struct PendingNotify {
    int32_t code = 0;
    std::string payload;
  };
  static constexpr size_t kMaxPendingNotifies = 256;
  bool resolve_vduse_desc_chain(const VirtqDesc *descs, uint32_t num,
                                uint16_t head,
                                std::vector<struct iovec> *in_iovs,
                                std::vector<struct iovec> *out_iovs,
                                std::vector<IotlbRegionPtr> *out_pins);
  static int run_vdpa_cmd(const std::vector<std::string> &args);

  void register_telemetry_provider();
  void unregister_telemetry_provider();

  std::string dev_name_;
  std::string fs_tag_;
  uint32_t vq_num_ = 2;
  uint64_t iotlb_dev_id_ = 0;
  uint64_t telemetry_provider_id_ = 0;
  bool vdpa_attached_ = false;
  bool dev_created_ = false;
  bool reconnected_ = false;
  bool advertise_notify_q_ = false;
  VduseReconnectState reconnect_state_;

  int ctrl_fd_ = -1;
  int dev_fd_ = -1;
  int stop_fd_ = -1;

  std::shared_ptr<VirtioFsDispatcher> dispatcher_;
  std::shared_ptr<AsyncLifecycle> async_life_ =
      std::make_shared<AsyncLifecycle>();
  std::atomic<bool> last_drain_clean_{true};
  bool allow_other_ = true;
  bool allow_root_ = false;
  bool default_permissions_ = false;
  bool writeback_cache_ = false;
  bool posix_acl_enabled_ = false;
  bool handle_killpriv_ = false;
  std::function<void(uint32_t, uint32_t)> on_init_negotiated_;
  VirtioFsDispatcher::FuseInitParams fuse_init_params_;
  uint32_t mount_uid_ = 0;
  mutable std::shared_mutex fuse_init_rwlock_;
  AsyncSubmitFn async_submit_;
  std::vector<std::shared_ptr<VqRuntime>> vqs_;

  std::atomic<bool> running_{false};
  std::atomic<bool> accepting_{false};
  std::atomic<bool> event_idx_enabled_{false};
  std::atomic<bool> notify_q_enabled_{false};
  std::atomic<bool> notify_on_empty_enabled_{false};
  std::atomic<uint64_t> in_flight_{0};
  std::atomic<uint64_t> recovery_inflight_remaining_{0};
  std::thread ctrl_thread_;

  std::atomic<uint64_t> control_msgs_{0};
  std::atomic<uint64_t> iotlb_evictions_{0};
  std::atomic<uint64_t> umem_regions_{0};
  std::atomic<uint64_t> irq_injects_{0};
  std::atomic<uint64_t> irq_suppressed_{0};
  std::atomic<uint64_t> notify_on_empty_irqs_{0};
  std::atomic<uint64_t> indirect_descs_{0};
  std::atomic<uint64_t> inflight_replays_{0};
  std::atomic<uint64_t> notifications_sent_{0};
  std::atomic<uint64_t> dead_timeout_ms_{ShadowVirtq::kDefaultDeadTimeoutMs};
  std::atomic<uint64_t> dead_timeout_warnings_{0};
  std::atomic<uint64_t> rw_vq_aligned_ops_{0};
  std::atomic<uint64_t> rw_vq_cross_ops_{0};
  std::mutex pending_notify_mu_;
  std::deque<PendingNotify> pending_notifies_;
  std::atomic<uint64_t> notify_queued_total_{0};
  std::atomic<uint64_t> notify_dropped_total_{0};
  std::atomic<bool> reconnect_state_open_failed_{false};
  std::atomic<uint64_t> suspend_events_{0};
  std::atomic<uint64_t> set_vq_ready_events_{0};
  std::atomic<bool> suspended_{false};
  std::atomic<bool> destroy_requested_{false};
  std::mutex destroy_cb_mu_;
  std::function<void()> on_destroy_cb_;
};

}  // namespace virtiofs
}  // namespace OssFileSystem

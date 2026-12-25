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

#include "common/virtiofs_transport.h"

#include "common/ebpf_fuse_tracer.h"
#include "metric/metrics_server.h"

namespace OssFileSystem {
namespace virtiofs {

namespace {
constexpr size_t kMaxFuseRequestBytes = 16ULL * 1024 * 1024;

// P45-5: Overflow-safe bounded iovec byte summation rejecting integer overflow,
// exceeding `max_bytes`, or any non-zero-length iovec with null `iov_base`.
bool sum_iovs_bounded(const struct iovec *iov, int iovcnt, size_t max_bytes,
                      size_t *total_out) {
  if (iovcnt < 0 || (iovcnt > 0 && !iov)) return false;
  size_t total = 0;
  for (int i = 0; i < iovcnt; ++i) {
    if (iov[i].iov_len > 0 && iov[i].iov_base == nullptr) return false;
    if (iov[i].iov_len > max_bytes || total > max_bytes - iov[i].iov_len) {
      return false;
    }
    total += iov[i].iov_len;
  }
  if (total_out) *total_out = total;
  return true;
}

thread_local VirtioRequestExecContext *g_tls_virtio_req_exec_ctx = nullptr;
}  // namespace

VirtioRequestExecContext *take_current_request_exec_ctx() {
  VirtioRequestExecContext *ctx = g_tls_virtio_req_exec_ctx;
  g_tls_virtio_req_exec_ctx = nullptr;
  return ctx;
}

ScopedVirtioRequestExecContext::ScopedVirtioRequestExecContext(
    VirtioRequestExecContext *ctx)
    : prev_(g_tls_virtio_req_exec_ctx) {
  g_tls_virtio_req_exec_ctx = ctx;
}

ScopedVirtioRequestExecContext::~ScopedVirtioRequestExecContext() {
  g_tls_virtio_req_exec_ctx = prev_;
}

size_t write_notify_message_to_iovs(const struct iovec *iov, int iovcnt,
                                           int32_t notify_code,
                                           const void *payload,
                                           size_t payload_len) {
  constexpr size_t kNotifyHdrSize = sizeof(uint32_t) * 2 + sizeof(uint64_t);
  if (iovcnt <= 0 || !iov) return 0;
  if (payload_len > 0 && !payload) return 0;
  if (payload_len > kMaxFuseRequestBytes - kNotifyHdrSize) return 0;
  size_t cap = 0;
  if (!sum_iovs_bounded(iov, iovcnt, kMaxFuseRequestBytes, &cap)) return 0;
  const size_t total = kNotifyHdrSize + payload_len;
  if (cap < total) return 0;
  struct {
    uint32_t len;
    int32_t error;
    uint64_t unique;
  } hdr{static_cast<uint32_t>(total), notify_code, 0ULL};
  static_assert(sizeof(hdr) == 16, "notify header must be 16 bytes");

  int idx = 0;
  size_t iov_off = 0;
  size_t written = 0;
  auto push = [&](const uint8_t *src, size_t n) {
    size_t pos = 0;
    while (pos < n && idx < iovcnt) {
      size_t avail = iov[idx].iov_len - iov_off;
      size_t take = std::min(avail, n - pos);
      if (take > 0) {
        std::memcpy(static_cast<uint8_t *>(iov[idx].iov_base) + iov_off,
                    src + pos, take);
        iov_off += take;
        pos += take;
        written += take;
      }
      if (iov_off == iov[idx].iov_len) {
        idx++;
        iov_off = 0;
      }
    }
  };
  push(reinterpret_cast<const uint8_t *>(&hdr), sizeof(hdr));
  if (payload && payload_len > 0) {
    push(static_cast<const uint8_t *>(payload), payload_len);
  }
  return written;
}

FuseOpcodeClass classify_fuse_opcode(uint32_t opcode) {
  switch (opcode) {
    case kFuseOpInit:
    case kFuseOpInterrupt:
    case kFuseOpDestroy:
    case 41:  // FUSE_NOTIFY_REPLY (P37-19: control response, never throttled)
      return FuseOpcodeClass::kControlBypass;
    case kFuseOpForget:
    case kFuseOpBatchForget:
    case kFuseOpRelease:
    case kFuseOpReleasedir:
    case kFuseOpFlush:
      return FuseOpcodeClass::kOrderedNonReject;
    default:
      return FuseOpcodeClass::kNormalIo;
  }
}

bool VhostQosWaitRegistry::register_waiter(uint64_t transport_id,
                                           uint32_t vring_idx, WakeFn wake_fn,
                                           bool mount_local_only) {
  if (!wake_fn) return false;
  std::lock_guard<std::mutex> lk(mu_);
  for (auto &e : queue_) {
    if (e.transport_id == transport_id && e.vring_idx == vring_idx) {
      e.wake_fn = std::move(wake_fn);
      e.mount_local_only = mount_local_only;
      pending_count_.store(queue_.size(), std::memory_order_seq_cst);
      return false;
    }
  }
  queue_.push_back(WaitEntry{transport_id, vring_idx, std::move(wake_fn),
                             mount_local_only});
  ++enqueued_total_;
  pending_count_.store(queue_.size(), std::memory_order_seq_cst);
  return true;
}

bool VhostQosWaitRegistry::unregister_waiter(uint64_t transport_id,
                                             uint32_t vring_idx) {
  if (pending_count_.load(std::memory_order_seq_cst) == 0) return false;
  std::lock_guard<std::mutex> lk(mu_);
  for (auto it = queue_.begin(); it != queue_.end(); ++it) {
    if (it->transport_id == transport_id && it->vring_idx == vring_idx) {
      queue_.erase(it);
      ++unregistered_total_;
      pending_count_.store(queue_.size(), std::memory_order_seq_cst);
      return true;
    }
  }
  return false;
}

size_t VhostQosWaitRegistry::unregister_queued_for_transport(
    uint64_t transport_id) {
  std::lock_guard<std::mutex> lk(mu_);
  size_t removed = 0;
  for (auto it = queue_.begin(); it != queue_.end();) {
    if (it->transport_id == transport_id) {
      it = queue_.erase(it);
      ++removed;
    } else {
      ++it;
    }
  }
  unregistered_total_ += removed;
  pending_count_.store(queue_.size(), std::memory_order_seq_cst);
  return removed;
}

size_t VhostQosWaitRegistry::unregister_transport(uint64_t transport_id) {
  const auto self_tid = std::this_thread::get_id();
  std::unique_lock<std::mutex> lk(mu_);
  size_t removed = 0;
  for (auto it = queue_.begin(); it != queue_.end();) {
    if (it->transport_id == transport_id) {
      it = queue_.erase(it);
      ++removed;
    } else {
      ++it;
    }
  }
  unregistered_total_ += removed;
  pending_count_.store(queue_.size(), std::memory_order_seq_cst);
  wake_done_cv_.wait(lk, [&]() {
    for (const auto &aw : active_wakes_) {
      if (aw.transport_id == transport_id && aw.tid != self_tid) {
        return false;
      }
    }
    return true;
  });
  return removed;
}

bool VhostQosWaitRegistry::wake_one(uint64_t releasing_transport_id) {
  if (pending_count_.load(std::memory_order_seq_cst) == 0) return false;
  WaitEntry chosen;
  const auto self_tid = std::this_thread::get_id();
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (queue_.empty()) {
      pending_count_.store(0, std::memory_order_seq_cst);
      return false;
    }
    auto it = queue_.end();
    for (auto cur = queue_.begin(); cur != queue_.end(); ++cur) {
      if (!cur->mount_local_only ||
          (releasing_transport_id != 0 &&
           cur->transport_id == releasing_transport_id)) {
        it = cur;
        break;
      }
    }
    if (it == queue_.end()) return false;
    chosen = std::move(*it);
    queue_.erase(it);
    pending_count_.store(queue_.size(), std::memory_order_seq_cst);
    ++woken_total_;
    if (releasing_transport_id != 0 && chosen.transport_id != 0 &&
        releasing_transport_id != chosen.transport_id) {
      ++cross_mount_wakes_;
    }
    active_wakes_.push_back(ActiveWake{chosen.transport_id, self_tid});
  }
  struct ActiveWakeGuard {
    VhostQosWaitRegistry *self;
    uint64_t tid_key;
    std::thread::id thr_id;
    ~ActiveWakeGuard() {
      {
        std::lock_guard<std::mutex> lk(self->mu_);
        for (auto it = self->active_wakes_.begin();
             it != self->active_wakes_.end(); ++it) {
          if (it->transport_id == tid_key && it->tid == thr_id) {
            self->active_wakes_.erase(it);
            break;
          }
        }
      }
      self->wake_done_cv_.notify_all();
    }
  } active_guard{this, chosen.transport_id, self_tid};

  if (chosen.wake_fn) {
    chosen.wake_fn();
  }
  return true;
}

size_t VhostQosWaitRegistry::wake_all_for_transport(uint64_t transport_id) {
  if (pending_count_.load(std::memory_order_seq_cst) == 0) return 0;
  std::vector<WaitEntry> to_wake;
  const auto self_tid = std::this_thread::get_id();
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = queue_.begin(); it != queue_.end();) {
      if (it->transport_id == transport_id) {
        to_wake.push_back(std::move(*it));
        it = queue_.erase(it);
      } else {
        ++it;
      }
    }
    pending_count_.store(queue_.size(), std::memory_order_seq_cst);
    if (to_wake.empty()) return 0;
    woken_total_ += to_wake.size();
    active_wakes_.push_back(ActiveWake{transport_id, self_tid});
  }
  struct ActiveWakeGuard {
    VhostQosWaitRegistry *self;
    uint64_t tid_key;
    std::thread::id thr_id;
    ~ActiveWakeGuard() {
      {
        std::lock_guard<std::mutex> lk(self->mu_);
        for (auto it = self->active_wakes_.begin();
             it != self->active_wakes_.end(); ++it) {
          if (it->transport_id == tid_key && it->tid == thr_id) {
            self->active_wakes_.erase(it);
            break;
          }
        }
      }
      self->wake_done_cv_.notify_all();
    }
  } active_guard{this, transport_id, self_tid};

  for (auto &e : to_wake) {
    if (e.wake_fn) e.wake_fn();
  }
  return to_wake.size();
}

size_t VhostQosWaitRegistry::pending_count() const {
  return pending_count_.load(std::memory_order_acquire);
}

VhostQosWaitRegistry::Stats VhostQosWaitRegistry::stats() const {
  std::lock_guard<std::mutex> lk(mu_);
  Stats s;
  s.pending_waiters = queue_.size();
  s.enqueued_total = enqueued_total_;
  s.woken_total = woken_total_;
  s.cross_mount_wakes = cross_mount_wakes_;
  s.unregistered_total = unregistered_total_;
  return s;
}

void VhostQosWaitRegistry::clear_for_test() {
  const auto self_tid = std::this_thread::get_id();
  std::unique_lock<std::mutex> lk(mu_);
  queue_.clear();
  pending_count_.store(0, std::memory_order_seq_cst);
  enqueued_total_ = 0;
  woken_total_ = 0;
  cross_mount_wakes_ = 0;
  unregistered_total_ = 0;
  wake_done_cv_.wait(lk, [&]() {
    for (const auto &aw : active_wakes_) {
      if (aw.tid != self_tid) return false;
    }
    return true;
  });
}

VhostInflightQos::AdmitResult VhostInflightQos::try_acquire(
    uint32_t opcode, bool *counted_out, bool *global_limit_hit_out) {
  if (counted_out) *counted_out = false;
  if (global_limit_hit_out) *global_limit_hit_out = false;
  // P61 (N-P0-15): Check unmounting BEFORE kControlBypass for FUSE_INIT so a
  // tearing-down mount never admits a new FUSE_INIT handshake!
  if (is_unmounting() && opcode == kFuseOpInit) {
    unmount_rejects_.fetch_add(1, std::memory_order_relaxed);
    return AdmitResult::kUnmounting;
  }
  FuseOpcodeClass cls = classify_fuse_opcode(opcode);
  if (cls == FuseOpcodeClass::kControlBypass ||
      cls == FuseOpcodeClass::kOrderedNonReject) {
    bypass_admitted_.fetch_add(1, std::memory_order_relaxed);
    return AdmitResult::kAdmitted;
  }
  if (is_unmounting()) {
    unmount_rejects_.fetch_add(1, std::memory_order_relaxed);
    return AdmitResult::kUnmounting;
  }
  uint64_t mlim = mount_limit_.load(std::memory_order_acquire);
  uint64_t cur_m = mount_inflight_.fetch_add(1, std::memory_order_seq_cst) + 1;
  if (cur_m > mlim) {
    mount_inflight_.fetch_sub(1, std::memory_order_seq_cst);
    backpressure_events_.fetch_add(1, std::memory_order_relaxed);
    return AdmitResult::kBackpressure;
  }
  uint64_t glim = global_limit_value().load(std::memory_order_acquire);
  uint64_t cur_g =
      global_inflight_counter().fetch_add(1, std::memory_order_seq_cst) + 1;
  if (cur_g > glim) {
    global_inflight_counter().fetch_sub(1, std::memory_order_seq_cst);
    mount_inflight_.fetch_sub(1, std::memory_order_seq_cst);
    backpressure_events_.fetch_add(1, std::memory_order_relaxed);
    if (global_limit_hit_out) *global_limit_hit_out = true;
    return AdmitResult::kBackpressure;
  }
  if (counted_out) *counted_out = true;
  admitted_.fetch_add(1, std::memory_order_relaxed);
  return AdmitResult::kAdmitted;
}

VhostInflightQos::Stats VhostInflightQos::stats() const {
    Stats s;
    s.mount_inflight = mount_inflight_.load(std::memory_order_acquire);
    s.global_inflight =
        global_inflight_counter().load(std::memory_order_acquire);
    s.mount_limit = mount_limit_.load(std::memory_order_acquire);
    s.global_limit = global_limit_value().load(std::memory_order_acquire);
    s.admitted = admitted_.load(std::memory_order_relaxed);
    s.bypass_admitted = bypass_admitted_.load(std::memory_order_relaxed);
    s.backpressure_events =
        backpressure_events_.load(std::memory_order_relaxed);
    s.unmount_rejects = unmount_rejects_.load(std::memory_order_relaxed);
    s.unmounting = unmounting_.load(std::memory_order_acquire);
    return s;
  }

VduseProbeInfo probe_vduse_kernel() {
  VduseProbeInfo info;
  struct stat st {};
  info.control_dev_present = (::stat("/dev/vduse/control", &st) == 0);
  if (!info.control_dev_present) return info;
  int fd = ::open("/dev/vduse/control", O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    info.probe_errno = errno;
    return info;
  }
  uint64_t ver = 0;
  if (::ioctl(fd, kVduseGetApiVersionIoctl, &ver) == 0) {
    info.control_dev_accessible = true;
    info.api_version = ver;
  } else {
    info.probe_errno = errno;
  }
  ::close(fd);
  return info;
}

size_t VirtioFsDispatcher::process_virtqueue_request(
    const struct iovec *in_iov, int in_cnt, const struct iovec *out_iov,
    int out_cnt, uint32_t slot_id, PostReplyCallback *post_publish_cb_out,
    bool is_replay) {
    if (post_publish_cb_out) *post_publish_cb_out = nullptr;
    if (is_replay) {
      replay_requests_total_.fetch_add(1, std::memory_order_relaxed);
    }
    const uint64_t t_trace_start = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    // P45-5: Overflow-safe bounded iovec summation rejecting wraparound,
    // >16 MiB frames, and any iov with iov_len > 0 && iov_base == nullptr.
    size_t out_total = 0;
    if (!sum_iovs_bounded(out_iov, out_cnt, kMaxFuseRequestBytes, &out_total)) {
      errors_.fetch_add(1, std::memory_order_relaxed);
      return 0;
    }
    size_t in_total = 0;
    if (!sum_iovs_bounded(in_iov, in_cnt, kMaxFuseRequestBytes, &in_total) ||
        in_total < sizeof(FuseInHeader)) {
      errors_.fetch_add(1, std::memory_order_relaxed);
      return 0;
    }

    // Parse the 40-byte FuseInHeader directly from in_iov without flattening
    // multi-page write payloads upfront.
    FuseInHeader in_hdr{};
    if (in_cnt >= 1 && in_iov[0].iov_len >= sizeof(FuseInHeader)) {
      std::memcpy(&in_hdr, in_iov[0].iov_base, sizeof(FuseInHeader));
    } else {
      copy_from_iovs(in_iov, in_cnt, 0, &in_hdr, sizeof(FuseInHeader));
    }
    // P37-18: Validate in_hdr.len and enforce 16 MiB max request size BEFORE
    // allocating scratch buffers or dispatching into handlers!
    if (in_hdr.len < sizeof(FuseInHeader) || in_hdr.len > in_total ||
        in_total > kMaxFuseRequestBytes) {
      errors_.fetch_add(1, std::memory_order_relaxed);
      if (out_total >= sizeof(FuseOutHeader)) {
        FuseOutHeader out_hdr{};
        out_hdr.unique = in_hdr.unique;
        out_hdr.error = -EINVAL;
        out_hdr.len = static_cast<uint32_t>(sizeof(FuseOutHeader));
        return write_to_iovs(out_iov, out_cnt, &out_hdr, sizeof(FuseOutHeader),
                             nullptr, 0);
      }
      return 0;
    }
    // P69 (G63-P1-15): Strip Linux FUSE 7.38+ trailing extensions (`total_extlen`
    // in 8-byte units) cleanly so downstream payload handlers never misparse
    // extension bytes as path/xattr data.
    const size_t raw_payload_len =
        static_cast<size_t>(in_hdr.len) - sizeof(FuseInHeader);
    const size_t ext_bytes = static_cast<size_t>(in_hdr.total_extlen) * 8ULL;
    if (ext_bytes > raw_payload_len) {
      errors_.fetch_add(1, std::memory_order_relaxed);
      if (out_total >= sizeof(FuseOutHeader)) {
        FuseOutHeader out_hdr{};
        out_hdr.unique = in_hdr.unique;
        out_hdr.error = -EINVAL;
        out_hdr.len = static_cast<uint32_t>(sizeof(FuseOutHeader));
        return write_to_iovs(out_iov, out_cnt, &out_hdr, sizeof(FuseOutHeader),
                             nullptr, 0);
      }
      return 0;
    }
    const size_t in_payload_len = raw_payload_len - ext_bytes;
    VirtioRequestExecContext exec_ctx{slot_id, nullptr};
    auto finish_post_publish = [&]() {
      if (exec_ctx.post_publish_cb) {
        if (post_publish_cb_out) {
          *post_publish_cb_out = std::move(exec_ctx.post_publish_cb);
        } else {
          exec_ctx.post_publish_cb();
        }
      }
    };

    // P26 (P0-7) + P29 (NEW-P0-5) + P37-20: Enforce allow_other / allow_root /
    // mount_uid access policy BEFORE the zero-copy FUSE_READ/FUSE_WRITE path:
    //  1) Control & FD-teardown ops (INIT/DESTROY/INTERRUPT/FORGET/BATCH_FORGET/
    //     NOTIFY_REPLY/RELEASE/RELEASEDIR) are always exempt.
    //  2) Kernel writeback/flush/fsync (`uid == 0` on WRITE/FLUSH/FSYNC/FSYNCDIR)
    //     is ALWAYS exempt even when `!allow_root` so non-root mounts never
    //     reject kernel dirty-page writeback with -EACCES!
    //  3) When `allow_root=true`, ONLY `mount_uid` and `uid == 0` are permitted
    //     (never allowing arbitrary third-party non-root UIDs on READ/WRITE!).
    const bool allow_other = allow_other_.load(std::memory_order_acquire);
    const bool allow_root = allow_root_.load(std::memory_order_acquire);
    auto is_always_exempt_op = [](uint32_t op) -> bool {
      return op == kFuseOpInit || op == kFuseOpDestroy ||
             op == kFuseOpInterrupt || op == kFuseOpForget ||
             op == kFuseOpBatchForget || op == 41 /* FUSE_NOTIFY_REPLY */ ||
             op == 18 /* FUSE_RELEASE */ || op == 29 /* FUSE_RELEASEDIR */;
    };
    auto is_kernel_writeback_op = [](uint32_t op) -> bool {
      // P69 (G63-P1-15): Also exempt uid==0 kernel pagecache readahead /
      // directory readahead (READ/READDIR/READDIRPLUS) alongside writeback.
      return op == kFuseOpWrite || op == kFuseOpRead ||
             op == 28 /* FUSE_READDIR */ || op == 44 /* FUSE_READDIRPLUS */ ||
             op == 25 /* FUSE_FLUSH */ ||
             op == 20 /* FUSE_FSYNC */ || op == 30 /* FUSE_FSYNCDIR */;
    };
    const bool kernel_wb_exempt =
        (in_hdr.uid == 0 && is_kernel_writeback_op(in_hdr.opcode));
    const bool access_denied =
        !allow_other && !is_always_exempt_op(in_hdr.opcode) &&
        !kernel_wb_exempt &&
        in_hdr.uid != mount_uid_.load(std::memory_order_acquire) &&
        !(allow_root && in_hdr.uid == 0);
    if (access_denied && out_total >= sizeof(FuseOutHeader)) {
      FuseOutHeader out_hdr{};
      out_hdr.unique = in_hdr.unique;
      out_hdr.error = -EACCES;
      out_hdr.len = static_cast<uint32_t>(sizeof(FuseOutHeader));
      size_t written = write_to_iovs(out_iov, out_cnt, &out_hdr,
                                     sizeof(FuseOutHeader), nullptr, 0);
      requests_total_.fetch_add(1, std::memory_order_relaxed);
      global_virtiofs_requests_total().fetch_add(1, std::memory_order_relaxed);
      bytes_in_.fetch_add(in_total, std::memory_order_relaxed);
      bytes_out_.fetch_add(written, std::memory_order_relaxed);
      errors_.fetch_add(1, std::memory_order_relaxed);
      return written;
    }

    // P65 (G63-P0-23): Enforce `require_init_before_ops_` BEFORE the zero-copy
    // `iov_handler_` fast path so pre-INIT FUSE_READ/FUSE_WRITE cannot bypass
    // session initialization!
    if (require_init_before_ops_.load(std::memory_order_acquire) &&
        !initialized_.load(std::memory_order_acquire) &&
        in_hdr.opcode != kFuseOpInit && in_hdr.opcode != kFuseOpDestroy &&
        in_hdr.opcode != kFuseOpForget &&
        in_hdr.opcode != kFuseOpBatchForget) {
      if (allow_stateless_reconnect_.load(std::memory_order_acquire)) {
        initialized_.store(true, std::memory_order_release);
      } else if (out_total >= sizeof(FuseOutHeader)) {
        FuseOutHeader out_hdr{};
        out_hdr.unique = in_hdr.unique;
        out_hdr.error = -EPROTO;
        out_hdr.len = static_cast<uint32_t>(sizeof(FuseOutHeader));
        size_t written = write_to_iovs(out_iov, out_cnt, &out_hdr,
                                       sizeof(FuseOutHeader), nullptr, 0);
        requests_total_.fetch_add(1, std::memory_order_relaxed);
        global_virtiofs_requests_total().fetch_add(1, std::memory_order_relaxed);
        bytes_in_.fetch_add(in_total, std::memory_order_relaxed);
        bytes_out_.fetch_add(written, std::memory_order_relaxed);
        errors_.fetch_add(1, std::memory_order_relaxed);
        transport_errors_.fetch_add(1, std::memory_order_relaxed);
        return written;
      } else {
        errors_.fetch_add(1, std::memory_order_relaxed);
        return 0;
      }
    }

    // Zero-staging-copy scatter-gather fast path for FUSE_READ / FUSE_WRITE
    // (or any opcode accepted by `iov_handler_`) directly over guest DMA pages.
    if (iov_handler_ &&
        (in_hdr.opcode == kFuseOpRead || in_hdr.opcode == kFuseOpWrite) &&
        out_total >= sizeof(FuseOutHeader)) {
      struct iovec in_stack[64];
      std::vector<struct iovec> in_heap;
      const struct iovec *in_pl = nullptr;
      int in_pl_cnt = slice_iovs_skip(in_iov, in_cnt, sizeof(FuseInHeader),
                                      in_stack, 64, &in_heap, &in_pl);

      struct iovec out_stack[64];
      std::vector<struct iovec> out_heap;
      const struct iovec *out_pl = nullptr;
      int out_pl_cnt = slice_iovs_skip(out_iov, out_cnt, sizeof(FuseOutHeader),
                                       out_stack, 64, &out_heap, &out_pl);

      size_t out_payload_cap = out_total - sizeof(FuseOutHeader);
      size_t out_payload_len = 0;
      int rc = -EAGAIN;
      try {
        ScopedVirtioRequestExecContext ctx_guard(&exec_ctx);
        rc = iov_handler_(in_hdr, in_pl, in_pl_cnt, in_payload_len, out_pl,
                          out_pl_cnt, out_payload_cap, &out_payload_len);
      } catch (const std::bad_alloc &) {
        rc = -ENOMEM;
        out_payload_len = 0;
      }
      if (rc != -EAGAIN) {
        if (rc == 0 && out_payload_len > out_payload_cap) {
          out_overflows_.fetch_add(1, std::memory_order_relaxed);
          rc = -ERANGE;
          out_payload_len = 0;
        }
        if (rc < 0) out_payload_len = 0;
        // P69 (G63-P1-15): Clamp out-of-range Linux errno values (>0 or <-4095).
        if (rc > 0 || rc < -4095) {
          rc = -EIO;
          out_payload_len = 0;
        }

        FuseOutHeader out_hdr{};
        out_hdr.unique = in_hdr.unique;
        out_hdr.error = rc;
        out_hdr.len =
            static_cast<uint32_t>(sizeof(FuseOutHeader) + out_payload_len);
        write_to_iovs(out_iov, out_cnt, &out_hdr, sizeof(FuseOutHeader),
                      nullptr, 0);
        size_t written = sizeof(FuseOutHeader) + out_payload_len;
        const uint64_t req_seq =
            requests_total_.fetch_add(1, std::memory_order_relaxed);
        global_virtiofs_requests_total().fetch_add(1,
                                                   std::memory_order_relaxed);
        bytes_in_.fetch_add(in_total, std::memory_order_relaxed);
        bytes_out_.fetch_add(written, std::memory_order_relaxed);
        if (in_pl_cnt > 1 || out_pl_cnt > 1) {
          scatter_zero_copy_ops_.fetch_add(1, std::memory_order_relaxed);
        }
        if ((req_seq & 63u) == 0u) {
          const uint64_t t_trace_end = static_cast<uint64_t>(
              std::chrono::duration_cast<std::chrono::microseconds>(
                  std::chrono::steady_clock::now().time_since_epoch())
                  .count());
          FuseFiveStageSample fs_sample{};
          fs_sample.unique_id = in_hdr.unique;
          fs_sample.opcode = in_hdr.opcode;
          fs_sample.t_start_us = t_trace_start;
          fs_sample.t_init_us = t_trace_start;
          fs_sample.t_issue_us = t_trace_start;
          fs_sample.t_finish_us = t_trace_end;
          fs_sample.t_end_us = t_trace_end;
          KernelFuseTracer::global().record_sample(fs_sample);
        }
        auto is_expected_negative_lookup = [](uint32_t op, int err) -> bool {
          if (err == -ENOENT &&
              (op == kFuseOpLookup || op == kFuseOpGetattr || op == 22 /*GETXATTR*/)) {
            return true;
          }
          if (err == -ENODATA && op == 22 /*GETXATTR*/) {
            return true;
          }
          if (err == -ENXIO && op == 46 /*FUSE_LSEEK*/) {
            return true;
          }
          return false;
        };
        if (rc < 0) {
          errors_.fetch_add(1, std::memory_order_relaxed);
          if (!is_expected_negative_lookup(in_hdr.opcode, rc)) {
            transport_errors_.fetch_add(1, std::memory_order_relaxed);
          }
        }
        finish_post_publish();
        return written;
      }
      exec_ctx.post_publish_cb = nullptr;
    }

    // P23 (P0-3) + P26 (P0-7): Always snapshot non-zero-copy control/metadata
    // requests out of guest DMA memory into a pooled local buffer, guarding
    // against malloc/borrow_buf OOM instead of dereferencing nullptr.
    PooledRawBuf in_scratch = borrow_buf(in_total);
    if (!in_scratch.data) {
      errors_.fetch_add(1, std::memory_order_relaxed);
      if (out_total >= sizeof(FuseOutHeader)) {
        FuseOutHeader out_hdr{};
        out_hdr.unique = in_hdr.unique;
        out_hdr.error = -ENOMEM;
        out_hdr.len = static_cast<uint32_t>(sizeof(FuseOutHeader));
        return write_to_iovs(out_iov, out_cnt, &out_hdr, sizeof(FuseOutHeader),
                             nullptr, 0);
      }
      return 0;
    }
    if (in_cnt == 1) {
      std::memcpy(in_scratch.data, in_iov[0].iov_base, in_total);
    } else {
      size_t off = 0;
      for (int i = 0; i < in_cnt; ++i) {
        std::memcpy(in_scratch.data + off, in_iov[i].iov_base,
                    in_iov[i].iov_len);
        off += in_iov[i].iov_len;
      }
    }
    const uint8_t *in_ptr = in_scratch.data;
    std::memcpy(&in_hdr, in_ptr, sizeof(FuseInHeader));

    const void *in_payload = in_ptr + sizeof(FuseInHeader);

    // FUSE_FORGET (2), FUSE_INTERRUPT (36), and FUSE_BATCH_FORGET (42) carry
    // zero writable out_iovs (no reply expected).
    if (out_total == 0 &&
        (in_hdr.opcode == 2 || in_hdr.opcode == 36 || in_hdr.opcode == 42)) {
      if (handler_) {
        size_t ignored = 0;
        ScopedVirtioRequestExecContext ctx_guard(&exec_ctx);
        (void)handler_(in_hdr, in_payload, in_payload_len, nullptr, 0, &ignored);
      }
      if (in_scratch.data) return_buf(std::move(in_scratch));
      requests_total_.fetch_add(1, std::memory_order_relaxed);
      global_virtiofs_requests_total().fetch_add(1, std::memory_order_relaxed);
      bytes_in_.fetch_add(in_total, std::memory_order_relaxed);
      finish_post_publish();
      return 0;
    }

    if (out_total < sizeof(FuseOutHeader)) {
      if (in_scratch.data) return_buf(std::move(in_scratch));
      errors_.fetch_add(1, std::memory_order_relaxed);
      return 0;
    }

    size_t out_payload_cap = out_total - sizeof(FuseOutHeader);
    // Direct zero-copy fast path: when kernel provides [FuseOutHeader (16B)] +
    // [contiguous payload iov] (or single contiguous iov >= 16B), write reply
    // payload directly into guest DMA memory with zero intermediate copy!
    bool direct_two_iov =
        (out_cnt == 2 && out_iov[0].iov_len == sizeof(FuseOutHeader));
    bool direct_one_iov =
        (out_cnt == 1 && out_iov[0].iov_len >= sizeof(FuseOutHeader));

    PooledRawBuf out_scratch;
    uint8_t *out_payload_ptr = nullptr;
    if (direct_two_iov) {
      out_payload_ptr = static_cast<uint8_t *>(out_iov[1].iov_base);
    } else if (direct_one_iov) {
      out_payload_ptr =
          static_cast<uint8_t *>(out_iov[0].iov_base) + sizeof(FuseOutHeader);
    } else if (out_payload_cap > 0) {
      out_scratch = borrow_buf(out_payload_cap);
      if (!out_scratch.data) {
        return_buf(std::move(in_scratch));
        errors_.fetch_add(1, std::memory_order_relaxed);
        FuseOutHeader out_hdr{};
        out_hdr.unique = in_hdr.unique;
        out_hdr.error = -ENOMEM;
        out_hdr.len = static_cast<uint32_t>(sizeof(FuseOutHeader));
        return write_to_iovs(out_iov, out_cnt, &out_hdr, sizeof(FuseOutHeader),
                             nullptr, 0);
      }
      out_payload_ptr = out_scratch.data;
    }

    size_t out_payload_len = 0;
    int rc = 0;

    if (in_hdr.opcode == kFuseOpInit) {
      constexpr uint32_t kFuseAsyncRead = (1u << 0);
      constexpr uint32_t kFusePosixLocks = (1u << 1);
      constexpr uint32_t kFuseAtomicOTrunc = (1u << 3);
      constexpr uint32_t kFuseExportSupport = (1u << 4);
      constexpr uint32_t kFuseBigWrites = (1u << 5);
      constexpr uint32_t kFuseDontMask = (1u << 6);
      constexpr uint32_t kFuseFlockLocks = (1u << 10);
      constexpr uint32_t kFuseHasIoctlDir = (1u << 11);
      constexpr uint32_t kFuseDoReaddirplus = (1u << 13);
      constexpr uint32_t kFuseReaddirplusAuto = (1u << 14);
      constexpr uint32_t kFuseAsyncDio = (1u << 15);
      constexpr uint32_t kFuseWritebackCache = (1u << 16);
      constexpr uint32_t kFuseParallelDirops = (1u << 18);
      constexpr uint32_t kFuseHandleKillpriv = (1u << 19);
      constexpr uint32_t kFusePosixAcl = (1u << 20);
      constexpr uint32_t kFuseMaxPages = (1u << 22);
      constexpr uint32_t kFuseCacheSymlinks = (1u << 23);
      constexpr uint32_t kFuseExplicitInvalData = (1u << 25);
      constexpr uint32_t kFuseHandleKillprivV2 = (1u << 28);
      constexpr uint32_t kFuseSetxattrExt = (1u << 29);
      constexpr uint32_t kFuseInitExt = (1u << 30);
      // flags2 bit 4: FUSE_DIRECT_IO_ALLOW_MMAP (Linux 6.6+)
      constexpr uint32_t kFuse2DirectIoAllowMmap = (1u << 4);
      // flags2 bit 8: FUSE_ALLOW_IDMAP (Linux 6.3+)
      constexpr uint32_t kFuse2AllowIdmap = (1u << 8);

      if (initialized_.load(std::memory_order_acquire)) {
        rc = -EINVAL;
        out_payload_len = 0;
      } else {
        // P73 (G71-P0-24): Never unconditionally advertise FUSE_POSIX_ACL
        // (which forces kernel default_permissions=1) or FUSE_HANDLE_KILLPRIV;
        // gate both on explicit opt-in flags.
        uint32_t want_flags =
            kFuseAsyncRead | kFusePosixLocks | kFuseAtomicOTrunc |
            kFuseExportSupport | kFuseBigWrites | kFuseDontMask |
            kFuseFlockLocks | kFuseHasIoctlDir | kFuseDoReaddirplus |
            kFuseReaddirplusAuto | kFuseAsyncDio | kFuseParallelDirops |
            kFuseMaxPages | kFuseCacheSymlinks | kFuseExplicitInvalData |
            kFuseSetxattrExt | kFuseInitExt;
        if (writeback_cache_enabled_.load(std::memory_order_acquire)) {
          want_flags |= kFuseWritebackCache;
        }
        const bool def_perms =
            default_permissions_.load(std::memory_order_acquire);
        if (def_perms && posix_acl_enabled_.load(std::memory_order_acquire)) {
          want_flags |= kFusePosixAcl;
        }
        if (handle_killpriv_.load(std::memory_order_acquire)) {
          want_flags |= kFuseHandleKillpriv | kFuseHandleKillprivV2;
        }
        uint32_t want_flags2 = kFuse2DirectIoAllowMmap;
        // P33-14 (ByteFuse vduse_fuse_dev.cc:724-727): Only advertise
        // FUSE_ALLOW_IDMAP when default_permissions is enabled; Linux kernel
        // process_init_reply() aborts the mount otherwise!
        if (def_perms) {
          want_flags2 |= kFuse2AllowIdmap;
        }

        long page_sz = ::sysconf(_SC_PAGESIZE);
        if (page_sz <= 0) page_sz = 4096;
        const uint32_t cfg_max_write =
            init_max_write_.load(std::memory_order_acquire);
        const uint32_t cfg_max_ra =
            init_max_readahead_.load(std::memory_order_acquire);
        const uint16_t cfg_max_bg =
            init_max_background_.load(std::memory_order_acquire);
        const uint16_t cfg_cong =
            init_congestion_threshold_.load(std::memory_order_acquire);
        const uint32_t cfg_time_gran =
            std::max<uint32_t>(1u, init_time_gran_.load(std::memory_order_acquire));
        // P69 (G63-P1-15): Uncap max_pages up to 4096 (16 MiB @ 4K pages).
        uint16_t max_pages = static_cast<uint16_t>(
            std::clamp<size_t>(cfg_max_write / static_cast<size_t>(page_sz),
                               16, 4096));
        FuseInitOut init_out{};
        init_out.major = 7;
        init_out.minor = 39;
        init_out.max_readahead = cfg_max_ra;
        init_out.time_gran = cfg_time_gran;
        uint32_t peer_major = 7;
        uint32_t peer_minor = 39;
        bool became_ready = false;
        if (in_payload_len >= kFuseInitInLegacySize) {
          FuseInitIn init_in{};
          std::memcpy(&init_in, in_payload,
                      std::min(sizeof(FuseInitIn), in_payload_len));
          peer_major = init_in.major;
          peer_minor = init_in.minor;
          if (peer_major < 7) {
            rc = -EPROTO;
            out_payload_len = 0;
          } else if (peer_major > 7) {
            // Two-step major negotiation: advertise major=7, minor=39 without
            // marking session initialized yet.
            const size_t copy_n = std::min<size_t>(8, out_payload_cap);
            if (out_payload_ptr && copy_n > 0) {
              std::memcpy(out_payload_ptr, &init_out, copy_n);
            }
            out_payload_len = copy_n;
          } else {
            if (init_in.max_readahead > 0) {
              init_out.max_readahead = std::min<uint32_t>(
                  init_out.max_readahead, init_in.max_readahead);
            }
            init_out.flags = init_in.flags & want_flags;
            if ((init_in.flags & kFuseInitExt) != 0 &&
                in_payload_len >=
                    offsetof(FuseInitIn, flags2) + sizeof(uint32_t)) {
              init_out.flags2 = init_in.flags2 & want_flags2;
            }
            init_out.max_write = cfg_max_write;
            init_out.max_background = cfg_max_bg;
            init_out.congestion_threshold = cfg_cong;
            init_out.max_pages = max_pages;
            negotiated_flags_.store(init_out.flags, std::memory_order_release);
            negotiated_flags2_.store(init_out.flags2,
                                     std::memory_order_release);
            ioctl_dir_negotiated_.store(
                (init_out.flags & kFuseHasIoctlDir) != 0,
                std::memory_order_release);
            killpriv_negotiated_.store(
                (init_out.flags &
                 (kFuseHandleKillpriv | kFuseHandleKillprivV2)) != 0,
                std::memory_order_release);
            const size_t reply_sz =
                (peer_minor < 5)
                    ? 8u
                    : ((peer_minor < 23) ? kFuseInitOutCompat23Size
                                         : sizeof(FuseInitOut));
            size_t copy_n = std::min(reply_sz, out_payload_cap);
            if (out_payload_ptr && copy_n > 0) {
              std::memcpy(out_payload_ptr, &init_out, copy_n);
            }
            out_payload_len = copy_n;
            initialized_.store(true, std::memory_order_release);
            became_ready = true;
          }
        } else {
          // P69 (G63-P1-15): Reject truncated FUSE_INIT payloads (< 16 bytes)
          // instead of silently initializing the session!
          rc = -EPROTO;
          out_payload_len = 0;
        }
        if (became_ready) {
          std::function<void()> cb;
          std::function<void(uint32_t, uint32_t)> init_cb;
          {
            std::lock_guard<std::mutex> lk(ready_cb_mu_);
            cb = on_session_ready_;
            init_cb = on_init_negotiated_;
          }
          if (init_cb) {
            init_cb(negotiated_flags_.load(std::memory_order_acquire),
                    negotiated_flags2_.load(std::memory_order_acquire));
          }
          if (cb) cb();
        }
      }
    } else if (in_hdr.opcode == kFuseOpDestroy) {
      initialized_.store(false, std::memory_order_release);
      ioctl_dir_negotiated_.store(false, std::memory_order_release);
      killpriv_negotiated_.store(false, std::memory_order_release);
      out_payload_len = 0;
    } else if (require_init_before_ops_.load(std::memory_order_acquire) &&
               !initialized_.load(std::memory_order_acquire) &&
               in_hdr.opcode != kFuseOpForget &&
               in_hdr.opcode != kFuseOpBatchForget) {
      if (allow_stateless_reconnect_.load(std::memory_order_acquire)) {
        // P61 (N-P0-18): Stateless auto-reconnect for live VDUSE mounts whose
        // /tmp reconnect state file was absent — mark session initialized and
        // execute the incoming request instead of returning -EPROTO!
        initialized_.store(true, std::memory_order_release);
        if (access_denied) {
          rc = -EACCES;
          out_payload_len = 0;
        } else if (handler_) {
          ScopedVirtioRequestExecContext ctx_guard(&exec_ctx);
          rc = handler_(in_hdr, in_payload, in_payload_len, out_payload_ptr,
                        out_payload_cap, &out_payload_len);
          if (rc < 0) out_payload_len = 0;
        } else {
          rc = -ENOSYS;
        }
      } else {
        // P51 (P1-22): Reject non-INIT requests before FUSE_INIT completes.
        rc = -EPROTO;
        out_payload_len = 0;
      }
    } else if (access_denied) {
      rc = -EACCES;
      out_payload_len = 0;
    } else if (handler_) {
      try {
        ScopedVirtioRequestExecContext ctx_guard(&exec_ctx);
        rc = handler_(in_hdr, in_payload, in_payload_len, out_payload_ptr,
                      out_payload_cap, &out_payload_len);
      } catch (const std::bad_alloc &) {
        rc = -ENOMEM;
        out_payload_len = 0;
      }
      if (rc == 0 && out_payload_len > out_payload_cap) {
        out_overflows_.fetch_add(1, std::memory_order_relaxed);
        rc = -ERANGE;
        out_payload_len = 0;
      }
      if (rc < 0) out_payload_len = 0;
    } else {
      rc = -ENOSYS;
    }

    // P69 (G63-P1-15): Clamp out-of-range error codes before sending to kernel.
    if (rc > 0 || rc < -4095) {
      rc = -EIO;
      out_payload_len = 0;
    }
    FuseOutHeader out_hdr{};
    out_hdr.unique = in_hdr.unique;
    out_hdr.error = rc;
    // P61 (N-P1-26): Wire live 5-stage sample recording into KernelFuseTracer
    // (sampled every 64 requests to keep fast-path overhead negligible).
    if ((requests_total_.load(std::memory_order_relaxed) & 63u) == 0u) {
      const uint64_t t_trace_end = static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::microseconds>(
              std::chrono::steady_clock::now().time_since_epoch())
              .count());
      FuseFiveStageSample fs_sample{};
      fs_sample.unique_id = in_hdr.unique;
      fs_sample.opcode = in_hdr.opcode;
      fs_sample.t_start_us = t_trace_start;
      fs_sample.t_init_us = t_trace_start;
      fs_sample.t_issue_us = t_trace_start;
      fs_sample.t_finish_us = t_trace_end;
      fs_sample.t_end_us = t_trace_end;
      KernelFuseTracer::global().record_sample(fs_sample);
    }
    out_hdr.len = static_cast<uint32_t>(sizeof(FuseOutHeader) + out_payload_len);

    size_t written = 0;
    if (direct_two_iov || direct_one_iov) {
      std::memcpy(out_iov[0].iov_base, &out_hdr, sizeof(FuseOutHeader));
      written = sizeof(FuseOutHeader) + out_payload_len;
    } else {
      written = write_to_iovs(out_iov, out_cnt, &out_hdr,
                              sizeof(FuseOutHeader), out_payload_ptr,
                              out_payload_len);
    }

    if (in_scratch.data) return_buf(std::move(in_scratch));
    if (out_scratch.data) return_buf(std::move(out_scratch));

    requests_total_.fetch_add(1, std::memory_order_relaxed);
    global_virtiofs_requests_total().fetch_add(1, std::memory_order_relaxed);
    bytes_in_.fetch_add(in_total, std::memory_order_relaxed);
    bytes_out_.fetch_add(written, std::memory_order_relaxed);
    // P54 (P2-31, ByteFuse IsExpectedNegativeLookupError): Do not pollute
    // VirtioFS transport error counters with normal negative lookup/xattr
    // misses (-ENOENT / -ENODATA on LOOKUP/GETATTR/GETXATTR).
    auto is_expected_negative_lookup = [](uint32_t op, int err) -> bool {
      if (err == -ENOENT &&
          (op == kFuseOpLookup || op == kFuseOpGetattr || op == 22 /*GETXATTR*/)) {
        return true;
      }
      if (err == -ENODATA && op == 22 /*GETXATTR*/) {
        return true;
      }
      if (err == -ENXIO && op == 46 /*FUSE_LSEEK*/) {
        return true;
      }
      return false;
    };
    if (rc < 0) {
      errors_.fetch_add(1, std::memory_order_relaxed);
      if (!is_expected_negative_lookup(in_hdr.opcode, rc)) {
        transport_errors_.fetch_add(1, std::memory_order_relaxed);
      }
    }
    finish_post_publish();
    return written;
  }

size_t VirtioFsDispatcher::copy_from_iovs(const struct iovec *iov, int iovcnt,
                               size_t skip, void *dst, size_t len) {
    uint8_t *out = static_cast<uint8_t *>(dst);
    size_t copied = 0;
    size_t rem_skip = skip;
    for (int i = 0; i < iovcnt && copied < len; ++i) {
      if (rem_skip >= iov[i].iov_len) {
        rem_skip -= iov[i].iov_len;
        continue;
      }
      size_t avail = iov[i].iov_len - rem_skip;
      size_t take = std::min(avail, len - copied);
      std::memcpy(out + copied,
                  static_cast<const uint8_t *>(iov[i].iov_base) + rem_skip,
                  take);
      copied += take;
      rem_skip = 0;
    }
    return copied;
  }

int VirtioFsDispatcher::slice_iovs_skip(const struct iovec *src, int src_cnt, size_t skip,
                             struct iovec *stack_buf, int stack_cap,
                             std::vector<struct iovec> *heap_buf,
                             const struct iovec **out_ptr) {
    int count = 0;
    size_t rem_skip = skip;
    for (int i = 0; i < src_cnt; ++i) {
      if (rem_skip >= src[i].iov_len) {
        rem_skip -= src[i].iov_len;
        continue;
      }
      struct iovec seg {
        static_cast<uint8_t *>(src[i].iov_base) + rem_skip,
            src[i].iov_len - rem_skip
      };
      rem_skip = 0;
      if (seg.iov_len == 0) continue;
      if (heap_buf->empty() && count < stack_cap) {
        stack_buf[count++] = seg;
      } else {
        if (heap_buf->empty()) {
          heap_buf->assign(stack_buf, stack_buf + count);
        }
        heap_buf->push_back(seg);
        count = static_cast<int>(heap_buf->size());
      }
    }
    *out_ptr = heap_buf->empty() ? stack_buf : heap_buf->data();
    return count;
  }

VirtioFsDispatcher::PooledRawBuf VirtioFsDispatcher::borrow_buf(size_t need) {
    if (need == 0) return {};
    {
      std::lock_guard<std::mutex> lk(buf_pool_mu_);
      for (size_t i = 0; i < buf_pool_.size(); ++i) {
        if (buf_pool_[i].cap >= need) {
          PooledRawBuf b = buf_pool_[i];
          buf_pool_[i] = buf_pool_.back();
          buf_pool_.pop_back();
          return b;
        }
      }
    }
    size_t alloc_sz = std::max<size_t>(need, 65536u);
    auto *p = static_cast<uint8_t *>(std::malloc(alloc_sz));
    return PooledRawBuf{p, p ? alloc_sz : 0};
  }

size_t VirtioFsDispatcher::write_to_iovs(const struct iovec *iov, int iovcnt,
                              const void *hdr, size_t hdr_len,
                              const void *body, size_t body_len) {
    size_t total_written = 0;
    int idx = 0;
    size_t iov_off = 0;
    auto push_bytes = [&](const uint8_t *src, size_t n) {
      size_t pos = 0;
      while (pos < n && idx < iovcnt) {
        size_t avail = iov[idx].iov_len - iov_off;
        size_t take = std::min(avail, n - pos);
        if (take > 0) {
          std::memcpy(static_cast<uint8_t *>(iov[idx].iov_base) + iov_off,
                      src + pos, take);
          iov_off += take;
          pos += take;
          total_written += take;
        }
        if (iov_off == iov[idx].iov_len) {
          idx++;
          iov_off = 0;
        }
      }
    };
    push_bytes(static_cast<const uint8_t *>(hdr), hdr_len);
    if (body_len > 0) {
      push_bytes(static_cast<const uint8_t *>(body), body_len);
    }
    return total_written;
  }

void VhostUserFsTransport::register_telemetry_provider() {
  if (telemetry_provider_id_ != 0) return;
  telemetry_provider_id_ = Metric::register_virtio_telemetry_provider([this]() {
    Metric::VirtioTransportTelemetrySnapshot snap;
    snap.transport = "vhost_user";
    const char *tag = dispatcher_.config().tag;
    const void *nul = std::memchr(tag, '\0', sizeof(dispatcher_.config().tag));
    const size_t tlen =
        nul ? static_cast<size_t>(static_cast<const char *>(nul) - tag)
            : sizeof(dispatcher_.config().tag);
    snap.device = (tlen > 0) ? std::string(tag, tlen)
                             : ("vhost_" + std::to_string(transport_id_));
    snap.requests_total = dispatcher_.requests_total();
    snap.errors_total = dispatcher_.transport_errors();
    snap.irq_injects_total = call_signals_.load(std::memory_order_relaxed);
    snap.irq_suppressed_total = call_suppressed_.load(std::memory_order_relaxed);
    snap.notify_on_empty_irqs_total =
        notify_on_empty_irqs_.load(std::memory_order_relaxed);
    snap.inflight_replays_total =
        inflight_replays_.load(std::memory_order_relaxed);
    snap.snapshot_restored = (state_loads_.load(std::memory_order_acquire) > 0);
    std::shared_lock<std::shared_mutex> lk(mu_);
    snap.notify_on_empty_enabled =
        (negotiated_features_ & kVirtioFNotifyOnEmpty) != 0;
    bool any_active = false;
    snap.vqs.reserve(vrings_.size());
    for (size_t i = 0; i < vrings_.size(); ++i) {
      const auto &vr = *vrings_[i];
      Metric::VirtioVqTelemetry vq{};
      vq.vq_index = static_cast<uint32_t>(i);
      vq.queue_size = vr.num;
      vq.inflight = vr.inuse.load(std::memory_order_acquire);
      vq.completed_total = vr.completed_total.load(std::memory_order_relaxed);
      vq.ready = vr.enabled && vr.num > 0 && vr.desc_user_addr != 0;
      vq.blocked = vr.backpressure_stalled.load(std::memory_order_acquire) ||
                   vr.inuse_cap_stalled.load(std::memory_order_acquire) ||
                   (vr.num > 0 && vq.inflight >= vr.num);
      if (vq.ready) any_active = true;
      snap.vqs.push_back(vq);
    }
    snap.running = owner_set_ || any_active;
    return snap;
  });
}

void VhostUserFsTransport::unregister_telemetry_provider() {
  if (telemetry_provider_id_ != 0) {
    Metric::unregister_virtio_telemetry_provider(telemetry_provider_id_);
    telemetry_provider_id_ = 0;
  }
}

void VhostUserFsTransport::cleanup() {
    close_and_drain_vnotify_queue();
    join_device_state_transfer();
    {
      std::unique_lock<std::shared_mutex> lk(mu_);
      for (auto &vr : vrings_) {
        vr->enabled = false;
      }
      (void)drain_and_reacquire_locked(lk);
      {
        std::unique_lock<std::shared_mutex> init_wl(fuse_init_rwlock_);
        reset_vrings_locked(/*reset_enable_default=*/true);
        unmap_all_regions_locked();
        unmap_inflight_shm_locked();
        if (inflight_shm_fd_ >= 0) {
          ::close(inflight_shm_fd_);
          inflight_shm_fd_ = -1;
          inflight_shm_size_ = 0;
        }
        owner_set_ = false;
        device_status_ = 0;
      }
    }
    // P46-11c: Unregister and wait for any in-flight cross-mount QoS wake
    // callbacks OUTSIDE `mu_` (zero UAF and zero AB-BA deadlock).
    VhostQosWaitRegistry::global().unregister_transport(transport_id_);
  }

int VhostUserFsTransport::dup_vring_kick_fd(uint32_t qidx) const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    if (qidx >= vrings_.size()) return -1;
    const auto &vr = *vrings_[qidx];
    if (!vr.enabled || vr.kick_fd < 0) return -1;
    int dfd = ::fcntl(vr.kick_fd, F_DUPFD_CLOEXEC, 0);
    if (dfd >= 0) {
      int fl = ::fcntl(dfd, F_GETFL, 0);
      if (fl >= 0) ::fcntl(dfd, F_SETFL, fl | O_NONBLOCK);
    }
    return dfd;
  }

std::string VhostUserFsTransport::format_vring_diagnostics_json() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    std::string out = "[";
    for (size_t i = 0; i < vrings_.size(); ++i) {
      if (i > 0) out.push_back(',');
      const auto &vr = *vrings_[i];
      uint16_t avail_idx = 0;
      uint16_t used_idx = 0;
      uint16_t backlog = 0;
      if (vr.enabled && vr.num > 0 && vr.avail_user_addr != 0 &&
          vr.used_user_addr != 0) {
        if (auto *av = reinterpret_cast<const VirtqAvailHeader *>(
                translate_uva_locked(vr.avail_user_addr,
                                     sizeof(VirtqAvailHeader)))) {
          avail_idx = __atomic_load_n(&av->idx, __ATOMIC_ACQUIRE);
          backlog = static_cast<uint16_t>(avail_idx - vr.last_avail_idx);
        }
        if (auto *us = reinterpret_cast<const VirtqUsedHeader *>(
                translate_uva_locked(vr.used_user_addr,
                                     sizeof(VirtqUsedHeader)))) {
          used_idx = __atomic_load_n(&us->idx, __ATOMIC_ACQUIRE);
        }
      }
      out += "{\"index\":" + std::to_string(i) +
             ",\"num\":" + std::to_string(vr.num) +
             ",\"enabled\":" + std::string(vr.enabled ? "true" : "false") +
             ",\"last_avail_idx\":" + std::to_string(vr.last_avail_idx) +
             ",\"avail_idx\":" + std::to_string(avail_idx) +
             ",\"used_idx\":" + std::to_string(used_idx) +
             ",\"guest_backlog\":" + std::to_string(backlog) +
             ",\"inflight_recovery_pending\":" +
             std::string(vr.inflight_recovery_pending ? "true" : "false") + "}";
    }
    out.push_back(']');
    return out;
  }

bool VhostUserFsTransport::handle_control_message(int sock_fd) {
    VhostUserMsgHeader hdr{};
    std::vector<int> fds;
    if (!recv_header_and_fds(sock_fd, &hdr, &fds)) return false;

    // P33-14: Enforce upper bound on vhost-user control payload size before
    // allocating so a malformed/malicious peer cannot trigger 4 GiB OOM abort!
    static constexpr uint32_t kMaxControlPayloadBytes = 65536u;
    if (hdr.size > kMaxControlPayloadBytes) {
      for (int fd : fds) ::close(fd);
      return false;
    }

    std::vector<uint8_t> payload(hdr.size);
    if (hdr.size > 0 && !recv_exact(sock_fd, payload.data(), hdr.size)) {
      for (int fd : fds) ::close(fd);
      return false;
    }

    auto close_unused_fds = [&]() {
      for (int fd : fds) {
        if (fd >= 0) ::close(fd);
      }
      fds.clear();
    };

    control_msgs_.fetch_add(1, std::memory_order_relaxed);
    uint32_t notify_qidx = UINT32_MAX;
    bool notify_all = false;
    VringUpdateCallback cb_copy;
    bool ok = false;

    {
      std::unique_lock<std::shared_mutex> lk(mu_);
      cb_copy = on_vring_update_;
      switch (hdr.request) {
        case kVhostUserGetFeatures: {
          close_unused_fds();
          uint64_t feats = kVirtioFVersion1 | kVhostUserFProtocolFeatures |
                           kVirtioRingFIndirectDesc | kVirtioRingFEventIdx;
          if (advertise_notify_q_) feats |= kVirtioFsFNotification;
          if (advertise_notify_on_empty_) feats |= kVirtioFNotifyOnEmpty;
          ok = send_reply(sock_fd, hdr.request, &feats, sizeof(feats));
          break;
        }
        case kVhostUserSetFeatures: {
          close_unused_fds();
          if (payload.size() >= sizeof(uint64_t)) {
            std::memcpy(&negotiated_features_, payload.data(),
                        sizeof(uint64_t));
          }
          ok = maybe_reply_ack(sock_fd, hdr, 0);
          break;
        }
        case kVhostUserGetProtocolFeatures: {
          close_unused_fds();
          uint64_t pf = kVhostUserProtocolFMq | kVhostUserProtocolFConfig |
                        kVhostUserProtocolFReplyAck |
                        kVhostUserProtocolFInflightShmfd |
                        kVhostUserProtocolFResetDevice |
                        kVhostUserProtocolFConfigureMemSlots |
                        kVhostUserProtocolFStatus |
                        kVhostUserProtocolFDeviceState;
          ok = send_reply(sock_fd, hdr.request, &pf, sizeof(pf));
          break;
        }
        case kVhostUserSetProtocolFeatures: {
          close_unused_fds();
          if (payload.size() >= sizeof(uint64_t)) {
            std::memcpy(&protocol_features_, payload.data(), sizeof(uint64_t));
          }
          ok = maybe_reply_ack(sock_fd, hdr, 0);
          break;
        }
        case kVhostUserGetQueueNum: {
          close_unused_fds();
          uint64_t qn = vrings_.size();
          ok = send_reply(sock_fd, hdr.request, &qn, sizeof(qn));
          break;
        }
        case kVhostUserGetMaxMemslots: {
          close_unused_fds();
          uint64_t slots = kVhostUserMaxMemSlots;
          ok = send_reply(sock_fd, hdr.request, &slots, sizeof(slots));
          break;
        }
        case kVhostUserSetOwner: {
          close_unused_fds();
          owner_set_ = true;
          ok = maybe_reply_ack(sock_fd, hdr, 0);
          break;
        }
        case kVhostUserResetOwner:
        case kVhostUserResetDevice: {
          close_unused_fds();
          for (auto &vr : vrings_) vr->enabled = false;
          (void)drain_and_reacquire_locked(lk);
          {
            std::unique_lock<std::shared_mutex> init_wl(fuse_init_rwlock_);
            reset_vrings_locked(/*reset_enable_default=*/true);
            if (hdr.request == kVhostUserResetOwner) {
              unmap_all_regions_locked();
              owner_set_ = false;
            }
            device_status_ = 0;
            dispatcher_.reset_session_state();
          }
          notify_all = true;
          ok = maybe_reply_ack(sock_fd, hdr, 0);
          break;
        }
        case kVhostUserSetMemTable: {
          if (payload.size() < sizeof(VhostUserMemoryHeader)) {
            close_unused_fds();
            return false;
          }
          VhostUserMemoryHeader mh{};
          std::memcpy(&mh, payload.data(), sizeof(mh));
          size_t need = sizeof(VhostUserMemoryHeader) +
                        mh.nregions * sizeof(VhostUserMemoryRegion);
          if (payload.size() < need || fds.size() < mh.nregions) {
            close_unused_fds();
            return false;
          }
          (void)drain_and_reacquire_locked(lk);
          unmap_all_regions_locked();
          for (uint32_t i = 0; i < mh.nregions; ++i) {
            VhostUserMemoryRegion mr{};
            std::memcpy(&mr,
                        payload.data() + sizeof(VhostUserMemoryHeader) +
                            i * sizeof(VhostUserMemoryRegion),
                        sizeof(mr));
            int mfd = fds[i];
            fds[i] = -1;
            if (!map_and_add_region_locked(mr, mfd)) {
              close_unused_fds();
              return false;
            }
          }
          close_unused_fds();
          notify_all = true;
          ok = maybe_reply_ack(sock_fd, hdr, 0);
          break;
        }
        case kVhostUserAddMemReg: {
          if (payload.size() < sizeof(VhostUserMemRegMsg) || fds.empty()) {
            close_unused_fds();
            return false;
          }
          VhostUserMemRegMsg msg{};
          std::memcpy(&msg, payload.data(), sizeof(msg));
          int mfd = fds[0];
          fds[0] = -1;
          close_unused_fds();
          if (!map_and_add_region_locked(msg.region, mfd)) {
            return false;
          }
          ok = maybe_reply_ack(sock_fd, hdr, 0);
          break;
        }
        case kVhostUserRemMemReg: {
          close_unused_fds();
          if (payload.size() < sizeof(VhostUserMemRegMsg)) return false;
          VhostUserMemRegMsg msg{};
          std::memcpy(&msg, payload.data(), sizeof(msg));
          (void)drain_and_reacquire_locked(lk);
          auto next = std::make_shared<std::vector<MemRegionPtr>>();
          if (mem_table_) {
            next->reserve(mem_table_->size());
            bool erased = false;
            for (const auto &reg : *mem_table_) {
              if (!erased &&
                  reg->guest_phys_addr == msg.region.guest_phys_addr &&
                  reg->memory_size == msg.region.memory_size) {
                erased = true;
                continue;
              }
              next->push_back(reg);
            }
            mem_table_ = std::move(next);
          }
          ok = maybe_reply_ack(sock_fd, hdr, 0);
          break;
        }
        case kVhostUserSetVringNum: {
          close_unused_fds();
          if (payload.size() < sizeof(VhostUserVringState)) return false;
          VhostUserVringState st{};
          std::memcpy(&st, payload.data(), sizeof(st));
          // P37-19: Virtio split virtqueue size MUST be a power of two in
          // [1, 32768] and queue index must be in range.
          if (st.index >= vrings_.size() || st.num == 0 || st.num > 32768u ||
              (st.num & (st.num - 1u)) != 0) {
            return false;
          }
          vrings_[st.index]->num = st.num;
          ok = maybe_reply_ack(sock_fd, hdr, 0);
          break;
        }
        case kVhostUserSetVringBase: {
          close_unused_fds();
          if (payload.size() < sizeof(VhostUserVringState)) return false;
          VhostUserVringState st{};
          std::memcpy(&st, payload.data(), sizeof(st));
          if (st.index < vrings_.size()) {
            std::lock_guard<std::mutex> alk(vrings_[st.index]->avail_mu);
            vrings_[st.index]->last_avail_idx = static_cast<uint16_t>(st.num);
            vrings_[st.index]->avail_idx_snapshot.store(
                vrings_[st.index]->last_avail_idx, std::memory_order_release);
          }
          ok = maybe_reply_ack(sock_fd, hdr, 0);
          break;
        }
        case kVhostUserGetVringBase: {
          close_unused_fds();
          if (payload.size() < sizeof(VhostUserVringState)) return false;
          VhostUserVringState st{};
          std::memcpy(&st, payload.data(), sizeof(st));
          if (st.index >= vrings_.size()) return false;
          vrings_[st.index]->enabled = false;
          vrings_[st.index]->backpressure_stalled.store(
              false, std::memory_order_release);
          VhostQosWaitRegistry::global().unregister_waiter(transport_id_,
                                                           st.index);
          (void)drain_and_reacquire_locked(lk);
          auto &vr = *vrings_[st.index];
          if (vr.kick_fd >= 0) {
            ::close(vr.kick_fd);
            vr.kick_fd = -1;
            vr.kick_gen.fetch_add(1, std::memory_order_acq_rel);
          }
          VhostUserVringState reply{};
          reply.index = st.index;
          {
            std::lock_guard<std::mutex> alk(vr.avail_mu);
            reply.num = vr.last_avail_idx;
          }
          notify_qidx = st.index;
          ok = send_reply(sock_fd, hdr.request, &reply, sizeof(reply));
          break;
        }
        case kVhostUserSetVringAddr: {
          close_unused_fds();
          if (payload.size() < sizeof(VhostUserVringAddr)) return false;
          VhostUserVringAddr a{};
          std::memcpy(&a, payload.data(), sizeof(a));
          if (a.index < vrings_.size()) {
            vrings_[a.index]->desc_user_addr = a.desc_user_addr;
            vrings_[a.index]->avail_user_addr = a.avail_user_addr;
            vrings_[a.index]->used_user_addr = a.used_user_addr;
            notify_qidx = a.index;
          }
          ok = maybe_reply_ack(sock_fd, hdr, 0);
          break;
        }
        case kVhostUserSetVringKick:
        case kVhostUserSetVringCall:
        case kVhostUserSetVringErr: {
          if (payload.size() < sizeof(uint64_t)) {
            close_unused_fds();
            return false;
          }
          uint64_t v = 0;
          std::memcpy(&v, payload.data(), sizeof(v));
          uint32_t qidx = static_cast<uint32_t>(v & 0xFFu);
          bool no_fd = ((v & (1ULL << 8)) != 0);
          int passed_fd = (!no_fd && !fds.empty()) ? fds[0] : -1;
          if (passed_fd >= 0) fds[0] = -1;
          close_unused_fds();
          if (qidx < vrings_.size()) {
            auto &vr = *vrings_[qidx];
            if (hdr.request == kVhostUserSetVringKick) {
              if (vr.kick_fd >= 0) ::close(vr.kick_fd);
              vr.kick_fd = passed_fd;
              vr.kick_gen.fetch_add(1, std::memory_order_acq_rel);
              notify_qidx = qidx;
            } else if (hdr.request == kVhostUserSetVringCall) {
              std::lock_guard<std::mutex> ulk(vr.used_mu);
              if (vr.call_fd >= 0) ::close(vr.call_fd);
              vr.call_fd = passed_fd;
            } else {
              if (vr.err_fd >= 0) ::close(vr.err_fd);
              vr.err_fd = passed_fd;
            }
          } else if (passed_fd >= 0) {
            ::close(passed_fd);
          }
          ok = maybe_reply_ack(sock_fd, hdr, 0);
          break;
        }
        case kVhostUserSetVringEnable: {
          close_unused_fds();
          if (payload.size() < sizeof(VhostUserVringState)) return false;
          VhostUserVringState st{};
          std::memcpy(&st, payload.data(), sizeof(st));
          if (st.index < vrings_.size()) {
            vrings_[st.index]->enable_explicitly_set = true;
            vrings_[st.index]->enabled = (st.num != 0);
            if (st.num == 0) {
              vrings_[st.index]->backpressure_stalled.store(
                  false, std::memory_order_release);
              VhostQosWaitRegistry::global().unregister_waiter(transport_id_,
                                                               st.index);
            }
            notify_qidx = st.index;
          }
          ok = maybe_reply_ack(sock_fd, hdr, 0);
          break;
        }
        case kVhostUserGetConfig: {
          close_unused_fds();
          if (payload.size() < 12) return false;
          VhostUserConfigPayload cp{};
          std::memcpy(&cp, payload.data(),
                      std::min(payload.size(), sizeof(cp)));
          if (advertise_notify_q_) {
            VirtioFsNotifyConfig ncfg{};
            std::memcpy(ncfg.tag, dispatcher_.config().tag, sizeof(ncfg.tag));
            ncfg.num_request_queues = dispatcher_.config().num_request_queues;
            ncfg.notify_buf_size = 4096;
            const size_t cfg_off =
                std::min<size_t>(cp.offset, sizeof(VirtioFsNotifyConfig));
            const size_t copy_len = std::min<size_t>(
                cp.size, sizeof(VirtioFsNotifyConfig) - cfg_off);
            if (copy_len > 0) {
              std::memcpy(cp.region,
                          reinterpret_cast<const uint8_t *>(&ncfg) + cfg_off,
                          copy_len);
            }
            ok = send_reply(sock_fd, hdr.request, &cp, 12 + copy_len);
          } else {
            const auto &cfg = dispatcher_.config();
            const size_t cfg_off =
                std::min<size_t>(cp.offset, sizeof(VirtioFsConfig));
            const size_t copy_len =
                std::min<size_t>(cp.size, sizeof(VirtioFsConfig) - cfg_off);
            if (copy_len > 0) {
              std::memcpy(cp.region,
                          reinterpret_cast<const uint8_t *>(&cfg) + cfg_off,
                          copy_len);
            }
            ok = send_reply(sock_fd, hdr.request, &cp, 12 + copy_len);
          }
          break;
        }
        case kVhostUserSetStatus: {
          close_unused_fds();
          if (payload.size() >= sizeof(uint64_t)) {
            uint64_t st = 0;
            std::memcpy(&st, payload.data(), sizeof(st));
            device_status_ = static_cast<uint8_t>(st & 0xFFu);
            if (device_status_ == 0) {
              for (auto &vr : vrings_) vr->enabled = false;
              (void)drain_and_reacquire_locked(lk);
              {
                std::unique_lock<std::shared_mutex> init_wl(fuse_init_rwlock_);
                reset_vrings_locked(/*reset_enable_default=*/true);
                dispatcher_.reset_session_state();
              }
              notify_all = true;
            } else if ((device_status_ & 0x04u) != 0) {
              for (auto &vr : vrings_) {
                if (!vr->enable_explicitly_set) vr->enabled = true;
              }
              notify_all = true;
            }
          }
          ok = maybe_reply_ack(sock_fd, hdr, 0);
          break;
        }
        case kVhostUserGetStatus: {
          close_unused_fds();
          uint64_t st = device_status_;
          ok = send_reply(sock_fd, hdr.request, &st, sizeof(st));
          break;
        }
        case kVhostUserGetInflightFd: {
          close_unused_fds();
          if (payload.size() < sizeof(VhostUserInflightDesc)) return false;
          VhostUserInflightDesc desc{};
          std::memcpy(&desc, payload.data(), sizeof(desc));
          const uint16_t nq =
              desc.num_queues > 0
                  ? desc.num_queues
                  : static_cast<uint16_t>(vrings_.size());
          const uint16_t qsz = desc.queue_size > 0 ? desc.queue_size : 256;
          // Standard vhost-user split-ring inflight region size per queue:
          // header(64) + qsz * 16 bytes, aligned to host page size (64K ARM64).
          const long host_ps = ::sysconf(_SC_PAGESIZE);
          const uint64_t ps =
              static_cast<uint64_t>(host_ps >= 4096 ? host_ps : 4096);
          const uint64_t per_q = 64ULL + static_cast<uint64_t>(qsz) * 16ULL;
          const uint64_t total = ((per_q * nq + ps - 1ULL) / ps) * ps;
          if (inflight_shm_fd_ < 0 || inflight_shm_size_ < total) {
            (void)drain_and_reacquire_locked(lk);
            unmap_inflight_shm_locked();
            if (inflight_shm_fd_ >= 0) ::close(inflight_shm_fd_);
            inflight_shm_fd_ = create_anon_shm_fd(total);
            inflight_shm_size_ = (inflight_shm_fd_ >= 0) ? total : 0;
          }
          if (inflight_shm_fd_ >= 0 && inflight_shm_size_ >= total) {
            (void)map_inflight_shm_locked(inflight_shm_fd_, inflight_shm_size_,
                                          /*mmap_offset=*/0, nq, qsz,
                                          /*init_headers=*/true);
          }
          desc.mmap_size = inflight_shm_size_;
          desc.mmap_offset = 0;
          desc.num_queues = nq;
          desc.queue_size = qsz;
          ok = send_reply_with_fd(sock_fd, hdr.request, &desc, sizeof(desc),
                                  inflight_shm_fd_);
          break;
        }
        case kVhostUserSetInflightFd: {
          if (payload.size() < sizeof(VhostUserInflightDesc)) {
            close_unused_fds();
            return false;
          }
          VhostUserInflightDesc desc{};
          std::memcpy(&desc, payload.data(), sizeof(desc));
          uint64_t inflight_ack = 0;
          if (!fds.empty()) {
            // P29 (P0-7) + P69 (G63-P1-16): Drain in-flight async workers BEFORE
            // replacing inflight SHMFD, honor desc.mmap_offset, and return an
            // error ACK if mapping fails instead of reporting 0!
            (void)drain_and_reacquire_locked(lk);
            unmap_inflight_shm_locked();
            if (inflight_shm_fd_ >= 0) ::close(inflight_shm_fd_);
            inflight_shm_fd_ = fds[0];
            inflight_shm_size_ = desc.mmap_size;
            for (size_t i = 1; i < fds.size(); ++i) ::close(fds[i]);
            fds.clear();
            const uint16_t nq =
                desc.num_queues > 0
                    ? desc.num_queues
                    : static_cast<uint16_t>(vrings_.size());
            const uint16_t qsz = desc.queue_size > 0 ? desc.queue_size : 256;
            if (map_inflight_shm_locked(inflight_shm_fd_, inflight_shm_size_,
                                        desc.mmap_offset, nq, qsz,
                                        /*init_headers=*/false)) {
              for (auto &vr : vrings_) {
                vr->inflight_recovery_pending = true;
              }
            } else {
              inflight_ack = static_cast<uint64_t>(-EINVAL);
            }
          } else {
            inflight_ack = static_cast<uint64_t>(-EINVAL);
          }
          ok = maybe_reply_ack(sock_fd, hdr, inflight_ack);
          break;
        }
        case kVhostUserSetDeviceStateFd: {
          ok = handle_set_device_state_fd_locked(sock_fd, hdr, payload, &fds,
                                                 lk);
          break;
        }
        case kVhostUserCheckDeviceState: {
          close_unused_fds();
          lk.unlock();
          uint64_t err_val = finish_device_state_transfer();
          lk.lock();
          last_device_state_err_ = err_val;
          ok = send_reply(sock_fd, hdr.request, &err_val, sizeof(err_val));
          break;
        }
        default:
          close_unused_fds();
          ok = maybe_reply_ack(sock_fd, hdr, static_cast<uint64_t>(-ENOTSUP));
          break;
      }
    }

    if (cb_copy) {
      if (notify_all) {
        for (uint32_t i = 0; i < vrings_.size(); ++i) cb_copy(i);
      } else if (notify_qidx != UINT32_MAX) {
        cb_copy(notify_qidx);
      }
    }
    return ok;
  }

bool VhostUserFsTransport::arm_avail_event(uint32_t qidx) {
    std::shared_lock<std::shared_mutex> lk(mu_);
    if (qidx >= vrings_.size()) return false;
    auto &vr = *vrings_[qidx];
    if (!vr.enabled || vr.num == 0) return false;
    const bool ev_idx = (negotiated_features_ & kVirtioRingFEventIdx) != 0;
    const size_t extra = ev_idx ? sizeof(uint16_t) : 0;
    auto *avail_hdr = reinterpret_cast<VirtqAvailHeader *>(translate_uva_locked(
        vr.avail_user_addr,
        sizeof(VirtqAvailHeader) + vr.num * sizeof(uint16_t) + extra));
    auto *used_hdr = reinterpret_cast<VirtqUsedHeader *>(translate_uva_locked(
        vr.used_user_addr,
        sizeof(VirtqUsedHeader) + vr.num * sizeof(VirtqUsedElem) + extra));
    if (!avail_hdr || !used_hdr) return false;
    std::lock_guard<std::mutex> alk(vr.avail_mu);
    if (ev_idx) {
      auto *avail_event = reinterpret_cast<uint16_t *>(
          reinterpret_cast<uint8_t *>(used_hdr) + sizeof(VirtqUsedHeader) +
          vr.num * sizeof(VirtqUsedElem));
      __atomic_store_n(avail_event, vr.last_avail_idx, __ATOMIC_SEQ_CST);
    } else {
      __atomic_store_n(&used_hdr->flags, 0, __ATOMIC_SEQ_CST);
    }
    if (vr.inuse.load(std::memory_order_acquire) >= vr.num) {
      return false;
    }
    const bool has_replay = !vr.pending_replay_heads.empty();
    uint16_t cur_avail = __atomic_load_n(&avail_hdr->idx, __ATOMIC_ACQUIRE);
    // P37-19 + P45-5: Require delta <= vr.num so corrupted avail_idx never spins
    // 100% CPU, while also resuming if pending_replay_heads remain.
    uint16_t delta = static_cast<uint16_t>(cur_avail - vr.last_avail_idx);
    if (qidx == 1 && advertise_notify_q_ &&
        (negotiated_features_ & kVirtioFsFNotification) != 0) {
      // P76 (G71-P1-15): On VQ 1 (notification queue), only re-pump when
      // buffered notifications are actually pending AND descriptors are posted.
      return pending_notification_count() > 0 && delta != 0 && delta <= vr.num;
    }
    return has_replay || (delta != 0 && delta <= vr.num);
  }

bool VhostUserFsTransport::notify_inval_entry(uint64_t parent, std::string_view name) {
    if (name.empty() || name.size() > 4000) return false;
    std::vector<uint8_t> buf(sizeof(FuseNotifyInvalEntryOut) + name.size() + 1,
                             0);
    FuseNotifyInvalEntryOut out{};
    out.parent = parent;
    out.namelen = static_cast<uint32_t>(name.size());
    std::memcpy(buf.data(), &out, sizeof(out));
    std::memcpy(buf.data() + sizeof(out), name.data(), name.size());
    return send_notification_payload(kFuseNotifyInvalEntry, buf.data(),
                                     buf.size());
  }

void VhostUserFsTransport::reset_vrings_locked(bool reset_enable_default) {
    // P46-11c: Remove all queued QoS waiters for this transport before
    // resetting vring state (non-blocking under `mu_`).
    VhostQosWaitRegistry::global().unregister_queued_for_transport(
        transport_id_);
    for (auto &vr : vrings_) {
      if (vr->kick_fd >= 0) {
        ::close(vr->kick_fd);
        vr->kick_fd = -1;
      }
      vr->kick_gen.fetch_add(1, std::memory_order_acq_rel);
      vr->inuse.store(0, std::memory_order_release);
      vr->backpressure_stalled.store(false, std::memory_order_release);
      vr->inuse_cap_stalled.store(false, std::memory_order_release);
      {
        std::lock_guard<std::mutex> ulk(vr->used_mu);
        if (vr->call_fd >= 0) {
          ::close(vr->call_fd);
          vr->call_fd = -1;
        }
        vr->signalled_used = 0;
        vr->signalled_used_valid = false;
      }
      if (vr->err_fd >= 0) {
        ::close(vr->err_fd);
        vr->err_fd = -1;
      }
      vr->num = 0;
      vr->desc_user_addr = 0;
      vr->avail_user_addr = 0;
      vr->used_user_addr = 0;
      {
        std::lock_guard<std::mutex> alk(vr->avail_mu);
        vr->last_avail_idx = 0;
        vr->avail_idx_snapshot.store(0, std::memory_order_release);
      }
      if (reset_enable_default) {
        vr->enabled = true;
        vr->enable_explicitly_set = false;
      }
    }
  }

VhostUserFsTransport::VhostUserSplitRingInflightHeader * VhostUserFsTransport::inflight_header_in(
      const InflightShmPtr &shm, uint32_t qidx) {
    if (!shm || !shm->base || qidx >= shm->num_queues || shm->queue_size == 0) {
      return nullptr;
    }
    const size_t per_q = sizeof(VhostUserSplitRingInflightHeader) +
                         static_cast<size_t>(shm->queue_size) *
                             sizeof(VhostUserSplitRingInflightDesc);
    if ((static_cast<size_t>(qidx) + 1) * per_q > shm->usable_size) {
      return nullptr;
    }
    return reinterpret_cast<VhostUserSplitRingInflightHeader *>(
        shm->base + qidx * per_q);
  }

bool VhostUserFsTransport::map_inflight_shm_locked(int fd, uint64_t map_size, uint64_t mmap_offset,
                               uint16_t nq, uint16_t qsz, bool init_headers) {
    unmap_inflight_shm_locked();
    if (fd < 0 || nq == 0 || qsz == 0) return false;
    // P73 (G71-P0-26): Hard bounds & overflow checks on untrusted VMM
    // inflight SHMFD descriptor sizes/offsets + backing file size validation.
    static constexpr uint64_t kMaxInflightShmBytes = 64ULL * 1024 * 1024;
    const uint64_t per_q = sizeof(VhostUserSplitRingInflightHeader) +
                           static_cast<uint64_t>(qsz) *
                               sizeof(VhostUserSplitRingInflightDesc);
    const uint64_t need = per_q * nq;
    if (map_size < need || map_size > kMaxInflightShmBytes) return false;
    long ps = ::sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    const uint64_t page_sz = static_cast<uint64_t>(ps);
    const uint64_t aligned_off = (mmap_offset / page_sz) * page_sz;
    const uint64_t delta = mmap_offset - aligned_off;
    if (map_size > UINT64_MAX - delta) return false;
    if (mmap_offset > UINT64_MAX - map_size) return false;
    if (aligned_off >
        static_cast<uint64_t>(std::numeric_limits<off_t>::max())) {
      return false;
    }
    const uint64_t raw_len = map_size + delta;
    if (raw_len > kMaxInflightShmBytes ||
        raw_len > static_cast<uint64_t>(std::numeric_limits<size_t>::max())) {
      return false;
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0 || st.st_size < 0 ||
        static_cast<uint64_t>(st.st_size) < mmap_offset + map_size) {
      return false;
    }
    void *p = ::mmap(nullptr, static_cast<size_t>(raw_len),
                     PROT_READ | PROT_WRITE, MAP_SHARED, fd,
                     static_cast<off_t>(aligned_off));
    if (p == MAP_FAILED) return false;
    auto m = std::make_shared<InflightShmMapping>();
    m->raw_map = static_cast<uint8_t *>(p);
    m->raw_map_size = static_cast<size_t>(raw_len);
    m->base = m->raw_map + delta;
    m->usable_size = static_cast<size_t>(map_size);
    m->num_queues = nq;
    m->queue_size = qsz;
    inflight_shm_ = std::move(m);
    inflight_shm_base_ = inflight_shm_->base;
    inflight_shm_map_size_ = inflight_shm_->usable_size;
    inflight_num_queues_ = nq;
    inflight_queue_size_ = qsz;
    if (init_headers) {
      std::memset(inflight_shm_base_, 0, inflight_shm_map_size_);
      for (uint16_t q = 0; q < nq; ++q) {
        auto *ih = inflight_header_for_queue(q);
        if (ih) {
          ih->version = 1;
          ih->desc_num = qsz;
          ih->features = negotiated_features_;
        }
      }
    }
    return true;
  }

void VhostUserFsTransport::recover_inflight_heads_for_queue(VringState &vr, uint32_t qidx,
                                        uint32_t num,
                                        const VirtqUsedHeader *used_hdr,
                                        const VirtqUsedElem *used_ring) {
    if (!vr.inflight_recovery_pending) return;
    vr.inflight_recovery_pending = false;
    auto *ih = inflight_header_for_queue(qidx);
    if (!ih || !used_hdr || !used_ring || num == 0) return;
    const uint16_t actual_used =
        __atomic_load_n(&used_hdr->idx, __ATOMIC_ACQUIRE);
    const uint16_t logged_used =
        __atomic_load_n(&ih->used_idx, __ATOMIC_ACQUIRE);
    const uint16_t last_head =
        __atomic_load_n(&ih->last_batch_head, __ATOMIC_ACQUIRE);
    const uint8_t commit_pending =
        __atomic_load_n(&ih->reserved[0], __ATOMIC_ACQUIRE);
    // P26 (P0-6) + P69 (G63-P1-16): Reconcile `last_batch_head` when pre-commit
    // fence (`commit_pending != 0`) was active, supporting both post-used-idx
    // crash (`actual_used == logged_used + 1`) and legacy `actual_used == logged_used`.
    if (commit_pending != 0 &&
        (actual_used == logged_used ||
         actual_used == static_cast<uint16_t>(logged_used + 1)) &&
        last_head < inflight_queue_size_) {
      auto *ld = inflight_desc_for_queue(qidx, last_head);
      if (ld && __atomic_load_n(&ld->inflight, __ATOMIC_ACQUIRE) != 0) {
        const VirtqUsedElem &ue =
            used_ring[static_cast<uint16_t>(actual_used - 1) % num];
        if (ue.id == last_head) {
          __atomic_store_n(&ld->inflight, static_cast<uint8_t>(0),
                           __ATOMIC_RELEASE);
        }
      }
      __atomic_store_n(&ih->used_idx, actual_used, __ATOMIC_RELEASE);
      __atomic_store_n(&ih->reserved[0], static_cast<uint8_t>(0),
                       __ATOMIC_RELEASE);
    }
    std::vector<std::pair<uint64_t, uint16_t>> surviving;
    const uint16_t qsz =
        std::min<uint16_t>(inflight_queue_size_, static_cast<uint16_t>(num));
    uint64_t max_ctr = 0;
    for (uint16_t h = 0; h < qsz; ++h) {
      auto *d = inflight_desc_for_queue(qidx, h);
      if (d && __atomic_load_n(&d->inflight, __ATOMIC_ACQUIRE) != 0) {
        uint64_t ctr = __atomic_load_n(&d->counter, __ATOMIC_ACQUIRE);
        if (ctr > max_ctr) max_ctr = ctr;
        surviving.emplace_back(ctr, h);
      }
    }
    if (max_ctr > inflight_seq_.load(std::memory_order_relaxed)) {
      inflight_seq_.store(max_ctr, std::memory_order_release);
    }
    std::sort(surviving.begin(), surviving.end());
    vr.pending_replay_heads.clear();
    vr.pending_replay_heads.reserve(surviving.size());
    for (const auto &kv : surviving) {
      vr.pending_replay_heads.push_back(kv.second);
    }
    // P29 (P0-8): Derive last_avail_idx = used_idx + surviving.size() so
    // surviving in-flight descriptors are replayed exactly once and never
    // re-fetched from avail_ring (eliminates crash-recovery double execution).
    vr.last_avail_idx =
        static_cast<uint16_t>(actual_used + surviving.size());
    vr.avail_idx_snapshot.store(vr.last_avail_idx, std::memory_order_release);
  }

bool VhostUserFsTransport::map_and_add_region_locked(const VhostUserMemoryRegion &mr, int mfd) {
    if (mfd < 0 || mr.memory_size == 0) {
      if (mfd >= 0) ::close(mfd);
      return false;
    }
    // P37-19: Enforce advertised slot limit and reject GPA/size wraparound.
    if (mem_table_ && mem_table_->size() >= kVhostUserMaxMemSlots) {
      ::close(mfd);
      return false;
    }
    if (mr.guest_phys_addr > UINT64_MAX - mr.memory_size ||
        mr.userspace_addr > UINT64_MAX - mr.memory_size) {
      ::close(mfd);
      return false;
    }
    long ps = ::sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    const uint64_t page_sz = static_cast<uint64_t>(ps);
    const uint64_t aligned_off = (mr.mmap_offset / page_sz) * page_sz;
    const uint64_t delta = mr.mmap_offset - aligned_off;
    if (mr.memory_size > static_cast<uint64_t>(SIZE_MAX) - delta) {
      ::close(mfd);
      return false;
    }
    size_t mlen = static_cast<size_t>(mr.memory_size + delta);
    void *va = ::mmap(nullptr, mlen, PROT_READ | PROT_WRITE, MAP_SHARED, mfd,
                      static_cast<off_t>(aligned_off));
    if (va == MAP_FAILED) {
      ::close(mfd);
      return false;
    }
    auto mapped = std::make_shared<MappedMemoryRegion>();
    mapped->guest_phys_addr = mr.guest_phys_addr;
    mapped->memory_size = mr.memory_size;
    mapped->userspace_addr = mr.userspace_addr;
    mapped->mmap_offset = delta;
    mapped->host_va = static_cast<uint8_t *>(va);
    mapped->mmap_len = mlen;
    mapped->fd = mfd;
    auto next = std::make_shared<std::vector<MemRegionPtr>>();
    if (mem_table_) {
      next->reserve(mem_table_->size() + 1);
      next->insert(next->end(), mem_table_->begin(), mem_table_->end());
    }
    next->push_back(std::move(mapped));
    mem_table_ = std::move(next);
    return true;
  }

bool VhostUserFsTransport::append_gpa_iovs_locked(uint64_t gpa, size_t len,
                              std::vector<struct iovec> *out) const {
    if (!mem_table_ || !out) return false;
    if (len == 0) return true;  // P41-5: Skip 0-length virtq descriptors cleanly.
    uint64_t cur = gpa;
    size_t rem = len;
    uint32_t hops = 0;
    while (rem > 0 && hops++ < kVhostUserMaxMemSlots + 1) {
      bool found = false;
      for (const auto &r : *mem_table_) {
        if (cur >= r->guest_phys_addr &&
            cur - r->guest_phys_addr < r->memory_size) {
          uint64_t off = cur - r->guest_phys_addr;
          size_t avail = static_cast<size_t>(
              std::min<uint64_t>(rem, r->memory_size - off));
          struct iovec iv {
            r->host_va + r->mmap_offset + off, avail
          };
          out->push_back(iv);
          cur += avail;
          rem -= avail;
          found = true;
          break;
        }
      }
      if (!found) return false;
    }
    return rem == 0;
  }

bool VhostUserFsTransport::resolve_chain_locked(const VirtqDesc *descs, uint32_t num, uint16_t head,
                            std::vector<struct iovec> *in_iovs,
                            std::vector<struct iovec> *out_iovs) {
    if (num == 0 || head >= num) return false;
    uint16_t idx = head;
    uint32_t hops = 0;
    bool seen_write = false;
    while (hops++ < num) {
      if (idx >= num) return false;
      const VirtqDesc &d = descs[idx];
      if (d.flags & kVirtqDescFIndirect) {
        // OASIS Virtio 1.2 Section 2.7.5.3: Indirect descriptor table.
        if (d.len < sizeof(VirtqDesc) || (d.len % sizeof(VirtqDesc)) != 0) {
          return false;
        }
        uint32_t sub_num = d.len / static_cast<uint32_t>(sizeof(VirtqDesc));
        if (sub_num == 0 || sub_num > 4096) return false;
        // P45-5: Support indirect descriptor tables spanning multiple adjacent
        // memslots via append_gpa_iovs_locked() + gather copy (fast-path single
        // contiguous iov directly).
        std::vector<struct iovec> tbl_iovs;
        if (!append_gpa_iovs_locked(d.addr, d.len, &tbl_iovs) ||
            tbl_iovs.empty()) {
          return false;
        }
        const VirtqDesc *sub = nullptr;
        std::vector<VirtqDesc> sub_copy;
        if (tbl_iovs.size() == 1 && tbl_iovs[0].iov_len == d.len &&
            tbl_iovs[0].iov_base != nullptr) {
          sub = reinterpret_cast<const VirtqDesc *>(tbl_iovs[0].iov_base);
        } else {
          sub_copy.resize(sub_num);
          uint8_t *dst = reinterpret_cast<uint8_t *>(sub_copy.data());
          size_t off = 0;
          for (const auto &s : tbl_iovs) {
            if (s.iov_len > d.len - off || (s.iov_len > 0 && !s.iov_base)) {
              return false;
            }
            if (s.iov_len > 0) {
              std::memcpy(dst + off, s.iov_base, s.iov_len);
              off += s.iov_len;
            }
          }
          if (off != d.len) return false;
          sub = sub_copy.data();
        }
        indirect_descs_.fetch_add(1, std::memory_order_relaxed);
        uint16_t sidx = 0;
        uint32_t shops = 0;
        while (shops++ < sub_num) {
          if (sidx >= sub_num) return false;
          const VirtqDesc &sd = sub[sidx];
          if (sd.flags & kVirtqDescFIndirect) return false;
          if (sd.len == 0) return false;
          bool is_write = (sd.flags & kVirtqDescFWrite) != 0;
          if (!is_write && seen_write) return false;
          if (is_write) seen_write = true;
          if (!append_gpa_iovs_locked(sd.addr, sd.len,
                                      is_write ? out_iovs : in_iovs)) {
            return false;
          }
          if ((sd.flags & kVirtqDescFNext) == 0) break;
          if (shops >= sub_num) return false;  // Cycle in indirect table!
          sidx = sd.next;
        }
      } else {
        if (d.len == 0) return false;
        bool is_write = (d.flags & kVirtqDescFWrite) != 0;
        if (!is_write && seen_write) return false;
        if (is_write) seen_write = true;
        if (!append_gpa_iovs_locked(d.addr, d.len,
                                    is_write ? out_iovs : in_iovs)) {
          return false;
        }
      }
      if ((d.flags & kVirtqDescFNext) == 0) return true;
      idx = d.next;
    }
    // Exhausted `num` hops with NEXT still set -> cyclic descriptor chain!
    return false;
  }

void VhostUserFsTransport::gather_fuse_in_prefix(const std::vector<struct iovec> &in_iovs,
                                    uint32_t *opcode_out,
                                    uint64_t *unique_out) {
    uint8_t hdr_bytes[16] = {};
    size_t got = 0;
    for (const auto &iv : in_iovs) {
      if (got >= sizeof(hdr_bytes)) break;
      size_t take = std::min(iv.iov_len, sizeof(hdr_bytes) - got);
      if (take > 0 && iv.iov_base) {
        std::memcpy(hdr_bytes + got, iv.iov_base, take);
        got += take;
      }
    }
    if (got >= 8 && opcode_out) {
      std::memcpy(opcode_out, hdr_bytes + 4, 4);
    }
    if (got >= 16 && unique_out) {
      std::memcpy(unique_out, hdr_bytes + 8, 8);
    }
  }

void VhostUserFsTransport::maybe_signal_call_locked(VringState &vr,
                                const VirtqAvailHeader *avail_hdr,
                                const uint16_t *used_event_ptr,
                                uint16_t old_used, uint16_t new_used,
                                bool ev_idx, bool notify_on_empty,
                                bool queue_empty) {
    if (vr.call_fd < 0) return;
    // P37-19 + P47-10: Track signalled_used (with first-IRQ guarantee &
    // wraparound invalidation) and honor VIRTIO_F_NOTIFY_ON_EMPTY (bit 24)
    // whenever negotiated and the virtqueue drains empty.
    uint16_t eff_old = old_used;
    bool force_first = !vr.signalled_used_valid;
    if (!force_first) {
      if (static_cast<uint16_t>(new_used - vr.signalled_used) <
          static_cast<uint16_t>(0x8000u)) {
        eff_old = vr.signalled_used;
      } else {
        vr.signalled_used_valid = false;
        force_first = true;
      }
    }
    uint16_t used_event = 0;
    uint16_t aflags = 0;
    if (!force_first) {
      std::atomic_thread_fence(std::memory_order_seq_cst);
      if (ev_idx && used_event_ptr) {
        used_event = __atomic_load_n(used_event_ptr, __ATOMIC_ACQUIRE);
      } else if (avail_hdr) {
        aflags = __atomic_load_n(&avail_hdr->flags, __ATOMIC_ACQUIRE);
      }
    }
    bool triggered_by_empty = false;
    const bool need_irq = vring_should_notify(
        force_first, ev_idx && (used_event_ptr != nullptr), used_event, aflags,
        new_used, eff_old, notify_on_empty, queue_empty, &triggered_by_empty);
    if (!need_irq) {
      call_suppressed_.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    uint64_t one = 1;
    ssize_t wn = ::write(vr.call_fd, &one, sizeof(one));
    if (wn == static_cast<ssize_t>(sizeof(one))) {
      vr.signalled_used = new_used;
      vr.signalled_used_valid = true;
      call_signals_.fetch_add(1, std::memory_order_relaxed);
      if (triggered_by_empty) {
        notify_on_empty_irqs_.fetch_add(1, std::memory_order_relaxed);
      }
    }
  }

bool VhostUserFsTransport::send_notification_payload_impl(
    int32_t notify_code, const void *payload, size_t payload_len,
    bool allow_queue) {
    // P76 (G71-P1-15): Admission gate so close_and_drain_vnotify_queue() waits
    // cleanly for all in-flight notification emitters before vring teardown.
    {
      std::lock_guard<std::mutex> nlk(vnotify_mu_);
      if (vnotify_closed_) return false;
      ++vnotify_active_senders_;
    }
    struct ActiveSenderGuard {
      std::mutex &mu;
      std::condition_variable &cv;
      size_t &cnt;
      ~ActiveSenderGuard() {
        std::lock_guard<std::mutex> lk(mu);
        if (cnt > 0) --cnt;
        if (cnt == 0) cv.notify_all();
      }
    } sender_guard{vnotify_mu_, vnotify_cv_, vnotify_active_senders_};

    bool need_enqueue = false;
    {
      std::shared_lock<std::shared_mutex> lk(mu_);
      if (!advertise_notify_q_ ||
          (negotiated_features_ & kVirtioFsFNotification) == 0) {
        return false;
      }
      constexpr uint32_t kNotifyQ = 1;
      if (vrings_.size() <= kNotifyQ) return false;
      auto &vr = *vrings_[kNotifyQ];
      if (!vr.enabled || vr.num == 0) return false;

      const bool ev_idx = (negotiated_features_ & kVirtioRingFEventIdx) != 0;
      const bool notify_on_empty =
          (negotiated_features_ & kVirtioFNotifyOnEmpty) != 0;
      const size_t extra = ev_idx ? sizeof(uint16_t) : 0;
      const uint32_t num = vr.num;

      auto *descs = reinterpret_cast<VirtqDesc *>(
          translate_uva_locked(vr.desc_user_addr, num * sizeof(VirtqDesc)));
      auto *avail_hdr = reinterpret_cast<VirtqAvailHeader *>(
          translate_uva_locked(vr.avail_user_addr,
                               sizeof(VirtqAvailHeader) +
                                   num * sizeof(uint16_t) + extra));
      auto *used_hdr = reinterpret_cast<VirtqUsedHeader *>(translate_uva_locked(
          vr.used_user_addr,
          sizeof(VirtqUsedHeader) + num * sizeof(VirtqUsedElem) + extra));
      if (!descs || !avail_hdr || !used_hdr) return false;

      auto *avail_ring = reinterpret_cast<uint16_t *>(
          reinterpret_cast<uint8_t *>(avail_hdr) + sizeof(VirtqAvailHeader));
      auto *used_ring = reinterpret_cast<VirtqUsedElem *>(
          reinterpret_cast<uint8_t *>(used_hdr) + sizeof(VirtqUsedHeader));
      const uint16_t *used_event_ptr = ev_idx ? (avail_ring + num) : nullptr;
      uint16_t *avail_event_ptr =
          ev_idx ? reinterpret_cast<uint16_t *>(used_ring + num) : nullptr;

      std::lock_guard<std::mutex> alk(vr.avail_mu);
      uint16_t cur_avail = __atomic_load_n(&avail_hdr->idx, __ATOMIC_ACQUIRE);
      if (vr.last_avail_idx == cur_avail) {
        if (!allow_queue) return false;
        need_enqueue = true;
      } else {
        uint16_t head = avail_ring[vr.last_avail_idx % num];
        // P29 (P0-8): Validate and fill guest notification buffer BEFORE
        // advancing last_avail_idx so malformed/short descriptors never leak
        // queue slots.
        std::vector<struct iovec> in_iovs;
        std::vector<struct iovec> out_iovs;
        if (!resolve_chain_locked(descs, num, head, &in_iovs, &out_iovs) ||
            out_iovs.empty()) {
          return false;
        }
        size_t written = write_notify_message_to_iovs(
            out_iovs.data(), static_cast<int>(out_iovs.size()), notify_code,
            payload, payload_len);
        if (written == 0) return false;

        vr.last_avail_idx++;
        vr.avail_idx_snapshot.store(vr.last_avail_idx,
                                    std::memory_order_release);
        if (avail_event_ptr) {
          __atomic_store_n(avail_event_ptr, vr.last_avail_idx,
                           __ATOMIC_RELEASE);
        }

        {
          std::lock_guard<std::mutex> ulk(vr.used_mu);
          uint16_t old_u = __atomic_load_n(&used_hdr->idx, __ATOMIC_RELAXED);
          VirtqUsedElem &ue = used_ring[old_u % num];
          ue.id = head;
          ue.len = static_cast<uint32_t>(written);
          uint16_t new_u = static_cast<uint16_t>(old_u + 1);
          __atomic_store_n(&used_hdr->idx, new_u, __ATOMIC_RELEASE);
          vr.completed_total.fetch_add(1, std::memory_order_relaxed);
          std::atomic_thread_fence(std::memory_order_seq_cst);
          const bool q_empty =
              (__atomic_load_n(&avail_hdr->idx, __ATOMIC_ACQUIRE) ==
               vr.last_avail_idx);
          maybe_signal_call_locked(vr, avail_hdr, used_event_ptr, old_u, new_u,
                                   ev_idx, notify_on_empty, q_empty);
        }
        notifications_sent_.fetch_add(1, std::memory_order_relaxed);
        return true;
      }
    }

    if (need_enqueue) {
      std::lock_guard<std::mutex> nlk(vnotify_mu_);
      if (vnotify_closed_) return false;
      if (pending_notifies_.size() >= kMaxPendingNotifies) {
        pending_notifies_.pop_front();
        notify_dropped_total_.fetch_add(1, std::memory_order_relaxed);
      }
      PendingNotify pn;
      pn.code = notify_code;
      if (payload && payload_len > 0) {
        pn.payload.assign(static_cast<const char *>(payload), payload_len);
      }
      pending_notifies_.push_back(std::move(pn));
      notify_queued_total_.fetch_add(1, std::memory_order_relaxed);
      return true;
    }
    return false;
  }

size_t VhostUserFsTransport::flush_pending_notifications() {
    size_t sent = 0;
    for (size_t i = 0; i < kMaxPendingNotifies; ++i) {
      PendingNotify pn;
      {
        std::lock_guard<std::mutex> nlk(vnotify_mu_);
        if (vnotify_closed_ || pending_notifies_.empty()) break;
        pn = std::move(pending_notifies_.front());
        pending_notifies_.pop_front();
      }
      if (!send_notification_payload_impl(
              pn.code, pn.payload.empty() ? nullptr : pn.payload.data(),
              pn.payload.size(), /*allow_queue=*/false)) {
        std::lock_guard<std::mutex> nlk(vnotify_mu_);
        if (!vnotify_closed_) {
          if (pending_notifies_.size() >= kMaxPendingNotifies) {
            pending_notifies_.pop_back();
            notify_dropped_total_.fetch_add(1, std::memory_order_relaxed);
          }
          pending_notifies_.push_front(std::move(pn));
        } else {
          notify_dropped_total_.fetch_add(1, std::memory_order_relaxed);
        }
        break;
      }
      ++sent;
    }
    return sent;
  }

void VhostUserFsTransport::close_and_drain_vnotify_queue(uint64_t timeout_ms) {
    std::unique_lock<std::mutex> nlk(vnotify_mu_);
    vnotify_closed_ = true;
    if (!pending_notifies_.empty()) {
      notify_dropped_total_.fetch_add(pending_notifies_.size(),
                                      std::memory_order_relaxed);
      pending_notifies_.clear();
    }
    ++vnotify_kick_epoch_;
    vnotify_cv_.notify_all();
    if (vnotify_active_senders_ > 0) {
      vnotify_cv_.wait_for(nlk, std::chrono::milliseconds(timeout_ms),
                           [&]() { return vnotify_active_senders_ == 0; });
    }
  }

bool VhostUserFsTransport::wait_for_vnotify_drain(uint64_t timeout_ms) {
    std::unique_lock<std::mutex> nlk(vnotify_mu_);
    return vnotify_cv_.wait_for(
        nlk, std::chrono::milliseconds(timeout_ms), [&]() {
          return vnotify_active_senders_ == 0 && pending_notifies_.empty();
        });
  }

bool VhostUserFsTransport::wait_for_vnotify_flush_event(
    uint64_t *seen_epoch, const std::atomic<bool> &running) {
    if (!seen_epoch) return false;
    std::unique_lock<std::mutex> nlk(vnotify_mu_);
    vnotify_cv_.wait(nlk, [&]() {
      if (!running.load(std::memory_order_acquire)) return true;
      if (vnotify_closed_) return false;
      return !pending_notifies_.empty() && vnotify_kick_epoch_ != *seen_epoch;
    });
    if (!running.load(std::memory_order_acquire)) return false;
    *seen_epoch = vnotify_kick_epoch_;
    return true;
  }

size_t VhostUserFsTransport::process_vring_impl(uint32_t qidx, const AsyncSubmitFn *async_submit) {
    std::shared_lock<std::shared_mutex> lk(mu_);
    if (is_draining()) return 0;
    if (qidx >= vrings_.size()) return 0;
    // Notification queue (VQ 1) holds guest-posted empty buffers consumed by
    // send_notification_payload(); kicking VQ 1 flushes buffered notifications.
    if (qidx == 1 && advertise_notify_q_ &&
        (negotiated_features_ & kVirtioFsFNotification) != 0) {
      lk.unlock();
      signal_vnotify_kick();
      return flush_pending_notifications();
    }
    auto &vr = *vrings_[qidx];
    if (!vr.enabled || vr.num == 0) return 0;
    MemTablePtr mem_pin = mem_table_;
    if (!mem_pin) return 0;

    const bool ev_idx = (negotiated_features_ & kVirtioRingFEventIdx) != 0;
    const bool notify_on_empty =
        (negotiated_features_ & kVirtioFNotifyOnEmpty) != 0;
    const size_t extra = ev_idx ? sizeof(uint16_t) : 0;
    const uint32_t num = vr.num;

    auto *descs = reinterpret_cast<VirtqDesc *>(
        translate_uva_locked(vr.desc_user_addr, num * sizeof(VirtqDesc)));
    auto *avail_hdr = reinterpret_cast<VirtqAvailHeader *>(translate_uva_locked(
        vr.avail_user_addr,
        sizeof(VirtqAvailHeader) + num * sizeof(uint16_t) + extra));
    auto *used_hdr = reinterpret_cast<VirtqUsedHeader *>(translate_uva_locked(
        vr.used_user_addr,
        sizeof(VirtqUsedHeader) + num * sizeof(VirtqUsedElem) + extra));
    if (!descs || !avail_hdr || !used_hdr) return 0;

    auto *avail_ring = reinterpret_cast<uint16_t *>(
        reinterpret_cast<uint8_t *>(avail_hdr) + sizeof(VirtqAvailHeader));
    auto *used_ring = reinterpret_cast<VirtqUsedElem *>(
        reinterpret_cast<uint8_t *>(used_hdr) + sizeof(VirtqUsedHeader));
    const uint16_t *used_event_ptr = ev_idx ? (avail_ring + num) : nullptr;
    uint16_t *avail_event_ptr =
        ev_idx ? reinterpret_cast<uint16_t *>(used_ring + num) : nullptr;

    std::lock_guard<std::mutex> alk(vr.avail_mu);
    recover_inflight_heads_for_queue(vr, qidx, num, used_hdr, used_ring);
    size_t processed = 0;
    size_t inline_processed = 0;
    uint16_t inline_old_used = 0;
    uint16_t inline_new_used = 0;

    auto release_vring_inuse = [](VringState &v) {
      uint32_t cur = v.inuse.load(std::memory_order_relaxed);
      while (cur > 0 &&
             !v.inuse.compare_exchange_weak(cur, cur - 1,
                                            std::memory_order_seq_cst,
                                            std::memory_order_relaxed)) {
      }
    };

    auto dispatch_one_head = [&](uint16_t head, bool is_replay) -> bool {
      // P45-5: Hard per-vring inuse < num bound so a bursty/malicious guest
      // can never overflow inflight_shm or overwrite used_ring slots.
      if (vr.inuse.load(std::memory_order_acquire) >= num) {
        vr.inuse_cap_stalled.store(true, std::memory_order_seq_cst);
        if (vr.inuse.load(std::memory_order_acquire) >= num) {
          return false;
        }
        vr.inuse_cap_stalled.store(false, std::memory_order_release);
      }

      std::vector<struct iovec> in_iovs;
      std::vector<struct iovec> out_iovs;
      in_iovs.reserve(4);
      out_iovs.reserve(18);
      bool valid = resolve_chain_locked(descs, num, head, &in_iovs, &out_iovs);

      uint32_t peek_opcode = 0;
      uint64_t peek_unique = 0;
      if (valid && !in_iovs.empty()) {
        gather_fuse_in_prefix(in_iovs, &peek_opcode, &peek_unique);
      }

      // P18 (P1-4) + P23 (P0-3) + P46-11c: Anti-deadlock opcode QoS + race-free
      // cross-mount fair FIFO wakeup via VhostQosWaitRegistry (re-checks
      // try_acquire() after registering so a concurrent release can never lose
      // a wakeup).
      bool qos_counted = false;
      bool hit_global_limit = false;
      auto admit = qos_.try_acquire(peek_opcode, &qos_counted, &hit_global_limit);
      if (admit == VhostInflightQos::AdmitResult::kBackpressure) {
        std::shared_ptr<WakeState> ws = wake_state_;
        std::shared_ptr<VringState> vr_sp = vrings_[qidx];
        auto make_wake_fn = [ws, vr_sp, qidx]() {
          vr_sp->backpressure_stalled.store(false, std::memory_order_release);
          VringUpdateCallback cb;
          {
            std::lock_guard<std::mutex> clk(ws->mu);
            if (!ws->alive) return;
            cb = ws->on_vring_wake ? ws->on_vring_wake : ws->on_vring_update;
          }
          if (cb) {
            ws->wake_signals.fetch_add(1, std::memory_order_relaxed);
            cb(qidx);
          }
        };
        for (int attempt = 0; attempt < 2; ++attempt) {
          vr.backpressure_stalled.store(true, std::memory_order_seq_cst);
          VhostQosWaitRegistry::global().register_waiter(
              transport_id_, qidx, make_wake_fn,
              /*mount_local_only=*/!hit_global_limit);
          bool retry_hit_global = false;
          admit =
              qos_.try_acquire(peek_opcode, &qos_counted, &retry_hit_global);
          if (admit != VhostInflightQos::AdmitResult::kBackpressure) {
            VhostQosWaitRegistry::global().unregister_waiter(transport_id_,
                                                             qidx);
            vr.backpressure_stalled.store(false, std::memory_order_release);
            break;
          }
          hit_global_limit = retry_hit_global;
          if (vr.backpressure_stalled.load(std::memory_order_acquire)) {
            VhostQosWaitRegistry::global().register_waiter(
                transport_id_, qidx, make_wake_fn,
                /*mount_local_only=*/!hit_global_limit);
            return false;
          }
        }
        if (admit == VhostInflightQos::AdmitResult::kBackpressure) {
          vr.backpressure_stalled.store(true, std::memory_order_seq_cst);
          // P61 (N-P1-22): Record blocked vring & queue wait telemetry in QoS.
          uint64_t blocked_cnt = 0;
          for (const auto &v : vrings_) {
            if (v && v->backpressure_stalled.load(std::memory_order_relaxed)) {
              blocked_cnt++;
            }
          }
          qos_.record_blocked_vrings(blocked_cnt);
          qos_.record_queue_wait_us(1);
          VhostQosWaitRegistry::global().register_waiter(
              transport_id_, qidx, std::move(make_wake_fn),
              /*mount_local_only=*/!hit_global_limit);
          return false;
        }
      }

      vr.inuse.fetch_add(1, std::memory_order_acq_rel);
      if (!is_replay) {
        inflight_mark_pop(qidx, head);
        vr.last_avail_idx++;
        vr.avail_idx_snapshot.store(vr.last_avail_idx,
                                    std::memory_order_release);
      }

      if (admit == VhostInflightQos::AdmitResult::kUnmounting) {
        size_t written = 0;
        const bool no_reply_op =
            (peek_opcode == 2 || peek_opcode == 36 || peek_opcode == 41 ||
             peek_opcode == 42);
        if (!no_reply_op && valid && !out_iovs.empty()) {
          FuseOutHeader out_hdr{};
          out_hdr.len = sizeof(FuseOutHeader);
          out_hdr.error = -ENOTCONN;
          out_hdr.unique = peek_unique;
          written = VirtioFsDispatcher::write_to_iovs(
              out_iovs.data(), static_cast<int>(out_iovs.size()), &out_hdr,
              sizeof(out_hdr), nullptr, 0);
        }
        {
          std::lock_guard<std::mutex> ulk(vr.used_mu);
          uint16_t cur_used = __atomic_load_n(&used_hdr->idx, __ATOMIC_RELAXED);
          if (inline_processed == 0) inline_old_used = cur_used;
          VirtqUsedElem &ue = used_ring[cur_used % num];
          ue.id = head;
          ue.len = static_cast<uint32_t>(written);
          inline_new_used = static_cast<uint16_t>(cur_used + 1);
          inflight_pre_commit_used(qidx, head, inline_new_used);
          __atomic_store_n(&used_hdr->idx, inline_new_used, __ATOMIC_RELEASE);
          inflight_post_commit_clear(qidx, head, inline_new_used, true);
          vr.completed_total.fetch_add(1, std::memory_order_relaxed);
        }
        release_vring_inuse(vr);
        inline_processed++;
        processed++;
        return true;
      }

      const uint32_t slot_id = qidx * num + head;
      const auto op_cls = classify_fuse_opcode(peek_opcode);
      // P23 (P0-3): Only kControlBypass (INIT/INTERRUPT/DESTROY) executes
      // inline on vq_event_loop; kOrderedNonReject (FLUSH/RELEASE/RELEASEDIR/
      // FORGET/BATCH_FORGET) still bypasses QoS rejection but dispatches
      // asynchronously onto Photon workers so FLUSH/RELEASE never invoke
      // Photon I/O from a raw OS thread.
      bool run_inline = (async_submit == nullptr) || !(*async_submit) ||
                        !valid || in_iovs.empty() ||
                        op_cls == FuseOpcodeClass::kControlBypass;

      if (run_inline) {
        size_t written = 0;
        PostReplyCallback post_publish_cb;
        if (peek_opcode == kFuseOpInit || peek_opcode == kFuseOpDestroy) {
          // P33-13 + P76 (G71-P1-16): Serialize FUSE_INIT/FUSE_DESTROY across
          // sibling VQs via `fuse_init_rwlock_`, drain in-flight ops, and ONLY
          // clear transient `unmounting` AFTER FUSE_INIT succeeds (error == 0
          // && dispatcher_.is_initialized()).
          std::unique_lock<std::shared_mutex> init_wl(fuse_init_rwlock_);
          init_drain_depth_.fetch_add(1, std::memory_order_acq_rel);
          drain_in_flight();
          if (peek_opcode == kFuseOpDestroy) {
            qos_.set_unmounting(true);
            VhostQosWaitRegistry::global().wake_all_for_transport(
                transport_id_);
          }
          if (valid && !in_iovs.empty()) {
            written = dispatcher_.process_virtqueue_request(
                in_iovs.data(), static_cast<int>(in_iovs.size()),
                out_iovs.empty() ? nullptr : out_iovs.data(),
                static_cast<int>(out_iovs.size()), slot_id, &post_publish_cb,
                is_replay);
            if (peek_opcode == kFuseOpInit &&
                written >= sizeof(FuseOutHeader) &&
                dispatcher_.is_initialized() &&
                !qos_.is_lifecycle_unmounting()) {
              FuseOutHeader init_reply_hdr{};
              size_t copied = 0;
              auto *dst = reinterpret_cast<uint8_t *>(&init_reply_hdr);
              for (const auto &ov : out_iovs) {
                if (copied >= sizeof(init_reply_hdr)) break;
                const size_t take =
                    std::min(ov.iov_len, sizeof(init_reply_hdr) - copied);
                if (take > 0 && ov.iov_base) {
                  std::memcpy(dst + copied, ov.iov_base, take);
                  copied += take;
                }
              }
              if (copied == sizeof(init_reply_hdr) &&
                  init_reply_hdr.error == 0) {
                qos_.set_unmounting(false);
              }
            }
          }
          init_drain_depth_.fetch_sub(1, std::memory_order_acq_rel);
        } else {
          std::shared_lock<std::shared_mutex> init_rl(fuse_init_rwlock_);
          if (valid && !in_iovs.empty()) {
            written = dispatcher_.process_virtqueue_request(
                in_iovs.data(), static_cast<int>(in_iovs.size()),
                out_iovs.empty() ? nullptr : out_iovs.data(),
                static_cast<int>(out_iovs.size()), slot_id, &post_publish_cb,
                is_replay);
          }
        }
        qos_.release(qos_counted);
        bool published = false;
        if (head < num) {
          std::lock_guard<std::mutex> ulk(vr.used_mu);
          uint16_t cur_used = __atomic_load_n(&used_hdr->idx, __ATOMIC_RELAXED);
          if (inline_processed == 0) inline_old_used = cur_used;
          VirtqUsedElem &ue = used_ring[cur_used % num];
          ue.id = head;
          ue.len = static_cast<uint32_t>(written);
          inline_new_used = static_cast<uint16_t>(cur_used + 1);
          inflight_pre_commit_used(qidx, head, inline_new_used);
          __atomic_store_n(&used_hdr->idx, inline_new_used, __ATOMIC_RELEASE);
          inflight_post_commit_clear(qidx, head, inline_new_used, true);
          vr.completed_total.fetch_add(1, std::memory_order_relaxed);
          inline_processed++;
          published = true;
        }
        release_vring_inuse(vr);
        if (published && post_publish_cb) {
          post_publish_cb();
        }
      } else {
        // Pin `mem_pin` (MemTablePtr) AND `shm_pin` (InflightShmPtr) inside
        // the async closure so guest memory & inflight SHMFD stay mapped even
        // if SET_INFLIGHT_FD / cleanup races a drain timeout.
        std::shared_lock<std::shared_mutex> init_rl(fuse_init_rwlock_);
        InflightShmPtr shm_pin = inflight_shm_;
        in_flight_.fetch_add(1, std::memory_order_acq_rel);
        init_rl.unlock();
        auto in_copy = std::make_shared<std::vector<struct iovec>>(
            std::move(in_iovs));
        auto out_copy = std::make_shared<std::vector<struct iovec>>(
            std::move(out_iovs));
        // P50 (P0-A15): Capture shared ownership of VringState, Dispatcher,
        // QoS, WakeState, and AsyncLifecycle so a 5s drain timeout during
        // transport destruction NEVER causes heap UAF on late Photon workers.
        std::shared_ptr<VringState> vr_sp = vrings_[qidx];
        auto life = async_life_;
        auto disp_sp = dispatcher_sp_;
        auto qos_sp = qos_sp_;
        auto wake_sp = wake_state_;
        (*async_submit)([this, life, disp_sp, qos_sp, wake_sp, qidx, vr_sp, num,
                         head, slot_id, used_hdr, used_ring, avail_hdr,
                         used_event_ptr, ev_idx, notify_on_empty, qos_counted,
                         is_replay, in_copy, out_copy, mem_pin, shm_pin]() {
          PostReplyCallback post_publish_cb;
          size_t written = disp_sp->process_virtqueue_request(
              in_copy->data(), static_cast<int>(in_copy->size()),
              out_copy->empty() ? nullptr : out_copy->data(),
              static_cast<int>(out_copy->size()), slot_id, &post_publish_cb,
              is_replay);
          std::shared_lock<std::shared_mutex> plk(life->post_mu);
          const bool server_alive = life->alive.load(std::memory_order_acquire);
          {
            std::lock_guard<std::mutex> ulk(vr_sp->used_mu);
            uint16_t old_u = __atomic_load_n(&used_hdr->idx, __ATOMIC_RELAXED);
            VirtqUsedElem &ue = used_ring[old_u % num];
            ue.id = head;
            ue.len = static_cast<uint32_t>(written);
            uint16_t new_u = static_cast<uint16_t>(old_u + 1);
            inflight_pre_commit_used_in(shm_pin, qidx, head, new_u);
            __atomic_store_n(&used_hdr->idx, new_u, __ATOMIC_RELEASE);
            inflight_post_commit_clear_in(shm_pin, qidx, head, new_u, true);
            vr_sp->completed_total.fetch_add(1, std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            if (server_alive) {
              const bool q_empty =
                  (vr_sp->inuse.load(std::memory_order_acquire) <= 1u) &&
                  (__atomic_load_n(&avail_hdr->idx, __ATOMIC_ACQUIRE) ==
                   vr_sp->avail_idx_snapshot.load(std::memory_order_acquire));
              maybe_signal_call_locked(*vr_sp, avail_hdr, used_event_ptr, old_u,
                                       new_u, ev_idx, notify_on_empty, q_empty);
            }
          }
          // P45-11: Run post-publish hook (e.g. OpLog mark_reclaimable)
          // strictly AFTER used_hdr->idx has been published to guest RAM!
          if (post_publish_cb) {
            post_publish_cb();
          }
          // P45-5: Release per-vring inuse slot with seq_cst before checking
          // inuse_cap_stalled so paused vrings resume promptly.
          uint32_t cur_inuse = vr_sp->inuse.load(std::memory_order_relaxed);
          while (cur_inuse > 0 &&
                 !vr_sp->inuse.compare_exchange_weak(
                     cur_inuse, cur_inuse - 1, std::memory_order_seq_cst,
                     std::memory_order_relaxed)) {
          }
          bool woke_inuse = false;
          if (vr_sp->inuse_cap_stalled.load(std::memory_order_acquire)) {
            woke_inuse = vr_sp->inuse_cap_stalled.exchange(
                false, std::memory_order_acq_rel);
          }
          // P46-11c: qos_.release() wakes ONE fair FIFO waiting
          // (transport, vring) across all mounts via VhostQosWaitRegistry.
          qos_sp->release(qos_counted);
          if (server_alive) {
            if (woke_inuse && !is_draining() &&
                init_drain_depth_.load(std::memory_order_acquire) == 0 &&
                wake_sp) {
              VringUpdateCallback wake_cb;
              {
                std::lock_guard<std::mutex> clk(wake_sp->mu);
                if (wake_sp->alive) {
                  wake_cb = wake_sp->on_vring_wake
                                ? wake_sp->on_vring_wake
                                : wake_sp->on_vring_update;
                }
              }
              if (wake_cb) {
                wake_sp->wake_signals.fetch_add(1, std::memory_order_relaxed);
                wake_cb(qidx);
              }
            }
            if (in_flight_.fetch_sub(1, std::memory_order_acq_rel) == 1) {
              std::lock_guard<std::mutex> cv_lk(life->cv_mu);
              life->cv.notify_all();
            }
          }
        });
      }
      processed++;
      return true;
    };

    // Replay any surviving INFLIGHT_SHMFD descriptors in monotonic counter
    // order before consuming new avail_ring entries.
    while (!vr.pending_replay_heads.empty()) {
      uint16_t rh = vr.pending_replay_heads.front();
      if (rh >= num) {
        vr.pending_replay_heads.erase(vr.pending_replay_heads.begin());
        continue;
      }
      if (!dispatch_one_head(rh, /*is_replay=*/true)) break;
      vr.pending_replay_heads.erase(vr.pending_replay_heads.begin());
      inflight_replays_.fetch_add(1, std::memory_order_relaxed);
    }

    // P34: Suppress redundant guest kicks while draining this vring.
    if (!ev_idx) {
      __atomic_store_n(&used_hdr->flags, kVirtqUsedFNoNotify, __ATOMIC_RELEASE);
    }

    uint16_t cur_avail = __atomic_load_n(&avail_hdr->idx, __ATOMIC_ACQUIRE);
    // P33-14 (ByteFuse libvduse.cc:376-409): Guard against corrupted guest
    // avail_idx delta > num AND never push invalid head >= num into used_ring!
    if (static_cast<uint16_t>(cur_avail - vr.last_avail_idx) > num) {
      if (!ev_idx) {
        __atomic_store_n(&used_hdr->flags, 0, __ATOMIC_RELEASE);
      }
      return processed;
    }
    // P61 (N-P1-22): Enforce per-vring dispatch quantum so one busy vring
    // cannot starve sibling vrings under heavy burst load.
    constexpr size_t kMaxVringDispatchQuantum = 64;
    size_t quantum_used = 0;
    while (vr.last_avail_idx != cur_avail &&
           quantum_used < kMaxVringDispatchQuantum) {
      uint16_t head = avail_ring[vr.last_avail_idx % num];
      if (head >= num) {
        vr.last_avail_idx++;
        vr.avail_idx_snapshot.store(vr.last_avail_idx,
                                    std::memory_order_release);
        continue;
      }
      if (!dispatch_one_head(head, /*is_replay=*/false)) break;
      quantum_used++;
      if (vr.last_avail_idx == cur_avail) {
        uint16_t next_avail = __atomic_load_n(&avail_hdr->idx, __ATOMIC_ACQUIRE);
        if (static_cast<uint16_t>(next_avail - vr.last_avail_idx) > num) break;
        cur_avail = next_avail;
      }
    }

    // P34: Re-arm guest notifications ONCE after draining the full batch.
    if (avail_event_ptr) {
      __atomic_store_n(avail_event_ptr, vr.last_avail_idx, __ATOMIC_RELEASE);
      std::atomic_thread_fence(std::memory_order_seq_cst);
    } else {
      __atomic_store_n(&used_hdr->flags, 0, __ATOMIC_RELEASE);
      std::atomic_thread_fence(std::memory_order_seq_cst);
    }

    if (inline_processed > 0) {
      std::lock_guard<std::mutex> ulk(vr.used_mu);
      std::atomic_thread_fence(std::memory_order_seq_cst);
      const bool q_empty =
          (vr.inuse.load(std::memory_order_acquire) == 0) &&
          (__atomic_load_n(&avail_hdr->idx, __ATOMIC_ACQUIRE) ==
           vr.last_avail_idx);
      maybe_signal_call_locked(vr, avail_hdr, used_event_ptr, inline_old_used,
                               inline_new_used, ev_idx, notify_on_empty,
                               q_empty);
    }
    return processed;
  }

bool VhostUserFsTransport::recv_header_and_fds(int fd, VhostUserMsgHeader *hdr_out,
                                  std::vector<int> *fds_out) {
    // P33-14: Loop on partial SOCK_STREAM header reads, close any received
    // SCM_RIGHTS FDs on short read/error, and fail closed on MSG_CTRUNC!
    uint8_t *dst = reinterpret_cast<uint8_t *>(hdr_out);
    size_t got = 0;
    auto close_collected = [&]() {
      if (fds_out) {
        for (int cfd : *fds_out) {
          if (cfd >= 0) ::close(cfd);
        }
        fds_out->clear();
      }
    };
    while (got < sizeof(VhostUserMsgHeader)) {
      struct iovec iov {};
      iov.iov_base = dst + got;
      iov.iov_len = sizeof(VhostUserMsgHeader) - got;
      alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int) * 32)] = {};
      struct msghdr msg {};
      msg.msg_iov = &iov;
      msg.msg_iovlen = 1;
      msg.msg_control = cbuf;
      msg.msg_controllen = sizeof(cbuf);

      ssize_t n = 0;
      do {
        n = ::recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
      } while (n < 0 && errno == EINTR);
      if (n <= 0) {
        close_collected();
        return false;
      }
      for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr;
           cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
          size_t cnt = (cmsg->cmsg_len - CMSG_LEN(0)) / sizeof(int);
          const int *fdp = reinterpret_cast<const int *>(CMSG_DATA(cmsg));
          for (size_t i = 0; i < cnt; ++i) fds_out->push_back(fdp[i]);
        }
      }
      if ((msg.msg_flags & MSG_CTRUNC) != 0) {
        close_collected();
        return false;
      }
      got += static_cast<size_t>(n);
    }
    return true;
  }

bool VhostUserFsTransport::send_reply(int fd, uint32_t req, const void *data, size_t len) {
    if (len > 65536u) return false;
    VhostUserMsgHeader rh{};
    rh.request = req;
    rh.flags = kVhostUserVersion | kVhostUserReplyMask;
    rh.size = static_cast<uint32_t>(len);
    std::vector<uint8_t> buf(sizeof(rh) + len);
    std::memcpy(buf.data(), &rh, sizeof(rh));
    if (len > 0) std::memcpy(buf.data() + sizeof(rh), data, len);
    size_t sent = 0;
    while (sent < buf.size()) {
      ssize_t n = ::send(fd, buf.data() + sent, buf.size() - sent, MSG_NOSIGNAL);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) return false;
      sent += static_cast<size_t>(n);
    }
    return true;
  }

int VhostUserFsTransport::create_anon_shm_fd(uint64_t size) {
    int fd = -1;
#ifdef __NR_memfd_create
    fd = static_cast<int>(::syscall(__NR_memfd_create, "ossfs-vu-inflight", 1u));
#endif
    if (fd < 0) {
      char tmpl[] = "/tmp/ossfs2_vu_inflight_XXXXXX";
      fd = ::mkstemp(tmpl);
      if (fd >= 0) ::unlink(tmpl);
    }
    if (fd >= 0 && size > 0) {
      if (::ftruncate(fd, static_cast<off_t>(size)) != 0) {
        ::close(fd);
        return -1;
      }
    }
    return fd;
  }

bool VhostUserFsTransport::send_reply_with_fd(int sock_fd, uint32_t req, const void *data,
                                 size_t len, int pass_fd) {
    if (pass_fd < 0) return send_reply(sock_fd, req, data, len);
    if (len > 65536u) return false;
    VhostUserMsgHeader rh{};
    rh.request = req;
    rh.flags = kVhostUserVersion | kVhostUserReplyMask;
    rh.size = static_cast<uint32_t>(len);
    std::vector<uint8_t> buf(sizeof(rh) + len);
    std::memcpy(buf.data(), &rh, sizeof(rh));
    if (len > 0) std::memcpy(buf.data() + sizeof(rh), data, len);

    struct iovec iov {};
    iov.iov_base = buf.data();
    iov.iov_len = buf.size();
    alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))] = {};
    struct msghdr msg {};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(cmsg), &pass_fd, sizeof(int));

    ssize_t n = 0;
    do {
      n = ::sendmsg(sock_fd, &msg, MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    if (n <= 0) return false;
    size_t sent = static_cast<size_t>(n);
    while (sent < buf.size()) {
      ssize_t rem = ::send(sock_fd, buf.data() + sent, buf.size() - sent,
                           MSG_NOSIGNAL);
      if (rem < 0 && errno == EINTR) continue;
      if (rem <= 0) return false;
      sent += static_cast<size_t>(rem);
    }
    return true;
  }

bool VhostUserFsTransport::parse_device_state(std::string_view blob,
                                 ParsedDeviceState *out) {
    if (!out) return false;
    *out = ParsedDeviceState{};
    if (blob.size() < 32 || blob.compare(0, 4, "OFDS") != 0) return false;
    const uint8_t *p = reinterpret_cast<const uint8_t *>(blob.data());
    uint32_t ver = 0, nq = 0;
    std::memcpy(&ver, p + 4, 4);
    if (ver != kOfdsVersion1 && ver != kOfdsVersion2 && ver != kOfdsVersion3) {
      return false;
    }
    std::memcpy(&out->negotiated_features, p + 8, 8);
    std::memcpy(&out->protocol_features, p + 16, 8);
    out->device_status = p[24];
    std::memcpy(&nq, p + 28, 4);
    if (nq > 1024) return false;
    if (ver == kOfdsVersion1) {
      if (blob.size() < 32 + static_cast<size_t>(nq) * sizeof(uint16_t)) {
        return false;
      }
      out->vring_avail_idxs.resize(nq);
      for (uint32_t i = 0; i < nq; ++i) {
        uint16_t idx = 0;
        std::memcpy(&idx, p + 32 + i * sizeof(uint16_t), sizeof(uint16_t));
        out->vring_avail_idxs[i] = idx;
      }
      return true;
    }

    const size_t base_hdr = (ver == kOfdsVersion3) ? 52u : 40u;
    if (blob.size() < base_hdr) return false;
    uint32_t flags = static_cast<uint32_t>(p[25]) |
                     (static_cast<uint32_t>(p[26]) << 8) |
                     (static_cast<uint32_t>(p[27]) << 16);
    uint32_t app_len = 0, app_crc = 0;
    std::memcpy(&app_len, p + 32, 4);
    std::memcpy(&app_crc, p + 36, 4);
    if (ver == kOfdsVersion3) {
      uint32_t finit = 0;
      std::memcpy(&finit, p + 40, 4);
      std::memcpy(&out->fuse_flags, p + 44, 4);
      std::memcpy(&out->fuse_flags2, p + 48, 4);
      out->fuse_initialized = (finit != 0);
      out->has_fuse_session_state = true;
    }
    const size_t hdr_and_qs = base_hdr + static_cast<size_t>(nq) * sizeof(uint16_t);
    if (blob.size() != hdr_and_qs + static_cast<size_t>(app_len)) {
      return false;
    }
    if (app_len > 0) {
      uint32_t calc = compute_ofds_crc32(p + hdr_and_qs, app_len);
      if (calc != app_crc) return false;
      out->app_blob.assign(reinterpret_cast<const char *>(p + hdr_and_qs),
                           app_len);
    }
    out->vring_avail_idxs.resize(nq);
    for (uint32_t i = 0; i < nq; ++i) {
      uint16_t idx = 0;
      std::memcpy(&idx, p + base_hdr + i * sizeof(uint16_t), sizeof(uint16_t));
      out->vring_avail_idxs[i] = idx;
    }
    out->resend_notify = ((flags & kOfdsFlagResendNotify) != 0);
    return true;
  }

std::string VhostUserFsTransport::serialize_device_state_locked(std::string_view app_blob,
                                            bool inflight_drained) const {
    // P17 (P0-6) + P41-5 OFDS v3 full migration state archive:
    //   magic(4)="OFDS" | version(4)=3 | features(8) | proto_features(8) |
    //   status(1) | flags(3) | num_queues(4) | app_len(4) | app_crc32(4) |
    //   fuse_initialized(4) | fuse_flags(4) | fuse_flags2(4) |
    //   per-queue last_avail_idx(2)*nq | app_payload(app_len)
    const uint32_t nq = static_cast<uint32_t>(vrings_.size());
    const uint32_t app_len = static_cast<uint32_t>(app_blob.size());
    const uint32_t app_crc =
        app_len > 0 ? compute_ofds_crc32(
                          reinterpret_cast<const uint8_t *>(app_blob.data()),
                          app_len)
                    : 0u;
    uint32_t flags = 0;
    if (advertise_notify_q_ ||
        notifications_sent_.load(std::memory_order_relaxed) > 0) {
      flags |= kOfdsFlagResendNotify;
    }
    if (inflight_drained) {
      flags |= kOfdsFlagInflightDrained;
    }
    const uint32_t fuse_init = dispatcher_.is_initialized() ? 1u : 0u;
    const uint32_t fuse_f1 = dispatcher_.negotiated_flags();
    const uint32_t fuse_f2 = dispatcher_.negotiated_flags2();

    std::string out;
    const size_t hdr_and_qs = 52 + static_cast<size_t>(nq) * sizeof(uint16_t);
    out.resize(hdr_and_qs + app_len, '\0');
    uint8_t *p = reinterpret_cast<uint8_t *>(&out[0]);
    std::memcpy(p + 0, "OFDS", 4);
    uint32_t ver = kOfdsVersion3;
    std::memcpy(p + 4, &ver, 4);
    std::memcpy(p + 8, &negotiated_features_, 8);
    std::memcpy(p + 16, &protocol_features_, 8);
    p[24] = device_status_;
    p[25] = static_cast<uint8_t>(flags & 0xFFu);
    p[26] = static_cast<uint8_t>((flags >> 8) & 0xFFu);
    p[27] = static_cast<uint8_t>((flags >> 16) & 0xFFu);
    std::memcpy(p + 28, &nq, 4);
    std::memcpy(p + 32, &app_len, 4);
    std::memcpy(p + 36, &app_crc, 4);
    std::memcpy(p + 40, &fuse_init, 4);
    std::memcpy(p + 44, &fuse_f1, 4);
    std::memcpy(p + 48, &fuse_f2, 4);
    for (uint32_t i = 0; i < nq; ++i) {
      uint16_t idx = vrings_[i]->last_avail_idx;
      std::memcpy(p + 52 + i * sizeof(uint16_t), &idx, sizeof(uint16_t));
    }
    if (app_len > 0) {
      std::memcpy(p + hdr_and_qs, app_blob.data(), app_len);
    }
    return out;
  }

bool VhostUserFsTransport::handle_set_device_state_fd_locked(
    int sock_fd, const VhostUserMsgHeader &hdr,
    const std::vector<uint8_t> &payload, std::vector<int> *fds,
    std::unique_lock<std::shared_mutex> &lk) {
  auto close_fds = [&]() {
    if (!fds) return;
    for (int fd : *fds) {
      if (fd >= 0) ::close(fd);
    }
    fds->clear();
  };
  if (payload.size() < sizeof(VhostUserDeviceStateTransfer)) {
    close_fds();
    return false;
  }
  VhostUserDeviceStateTransfer tr{};
  std::memcpy(&tr, payload.data(), sizeof(tr));
  int xfer_fd = -1;
  if (fds && !fds->empty()) {
    xfer_fd = (*fds)[0];
    for (size_t i = 1; i < fds->size(); ++i) {
      if ((*fds)[i] >= 0) ::close((*fds)[i]);
    }
    fds->clear();
  }
  // P41-5: Per QEMU vhost-user spec, SET_DEVICE_STATE_FD MUST reply
  // immediately with bit 8 (0x100 = invalid_fd / use frontend FD) and run the
  // pipe SAVE/LOAD asynchronously so QEMU can start writing (LOAD) or draining
  // (SAVE >64 KiB) without deadlocking!
  constexpr uint64_t kVhostUserStateNoFdBit = 0x100ULL;
  uint64_t reply_val = kVhostUserStateNoFdBit;
  if (xfer_fd < 0 ||
      (tr.direction != kVhostUserTransferDirectionSave &&
       tr.direction != kVhostUserTransferDirectionLoad)) {
    if (xfer_fd >= 0) ::close(xfer_fd);
    reply_val = kVhostUserStateNoFdBit | 1ULL;
    last_device_state_err_ = static_cast<uint64_t>(EINVAL);
    last_device_state_errno_.store(-EINVAL, std::memory_order_release);
    return send_reply(sock_fd, hdr.request, &reply_val, sizeof(reply_val));
  }
  // Wait for any prior transfer before starting a new one.
  lk.unlock();
  join_device_state_transfer();
  lk.lock();
  last_device_state_err_ = 0;
  last_device_state_errno_.store(0, std::memory_order_release);
  if (tr.direction == kVhostUserTransferDirectionSave) {
    ScopedDrainGuard save_drain_guard(&drain_depth_);
    const uint64_t timeout_ms = std::min<uint64_t>(
        state_drain_timeout_ms_.load(std::memory_order_acquire),
        snapshot_timeout_ms_.load(std::memory_order_acquire));
    bool drained = all_vrings_quiescent();
    if (!drained) {
      lk.unlock();
      drained = drain_all_vrings(timeout_ms);
      lk.lock();
    }
    if (!drained || !all_vrings_quiescent()) {
      ::close(xfer_fd);
      reply_val = kVhostUserStateNoFdBit | 1ULL;
      last_device_state_err_ = static_cast<uint64_t>(EBUSY);
      last_device_state_errno_.store(-EBUSY, std::memory_order_release);
      return send_reply(sock_fd, hdr.request, &reply_val, sizeof(reply_val));
    }
    std::string blob;
    {
      std::unique_lock<std::shared_mutex> init_wl(fuse_init_rwlock_);
      std::string app_blob =
          save_state_cb_ ? save_state_cb_() : std::string();
      blob = serialize_device_state_locked(app_blob, drained);
    }
    std::lock_guard<std::mutex> tlk(state_xfer_mu_);
    state_xfer_future_ = std::async(
        std::launch::async,
        [this, xfer_fd, blob = std::move(blob)]() -> uint64_t {
          uint64_t err = 0;
          size_t off = 0;
          while (off < blob.size()) {
            ssize_t wn = ::write(xfer_fd, blob.data() + off, blob.size() - off);
            if (wn < 0 && errno == EINTR) continue;
            if (wn <= 0) {
              err = 1;
              break;
            }
            off += static_cast<size_t>(wn);
          }
          ::close(xfer_fd);
          if (err == 0) {
            state_saves_.fetch_add(1, std::memory_order_relaxed);
          } else {
            last_device_state_errno_.store(-EIO, std::memory_order_release);
          }
          return err;
        });
  } else {
    std::lock_guard<std::mutex> tlk(state_xfer_mu_);
    state_xfer_future_ = std::async(
        std::launch::async, [this, xfer_fd]() -> uint64_t {
          std::string blob;
          char buf[4096];
          constexpr size_t kMaxStateBytes = 64ULL * 1024 * 1024;
          bool overflow = false;
          while (true) {
            ssize_t rn = ::read(xfer_fd, buf, sizeof(buf));
            if (rn < 0 && errno == EINTR) continue;
            if (rn <= 0) break;
            if (blob.size() + static_cast<size_t>(rn) > kMaxStateBytes) {
              overflow = true;
              break;
            }
            blob.append(buf, static_cast<size_t>(rn));
          }
          ::close(xfer_fd);
          ParsedDeviceState parsed;
          if (overflow || !parse_device_state(blob, &parsed)) {
            last_device_state_errno_.store(-EINVAL, std::memory_order_release);
            return static_cast<uint64_t>(EINVAL);
          }
          const int rc = apply_loaded_device_state(
              parsed, state_drain_timeout_ms_.load(std::memory_order_acquire));
          return (rc == 0) ? 0ULL : static_cast<uint64_t>(-rc);
        });
  }
  return send_reply(sock_fd, hdr.request, &reply_val, sizeof(reply_val));
}

int VhostUserFsTransport::apply_loaded_device_state(
    const ParsedDeviceState &parsed, uint64_t drain_timeout_ms) {
  // P76 (G71-P1-16): Mutually exclude concurrent live mount option updates
  // (`MultiMountControlPlane::option_update_mutex()`) without blocking.
  std::mutex *opt_mu = nullptr;
  {
    std::shared_lock<std::shared_mutex> rlk(mu_);
    opt_mu = snapshot_mount_options_mu_;
  }
  std::unique_lock<std::mutex> opt_lk;
  if (opt_mu != nullptr) {
    opt_lk = std::unique_lock<std::mutex>(*opt_mu, std::try_to_lock);
    if (!opt_lk.owns_lock()) {
      last_device_state_errno_.store(-EBUSY, std::memory_order_release);
      return -EBUSY;
    }
  }
  // P46-11c: Increment drain_depth_ and acquire exclusive `mu_` first so any
  // concurrent process_vring_impl() that entered before drain_depth_++ finishes
  // before we inspect or drain in-flight requests, and reject queue-count
  // mismatches upfront with -EINVAL without touching app/device state.
  ScopedDrainGuard drain_guard(&drain_depth_);
  std::unique_lock<std::shared_mutex> wlk(mu_);
  if (parsed.vring_avail_idxs.size() != vrings_.size()) {
    last_device_state_errno_.store(-EINVAL, std::memory_order_release);
    return -EINVAL;
  }
  if (!all_vrings_quiescent()) {
    wlk.unlock();
    const bool drained = drain_all_vrings(drain_timeout_ms);
    wlk.lock();
    if (!drained || !all_vrings_quiescent()) {
      last_device_state_errno_.store(-EBUSY, std::memory_order_release);
      return -EBUSY;
    }
  }
  // Canonical lock order: mu_ (unique) -> fuse_init_rwlock_ (unique)
  // matching process_vring_impl()'s mu_ (shared) -> fuse_init_rwlock_.
  std::unique_lock<std::shared_mutex> init_wl(fuse_init_rwlock_);
  if (parsed.vring_avail_idxs.size() != vrings_.size()) {
    last_device_state_errno_.store(-EINVAL, std::memory_order_release);
    return -EINVAL;
  }
  if (!all_vrings_quiescent()) {
    last_device_state_errno_.store(-EBUSY, std::memory_order_release);
    return -EBUSY;
  }
  if (load_state_cb_ && !parsed.app_blob.empty()) {
    if (!load_state_cb_(parsed.app_blob)) {
      last_device_state_errno_.store(-EINVAL, std::memory_order_release);
      return -EINVAL;
    }
  }
  const int rc = commit_parsed_device_state_locked(parsed);
  last_device_state_errno_.store(rc, std::memory_order_release);
  if (rc == 0) {
    state_loads_.fetch_add(1, std::memory_order_relaxed);
  }
  return rc;
}

int VhostUserFsTransport::commit_parsed_device_state_locked(
    const ParsedDeviceState &parsed) {
  // P46-11c: Enforce strict queue-count equality (loaded_queues ==
  // expected_queues) instead of silently truncating or leaving trailing vrings
  // with stale indices.
  if (parsed.vring_avail_idxs.size() != vrings_.size()) {
    return -EINVAL;
  }
  negotiated_features_ = parsed.negotiated_features;
  protocol_features_ = parsed.protocol_features;
  device_status_ = parsed.device_status;
  for (size_t i = 0; i < vrings_.size(); ++i) {
    std::lock_guard<std::mutex> alk(vrings_[i]->avail_mu);
    vrings_[i]->last_avail_idx = parsed.vring_avail_idxs[i];
    vrings_[i]->avail_idx_snapshot.store(parsed.vring_avail_idxs[i],
                                         std::memory_order_release);
  }
  if (parsed.fuse_initialized) {
    dispatcher_.restore_session_state(parsed.fuse_flags, parsed.fuse_flags2);
  } else if (parsed.has_fuse_session_state) {
    dispatcher_.reset_session_state();
  }
  if (parsed.resend_notify) {
    resend_notify_pending_.store(true, std::memory_order_release);
  }
  return 0;
}

}  // namespace virtiofs
}  // namespace OssFileSystem

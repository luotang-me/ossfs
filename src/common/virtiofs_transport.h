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

#include <errno.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "common/crc32_lut.h"
#include "common/mount_manager.h"

namespace OssFileSystem {

// P10-1 (Ultra-Long-Term Transport Architecture: VDUSE + vhost-user-fs):
// Real OASIS Virtio-FS 1.2 + Linux VDUSE (/dev/vduse/control) + QEMU/Firecracker
// `vhost-user-fs` (AF_UNIX SOCK_STREAM + SCM_RIGHTS memfd/eventfd) transport
// engine enabling zero-host-FUSE-copy container/VM filesystem attachment.

namespace virtiofs {

// OASIS Virtio 1.2 Section 5.11.4 Virtio-FS Device Configuration (40 bytes,
// extended to 44 bytes with `notify_buf_size` when VIRTIO_FS_F_NOTIFICATION is
// negotiated).
constexpr uint64_t kVirtioFsFNotification = 1ULL << 0;

struct __attribute__((packed)) VirtioFsConfig {
  char tag[36] = {};
  uint32_t num_request_queues = 1;
};
static_assert(sizeof(VirtioFsConfig) == 40, "VirtioFsConfig must be 40 bytes");

struct __attribute__((packed)) VirtioFsNotifyConfig {
  char tag[36] = {};
  uint32_t num_request_queues = 1;
  uint32_t notify_buf_size = 4096;
};
static_assert(sizeof(VirtioFsNotifyConfig) == 44,
              "VirtioFsNotifyConfig must be 44 bytes");

// Linux <linux/fuse.h> notification codes and wire payloads (unique == 0).
constexpr int32_t kFuseNotifyInvalInode = 2;
constexpr int32_t kFuseNotifyInvalEntry = 3;
constexpr int32_t kFuseNotifyDelete = 6;

struct FuseNotifyInvalInodeOut {
  uint64_t ino = 0;
  int64_t off = 0;
  int64_t len = 0;
};
static_assert(sizeof(FuseNotifyInvalInodeOut) == 24,
              "FuseNotifyInvalInodeOut must be 24 bytes");

struct FuseNotifyInvalEntryOut {
  uint64_t parent = 0;
  uint32_t namelen = 0;
  uint32_t flags = 0;
};
static_assert(sizeof(FuseNotifyInvalEntryOut) == 16,
              "FuseNotifyInvalEntryOut must be 16 bytes");

struct FuseNotifyDeleteOut {
  uint64_t parent = 0;
  uint64_t child = 0;
  uint32_t namelen = 0;
  uint32_t padding = 0;
};
static_assert(sizeof(FuseNotifyDeleteOut) == 24,
              "FuseNotifyDeleteOut must be 24 bytes");

size_t write_notify_message_to_iovs(const struct iovec *iov, int iovcnt,
                                           int32_t notify_code,
                                           const void *payload,
                                           size_t payload_len);

// Linux FUSE ABI wire headers (matching <linux/fuse.h> verbatim).
constexpr uint32_t kFuseOpLookup = 1;
constexpr uint32_t kFuseOpForget = 2;
constexpr uint32_t kFuseOpGetattr = 3;
constexpr uint32_t kFuseOpOpen = 14;
constexpr uint32_t kFuseOpRead = 15;
constexpr uint32_t kFuseOpWrite = 16;
constexpr uint32_t kFuseOpRelease = 18;
constexpr uint32_t kFuseOpFlush = 25;
constexpr uint32_t kFuseOpInit = 26;
constexpr uint32_t kFuseOpReleasedir = 29;
constexpr uint32_t kFuseOpInterrupt = 36;
constexpr uint32_t kFuseOpDestroy = 38;
constexpr uint32_t kFuseOpBatchForget = 42;

// P18 (P1-4): Anti-deadlock FUSE opcode classification & vhost-user-fs
// global + per-mount inflight QoS with vring backpressure and unmount drain.
enum class FuseOpcodeClass : uint8_t {
  kControlBypass = 0,     // INIT / INTERRUPT / DESTROY: never rejected/throttled
  kOrderedNonReject = 1,  // FORGET / BATCH_FORGET / RELEASE / RELEASEDIR / FLUSH
  kNormalIo = 2,          // Standard data/meta I/O subject to QoS + unmount drain
};

FuseOpcodeClass classify_fuse_opcode(uint32_t opcode);

// P46-11c: Process-wide fair FIFO wakeup registry for vhost-user-fs vrings
// stalled on QoS backpressure. When ANY mount releases a global QoS inflight
// slot, exactly ONE fair FIFO waiting `(transport_id, vring_idx)` is woken
// (preventing both local thundering herd and 200ms cross-mount starvation).
class VhostQosWaitRegistry {
 public:
  using WakeFn = std::function<void()>;

  struct Stats {
    uint64_t pending_waiters = 0;
    uint64_t enqueued_total = 0;
    uint64_t woken_total = 0;
    uint64_t cross_mount_wakes = 0;
    uint64_t unregistered_total = 0;
  };

  static VhostQosWaitRegistry &global() {
    static VhostQosWaitRegistry reg;
    return reg;
  }

  static uint64_t allocate_transport_id() {
    static std::atomic<uint64_t> next_id{1};
    return next_id.fetch_add(1, std::memory_order_relaxed);
  }

  // Enqueues `(transport_id, vring_idx)` at the FIFO tail if not already
  // present; if already queued, updates wake_fn/scope in place while
  // preserving FIFO position. Returns true if newly enqueued.
  bool register_waiter(uint64_t transport_id, uint32_t vring_idx,
                       WakeFn wake_fn, bool mount_local_only = false);

  // Removes a single `(transport_id, vring_idx)` waiter if queued.
  bool unregister_waiter(uint64_t transport_id, uint32_t vring_idx);

  // Removes all queued waiters for `transport_id` without blocking (safe to
  // call while holding transport locks such as `mu_`).
  size_t unregister_queued_for_transport(uint64_t transport_id);

  // Removes all queued waiters for `transport_id` AND waits until any
  // currently-executing wake callback for `transport_id` on other threads has
  // returned. Call outside transport locks (cleanup / destructor) for zero UAF.
  size_t unregister_transport(uint64_t transport_id);

  // Pops ONE eligible FIFO waiter and invokes its `wake_fn` outside the
  // registry lock. Waiters with `mount_local_only == true` are eligible only
  // when `releasing_transport_id == entry.transport_id`; global waiters
  // (`mount_local_only == false`) are eligible for ANY releaser.
  bool wake_one(uint64_t releasing_transport_id = 0);

  // Wakes all queued waiters belonging to `transport_id` (e.g. unmount drain).
  size_t wake_all_for_transport(uint64_t transport_id);

  size_t pending_count() const;
  Stats stats() const;
  void clear_for_test();

 private:
  struct WaitEntry {
    uint64_t transport_id = 0;
    uint32_t vring_idx = 0;
    WakeFn wake_fn;
    bool mount_local_only = false;
  };

  struct ActiveWake {
    uint64_t transport_id = 0;
    std::thread::id tid;
  };

  mutable std::mutex mu_;
  std::condition_variable wake_done_cv_;
  std::deque<WaitEntry> queue_;
  std::vector<ActiveWake> active_wakes_;
  std::atomic<size_t> pending_count_{0};
  uint64_t enqueued_total_ = 0;
  uint64_t woken_total_ = 0;
  uint64_t cross_mount_wakes_ = 0;
  uint64_t unregistered_total_ = 0;
};

class VhostInflightQos {
 public:
  enum class AdmitResult : uint8_t {
    kAdmitted = 0,
    kBackpressure = 1,  // Leave descriptor in avail ring (natural backpressure)
    kUnmounting = 2,    // Fail fast with -ENOTCONN during unmount drain
  };

  struct Stats {
    uint64_t mount_inflight = 0;
    uint64_t global_inflight = 0;
    uint64_t mount_limit = 0;
    uint64_t global_limit = 0;
    uint64_t admitted = 0;
    uint64_t bypass_admitted = 0;
    uint64_t backpressure_events = 0;
    uint64_t unmount_rejects = 0;
    bool unmounting = false;
  };

  static uint64_t default_global_limit() {
    long n = ::sysconf(_SC_NPROCESSORS_ONLN);
    uint64_t cpus = (n > 0) ? static_cast<uint64_t>(n) : 4ULL;
    return std::clamp<uint64_t>(cpus * 64ULL, 256ULL, 8192ULL);
  }
  static uint64_t default_mount_limit() {
    long n = ::sysconf(_SC_NPROCESSORS_ONLN);
    uint64_t cpus = (n > 0) ? static_cast<uint64_t>(n) : 4ULL;
    return std::clamp<uint64_t>(cpus * 32ULL, 128ULL, 4096ULL);
  }

  static std::atomic<uint64_t> &global_inflight_counter() {
    static std::atomic<uint64_t> g{0};
    return g;
  }
  static std::atomic<uint64_t> &global_limit_value() {
    static std::atomic<uint64_t> lim{default_global_limit()};
    return lim;
  }
  static void set_global_limit(uint64_t lim) {
    const uint64_t eff = lim > 0 ? lim : default_global_limit();
    const uint64_t prev =
        global_limit_value().exchange(eff, std::memory_order_acq_rel);
    if (eff > prev) {
      const uint64_t extra = eff - prev;
      for (uint64_t i = 0;
           i < extra && VhostQosWaitRegistry::global().wake_one(0); ++i) {
      }
    }
  }

  explicit VhostInflightQos(uint64_t mount_limit = 0)
      : mount_limit_(mount_limit > 0 ? mount_limit : default_mount_limit()) {}

  void set_owner_transport_id(uint64_t tid) {
    owner_transport_id_.store(tid, std::memory_order_release);
  }
  uint64_t owner_transport_id() const {
    return owner_transport_id_.load(std::memory_order_acquire);
  }

  void set_mount_limit(uint64_t lim) {
    const uint64_t eff = lim > 0 ? lim : default_mount_limit();
    const uint64_t prev = mount_limit_.exchange(eff, std::memory_order_acq_rel);
    if (eff > prev) {
      const uint64_t tid = owner_transport_id_.load(std::memory_order_acquire);
      const uint64_t extra = eff - prev;
      for (uint64_t i = 0;
           i < extra && VhostQosWaitRegistry::global().wake_one(tid); ++i) {
      }
    }
  }
  // P54 (P2-25): Per-mount percentage cap over global limit + strict
  // `std::from_chars`-style decimal parser + queue wait telemetry.
  void set_mount_limit_percent(uint32_t pct) {
    uint32_t clamped = std::clamp<uint32_t>(pct, 1u, 100u);
    uint64_t gl = global_limit_value().load(std::memory_order_acquire);
    uint64_t lim = std::max<uint64_t>(1ULL, (gl * clamped) / 100ULL);
    set_mount_limit(lim);
  }
  static bool parse_strict_u64(std::string_view sv, uint64_t *out) {
    if (sv.empty() || !out) return false;
    uint64_t v = 0;
    for (char c : sv) {
      if (c < '0' || c > '9') return false;
      uint64_t d = static_cast<uint64_t>(c - '0');
      if (v > (UINT64_MAX - d) / 10ULL) return false;
      v = v * 10ULL + d;
    }
    *out = v;
    return true;
  }
  void record_queue_wait_us(uint64_t wait_us) {
    queue_wait_total_us_.fetch_add(wait_us, std::memory_order_relaxed);
    uint64_t cur = oldest_blocked_wait_us_.load(std::memory_order_relaxed);
    while (wait_us > cur &&
           !oldest_blocked_wait_us_.compare_exchange_weak(
               cur, wait_us, std::memory_order_relaxed)) {
    }
  }
  void record_blocked_vrings(uint64_t blocked) {
    uint64_t cur = blocked_vrings_peak_.load(std::memory_order_relaxed);
    while (blocked > cur &&
           !blocked_vrings_peak_.compare_exchange_weak(
               cur, blocked, std::memory_order_relaxed)) {
    }
  }
  uint64_t blocked_vrings_peak() const {
    return blocked_vrings_peak_.load(std::memory_order_relaxed);
  }
  uint64_t oldest_blocked_wait_us() const {
    return oldest_blocked_wait_us_.load(std::memory_order_relaxed);
  }
  uint64_t queue_wait_total_us() const {
    return queue_wait_total_us_.load(std::memory_order_relaxed);
  }
  void set_unmounting(bool v) {
    unmounting_.store(v, std::memory_order_release);
  }
  void set_lifecycle_unmounting(bool v) {
    lifecycle_unmounting_.store(v, std::memory_order_release);
    if (v) unmounting_.store(true, std::memory_order_release);
  }
  bool is_lifecycle_unmounting() const {
    return lifecycle_unmounting_.load(std::memory_order_acquire);
  }
  bool is_unmounting() const {
    return unmounting_.load(std::memory_order_acquire) ||
           lifecycle_unmounting_.load(std::memory_order_acquire);
  }

  AdmitResult try_acquire(uint32_t opcode, bool *counted_out = nullptr,
                          bool *global_limit_hit_out = nullptr);

  void release(bool was_counted) {
    if (!was_counted) return;
    mount_inflight_.fetch_sub(1, std::memory_order_seq_cst);
    global_inflight_counter().fetch_sub(1, std::memory_order_seq_cst);
    VhostQosWaitRegistry::global().wake_one(
        owner_transport_id_.load(std::memory_order_acquire));
  }

  Stats stats() const;

 private:
  std::atomic<uint64_t> owner_transport_id_{0};
  std::atomic<uint64_t> mount_limit_{128};
  std::atomic<uint64_t> mount_inflight_{0};
  std::atomic<uint64_t> admitted_{0};
  std::atomic<uint64_t> bypass_admitted_{0};
  std::atomic<uint64_t> backpressure_events_{0};
  std::atomic<uint64_t> unmount_rejects_{0};
  std::atomic<uint64_t> blocked_vrings_peak_{0};
  std::atomic<uint64_t> oldest_blocked_wait_us_{0};
  std::atomic<uint64_t> queue_wait_total_us_{0};
  std::atomic<bool> unmounting_{false};
  std::atomic<bool> lifecycle_unmounting_{false};
};

struct FuseInHeader {
  uint32_t len = 0;
  uint32_t opcode = 0;
  uint64_t unique = 0;
  uint64_t nodeid = 0;
  uint32_t uid = 0;
  uint32_t gid = 0;
  uint32_t pid = 0;
  uint16_t total_extlen = 0;
  uint16_t padding = 0;
};
static_assert(sizeof(FuseInHeader) == 40, "FuseInHeader must be 40 bytes");

struct FuseOutHeader {
  uint32_t len = 0;
  int32_t error = 0;
  uint64_t unique = 0;
};
static_assert(sizeof(FuseOutHeader) == 16, "FuseOutHeader must be 16 bytes");

struct FuseInitIn {
  uint32_t major = 7;
  uint32_t minor = 39;
  uint32_t max_readahead = 1024 * 1024;
  uint32_t flags = 0;
  uint32_t flags2 = 0;
  uint32_t unused[11] = {};
};
static_assert(sizeof(FuseInitIn) == 64, "FuseInitIn must be 64 bytes");
constexpr size_t kFuseInitInLegacySize = 16;
constexpr size_t kFuseInitOutCompat23Size = 24;

struct FuseInitOut {
  uint32_t major = 7;
  uint32_t minor = 39;
  uint32_t max_readahead = 1024 * 1024;
  uint32_t flags = 0;
  uint16_t max_background = 64;
  uint16_t congestion_threshold = 48;
  uint32_t max_write = 1024 * 1024;
  uint32_t time_gran = 1;
  uint16_t max_pages = 256;
  uint16_t map_alignment = 0;
  uint32_t flags2 = 0;
  uint32_t max_stack_depth = 0;
  uint16_t request_timeout = 0;
  uint16_t unused[11] = {};
};

struct FuseReadIn {
  uint64_t fh = 0;
  uint64_t offset = 0;
  uint32_t size = 0;
  uint32_t read_flags = 0;
  uint64_t lock_owner = 0;
  uint32_t flags = 0;
  uint32_t padding = 0;
};

// Linux VDUSE ioctl ABI constants (<linux/vduse.h>).
constexpr uint32_t kVirtioIdFs = 26;
constexpr uint64_t kVduseApiVersion = 0;
constexpr unsigned int kVduseBase = 0x81;
constexpr unsigned long kVduseGetApiVersionIoctl =
    _IOR(kVduseBase, 0x00, uint64_t);
constexpr unsigned long kVduseSetApiVersionIoctl =
    _IOW(kVduseBase, 0x01, uint64_t);

// QEMU / Cloud-Hypervisor / Kata vhost-user protocol wire constants.
constexpr uint32_t kVhostUserVersion = 0x1;
constexpr uint32_t kVhostUserReplyMask = 0x4;
constexpr uint32_t kVhostUserNeedReply = 0x8;

constexpr uint32_t kVhostUserGetFeatures = 1;
constexpr uint32_t kVhostUserSetFeatures = 2;
constexpr uint32_t kVhostUserSetOwner = 3;
constexpr uint32_t kVhostUserResetOwner = 4;
constexpr uint32_t kVhostUserSetMemTable = 5;
constexpr uint32_t kVhostUserSetVringNum = 8;
constexpr uint32_t kVhostUserSetVringAddr = 9;
constexpr uint32_t kVhostUserSetVringBase = 10;
constexpr uint32_t kVhostUserGetVringBase = 11;
constexpr uint32_t kVhostUserSetVringKick = 12;
constexpr uint32_t kVhostUserSetVringCall = 13;
constexpr uint32_t kVhostUserSetVringErr = 14;
constexpr uint32_t kVhostUserGetProtocolFeatures = 15;
constexpr uint32_t kVhostUserSetProtocolFeatures = 16;
constexpr uint32_t kVhostUserGetQueueNum = 17;
constexpr uint32_t kVhostUserSetVringEnable = 18;
constexpr uint32_t kVhostUserGetConfig = 24;
constexpr uint32_t kVhostUserGetInflightFd = 31;
constexpr uint32_t kVhostUserSetInflightFd = 32;
constexpr uint32_t kVhostUserResetDevice = 34;
constexpr uint32_t kVhostUserGetMaxMemslots = 36;
constexpr uint32_t kVhostUserAddMemReg = 37;
constexpr uint32_t kVhostUserRemMemReg = 38;
constexpr uint32_t kVhostUserSetStatus = 39;
constexpr uint32_t kVhostUserGetStatus = 40;
constexpr uint32_t kVhostUserSetDeviceStateFd = 42;
constexpr uint32_t kVhostUserCheckDeviceState = 43;

constexpr uint64_t kVhostUserProtocolFMq = 1ULL << 0;
constexpr uint64_t kVhostUserProtocolFReplyAck = 1ULL << 3;
constexpr uint64_t kVhostUserProtocolFConfig = 1ULL << 9;
constexpr uint64_t kVhostUserProtocolFInflightShmfd = 1ULL << 12;
constexpr uint64_t kVhostUserProtocolFResetDevice = 1ULL << 13;
constexpr uint64_t kVhostUserProtocolFConfigureMemSlots = 1ULL << 15;
constexpr uint64_t kVhostUserProtocolFStatus = 1ULL << 16;
constexpr uint64_t kVhostUserProtocolFDeviceState = 1ULL << 19;

constexpr uint32_t kVhostUserTransferDirectionSave = 0;
constexpr uint32_t kVhostUserTransferDirectionLoad = 1;
constexpr uint32_t kVhostUserTransferPhaseStopped = 0;

struct VhostUserInflightDesc {
  uint64_t mmap_size = 0;
  uint64_t mmap_offset = 0;
  uint16_t num_queues = 0;
  uint16_t queue_size = 0;
};

struct VhostUserDeviceStateTransfer {
  uint32_t direction = 0;
  uint32_t phase = 0;
};

// OASIS Virtio 1.2 feature bit 24: VIRTIO_F_NOTIFY_ON_EMPTY.
// When negotiated, the device must notify the driver whenever a virtqueue
// drains completely empty (even if EVENT_IDX / NO_INTERRUPT would suppress).
constexpr uint64_t kVirtioFNotifyOnEmpty = 1ULL << 24;
constexpr uint64_t kVirtioRingFIndirectDesc = 1ULL << 28;
constexpr uint64_t kVirtioRingFEventIdx = 1ULL << 29;
constexpr uint64_t kVhostUserFProtocolFeatures = 1ULL << 30;
constexpr uint64_t kVirtioFVersion1 = 1ULL << 32;

constexpr uint64_t kVhostUserMaxMemSlots = 64;

struct __attribute__((packed)) VhostUserMsgHeader {
  uint32_t request = 0;
  uint32_t flags = kVhostUserVersion;
  uint32_t size = 0;
};
static_assert(sizeof(VhostUserMsgHeader) == 12,
              "VhostUserMsgHeader must be 12 bytes");

struct VhostUserMemoryRegion {
  uint64_t guest_phys_addr = 0;
  uint64_t memory_size = 0;
  uint64_t userspace_addr = 0;
  uint64_t mmap_offset = 0;
};

struct VhostUserMemRegMsg {
  uint64_t padding = 0;
  VhostUserMemoryRegion region;
};
static_assert(sizeof(VhostUserMemRegMsg) == 40,
              "VhostUserMemRegMsg must be 40 bytes");

struct VhostUserMemoryHeader {
  uint32_t nregions = 0;
  uint32_t padding = 0;
};

struct VhostUserVringState {
  uint32_t index = 0;
  uint32_t num = 0;
};

struct VhostUserVringAddr {
  uint32_t index = 0;
  uint32_t flags = 0;
  uint64_t desc_user_addr = 0;
  uint64_t used_user_addr = 0;
  uint64_t avail_user_addr = 0;
  uint64_t log_guest_addr = 0;
};

struct __attribute__((packed)) VhostUserConfigPayload {
  uint32_t offset = 0;
  uint32_t size = 0;
  uint32_t flags = 0;
  uint8_t region[44] = {};
};

// OASIS Virtio Split Virtqueue descriptors (guest shared memory layout).
constexpr uint16_t kVirtqDescFNext = 1;
constexpr uint16_t kVirtqDescFWrite = 2;
constexpr uint16_t kVirtqDescFIndirect = 4;
constexpr uint16_t kVirtqAvailFNoInterrupt = 1;
constexpr uint16_t kVirtqUsedFNoNotify = 1;

// OASIS Virtio 1.2 Section 2.7.7 / 2.7.10 EVENT_IDX notification predicate.
inline bool vring_need_event(uint16_t event_idx, uint16_t new_idx,
                             uint16_t old_idx) {
  return static_cast<uint16_t>(new_idx - event_idx - 1) <
         static_cast<uint16_t>(new_idx - old_idx);
}

// P47-10: Unified split-virtqueue completion notification predicate combining
// first-IRQ guarantee, EVENT_IDX / VRING_AVAIL_F_NO_INTERRUPT, and
// VIRTIO_F_NOTIFY_ON_EMPTY (bit 24). Sets `*triggered_by_empty_out = true` when
// NOTIFY_ON_EMPTY overrides suppression on a drained queue.
inline bool vring_should_notify(bool force_first_irq, bool ev_idx,
                                uint16_t used_event, uint16_t avail_flags,
                                uint16_t new_used, uint16_t eff_old,
                                bool notify_on_empty, bool queue_empty,
                                bool *triggered_by_empty_out = nullptr) {
  if (triggered_by_empty_out) *triggered_by_empty_out = false;
  if (force_first_irq) return true;
  const bool normal_need =
      ev_idx ? vring_need_event(used_event, new_used, eff_old)
             : ((avail_flags & kVirtqAvailFNoInterrupt) == 0);
  if (normal_need) return true;
  if (notify_on_empty && queue_empty) {
    if (triggered_by_empty_out) *triggered_by_empty_out = true;
    return true;
  }
  return false;
}

struct VirtqDesc {
  uint64_t addr = 0;  // Guest physical address (GPA)
  uint32_t len = 0;
  uint16_t flags = 0;
  uint16_t next = 0;
};
static_assert(sizeof(VirtqDesc) == 16, "VirtqDesc must be 16 bytes");

struct VirtqAvailHeader {
  uint16_t flags = 0;
  uint16_t idx = 0;
};

struct VirtqUsedElem {
  uint32_t id = 0;
  uint32_t len = 0;
};

struct VirtqUsedHeader {
  uint16_t flags = 0;
  uint16_t idx = 0;
};

// Filesystem opcode callback invoked by VDUSE or vhost-user-fs transport.
// Returns 0 on success (with *out_len populated) or negative errno (e.g. -ENOENT).
using FuseOpcodeHandler = std::function<int(
    const FuseInHeader &in_hdr, const void *in_payload, size_t in_len,
    void *out_payload, size_t out_cap, size_t *out_len)>;

// Optional scatter-gather iovec opcode callback enabling zero-staging-copy
// FUSE_READ / FUSE_WRITE directly over multi-segment guest DMA pages.
// Returning -EAGAIN falls back to the contiguous FuseOpcodeHandler.
using FuseIovHandler = std::function<int(
    const FuseInHeader &in_hdr, const struct iovec *in_payload_iov,
    int in_payload_cnt, size_t in_payload_len,
    const struct iovec *out_payload_iov, int out_payload_cnt,
    size_t out_payload_cap, size_t *out_len)>;

// P45-11: Post-used-ring-publish callback registered by handlers (e.g.
// OssFsVirtioBridge OpLog mark_reclaimable) and invoked strictly AFTER the
// transport publishes `used_hdr->idx` to guest memory.
using PostReplyCallback = std::function<void()>;

struct VirtioRequestExecContext {
  uint32_t slot_id = 0;
  PostReplyCallback post_publish_cb;
};

// Photon-coroutine-safe TLS handoff: handler calls this on entry (before any
// Photon yield) to capture the stack-owned VirtioRequestExecContext from
// VirtioFsDispatcher::process_virtqueue_request().
VirtioRequestExecContext *take_current_request_exec_ctx();

class ScopedVirtioRequestExecContext {
 public:
  explicit ScopedVirtioRequestExecContext(VirtioRequestExecContext *ctx);
  ~ScopedVirtioRequestExecContext();
  ScopedVirtioRequestExecContext(const ScopedVirtioRequestExecContext &) =
      delete;
  ScopedVirtioRequestExecContext &operator=(
      const ScopedVirtioRequestExecContext &) = delete;

 private:
  VirtioRequestExecContext *prev_ = nullptr;
};

struct VduseProbeInfo {
  bool control_dev_present = false;
  bool control_dev_accessible = false;
  uint64_t api_version = 0;
  int probe_errno = 0;
};

VduseProbeInfo probe_vduse_kernel();

// Global telemetry counter for virtio-fs / VDUSE / vhost-user-fs requests.
inline std::atomic<uint64_t> &global_virtiofs_requests_total() {
  static std::atomic<uint64_t> cnt{0};
  return cnt;
}

// Shared zero-copy FUSE virtqueue request dispatcher used by BOTH VDUSE and
// vhost-user-fs transports.
class VirtioFsDispatcher {
 public:
  VirtioFsDispatcher(std::string fs_tag, uint32_t num_queues,
                     FuseOpcodeHandler handler = nullptr)
      : num_queues_(std::max<uint32_t>(1, num_queues)),
        handler_(std::move(handler)) {
    config_ = VirtioFsConfig{};
    size_t n = std::min(fs_tag.size(), sizeof(config_.tag));
    std::memcpy(config_.tag, fs_tag.data(), n);
    config_.num_request_queues = num_queues_;
  }

  ~VirtioFsDispatcher() {
    std::lock_guard<std::mutex> lk(buf_pool_mu_);
    for (auto &b : buf_pool_) {
      if (b.data) std::free(b.data);
    }
    buf_pool_.clear();
  }

  const VirtioFsConfig &config() const { return config_; }

  void set_handler(FuseOpcodeHandler h) { handler_ = std::move(h); }
  void set_iov_handler(FuseIovHandler h) { iov_handler_ = std::move(h); }

  // Processes a single FUSE request delivered via scatter-gather guest iovecs
  // (device-readable `in_iov` -> device-writable `out_iov`).
  // Returns total bytes written into `out_iov` (including FuseOutHeader).
  // Thread-safe & Photon-coroutine-safe (zero per-request malloc/memset).
  // P45-11: Optional `slot_id` identifies the transport queue/descriptor slot
  // and optional `post_publish_cb_out` receives any post-used-ring-publish
  // completion hook registered by the handler.
  size_t process_virtqueue_request(
      const struct iovec *in_iov, int in_cnt, const struct iovec *out_iov,
      int out_cnt, uint32_t slot_id = 0,
      PostReplyCallback *post_publish_cb_out = nullptr,
      bool is_replay = false);

  static constexpr uint32_t kFuseHasIoctlDir = (1u << 11);
  static constexpr uint32_t kFuseHandleKillpriv = (1u << 19);
  static constexpr uint32_t kFusePosixAcl = (1u << 20);
  static constexpr uint32_t kFuseHandleKillprivV2 = (1u << 28);

  bool is_initialized() const {
    return initialized_.load(std::memory_order_acquire);
  }
  void reset_session_state() {
    initialized_.store(false, std::memory_order_release);
    negotiated_flags_.store(0, std::memory_order_release);
    negotiated_flags2_.store(0, std::memory_order_release);
    ioctl_dir_negotiated_.store(false, std::memory_order_release);
    killpriv_negotiated_.store(false, std::memory_order_release);
  }
  void restore_session_state(uint32_t flags, uint32_t flags2) {
    negotiated_flags_.store(flags, std::memory_order_release);
    negotiated_flags2_.store(flags2, std::memory_order_release);
    ioctl_dir_negotiated_.store((flags & kFuseHasIoctlDir) != 0,
                                std::memory_order_release);
    killpriv_negotiated_.store(
        (flags & (kFuseHandleKillpriv | kFuseHandleKillprivV2)) != 0,
        std::memory_order_release);
    initialized_.store(true, std::memory_order_release);
  }
  void set_access_policy(bool allow_other, bool allow_root,
                         uint32_t mount_uid) {
    allow_other_.store(allow_other, std::memory_order_release);
    allow_root_.store(allow_root, std::memory_order_release);
    mount_uid_.store(mount_uid, std::memory_order_release);
  }
  // P51 (P1-22 / W03): Configurable FUSE_INIT negotiation parameters forwarded
  // from CLI flags (`--fuse_max_readahead`, `--fuse_max_background`, etc.).
  struct FuseInitParams {
    uint32_t max_readahead = 4u * 1024u * 1024u;
    uint32_t max_write = 1024u * 1024u;
    uint16_t max_background = 128u;
    uint16_t congestion_threshold = 96u;
    uint32_t time_gran = 1u;
  };
  void set_fuse_init_params(const FuseInitParams &p) {
    init_max_readahead_.store(
        p.max_readahead > 0 ? p.max_readahead : (4u * 1024u * 1024u),
        std::memory_order_release);
    init_max_write_.store(
        p.max_write > 0 ? p.max_write : (1024u * 1024u),
        std::memory_order_release);
    init_max_background_.store(p.max_background > 0 ? p.max_background : 128u,
                               std::memory_order_release);
    init_congestion_threshold_.store(
        p.congestion_threshold > 0 ? p.congestion_threshold : 96u,
        std::memory_order_release);
    init_time_gran_.store(std::max<uint32_t>(1u, p.time_gran),
                          std::memory_order_release);
  }
  void set_require_init_before_ops(bool enabled) {
    require_init_before_ops_.store(enabled, std::memory_order_release);
  }
  // P61 (N-P0-18): Allow stateless auto-reconnect on surviving VDUSE mounts
  // when /tmp reconnect state file was absent on restart.
  void set_allow_stateless_reconnect(bool enabled) {
    allow_stateless_reconnect_.store(enabled, std::memory_order_release);
  }
  uint64_t replay_requests_total() const {
    return replay_requests_total_.load(std::memory_order_relaxed);
  }
  void set_on_session_ready(std::function<void()> cb) {
    std::lock_guard<std::mutex> lk(ready_cb_mu_);
    on_session_ready_ = std::move(cb);
  }
  void set_on_init_negotiated(std::function<void(uint32_t, uint32_t)> cb) {
    std::lock_guard<std::mutex> lk(ready_cb_mu_);
    on_init_negotiated_ = std::move(cb);
  }
  void set_writeback_cache(bool enabled) {
    writeback_cache_enabled_.store(enabled, std::memory_order_release);
  }
  void set_default_permissions(bool enabled) {
    default_permissions_.store(enabled, std::memory_order_release);
  }
  // P73 (G71-P0-24): Gate FUSE_POSIX_ACL and FUSE_HANDLE_KILLPRIV[_V2] behind
  // explicit opt-in config setters instead of unconditionally advertising them.
  void set_posix_acl_enabled(bool enabled) {
    posix_acl_enabled_.store(enabled, std::memory_order_release);
  }
  bool posix_acl_enabled() const {
    return posix_acl_enabled_.load(std::memory_order_acquire);
  }
  void set_handle_killpriv(bool enabled) {
    handle_killpriv_.store(enabled, std::memory_order_release);
  }
  bool handle_killpriv() const {
    return handle_killpriv_.load(std::memory_order_acquire);
  }
  bool ioctl_dir_negotiated() const {
    return ioctl_dir_negotiated_.load(std::memory_order_acquire);
  }
  bool killpriv_negotiated() const {
    return killpriv_negotiated_.load(std::memory_order_acquire);
  }
  uint32_t negotiated_flags() const {
    return negotiated_flags_.load(std::memory_order_acquire);
  }
  uint32_t negotiated_flags2() const {
    return negotiated_flags2_.load(std::memory_order_acquire);
  }
  uint64_t out_overflows() const {
    return out_overflows_.load(std::memory_order_relaxed);
  }
  uint64_t requests_total() const {
    return requests_total_.load(std::memory_order_relaxed);
  }
  uint64_t bytes_in() const { return bytes_in_.load(std::memory_order_relaxed); }
  uint64_t bytes_out() const {
    return bytes_out_.load(std::memory_order_relaxed);
  }
  uint64_t errors() const { return errors_.load(std::memory_order_relaxed); }
  // P54 (P2-31): Transport error counter excluding expected negative lookups
  // (-ENOENT on LOOKUP/GETATTR, -ENODATA/-ENOENT on GETXATTR/LISTXATTR).
  uint64_t transport_errors() const {
    return transport_errors_.load(std::memory_order_relaxed);
  }
  uint64_t scatter_zero_copy_ops() const {
    return scatter_zero_copy_ops_.load(std::memory_order_relaxed);
  }

 private:
  struct PooledRawBuf {
    uint8_t *data = nullptr;
    size_t cap = 0;
  };

  static size_t copy_from_iovs(const struct iovec *iov, int iovcnt,
                               size_t skip, void *dst, size_t len);

  static int slice_iovs_skip(const struct iovec *src, int src_cnt, size_t skip,
                             struct iovec *stack_buf, int stack_cap,
                             std::vector<struct iovec> *heap_buf,
                             const struct iovec **out_ptr);

  PooledRawBuf borrow_buf(size_t need);

  void return_buf(PooledRawBuf b) {
    if (!b.data) return;
    if (b.cap <= 2u * 1024u * 1024u) {
      std::lock_guard<std::mutex> lk(buf_pool_mu_);
      if (buf_pool_.size() < 64) {
        buf_pool_.push_back(b);
        return;
      }
    }
    std::free(b.data);
  }

 public:
  static size_t write_to_iovs(const struct iovec *iov, int iovcnt,
                              const void *hdr, size_t hdr_len,
                              const void *body, size_t body_len);

 private:
  VirtioFsConfig config_;
  uint32_t num_queues_ = 1;
  FuseOpcodeHandler handler_;
  FuseIovHandler iov_handler_;
  std::atomic<bool> initialized_{false};
  std::atomic<bool> writeback_cache_enabled_{false};
  std::atomic<bool> allow_other_{true};
  std::atomic<bool> allow_root_{false};
  std::atomic<bool> default_permissions_{false};
  std::atomic<bool> posix_acl_enabled_{false};
  std::atomic<bool> handle_killpriv_{false};
  std::atomic<bool> ioctl_dir_negotiated_{false};
  std::atomic<bool> killpriv_negotiated_{false};
  std::atomic<bool> require_init_before_ops_{false};
  std::atomic<bool> allow_stateless_reconnect_{false};
  std::atomic<uint64_t> replay_requests_total_{0};
  std::atomic<uint32_t> init_max_readahead_{4u * 1024u * 1024u};
  std::atomic<uint32_t> init_max_write_{1024u * 1024u};
  std::atomic<uint16_t> init_max_background_{128u};
  std::atomic<uint16_t> init_congestion_threshold_{96u};
  std::atomic<uint32_t> init_time_gran_{1u};
  std::mutex ready_cb_mu_;
  std::function<void()> on_session_ready_;
  std::function<void(uint32_t, uint32_t)> on_init_negotiated_;
  std::atomic<uint32_t> mount_uid_{0};
  std::atomic<uint32_t> negotiated_flags_{0};
  std::atomic<uint32_t> negotiated_flags2_{0};
  std::atomic<uint64_t> out_overflows_{0};
  std::atomic<uint64_t> requests_total_{0};
  std::atomic<uint64_t> bytes_in_{0};
  std::atomic<uint64_t> bytes_out_{0};
  std::atomic<uint64_t> errors_{0};
  std::atomic<uint64_t> transport_errors_{0};
  std::atomic<uint64_t> scatter_zero_copy_ops_{0};
  std::mutex buf_pool_mu_;
  std::vector<PooledRawBuf> buf_pool_;
};

// Concrete VDUSE (/dev/vduse/control) Virtio-FS transport adapter.
class VduseVirtioFsTransport {
 public:
  VduseVirtioFsTransport(std::string dev_name, std::string fs_tag,
                         uint32_t num_queues = 2,
                         FuseOpcodeHandler handler = nullptr)
      : dev_name_(std::move(dev_name)),
        dispatcher_(std::move(fs_tag), num_queues, std::move(handler)) {}

  FuseTransportKind transport_kind() const { return FuseTransportKind::kVduse; }
  const std::string &device_name() const { return dev_name_; }
  VirtioFsDispatcher &dispatcher() { return dispatcher_; }
  const VirtioFsDispatcher &dispatcher() const { return dispatcher_; }

  VduseProbeInfo probe() const { return probe_vduse_kernel(); }

 private:
  std::string dev_name_;
  VirtioFsDispatcher dispatcher_;
};

// Concrete QEMU / Cloud-Hypervisor / Kata `vhost-user-fs` transport engine:
//   - Full AF_UNIX SOCK_STREAM + SCM_RIGHTS control protocol (SET_MEM_TABLE,
//     ADD_MEM_REG/REM_MEM_REG, GET_MAX_MEMSLOTS, SET_VRING_ENABLE/ERR,
//     GET_VRING_BASE, RESET_OWNER/RESET_DEVICE, SET/GET_STATUS, GET_CONFIG)
//   - Guest shared memory (`memfd`) GPA/UVA -> host HVA translation table
//   - Split Virtqueue + Indirect Descriptors (`VRING_DESC_F_INDIRECT`) +
//     `VIRTIO_RING_F_EVENT_IDX` interrupt coalescing + async Photon dispatch.
class VhostUserFsTransport {
 public:
  using AsyncSubmitFn = std::function<void(std::function<void()>)>;
  using VringUpdateCallback = std::function<void(uint32_t qidx)>;

  struct MappedMemoryRegion {
    uint64_t guest_phys_addr = 0;
    uint64_t memory_size = 0;
    uint64_t userspace_addr = 0;
    uint64_t mmap_offset = 0;
    uint8_t *host_va = nullptr;
    size_t mmap_len = 0;
    int fd = -1;

    ~MappedMemoryRegion() {
      if (host_va && mmap_len > 0) ::munmap(host_va, mmap_len);
      if (fd >= 0) ::close(fd);
    }
    MappedMemoryRegion() = default;
    MappedMemoryRegion(const MappedMemoryRegion &) = delete;
    MappedMemoryRegion &operator=(const MappedMemoryRegion &) = delete;
  };
  using MemRegionPtr = std::shared_ptr<MappedMemoryRegion>;
  using MemTablePtr = std::shared_ptr<const std::vector<MemRegionPtr>>;

  // Standard QEMU / vhost-user split-ring inflight shared memory layout
  // (VHOST_USER_PROTOCOL_F_INFLIGHT_SHMFD).
  struct VhostUserSplitRingInflightDesc {
    uint8_t inflight = 0;
    uint8_t padding[5] = {};
    uint16_t next = 0;
    uint64_t counter = 0;
  };
  static_assert(sizeof(VhostUserSplitRingInflightDesc) == 16,
                "VhostUserSplitRingInflightDesc must be 16 bytes");

  struct VhostUserSplitRingInflightHeader {
    uint64_t features = 0;
    uint16_t version = 1;
    uint16_t desc_num = 0;
    uint16_t last_batch_head = 0;
    uint16_t used_idx = 0;
    uint8_t reserved[48] = {};
  };
  static_assert(sizeof(VhostUserSplitRingInflightHeader) == 64,
                "VhostUserSplitRingInflightHeader must be 64 bytes");

  struct VringState {
    uint32_t num = 0;
    uint64_t desc_user_addr = 0;
    uint64_t avail_user_addr = 0;
    uint64_t used_user_addr = 0;
    uint16_t last_avail_idx = 0;
    std::atomic<uint16_t> avail_idx_snapshot{0};
    uint16_t signalled_used = 0;
    bool signalled_used_valid = false;
    int kick_fd = -1;
    int call_fd = -1;
    int err_fd = -1;
    bool enabled = true;
    bool enable_explicitly_set = false;
    bool inflight_recovery_pending = false;
    std::vector<uint16_t> pending_replay_heads;
    std::atomic<uint32_t> inuse{0};
    std::atomic<uint64_t> completed_total{0};
    std::atomic<uint64_t> kick_gen{1};
    std::atomic<bool> backpressure_stalled{false};
    std::atomic<bool> inuse_cap_stalled{false};
    std::mutex avail_mu;
    std::mutex used_mu;
  };

  struct WakeState {
    std::mutex mu;
    bool alive = true;
    VringUpdateCallback on_vring_update;
    VringUpdateCallback on_vring_wake;
    std::atomic<uint64_t> wake_signals{0};
  };

  VhostUserFsTransport(std::string fs_tag, uint32_t num_queues = 2,
                       FuseOpcodeHandler handler = nullptr,
                       bool enable_notification_queue = false)
      : transport_id_(VhostQosWaitRegistry::allocate_transport_id()),
        wake_state_(std::make_shared<WakeState>()),
        async_life_(std::make_shared<AsyncLifecycle>()),
        num_queues_(std::max<uint32_t>(1, num_queues)),
        advertise_notify_q_(enable_notification_queue),
        dispatcher_sp_(std::make_shared<VirtioFsDispatcher>(
            std::move(fs_tag), num_queues_, std::move(handler))),
        dispatcher_(*dispatcher_sp_),
        qos_sp_(std::make_shared<VhostInflightQos>()),
        qos_(*qos_sp_) {
    qos_.set_owner_transport_id(transport_id_);
    const uint32_t total_vqs =
        num_queues_ + (enable_notification_queue ? 2u : 1u);
    vrings_.reserve(total_vqs);
    for (uint32_t i = 0; i < total_vqs; ++i) {
      vrings_.push_back(std::make_shared<VringState>());
    }
    register_telemetry_provider();
  }

  ~VhostUserFsTransport() {
    unregister_telemetry_provider();
    if (wake_state_) {
      std::lock_guard<std::mutex> clk(wake_state_->mu);
      wake_state_->alive = false;
      wake_state_->on_vring_wake = nullptr;
      wake_state_->on_vring_update = nullptr;
    }
    cleanup();
    // P50 (P0-A15): Fence out any late async workers that outlived the 5s drain
    // timeout BEFORE member destruction runs so they never UAF `this`.
    if (async_life_) {
      std::unique_lock<std::shared_mutex> plk(async_life_->post_mu);
      async_life_->alive.store(false, std::memory_order_release);
    }
  }

  VhostUserFsTransport(const VhostUserFsTransport &) = delete;
  VhostUserFsTransport &operator=(const VhostUserFsTransport &) = delete;

  uint64_t transport_id() const { return transport_id_; }

  FuseTransportKind transport_kind() const {
    return FuseTransportKind::kVhostUser;
  }
  VirtioFsDispatcher &dispatcher() { return dispatcher_; }
  const VirtioFsDispatcher &dispatcher() const { return dispatcher_; }
  uint32_t vring_count() const { return static_cast<uint32_t>(vrings_.size()); }

  void set_vring_update_callback(VringUpdateCallback cb) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    on_vring_update_ = cb;
    if (wake_state_) {
      std::lock_guard<std::mutex> clk(wake_state_->mu);
      wake_state_->on_vring_update = std::move(cb);
    }
  }

  // P21 (P1-1): Dedicated lightweight wake callback invoked ONLY when a vring
  // that previously stalled on QoS backpressure can make progress again (never
  // triggers epoll_ctl/close/dup kick_fd re-arming on normal async completions).
  void set_vring_wake_callback(VringUpdateCallback cb) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    on_vring_wake_ = cb;
    if (wake_state_) {
      std::lock_guard<std::mutex> clk(wake_state_->mu);
      wake_state_->on_vring_wake = std::move(cb);
    }
  }

  uint64_t vring_kick_gen(uint32_t qidx) const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    if (qidx >= vrings_.size()) return 0;
    return vrings_[qidx]->kick_gen.load(std::memory_order_acquire);
  }

  bool is_vring_backpressure_stalled(uint32_t qidx) const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    if (qidx >= vrings_.size()) return false;
    return vrings_[qidx]->backpressure_stalled.load(std::memory_order_acquire) ||
           vrings_[qidx]->inuse_cap_stalled.load(std::memory_order_acquire);
  }

  uint64_t inflight_replays() const {
    return inflight_replays_.load(std::memory_order_relaxed);
  }

  bool inflight_shm_mapped() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return inflight_shm_base_ != nullptr && inflight_shm_map_size_ > 0;
  }

  bool all_vrings_quiescent() const {
    if (in_flight_.load(std::memory_order_acquire) != 0) return false;
    for (const auto &vr : vrings_) {
      if (vr && vr->inuse.load(std::memory_order_acquire) != 0) {
        return false;
      }
    }
    return true;
  }

  bool drain_all_vrings(uint64_t timeout_ms = 2000) const {
    auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (!all_vrings_quiescent()) {
      auto now = std::chrono::steady_clock::now();
      if (now >= deadline) return false;
      if (async_life_) {
        std::unique_lock<std::mutex> lk(async_life_->cv_mu);
        async_life_->cv.wait_until(
            lk, std::min(deadline, now + std::chrono::milliseconds(5)),
            [&]() { return all_vrings_quiescent(); });
      } else {
        ::usleep(1000);
      }
    }
    return true;
  }

  void drain_in_flight() const {
    auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(5000);
    while (in_flight_.load(std::memory_order_acquire) > 0) {
      auto now = std::chrono::steady_clock::now();
      if (now >= deadline) break;
      if (async_life_) {
        std::unique_lock<std::mutex> lk(async_life_->cv_mu);
        async_life_->cv.wait_until(
            lk, std::min(deadline, now + std::chrono::milliseconds(5)),
            [&]() { return in_flight_.load(std::memory_order_acquire) == 0; });
      } else {
        ::usleep(1000);
      }
    }
  }

  bool drain_and_reacquire_locked(std::unique_lock<std::shared_mutex> &lk,
                                  uint32_t timeout_ms = 5000) {
    drain_depth_.fetch_add(1, std::memory_order_acq_rel);
    lk.unlock();
    bool ok = drain_all_vrings(timeout_ms);
    lk.lock();
    drain_depth_.fetch_sub(1, std::memory_order_acq_rel);
    return ok;
  }

  // P21 (P1-1, ByteFuse 45b288e0a): Full persistent session state reset after
  // VMM disconnect so repeated reconnects never inherit stale negotiated
  // features, protocol state, or backpressure flags.
  void reset_persistent_state_after_disconnect() {
    close_and_drain_vnotify_queue();
    cleanup();
    std::unique_lock<std::shared_mutex> lk(mu_);
    std::unique_lock<std::shared_mutex> init_wl(fuse_init_rwlock_);
    negotiated_features_ = 0;
    protocol_features_ = 0;
    last_device_state_err_ = 0;
    last_device_state_errno_.store(0, std::memory_order_release);
    resend_notify_pending_.store(false, std::memory_order_release);
    // P51 (W04 / P1-23): Reset transient unmount state on VMM disconnect so a
    // rebooted/reconnected VM can remount cleanly unless host is permanently
    // stopping (sticky lifecycle_unmounting).
    qos_.set_unmounting(false);
    dispatcher_.reset_session_state();
    disconnect_resets_.fetch_add(1, std::memory_order_relaxed);
    open_vnotify_queue();
  }

  void cleanup();

  // Translates a guest physical address (GPA) to host virtual address (HVA).
  uint8_t *translate_gpa(uint64_t gpa, size_t len) const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return translate_gpa_locked(gpa, len);
  }

  // Translates a QEMU userspace address (from SET_VRING_ADDR) to our host VA.
  uint8_t *translate_uva(uint64_t uva, size_t len) const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return translate_uva_locked(uva, len);
  }

  // Returns a dup'd O_NONBLOCK|O_CLOEXEC fd for vring `qidx`'s kick eventfd
  // (or -1 if not yet configured / disabled). Caller owns the returned fd.
  int dup_vring_kick_fd(uint32_t qidx) const;

  bool is_vring_ready(uint32_t qidx) const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    if (qidx >= vrings_.size()) return false;
    const auto &vr = *vrings_[qidx];
    return vr.enabled && vr.num > 0 && vr.desc_user_addr != 0 &&
           vr.avail_user_addr != 0 && vr.used_user_addr != 0;
  }

  uint32_t active_vring_count() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    uint32_t cnt = 0;
    for (const auto &vr : vrings_) {
      if (vr->enabled && vr->num > 0 && vr->desc_user_addr != 0) ++cnt;
    }
    return cnt;
  }

  // P36-1: Per-vring live diagnostics JSON array exposing queue depth,
  // avail/used indices, guest backlog, and inflight recovery state.
  std::string format_vring_diagnostics_json() const;

  // Receives and handles ONE vhost-user control message from `sock_fd`
  // (including SCM_RIGHTS memfds / eventfds). Returns false on EOF or error.
  bool handle_control_message(int sock_fd);

  // Publishes `avail_event = last_avail_idx` (when VIRTIO_RING_F_EVENT_IDX is
  // negotiated) and returns true if new descriptors arrived concurrently.
  bool arm_avail_event(uint32_t qidx);

  // Processes all available split-virtqueue descriptor chains on `qidx`
  // synchronously (supports Indirect Descriptors, EVENT_IDX, and zero-out
  // FUSE_FORGET).
  size_t process_vring_once(uint32_t qidx) {
    return process_vring_impl(qidx, nullptr);
  }

  // Processes all available split-virtqueue descriptor chains on `qidx`
  // asynchronously via `async_submit` (e.g. OssFsVirtioBridge Photon worker
  // coroutines). Inline-executes FUSE_INIT/FUSE_DESTROY for sub-us handshake.
  size_t process_vring_async(uint32_t qidx, const AsyncSubmitFn &async_submit) {
    return process_vring_impl(qidx, &async_submit);
  }

  size_t mapped_region_count() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return mem_table_ ? mem_table_->size() : 0;
  }
  uint64_t negotiated_features() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return negotiated_features_;
  }
  uint64_t protocol_features() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return protocol_features_;
  }
  uint8_t device_status() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return device_status_;
  }
  bool owner_set() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return owner_set_;
  }
  bool event_idx_enabled() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return (negotiated_features_ & kVirtioRingFEventIdx) != 0;
  }
  bool notify_on_empty_enabled() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return (negotiated_features_ & kVirtioFNotifyOnEmpty) != 0;
  }
  void set_advertise_notify_on_empty(bool enabled) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    advertise_notify_on_empty_ = enabled;
  }
  bool notification_queue_enabled() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return advertise_notify_q_ &&
           ((negotiated_features_ & kVirtioFsFNotification) != 0);
  }

  // Actively invalidates guest kernel page cache / attrs for `nodeid` via
  // Virtio-FS Notification Queue (VQ 1) when VIRTIO_FS_F_NOTIFICATION is active.
  bool notify_inval_inode(uint64_t nodeid, int64_t off, int64_t len) {
    FuseNotifyInvalInodeOut out{nodeid, off, len};
    return send_notification_payload(kFuseNotifyInvalInode, &out, sizeof(out));
  }

  // Actively invalidates guest kernel dentry `(parent, name)` via Notification
  // Queue (VQ 1).
  bool notify_inval_entry(uint64_t parent, std::string_view name);

  // Actively notifies guest kernel of remote deletion `(parent, child, name)`
  // via Notification Queue (VQ 1, FUSE_NOTIFY_DELETE=6).
  bool notify_delete(uint64_t parent, uint64_t child, std::string_view name) {
    if (name.empty() || name.size() > 4000) return false;
    std::vector<uint8_t> buf(sizeof(FuseNotifyDeleteOut) + name.size() + 1, 0);
    FuseNotifyDeleteOut out{};
    out.parent = parent;
    out.child = child;
    out.namelen = static_cast<uint32_t>(name.size());
    std::memcpy(buf.data(), &out, sizeof(out));
    std::memcpy(buf.data() + sizeof(out), name.data(), name.size());
    return send_notification_payload(kFuseNotifyDelete, buf.data(), buf.size());
  }

  uint64_t notifications_sent() const {
    return notifications_sent_.load(std::memory_order_relaxed);
  }
  uint64_t control_msgs() const {
    return control_msgs_.load(std::memory_order_relaxed);
  }
  uint64_t indirect_descs() const {
    return indirect_descs_.load(std::memory_order_relaxed);
  }
  uint64_t call_signals() const {
    return call_signals_.load(std::memory_order_relaxed);
  }
  uint64_t call_suppressed() const {
    return call_suppressed_.load(std::memory_order_relaxed);
  }
  uint64_t notify_on_empty_irqs() const {
    return notify_on_empty_irqs_.load(std::memory_order_relaxed);
  }
  uint64_t backpressure_wake_signals() const {
    return wake_state_ ? wake_state_->wake_signals.load(std::memory_order_relaxed)
                       : 0ULL;
  }
  uint64_t disconnect_resets() const {
    return disconnect_resets_.load(std::memory_order_relaxed);
  }
  VhostInflightQos &qos() { return qos_; }
  const VhostInflightQos &qos() const { return qos_; }
  void begin_unmount_drain() {
    // P51 (W04 / P1-23): Distinguish sticky host shutdown (`lifecycle_unmounting`)
    // from transient VM FUSE_DESTROY/disconnect (`unmounting`).
    qos_.set_lifecycle_unmounting(true);
    qos_.set_unmounting(true);
    VhostQosWaitRegistry::global().wake_all_for_transport(transport_id_);
  }

 private:
  void reset_vrings_locked(bool reset_enable_default);

  void unmap_all_regions_locked() { mem_table_.reset(); }

  struct InflightShmMapping {
    uint8_t *raw_map = nullptr;
    size_t raw_map_size = 0;
    uint8_t *base = nullptr;
    size_t usable_size = 0;
    uint16_t num_queues = 0;
    uint16_t queue_size = 0;
    ~InflightShmMapping() {
      if (raw_map && raw_map_size > 0) {
        ::munmap(raw_map, raw_map_size);
      }
    }
  };
  using InflightShmPtr = std::shared_ptr<InflightShmMapping>;

  static VhostUserSplitRingInflightHeader *inflight_header_in(
      const InflightShmPtr &shm, uint32_t qidx);

  static VhostUserSplitRingInflightDesc *inflight_desc_in(
      const InflightShmPtr &shm, uint32_t qidx, uint16_t head) {
    auto *ih = inflight_header_in(shm, qidx);
    if (!ih || head >= shm->queue_size) return nullptr;
    auto *descs = reinterpret_cast<VhostUserSplitRingInflightDesc *>(
        reinterpret_cast<uint8_t *>(ih) +
        sizeof(VhostUserSplitRingInflightHeader));
    return &descs[head];
  }

  void unmap_inflight_shm_locked() {
    inflight_shm_.reset();
    inflight_shm_base_ = nullptr;
    inflight_shm_map_size_ = 0;
    inflight_num_queues_ = 0;
    inflight_queue_size_ = 0;
  }

  bool map_inflight_shm_locked(int fd, uint64_t map_size, uint64_t mmap_offset,
                               uint16_t nq, uint16_t qsz, bool init_headers);

  VhostUserSplitRingInflightHeader *inflight_header_for_queue(
      uint32_t qidx) const {
    return inflight_header_in(inflight_shm_, qidx);
  }

  VhostUserSplitRingInflightDesc *inflight_desc_for_queue(
      uint32_t qidx, uint16_t head) const {
    return inflight_desc_in(inflight_shm_, qidx, head);
  }

  void inflight_mark_pop(uint32_t qidx, uint16_t head) {
    auto *d = inflight_desc_for_queue(qidx, head);
    if (!d) return;
    uint64_t seq = inflight_seq_.fetch_add(1, std::memory_order_acq_rel) + 1;
    __atomic_store_n(&d->counter, seq, __ATOMIC_RELAXED);
    __atomic_store_n(&d->inflight, static_cast<uint8_t>(1), __ATOMIC_SEQ_CST);
  }

  static void inflight_pre_commit_used_in(const InflightShmPtr &shm,
                                          uint32_t qidx, uint16_t head,
                                          uint16_t /*new_used*/) {
    auto *ih = inflight_header_in(shm, qidx);
    if (!ih) return;
    // P69 (G63-P1-16): Per vhost-user inflight spec, record `last_batch_head`
    // and pre-commit fence BEFORE publishing guest `used->idx`, and defer
    // writing `ih->used_idx` until strictly AFTER `used->idx` is stored!
    __atomic_store_n(&ih->last_batch_head, head, __ATOMIC_RELAXED);
    __atomic_store_n(&ih->reserved[0], static_cast<uint8_t>(1),
                     __ATOMIC_SEQ_CST);
  }

  static void inflight_post_commit_clear_in(const InflightShmPtr &shm,
                                            uint32_t qidx, uint16_t head,
                                            uint16_t new_used = 0,
                                            bool update_used_idx = false) {
    if (auto *ih = inflight_header_in(shm, qidx)) {
      if (update_used_idx) {
        __atomic_store_n(&ih->used_idx, new_used, __ATOMIC_RELEASE);
      }
    }
    auto *d = inflight_desc_in(shm, qidx, head);
    if (d) {
      __atomic_store_n(&d->inflight, static_cast<uint8_t>(0), __ATOMIC_RELEASE);
    }
    if (auto *ih = inflight_header_in(shm, qidx)) {
      __atomic_store_n(&ih->reserved[0], static_cast<uint8_t>(0),
                       __ATOMIC_RELEASE);
    }
  }

  void inflight_pre_commit_used(uint32_t qidx, uint16_t head,
                                uint16_t new_used) {
    inflight_pre_commit_used_in(inflight_shm_, qidx, head, new_used);
  }

  void inflight_post_commit_clear(uint32_t qidx, uint16_t head,
                                  uint16_t new_used = 0,
                                  bool update_used_idx = false) {
    inflight_post_commit_clear_in(inflight_shm_, qidx, head, new_used,
                                  update_used_idx);
  }

  void recover_inflight_heads_for_queue(VringState &vr, uint32_t qidx,
                                        uint32_t num,
                                        const VirtqUsedHeader *used_hdr,
                                        const VirtqUsedElem *used_ring);

  bool map_and_add_region_locked(const VhostUserMemoryRegion &mr, int mfd);

  uint8_t *translate_gpa_locked(uint64_t gpa, size_t len) const {
    if (!mem_table_) return nullptr;
    for (const auto &r : *mem_table_) {
      if (gpa >= r->guest_phys_addr &&
          gpa - r->guest_phys_addr <= r->memory_size &&
          len <= r->memory_size - (gpa - r->guest_phys_addr)) {
        return r->host_va + r->mmap_offset + (gpa - r->guest_phys_addr);
      }
    }
    return nullptr;
  }

  // P37-19: Translates a guest physical buffer that may span multiple adjacent
  // vhost-user memory slots into one or more host iovecs.
  bool append_gpa_iovs_locked(uint64_t gpa, size_t len,
                              std::vector<struct iovec> *out) const;

  uint8_t *translate_uva_locked(uint64_t uva, size_t len) const {
    if (!mem_table_) return nullptr;
    for (const auto &r : *mem_table_) {
      if (uva >= r->userspace_addr &&
          uva - r->userspace_addr <= r->memory_size &&
          len <= r->memory_size - (uva - r->userspace_addr)) {
        return r->host_va + r->mmap_offset + (uva - r->userspace_addr);
      }
    }
    return nullptr;
  }

  bool resolve_chain_locked(const VirtqDesc *descs, uint32_t num, uint16_t head,
                            std::vector<struct iovec> *in_iovs,
                            std::vector<struct iovec> *out_iovs);

  static void gather_fuse_in_prefix(const std::vector<struct iovec> &in_iovs,
                                    uint32_t *opcode_out,
                                    uint64_t *unique_out);

  void maybe_signal_call_locked(VringState &vr,
                                const VirtqAvailHeader *avail_hdr,
                                const uint16_t *used_event_ptr,
                                uint16_t old_used, uint16_t new_used,
                                bool ev_idx, bool notify_on_empty,
                                bool queue_empty);

  void register_telemetry_provider();
  void unregister_telemetry_provider();

  bool send_notification_payload(int32_t notify_code, const void *payload,
                                 size_t payload_len) {
    return send_notification_payload_impl(notify_code, payload, payload_len,
                                          /*allow_queue=*/true);
  }

  bool send_notification_payload_impl(int32_t notify_code, const void *payload,
                                      size_t payload_len, bool allow_queue);

  size_t process_vring_impl(uint32_t qidx, const AsyncSubmitFn *async_submit);

  static bool recv_exact(int fd, void *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
      ssize_t n = ::recv(fd, static_cast<uint8_t *>(buf) + got, len - got, 0);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) return false;
      got += static_cast<size_t>(n);
    }
    return true;
  }

  static bool recv_header_and_fds(int fd, VhostUserMsgHeader *hdr_out,
                                  std::vector<int> *fds_out);

  static bool send_reply(int fd, uint32_t req, const void *data, size_t len);

  static int create_anon_shm_fd(uint64_t size);

  static bool send_reply_with_fd(int sock_fd, uint32_t req, const void *data,
                                 size_t len, int pass_fd);

 public:
  using DeviceStateSaveFn = std::function<std::string()>;
  using DeviceStateLoadFn = std::function<bool(std::string_view)>;

  static constexpr uint32_t kOfdsVersion1 = 1;
  static constexpr uint32_t kOfdsVersion2 = 2;
  static constexpr uint32_t kOfdsVersion3 = 3;
  static constexpr uint32_t kOfdsFlagResendNotify = 1u << 0;
  static constexpr uint32_t kOfdsFlagInflightDrained = 1u << 1;

  void set_device_state_callbacks(DeviceStateSaveFn save_cb,
                                  DeviceStateLoadFn load_cb) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    save_state_cb_ = std::move(save_cb);
    load_state_cb_ = std::move(load_cb);
  }

  bool drain_inflight(uint64_t timeout_ms = 2000) const {
    auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (in_flight_.load(std::memory_order_acquire) > 0) {
      if (std::chrono::steady_clock::now() >= deadline) return false;
      ::usleep(1000);
    }
    return true;
  }

  uint64_t in_flight_count() const {
    return in_flight_.load(std::memory_order_acquire);
  }

  bool consume_resend_notify_pending() {
    return resend_notify_pending_.exchange(false, std::memory_order_acq_rel);
  }
  bool resend_notify_pending() const {
    return resend_notify_pending_.load(std::memory_order_acquire);
  }
  uint64_t state_saves() const {
    return state_saves_.load(std::memory_order_relaxed);
  }
  uint64_t state_loads() const {
    return state_loads_.load(std::memory_order_relaxed);
  }
  bool snapshot_restored() const {
    return state_loads_.load(std::memory_order_acquire) > 0;
  }
  // P69 (G63-P1-16): Shared live-migration snapshot budget (default 600s).
  void set_snapshot_timeout_ms(uint64_t ms) {
    snapshot_timeout_ms_.store(ms > 0 ? ms : 600000ULL,
                               std::memory_order_release);
  }
  uint64_t snapshot_timeout_ms() const {
    return snapshot_timeout_ms_.load(std::memory_order_acquire);
  }
  // P69 (G63-P1-16) + P76 (G71-P1-15): Flush buffered notifications and rearm
  // VQ 1 (notification queue) event notification after snapshot LOAD or kick.
  bool rearm_notify_vring() {
    signal_vnotify_kick();
    (void)flush_pending_notifications();
    return arm_avail_event(1);
  }

  // P76 (G71-P1-15): Bounded vnotify pending queue & disconnect/stop drain gate.
  static constexpr size_t kMaxPendingNotifies = 256;
  size_t flush_pending_notifications();
  size_t pending_notification_count() const {
    std::lock_guard<std::mutex> lk(vnotify_mu_);
    return pending_notifies_.size();
  }
  uint64_t notify_queued_total() const {
    return notify_queued_total_.load(std::memory_order_relaxed);
  }
  uint64_t notify_dropped_total() const {
    return notify_dropped_total_.load(std::memory_order_relaxed);
  }
  void open_vnotify_queue() {
    std::lock_guard<std::mutex> lk(vnotify_mu_);
    vnotify_closed_ = false;
    vnotify_cv_.notify_all();
  }
  void signal_vnotify_kick() {
    std::lock_guard<std::mutex> lk(vnotify_mu_);
    ++vnotify_kick_epoch_;
    vnotify_cv_.notify_all();
  }
  void close_and_drain_vnotify_queue(uint64_t timeout_ms = 2000);
  bool wait_for_vnotify_drain(uint64_t timeout_ms = 2000);
  bool wait_for_vnotify_flush_event(uint64_t *seen_epoch,
                                    const std::atomic<bool> &running);

  // P76 (G71-P1-16): Mutual exclusion between snapshot LOAD and live mount
  // option updates (`MultiMountControlPlane::option_update_mutex()`).
  void set_snapshot_mount_options_mutex(std::mutex *mu) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    snapshot_mount_options_mu_ = mu;
  }

  struct ParsedDeviceState {
    uint64_t negotiated_features = 0;
    uint64_t protocol_features = 0;
    uint8_t device_status = 0;
    bool resend_notify = false;
    bool fuse_initialized = false;
    uint32_t fuse_flags = 0;
    uint32_t fuse_flags2 = 0;
    std::vector<uint16_t> vring_avail_idxs;
    std::string app_blob;
    bool has_fuse_session_state = false;
  };

  static bool parse_device_state(std::string_view blob,
                                 ParsedDeviceState *out);

  // P46-11c: Hardened LOAD migration entry point enforcing strict queue-count
  // equality (-EINVAL), bounded drain/verification of zero in-flight requests
  // across all vrings (-EBUSY), and exclusive `fuse_init_rwlock_` serialization.
  int apply_loaded_device_state(const ParsedDeviceState &parsed,
                                uint64_t drain_timeout_ms = 2000);

  int last_device_state_error() const {
    return last_device_state_errno_.load(std::memory_order_acquire);
  }
  void set_state_drain_timeout_ms(uint64_t ms) {
    state_drain_timeout_ms_.store(ms, std::memory_order_release);
  }

 private:
  struct ScopedDrainGuard {
    std::atomic<uint32_t> *depth;
    explicit ScopedDrainGuard(std::atomic<uint32_t> *d) : depth(d) {
      depth->fetch_add(1, std::memory_order_acq_rel);
    }
    ~ScopedDrainGuard() { depth->fetch_sub(1, std::memory_order_acq_rel); }
    ScopedDrainGuard(const ScopedDrainGuard &) = delete;
    ScopedDrainGuard &operator=(const ScopedDrainGuard &) = delete;
  };

  bool is_draining() const {
    return drain_depth_.load(std::memory_order_acquire) > 0;
  }

  bool handle_set_device_state_fd_locked(
      int sock_fd, const VhostUserMsgHeader &hdr,
      const std::vector<uint8_t> &payload, std::vector<int> *fds,
      std::unique_lock<std::shared_mutex> &lk);

  static uint32_t compute_ofds_crc32(const uint8_t *data, size_t len) {
    return crc32_lut::crc32_ieee(data, len);
  }

  std::string serialize_device_state_locked(std::string_view app_blob = {},
                                            bool inflight_drained = true) const;

  int commit_parsed_device_state_locked(const ParsedDeviceState &parsed);

  bool deserialize_device_state_locked(std::string_view blob,
                                       std::string *app_blob_out = nullptr) {
    ParsedDeviceState parsed;
    if (!parse_device_state(blob, &parsed)) return false;
    if (commit_parsed_device_state_locked(parsed) != 0) return false;
    if (app_blob_out) *app_blob_out = std::move(parsed.app_blob);
    return true;
  }

  static bool maybe_reply_ack(int fd, const VhostUserMsgHeader &req_hdr,
                              uint64_t status) {
    if ((req_hdr.flags & kVhostUserNeedReply) == 0) return true;
    return send_reply(fd, req_hdr.request, &status, sizeof(status));
  }

  struct AsyncLifecycle {
    std::atomic<bool> alive{true};
    std::mutex cv_mu;
    std::condition_variable cv;
    std::shared_mutex post_mu;
  };

  mutable std::shared_mutex mu_;
  mutable std::shared_mutex fuse_init_rwlock_;
  std::atomic<uint32_t> init_drain_depth_{0};
  uint64_t transport_id_ = 0;
  std::shared_ptr<WakeState> wake_state_;
  std::shared_ptr<AsyncLifecycle> async_life_;
  uint32_t num_queues_ = 2;
  bool advertise_notify_q_ = false;
  bool advertise_notify_on_empty_ = false;
  uint64_t telemetry_provider_id_ = 0;
  std::shared_ptr<VirtioFsDispatcher> dispatcher_sp_;
  VirtioFsDispatcher &dispatcher_;
  MemTablePtr mem_table_;
  std::vector<std::shared_ptr<VringState>> vrings_;
  VringUpdateCallback on_vring_update_;
  VringUpdateCallback on_vring_wake_;
  DeviceStateSaveFn save_state_cb_;
  DeviceStateLoadFn load_state_cb_;
  uint64_t negotiated_features_ = 0;
  uint64_t protocol_features_ = 0;
  uint8_t device_status_ = 0;
  bool owner_set_ = false;
  int inflight_shm_fd_ = -1;
  uint64_t inflight_shm_size_ = 0;
  InflightShmPtr inflight_shm_;
  uint8_t *inflight_shm_base_ = nullptr;
  size_t inflight_shm_map_size_ = 0;
  uint16_t inflight_num_queues_ = 0;
  uint16_t inflight_queue_size_ = 0;
  std::atomic<uint64_t> inflight_seq_{0};
  std::atomic<uint64_t> inflight_replays_{0};
  std::atomic<uint32_t> drain_depth_{0};
  uint64_t finish_device_state_transfer() {
    std::future<uint64_t> fut;
    {
      std::lock_guard<std::mutex> tlk(state_xfer_mu_);
      if (!state_xfer_future_.valid()) {
        return last_device_state_err_;
      }
      fut = std::move(state_xfer_future_);
    }
    return fut.get();
  }

  void join_device_state_transfer() {
    std::future<uint64_t> fut;
    {
      std::lock_guard<std::mutex> tlk(state_xfer_mu_);
      if (!state_xfer_future_.valid()) return;
      fut = std::move(state_xfer_future_);
    }
    (void)fut.get();
  }

  std::mutex state_xfer_mu_;
  std::future<uint64_t> state_xfer_future_;
  uint64_t last_device_state_err_ = 0;
  std::atomic<int> last_device_state_errno_{0};
  std::atomic<uint64_t> state_drain_timeout_ms_{2000};
  mutable std::atomic<uint64_t> in_flight_{0};
  std::atomic<uint64_t> control_msgs_{0};
  std::atomic<uint64_t> indirect_descs_{0};
  std::atomic<uint64_t> call_signals_{0};
  std::atomic<uint64_t> call_suppressed_{0};
  std::atomic<uint64_t> notify_on_empty_irqs_{0};
  std::atomic<uint64_t> notifications_sent_{0};
  std::atomic<uint64_t> state_saves_{0};
  std::atomic<uint64_t> state_loads_{0};
  std::atomic<uint64_t> snapshot_timeout_ms_{600000ULL};
  std::atomic<uint64_t> disconnect_resets_{0};
  std::atomic<bool> resend_notify_pending_{false};
  struct PendingNotify {
    int32_t code = 0;
    std::string payload;
  };
  mutable std::mutex vnotify_mu_;
  std::condition_variable vnotify_cv_;
  std::deque<PendingNotify> pending_notifies_;
  bool vnotify_closed_ = false;
  size_t vnotify_active_senders_ = 0;
  uint64_t vnotify_kick_epoch_ = 0;
  std::atomic<uint64_t> notify_queued_total_{0};
  std::atomic<uint64_t> notify_dropped_total_{0};
  std::mutex *snapshot_mount_options_mu_ = nullptr;
  std::shared_ptr<VhostInflightQos> qos_sp_;
  VhostInflightQos &qos_;
};

}  // namespace virtiofs
}  // namespace OssFileSystem

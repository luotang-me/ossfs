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
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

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

inline size_t write_notify_message_to_iovs(const struct iovec *iov, int iovcnt,
                                           int32_t notify_code,
                                           const void *payload,
                                           size_t payload_len) {
  size_t cap = 0;
  for (int i = 0; i < iovcnt; ++i) cap += iov[i].iov_len;
  const size_t total = sizeof(uint32_t) * 2 + sizeof(uint64_t) + payload_len;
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

inline FuseOpcodeClass classify_fuse_opcode(uint32_t opcode) {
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
    global_limit_value().store(lim > 0 ? lim : default_global_limit(),
                               std::memory_order_release);
  }

  explicit VhostInflightQos(uint64_t mount_limit = 0)
      : mount_limit_(mount_limit > 0 ? mount_limit : default_mount_limit()) {}

  void set_mount_limit(uint64_t lim) {
    mount_limit_.store(lim > 0 ? lim : default_mount_limit(),
                       std::memory_order_release);
  }
  void set_unmounting(bool v) {
    unmounting_.store(v, std::memory_order_release);
  }
  void set_lifecycle_unmounting(bool v) {
    lifecycle_unmounting_.store(v, std::memory_order_release);
    if (v) unmounting_.store(true, std::memory_order_release);
  }
  bool is_unmounting() const {
    return unmounting_.load(std::memory_order_acquire) ||
           lifecycle_unmounting_.load(std::memory_order_acquire);
  }

  AdmitResult try_acquire(uint32_t opcode, bool *counted_out = nullptr) {
    if (counted_out) *counted_out = false;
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
    uint64_t cur_m = mount_inflight_.fetch_add(1, std::memory_order_acq_rel) + 1;
    if (cur_m > mlim) {
      mount_inflight_.fetch_sub(1, std::memory_order_release);
      backpressure_events_.fetch_add(1, std::memory_order_relaxed);
      return AdmitResult::kBackpressure;
    }
    uint64_t glim = global_limit_value().load(std::memory_order_acquire);
    uint64_t cur_g =
        global_inflight_counter().fetch_add(1, std::memory_order_acq_rel) + 1;
    if (cur_g > glim) {
      global_inflight_counter().fetch_sub(1, std::memory_order_release);
      mount_inflight_.fetch_sub(1, std::memory_order_release);
      backpressure_events_.fetch_add(1, std::memory_order_relaxed);
      return AdmitResult::kBackpressure;
    }
    if (counted_out) *counted_out = true;
    admitted_.fetch_add(1, std::memory_order_relaxed);
    return AdmitResult::kAdmitted;
  }

  void release(bool was_counted) {
    if (!was_counted) return;
    mount_inflight_.fetch_sub(1, std::memory_order_release);
    global_inflight_counter().fetch_sub(1, std::memory_order_release);
  }

  Stats stats() const {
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

 private:
  std::atomic<uint64_t> mount_limit_{128};
  std::atomic<uint64_t> mount_inflight_{0};
  std::atomic<uint64_t> admitted_{0};
  std::atomic<uint64_t> bypass_admitted_{0};
  std::atomic<uint64_t> backpressure_events_{0};
  std::atomic<uint64_t> unmount_rejects_{0};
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

struct VduseProbeInfo {
  bool control_dev_present = false;
  bool control_dev_accessible = false;
  uint64_t api_version = 0;
  int probe_errno = 0;
};

inline VduseProbeInfo probe_vduse_kernel() {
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
  size_t process_virtqueue_request(const struct iovec *in_iov, int in_cnt,
                                   const struct iovec *out_iov, int out_cnt) {
    size_t in_total = 0;
    for (int i = 0; i < in_cnt; ++i) in_total += in_iov[i].iov_len;
    size_t out_total = 0;
    for (int i = 0; i < out_cnt; ++i) out_total += out_iov[i].iov_len;

    if (in_total < sizeof(FuseInHeader)) {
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
    constexpr size_t kMaxFuseRequestBytes = 16ULL * 1024 * 1024;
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
    const size_t in_payload_len =
        static_cast<size_t>(in_hdr.len) - sizeof(FuseInHeader);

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
      return op == kFuseOpWrite || op == 25 /* FUSE_FLUSH */ ||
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
        rc = iov_handler_(in_hdr, in_pl, in_pl_cnt, in_payload_len, out_pl,
                          out_pl_cnt, out_payload_cap, &out_payload_len);
      } catch (const std::bad_alloc &) {
        rc = -ENOMEM;
        out_payload_len = 0;
      }
      if (rc != -EAGAIN) {
        if (rc == 0 && out_payload_len > out_payload_cap) {
          out_payload_len = out_payload_cap;
        }
        if (rc < 0) out_payload_len = 0;

        FuseOutHeader out_hdr{};
        out_hdr.unique = in_hdr.unique;
        out_hdr.error = rc;
        out_hdr.len =
            static_cast<uint32_t>(sizeof(FuseOutHeader) + out_payload_len);
        write_to_iovs(out_iov, out_cnt, &out_hdr, sizeof(FuseOutHeader),
                      nullptr, 0);
        size_t written = sizeof(FuseOutHeader) + out_payload_len;
        requests_total_.fetch_add(1, std::memory_order_relaxed);
        global_virtiofs_requests_total().fetch_add(1,
                                                   std::memory_order_relaxed);
        bytes_in_.fetch_add(in_total, std::memory_order_relaxed);
        bytes_out_.fetch_add(written, std::memory_order_relaxed);
        if (in_pl_cnt > 1 || out_pl_cnt > 1) {
          scatter_zero_copy_ops_.fetch_add(1, std::memory_order_relaxed);
        }
        if (rc < 0) errors_.fetch_add(1, std::memory_order_relaxed);
        return written;
      }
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
        (void)handler_(in_hdr, in_payload, in_payload_len, nullptr, 0, &ignored);
      }
      if (in_scratch.data) return_buf(std::move(in_scratch));
      requests_total_.fetch_add(1, std::memory_order_relaxed);
      global_virtiofs_requests_total().fetch_add(1, std::memory_order_relaxed);
      bytes_in_.fetch_add(in_total, std::memory_order_relaxed);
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
        uint32_t want_flags =
            kFuseAsyncRead | kFusePosixLocks | kFuseAtomicOTrunc |
            kFuseExportSupport | kFuseBigWrites | kFuseDontMask |
            kFuseFlockLocks | kFuseDoReaddirplus | kFuseReaddirplusAuto |
            kFuseAsyncDio | kFuseParallelDirops | kFuseHandleKillpriv |
            kFusePosixAcl | kFuseMaxPages | kFuseCacheSymlinks |
            kFuseExplicitInvalData | kFuseHandleKillprivV2 | kFuseSetxattrExt |
            kFuseInitExt;
        if (writeback_cache_enabled_.load(std::memory_order_acquire)) {
          want_flags |= kFuseWritebackCache;
        }
        uint32_t want_flags2 = kFuse2DirectIoAllowMmap;
        // P33-14 (ByteFuse vduse_fuse_dev.cc:724-727): Only advertise
        // FUSE_ALLOW_IDMAP when default_permissions is enabled; Linux kernel
        // process_init_reply() aborts the mount otherwise!
        if (default_permissions_.load(std::memory_order_acquire)) {
          want_flags2 |= kFuse2AllowIdmap;
        }

        long page_sz = ::sysconf(_SC_PAGESIZE);
        if (page_sz <= 0) page_sz = 4096;
        uint16_t max_pages = static_cast<uint16_t>(
            std::clamp<size_t>((1024u * 1024u) / static_cast<size_t>(page_sz),
                               16, 256));
        FuseInitOut init_out{};
        init_out.major = 7;
        init_out.minor = 39;
        init_out.max_readahead = 4 * 1024 * 1024;
        uint32_t peer_major = 7;
        uint32_t peer_minor = 39;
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
            init_out.max_write = 1024 * 1024;
            init_out.max_background = 128;
            init_out.congestion_threshold = 96;
            init_out.max_pages = max_pages;
            negotiated_flags_.store(init_out.flags, std::memory_order_release);
            negotiated_flags2_.store(init_out.flags2,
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
          }
        } else {
          init_out.flags = want_flags & ~kFuseInitExt;
          init_out.max_write = 1024 * 1024;
          init_out.max_background = 128;
          init_out.congestion_threshold = 96;
          init_out.max_pages = max_pages;
          negotiated_flags_.store(init_out.flags, std::memory_order_release);
          negotiated_flags2_.store(init_out.flags2, std::memory_order_release);
          size_t copy_n = std::min(sizeof(FuseInitOut), out_payload_cap);
          if (out_payload_ptr && copy_n > 0) {
            std::memcpy(out_payload_ptr, &init_out, copy_n);
          }
          out_payload_len = copy_n;
          initialized_.store(true, std::memory_order_release);
        }
      }
    } else if (in_hdr.opcode == kFuseOpDestroy) {
      initialized_.store(false, std::memory_order_release);
      out_payload_len = 0;
    } else if (access_denied) {
      rc = -EACCES;
      out_payload_len = 0;
    } else if (handler_) {
      try {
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

    FuseOutHeader out_hdr{};
    out_hdr.unique = in_hdr.unique;
    out_hdr.error = rc;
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
    if (rc < 0) errors_.fetch_add(1, std::memory_order_relaxed);
    return written;
  }

  bool is_initialized() const {
    return initialized_.load(std::memory_order_acquire);
  }
  void reset_session_state() {
    initialized_.store(false, std::memory_order_release);
    negotiated_flags_.store(0, std::memory_order_release);
    negotiated_flags2_.store(0, std::memory_order_release);
  }
  void restore_session_state(uint32_t flags, uint32_t flags2) {
    negotiated_flags_.store(flags, std::memory_order_release);
    negotiated_flags2_.store(flags2, std::memory_order_release);
    initialized_.store(true, std::memory_order_release);
  }
  void set_access_policy(bool allow_other, bool allow_root,
                         uint32_t mount_uid) {
    allow_other_.store(allow_other, std::memory_order_release);
    allow_root_.store(allow_root, std::memory_order_release);
    mount_uid_.store(mount_uid, std::memory_order_release);
  }
  void set_writeback_cache(bool enabled) {
    writeback_cache_enabled_.store(enabled, std::memory_order_release);
  }
  void set_default_permissions(bool enabled) {
    default_permissions_.store(enabled, std::memory_order_release);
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
  uint64_t scatter_zero_copy_ops() const {
    return scatter_zero_copy_ops_.load(std::memory_order_relaxed);
  }

 private:
  struct PooledRawBuf {
    uint8_t *data = nullptr;
    size_t cap = 0;
  };

  static size_t copy_from_iovs(const struct iovec *iov, int iovcnt,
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

  static int slice_iovs_skip(const struct iovec *src, int src_cnt, size_t skip,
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

  PooledRawBuf borrow_buf(size_t need) {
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
  std::atomic<uint32_t> mount_uid_{0};
  std::atomic<uint32_t> negotiated_flags_{0};
  std::atomic<uint32_t> negotiated_flags2_{0};
  std::atomic<uint64_t> out_overflows_{0};
  std::atomic<uint64_t> requests_total_{0};
  std::atomic<uint64_t> bytes_in_{0};
  std::atomic<uint64_t> bytes_out_{0};
  std::atomic<uint64_t> errors_{0};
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
    uint16_t signalled_used = 0;
    bool signalled_used_valid = false;
    int kick_fd = -1;
    int call_fd = -1;
    int err_fd = -1;
    bool enabled = true;
    bool enable_explicitly_set = false;
    bool inflight_recovery_pending = false;
    std::vector<uint16_t> pending_replay_heads;
    std::atomic<uint64_t> kick_gen{1};
    std::atomic<bool> backpressure_stalled{false};
    std::mutex avail_mu;
    std::mutex used_mu;
  };

  VhostUserFsTransport(std::string fs_tag, uint32_t num_queues = 2,
                       FuseOpcodeHandler handler = nullptr,
                       bool enable_notification_queue = false)
      : num_queues_(std::max<uint32_t>(1, num_queues)),
        advertise_notify_q_(enable_notification_queue),
        dispatcher_(std::move(fs_tag), num_queues_, std::move(handler)) {
    const uint32_t total_vqs =
        num_queues_ + (enable_notification_queue ? 2u : 1u);
    vrings_.reserve(total_vqs);
    for (uint32_t i = 0; i < total_vqs; ++i) {
      vrings_.push_back(std::make_unique<VringState>());
    }
  }

  ~VhostUserFsTransport() { cleanup(); }

  VhostUserFsTransport(const VhostUserFsTransport &) = delete;
  VhostUserFsTransport &operator=(const VhostUserFsTransport &) = delete;

  FuseTransportKind transport_kind() const {
    return FuseTransportKind::kVhostUser;
  }
  VirtioFsDispatcher &dispatcher() { return dispatcher_; }
  const VirtioFsDispatcher &dispatcher() const { return dispatcher_; }
  uint32_t vring_count() const { return static_cast<uint32_t>(vrings_.size()); }

  void set_vring_update_callback(VringUpdateCallback cb) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    on_vring_update_ = std::move(cb);
  }

  // P21 (P1-1): Dedicated lightweight wake callback invoked ONLY when a vring
  // that previously stalled on QoS backpressure can make progress again (never
  // triggers epoll_ctl/close/dup kick_fd re-arming on normal async completions).
  void set_vring_wake_callback(VringUpdateCallback cb) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    on_vring_wake_ = std::move(cb);
  }

  uint64_t vring_kick_gen(uint32_t qidx) const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    if (qidx >= vrings_.size()) return 0;
    return vrings_[qidx]->kick_gen.load(std::memory_order_acquire);
  }

  bool is_vring_backpressure_stalled(uint32_t qidx) const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    if (qidx >= vrings_.size()) return false;
    return vrings_[qidx]->backpressure_stalled.load(std::memory_order_acquire);
  }

  uint64_t inflight_replays() const {
    return inflight_replays_.load(std::memory_order_relaxed);
  }

  bool inflight_shm_mapped() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return inflight_shm_base_ != nullptr && inflight_shm_map_size_ > 0;
  }

  void drain_in_flight() const {
    for (int i = 0; i < 5000 && in_flight_.load(std::memory_order_acquire) > 0;
         ++i) {
      ::usleep(1000);
    }
  }

  bool drain_and_reacquire_locked(std::unique_lock<std::shared_mutex> &lk,
                                  uint32_t timeout_ms = 5000) {
    draining_.store(true, std::memory_order_release);
    lk.unlock();
    bool ok = drain_inflight(timeout_ms);
    lk.lock();
    draining_.store(false, std::memory_order_release);
    return ok;
  }

  // P21 (P1-1, ByteFuse 45b288e0a): Full persistent session state reset after
  // VMM disconnect so repeated reconnects never inherit stale negotiated
  // features, protocol state, or backpressure flags.
  void reset_persistent_state_after_disconnect() {
    cleanup();
    std::unique_lock<std::shared_mutex> lk(mu_);
    negotiated_features_ = 0;
    protocol_features_ = 0;
    last_device_state_err_ = 0;
    resend_notify_pending_.store(false, std::memory_order_release);
    dispatcher_.reset_session_state();
    disconnect_resets_.fetch_add(1, std::memory_order_relaxed);
  }

  void cleanup() {
    std::unique_lock<std::shared_mutex> lk(mu_);
    for (auto &vr : vrings_) {
      vr->enabled = false;
    }
    (void)drain_and_reacquire_locked(lk);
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
  int dup_vring_kick_fd(uint32_t qidx) const {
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
  std::string format_vring_diagnostics_json() const {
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

  // Receives and handles ONE vhost-user control message from `sock_fd`
  // (including SCM_RIGHTS memfds / eventfds). Returns false on EOF or error.
  bool handle_control_message(int sock_fd) {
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
          reset_vrings_locked(/*reset_enable_default=*/true);
          if (hdr.request == kVhostUserResetOwner) {
            unmap_all_regions_locked();
            owner_set_ = false;
          }
          device_status_ = 0;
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
          if (!fds.empty()) {
            // P29 (P0-7): Drain in-flight async workers BEFORE replacing
            // inflight SHMFD and honor desc.mmap_offset.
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
            }
          }
          ok = maybe_reply_ack(sock_fd, hdr, 0);
          break;
        }
        case kVhostUserSetDeviceStateFd: {
          if (payload.size() < sizeof(VhostUserDeviceStateTransfer)) {
            close_unused_fds();
            return false;
          }
          VhostUserDeviceStateTransfer tr{};
          std::memcpy(&tr, payload.data(), sizeof(tr));
          int xfer_fd = -1;
          if (!fds.empty()) {
            xfer_fd = fds[0];
            for (size_t i = 1; i < fds.size(); ++i) ::close(fds[i]);
            fds.clear();
          }
          uint64_t reply_val = 0;  // 0 = success, non-zero = error
          if (xfer_fd >= 0) {
            if (tr.direction == kVhostUserTransferDirectionSave) {
              // P17 (P0-6) + P29 (P1-3) + P37-19: Hold `draining_ = true`
              // across drain + snapshot serialization so new requests cannot
              // race into save_state_cb_() during live-migration SAVE!
              draining_.store(true, std::memory_order_release);
              struct SaveDrainReset {
                std::atomic<bool> *flag;
                ~SaveDrainReset() { flag->store(false, std::memory_order_release); }
              } save_drain_guard{&draining_};
              lk.unlock();
              bool drained = drain_inflight(2000);
              lk.lock();
              if (!drained) {
                reply_val = 1;
              } else {
                std::string app_blob =
                    save_state_cb_ ? save_state_cb_() : std::string();
                std::string blob =
                    serialize_device_state_locked(app_blob, drained);
                size_t off = 0;
                while (off < blob.size()) {
                  ssize_t wn = ::write(xfer_fd, blob.data() + off,
                                       blob.size() - off);
                  if (wn < 0 && errno == EINTR) continue;
                  if (wn <= 0) {
                    reply_val = 1;
                    break;
                  }
                  off += static_cast<size_t>(wn);
                }
                if (reply_val == 0) {
                  state_saves_.fetch_add(1, std::memory_order_relaxed);
                }
              }
            } else if (tr.direction == kVhostUserTransferDirectionLoad) {
              std::string blob;
              char buf[4096];
              ssize_t rn = 0;
              // P26 (P0-5): Align cap with 64 MiB BFSNAPZ1 archive limit.
              constexpr size_t kMaxStateBytes = 64ULL * 1024 * 1024;
              bool overflow = false;
              while (true) {
                rn = ::read(xfer_fd, buf, sizeof(buf));
                if (rn < 0 && errno == EINTR) continue;
                if (rn <= 0) break;
                if (blob.size() + static_cast<size_t>(rn) > kMaxStateBytes) {
                  overflow = true;
                  break;
                }
                blob.append(buf, static_cast<size_t>(rn));
              }
              ParsedDeviceState parsed;
              if (overflow || !parse_device_state(blob, &parsed)) {
                reply_val = 1;
              } else {
                if (load_state_cb_ && !parsed.app_blob.empty()) {
                  lk.unlock();
                  bool loaded = load_state_cb_(parsed.app_blob);
                  lk.lock();
                  if (!loaded) reply_val = 1;
                }
                // P26 (P0-5): Only commit parsed transport state AFTER full
                // header/CRC validation AND application load_state_cb_ succeed.
                if (reply_val == 0) {
                  commit_parsed_device_state_locked(parsed);
                  state_loads_.fetch_add(1, std::memory_order_relaxed);
                }
              }
            }
            ::close(xfer_fd);
          } else {
            reply_val = 1;
          }
          last_device_state_err_ = reply_val;
          ok = send_reply(sock_fd, hdr.request, &reply_val, sizeof(reply_val));
          break;
        }
        case kVhostUserCheckDeviceState: {
          close_unused_fds();
          uint64_t err_val = last_device_state_err_;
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

  // Publishes `avail_event = last_avail_idx` (when VIRTIO_RING_F_EVENT_IDX is
  // negotiated) and returns true if new descriptors arrived concurrently.
  bool arm_avail_event(uint32_t qidx) {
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
    uint16_t cur_avail = __atomic_load_n(&avail_hdr->idx, __ATOMIC_ACQUIRE);
    // P37-19: Require delta <= vr.num so corrupted avail_idx never spins 100% CPU.
    uint16_t delta = static_cast<uint16_t>(cur_avail - vr.last_avail_idx);
    return delta != 0 && delta <= vr.num;
  }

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
  bool notify_inval_entry(uint64_t parent, std::string_view name) {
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
  uint64_t backpressure_wake_signals() const {
    return backpressure_wake_signals_.load(std::memory_order_relaxed);
  }
  uint64_t disconnect_resets() const {
    return disconnect_resets_.load(std::memory_order_relaxed);
  }
  VhostInflightQos &qos() { return qos_; }
  const VhostInflightQos &qos() const { return qos_; }
  void begin_unmount_drain() { qos_.set_unmounting(true); }

 private:
  void reset_vrings_locked(bool reset_enable_default) {
    for (auto &vr : vrings_) {
      if (vr->kick_fd >= 0) {
        ::close(vr->kick_fd);
        vr->kick_fd = -1;
      }
      vr->kick_gen.fetch_add(1, std::memory_order_acq_rel);
      vr->backpressure_stalled.store(false, std::memory_order_release);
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
      }
      if (reset_enable_default) {
        vr->enabled = true;
        vr->enable_explicitly_set = false;
      }
    }
  }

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
                               uint16_t nq, uint16_t qsz, bool init_headers) {
    unmap_inflight_shm_locked();
    if (fd < 0 || nq == 0 || qsz == 0) return false;
    const uint64_t per_q = sizeof(VhostUserSplitRingInflightHeader) +
                           static_cast<uint64_t>(qsz) *
                               sizeof(VhostUserSplitRingInflightDesc);
    const uint64_t need = per_q * nq;
    if (map_size < need) return false;
    long ps = ::sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    const uint64_t page_sz = static_cast<uint64_t>(ps);
    const uint64_t aligned_off = (mmap_offset / page_sz) * page_sz;
    const uint64_t delta = mmap_offset - aligned_off;
    const uint64_t raw_len = map_size + delta;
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
                                          uint16_t new_used) {
    auto *ih = inflight_header_in(shm, qidx);
    if (!ih) return;
    __atomic_store_n(&ih->last_batch_head, head, __ATOMIC_RELAXED);
    __atomic_store_n(&ih->reserved[0], static_cast<uint8_t>(1),
                     __ATOMIC_RELAXED);
    __atomic_store_n(&ih->used_idx, new_used, __ATOMIC_SEQ_CST);
  }

  static void inflight_post_commit_clear_in(const InflightShmPtr &shm,
                                            uint32_t qidx, uint16_t head) {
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

  void inflight_post_commit_clear(uint32_t qidx, uint16_t head) {
    inflight_post_commit_clear_in(inflight_shm_, qidx, head);
  }

  void recover_inflight_heads_for_queue(VringState &vr, uint32_t qidx,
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
    // P26 (P0-6): Only reconcile last_batch_head when a pre-commit fence
    // (`commit_pending != 0`) was active, preventing a fresh zeroed SHMFD
    // (`actual_used == 0 == logged_used`, `last_head == 0`) from falsely
    // clearing live in-flight head 0!
    if (commit_pending != 0 && actual_used == logged_used &&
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
  }

  bool map_and_add_region_locked(const VhostUserMemoryRegion &mr, int mfd) {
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
                              std::vector<struct iovec> *out) const {
    if (!mem_table_ || !out || len == 0) return false;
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
        const auto *sub = reinterpret_cast<const VirtqDesc *>(
            translate_gpa_locked(d.addr, d.len));
        if (!sub) return false;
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

  static void gather_fuse_in_prefix(const std::vector<struct iovec> &in_iovs,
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

  void maybe_signal_call_locked(VringState &vr,
                                const VirtqAvailHeader *avail_hdr,
                                const uint16_t *used_event_ptr,
                                uint16_t old_used, uint16_t new_used,
                                bool ev_idx) {
    if (vr.call_fd < 0) return;
    // P37-19: Track signalled_used (with first-IRQ guarantee & wraparound
    // invalidation) matching Virtio spec / libvhost-user!
    bool need_irq = true;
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
    if (force_first) {
      need_irq = true;
    } else if (ev_idx && used_event_ptr) {
      std::atomic_thread_fence(std::memory_order_seq_cst);
      uint16_t used_event = __atomic_load_n(used_event_ptr, __ATOMIC_ACQUIRE);
      need_irq = vring_need_event(used_event, new_used, eff_old);
    } else {
      std::atomic_thread_fence(std::memory_order_seq_cst);
      uint16_t aflags = __atomic_load_n(&avail_hdr->flags, __ATOMIC_ACQUIRE);
      need_irq = (aflags & kVirtqAvailFNoInterrupt) == 0;
    }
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
    }
  }

  bool send_notification_payload(int32_t notify_code, const void *payload,
                                 size_t payload_len) {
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
    if (vr.last_avail_idx == cur_avail) return false;

    uint16_t head = avail_ring[vr.last_avail_idx % num];
    // P29 (P0-8): Validate and fill guest notification buffer BEFORE advancing
    // last_avail_idx so malformed/short descriptors never leak queue slots.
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
    if (avail_event_ptr) {
      __atomic_store_n(avail_event_ptr, vr.last_avail_idx, __ATOMIC_RELEASE);
    }

    {
      std::lock_guard<std::mutex> ulk(vr.used_mu);
      uint16_t old_u = __atomic_load_n(&used_hdr->idx, __ATOMIC_RELAXED);
      VirtqUsedElem &ue = used_ring[old_u % num];
      ue.id = head;
      ue.len = static_cast<uint32_t>(written);
      uint16_t new_u = static_cast<uint16_t>(old_u + 1);
      __atomic_store_n(&used_hdr->idx, new_u, __ATOMIC_RELEASE);
      maybe_signal_call_locked(vr, avail_hdr, used_event_ptr, old_u, new_u,
                               ev_idx);
    }
    notifications_sent_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }

  size_t process_vring_impl(uint32_t qidx, const AsyncSubmitFn *async_submit) {
    std::shared_lock<std::shared_mutex> lk(mu_);
    if (draining_.load(std::memory_order_acquire)) return 0;
    if (qidx >= vrings_.size()) return 0;
    // Notification queue (VQ 1) holds guest-posted empty buffers consumed only
    // by send_notification_payload(); never dispatch them as FUSE requests.
    if (qidx == 1 && advertise_notify_q_ &&
        (negotiated_features_ & kVirtioFsFNotification) != 0) {
      return 0;
    }
    auto &vr = *vrings_[qidx];
    if (!vr.enabled || vr.num == 0) return 0;
    MemTablePtr mem_pin = mem_table_;
    if (!mem_pin) return 0;

    const bool ev_idx = (negotiated_features_ & kVirtioRingFEventIdx) != 0;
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

    auto dispatch_one_head = [&](uint16_t head, bool is_replay) -> bool {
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

      // P18 (P1-4) + P23 (P0-3): Anti-deadlock opcode QoS + race-free vring
      // backpressure (publish stalled=true with seq_cst, then re-try once so
      // a concurrent release can never cause a lost-wakeup hang).
      bool qos_counted = false;
      auto admit = qos_.try_acquire(peek_opcode, &qos_counted);
      if (admit == VhostInflightQos::AdmitResult::kBackpressure) {
        vr.backpressure_stalled.store(true, std::memory_order_seq_cst);
        admit = qos_.try_acquire(peek_opcode, &qos_counted);
        if (admit == VhostInflightQos::AdmitResult::kBackpressure) {
          return false;
        }
        vr.backpressure_stalled.store(false, std::memory_order_release);
      }

      if (!is_replay) {
        inflight_mark_pop(qidx, head);
        vr.last_avail_idx++;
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
          inflight_post_commit_clear(qidx, head);
        }
        inline_processed++;
        processed++;
        return true;
      }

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
        if (peek_opcode == kFuseOpInit || peek_opcode == kFuseOpDestroy) {
          // P33-13 (ByteFuse raw_fuse_dispatch.cc:58-145): Serialize
          // FUSE_INIT/FUSE_DESTROY across all sibling VQs using a dedicated
          // `fuse_init_rwlock_` + ref-counted `init_drain_depth_` (never
          // clobbering control `draining_` and never deadlocking `mu_`).
          std::unique_lock<std::shared_mutex> init_wl(fuse_init_rwlock_);
          init_drain_depth_.fetch_add(1, std::memory_order_acq_rel);
          drain_in_flight();
          if (valid && !in_iovs.empty()) {
            written = dispatcher_.process_virtqueue_request(
                in_iovs.data(), static_cast<int>(in_iovs.size()),
                out_iovs.empty() ? nullptr : out_iovs.data(),
                static_cast<int>(out_iovs.size()));
          }
          init_drain_depth_.fetch_sub(1, std::memory_order_acq_rel);
        } else {
          std::shared_lock<std::shared_mutex> init_rl(fuse_init_rwlock_);
          if (valid && !in_iovs.empty()) {
            written = dispatcher_.process_virtqueue_request(
                in_iovs.data(), static_cast<int>(in_iovs.size()),
                out_iovs.empty() ? nullptr : out_iovs.data(),
                static_cast<int>(out_iovs.size()));
          }
        }
        qos_.release(qos_counted);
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
          inflight_post_commit_clear(qidx, head);
          inline_processed++;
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
        VringState *vr_ptr = &vr;
        (*async_submit)([this, qidx, vr_ptr, num, head, used_hdr, used_ring,
                         avail_hdr, used_event_ptr, ev_idx, qos_counted,
                         in_copy, out_copy, mem_pin, shm_pin]() {
          size_t written = dispatcher_.process_virtqueue_request(
              in_copy->data(), static_cast<int>(in_copy->size()),
              out_copy->empty() ? nullptr : out_copy->data(),
              static_cast<int>(out_copy->size()));
          {
            std::lock_guard<std::mutex> ulk(vr_ptr->used_mu);
            uint16_t old_u = __atomic_load_n(&used_hdr->idx, __ATOMIC_RELAXED);
            VirtqUsedElem &ue = used_ring[old_u % num];
            ue.id = head;
            ue.len = static_cast<uint32_t>(written);
            uint16_t new_u = static_cast<uint16_t>(old_u + 1);
            inflight_pre_commit_used_in(shm_pin, qidx, head, new_u);
            __atomic_store_n(&used_hdr->idx, new_u, __ATOMIC_RELEASE);
            inflight_post_commit_clear_in(shm_pin, qidx, head);
            maybe_signal_call_locked(*vr_ptr, avail_hdr, used_event_ptr, old_u,
                                     new_u, ev_idx);
          }
          qos_.release(qos_counted);
          // P33-13: Use try_to_lock on `mu_` (never block behind a concurrent
          // control writer waiting on drain_in_flight()) before decrementing
          // `in_flight_` — eliminates 3-way AB-BC-CA deadlock!
          if (qos_counted && !draining_.load(std::memory_order_acquire) &&
              init_drain_depth_.load(std::memory_order_acquire) == 0) {
            VringUpdateCallback wake_cb;
            std::vector<uint32_t> wake_cands;
            {
              std::shared_lock<std::shared_mutex> wlk(mu_, std::try_to_lock);
              if (wlk.owns_lock()) {
                wake_cb = on_vring_wake_ ? on_vring_wake_ : on_vring_update_;
                if (wake_cb && !vrings_.empty()) {
                  const size_t nq = vrings_.size();
                  for (size_t step = 1; step <= nq; ++step) {
                    uint32_t cand = static_cast<uint32_t>((qidx + step) % nq);
                    if (vrings_[cand]->backpressure_stalled.exchange(
                            false, std::memory_order_acq_rel)) {
                      wake_cands.push_back(cand);
                    }
                  }
                }
              }
            }
            for (uint32_t cand : wake_cands) {
              backpressure_wake_signals_.fetch_add(1,
                                                   std::memory_order_relaxed);
              wake_cb(cand);
            }
          }
          in_flight_.fetch_sub(1, std::memory_order_release);
        });
      }
      processed++;
      return true;
    };

    // Replay any surviving INFLIGHT_SHMFD descriptors in monotonic counter
    // order before consuming new avail_ring entries.
    while (!vr.pending_replay_heads.empty()) {
      uint16_t rh = vr.pending_replay_heads.front();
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
    while (vr.last_avail_idx != cur_avail) {
      uint16_t head = avail_ring[vr.last_avail_idx % num];
      if (head >= num) {
        vr.last_avail_idx++;
        continue;
      }
      if (!dispatch_one_head(head, /*is_replay=*/false)) break;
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
      maybe_signal_call_locked(vr, avail_hdr, used_event_ptr, inline_old_used,
                               inline_new_used, ev_idx);
    }
    return processed;
  }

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

  static bool send_reply(int fd, uint32_t req, const void *data, size_t len) {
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

  static int create_anon_shm_fd(uint64_t size) {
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

  static bool send_reply_with_fd(int sock_fd, uint32_t req, const void *data,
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

 public:
  using DeviceStateSaveFn = std::function<std::string()>;
  using DeviceStateLoadFn = std::function<bool(std::string_view)>;

  static constexpr uint32_t kOfdsVersion1 = 1;
  static constexpr uint32_t kOfdsVersion2 = 2;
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

 private:
  static uint32_t compute_ofds_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
      crc ^= data[i];
      for (int k = 0; k < 8; ++k) {
        crc = (crc & 1u) ? (0xEDB88320u ^ (crc >> 1)) : (crc >> 1);
      }
    }
    return crc ^ 0xFFFFFFFFu;
  }

  std::string serialize_device_state_locked(std::string_view app_blob = {},
                                            bool inflight_drained = true) const {
    // P17 (P0-6) OFDS v2 full migration state archive:
    //   magic(4)="OFDS" | version(4)=2 | features(8) | proto_features(8) |
    //   status(1) | flags(3) | num_queues(4) | app_len(4) | app_crc32(4) |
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

    std::string out;
    const size_t hdr_and_qs = 40 + static_cast<size_t>(nq) * sizeof(uint16_t);
    out.resize(hdr_and_qs + app_len, '\0');
    uint8_t *p = reinterpret_cast<uint8_t *>(&out[0]);
    std::memcpy(p + 0, "OFDS", 4);
    uint32_t ver = kOfdsVersion2;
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
    for (uint32_t i = 0; i < nq; ++i) {
      uint16_t idx = vrings_[i]->last_avail_idx;
      std::memcpy(p + 40 + i * sizeof(uint16_t), &idx, sizeof(uint16_t));
    }
    if (app_len > 0) {
      std::memcpy(p + hdr_and_qs, app_blob.data(), app_len);
    }
    return out;
  }

  struct ParsedDeviceState {
    uint64_t negotiated_features = 0;
    uint64_t protocol_features = 0;
    uint8_t device_status = 0;
    bool resend_notify = false;
    std::vector<uint16_t> vring_avail_idxs;
    std::string app_blob;
  };

  static bool parse_device_state(std::string_view blob,
                                 ParsedDeviceState *out) {
    if (!out) return false;
    *out = ParsedDeviceState{};
    if (blob.size() < 32 || blob.compare(0, 4, "OFDS") != 0) return false;
    const uint8_t *p = reinterpret_cast<const uint8_t *>(blob.data());
    uint32_t ver = 0, nq = 0;
    std::memcpy(&ver, p + 4, 4);
    if (ver != kOfdsVersion1 && ver != kOfdsVersion2) return false;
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

    // OFDS v2: validate header, queue indices, app payload length, and CRC32
    // strictly into `out` without touching live transport state.
    if (blob.size() < 40) return false;
    uint32_t flags = static_cast<uint32_t>(p[25]) |
                     (static_cast<uint32_t>(p[26]) << 8) |
                     (static_cast<uint32_t>(p[27]) << 16);
    uint32_t app_len = 0, app_crc = 0;
    std::memcpy(&app_len, p + 32, 4);
    std::memcpy(&app_crc, p + 36, 4);
    const size_t hdr_and_qs = 40 + static_cast<size_t>(nq) * sizeof(uint16_t);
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
      std::memcpy(&idx, p + 40 + i * sizeof(uint16_t), sizeof(uint16_t));
      out->vring_avail_idxs[i] = idx;
    }
    out->resend_notify = ((flags & kOfdsFlagResendNotify) != 0);
    return true;
  }

  void commit_parsed_device_state_locked(const ParsedDeviceState &parsed) {
    negotiated_features_ = parsed.negotiated_features;
    protocol_features_ = parsed.protocol_features;
    device_status_ = parsed.device_status;
    const size_t nq = std::min(parsed.vring_avail_idxs.size(), vrings_.size());
    for (size_t i = 0; i < nq; ++i) {
      vrings_[i]->last_avail_idx = parsed.vring_avail_idxs[i];
    }
    if (parsed.resend_notify) {
      resend_notify_pending_.store(true, std::memory_order_release);
    }
  }

  bool deserialize_device_state_locked(std::string_view blob,
                                       std::string *app_blob_out = nullptr) {
    ParsedDeviceState parsed;
    if (!parse_device_state(blob, &parsed)) return false;
    commit_parsed_device_state_locked(parsed);
    if (app_blob_out) *app_blob_out = std::move(parsed.app_blob);
    return true;
  }

  static bool maybe_reply_ack(int fd, const VhostUserMsgHeader &req_hdr,
                              uint64_t status) {
    if ((req_hdr.flags & kVhostUserNeedReply) == 0) return true;
    return send_reply(fd, req_hdr.request, &status, sizeof(status));
  }

  mutable std::shared_mutex mu_;
  mutable std::shared_mutex fuse_init_rwlock_;
  std::atomic<uint32_t> init_drain_depth_{0};
  uint32_t num_queues_ = 2;
  bool advertise_notify_q_ = false;
  VirtioFsDispatcher dispatcher_;
  MemTablePtr mem_table_;
  std::vector<std::unique_ptr<VringState>> vrings_;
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
  std::atomic<bool> draining_{false};
  uint64_t last_device_state_err_ = 0;
  mutable std::atomic<uint64_t> in_flight_{0};
  std::atomic<uint64_t> control_msgs_{0};
  std::atomic<uint64_t> indirect_descs_{0};
  std::atomic<uint64_t> call_signals_{0};
  std::atomic<uint64_t> call_suppressed_{0};
  std::atomic<uint64_t> notifications_sent_{0};
  std::atomic<uint64_t> state_saves_{0};
  std::atomic<uint64_t> state_loads_{0};
  std::atomic<uint64_t> backpressure_wake_signals_{0};
  std::atomic<uint64_t> disconnect_resets_{0};
  std::atomic<bool> resend_notify_pending_{false};
  VhostInflightQos qos_;
};

}  // namespace virtiofs
}  // namespace OssFileSystem

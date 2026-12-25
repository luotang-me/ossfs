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

#include "common/vduse_virtiofs_server.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <vector>

#include "common/crc32_lut.h"
#include "common/logger.h"
#include "common/numa_affinity.h"
#include "common/ops_self_heal.h"
#include "metric/metrics_server.h"

namespace OssFileSystem {
namespace virtiofs {

namespace {

constexpr uint32_t kVduseNameMax = 256;
constexpr uint8_t kVirtioConfigSDriverOk = 0x04;

struct VduseDevConfigUapi {
  char name[kVduseNameMax];
  uint32_t vendor_id;
  uint32_t device_id;
  uint64_t features;
  uint32_t vq_num;
  uint32_t vq_align;
  uint32_t ngroups;
  uint32_t nas;
  uint32_t reserved[11];
  uint32_t config_size;
  uint8_t config[];
};

struct VduseVqConfigUapi {
  uint32_t index;
  uint16_t max_size;
  uint16_t reserved1;
  uint32_t group;
  uint16_t reserved2[10];
};

struct VduseVqStateSplitUapi {
  uint16_t avail_index;
};

struct VduseVqStatePackedUapi {
  uint16_t last_avail_counter;
  uint16_t last_avail_idx;
  uint16_t last_used_counter;
  uint16_t last_used_idx;
};

struct VduseVqInfoUapi {
  uint32_t index;
  uint32_t num;
  uint64_t desc_addr;
  uint64_t driver_addr;
  uint64_t device_addr;
  union {
    VduseVqStateSplitUapi split;
    VduseVqStatePackedUapi packed;
  };
  uint8_t ready;
};

struct VduseVqEventfdUapi {
  uint32_t index;
  int fd;
};

struct VduseVqStateUapi {
  uint32_t index;
  union {
    VduseVqStateSplitUapi split;
    VduseVqStatePackedUapi packed;
  };
};

struct VduseVqReadyUapi {
  uint32_t index;
  uint8_t ready;
};

struct VduseDevStatusUapi {
  uint8_t status;
};

struct VduseIovaRangeUapi {
  uint64_t start;
  uint64_t last;
};

// Upstream Linux <linux/vduse.h> control request types (exact UAPI numbers).
enum VduseReqTypeUapi : uint32_t {
  kVduseGetVqState = 0,
  kVduseSetStatus = 1,
  kVduseUpdateIotlb = 2,
  kVduseSetVqGroupAsid = 3,
};

struct VduseDevRequestUapi {
  uint32_t type;
  uint32_t request_id;
  uint32_t reserved[4];
  union {
    VduseVqStateUapi vq_state;
    VduseVqReadyUapi vq_ready;
    VduseDevStatusUapi s;
    VduseIovaRangeUapi iova;
    uint32_t padding[32];
  };
};

struct VduseDevResponseUapi {
  uint32_t request_id;
  uint32_t result;
  uint32_t reserved[4];
  union {
    VduseVqStateUapi vq_state;
    uint32_t padding[32];
  };
};
static_assert(sizeof(VduseDevRequestUapi) == 152,
              "VduseDevRequestUapi must match Linux UAPI (152 bytes)");
static_assert(sizeof(VduseDevResponseUapi) == 152,
              "VduseDevResponseUapi must match Linux UAPI (152 bytes)");

constexpr uint32_t kVduseReqResultOk = 0x00;
constexpr uint32_t kVduseReqResultFailed = 0x01;

constexpr unsigned long kIoctlVduseSetApiVer = _IOW(kVduseBase, 0x01, uint64_t);
constexpr unsigned long kIoctlVduseCreateDev =
    _IOW(kVduseBase, 0x02, VduseDevConfigUapi);
constexpr unsigned long kIoctlVduseDestroyDev =
    _IOW(kVduseBase, 0x03, char[kVduseNameMax]);
constexpr unsigned long kIoctlVduseDevGetFeatures =
    _IOR(kVduseBase, 0x11, uint64_t);
constexpr unsigned long kIoctlVduseVqSetup =
    _IOW(kVduseBase, 0x14, VduseVqConfigUapi);
constexpr unsigned long kIoctlVduseVqGetInfo =
    _IOWR(kVduseBase, 0x15, VduseVqInfoUapi);
constexpr unsigned long kIoctlVduseVqSetupKickfd =
    _IOW(kVduseBase, 0x16, VduseVqEventfdUapi);
constexpr unsigned long kIoctlVduseVqInjectIrq =
    _IOW(kVduseBase, 0x17, uint32_t);

}  // namespace

uint32_t VduseReconnectState::compute_header_crc32(const VduseReconnectLog &l) {
  uint32_t fields[6] = {l.magic,          l.version,         l.vq_num,
                        l.fuse_initialized, l.fuse_init_flags, l.fuse_init_flags2};
  return crc32_lut::crc32_ieee(fields, sizeof(fields));
}

void VduseReconnectState::update_header_crc32() {
  if (!log_) return;
  uint32_t crc = compute_header_crc32(*log_);
  __atomic_store_n(&log_->header_crc32, crc, __ATOMIC_RELEASE);
}

int VduseReconnectState::open(const std::string &path, uint32_t vq_num,
                              bool expect_existing, bool *restored_out) {
  close();
  if (restored_out) *restored_out = false;
  if (path.empty() || vq_num == 0 || vq_num > VduseReconnectLog::kMaxVqs) {
    return -EINVAL;
  }
  long ps = ::sysconf(_SC_PAGESIZE);
  size_t page_sz = (ps >= 4096) ? static_cast<size_t>(ps) : 4096u;
  map_len_ = ((sizeof(VduseReconnectLog) + page_sz - 1) / page_sz) * page_sz;
  // P73 (G71-P0-21): O_NOFOLLOW + fstat(S_ISREG) blocks /tmp symlink attacks,
  // and fallocate() preallocates physical pages so full /tmp fails closed with
  // -ENOSPC instead of raising SIGBUS on MAP_SHARED page faults.
  fd_ = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd_ < 0) return -errno;
  struct stat st {};
  if (::fstat(fd_, &st) != 0 || !S_ISREG(st.st_mode)) {
    int err = (errno != 0) ? -errno : -EINVAL;
    close();
    return err;
  }
#ifdef __linux__
  int fa = 0;
  do {
    fa = ::fallocate(fd_, 0, 0, static_cast<off_t>(map_len_));
  } while (fa < 0 && errno == EINTR);
  if (fa < 0) {
    int ferr = errno;
    if (ferr == EOPNOTSUPP || ferr == ENOSYS || ferr == EINVAL) {
      if (::ftruncate(fd_, static_cast<off_t>(map_len_)) != 0) {
        int err = -errno;
        close();
        return err;
      }
    } else {
      close();
      return -ferr;
    }
  }
#else
  if (::ftruncate(fd_, static_cast<off_t>(map_len_)) != 0) {
    int err = -errno;
    close();
    return err;
  }
#endif
  void *p =
      ::mmap(nullptr, map_len_, PROT_READ | PROT_WRITE, MAP_SHARED, fd_, 0);
  if (p == MAP_FAILED) {
    int err = -errno;
    close();
    return err;
  }
  log_ = reinterpret_cast<VduseReconnectLog *>(p);
  const bool valid_existing =
      (log_->magic == VduseReconnectLog::kMagic &&
       log_->version == VduseReconnectLog::kVersion &&
       log_->vq_num == vq_num &&
       log_->header_crc32 == compute_header_crc32(*log_));
  if (expect_existing && valid_existing) {
    __atomic_add_fetch(&log_->generation, 1, __ATOMIC_ACQ_REL);
    if (restored_out) *restored_out = true;
  } else {
    *log_ = VduseReconnectLog{};
    log_->magic = VduseReconnectLog::kMagic;
    log_->version = VduseReconnectLog::kVersion;
    log_->vq_num = vq_num;
    log_->generation = 1;
    update_header_crc32();
  }
  return 0;
}

void VduseReconnectState::close() {
  if (log_ && map_len_ > 0) {
    ::munmap(log_, map_len_);
    log_ = nullptr;
    map_len_ = 0;
  }
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
}

void VduseReconnectState::store_avail_idx(uint32_t qidx, uint16_t idx) {
  if (!log_ || qidx >= VduseReconnectLog::kMaxVqs) return;
  __atomic_store_n(&log_->last_avail_idx[qidx], idx, __ATOMIC_RELEASE);
}

uint16_t VduseReconnectState::load_avail_idx(uint32_t qidx) const {
  if (!log_ || qidx >= VduseReconnectLog::kMaxVqs) return 0;
  return __atomic_load_n(&log_->last_avail_idx[qidx], __ATOMIC_ACQUIRE);
}

void VduseReconnectState::mark_inflight(uint32_t qidx, uint16_t head) {
  if (!log_ || qidx >= VduseReconnectLog::kMaxVqs ||
      head >= VduseReconnectLog::kMaxInflightHeads) {
    return;
  }
  uint64_t seq =
      __atomic_add_fetch(&log_->next_inflight_seq, 1, __ATOMIC_ACQ_REL);
  __atomic_store_n(&log_->inflight_counter[qidx][head], seq, __ATOMIC_RELAXED);
  __atomic_store_n(&log_->inflight_heads[qidx][head], 1u, __ATOMIC_SEQ_CST);
}

void VduseReconnectState::clear_inflight(uint32_t qidx, uint16_t head) {
  if (!log_ || qidx >= VduseReconnectLog::kMaxVqs ||
      head >= VduseReconnectLog::kMaxInflightHeads) {
    return;
  }
  __atomic_store_n(&log_->inflight_heads[qidx][head], 0u, __ATOMIC_RELEASE);
  __atomic_store_n(&log_->inflight_counter[qidx][head], 0u, __ATOMIC_RELEASE);
}

void VduseReconnectState::pre_commit_used(uint32_t qidx, uint16_t last_head,
                                          uint16_t new_used,
                                          uint16_t batch_len) {
  if (!log_ || qidx >= VduseReconnectLog::kMaxVqs) return;
  __atomic_store_n(&log_->last_batch_head[qidx], last_head, __ATOMIC_RELAXED);
  __atomic_store_n(&log_->commit_batch_len[qidx], batch_len, __ATOMIC_RELAXED);
  __atomic_store_n(&log_->commit_used_idx[qidx], new_used, __ATOMIC_RELAXED);
  __atomic_store_n(&log_->commit_pending[qidx], static_cast<uint8_t>(1),
                   __ATOMIC_SEQ_CST);
}

void VduseReconnectState::post_commit_used(uint32_t qidx) {
  if (!log_ || qidx >= VduseReconnectLog::kMaxVqs) return;
  __atomic_store_n(&log_->commit_pending[qidx], static_cast<uint8_t>(0),
                   __ATOMIC_RELEASE);
}

void VduseReconnectState::reconcile_committed_used(
    uint32_t qidx, uint16_t actual_used_idx, const VirtqUsedElem *used_ring,
    uint32_t num) {
  if (!log_ || qidx >= VduseReconnectLog::kMaxVqs || !used_ring || num == 0) {
    return;
  }
  // P26 (P0-6): Only reconcile when an exact pre_commit_used fence was active
  // (`commit_pending[qidx] != 0`) and scan ONLY the exact `batch_len` slots
  // published in that commit — never a broad 64-slot historical window that
  // could clear freshly recycled in-flight descriptors or zero-initialized
  // slots!
  if (__atomic_load_n(&log_->commit_pending[qidx], __ATOMIC_ACQUIRE) == 0) {
    return;
  }
  const uint16_t logged_used =
      __atomic_load_n(&log_->commit_used_idx[qidx], __ATOMIC_ACQUIRE);
  const uint16_t batch_len =
      __atomic_load_n(&log_->commit_batch_len[qidx], __ATOMIC_ACQUIRE);
  if (actual_used_idx == logged_used && batch_len > 0) {
    const uint32_t scan = std::min<uint32_t>(batch_len, num);
    for (uint32_t back = 1; back <= scan; ++back) {
      const VirtqUsedElem &ue =
          used_ring[static_cast<uint16_t>(actual_used_idx - back) % num];
      if (ue.id < VduseReconnectLog::kMaxInflightHeads &&
          __atomic_load_n(&log_->inflight_heads[qidx][ue.id],
                          __ATOMIC_ACQUIRE) != 0) {
        clear_inflight(qidx, static_cast<uint16_t>(ue.id));
      }
    }
  }
  __atomic_store_n(&log_->commit_pending[qidx], static_cast<uint8_t>(0),
                   __ATOMIC_RELEASE);
}

void VduseReconnectState::store_min_active_call_id(uint32_t qidx,
                                                   uint64_t call_id) {
  if (!log_ || qidx >= VduseReconnectLog::kMaxVqs) return;
  __atomic_store_n(&log_->min_active_call_id[qidx], call_id, __ATOMIC_RELEASE);
}

uint64_t VduseReconnectState::load_min_active_call_id(uint32_t qidx) const {
  if (!log_ || qidx >= VduseReconnectLog::kMaxVqs) return 0;
  return __atomic_load_n(&log_->min_active_call_id[qidx], __ATOMIC_ACQUIRE);
}

std::vector<uint16_t> VduseReconnectState::collect_inflight(
    uint32_t qidx) const {
  std::vector<std::pair<uint64_t, uint16_t>> ordered;
  if (!log_ || qidx >= VduseReconnectLog::kMaxVqs) return {};
  for (uint32_t h = 0; h < VduseReconnectLog::kMaxInflightHeads; ++h) {
    if (__atomic_load_n(&log_->inflight_heads[qidx][h], __ATOMIC_ACQUIRE) !=
        0) {
      uint64_t seq =
          __atomic_load_n(&log_->inflight_counter[qidx][h], __ATOMIC_ACQUIRE);
      ordered.emplace_back(seq, static_cast<uint16_t>(h));
    }
  }
  std::sort(ordered.begin(), ordered.end());
  std::vector<uint16_t> out;
  out.reserve(ordered.size());
  for (const auto &kv : ordered) out.push_back(kv.second);
  return out;
}

void VduseReconnectState::mark_fuse_initialized(bool v, uint32_t flags,
                                                uint32_t flags2) {
  if (!log_) return;
  __atomic_store_n(&log_->fuse_init_flags, flags, __ATOMIC_RELAXED);
  __atomic_store_n(&log_->fuse_init_flags2, flags2, __ATOMIC_RELAXED);
  __atomic_store_n(&log_->fuse_initialized, v ? 1u : 0u, __ATOMIC_RELEASE);
  update_header_crc32();
}

bool VduseReconnectState::fuse_initialized() const {
  if (!log_) return false;
  return __atomic_load_n(&log_->fuse_initialized, __ATOMIC_ACQUIRE) != 0;
}

void VduseReconnectState::load_fuse_init_flags(uint32_t *flags_out,
                                               uint32_t *flags2_out) const {
  if (!log_) {
    if (flags_out) *flags_out = 0;
    if (flags2_out) *flags2_out = 0;
    return;
  }
  if (flags_out) {
    *flags_out = __atomic_load_n(&log_->fuse_init_flags, __ATOMIC_ACQUIRE);
  }
  if (flags2_out) {
    *flags2_out = __atomic_load_n(&log_->fuse_init_flags2, __ATOMIC_ACQUIRE);
  }
}

void VduseReconnectState::reset_all() {
  if (!log_) return;
  for (uint32_t i = 0; i < VduseReconnectLog::kMaxVqs; ++i) {
    __atomic_store_n(&log_->last_avail_idx[i], 0, __ATOMIC_RELEASE);
    __atomic_store_n(&log_->last_batch_head[i], 0, __ATOMIC_RELEASE);
    __atomic_store_n(&log_->commit_used_idx[i], 0, __ATOMIC_RELEASE);
    __atomic_store_n(&log_->commit_batch_len[i], 0, __ATOMIC_RELEASE);
    __atomic_store_n(&log_->commit_pending[i], 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&log_->min_active_call_id[i], 0ULL, __ATOMIC_RELEASE);
    for (uint32_t h = 0; h < VduseReconnectLog::kMaxInflightHeads; ++h) {
      __atomic_store_n(&log_->inflight_heads[i][h], 0u, __ATOMIC_RELEASE);
      __atomic_store_n(&log_->inflight_counter[i][h], 0u, __ATOMIC_RELEASE);
    }
  }
  __atomic_store_n(&log_->fuse_initialized, 0u, __ATOMIC_RELEASE);
  __atomic_store_n(&log_->fuse_init_flags, 0u, __ATOMIC_RELEASE);
  __atomic_store_n(&log_->fuse_init_flags2, 0u, __ATOMIC_RELEASE);
  update_header_crc32();
}

uint32_t VduseReconnectState::generation() const {
  if (!log_) return 0;
  return __atomic_load_n(&log_->generation, __ATOMIC_ACQUIRE);
}

VduseVirtioFsServer::~VduseVirtioFsServer() { stop(); }

int VduseVirtioFsServer::run_vdpa_cmd(const std::vector<std::string> &args) {
  if (args.empty()) return -EINVAL;
  // P30 (P1): Use posix_spawn (via SubprocessRunner) instead of raw ::fork()
  // inside a multi-threaded daemon, avoiding malloc-lock deadlocks and leaked
  // SIGPIPE ignore masks.
  auto res = SubprocessRunner::run(args, /*timeout_ms=*/15000);
  if (res.spawn_errno != 0) return -res.spawn_errno;
  if (res.timed_out) return -ETIMEDOUT;
  return res.exit_code == 0 ? 0 : -EIO;
}

int VduseVirtioFsServer::start(const std::string &dev_name,
                               const std::string &fs_tag,
                               uint32_t num_request_queues,
                               FuseOpcodeHandler handler,
                               bool auto_attach_vdpa, std::string *err_out,
                               AsyncSubmitFn async_submit,
                               bool allow_reconnect,
                               const std::string &reconnect_state_path,
                               FuseIovHandler iov_handler,
                               bool enable_notification_queue) {
  stop();
  if (dev_name.empty() || dev_name.size() >= kVduseNameMax || fs_tag.empty()) {
    if (err_out) *err_out = "invalid VDUSE device name or fs tag";
    return -EINVAL;
  }
  dev_name_ = dev_name;
  fs_tag_ = fs_tag;
  async_submit_ = std::move(async_submit);
  reconnected_ = false;
  advertise_notify_q_ = enable_notification_queue;
  event_idx_enabled_.store(false, std::memory_order_release);
  notify_q_enabled_.store(false, std::memory_order_release);
  notify_on_empty_enabled_.store(false, std::memory_order_release);
  recovery_inflight_remaining_.store(0, std::memory_order_release);
  uint32_t req_qs = std::clamp<uint32_t>(
      num_request_queues, 1,
      VduseReconnectLog::kMaxVqs - (enable_notification_queue ? 2u : 1u));
  vq_num_ = (enable_notification_queue ? 2u : 1u) + req_qs;
  iotlb_dev_id_ = GlobalIotlb::instance().allocate_device_id();

  ctrl_fd_ = ::open("/dev/vduse/control", O_RDWR | O_CLOEXEC);
  if (ctrl_fd_ < 0) {
    int err = -errno;
    if (err_out) *err_out = std::string("open /dev/vduse/control: ") + std::string(strerror(-err));
    return err;
  }

  uint64_t api_ver = 0;
  if (::ioctl(ctrl_fd_, kIoctlVduseSetApiVer, &api_ver) < 0) {
    int err = -errno;
    if (err_out) *err_out = std::string("VDUSE_SET_API_VERSION: ") + std::string(strerror(-err));
    stop();
    return err;
  }

  async_life_ = std::make_shared<AsyncLifecycle>();
  in_flight_.store(0, std::memory_order_release);
  last_drain_clean_.store(true, std::memory_order_release);
  dispatcher_ = std::make_shared<VirtioFsDispatcher>(fs_tag_, req_qs,
                                                     std::move(handler));
  dispatcher_->set_access_policy(allow_other_, allow_root_, mount_uid_);
  dispatcher_->set_default_permissions(default_permissions_);
  dispatcher_->set_writeback_cache(writeback_cache_);
  dispatcher_->set_posix_acl_enabled(posix_acl_enabled_);
  dispatcher_->set_handle_killpriv(handle_killpriv_);
  if (on_init_negotiated_) {
    dispatcher_->set_on_init_negotiated(on_init_negotiated_);
  }
  dispatcher_->set_fuse_init_params(fuse_init_params_);
  dispatcher_->set_require_init_before_ops(true);
  destroy_requested_.store(false, std::memory_order_release);
  if (iov_handler) {
    dispatcher_->set_iov_handler(std::move(iov_handler));
  }

  if (!allow_reconnect) {
    char stale_name[kVduseNameMax] = {};
    std::strncpy(stale_name, dev_name_.c_str(), kVduseNameMax - 1);
    (void)::ioctl(ctrl_fd_, kIoctlVduseDestroyDev, stale_name);
  }

  const size_t cfg_payload_sz = enable_notification_queue
                                    ? sizeof(VirtioFsNotifyConfig)
                                    : sizeof(VirtioFsConfig);
  std::vector<uint8_t> cfg_buf(sizeof(VduseDevConfigUapi) + cfg_payload_sz, 0);
  auto *cfg = reinterpret_cast<VduseDevConfigUapi *>(cfg_buf.data());
  std::strncpy(cfg->name, dev_name_.c_str(), kVduseNameMax - 1);
  cfg->vendor_id = 0;
  cfg->device_id = kVirtioIdFs;
  cfg->features = advertised_base_features();
  if (enable_notification_queue) {
    cfg->features |= kVirtioFsFNotification;
  }
  cfg->vq_num = vq_num_;
  // P37-23: Use actual host page size (64 KiB on ARM64-64K, 4 KiB on x86_64)
  // instead of hardcoded 4096.
  const long host_ps = ::sysconf(_SC_PAGESIZE);
  cfg->vq_align = static_cast<uint32_t>(host_ps >= 4096 ? host_ps : 4096);
  cfg->ngroups = 0;
  cfg->nas = 0;
  cfg->config_size = static_cast<uint32_t>(cfg_payload_sz);
  if (enable_notification_queue) {
    VirtioFsNotifyConfig ncfg{};
    std::memcpy(ncfg.tag, dispatcher_->config().tag, sizeof(ncfg.tag));
    ncfg.num_request_queues = dispatcher_->config().num_request_queues;
    ncfg.notify_buf_size = 4096;
    std::memcpy(cfg->config, &ncfg, sizeof(ncfg));
  } else {
    std::memcpy(cfg->config, &dispatcher_->config(), sizeof(VirtioFsConfig));
  }

  if (::ioctl(ctrl_fd_, kIoctlVduseCreateDev, cfg) < 0) {
    int err = -errno;
    if (err == -EEXIST && allow_reconnect) {
      reconnected_ = true;
      dev_created_ = true;
      vdpa_attached_ = auto_attach_vdpa;
      LOG_INFO("VDUSE device /dev/vduse/` exists; reconnecting to live instance",
               dev_name_);
    } else {
      if (err_out) *err_out = std::string("VDUSE_CREATE_DEV: ") + std::string(strerror(-err));
      stop(/*preserve_device=*/reconnected_);
      return err;
    }
  } else {
    dev_created_ = true;
  }

  std::string state_path =
      reconnect_state_path.empty()
          ? ("/tmp/ossfs2_vduse_" + dev_name_ + ".state")
          : reconnect_state_path;
  bool state_restored = false;
  int rrc = reconnect_state_.open(state_path, vq_num_, reconnected_,
                                  &state_restored);
  if (rrc != 0) {
    // P69 (G63-P1-16) + P73 (G71-P0-20): open() returns 0 on success and
    // -errno on failure — log exact error and mark degraded stateless mode.
    reconnect_state_open_failed_.store(true, std::memory_order_release);
    LOG_WARN(
        "VDUSE reconnect state open failed at ` (reconnected=`, rc=`, err=`): "
        "continuing in degraded stateless mode",
        state_path, reconnected_, rrc, strerror(-rrc));
  } else {
    reconnect_state_open_failed_.store(false, std::memory_order_release);
  }

  std::string dev_path = "/dev/vduse/" + dev_name_;
  dev_fd_ = ::open(dev_path.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
  if (dev_fd_ < 0) {
    int err = -errno;
    if (err_out) *err_out = std::string("open ") + dev_path + ": " + std::string(strerror(-err));
    stop(/*preserve_device=*/reconnected_);
    return err;
  }

  stop_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (stop_fd_ < 0) {
    int err = -errno;
    if (err_out) *err_out = "stop eventfd creation failed";
    stop(/*preserve_device=*/reconnected_);
    return err;
  }

  // Attempt static UMEM bounce-buffer registration via GlobalIotlb (cleanly
  // falls back to ref-counted GET_FD when kernel lacks VDUSE_IOVA_CAP_UMEM).
  size_t umem_cnt =
      GlobalIotlb::instance().try_register_umem(iotlb_dev_id_, dev_fd_);
  umem_regions_.store(umem_cnt, std::memory_order_relaxed);

  vqs_.clear();
  vqs_.reserve(vq_num_);
  for (uint32_t i = 0; i < vq_num_; ++i) {
    auto vq = std::make_shared<VqRuntime>();
    vq->index = i;
    if (!reconnected_) {
      VduseVqConfigUapi vqc{};
      vqc.index = i;
      vqc.max_size = 1024;
      if (::ioctl(dev_fd_, kIoctlVduseVqSetup, &vqc) < 0) {
        int err = -errno;
        if (err_out) *err_out = std::string("VDUSE_VQ_SETUP: ") + std::string(strerror(-err));
        stop(/*preserve_device=*/reconnected_);
        return err;
      }
    } else if (state_restored) {
      vq->last_avail_idx = reconnect_state_.load_avail_idx(i);
      vq->avail_idx_snapshot.store(vq->last_avail_idx,
                                   std::memory_order_release);
      vq->pending_replay_heads = reconnect_state_.collect_inflight(i);
    }
    int kfd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (kfd < 0) {
      int err = -errno;
      if (err_out) *err_out = "kick eventfd failed";
      stop(/*preserve_device=*/reconnected_);
      return err;
    }
    vq->kick_fd = kfd;
    vq->complete_fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    VduseVqEventfdUapi vqe{i, kfd};
    if (::ioctl(dev_fd_, kIoctlVduseVqSetupKickfd, &vqe) < 0) {
      int err = -errno;
      if (err_out) *err_out = std::string("VDUSE_VQ_SETUP_KICKFD: ") + std::string(strerror(-err));
      ::close(kfd);
      if (vq->complete_fd >= 0) {
        ::close(vq->complete_fd);
        vq->complete_fd = -1;
      }
      stop(/*preserve_device=*/reconnected_);
      return err;
    }
    vqs_.push_back(std::move(vq));
  }

  if (reconnected_) {
    refresh_negotiated_features();
    refresh_all_vq_info(/*preserve_avail_idx=*/state_restored);
    // If reconnect log was absent, recover each ready VQ's avail_idx from
    // kernel/guest used_hdr->idx so we never re-execute completed chains.
    if (!state_restored) {
      // P61 (N-P0-18): When reconnecting without a /tmp reconnect state file,
      // allow stateless auto-reconnect on the first live non-INIT FUSE request
      // instead of permanently returning -EPROTO on a live surviving mount!
      if (dispatcher_) {
        dispatcher_->set_allow_stateless_reconnect(true);
      }
      for (uint32_t i = 0; i < vq_num_; ++i) {
        auto &vq = *vqs_[i];
        if (!vq.ready.load(std::memory_order_acquire) || vq.num == 0) continue;
        IotlbRegionPtr used_pin;
        auto *used_hdr = reinterpret_cast<VirtqUsedHeader *>(
            GlobalIotlb::instance().resolve_contiguous(
                iotlb_dev_id_, dev_fd_, vq.device_addr,
                sizeof(VirtqUsedHeader) + vq.num * sizeof(VirtqUsedElem),
                kVdusePermRo, &used_pin));
        if (used_hdr) {
          vq.last_avail_idx =
              __atomic_load_n(&used_hdr->idx, __ATOMIC_ACQUIRE);
          vq.avail_idx_snapshot.store(vq.last_avail_idx,
                                      std::memory_order_release);
          reconnect_state_.store_avail_idx(i, vq.last_avail_idx);
        }
      }
    } else {
      if (reconnect_state_.fuse_initialized() && dispatcher_) {
        uint32_t f1 = 0, f2 = 0;
        reconnect_state_.load_fuse_init_flags(&f1, &f2);
        dispatcher_->restore_session_state(f1, f2);
      }
      for (uint32_t i = 0; i < vq_num_; ++i) {
        auto &vq = *vqs_[i];
        // P45-11: Restore monotonic call_id watermark from reconnect log so
        // post-reconnect call_ids never regress below pre-crash active IDs.
        const uint64_t saved_min_cid =
            reconnect_state_.load_min_active_call_id(i);
        if (saved_min_cid > 0) {
          vq.shadow.restore_next_call_id(saved_min_cid);
        }
        if (!vq.ready.load(std::memory_order_acquire) || vq.num == 0) continue;
        // Reconcile any descriptors published to used_ring immediately prior
        // to crash so we never double-execute completed requests on replay.
        IotlbRegionPtr used_pin;
        auto *used_hdr = reinterpret_cast<VirtqUsedHeader *>(
            GlobalIotlb::instance().resolve_contiguous(
                iotlb_dev_id_, dev_fd_, vq.device_addr,
                sizeof(VirtqUsedHeader) + vq.num * sizeof(VirtqUsedElem),
                kVdusePermRo, &used_pin));
        if (used_hdr) {
          auto *used_ring = reinterpret_cast<const VirtqUsedElem *>(
              reinterpret_cast<const uint8_t *>(used_hdr) +
              sizeof(VirtqUsedHeader));
          uint16_t actual_used =
              __atomic_load_n(&used_hdr->idx, __ATOMIC_ACQUIRE);
          reconnect_state_.reconcile_committed_used(i, actual_used, used_ring,
                                                    vq.num);
          vq.pending_replay_heads = reconnect_state_.collect_inflight(i);
          // P29 (P0-8): Derive last_avail_idx = actual_used + surviving count
          // so surviving in-flight descriptors are never double-executed.
          vq.last_avail_idx = static_cast<uint16_t>(
              actual_used + vq.pending_replay_heads.size());
          vq.avail_idx_snapshot.store(vq.last_avail_idx,
                                      std::memory_order_release);
          reconnect_state_.store_avail_idx(i, vq.last_avail_idx);
        }
        for (uint16_t rh : vq.pending_replay_heads) {
          if (rh < VduseReconnectLog::kMaxInflightHeads &&
              vq.recovery_head_flags[rh].exchange(1, std::memory_order_acq_rel) ==
                  0) {
            recovery_inflight_remaining_.fetch_add(1, std::memory_order_acq_rel);
          }
        }
        LOG_INFO(
            "VDUSE reconnect vq[`]: restored last_avail_idx=` pending_inflight=` "
            "saved_min_call_id=`",
            i, vq.last_avail_idx, vq.pending_replay_heads.size(), saved_min_cid);
      }
      // P45-11: Pin global min_active_call_id at 1 across ALL VQs until every
      // recovered head on every VQ finishes replaying and publishes used_ring.
      if (recovery_inflight_remaining_.load(std::memory_order_acquire) > 0) {
        for (uint32_t i = 0; i < vq_num_; ++i) {
          reconnect_state_.store_min_active_call_id(i, 1ULL);
        }
      }
    }
  }

  // Start control loop + dedicated per-VQ kick threads BEFORE `vdpa dev add`.
  accepting_.store(true, std::memory_order_release);
  running_.store(true, std::memory_order_release);
  ctrl_thread_ = std::thread([this]() { ctrl_event_loop(); });
  for (uint32_t i = 0; i < vq_num_; ++i) {
    vqs_[i]->kick_thread = std::thread([this, i]() { vq_event_loop(i); });
  }

  if (reconnected_) {
    // Self-kick and inject an IRQ on every ready VQ to immediately drain any
    // descriptors queued while offline and wake any kernel waiter sleeping on
    // a completion that landed just before daemon restart.
    uint64_t kick_one = 1;
    for (uint32_t i = 0; i < vq_num_; ++i) {
      if (vqs_[i]->ready.load(std::memory_order_acquire)) {
        uint32_t q = i;
        (void)::ioctl(dev_fd_, kIoctlVduseVqInjectIrq, &q);
        if (vqs_[i]->kick_fd >= 0) {
          ssize_t wn = ::write(vqs_[i]->kick_fd, &kick_one, sizeof(kick_one));
          (void)wn;
        }
      }
    }
  } else if (auto_attach_vdpa) {
    (void)run_vdpa_cmd({"modprobe", "virtio_vdpa"});
    (void)run_vdpa_cmd({"modprobe", "virtiofs"});
    int vr = run_vdpa_cmd(
        {"vdpa", "dev", "add", "name", dev_name_, "mgmtdev", "vduse"});
    if (vr != 0) {
      if (err_out) *err_out = "vdpa dev add failed for " + dev_name_;
      stop();
      return vr;
    }
    vdpa_attached_ = true;
  }

  register_telemetry_provider();
  LOG_INFO(
      "VDUSE Virtio-FS server started: dev=/dev/vduse/` tag=` vqs=` async=` "
      "reconnected=` gen=`",
      dev_name_, fs_tag_, vq_num_, async_submit_ ? 1 : 0, reconnected_ ? 1 : 0,
      reconnect_state_.generation());
  return 0;
}

void VduseVirtioFsServer::register_telemetry_provider() {
  if (telemetry_provider_id_ != 0) return;
  telemetry_provider_id_ = Metric::register_virtio_telemetry_provider([this]() {
    Metric::VirtioTransportTelemetrySnapshot snap;
    snap.transport = "vduse";
    snap.device = dev_name_;
    snap.running = running_.load(std::memory_order_acquire);
    snap.notify_on_empty_enabled =
        notify_on_empty_enabled_.load(std::memory_order_acquire);
    if (dispatcher_) {
      snap.requests_total = dispatcher_->requests_total();
      snap.errors_total = dispatcher_->transport_errors();
    }
    snap.irq_injects_total = irq_injects_.load(std::memory_order_relaxed);
    snap.irq_suppressed_total = irq_suppressed_.load(std::memory_order_relaxed);
    snap.notify_on_empty_irqs_total =
        notify_on_empty_irqs_.load(std::memory_order_relaxed);
    snap.inflight_replays_total =
        inflight_replays_.load(std::memory_order_relaxed);
    snap.dead_timeout_warnings_total =
        dead_timeout_warnings_.load(std::memory_order_relaxed);
    snap.vqs.reserve(vqs_.size());
    for (const auto &vqp : vqs_) {
      if (!vqp) continue;
      Metric::VirtioVqTelemetry vq{};
      vq.vq_index = vqp->index;
      vq.queue_size = vqp->num_atomic.load(std::memory_order_acquire);
      vq.inflight = vqp->inuse.load(std::memory_order_acquire);
      vq.completed_total = vqp->completed_total.load(std::memory_order_relaxed);
      vq.dead_timeouts_total = vqp->shadow.dead_timeouts();
      vq.ready = vqp->ready.load(std::memory_order_acquire);
      vq.blocked = vqp->inuse_cap_blocked.load(std::memory_order_acquire) ||
                   (vq.queue_size > 0 && vq.inflight >= vq.queue_size);
      snap.vqs.push_back(vq);
    }
    return snap;
  });
}

void VduseVirtioFsServer::unregister_telemetry_provider() {
  if (telemetry_provider_id_ != 0) {
    Metric::unregister_virtio_telemetry_provider(telemetry_provider_id_);
    telemetry_provider_id_ = 0;
  }
}

void VduseVirtioFsServer::drain_in_flight(int32_t self_qidx) {
  // P50 (P0-A13): When called from inside `vq_event_loop(self_qidx)` (e.g. on
  // FUSE_INIT / FUSE_DESTROY), pump `flush_shadow_completions(self_qidx)` so
  // completed async requests on this VQ actually retire `in_flight_` instead
  // of self-deadlocking for 5 seconds!
  auto life = async_life_;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(5000);
  while (in_flight_.load(std::memory_order_acquire) > 0 ||
         (life && life->in_flight.load(std::memory_order_acquire) > 0)) {
    if (self_qidx >= 0 && static_cast<size_t>(self_qidx) < vqs_.size()) {
      flush_shadow_completions(static_cast<uint32_t>(self_qidx));
    }
    if (in_flight_.load(std::memory_order_acquire) == 0 &&
        (!life || life->in_flight.load(std::memory_order_acquire) == 0)) {
      break;
    }
    auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      last_drain_clean_.store(false, std::memory_order_release);
      LOG_WARN("VDUSE drain_in_flight timed out after 5000ms (in_flight=`)",
               in_flight_.load(std::memory_order_acquire));
      return;
    }
    if (life) {
      std::unique_lock<std::mutex> lk(life->cv_mu);
      const auto step =
          std::min(deadline, now + std::chrono::milliseconds(self_qidx >= 0 ? 1 : 5));
      life->cv.wait_until(lk, step, [&]() {
        if (self_qidx >= 0 && static_cast<size_t>(self_qidx) < vqs_.size() &&
            vqs_[static_cast<size_t>(self_qidx)]->shadow.has_pending_completions()) {
          return true;
        }
        return in_flight_.load(std::memory_order_acquire) == 0 &&
               life->in_flight.load(std::memory_order_acquire) == 0;
      });
    } else {
      ::usleep(1000);
    }
  }
}

void VduseVirtioFsServer::stop() { stop(/*preserve_device=*/false); }

void VduseVirtioFsServer::stop(bool preserve_device) {
  LOG_DEBUG("VduseVirtioFsServer::stop begin dev=` preserve=` in_flight=`",
            dev_name_, preserve_device ? 1 : 0,
            in_flight_.load(std::memory_order_acquire));
  unregister_telemetry_provider();
  if (vdpa_attached_ && !preserve_device) {
    (void)run_vdpa_cmd({"vdpa", "dev", "del", dev_name_});
    vdpa_attached_ = false;
  } else if (preserve_device) {
    vdpa_attached_ = false;
  }
  // P41-4: Stop accepting new kicks FIRST while keeping kick_threads alive so
  // in-flight async completions still flush to used_ring during drain_in_flight().
  accepting_.store(false, std::memory_order_release);
  last_drain_clean_.store(true, std::memory_order_release);
  drain_in_flight();
  if (running_.exchange(false, std::memory_order_acq_rel)) {
    if (stop_fd_ >= 0) {
      uint64_t one = 1;
      ssize_t wn = ::write(stop_fd_, &one, sizeof(one));
      (void)wn;
    }
    // P76 (G71-P1-19): Guard against self-join (EDEADLK) when stop() is
    // invoked from inside on_destroy_cb_ running on ctrl_thread_ or kick_thread.
    if (ctrl_thread_.joinable()) {
      if (ctrl_thread_.get_id() != std::this_thread::get_id()) {
        ctrl_thread_.join();
      } else {
        ctrl_thread_.detach();
      }
    }
    for (auto &vq : vqs_) {
      if (vq && vq->kick_thread.joinable()) {
        if (vq->kick_thread.get_id() != std::this_thread::get_id()) {
          vq->kick_thread.join();
        } else {
          vq->kick_thread.detach();
        }
      }
    }
  }
  drain_in_flight();
  // P50 (P0-A15): Fence out any late async Photon callbacks BEFORE freeing
  // server members so a 5-second drain timeout can NEVER cause heap UAF.
  if (async_life_) {
    std::unique_lock<std::shared_mutex> plk(async_life_->post_mu);
    async_life_->alive.store(false, std::memory_order_release);
  }
  if (iotlb_dev_id_ != 0) {
    GlobalIotlb::instance().deregister_umem(iotlb_dev_id_, dev_fd_);
    GlobalIotlb::instance().clear_device(iotlb_dev_id_);
    iotlb_dev_id_ = 0;
  }
  umem_regions_.store(0, std::memory_order_relaxed);
  for (auto &vq : vqs_) {
    if (vq && vq->kick_fd >= 0) {
      ::close(vq->kick_fd);
      vq->kick_fd = -1;
    }
    if (vq && vq->complete_fd >= 0) {
      ::close(vq->complete_fd);
      vq->complete_fd = -1;
    }
  }
  vqs_.clear();
  if (stop_fd_ >= 0) {
    ::close(stop_fd_);
    stop_fd_ = -1;
  }
  if (dev_fd_ >= 0) {
    ::close(dev_fd_);
    dev_fd_ = -1;
  }
  if (dev_created_ && ctrl_fd_ >= 0 && !preserve_device) {
    char dname[kVduseNameMax] = {};
    std::strncpy(dname, dev_name_.c_str(), kVduseNameMax - 1);
    (void)::ioctl(ctrl_fd_, kIoctlVduseDestroyDev, dname);
    dev_created_ = false;
  } else if (preserve_device) {
    dev_created_ = false;
  }
  if (ctrl_fd_ >= 0) {
    ::close(ctrl_fd_);
    ctrl_fd_ = -1;
  }
  reconnect_state_.close();
  LOG_DEBUG("VduseVirtioFsServer::stop complete dev=`", dev_name_);
}

void VduseVirtioFsServer::refresh_negotiated_features() {
  if (dev_fd_ < 0) return;
  uint64_t feats = 0;
  if (::ioctl(dev_fd_, kIoctlVduseDevGetFeatures, &feats) == 0) {
    bool ev = (feats & kVirtioRingFEventIdx) != 0;
    bool nq = advertise_notify_q_ && ((feats & kVirtioFsFNotification) != 0);
    bool noe = (feats & kVirtioFNotifyOnEmpty) != 0;
    event_idx_enabled_.store(ev, std::memory_order_release);
    notify_q_enabled_.store(nq, std::memory_order_release);
    notify_on_empty_enabled_.store(noe, std::memory_order_release);
    LOG_INFO(
        "VDUSE negotiated features=` indirect=` event_idx=` notify_q=` "
        "notify_on_empty=`",
        feats, (feats & kVirtioRingFIndirectDesc) ? 1 : 0, ev ? 1 : 0,
        nq ? 1 : 0, noe ? 1 : 0);
  }
}

bool VduseVirtioFsServer::resolve_vduse_desc_chain(
    const VirtqDesc *descs, uint32_t num, uint16_t head,
    std::vector<struct iovec> *in_iovs, std::vector<struct iovec> *out_iovs,
    std::vector<IotlbRegionPtr> *out_pins) {
  if (num == 0 || head >= num) return false;
  auto &giotlb = GlobalIotlb::instance();
  uint16_t idx = head;
  uint32_t hops = 0;
  bool seen_write = false;
  while (hops++ < num) {
    if (idx >= num) return false;
    const VirtqDesc &d = descs[idx];
    if (d.flags & kVirtqDescFIndirect) {
      if (d.len < sizeof(VirtqDesc) || (d.len % sizeof(VirtqDesc)) != 0) {
        return false;
      }
      uint32_t sub_num = d.len / static_cast<uint32_t>(sizeof(VirtqDesc));
      if (sub_num == 0 || sub_num > 4096) return false;
      std::vector<struct iovec> tbl_slices;
      std::vector<IotlbRegionPtr> tbl_pins;
      if (!giotlb.resolve_slices(iotlb_dev_id_, dev_fd_, d.addr, d.len,
                                 kVdusePermRo, &tbl_slices, &tbl_pins)) {
        return false;
      }
      const VirtqDesc *sub = nullptr;
      std::vector<VirtqDesc> sub_copy;
      if (tbl_slices.size() == 1) {
        sub = reinterpret_cast<const VirtqDesc *>(tbl_slices[0].iov_base);
      } else {
        sub_copy.resize(sub_num);
        uint8_t *dst = reinterpret_cast<uint8_t *>(sub_copy.data());
        size_t off = 0;
        for (const auto &s : tbl_slices) {
          std::memcpy(dst + off, s.iov_base, s.iov_len);
          off += s.iov_len;
        }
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
        if (!giotlb.resolve_slices(
                iotlb_dev_id_, dev_fd_, sd.addr, sd.len,
                is_write ? kVdusePermWo : kVdusePermRo,
                is_write ? out_iovs : in_iovs, out_pins)) {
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
      if (!giotlb.resolve_slices(
              iotlb_dev_id_, dev_fd_, d.addr, d.len,
              is_write ? kVdusePermWo : kVdusePermRo,
              is_write ? out_iovs : in_iovs, out_pins)) {
        return false;
      }
    }
    if ((d.flags & kVirtqDescFNext) == 0) return true;
    idx = d.next;
  }
  // Exhausted `num` hops with NEXT still set -> cyclic descriptor chain!
  return false;
}

void VduseVirtioFsServer::refresh_all_vq_info(bool preserve_avail_idx) {
  for (auto &vqp : vqs_) {
    auto &vq = *vqp;
    VduseVqInfoUapi info{};
    info.index = vq.index;
    if (::ioctl(dev_fd_, kIoctlVduseVqGetInfo, &info) == 0) {
      uint16_t effective_avail = 0;
      {
        std::lock_guard<std::mutex> lk(vq.info_mu);
        vq.num = info.num;
        vq.num_atomic.store(info.num, std::memory_order_release);
        vq.desc_addr = info.desc_addr;
        vq.driver_addr = info.driver_addr;
        vq.device_addr = info.device_addr;
        if (!preserve_avail_idx) {
          vq.last_avail_idx = info.split.avail_index;
          vq.avail_idx_snapshot.store(vq.last_avail_idx,
                                      std::memory_order_release);
        }
        effective_avail = vq.last_avail_idx;
        vq.ready.store(info.ready != 0, std::memory_order_release);
      }
      // Linux kernel vduse_dev_reset() clears vq->kickfd on SET_STATUS(0)
      // during driver probe, so we MUST re-bind kickfd once DRIVER_OK arrives!
      if (info.ready != 0 && vq.kick_fd >= 0) {
        VduseVqEventfdUapi vqe{vq.index, vq.kick_fd};
        if (::ioctl(dev_fd_, kIoctlVduseVqSetupKickfd, &vqe) < 0) {
          LOG_WARN("VDUSE_VQ_SETUP_KICKFD (refresh) failed vq `: errno=`",
                   vq.index, errno);
        }
      }
      LOG_INFO(
          "VDUSE vq[`]: ready=` num=` desc=` driver=` device=` avail_idx=` "
          "(kernel=`)",
          vq.index, info.ready ? 1 : 0, info.num, info.desc_addr,
          info.driver_addr, info.device_addr, effective_avail,
          info.split.avail_index);
    } else {
      LOG_WARN("VDUSE_VQ_GET_INFO failed for vq `: errno=`", vq.index, errno);
    }
  }
}

void VduseVirtioFsServer::handle_control_request() {
  while (true) {
    VduseDevRequestUapi req{};
    ssize_t n = ::read(dev_fd_, &req, sizeof(req));
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      if (errno == EINTR) continue;
      break;
    }
    if (n != static_cast<ssize_t>(sizeof(req))) break;
    control_msgs_.fetch_add(1, std::memory_order_relaxed);

    VduseDevResponseUapi resp{};
    resp.request_id = req.request_id;
    resp.result = kVduseReqResultOk;

    switch (req.type) {
      case kVduseSetStatus: {
        LOG_INFO("VDUSE ctrl SET_STATUS status=`",
                 static_cast<unsigned>(req.s.status));
        if (req.s.status == 0) {
          // P65 (G63-P0-22): Set `quiescing=true` FIRST while keeping
          // `ready=true` during drain_in_flight() so completed async responses
          // still flush to used_ring and decrement `vq->inuse` cleanly before
          // resetting rings and clearing `ready=false`.
          for (auto &vqp : vqs_) {
            vqp->quiescing.store(true, std::memory_order_release);
          }
          drain_in_flight();
          for (auto &vqp : vqs_) {
            std::lock_guard<std::mutex> lk(vqp->info_mu);
            std::lock_guard<std::mutex> ulk(vqp->used_mu);
            vqp->ready.store(false, std::memory_order_release);
            vqp->quiescing.store(false, std::memory_order_release);
            vqp->last_avail_idx = 0;
            vqp->avail_idx_snapshot.store(0, std::memory_order_release);
            vqp->signalled_used = 0;
            vqp->signalled_used_valid = false;
            vqp->inuse.store(0, std::memory_order_release);
            vqp->inuse_cap_blocked.store(false, std::memory_order_release);
            vqp->pending_replay_heads.clear();
            for (auto &f : vqp->recovery_head_flags) {
              f.store(0, std::memory_order_relaxed);
            }
            vqp->shadow.reset();
          }
          recovery_inflight_remaining_.store(0, std::memory_order_release);
          reconnect_state_.reset_all();
          if (dispatcher_) {
            std::unique_lock<std::shared_mutex> init_wl(fuse_init_rwlock_);
            dispatcher_->reset_session_state();
          }
          if (iotlb_dev_id_ != 0) {
            GlobalIotlb::instance().evict_range(iotlb_dev_id_, 0, UINT64_MAX);
          }
        } else if (req.s.status & kVirtioConfigSDriverOk) {
          suspended_.store(false, std::memory_order_release);
          refresh_negotiated_features();
          refresh_all_vq_info();
        }
        break;
      }
      case kVduseGetVqState: {
        uint32_t idx = req.vq_state.index;
        if (idx < vqs_.size()) {
          std::lock_guard<std::mutex> lk(vqs_[idx]->info_mu);
          resp.vq_state.index = idx;
          resp.vq_state.split.avail_index = vqs_[idx]->last_avail_idx;
        } else {
          resp.result = kVduseReqResultFailed;
        }
        break;
      }
      case kVduseUpdateIotlb: {
        // Zero-drain ref-counted eviction via GlobalIotlb: in-flight async
        // coroutines hold IotlbRegionPtr pins and finish without pausing!
        if (iotlb_dev_id_ != 0) {
          size_t n_ev = GlobalIotlb::instance().evict_range(
              iotlb_dev_id_, req.iova.start, req.iova.last);
          iotlb_evictions_.fetch_add(n_ev, std::memory_order_relaxed);
        }
        break;
      }
      case kVduseSetVqGroupAsid:
        break;
      case kVduseDevSuspend: {
        // P54 (P1-25) + P61 (N-P1-21) + P65 (G63-P0-22): Stop new VQ
        // submissions via `quiescing=true` BEFORE draining so in-flight
        // completions still publish to used_ring and decrement `inuse`, then
        // mark VQs unready after drain completes.
        suspend_events_.fetch_add(1, std::memory_order_relaxed);
        suspended_.store(true, std::memory_order_release);
        for (auto &vqp : vqs_) {
          vqp->quiescing.store(true, std::memory_order_release);
        }
        drain_in_flight();
        for (auto &vqp : vqs_) {
          vqp->ready.store(false, std::memory_order_release);
          vqp->quiescing.store(false, std::memory_order_release);
        }
        LOG_INFO("VDUSE ctrl DEV_SUSPEND quiesced (in_flight=`)",
                 in_flight_.load(std::memory_order_acquire));
        break;
      }
      case kVduseSetVqReady: {
        // P61 (N-P1-21) + P65 (G63-P0-22): Quiesce & drain before disabling a
        // VQ so in-flight completions are not dropped and `inuse` never leaks.
        uint32_t idx = req.vq_ready.index;
        bool is_ready = (req.vq_ready.ready != 0);
        if (idx < vqs_.size()) {
          set_vq_ready_events_.fetch_add(1, std::memory_order_relaxed);
          if (!is_ready) {
            vqs_[idx]->quiescing.store(true, std::memory_order_release);
            drain_in_flight();
            vqs_[idx]->ready.store(false, std::memory_order_release);
            vqs_[idx]->quiescing.store(false, std::memory_order_release);
          } else {
            vqs_[idx]->quiescing.store(false, std::memory_order_release);
            vqs_[idx]->ready.store(true, std::memory_order_release);
            refresh_all_vq_info(/*preserve_avail_idx=*/true);
          }
        } else {
          resp.result = kVduseReqResultFailed;
        }
        break;
      }
      case kVduseVdpaDisconnect: {
        // P61 (N-P0-18) + P65 (G63-P0-22): Kernel detached vDPA bus — quiesce,
        // drain, and signal main loop for orderly shutdown without leaking fds.
        LOG_INFO("VDUSE ctrl VDPA_DISCONNECT received for dev=`", dev_name_);
        for (auto &vqp : vqs_) {
          vqp->quiescing.store(true, std::memory_order_release);
        }
        drain_in_flight();
        for (auto &vqp : vqs_) {
          vqp->ready.store(false, std::memory_order_release);
          vqp->quiescing.store(false, std::memory_order_release);
        }
        destroy_requested_.store(true, std::memory_order_release);
        std::function<void()> cb;
        {
          std::lock_guard<std::mutex> dlk(destroy_cb_mu_);
          cb = on_destroy_cb_;
        }
        if (cb) cb();
        break;
      }
      default:
        resp.result = kVduseReqResultFailed;
        break;
    }
    ssize_t wn = ::write(dev_fd_, &resp, sizeof(resp));
    (void)wn;
  }
}

bool VduseVirtioFsServer::notify_inval_inode(uint64_t nodeid, int64_t off,
                                             int64_t len) {
  FuseNotifyInvalInodeOut out{nodeid, off, len};
  return send_notification_payload(kFuseNotifyInvalInode, &out, sizeof(out));
}

bool VduseVirtioFsServer::notify_inval_entry(uint64_t parent,
                                             std::string_view name) {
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

bool VduseVirtioFsServer::notify_delete(uint64_t parent, uint64_t child,
                                        std::string_view name) {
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

bool VduseVirtioFsServer::send_notification_payload(int32_t notify_code,
                                                    const void *payload,
                                                    size_t payload_len,
                                                    bool allow_queue) {
  if (!notify_q_enabled_.load(std::memory_order_acquire) || vqs_.size() <= 1 ||
      dev_fd_ < 0) {
    return false;
  }
  auto enqueue_for_retry = [&]() -> bool {
    if (!allow_queue) return false;
    std::lock_guard<std::mutex> qlk(pending_notify_mu_);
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
  };
  constexpr uint32_t kNotifyQ = 1;
  auto &vq = *vqs_[kNotifyQ];
  uint32_t num = 0;
  uint64_t desc_addr = 0, driver_addr = 0, device_addr = 0;
  {
    std::lock_guard<std::mutex> lk(vq.info_mu);
    if (!vq.ready.load(std::memory_order_acquire) || vq.num == 0) return false;
    num = vq.num;
    desc_addr = vq.desc_addr;
    driver_addr = vq.driver_addr;
    device_addr = vq.device_addr;
  }
  const bool ev_idx = event_idx_enabled_.load(std::memory_order_acquire);
  const size_t extra = ev_idx ? sizeof(uint16_t) : 0;
  auto &giotlb = GlobalIotlb::instance();
  IotlbRegionPtr desc_pin, avail_pin, used_pin;
  auto *descs = reinterpret_cast<VirtqDesc *>(giotlb.resolve_contiguous(
      iotlb_dev_id_, dev_fd_, desc_addr, num * sizeof(VirtqDesc), kVdusePermRo,
      &desc_pin));
  auto *avail_hdr = reinterpret_cast<VirtqAvailHeader *>(
      giotlb.resolve_contiguous(
          iotlb_dev_id_, dev_fd_, driver_addr,
          sizeof(VirtqAvailHeader) + num * sizeof(uint16_t) + extra,
          kVdusePermRo, &avail_pin));
  auto *used_hdr = reinterpret_cast<VirtqUsedHeader *>(
      giotlb.resolve_contiguous(
          iotlb_dev_id_, dev_fd_, device_addr,
          sizeof(VirtqUsedHeader) + num * sizeof(VirtqUsedElem) + extra,
          kVdusePermRw, &used_pin));
  if (!descs || !avail_hdr || !used_hdr) return false;

  auto *avail_ring = reinterpret_cast<uint16_t *>(
      reinterpret_cast<uint8_t *>(avail_hdr) + sizeof(VirtqAvailHeader));
  auto *used_ring = reinterpret_cast<VirtqUsedElem *>(
      reinterpret_cast<uint8_t *>(used_hdr) + sizeof(VirtqUsedHeader));
  const uint16_t *used_event_ptr = ev_idx ? (avail_ring + num) : nullptr;
  uint16_t *avail_event_ptr =
      ev_idx ? reinterpret_cast<uint16_t *>(used_ring + num) : nullptr;

  uint16_t old_used = 0;
  uint16_t new_used = 0;
  {
    std::lock_guard<std::mutex> ulk(vq.used_mu);
    uint16_t cur_avail = __atomic_load_n(&avail_hdr->idx, __ATOMIC_ACQUIRE);
    if (vq.last_avail_idx == cur_avail) {
      // P69 (G63-P1-17): Buffer notification when guest VQ 1 has no posted
      // buffers yet; drained automatically on next VQ 1 kick.
      return enqueue_for_retry();
    }
    uint16_t head = avail_ring[vq.last_avail_idx % num];
    // P29 (P0-8): Validate and fill guest notification buffer BEFORE advancing
    // last_avail_idx so invalid/short descriptors never leak queue slots.
    std::vector<struct iovec> in_iovs, out_iovs;
    std::vector<IotlbRegionPtr> pins;
    if (!resolve_vduse_desc_chain(descs, num, head, &in_iovs, &out_iovs, &pins) ||
        out_iovs.empty()) {
      return false;
    }
    size_t written = write_notify_message_to_iovs(
        out_iovs.data(), static_cast<int>(out_iovs.size()), notify_code, payload,
        payload_len);
    if (written == 0) return false;

    vq.last_avail_idx++;
    vq.avail_idx_snapshot.store(vq.last_avail_idx, std::memory_order_release);
    if (avail_event_ptr) {
      __atomic_store_n(avail_event_ptr, vq.last_avail_idx, __ATOMIC_RELEASE);
    }

    old_used = __atomic_load_n(&used_hdr->idx, __ATOMIC_RELAXED);
    VirtqUsedElem &ue = used_ring[old_used % num];
    ue.id = head;
    ue.len = static_cast<uint32_t>(written);
    new_used = static_cast<uint16_t>(old_used + 1);
    __atomic_store_n(&used_hdr->idx, new_used, __ATOMIC_RELEASE);
    vq.completed_total.fetch_add(1, std::memory_order_relaxed);
  }
  // P41-4: Release vq.used_mu BEFORE calling maybe_inject_irq_for_vq() (which
  // locks non-recursive vq.used_mu), eliminating 100% deterministic self-deadlock!
  maybe_inject_irq_for_vq(vq, kNotifyQ, avail_hdr, used_event_ptr, ev_idx,
                          old_used, new_used);
  notifications_sent_.fetch_add(1, std::memory_order_relaxed);
  return true;
}

void VduseVirtioFsServer::drain_pending_notifications() {
  for (size_t i = 0; i < kMaxPendingNotifies; ++i) {
    PendingNotify pn;
    {
      std::lock_guard<std::mutex> qlk(pending_notify_mu_);
      if (pending_notifies_.empty()) break;
      pn = std::move(pending_notifies_.front());
      pending_notifies_.pop_front();
    }
    if (!send_notification_payload(pn.code, pn.payload.data(),
                                   pn.payload.size(),
                                   /*allow_queue=*/false)) {
      std::lock_guard<std::mutex> qlk(pending_notify_mu_);
      if (pending_notifies_.size() < kMaxPendingNotifies) {
        pending_notifies_.push_front(std::move(pn));
      } else {
        notify_dropped_total_.fetch_add(1, std::memory_order_relaxed);
      }
      break;
    }
  }
}

void VduseVirtioFsServer::maybe_inject_irq_for_vq(
    VqRuntime &vq, uint32_t qidx, const VirtqAvailHeader *avail_hdr,
    const uint16_t *used_event_ptr, bool ev_idx, uint16_t old_used,
    uint16_t new_used) {
  // P34 + P37-18 + P47-10: Unified signalled_used tracking across ALL
  // completion paths with first-IRQ guarantee, 16-bit half-ring wraparound
  // invalidation, and VIRTIO_F_NOTIFY_ON_EMPTY (bit 24) empty-queue firing.
  bool force_first_irq = false;
  uint16_t eff_old = old_used;
  {
    std::lock_guard<std::mutex> ulk(vq.used_mu);
    if (!vq.signalled_used_valid) {
      force_first_irq = true;
    } else if (static_cast<uint16_t>(new_used - vq.signalled_used) <
               static_cast<uint16_t>(0x8000u)) {
      eff_old = vq.signalled_used;
    } else {
      vq.signalled_used_valid = false;
      force_first_irq = true;
    }
  }
  const bool noe = notify_on_empty_enabled_.load(std::memory_order_acquire);
  uint16_t used_event = 0;
  uint16_t aflags = 0;
  bool queue_empty = false;
  if (!force_first_irq) {
    std::atomic_thread_fence(std::memory_order_seq_cst);
    if (ev_idx && used_event_ptr) {
      used_event = __atomic_load_n(used_event_ptr, __ATOMIC_ACQUIRE);
    } else if (avail_hdr) {
      aflags = __atomic_load_n(&avail_hdr->flags, __ATOMIC_ACQUIRE);
    }
    if (noe && avail_hdr) {
      queue_empty =
          (vq.inuse.load(std::memory_order_acquire) == 0) &&
          (__atomic_load_n(&avail_hdr->idx, __ATOMIC_ACQUIRE) ==
           vq.avail_idx_snapshot.load(std::memory_order_acquire));
    }
  }
  bool triggered_by_empty = false;
  const bool need_irq = vring_should_notify(
      force_first_irq, ev_idx && (used_event_ptr != nullptr), used_event,
      aflags, new_used, eff_old, noe, queue_empty, &triggered_by_empty);
  if (!need_irq) {
    irq_suppressed_.fetch_add(1, std::memory_order_relaxed);
    return;
  }
  uint32_t q = qidx;
  if (::ioctl(dev_fd_, kIoctlVduseVqInjectIrq, &q) == 0) {
    {
      std::lock_guard<std::mutex> ulk(vq.used_mu);
      if (!vq.signalled_used_valid ||
          static_cast<uint16_t>(new_used - vq.signalled_used) <
              static_cast<uint16_t>(0x8000u)) {
        vq.signalled_used = new_used;
        vq.signalled_used_valid = true;
      }
    }
    irq_injects_.fetch_add(1, std::memory_order_relaxed);
    if (triggered_by_empty) {
      notify_on_empty_irqs_.fetch_add(1, std::memory_order_relaxed);
    }
  } else {
    LOG_WARN("VDUSE_VQ_INJECT_IRQ failed for vq `: errno=`", qidx, errno);
  }
}

uint64_t VduseVirtioFsServer::effective_min_active_call_id(
    uint32_t qidx) const {
  if (recovery_inflight_remaining_.load(std::memory_order_acquire) > 0) {
    return 1ULL;
  }
  if (qidx >= vqs_.size() || !vqs_[qidx]) return 0ULL;
  return vqs_[qidx]->shadow.min_active_call_id();
}

void VduseVirtioFsServer::persist_min_active_call_id(uint32_t qidx) {
  reconnect_state_.store_min_active_call_id(qidx,
                                            effective_min_active_call_id(qidx));
}

void VduseVirtioFsServer::finish_recovery_head(VqRuntime &vq, uint16_t head) {
  if (head >= VduseReconnectLog::kMaxInflightHeads) return;
  if (vq.recovery_head_flags[head].exchange(0, std::memory_order_acq_rel) !=
      0) {
    uint64_t prev =
        recovery_inflight_remaining_.fetch_sub(1, std::memory_order_acq_rel);
    if (prev == 1) {
      // Last recovered head across all VQs just completed: release the global
      // floor (=1) and persist every VQ's live min_active_call_id!
      for (uint32_t q = 0; q < vqs_.size(); ++q) {
        if (vqs_[q]) {
          reconnect_state_.store_min_active_call_id(
              q, vqs_[q]->shadow.min_active_call_id());
        }
      }
    }
  }
}

void VduseVirtioFsServer::handle_vq_kick(uint32_t qidx) {
  if (qidx >= vqs_.size()) return;
  auto &vq = *vqs_[qidx];
  uint64_t kicks = 0;
  while (::read(vq.kick_fd, &kicks, sizeof(kicks)) > 0) {
  }
  // Notification queue (VQ 1) holds guest-posted writable buffers consumed
  // by notify_inval_*(); when guest posts fresh buffers, drain queued notifies!
  if (qidx == 1 && notify_q_enabled_.load(std::memory_order_acquire)) {
    drain_pending_notifications();
    return;
  }

  uint32_t num = 0;
  uint64_t desc_addr = 0;
  uint64_t driver_addr = 0;
  uint64_t device_addr = 0;
  {
    std::lock_guard<std::mutex> lk(vq.info_mu);
    if (!vq.ready.load(std::memory_order_acquire) || vq.num == 0) return;
    num = vq.num;
    desc_addr = vq.desc_addr;
    driver_addr = vq.driver_addr;
    device_addr = vq.device_addr;
  }

  const bool ev_idx = event_idx_enabled_.load(std::memory_order_acquire);
  const size_t extra = ev_idx ? sizeof(uint16_t) : 0;
  auto &giotlb = GlobalIotlb::instance();

  IotlbRegionPtr desc_pin, avail_pin, used_pin;
  auto *descs = reinterpret_cast<VirtqDesc *>(giotlb.resolve_contiguous(
      iotlb_dev_id_, dev_fd_, desc_addr, num * sizeof(VirtqDesc), kVdusePermRo,
      &desc_pin));
  auto *avail_hdr = reinterpret_cast<VirtqAvailHeader *>(
      giotlb.resolve_contiguous(
          iotlb_dev_id_, dev_fd_, driver_addr,
          sizeof(VirtqAvailHeader) + num * sizeof(uint16_t) + extra,
          kVdusePermRo, &avail_pin));
  auto *used_hdr = reinterpret_cast<VirtqUsedHeader *>(
      giotlb.resolve_contiguous(
          iotlb_dev_id_, dev_fd_, device_addr,
          sizeof(VirtqUsedHeader) + num * sizeof(VirtqUsedElem) + extra,
          kVdusePermRw, &used_pin));
  if (!descs || !avail_hdr || !used_hdr) {
    LOG_WARN("VDUSE vq ` ring IOVA resolve failed: desc=` avail=` used=`", qidx,
             descs != nullptr, avail_hdr != nullptr, used_hdr != nullptr);
    return;
  }

  auto *avail_ring = reinterpret_cast<uint16_t *>(
      reinterpret_cast<uint8_t *>(avail_hdr) + sizeof(VirtqAvailHeader));
  auto *used_ring = reinterpret_cast<VirtqUsedElem *>(
      reinterpret_cast<uint8_t *>(used_hdr) + sizeof(VirtqUsedHeader));
  const uint16_t *used_event_ptr = ev_idx ? (avail_ring + num) : nullptr;
  uint16_t *avail_event_ptr =
      ev_idx ? reinterpret_cast<uint16_t *>(used_ring + num) : nullptr;

  auto maybe_inject_irq = [this, &vq, qidx, avail_hdr, used_event_ptr, ev_idx](
                              uint16_t old_used, uint16_t new_used) {
    maybe_inject_irq_for_vq(vq, qidx, avail_hdr, used_event_ptr, ev_idx,
                            old_used, new_used);
  };

  auto vq_sp = vqs_[qidx];
  auto complete_one = [this, vq_sp, qidx, num, used_hdr, used_ring,
                       maybe_inject_irq](uint16_t head, size_t written) -> bool {
    if (!vq_sp->ready.load(std::memory_order_acquire)) return false;
    uint16_t old_used = 0;
    uint16_t new_used = 0;
    {
      std::lock_guard<std::mutex> ulk(vq_sp->used_mu);
      if (!vq_sp->ready.load(std::memory_order_acquire)) return false;
      old_used = __atomic_load_n(&used_hdr->idx, __ATOMIC_RELAXED);
      VirtqUsedElem &ue = used_ring[old_used % num];
      ue.id = head;
      ue.len = static_cast<uint32_t>(written);
      new_used = static_cast<uint16_t>(old_used + 1);
      reconnect_state_.pre_commit_used(qidx, head, new_used, 1);
      __atomic_store_n(&used_hdr->idx, new_used, __ATOMIC_RELEASE);
      reconnect_state_.clear_inflight(qidx, head);
      reconnect_state_.post_commit_used(qidx);
      vq_sp->completed_total.fetch_add(1, std::memory_order_relaxed);
      uint32_t cur_inuse = vq_sp->inuse.load(std::memory_order_relaxed);
      while (cur_inuse > 0 &&
             !vq_sp->inuse.compare_exchange_weak(cur_inuse, cur_inuse - 1,
                                                 std::memory_order_acq_rel)) {
      }
      if (vq_sp->inuse.load(std::memory_order_acquire) < num) {
        vq_sp->inuse_cap_blocked.store(false, std::memory_order_release);
      }
    }
    finish_recovery_head(*vq_sp, head);
    persist_min_active_call_id(qidx);
    maybe_inject_irq(old_used, new_used);
    return true;
  };

  size_t inline_processed = 0;
  uint16_t inline_old_used = 0;
  uint16_t inline_new_used = 0;

  auto dispatch_head = [&](uint16_t head) {
    std::vector<struct iovec> in_iovs;
    std::vector<struct iovec> out_iovs;
    auto req_pins = std::make_shared<std::vector<IotlbRegionPtr>>();
    req_pins->reserve(6);
    req_pins->push_back(avail_pin);
    req_pins->push_back(used_pin);
    in_iovs.reserve(4);
    out_iovs.reserve(18);
    bool ok = resolve_vduse_desc_chain(descs, num, head, &in_iovs, &out_iovs,
                                       req_pins.get());

    uint32_t peek_opcode = 0;
    if (ok && !in_iovs.empty()) {
      uint8_t hdr8[8] = {};
      size_t got = 0;
      for (const auto &iv : in_iovs) {
        if (got >= sizeof(hdr8)) break;
        size_t take = std::min(iv.iov_len, sizeof(hdr8) - got);
        if (take > 0 && iv.iov_base) {
          std::memcpy(hdr8 + got, iv.iov_base, take);
          got += take;
        }
      }
      if (got >= 8) {
        std::memcpy(&peek_opcode, hdr8 + 4, 4);
      }
    }
    const uint32_t first_req_q =
        notify_q_enabled_.load(std::memory_order_acquire) ? 2u : 1u;
    if (qidx >= first_req_q && vq_num_ > first_req_q) {
      uint32_t req_qs = vq_num_ - first_req_q;
      uint32_t pref_q = select_rw_request_vq(
          req_qs, first_req_q, peek_opcode, qidx - first_req_q);
      if (pref_q == qidx) {
        rw_vq_aligned_ops_.fetch_add(1, std::memory_order_relaxed);
      } else {
        rw_vq_cross_ops_.fetch_add(1, std::memory_order_relaxed);
      }
    }
    const uint32_t slot_id = qidx * num + head;
    bool run_inline = !async_submit_ || !ok || in_iovs.empty() ||
                      peek_opcode == kFuseOpInit ||
                      peek_opcode == kFuseOpDestroy;

    if (run_inline) {
      size_t written = 0;
      PostReplyCallback post_publish_cb;
      if (peek_opcode == kFuseOpInit || peek_opcode == kFuseOpDestroy) {
        // P65 (G63-P0-22): Do NOT hold exclusive `fuse_init_rwlock_` across
        // `drain_in_flight()` (prevents cross-VQ AB-BA deadlock when sibling VQs
        // need to finish draining). Instead pause new submissions via
        // `quiescing`, drain all VQs cleanly, then lock `fuse_init_rwlock_`
        // strictly around session state mutation!
        for (auto &vqp : vqs_) {
          vqp->quiescing.store(true, std::memory_order_release);
        }
        drain_in_flight(static_cast<int32_t>(qidx));
        {
          std::unique_lock<std::shared_mutex> init_wl(fuse_init_rwlock_);
          if (ok && !in_iovs.empty()) {
            written = dispatcher_->process_virtqueue_request(
                in_iovs.data(), static_cast<int>(in_iovs.size()),
                out_iovs.empty() ? nullptr : out_iovs.data(),
                static_cast<int>(out_iovs.size()), slot_id, &post_publish_cb);
            if (peek_opcode == kFuseOpInit && dispatcher_->is_initialized()) {
              reconnect_state_.mark_fuse_initialized(
                  true, dispatcher_->negotiated_flags(),
                  dispatcher_->negotiated_flags2());
            } else if (peek_opcode == kFuseOpDestroy) {
              reconnect_state_.mark_fuse_initialized(false, 0, 0);
              // P65 (G63-P0-22): Signal orderly teardown after the FUSE_DESTROY
              // reply is published instead of spawning a detached thread that
              // leaks `dup(ctrl_fd_)` and hits -EBUSY on VDUSE_DESTROY_DEV.
              post_publish_cb = [this]() {
                destroy_requested_.store(true, std::memory_order_release);
                std::function<void()> cb;
                {
                  std::lock_guard<std::mutex> dlk(destroy_cb_mu_);
                  cb = on_destroy_cb_;
                }
                if (cb) cb();
              };
            }
          }
        }
        if (peek_opcode == kFuseOpInit) {
          for (auto &vqp : vqs_) {
            vqp->quiescing.store(false, std::memory_order_release);
          }
        }
      } else {
        std::shared_lock<std::shared_mutex> init_rl(fuse_init_rwlock_);
        if (ok && !in_iovs.empty()) {
          written = dispatcher_->process_virtqueue_request(
              in_iovs.data(), static_cast<int>(in_iovs.size()),
              out_iovs.empty() ? nullptr : out_iovs.data(),
              static_cast<int>(out_iovs.size()), slot_id, &post_publish_cb);
        }
      }
      bool published = false;
      if (head < num) {
        std::lock_guard<std::mutex> ulk(vq.used_mu);
        uint16_t cur_used = __atomic_load_n(&used_hdr->idx, __ATOMIC_RELAXED);
        if (inline_processed == 0) inline_old_used = cur_used;
        VirtqUsedElem &ue = used_ring[cur_used % num];
        ue.id = head;
        ue.len = static_cast<uint32_t>(written);
        inline_new_used = static_cast<uint16_t>(cur_used + 1);
        reconnect_state_.pre_commit_used(qidx, head, inline_new_used, 1);
        __atomic_store_n(&used_hdr->idx, inline_new_used, __ATOMIC_RELEASE);
        reconnect_state_.clear_inflight(qidx, head);
        reconnect_state_.post_commit_used(qidx);
        vq.completed_total.fetch_add(1, std::memory_order_relaxed);
        uint32_t cur_inuse = vq.inuse.load(std::memory_order_relaxed);
        while (cur_inuse > 0 &&
               !vq.inuse.compare_exchange_weak(cur_inuse, cur_inuse - 1,
                                               std::memory_order_acq_rel)) {
        }
        if (vq.inuse.load(std::memory_order_acquire) < num) {
          vq.inuse_cap_blocked.store(false, std::memory_order_release);
        }
        inline_processed++;
        published = true;
      }
      if (published) {
        finish_recovery_head(vq, head);
        persist_min_active_call_id(qidx);
        if (post_publish_cb) {
          post_publish_cb();
        }
      }
    } else {
      std::shared_lock<std::shared_mutex> init_rl(fuse_init_rwlock_);
      auto life = async_life_;
      auto disp_sp = dispatcher_;
      in_flight_.fetch_add(1, std::memory_order_acq_rel);
      if (life) life->in_flight.fetch_add(1, std::memory_order_acq_rel);
      init_rl.unlock();
      uint64_t now_ms = static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::milliseconds>(
              std::chrono::steady_clock::now().time_since_epoch())
              .count());
      (void)vq.shadow.register_inflight(head, now_ms);
      persist_min_active_call_id(qidx);
      auto in_copy = std::make_shared<std::vector<struct iovec>>(
          std::move(in_iovs));
      auto out_copy = std::make_shared<std::vector<struct iovec>>(
          std::move(out_iovs));
      auto vq_ref = vqs_[qidx];
      async_submit_([this, life, disp_sp, vq_ref, qidx, complete_one, head,
                     slot_id, in_copy, out_copy, req_pins]() {
        PostReplyCallback post_publish_cb;
        size_t written = disp_sp->process_virtqueue_request(
            in_copy->data(), static_cast<int>(in_copy->size()),
            out_copy->empty() ? nullptr : out_copy->data(),
            static_cast<int>(out_copy->size()), slot_id, &post_publish_cb);
        // P50 (P0-A15): Acquire shared post_mu and verify server is still alive
        // before touching `this` or `complete_one` / `complete_fd`.
        std::shared_lock<std::shared_mutex> plk(life->post_mu);
        if (!life->alive.load(std::memory_order_acquire)) {
          vq_ref->shadow.clear_inflight(head);
          req_pins->clear();
          life->dec_inflight(1);
          return;
        }
        if (vq_ref->complete_fd >= 0 && head < ShadowVirtq::kMaxSlots &&
            vq_ref->ready.load(std::memory_order_acquire)) {
          // Lock-free ShadowVirtq batch completion: defer post_publish_cb and
          // keep in_flight_ held until flush_shadow_completions() publishes
          // used_ring (P41-4 + P45-11)!
          if (post_publish_cb) {
            vq_ref->shadow.set_post_publish_cb(head,
                                               std::move(post_publish_cb));
          }
          if (vq_ref->shadow.mark_complete(head,
                                           static_cast<uint32_t>(written))) {
            uint64_t one = 1;
            ssize_t wn = ::write(vq_ref->complete_fd, &one, sizeof(one));
            (void)wn;
          }
          req_pins->clear();
        } else {
          vq_ref->shadow.clear_inflight(head);
          bool published = complete_one(head, written);
          if (published && post_publish_cb) {
            post_publish_cb();
          }
          req_pins->clear();
          in_flight_.fetch_sub(1, std::memory_order_release);
          life->dec_inflight(1);
        }
      });
    }
  };

  if (!accepting_.load(std::memory_order_acquire) ||
      vq.quiescing.load(std::memory_order_acquire)) {
    return;
  }

  // First replay any descriptors that were popped before a daemon crash
  // (marked inflight in mmap log) but never written to used_ring.
  std::vector<uint16_t> replay;
  {
    std::lock_guard<std::mutex> lk(vq.info_mu);
    replay.swap(vq.pending_replay_heads);
  }
  if (!replay.empty()) {
    std::vector<uint16_t> deferred_replay;
    for (uint16_t rh : replay) {
      if (rh < num && vq.inuse.load(std::memory_order_acquire) < num) {
        vq.inuse.fetch_add(1, std::memory_order_acq_rel);
        inflight_replays_.fetch_add(1, std::memory_order_relaxed);
        dispatch_head(rh);
      } else if (rh < num) {
        // P41-4: Retain valid replay heads that hit the inuse cap so they are
        // dispatched as soon as completions free ring slots!
        deferred_replay.push_back(rh);
      } else {
        reconnect_state_.clear_inflight(qidx, rh);
        finish_recovery_head(vq, rh);
      }
    }
    if (!deferred_replay.empty()) {
      std::lock_guard<std::mutex> lk(vq.info_mu);
      vq.pending_replay_heads.insert(vq.pending_replay_heads.begin(),
                                     deferred_replay.begin(),
                                     deferred_replay.end());
    }
  }

  // P37-18: Unified disable_notify -> drain -> enable_notify+seq_cst -> recheck
  // loop prevents lost-kick hangs in BOTH EVENT_IDX and non-EVENT_IDX modes
  // while strictly enforcing `inuse < num` and valid `avail_idx` delta <= num!
  for (;;) {
    if (!ev_idx) {
      __atomic_store_n(&used_hdr->flags, kVirtqUsedFNoNotify, __ATOMIC_RELEASE);
    }

    uint16_t cur_avail = __atomic_load_n(&avail_hdr->idx, __ATOMIC_ACQUIRE);
    uint16_t avail_delta = static_cast<uint16_t>(cur_avail - vq.last_avail_idx);
    if (avail_delta > num) {
      if (!ev_idx) {
        __atomic_store_n(&used_hdr->flags, 0, __ATOMIC_RELEASE);
      }
      break;
    }

    bool hit_inuse_cap = false;
    while (vq.last_avail_idx != cur_avail) {
      if (vq.inuse.load(std::memory_order_acquire) >= num) {
        hit_inuse_cap = true;
        vq.inuse_cap_blocked.store(true, std::memory_order_release);
        break;
      }
      uint16_t head = avail_ring[vq.last_avail_idx % num];
      vq.last_avail_idx++;
      vq.avail_idx_snapshot.store(vq.last_avail_idx, std::memory_order_release);
      reconnect_state_.store_avail_idx(qidx, vq.last_avail_idx);
      if (head >= num) {
        LOG_WARN("vduse vq ` dropping out-of-range descriptor head=` >= num=`",
                 qidx, head, num);
        continue;
      }
      vq.inuse.fetch_add(1, std::memory_order_acq_rel);
      reconnect_state_.mark_inflight(qidx, head);
      dispatch_head(head);

      if (vq.last_avail_idx == cur_avail) {
        uint16_t next_avail =
            __atomic_load_n(&avail_hdr->idx, __ATOMIC_ACQUIRE);
        if (static_cast<uint16_t>(next_avail - vq.last_avail_idx) > num) break;
        cur_avail = next_avail;
      }
    }

    // Re-arm guest notifications with full seq_cst fence BEFORE re-checking
    // avail_hdr->idx so a concurrent guest kick can never be lost!
    if (avail_event_ptr) {
      __atomic_store_n(avail_event_ptr, vq.last_avail_idx, __ATOMIC_RELEASE);
      std::atomic_thread_fence(std::memory_order_seq_cst);
    } else {
      __atomic_store_n(&used_hdr->flags, 0, __ATOMIC_RELEASE);
      std::atomic_thread_fence(std::memory_order_seq_cst);
    }

    if (hit_inuse_cap) break;
    uint16_t recheck_avail = __atomic_load_n(&avail_hdr->idx, __ATOMIC_ACQUIRE);
    uint16_t recheck_delta =
        static_cast<uint16_t>(recheck_avail - vq.last_avail_idx);
    if (recheck_delta == 0 || recheck_delta > num) break;
  }

  if (inline_processed > 0) {
    maybe_inject_irq(inline_old_used, inline_new_used);
  }
}

void VduseVirtioFsServer::arm_vq_avail_event(uint32_t qidx) {
  if (qidx >= vqs_.size()) return;
  if (qidx == 1 && notify_q_enabled_.load(std::memory_order_acquire)) return;
  auto &vq = *vqs_[qidx];
  const bool ev_idx = event_idx_enabled_.load(std::memory_order_acquire);
  uint32_t num = 0;
  uint64_t driver_addr = 0;
  uint64_t device_addr = 0;
  bool has_replay = false;
  {
    std::lock_guard<std::mutex> lk(vq.info_mu);
    if (!vq.ready.load(std::memory_order_acquire) || vq.num == 0) return;
    num = vq.num;
    driver_addr = vq.driver_addr;
    device_addr = vq.device_addr;
    has_replay = !vq.pending_replay_heads.empty();
  }
  const size_t extra = ev_idx ? sizeof(uint16_t) : 0;
  auto &giotlb = GlobalIotlb::instance();
  IotlbRegionPtr avail_pin, used_pin;
  auto *avail_hdr = reinterpret_cast<VirtqAvailHeader *>(
      giotlb.resolve_contiguous(
          iotlb_dev_id_, dev_fd_, driver_addr,
          sizeof(VirtqAvailHeader) + num * sizeof(uint16_t) + extra,
          kVdusePermRo, &avail_pin));
  auto *used_hdr = reinterpret_cast<VirtqUsedHeader *>(
      giotlb.resolve_contiguous(
          iotlb_dev_id_, dev_fd_, device_addr,
          sizeof(VirtqUsedHeader) + num * sizeof(VirtqUsedElem) + extra,
          kVdusePermRw, &used_pin));
  if (!avail_hdr || !used_hdr) return;
  if (ev_idx) {
    auto *avail_event = reinterpret_cast<uint16_t *>(
        reinterpret_cast<uint8_t *>(used_hdr) + sizeof(VirtqUsedHeader) +
        num * sizeof(VirtqUsedElem));
    __atomic_store_n(avail_event, vq.last_avail_idx, __ATOMIC_SEQ_CST);
  } else {
    __atomic_store_n(&used_hdr->flags, 0, __ATOMIC_SEQ_CST);
  }
  uint16_t cur_avail = __atomic_load_n(&avail_hdr->idx, __ATOMIC_ACQUIRE);
  uint16_t delta = static_cast<uint16_t>(cur_avail - vq.last_avail_idx);
  // P45-4: Also resume handle_vq_kick() when deferred pending_replay_heads
  // exist even if avail_hdr->idx delta == 0 (prevents permanent D-state hang).
  if ((has_replay || (delta != 0 && delta <= num)) &&
      vq.inuse.load(std::memory_order_acquire) < num) {
    handle_vq_kick(qidx);
  }
}

void VduseVirtioFsServer::ctrl_event_loop() {
  int epfd = ::epoll_create1(EPOLL_CLOEXEC);
  if (epfd < 0) return;
  struct epoll_event ev {};
  ev.events = EPOLLIN;
  ev.data.fd = stop_fd_;
  (void)::epoll_ctl(epfd, EPOLL_CTL_ADD, stop_fd_, &ev);
  ev.events = EPOLLIN;
  ev.data.fd = dev_fd_;
  (void)::epoll_ctl(epfd, EPOLL_CTL_ADD, dev_fd_, &ev);

  struct epoll_event events[4];
  while (running_.load(std::memory_order_acquire)) {
    int n = ::epoll_wait(epfd, events, 4, 200);
    if (n <= 0) continue;
    for (int i = 0; i < n; ++i) {
      if (events[i].data.fd == stop_fd_) {
        ::close(epfd);
        return;
      }
      if (events[i].data.fd == dev_fd_) {
        handle_control_request();
      }
    }
  }
  ::close(epfd);
}

void VduseVirtioFsServer::flush_shadow_completions(uint32_t qidx) {
  if (qidx >= vqs_.size()) return;
  auto &vq = *vqs_[qidx];
  // P45-4: ALWAYS drain level-triggered `vq.complete_fd` BEFORE any early
  // return (!vq.ready || vq.num == 0 or !avail_hdr || !used_hdr) so epoll_wait
  // never spins at 100% CPU after SET_STATUS(0) or transient IOTLB misses.
  if (vq.complete_fd >= 0) {
    uint64_t drained = 0;
    while (::read(vq.complete_fd, &drained, sizeof(drained)) > 0) {
    }
  }
  vq.shadow.clear_complete_notified();
  uint32_t num = 0;
  uint64_t driver_addr = 0;
  uint64_t device_addr = 0;
  {
    std::lock_guard<std::mutex> lk(vq.info_mu);
    if (!vq.ready.load(std::memory_order_acquire) || vq.num == 0) {
      // If the queue is reset/unready, retire any orphaned shadow completions
      // from in_flight_ so drain_in_flight() never hangs, and discard (do NOT
      // invoke) post-publish callbacks since used_ring was never published.
      std::vector<VirtqUsedElem> dropped;
      size_t n = vq.shadow.drain_completions(&dropped, /*clear_inflight_now=*/true);
      if (n > 0) {
        vq.shadow.discard_post_publish_cbs(dropped);
        for (const auto &elem : dropped) {
          finish_recovery_head(vq, static_cast<uint16_t>(elem.id));
        }
        in_flight_.fetch_sub(n, std::memory_order_release);
        if (async_life_) async_life_->dec_inflight(n);
      }
      return;
    }
    num = vq.num;
    driver_addr = vq.driver_addr;
    device_addr = vq.device_addr;
  }
  const bool ev_idx = event_idx_enabled_.load(std::memory_order_acquire);
  const size_t extra = ev_idx ? sizeof(uint16_t) : 0;
  auto &giotlb = GlobalIotlb::instance();
  IotlbRegionPtr avail_pin, used_pin;
  auto *avail_hdr = reinterpret_cast<VirtqAvailHeader *>(
      giotlb.resolve_contiguous(
          iotlb_dev_id_, dev_fd_, driver_addr,
          sizeof(VirtqAvailHeader) + num * sizeof(uint16_t) + extra,
          kVdusePermRo, &avail_pin));
  auto *used_hdr = reinterpret_cast<VirtqUsedHeader *>(
      giotlb.resolve_contiguous(
          iotlb_dev_id_, dev_fd_, device_addr,
          sizeof(VirtqUsedHeader) + num * sizeof(VirtqUsedElem) + extra,
          kVdusePermRw, &used_pin));
  if (!avail_hdr || !used_hdr) {
    // P50 (P0-A16): Re-arm complete_fd after a brief backoff if shadow
    // completions remain pending so a transient IOTLB miss never starves all
    // 64 slots in the bitmap word for the 200ms epoll timeout!
    if (vq.complete_fd >= 0 && vq.shadow.has_pending_completions() &&
        running_.load(std::memory_order_acquire)) {
      ::usleep(500);
      uint64_t one = 1;
      ssize_t wn = ::write(vq.complete_fd, &one, sizeof(one));
      (void)wn;
    }
    return;
  }

  std::vector<VirtqUsedElem> batch;
  batch.reserve(32);
  if (vq.shadow.drain_completions(&batch, /*clear_inflight_now=*/false) == 0) {
    return;
  }
  std::vector<PostReplyCallback> post_cbs;
  vq.shadow.take_post_publish_cbs(batch, &post_cbs);

  auto *avail_ring = reinterpret_cast<uint16_t *>(
      reinterpret_cast<uint8_t *>(avail_hdr) + sizeof(VirtqAvailHeader));
  auto *used_ring = reinterpret_cast<VirtqUsedElem *>(
      reinterpret_cast<uint8_t *>(used_hdr) + sizeof(VirtqUsedHeader));
  const uint16_t *used_event_ptr = ev_idx ? (avail_ring + num) : nullptr;

  uint16_t old_used = 0;
  uint16_t new_used = 0;
  {
    std::lock_guard<std::mutex> ulk(vq.used_mu);
    old_used = __atomic_load_n(&used_hdr->idx, __ATOMIC_RELAXED);
    uint16_t cur = old_used;
    uint16_t last_head = 0;
    for (const auto &elem : batch) {
      VirtqUsedElem &ue = used_ring[cur % num];
      ue.id = elem.id;
      ue.len = elem.len;
      last_head = static_cast<uint16_t>(elem.id);
      cur++;
    }
    new_used = cur;
    reconnect_state_.pre_commit_used(
        qidx, last_head, new_used,
        static_cast<uint16_t>(std::min<size_t>(batch.size(), 65535u)));
    __atomic_store_n(&used_hdr->idx, new_used, __ATOMIC_RELEASE);
    // P29 (P0-8): Retire active_call_id_ & inflight bits ONLY AFTER
    // `used_hdr->idx` is published to guest memory!
    vq.shadow.retire_inflight_batch(batch);
    for (const auto &elem : batch) {
      reconnect_state_.clear_inflight(qidx, static_cast<uint16_t>(elem.id));
    }
    reconnect_state_.post_commit_used(qidx);
    vq.completed_total.fetch_add(batch.size(), std::memory_order_relaxed);
    uint32_t cur_inuse = vq.inuse.load(std::memory_order_relaxed);
    const uint32_t dec = static_cast<uint32_t>(batch.size());
    while (cur_inuse > 0) {
      uint32_t next_inuse = (cur_inuse > dec) ? (cur_inuse - dec) : 0;
      if (vq.inuse.compare_exchange_weak(cur_inuse, next_inuse,
                                         std::memory_order_acq_rel)) {
        break;
      }
    }
    if (vq.inuse.load(std::memory_order_acquire) < num) {
      vq.inuse_cap_blocked.store(false, std::memory_order_release);
    }
  }
  for (const auto &elem : batch) {
    finish_recovery_head(vq, static_cast<uint16_t>(elem.id));
  }
  persist_min_active_call_id(qidx);
  // P45-11: Run post-publish callbacks (e.g. OpLog mark_reclaimable) strictly
  // AFTER `used_hdr->idx` is published to guest memory!
  for (auto &cb : post_cbs) {
    if (cb) cb();
  }
  // P41-4: Release in_flight_ ONLY AFTER used_hdr->idx is published to guest RAM!
  in_flight_.fetch_sub(batch.size(), std::memory_order_release);
  if (async_life_) async_life_->dec_inflight(batch.size());

  maybe_inject_irq_for_vq(vq, qidx, avail_hdr, used_event_ptr, ev_idx, old_used,
                          new_used);
  // If handle_vq_kick previously paused at `inuse == num`, immediately resume
  // draining any waiting descriptors now that ring slots freed up — but NEVER
  // re-dispatch new kicks during shutdown!
  if (running_.load(std::memory_order_acquire) &&
      accepting_.load(std::memory_order_acquire)) {
    arm_vq_avail_event(qidx);
  }
}

void VduseVirtioFsServer::vq_event_loop(uint32_t qidx) {
  (void)NumaAffinityScheduler::instance().pin_current_thread(qidx, "vduse-vq");
  int epfd = ::epoll_create1(EPOLL_CLOEXEC);
  if (epfd < 0) return;
  struct epoll_event ev {};
  ev.events = EPOLLIN;
  ev.data.fd = stop_fd_;
  (void)::epoll_ctl(epfd, EPOLL_CTL_ADD, stop_fd_, &ev);
  int kfd = vqs_[qidx]->kick_fd;
  ev.events = EPOLLIN;
  ev.data.fd = kfd;
  (void)::epoll_ctl(epfd, EPOLL_CTL_ADD, kfd, &ev);
  int cfd = vqs_[qidx]->complete_fd;
  if (cfd >= 0) {
    ev.events = EPOLLIN;
    ev.data.fd = cfd;
    (void)::epoll_ctl(epfd, EPOLL_CTL_ADD, cfd, &ev);
  }

  struct epoll_event events[8];
  uint64_t last_watchdog_scan_ms = 0;
  auto maybe_scan_watchdog = [&]() {
    uint64_t dt_ms = dead_timeout_ms_.load(std::memory_order_acquire);
    if (dt_ms == 0) return;
    uint64_t now_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    // P21 (P1-4): Time-based periodic dead-timeout scan (every >= 1000 ms, or
    // dt_ms/2 when configured shorter) so busy VQs NEVER starve the watchdog!
    const uint64_t scan_interval_ms = std::min<uint64_t>(1000, std::max<uint64_t>(50, dt_ms / 2));
    if (last_watchdog_scan_ms > 0 && now_ms >= last_watchdog_scan_ms &&
        (now_ms - last_watchdog_scan_ms) < scan_interval_ms) {
      return;
    }
    last_watchdog_scan_ms = now_ms;
    std::vector<uint16_t> stuck;
    size_t cnt = vqs_[qidx]->shadow.scan_dead_timeouts(dt_ms, now_ms, &stuck);
    if (cnt > 0) {
      dead_timeout_warnings_.fetch_add(cnt, std::memory_order_relaxed);
      LOG_WARN(
          "VDUSE vq[`]: detected ` inflight descriptors exceeding dead_timeout `ms",
          qidx, cnt, dt_ms);
    }
  };

  while (running_.load(std::memory_order_acquire)) {
    arm_vq_avail_event(qidx);
    int n = ::epoll_wait(epfd, events, 8, 200);
    if (n <= 0) {
      if (n == 0 && vqs_[qidx]->shadow.has_pending_completions()) {
        flush_shadow_completions(qidx);
      }
      maybe_scan_watchdog();
      continue;
    }
    for (int i = 0; i < n; ++i) {
      if (events[i].data.fd == stop_fd_) {
        flush_shadow_completions(qidx);
        ::close(epfd);
        return;
      }
      if (events[i].data.fd == cfd) {
        flush_shadow_completions(qidx);
      } else if (events[i].data.fd == kfd) {
        handle_vq_kick(qidx);
      }
    }
    maybe_scan_watchdog();
  }
  flush_shadow_completions(qidx);
  ::close(epfd);
}

VduseVirtioFsServer::Stats VduseVirtioFsServer::stats() const {
  Stats s;
  if (dispatcher_) {
    s.requests_total = dispatcher_->requests_total();
    s.bytes_in = dispatcher_->bytes_in();
    s.bytes_out = dispatcher_->bytes_out();
    s.errors = dispatcher_->errors();
    s.scatter_zero_copy_ops = dispatcher_->scatter_zero_copy_ops();
  }
  s.control_msgs = control_msgs_.load(std::memory_order_relaxed);
  s.iotlb_misses = GlobalIotlb::instance().stats().misses;
  s.iotlb_evictions = iotlb_evictions_.load(std::memory_order_relaxed);
  s.umem_regions = umem_regions_.load(std::memory_order_relaxed);
  s.irq_injects = irq_injects_.load(std::memory_order_relaxed);
  s.irq_suppressed = irq_suppressed_.load(std::memory_order_relaxed);
  s.notify_on_empty_irqs =
      notify_on_empty_irqs_.load(std::memory_order_relaxed);
  s.indirect_descs = indirect_descs_.load(std::memory_order_relaxed);
  s.inflight_replays = inflight_replays_.load(std::memory_order_relaxed);
  s.notifications_sent = notifications_sent_.load(std::memory_order_relaxed);
  uint64_t batched = 0;
  for (const auto &vqp : vqs_) {
    if (vqp) batched += vqp->shadow.batched_completions();
  }
  s.batched_irq_completions = batched;
  s.dead_timeout_warnings =
      dead_timeout_warnings_.load(std::memory_order_relaxed);
  s.rw_vq_aligned_ops = rw_vq_aligned_ops_.load(std::memory_order_relaxed);
  s.rw_vq_cross_ops = rw_vq_cross_ops_.load(std::memory_order_relaxed);
  s.suspend_events = suspend_events_.load(std::memory_order_relaxed);
  s.set_vq_ready_events = set_vq_ready_events_.load(std::memory_order_relaxed);
  s.reconnected = reconnected_;
  return s;
}

FuseTransportStats VduseVirtioFsServer::transport_stats() const {
  auto st = stats();
  FuseTransportStats out;
  out.kind = FuseTransportKind::kVduse;
  out.running = running();
  out.reconnected = st.reconnected;
  out.active_queues = vq_num_;
  out.requests_total = st.requests_total;
  out.bytes_in = st.bytes_in;
  out.bytes_out = st.bytes_out;
  out.errors = st.errors;
  out.control_msgs = st.control_msgs;
  out.irq_or_call_signals = st.irq_injects;
  out.irq_suppressed = st.irq_suppressed;
  out.indirect_descs = st.indirect_descs;
  out.scatter_zero_copy_ops = st.scatter_zero_copy_ops;
  return out;
}

std::string VduseVirtioFsServer::format_vring_diagnostics_json() const {
  struct timespec ts {};
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  const uint64_t now_ms = static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
                          static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
  std::string out = "[";
  for (size_t i = 0; i < vqs_.size(); ++i) {
    if (i > 0) out.push_back(',');
    const auto *vq = vqs_[i].get();
    if (!vq) {
      out += "{\"index\":" + std::to_string(i) + ",\"ready\":false}";
      continue;
    }
    uint32_t num = 0;
    uint16_t last_avail = 0;
    {
      std::unique_lock<std::mutex> lk(vq->info_mu, std::try_to_lock);
      if (lk.owns_lock()) {
        num = vq->num;
        last_avail = vq->last_avail_idx;
      }
    }
    uint32_t inflight_cnt = 0;
    uint64_t max_age_ms = 0;
    vq->shadow.active_inflight_stats(now_ms, &inflight_cnt, &max_age_ms);
    out += "{\"index\":" + std::to_string(vq->index) +
           ",\"num\":" + std::to_string(num) +
           ",\"ready\":" +
           std::string(vq->ready.load(std::memory_order_acquire) ? "true"
                                                                 : "false") +
           ",\"last_avail_idx\":" + std::to_string(last_avail) +
           ",\"inflight_count\":" + std::to_string(inflight_cnt) +
           ",\"max_inflight_age_ms\":" + std::to_string(max_age_ms) +
           ",\"batched_completions\":" +
           std::to_string(vq->shadow.batched_completions()) +
           ",\"dead_timeouts\":" + std::to_string(vq->shadow.dead_timeouts()) +
           "}";
  }
  out.push_back(']');
  return out;
}

}  // namespace virtiofs
}  // namespace OssFileSystem

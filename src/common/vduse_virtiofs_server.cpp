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
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <vector>

#include "common/logger.h"

namespace OssFileSystem {
namespace virtiofs {

namespace {

constexpr uint32_t kVduseNameMax = 256;
constexpr uint64_t kVirtioFAccessPlatform = 1ULL << 33;
constexpr uint8_t kVirtioConfigSDriverOk = 0x04;
constexpr uint8_t kVduseAccessRo = 0x1;
constexpr uint8_t kVduseAccessWo = 0x2;
constexpr uint8_t kVduseAccessRw = 0x3;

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

struct VduseIotlbEntryUapi {
  uint64_t offset;
  uint64_t start;
  uint64_t last;
  uint8_t perm;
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

struct VduseDevStatusUapi {
  uint8_t status;
};

struct VduseIovaRangeUapi {
  uint64_t start;
  uint64_t last;
};

enum VduseReqTypeUapi : uint32_t {
  kVduseGetVqState = 0,
  kVduseSetStatus = 1,
  kVduseUpdateIotlb = 2,
  kVduseSetVqGroupAsid = 3,
  kVduseSetVqReady = 4,
  kVduseSuspend = 5,
};

struct VduseDevRequestUapi {
  uint32_t type;
  uint32_t request_id;
  uint32_t reserved[4];
  union {
    VduseVqStateUapi vq_state;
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
constexpr unsigned long kIoctlVduseIotlbGetFd =
    _IOWR(kVduseBase, 0x10, VduseIotlbEntryUapi);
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

int VduseReconnectState::open(const std::string &path, uint32_t vq_num,
                              bool expect_existing, bool *restored_out) {
  close();
  if (restored_out) *restored_out = false;
  if (path.empty() || vq_num == 0 || vq_num > VduseReconnectLog::kMaxVqs) {
    return -EINVAL;
  }
  long ps = ::sysconf(_SC_PAGESIZE);
  map_len_ = (ps >= 4096) ? static_cast<size_t>(ps) : 4096u;
  fd_ = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (fd_ < 0) return -errno;
  if (::ftruncate(fd_, static_cast<off_t>(map_len_)) != 0) {
    int err = -errno;
    close();
    return err;
  }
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
       log_->version == VduseReconnectLog::kVersion && log_->vq_num == vq_num);
  if (expect_existing && valid_existing) {
    __atomic_add_fetch(&log_->generation, 1, __ATOMIC_ACQ_REL);
    if (restored_out) *restored_out = true;
  } else {
    *log_ = VduseReconnectLog{};
    log_->magic = VduseReconnectLog::kMagic;
    log_->version = VduseReconnectLog::kVersion;
    log_->vq_num = vq_num;
    log_->generation = 1;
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

void VduseReconnectState::mark_fuse_initialized(bool v) {
  if (!log_) return;
  __atomic_store_n(&log_->fuse_initialized, v ? 1u : 0u, __ATOMIC_RELEASE);
}

bool VduseReconnectState::fuse_initialized() const {
  if (!log_) return false;
  return __atomic_load_n(&log_->fuse_initialized, __ATOMIC_ACQUIRE) != 0;
}

void VduseReconnectState::reset_all() {
  if (!log_) return;
  for (uint32_t i = 0; i < VduseReconnectLog::kMaxVqs; ++i) {
    __atomic_store_n(&log_->last_avail_idx[i], 0, __ATOMIC_RELEASE);
  }
  __atomic_store_n(&log_->fuse_initialized, 0u, __ATOMIC_RELEASE);
}

uint32_t VduseReconnectState::generation() const {
  if (!log_) return 0;
  return __atomic_load_n(&log_->generation, __ATOMIC_ACQUIRE);
}

VduseVirtioFsServer::~VduseVirtioFsServer() { stop(); }

int VduseVirtioFsServer::run_vdpa_cmd(const std::vector<std::string> &args) {
  pid_t pid = ::fork();
  if (pid < 0) return -errno;
  if (pid == 0) {
    int devnull = ::open("/dev/null", O_RDWR);
    if (devnull >= 0) {
      ::dup2(devnull, STDOUT_FILENO);
      ::dup2(devnull, STDERR_FILENO);
      ::close(devnull);
    }
    std::vector<char *> argv;
    argv.reserve(args.size() + 1);
    for (const auto &a : args) argv.push_back(const_cast<char *>(a.c_str()));
    argv.push_back(nullptr);
    ::execvp(argv[0], argv.data());
    ::_exit(127);
  }
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0) {
    if (errno == EINTR) continue;
    return -errno;
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    return -EIO;
  }
  return 0;
}

int VduseVirtioFsServer::start(const std::string &dev_name,
                               const std::string &fs_tag,
                               uint32_t num_request_queues,
                               FuseOpcodeHandler handler,
                               bool auto_attach_vdpa, std::string *err_out,
                               AsyncSubmitFn async_submit,
                               bool allow_reconnect,
                               const std::string &reconnect_state_path,
                               FuseIovHandler iov_handler) {
  stop();
  if (dev_name.empty() || dev_name.size() >= kVduseNameMax || fs_tag.empty()) {
    if (err_out) *err_out = "invalid VDUSE device name or fs tag";
    return -EINVAL;
  }
  dev_name_ = dev_name;
  fs_tag_ = fs_tag;
  async_submit_ = std::move(async_submit);
  reconnected_ = false;
  event_idx_enabled_.store(false, std::memory_order_release);
  uint32_t req_qs = std::clamp<uint32_t>(num_request_queues, 1, 8);
  vq_num_ = 1 + req_qs;  // VQ 0 = hiprio, VQ 1..N = request queues

  ctrl_fd_ = ::open("/dev/vduse/control", O_RDWR | O_CLOEXEC);
  if (ctrl_fd_ < 0) {
    int err = -errno;
    if (err_out) *err_out = std::string("open /dev/vduse/control: ") + strerror(-err);
    return err;
  }

  uint64_t api_ver = 0;
  if (::ioctl(ctrl_fd_, kIoctlVduseSetApiVer, &api_ver) < 0) {
    int err = -errno;
    if (err_out) *err_out = std::string("VDUSE_SET_API_VERSION: ") + strerror(-err);
    stop();
    return err;
  }

  dispatcher_ = std::make_unique<VirtioFsDispatcher>(fs_tag_, req_qs,
                                                     std::move(handler));
  if (iov_handler) {
    dispatcher_->set_iov_handler(std::move(iov_handler));
  }

  if (!allow_reconnect) {
    char stale_name[kVduseNameMax] = {};
    std::strncpy(stale_name, dev_name_.c_str(), kVduseNameMax - 1);
    (void)::ioctl(ctrl_fd_, kIoctlVduseDestroyDev, stale_name);
  }

  std::vector<uint8_t> cfg_buf(
      sizeof(VduseDevConfigUapi) + sizeof(VirtioFsConfig), 0);
  auto *cfg = reinterpret_cast<VduseDevConfigUapi *>(cfg_buf.data());
  std::strncpy(cfg->name, dev_name_.c_str(), kVduseNameMax - 1);
  cfg->vendor_id = 0;
  cfg->device_id = kVirtioIdFs;
  cfg->features = kVirtioFVersion1 | kVirtioFAccessPlatform |
                  kVirtioRingFIndirectDesc | kVirtioRingFEventIdx;
  cfg->vq_num = vq_num_;
  cfg->vq_align = 4096;
  cfg->ngroups = 0;
  cfg->nas = 0;
  cfg->config_size = sizeof(VirtioFsConfig);
  std::memcpy(cfg->config, &dispatcher_->config(), sizeof(VirtioFsConfig));

  if (::ioctl(ctrl_fd_, kIoctlVduseCreateDev, cfg) < 0) {
    int err = -errno;
    if (err == -EEXIST && allow_reconnect) {
      reconnected_ = true;
      dev_created_ = true;
      vdpa_attached_ = auto_attach_vdpa;
      LOG_INFO("VDUSE device /dev/vduse/` exists; reconnecting to live instance",
               dev_name_);
    } else {
      if (err_out) *err_out = std::string("VDUSE_CREATE_DEV: ") + strerror(-err);
      stop();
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
  (void)reconnect_state_.open(state_path, vq_num_, reconnected_,
                              &state_restored);

  std::string dev_path = "/dev/vduse/" + dev_name_;
  dev_fd_ = ::open(dev_path.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
  if (dev_fd_ < 0) {
    int err = -errno;
    if (err_out) *err_out = std::string("open ") + dev_path + ": " + strerror(-err);
    stop();
    return err;
  }

  stop_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (stop_fd_ < 0) {
    int err = -errno;
    if (err_out) *err_out = "stop eventfd creation failed";
    stop();
    return err;
  }

  vqs_.clear();
  vqs_.reserve(vq_num_);
  for (uint32_t i = 0; i < vq_num_; ++i) {
    auto vq = std::make_unique<VqRuntime>();
    vq->index = i;
    if (!reconnected_) {
      VduseVqConfigUapi vqc{};
      vqc.index = i;
      vqc.max_size = 512;
      if (::ioctl(dev_fd_, kIoctlVduseVqSetup, &vqc) < 0) {
        int err = -errno;
        if (err_out) *err_out = std::string("VDUSE_VQ_SETUP: ") + strerror(-err);
        stop();
        return err;
      }
    } else if (state_restored) {
      vq->last_avail_idx = reconnect_state_.load_avail_idx(i);
    }
    int kfd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (kfd < 0) {
      int err = -errno;
      if (err_out) *err_out = "kick eventfd failed";
      stop();
      return err;
    }
    vq->kick_fd = kfd;
    VduseVqEventfdUapi vqe{i, kfd};
    if (::ioctl(dev_fd_, kIoctlVduseVqSetupKickfd, &vqe) < 0) {
      int err = -errno;
      if (err_out) *err_out = std::string("VDUSE_VQ_SETUP_KICKFD: ") + strerror(-err);
      ::close(kfd);
      stop();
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
      for (uint32_t i = 0; i < vq_num_; ++i) {
        auto &vq = *vqs_[i];
        if (!vq.ready.load(std::memory_order_acquire) || vq.num == 0) continue;
        auto *used_hdr = reinterpret_cast<VirtqUsedHeader *>(
            resolve_iova_contiguous(
                vq.device_addr,
                sizeof(VirtqUsedHeader) + vq.num * sizeof(VirtqUsedElem),
                kVduseAccessRo));
        if (used_hdr) {
          vq.last_avail_idx =
              __atomic_load_n(&used_hdr->idx, __ATOMIC_ACQUIRE);
          reconnect_state_.store_avail_idx(i, vq.last_avail_idx);
        }
      }
    } else {
      for (uint32_t i = 0; i < vq_num_; ++i) {
        auto &vq = *vqs_[i];
        if (!vq.ready.load(std::memory_order_acquire) || vq.num == 0) continue;
        LOG_INFO("VDUSE reconnect vq[`]: restored last_avail_idx=`", i,
                 vq.last_avail_idx);
      }
    }
  }

  // Start control loop + dedicated per-VQ kick threads BEFORE `vdpa dev add`.
  running_.store(true, std::memory_order_release);
  ctrl_thread_ = std::thread([this]() { ctrl_event_loop(); });
  for (uint32_t i = 0; i < vq_num_; ++i) {
    vqs_[i]->kick_thread = std::thread([this, i]() { vq_event_loop(i); });
  }

  if (reconnected_) {
    // Self-kick every ready VQ to immediately drain any descriptors queued
    // while the previous VDUSE daemon was offline.
    uint64_t kick_one = 1;
    for (uint32_t i = 0; i < vq_num_; ++i) {
      if (vqs_[i]->ready.load(std::memory_order_acquire) &&
          vqs_[i]->kick_fd >= 0) {
        ssize_t wn = ::write(vqs_[i]->kick_fd, &kick_one, sizeof(kick_one));
        (void)wn;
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

  LOG_INFO(
      "VDUSE Virtio-FS server started: dev=/dev/vduse/` tag=` vqs=` async=` "
      "reconnected=` gen=`",
      dev_name_, fs_tag_, vq_num_, async_submit_ ? 1 : 0, reconnected_ ? 1 : 0,
      reconnect_state_.generation());
  return 0;
}

void VduseVirtioFsServer::drain_in_flight() {
  for (int i = 0; i < 5000 && in_flight_.load(std::memory_order_acquire) > 0;
       ++i) {
    ::usleep(1000);
  }
}

void VduseVirtioFsServer::stop() {
  if (vdpa_attached_) {
    (void)run_vdpa_cmd({"vdpa", "dev", "del", dev_name_});
    vdpa_attached_ = false;
  }
  if (running_.exchange(false, std::memory_order_acq_rel)) {
    if (stop_fd_ >= 0) {
      uint64_t one = 1;
      ssize_t wn = ::write(stop_fd_, &one, sizeof(one));
      (void)wn;
    }
    if (ctrl_thread_.joinable()) ctrl_thread_.join();
    for (auto &vq : vqs_) {
      if (vq && vq->kick_thread.joinable()) vq->kick_thread.join();
    }
  }
  drain_in_flight();
  clear_iotlb();
  for (auto &vq : vqs_) {
    if (vq && vq->kick_fd >= 0) {
      ::close(vq->kick_fd);
      vq->kick_fd = -1;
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
  if (dev_created_ && ctrl_fd_ >= 0) {
    char dname[kVduseNameMax] = {};
    std::strncpy(dname, dev_name_.c_str(), kVduseNameMax - 1);
    (void)::ioctl(ctrl_fd_, kIoctlVduseDestroyDev, dname);
    dev_created_ = false;
  }
  if (ctrl_fd_ >= 0) {
    ::close(ctrl_fd_);
    ctrl_fd_ = -1;
  }
  reconnect_state_.close();
}

void VduseVirtioFsServer::clear_iotlb() {
  std::unique_lock<std::shared_mutex> lk(iotlb_mu_);
  for (auto &m : iotlb_) {
    if (m.host_va && m.len > 0) {
      ::munmap(m.host_va, m.len);
    }
  }
  iotlb_.clear();
}

bool VduseVirtioFsServer::lookup_iotlb_locked(
    uint64_t addr, uint8_t req_perm, const IotlbMapping **out) const {
  if (iotlb_.empty()) return false;
  // iotlb_ is sorted ascending by `start` with disjoint intervals.
  auto it = std::upper_bound(
      iotlb_.begin(), iotlb_.end(), addr,
      [](uint64_t a, const IotlbMapping &m) { return a < m.start; });
  if (it == iotlb_.begin()) return false;
  --it;
  if (addr >= it->start && addr <= it->last &&
      (it->perm & req_perm) == req_perm) {
    *out = &(*it);
    return true;
  }
  return false;
}

void VduseVirtioFsServer::insert_iotlb_locked(const IotlbMapping &nm) {
  // Remove any stale overlapping interval before inserting in sorted order.
  auto it = std::lower_bound(
      iotlb_.begin(), iotlb_.end(), nm.start,
      [](const IotlbMapping &m, uint64_t s) { return m.last < s; });
  while (it != iotlb_.end() && it->start <= nm.last) {
    if (it->host_va && it->len > 0) ::munmap(it->host_va, it->len);
    it = iotlb_.erase(it);
  }
  iotlb_.insert(it, nm);
}

void VduseVirtioFsServer::evict_iotlb_range(uint64_t start, uint64_t last) {
  drain_in_flight();
  std::unique_lock<std::shared_mutex> lk(iotlb_mu_);
  auto it = std::lower_bound(
      iotlb_.begin(), iotlb_.end(), start,
      [](const IotlbMapping &m, uint64_t s) { return m.last < s; });
  while (it != iotlb_.end() && it->start <= last) {
    if (it->host_va && it->len > 0) ::munmap(it->host_va, it->len);
    it = iotlb_.erase(it);
    iotlb_evictions_.fetch_add(1, std::memory_order_relaxed);
  }
}

bool VduseVirtioFsServer::resolve_iova_slices(
    uint64_t iova, size_t len, uint8_t req_perm,
    std::vector<struct iovec> *out_iovs) {
  uint64_t cur = iova;
  size_t rem = len;
  while (rem > 0) {
    uint8_t *base_va = nullptr;
    uint64_t map_start = 0;
    uint64_t map_last = 0;
    {
      std::shared_lock<std::shared_mutex> slk(iotlb_mu_);
      const IotlbMapping *m = nullptr;
      if (lookup_iotlb_locked(cur, req_perm, &m)) {
        base_va = m->host_va;
        map_start = m->start;
        map_last = m->last;
      }
    }
    if (!base_va) {
      std::unique_lock<std::shared_mutex> ulk(iotlb_mu_);
      const IotlbMapping *m = nullptr;
      if (lookup_iotlb_locked(cur, req_perm, &m)) {
        base_va = m->host_va;
        map_start = m->start;
        map_last = m->last;
      }
      if (!base_va) {
        VduseIotlbEntryUapi ent{};
        ent.start = cur;
        ent.last = cur + rem - 1;
        int mfd = ::ioctl(dev_fd_, kIoctlVduseIotlbGetFd, &ent);
        if (mfd < 0) {
          LOG_WARN("VDUSE_IOTLB_GET_FD failed for [`, `]: errno=`", cur,
                   cur + rem - 1, errno);
          return false;
        }
        iotlb_misses_.fetch_add(1, std::memory_order_relaxed);
        size_t mlen = static_cast<size_t>(ent.last - ent.start + 1);
        int prot = 0;
        if (ent.perm & kVduseAccessRo) prot |= PROT_READ;
        if (ent.perm & kVduseAccessWo) prot |= PROT_WRITE;
        if (prot == 0) prot = PROT_READ;
        void *va = ::mmap(nullptr, mlen, prot, MAP_SHARED, mfd,
                          static_cast<off_t>(ent.offset));
        ::close(mfd);
        if (va == MAP_FAILED) {
          LOG_WARN("VDUSE IOTLB mmap failed len=` off=`: errno=`", mlen,
                   ent.offset, errno);
          return false;
        }
        IotlbMapping nm{ent.start, ent.last, static_cast<uint8_t *>(va), mlen,
                        ent.perm};
        insert_iotlb_locked(nm);
        base_va = nm.host_va;
        map_start = nm.start;
        map_last = nm.last;
      }
    }
    uint64_t avail = map_last - cur + 1;
    size_t take = static_cast<size_t>(std::min<uint64_t>(avail, rem));
    out_iovs->push_back(iovec{base_va + (cur - map_start), take});
    cur += take;
    rem -= take;
  }
  return true;
}

void VduseVirtioFsServer::refresh_negotiated_features() {
  if (dev_fd_ < 0) return;
  uint64_t feats = 0;
  if (::ioctl(dev_fd_, kIoctlVduseDevGetFeatures, &feats) == 0) {
    bool ev = (feats & kVirtioRingFEventIdx) != 0;
    event_idx_enabled_.store(ev, std::memory_order_release);
    LOG_INFO("VDUSE negotiated features=` indirect=` event_idx=`", feats,
             (feats & kVirtioRingFIndirectDesc) ? 1 : 0, ev ? 1 : 0);
  }
}

bool VduseVirtioFsServer::resolve_vduse_desc_chain(
    const VirtqDesc *descs, uint32_t num, uint16_t head,
    std::vector<struct iovec> *in_iovs, std::vector<struct iovec> *out_iovs) {
  uint16_t idx = head;
  uint32_t hops = 0;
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
      if (!resolve_iova_slices(d.addr, d.len, kVduseAccessRo, &tbl_slices)) {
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
        if (sd.len > 0) {
          bool is_write = (sd.flags & kVirtqDescFWrite) != 0;
          if (!resolve_iova_slices(sd.addr, sd.len,
                                   is_write ? kVduseAccessWo : kVduseAccessRo,
                                   is_write ? out_iovs : in_iovs)) {
            return false;
          }
        }
        if ((sd.flags & kVirtqDescFNext) == 0) break;
        sidx = sd.next;
      }
    } else {
      if (d.len > 0) {
        bool is_write = (d.flags & kVirtqDescFWrite) != 0;
        if (!resolve_iova_slices(d.addr, d.len,
                                 is_write ? kVduseAccessWo : kVduseAccessRo,
                                 is_write ? out_iovs : in_iovs)) {
          return false;
        }
      }
    }
    if ((d.flags & kVirtqDescFNext) == 0) break;
    idx = d.next;
  }
  return true;
}

uint8_t *VduseVirtioFsServer::resolve_iova_contiguous(uint64_t iova, size_t len,
                                                      uint8_t req_perm) {
  std::vector<struct iovec> slices;
  if (!resolve_iova_slices(iova, len, req_perm, &slices) || slices.size() != 1) {
    return nullptr;
  }
  return static_cast<uint8_t *>(slices[0].iov_base);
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
        vq.desc_addr = info.desc_addr;
        vq.driver_addr = info.driver_addr;
        vq.device_addr = info.device_addr;
        if (!preserve_avail_idx) {
          vq.last_avail_idx = info.split.avail_index;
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
          for (auto &vqp : vqs_) {
            std::lock_guard<std::mutex> lk(vqp->info_mu);
            vqp->ready.store(false, std::memory_order_release);
            vqp->last_avail_idx = 0;
          }
          reconnect_state_.reset_all();
          drain_in_flight();
          clear_iotlb();
        } else if (req.s.status & kVirtioConfigSDriverOk) {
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
        evict_iotlb_range(req.iova.start, req.iova.last);
        break;
      }
      default:
        break;
    }
    ssize_t wn = ::write(dev_fd_, &resp, sizeof(resp));
    (void)wn;
  }
}

void VduseVirtioFsServer::handle_vq_kick(uint32_t qidx) {
  if (qidx >= vqs_.size()) return;
  auto &vq = *vqs_[qidx];
  uint64_t kicks = 0;
  while (::read(vq.kick_fd, &kicks, sizeof(kicks)) > 0) {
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

  auto *descs = reinterpret_cast<VirtqDesc *>(resolve_iova_contiguous(
      desc_addr, num * sizeof(VirtqDesc), kVduseAccessRo));
  auto *avail_hdr = reinterpret_cast<VirtqAvailHeader *>(resolve_iova_contiguous(
      driver_addr, sizeof(VirtqAvailHeader) + num * sizeof(uint16_t) + extra,
      kVduseAccessRo));
  auto *used_hdr = reinterpret_cast<VirtqUsedHeader *>(resolve_iova_contiguous(
      device_addr, sizeof(VirtqUsedHeader) + num * sizeof(VirtqUsedElem) + extra,
      kVduseAccessRw));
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

  auto maybe_inject_irq = [this, qidx, avail_hdr, used_event_ptr, ev_idx](
                              uint16_t old_used, uint16_t new_used) {
    bool need_irq = true;
    if (ev_idx && used_event_ptr) {
      std::atomic_thread_fence(std::memory_order_seq_cst);
      uint16_t used_event = __atomic_load_n(used_event_ptr, __ATOMIC_ACQUIRE);
      need_irq = vring_need_event(used_event, new_used, old_used);
    } else {
      std::atomic_thread_fence(std::memory_order_seq_cst);
      uint16_t aflags = __atomic_load_n(&avail_hdr->flags, __ATOMIC_ACQUIRE);
      need_irq = (aflags & kVirtqAvailFNoInterrupt) == 0;
    }
    if (!need_irq) {
      irq_suppressed_.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    uint32_t q = qidx;
    if (::ioctl(dev_fd_, kIoctlVduseVqInjectIrq, &q) == 0) {
      irq_injects_.fetch_add(1, std::memory_order_relaxed);
    } else {
      LOG_WARN("VDUSE_VQ_INJECT_IRQ failed for vq `: errno=`", qidx, errno);
    }
  };

  auto complete_one = [&vq, num, used_hdr, used_ring, maybe_inject_irq](
                          uint16_t head, size_t written) {
    uint16_t old_used = 0;
    uint16_t new_used = 0;
    {
      std::lock_guard<std::mutex> ulk(vq.used_mu);
      old_used = __atomic_load_n(&used_hdr->idx, __ATOMIC_RELAXED);
      VirtqUsedElem &ue = used_ring[old_used % num];
      ue.id = head;
      ue.len = static_cast<uint32_t>(written);
      new_used = static_cast<uint16_t>(old_used + 1);
      __atomic_store_n(&used_hdr->idx, new_used, __ATOMIC_RELEASE);
    }
    maybe_inject_irq(old_used, new_used);
  };

  size_t inline_processed = 0;
  uint16_t inline_old_used = 0;
  uint16_t inline_new_used = 0;
  uint16_t cur_avail = __atomic_load_n(&avail_hdr->idx, __ATOMIC_ACQUIRE);
  while (vq.last_avail_idx != cur_avail) {
    uint16_t head = avail_ring[vq.last_avail_idx % num];
    vq.last_avail_idx++;
    reconnect_state_.store_avail_idx(qidx, vq.last_avail_idx);
    if (avail_event_ptr) {
      __atomic_store_n(avail_event_ptr, vq.last_avail_idx, __ATOMIC_RELEASE);
    }

    std::vector<struct iovec> in_iovs;
    std::vector<struct iovec> out_iovs;
    in_iovs.reserve(4);
    out_iovs.reserve(18);
    bool ok = resolve_vduse_desc_chain(descs, num, head, &in_iovs, &out_iovs);

    // Peek opcode: FUSE_INIT (26) and FUSE_DESTROY (38) never touch OssFs and
    // execute inline with sub-microsecond latency.
    uint32_t peek_opcode = 0;
    if (ok && !in_iovs.empty() && in_iovs[0].iov_len >= 8) {
      std::memcpy(&peek_opcode,
                  static_cast<const uint8_t *>(in_iovs[0].iov_base) + 4, 4);
    }
    bool run_inline = !async_submit_ || !ok || in_iovs.empty() ||
                      peek_opcode == kFuseOpInit ||
                      peek_opcode == kFuseOpDestroy;

    if (run_inline) {
      size_t written = 0;
      if (ok && !in_iovs.empty()) {
        written = dispatcher_->process_virtqueue_request(
            in_iovs.data(), static_cast<int>(in_iovs.size()),
            out_iovs.empty() ? nullptr : out_iovs.data(),
            static_cast<int>(out_iovs.size()));
      }
      {
        std::lock_guard<std::mutex> ulk(vq.used_mu);
        uint16_t cur_used = __atomic_load_n(&used_hdr->idx, __ATOMIC_RELAXED);
        if (inline_processed == 0) inline_old_used = cur_used;
        VirtqUsedElem &ue = used_ring[cur_used % num];
        ue.id = head;
        ue.len = static_cast<uint32_t>(written);
        inline_new_used = static_cast<uint16_t>(cur_used + 1);
        __atomic_store_n(&used_hdr->idx, inline_new_used, __ATOMIC_RELEASE);
      }
      inline_processed++;
    } else {
      in_flight_.fetch_add(1, std::memory_order_acq_rel);
      auto in_copy = std::make_shared<std::vector<struct iovec>>(
          std::move(in_iovs));
      auto out_copy = std::make_shared<std::vector<struct iovec>>(
          std::move(out_iovs));
      async_submit_([this, complete_one, head, in_copy, out_copy]() {
        size_t written = dispatcher_->process_virtqueue_request(
            in_copy->data(), static_cast<int>(in_copy->size()),
            out_copy->empty() ? nullptr : out_copy->data(),
            static_cast<int>(out_copy->size()));
        complete_one(head, written);
        in_flight_.fetch_sub(1, std::memory_order_release);
      });
    }

    if (vq.last_avail_idx == cur_avail) {
      cur_avail = __atomic_load_n(&avail_hdr->idx, __ATOMIC_ACQUIRE);
    }
  }

  if (inline_processed > 0) {
    maybe_inject_irq(inline_old_used, inline_new_used);
  }
}

void VduseVirtioFsServer::arm_vq_avail_event(uint32_t qidx) {
  if (!event_idx_enabled_.load(std::memory_order_acquire)) return;
  if (qidx >= vqs_.size()) return;
  auto &vq = *vqs_[qidx];
  uint32_t num = 0;
  uint64_t driver_addr = 0;
  uint64_t device_addr = 0;
  {
    std::lock_guard<std::mutex> lk(vq.info_mu);
    if (!vq.ready.load(std::memory_order_acquire) || vq.num == 0) return;
    num = vq.num;
    driver_addr = vq.driver_addr;
    device_addr = vq.device_addr;
  }
  auto *avail_hdr = reinterpret_cast<VirtqAvailHeader *>(resolve_iova_contiguous(
      driver_addr, sizeof(VirtqAvailHeader) + (num + 1) * sizeof(uint16_t),
      kVduseAccessRo));
  auto *used_hdr = reinterpret_cast<VirtqUsedHeader *>(resolve_iova_contiguous(
      device_addr,
      sizeof(VirtqUsedHeader) + num * sizeof(VirtqUsedElem) + sizeof(uint16_t),
      kVduseAccessRw));
  if (!avail_hdr || !used_hdr) return;
  auto *avail_event = reinterpret_cast<uint16_t *>(
      reinterpret_cast<uint8_t *>(used_hdr) + sizeof(VirtqUsedHeader) +
      num * sizeof(VirtqUsedElem));
  __atomic_store_n(avail_event, vq.last_avail_idx, __ATOMIC_SEQ_CST);
  uint16_t cur_avail = __atomic_load_n(&avail_hdr->idx, __ATOMIC_ACQUIRE);
  if (cur_avail != vq.last_avail_idx) {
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

void VduseVirtioFsServer::vq_event_loop(uint32_t qidx) {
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

  struct epoll_event events[4];
  while (running_.load(std::memory_order_acquire)) {
    arm_vq_avail_event(qidx);
    int n = ::epoll_wait(epfd, events, 4, 200);
    if (n <= 0) continue;
    for (int i = 0; i < n; ++i) {
      if (events[i].data.fd == stop_fd_) {
        ::close(epfd);
        return;
      }
      if (events[i].data.fd == kfd) {
        handle_vq_kick(qidx);
      }
    }
  }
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
  s.iotlb_misses = iotlb_misses_.load(std::memory_order_relaxed);
  s.iotlb_evictions = iotlb_evictions_.load(std::memory_order_relaxed);
  s.irq_injects = irq_injects_.load(std::memory_order_relaxed);
  s.irq_suppressed = irq_suppressed_.load(std::memory_order_relaxed);
  s.indirect_descs = indirect_descs_.load(std::memory_order_relaxed);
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

}  // namespace virtiofs
}  // namespace OssFileSystem

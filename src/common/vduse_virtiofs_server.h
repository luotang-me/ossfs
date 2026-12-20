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
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>
#include <vector>

#include "common/virtiofs_transport.h"

namespace OssFileSystem {
namespace virtiofs {

// Shared mmap-backed VDUSE reconnect log (persists per-VQ last_avail_idx
// atomically across abrupt SIGKILL so a restarted VDUSE daemon reconnects to
// `/dev/vduse/<dev_name>` without dropping live `mount -t virtiofs` mounts).
struct alignas(64) VduseReconnectLog {
  static constexpr uint32_t kMagic = 0x56445553u;  // "VDUS"
  static constexpr uint32_t kVersion = 1;
  static constexpr uint32_t kMaxVqs = 16;

  uint32_t magic = 0;
  uint32_t version = 0;
  uint32_t vq_num = 0;
  uint32_t generation = 0;
  uint32_t fuse_initialized = 0;
  uint32_t reserved = 0;
  uint16_t last_avail_idx[kMaxVqs] = {};
};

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
  void mark_fuse_initialized(bool v);
  bool fuse_initialized() const;
  void reset_all();
  uint32_t generation() const;
  bool is_open() const { return log_ != nullptr; }

 private:
  int fd_ = -1;
  VduseReconnectLog *log_ = nullptr;
  size_t map_len_ = 0;
};

// P11-1 / P12-1 / P13: Real Linux 7.3+ Kernel VDUSE Virtio-FS Device Server.
// Creates a genuine `/dev/vduse/<dev_name>` Virtio-FS (VIRTIO_ID_FS=26) device
// via VDUSE_CREATE_DEV (or reconnects transparently if `/dev/vduse/<dev_name>`
// survived a daemon crash), attaches it to Linux `virtio_vdpa` via `vdpa dev
// add`, translates kernel DMA IOVA descriptors via VDUSE_IOTLB_GET_FD + mmap,
// and serves live `mount -t virtiofs <tag> <mountpoint>` requests across
// multi-VQ worker threads + concurrent Photon coroutine fan-out without
// /dev/fuse.
class VduseVirtioFsServer : public IFuseTransport {
 public:
  using AsyncSubmitFn = std::function<void(std::function<void()>)>;

  struct Stats {
    uint64_t requests_total = 0;
    uint64_t control_msgs = 0;
    uint64_t iotlb_misses = 0;
    uint64_t iotlb_evictions = 0;
    uint64_t irq_injects = 0;
    uint64_t irq_suppressed = 0;
    uint64_t indirect_descs = 0;
    uint64_t scatter_zero_copy_ops = 0;
    uint64_t bytes_in = 0;
    uint64_t bytes_out = 0;
    uint64_t errors = 0;
    bool reconnected = false;
  };

  VduseVirtioFsServer() = default;
  ~VduseVirtioFsServer() override;

  VduseVirtioFsServer(const VduseVirtioFsServer &) = delete;
  VduseVirtioFsServer &operator=(const VduseVirtioFsServer &) = delete;

  // Starts the VDUSE kernel device, control loop, and per-VQ epoll worker
  // threads. When `allow_reconnect` is true and `/dev/vduse/<dev_name>` is
  // already attached to a live virtiofs mount, transparently reconnects and
  // resumes from persisted per-VQ `last_avail_idx`.
  int start(const std::string &dev_name, const std::string &fs_tag,
            uint32_t num_request_queues, FuseOpcodeHandler handler,
            bool auto_attach_vdpa = true, std::string *err_out = nullptr,
            AsyncSubmitFn async_submit = nullptr, bool allow_reconnect = true,
            const std::string &reconnect_state_path = "",
            FuseIovHandler iov_handler = nullptr);

  // Cleanly stops all VQ threads and control loop, detaches vDPA, unmaps IOTLB
  // regions, and destroys `/dev/vduse/<dev_name>`.
  void stop() override;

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

  bool reconnected() const { return reconnected_; }
  const std::string &device_name() const { return dev_name_; }
  const std::string &fs_tag() const { return fs_tag_; }
  Stats stats() const;

 private:
  struct IotlbMapping {
    uint64_t start = 0;
    uint64_t last = 0;
    uint8_t *host_va = nullptr;
    size_t len = 0;
    uint8_t perm = 0;
  };

  struct VqRuntime {
    uint32_t index = 0;
    uint32_t num = 0;
    uint64_t desc_addr = 0;
    uint64_t driver_addr = 0;
    uint64_t device_addr = 0;
    uint16_t last_avail_idx = 0;
    std::atomic<bool> ready{false};
    int kick_fd = -1;
    std::mutex info_mu;
    std::mutex used_mu;
    std::thread kick_thread;
  };

  void ctrl_event_loop();
  void vq_event_loop(uint32_t qidx);
  void handle_control_request();
  void handle_vq_kick(uint32_t qidx);
  void arm_vq_avail_event(uint32_t qidx);
  void refresh_all_vq_info(bool preserve_avail_idx = false);
  void refresh_negotiated_features();
  void drain_in_flight();
  bool resolve_iova_slices(uint64_t iova, size_t len, uint8_t req_perm,
                           std::vector<struct iovec> *out_iovs);
  uint8_t *resolve_iova_contiguous(uint64_t iova, size_t len, uint8_t req_perm);
  bool resolve_vduse_desc_chain(const VirtqDesc *descs, uint32_t num,
                                uint16_t head,
                                std::vector<struct iovec> *in_iovs,
                                std::vector<struct iovec> *out_iovs);
  bool lookup_iotlb_locked(uint64_t addr, uint8_t req_perm,
                           const IotlbMapping **out) const;
  void insert_iotlb_locked(const IotlbMapping &nm);
  void evict_iotlb_range(uint64_t start, uint64_t last);
  void clear_iotlb();
  static int run_vdpa_cmd(const std::vector<std::string> &args);

  std::string dev_name_;
  std::string fs_tag_;
  uint32_t vq_num_ = 2;
  bool vdpa_attached_ = false;
  bool dev_created_ = false;
  bool reconnected_ = false;
  VduseReconnectState reconnect_state_;

  int ctrl_fd_ = -1;
  int dev_fd_ = -1;
  int stop_fd_ = -1;

  std::unique_ptr<VirtioFsDispatcher> dispatcher_;
  AsyncSubmitFn async_submit_;
  std::vector<std::unique_ptr<VqRuntime>> vqs_;

  mutable std::shared_mutex iotlb_mu_;
  std::vector<IotlbMapping> iotlb_;  // Sorted by `start` for O(log N) lookup.

  std::atomic<bool> running_{false};
  std::atomic<bool> event_idx_enabled_{false};
  std::atomic<uint64_t> in_flight_{0};
  std::thread ctrl_thread_;

  std::atomic<uint64_t> control_msgs_{0};
  std::atomic<uint64_t> iotlb_misses_{0};
  std::atomic<uint64_t> iotlb_evictions_{0};
  std::atomic<uint64_t> irq_injects_{0};
  std::atomic<uint64_t> irq_suppressed_{0};
  std::atomic<uint64_t> indirect_descs_{0};
};

}  // namespace virtiofs
}  // namespace OssFileSystem

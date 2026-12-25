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

#include <sys/types.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "common/virtiofs_transport.h"

namespace OssFileSystem {
namespace virtiofs {

// Production-grade QEMU / Cloud-Hypervisor / Kata `vhost-user-fs` server:
//   - Listens on an AF_UNIX SOCK_STREAM socket (auto-accepting reconnects)
//   - Drives full vhost-user control protocol (SET_MEM_TABLE, ADD/REM_MEM_REG,
//     SET_VRING_ENABLE/ERR, GET_VRING_BASE, RESET_DEVICE, SET/GET_STATUS,
//     GET_CONFIG) via epoll
//   - Runs dedicated per-vring epoll kick worker threads with dynamic kick_fd
//     re-arming, Indirect Descriptor resolution, EVENT_IDX coalescing, and
//     concurrent Photon coroutine fan-out via OssFsVirtioBridge.
class VhostUserFsServer : public IFuseTransport {
 public:
  using AsyncSubmitFn = VhostUserFsTransport::AsyncSubmitFn;

  struct Stats {
    uint64_t requests_total = 0;
    uint64_t control_msgs = 0;
    uint64_t client_sessions = 0;
    uint64_t call_signals = 0;
    uint64_t call_suppressed = 0;
    uint64_t indirect_descs = 0;
    uint64_t scatter_zero_copy_ops = 0;
    uint64_t notifications_sent = 0;
    uint64_t qos_backpressure_events = 0;
    uint64_t qos_unmount_rejects = 0;
    uint64_t rearm_kick_calls = 0;
    uint64_t backpressure_wake_signals = 0;
    uint64_t qos_cross_mount_wakes = 0;
    uint64_t disconnect_resets = 0;
    uint64_t bytes_in = 0;
    uint64_t bytes_out = 0;
    uint64_t errors = 0;
    uint32_t active_queues = 0;
    bool client_connected = false;
  };

  VhostUserFsServer() = default;
  ~VhostUserFsServer() override;

  VhostUserFsServer(const VhostUserFsServer &) = delete;
  VhostUserFsServer &operator=(const VhostUserFsServer &) = delete;

  int start(const std::string &socket_path, const std::string &fs_tag,
            uint32_t num_request_queues, FuseOpcodeHandler handler,
            std::string *err_out = nullptr,
            AsyncSubmitFn async_submit = nullptr,
            FuseIovHandler iov_handler = nullptr,
            bool enable_notification_queue = false);

  void set_access_policy(bool allow_other, bool allow_root,
                         uint32_t mount_uid) {
    allow_other_ = allow_other;
    allow_root_ = allow_root;
    mount_uid_ = mount_uid;
    if (transport_) {
      transport_->dispatcher().set_access_policy(allow_other, allow_root,
                                                 mount_uid);
    }
  }

  void set_default_permissions(bool enable) {
    default_permissions_ = enable;
    if (transport_) {
      transport_->dispatcher().set_default_permissions(enable);
    }
  }

  void set_writeback_cache(bool enable) {
    writeback_cache_ = enable;
    if (transport_) {
      transport_->dispatcher().set_writeback_cache(enable);
    }
  }

  void set_posix_acl_enabled(bool enable) {
    posix_acl_enabled_ = enable;
    if (transport_) {
      transport_->dispatcher().set_posix_acl_enabled(enable);
    }
  }

  void set_handle_killpriv(bool enable) {
    handle_killpriv_ = enable;
    if (transport_) {
      transport_->dispatcher().set_handle_killpriv(enable);
    }
  }

  void set_on_init_negotiated(std::function<void(uint32_t, uint32_t)> cb) {
    on_init_negotiated_ = std::move(cb);
    if (transport_) {
      transport_->dispatcher().set_on_init_negotiated(on_init_negotiated_);
    }
  }

  void set_snapshot_mount_options_mutex(std::mutex *mu) {
    snapshot_mount_options_mu_ = mu;
    if (transport_) {
      transport_->set_snapshot_mount_options_mutex(mu);
    }
  }

  void set_fuse_init_params(const VirtioFsDispatcher::FuseInitParams &params) {
    fuse_init_params_ = params;
    if (transport_) {
      transport_->dispatcher().set_fuse_init_params(params);
    }
  }

  void set_advertise_notify_on_empty(bool enable) {
    advertise_notify_on_empty_ = enable;
    if (transport_) {
      transport_->set_advertise_notify_on_empty(enable);
    }
  }

  bool drain_all_vrings(uint64_t timeout_ms = 5000) const {
    return transport_ ? transport_->drain_all_vrings(timeout_ms) : true;
  }

  void stop() override;

  bool notify_inval_inode(uint64_t nodeid, int64_t off, int64_t len) override;
  bool notify_inval_entry(uint64_t parent, std::string_view name) override;
  bool notify_delete(uint64_t parent, uint64_t child,
                     std::string_view name) override;
  bool notification_queue_enabled() const override;

  // P17 (P0-6): Register application-level OFDS v2 migration SAVE/LOAD state
  // callbacks (open handles, node table metadata, unlink intents).
  void set_device_state_callbacks(
      VhostUserFsTransport::DeviceStateSaveFn save_cb,
      VhostUserFsTransport::DeviceStateLoadFn load_cb);
  bool consume_resend_notify_pending();
  void set_mount_inflight_limit(uint64_t lim);
  void begin_unmount_drain();
  static void set_global_inflight_limit(uint64_t lim) {
    VhostInflightQos::set_global_limit(lim);
  }

  FuseTransportKind transport_kind() const override {
    return FuseTransportKind::kVhostUser;
  }
  std::string transport_endpoint() const override { return socket_path_; }
  bool running() const override {
    return running_.load(std::memory_order_acquire);
  }
  FuseTransportStats transport_stats() const override;
  std::string format_vring_diagnostics_json() const override;

  const std::string &socket_path() const { return socket_path_; }
  const std::string &fs_tag() const { return fs_tag_; }
  bool client_connected() const {
    return client_connected_.load(std::memory_order_acquire);
  }
  static constexpr size_t kMaxVhostUserClients = 1;
  uint64_t rejected_extra_clients() const {
    return rejected_extra_clients_.load(std::memory_order_relaxed);
  }
  Stats stats() const;

 private:
  struct VqWorker {
    uint32_t index = 0;
    int rearm_fd = -1;
    std::thread th;
  };

  void ctrl_event_loop();
  void vq_event_loop(uint32_t qidx);
  void notify_vring_rearm(uint32_t qidx);

  std::string socket_path_;
  std::string fs_tag_;
  uint32_t vq_num_ = 3;

  int listen_fd_ = -1;
  int stop_fd_ = -1;
  // P45-12b: Companion `.lock` flock + bound socket (dev, ino) ownership
  // guards preventing live vhost-user socket clobbering across restarts.
  int bind_lock_fd_ = -1;
  dev_t sock_dev_ = 0;
  ino_t sock_ino_ = 0;

  std::unique_ptr<VhostUserFsTransport> transport_;
  bool allow_other_ = true;
  bool allow_root_ = false;
  bool default_permissions_ = false;
  bool writeback_cache_ = false;
  bool posix_acl_enabled_ = false;
  bool handle_killpriv_ = false;
  bool advertise_notify_on_empty_ = false;
  std::function<void(uint32_t, uint32_t)> on_init_negotiated_;
  std::mutex *snapshot_mount_options_mu_ = nullptr;
  VirtioFsDispatcher::FuseInitParams fuse_init_params_;
  uint32_t mount_uid_ = 0;
  AsyncSubmitFn async_submit_;
  VhostUserFsTransport::DeviceStateSaveFn save_state_cb_;
  VhostUserFsTransport::DeviceStateLoadFn load_state_cb_;
  std::vector<std::unique_ptr<VqWorker>> workers_;

  std::atomic<bool> running_{false};
  std::atomic<bool> client_connected_{false};
  std::atomic<uint64_t> client_sessions_{0};
  std::atomic<uint64_t> rejected_extra_clients_{0};
  std::atomic<uint64_t> rearm_kick_calls_{0};
  std::thread ctrl_thread_;
  std::thread vnotify_drain_thread_;
};

}  // namespace virtiofs
}  // namespace OssFileSystem

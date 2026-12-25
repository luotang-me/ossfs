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

#include "common/vhost_user_fs_server.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>

#include "common/logger.h"
#include "common/numa_affinity.h"
#include "common/utils.h"

namespace OssFileSystem {
namespace virtiofs {

VhostUserFsServer::~VhostUserFsServer() { stop(); }

int VhostUserFsServer::start(const std::string &socket_path,
                             const std::string &fs_tag,
                             uint32_t num_request_queues,
                             FuseOpcodeHandler handler, std::string *err_out,
                             AsyncSubmitFn async_submit,
                             FuseIovHandler iov_handler,
                             bool enable_notification_queue) {
  stop();
  if (socket_path.empty() || socket_path[0] != '/' || fs_tag.empty()) {
    if (err_out) *err_out = "invalid absolute vhost-user socket path or fs tag";
    return -EINVAL;
  }
  struct sockaddr_un addr {};
  if (socket_path.size() >= sizeof(addr.sun_path)) {
    if (err_out) *err_out = "vhost-user socket path exceeds sun_path limit";
    return -ENAMETOOLONG;
  }

  socket_path_ = socket_path;
  fs_tag_ = fs_tag;
  async_submit_ = std::move(async_submit);
  uint32_t req_qs = std::clamp<uint32_t>(num_request_queues, 1, 16);
  vq_num_ = (enable_notification_queue ? 2u : 1u) + req_qs;

  // P45-12b (matching uds_server.cpp): Acquire companion `.lock` flock
  // (LOCK_EX | LOCK_NB) for the server's entire lifetime and NEVER unlink
  // `.lock` so concurrent restarts always synchronize on one inode.
  const std::string lock_path = socket_path_ + ".lock";
  bind_lock_fd_ = open_or_create_with_flock_verified(lock_path, 0600,
                                                     /*timeout_ms=*/0);
  if (bind_lock_fd_ < 0) {
    int err = -errno;
    if (err == 0) err = -EAGAIN;
    if (err_out) {
      *err_out = "acquire vhost-user bind lock(" + lock_path +
                 "): " + strerror(-err);
    }
    stop();
    return err;
  }

  listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (listen_fd_ < 0) {
    int err = -errno;
    if (err_out) *err_out = std::string("socket(AF_UNIX): ") + strerror(-err);
    stop();
    return err;
  }

  addr.sun_family = AF_UNIX;
  std::strncpy(addr.sun_path, socket_path_.c_str(), sizeof(addr.sun_path) - 1);
  if (::bind(listen_fd_, reinterpret_cast<struct sockaddr *>(&addr),
             sizeof(addr)) < 0) {
    int err = -errno;
    if (err == -EADDRINUSE) {
      struct stat stale_st {};
      if (::lstat(socket_path_.c_str(), &stale_st) == 0 &&
          S_ISSOCK(stale_st.st_mode) && !probe_uds_socket_alive(socket_path_)) {
        LOG_WARN("Removing stale dead vhost-user socket: `", socket_path_);
        (void)unlink_uds_if_same_inode(socket_path_, stale_st.st_dev,
                                       stale_st.st_ino);
        if (::bind(listen_fd_, reinterpret_cast<struct sockaddr *>(&addr),
                   sizeof(addr)) < 0) {
          err = -errno;
        } else {
          err = 0;
        }
      } else {
        LOG_ERROR("Refusing to clobber active/non-socket vhost-user path `",
                  socket_path_);
        err = -EADDRINUSE;
      }
    }
    if (err != 0) {
      if (err_out) {
        *err_out = "bind(" + socket_path_ + "): " + strerror(-err);
      }
      stop();
      return err;
    }
  }
  (void)::chmod(socket_path_.c_str(), 0600);
  struct stat bound_st {};
  if (::lstat(socket_path_.c_str(), &bound_st) == 0 &&
      S_ISSOCK(bound_st.st_mode)) {
    sock_dev_ = bound_st.st_dev;
    sock_ino_ = bound_st.st_ino;
  }

  if (::listen(listen_fd_, 8) < 0) {
    int err = -errno;
    if (err_out) *err_out = std::string("listen: ") + strerror(-err);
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

  transport_ = std::make_unique<VhostUserFsTransport>(
      fs_tag_, req_qs, std::move(handler), enable_notification_queue);
  transport_->dispatcher().set_access_policy(allow_other_, allow_root_,
                                             mount_uid_);
  transport_->dispatcher().set_default_permissions(default_permissions_);
  transport_->dispatcher().set_writeback_cache(writeback_cache_);
  transport_->dispatcher().set_posix_acl_enabled(posix_acl_enabled_);
  transport_->dispatcher().set_handle_killpriv(handle_killpriv_);
  if (on_init_negotiated_) {
    transport_->dispatcher().set_on_init_negotiated(on_init_negotiated_);
  }
  if (snapshot_mount_options_mu_) {
    transport_->set_snapshot_mount_options_mutex(snapshot_mount_options_mu_);
  }
  transport_->dispatcher().set_fuse_init_params(fuse_init_params_);
  transport_->dispatcher().set_require_init_before_ops(true);
  transport_->set_advertise_notify_on_empty(advertise_notify_on_empty_);
  if (iov_handler) {
    transport_->dispatcher().set_iov_handler(std::move(iov_handler));
  }
  if (save_state_cb_ || load_state_cb_) {
    transport_->set_device_state_callbacks(save_state_cb_, load_state_cb_);
  }

  workers_.clear();
  workers_.reserve(vq_num_);
  for (uint32_t i = 0; i < vq_num_; ++i) {
    auto w = std::make_unique<VqWorker>();
    w->index = i;
    w->rearm_fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (w->rearm_fd < 0) {
      int err = -errno;
      if (err_out) *err_out = "vring rearm eventfd creation failed";
      stop();
      return err;
    }
    workers_.push_back(std::move(w));
  }

  transport_->set_vring_update_callback(
      [this](uint32_t qidx) { notify_vring_rearm(qidx); });
  transport_->set_vring_wake_callback(
      [this](uint32_t qidx) { notify_vring_rearm(qidx); });

  running_.store(true, std::memory_order_release);
  ctrl_thread_ = std::thread([this]() { ctrl_event_loop(); });
  if (enable_notification_queue) {
    // P76 (G71-P1-15): Dedicated vnotify drain/ownership thread woken on VQ 1
    // kicks/rearms and drained cleanly on disconnect and stop().
    vnotify_drain_thread_ = std::thread([this]() {
#ifdef __linux__
      (void)::pthread_setname_np(::pthread_self(), "ossfs-vnotify");
#endif
      uint64_t seen_epoch = 0;
      while (running_.load(std::memory_order_acquire)) {
        if (!transport_ ||
            !transport_->wait_for_vnotify_flush_event(&seen_epoch, running_)) {
          break;
        }
        (void)transport_->flush_pending_notifications();
      }
    });
  }
  for (uint32_t i = 0; i < vq_num_; ++i) {
    workers_[i]->th = std::thread([this, i]() { vq_event_loop(i); });
  }

  LOG_INFO(
      "vhost-user-fs server started: socket=` tag=` vqs=` async=`",
      socket_path_, fs_tag_, vq_num_, async_submit_ ? 1 : 0);
  return 0;
}

void VhostUserFsServer::stop() {
  LOG_DEBUG("VhostUserFsServer::stop begin socket=` running=`", socket_path_,
            running_.load(std::memory_order_acquire) ? 1 : 0);
  if (running_.exchange(false, std::memory_order_acq_rel)) {
    if (transport_) {
      transport_->close_and_drain_vnotify_queue(2000);
    }
    // P30 (P1) + P54 (P2-29): Periodic 5-second shutdown diagnostic watchdog
    // emitting per-vring diagnostics JSON if stop() stalls.
    std::atomic<bool> shutdown_done{false};
    std::thread wd([this, &shutdown_done]() {
      uint64_t elapsed_sec = 0;
      while (!shutdown_done.load(std::memory_order_acquire)) {
        for (int i = 0; i < 50 && !shutdown_done.load(std::memory_order_acquire);
             ++i) {
          ::usleep(100000);  // 100ms slices = 5s interval
        }
        if (shutdown_done.load(std::memory_order_acquire)) break;
        elapsed_sec += 5;
        uint64_t inflight =
            transport_ ? transport_->in_flight_count() : 0ULL;
        LOG_ERROR(
            "vhost-user-fs shutdown watchdog (`s) on `: in_flight=` "
            "workers=` client_connected=` vrings=`",
            elapsed_sec, socket_path_, inflight, workers_.size(),
            client_connected_.load(std::memory_order_acquire),
            format_vring_diagnostics_json());
      }
    });
    if (stop_fd_ >= 0) {
      uint64_t one = 1;
      ssize_t wn = ::write(stop_fd_, &one, sizeof(one));
      (void)wn;
    }
    if (ctrl_thread_.joinable()) {
      if (ctrl_thread_.get_id() != std::this_thread::get_id()) {
        ctrl_thread_.join();
      } else {
        ctrl_thread_.detach();
      }
    }
    if (vnotify_drain_thread_.joinable()) {
      if (vnotify_drain_thread_.get_id() != std::this_thread::get_id()) {
        vnotify_drain_thread_.join();
      } else {
        vnotify_drain_thread_.detach();
      }
    }
    for (auto &w : workers_) {
      if (w && w->th.joinable()) {
        if (w->th.get_id() != std::this_thread::get_id()) {
          w->th.join();
        } else {
          w->th.detach();
        }
      }
    }
    shutdown_done.store(true, std::memory_order_release);
    if (wd.joinable()) wd.join();
  }
  client_connected_.store(false, std::memory_order_release);
  if (transport_) {
    transport_->close_and_drain_vnotify_queue(2000);
    (void)transport_->wait_for_vnotify_drain(2000);
    transport_->set_vring_update_callback(nullptr);
    transport_->set_vring_wake_callback(nullptr);
    transport_->cleanup();
  }
  for (auto &w : workers_) {
    if (w && w->rearm_fd >= 0) {
      ::close(w->rearm_fd);
      w->rearm_fd = -1;
    }
  }
  workers_.clear();
  if (stop_fd_ >= 0) {
    ::close(stop_fd_);
    stop_fd_ = -1;
  }
  if (listen_fd_ >= 0) {
    ::close(listen_fd_);
    listen_fd_ = -1;
  }
  if (!socket_path_.empty() && sock_ino_ != 0) {
    (void)unlink_uds_if_same_inode(socket_path_, sock_dev_, sock_ino_);
  }
  sock_dev_ = 0;
  sock_ino_ = 0;
  // Release `.lock` flock AFTER unlinking our own socket, and NEVER unlink
  // `.lock` so concurrent restarts synchronize on the same inode.
  if (bind_lock_fd_ >= 0) {
    ::close(bind_lock_fd_);
    bind_lock_fd_ = -1;
  }
  LOG_DEBUG("VhostUserFsServer::stop complete socket=`", socket_path_);
}

void VhostUserFsServer::notify_vring_rearm(uint32_t qidx) {
  if (qidx >= workers_.size()) return;
  int rfd = workers_[qidx]->rearm_fd;
  if (rfd >= 0) {
    uint64_t one = 1;
    ssize_t wn = ::write(rfd, &one, sizeof(one));
    (void)wn;
  }
}

void VhostUserFsServer::ctrl_event_loop() {
  int epfd = ::epoll_create1(EPOLL_CLOEXEC);
  if (epfd < 0) return;

  struct epoll_event ev {};
  ev.events = EPOLLIN;
  ev.data.fd = stop_fd_;
  (void)::epoll_ctl(epfd, EPOLL_CTL_ADD, stop_fd_, &ev);

  ev.events = EPOLLIN;
  ev.data.fd = listen_fd_;
  (void)::epoll_ctl(epfd, EPOLL_CTL_ADD, listen_fd_, &ev);

  int client_fd = -1;
  auto close_client = [&]() {
    // P54 (P1-26) + P76 (G71-P1-15): Two-phase PreDisconnect — flip
    // client_connected=false, close & drain vnotify queue, and wake vring
    // workers BEFORE tearing down persistent state so notification emitters
    // and vring loops exit cleanly without ctrl_thread deadlock.
    LOG_DEBUG("vhost-user-fs close_client begin socket=`", socket_path_);
    client_connected_.store(false, std::memory_order_release);
    if (client_fd >= 0) {
      (void)::epoll_ctl(epfd, EPOLL_CTL_DEL, client_fd, nullptr);
      ::close(client_fd);
      client_fd = -1;
    }
    if (transport_) {
      transport_->close_and_drain_vnotify_queue(2000);
      (void)transport_->wait_for_vnotify_drain(2000);
    }
    for (uint32_t i = 0; i < workers_.size(); ++i) {
      notify_vring_rearm(i);
    }
    if (transport_) {
      transport_->reset_persistent_state_after_disconnect();
    }
    for (uint32_t i = 0; i < workers_.size(); ++i) {
      notify_vring_rearm(i);
    }
    LOG_DEBUG("vhost-user-fs close_client complete socket=`", socket_path_);
  };

  struct epoll_event events[8];
  while (running_.load(std::memory_order_acquire)) {
    int n = ::epoll_wait(epfd, events, 8, 200);
    if (n <= 0) continue;
    for (int i = 0; i < n; ++i) {
      int fd = events[i].data.fd;
      if (fd == stop_fd_) {
        close_client();
        ::close(epfd);
        return;
      }
      if (fd == listen_fd_) {
        int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
        if (cfd < 0) continue;
        if (client_fd >= 0) {
          // P61 (N-P1-23): Enforce kMaxVhostUserClients=1 — reject secondary
          // VMM client connections instead of kicking a live active VMM!
          rejected_extra_clients_.fetch_add(1, std::memory_order_relaxed);
          LOG_WARN("vhost-user-fs rejecting extra client while session active on `",
                   socket_path_);
          ::close(cfd);
          continue;
        }
        client_fd = cfd;
        if (transport_) {
          transport_->open_vnotify_queue();
        }
        client_connected_.store(true, std::memory_order_release);
        client_sessions_.fetch_add(1, std::memory_order_relaxed);
        struct epoll_event cev {};
        cev.events = EPOLLIN | EPOLLRDHUP;
        cev.data.fd = client_fd;
        (void)::epoll_ctl(epfd, EPOLL_CTL_ADD, client_fd, &cev);
        LOG_INFO("vhost-user-fs VMM connected on ` (session #`)",
                 socket_path_,
                 client_sessions_.load(std::memory_order_relaxed));
        continue;
      }
      if (fd == client_fd) {
        if ((events[i].events & (EPOLLERR | EPOLLHUP)) != 0 &&
            (events[i].events & EPOLLIN) == 0) {
          LOG_INFO("vhost-user-fs VMM disconnected on `", socket_path_);
          close_client();
          continue;
        }
        if (!transport_->handle_control_message(client_fd)) {
          LOG_INFO("vhost-user-fs VMM control channel closed on `",
                   socket_path_);
          close_client();
        } else if (workers_.size() > 1 && transport_->is_vring_ready(1) &&
                   transport_->consume_resend_notify_pending()) {
          // P61 (N-P1-23) + P69 (G63-P1-16): Rearm VQ 1 avail_event directly
          // (process_vring_impl(1) intentionally returns 0 on the notify queue)
          // AND wake the VQ 1 worker so pending notifications flush cleanly.
          (void)transport_->rearm_notify_vring();
          notify_vring_rearm(1);
        }
      }
    }
  }
  close_client();
  ::close(epfd);
}

void VhostUserFsServer::vq_event_loop(uint32_t qidx) {
  (void)NumaAffinityScheduler::instance().pin_current_thread(qidx,
                                                             "vhost-user-vq");
  int epfd = ::epoll_create1(EPOLL_CLOEXEC);
  if (epfd < 0) return;

  int rfd = workers_[qidx]->rearm_fd;
  struct epoll_event ev {};
  ev.events = EPOLLIN;
  ev.data.fd = stop_fd_;
  (void)::epoll_ctl(epfd, EPOLL_CTL_ADD, stop_fd_, &ev);
  ev.events = EPOLLIN;
  ev.data.fd = rfd;
  (void)::epoll_ctl(epfd, EPOLL_CTL_ADD, rfd, &ev);

  int watched_kick_fd = -1;
  uint64_t watched_kick_gen = 0;
  auto rearm_kick = [&]() {
    rearm_kick_calls_.fetch_add(1, std::memory_order_relaxed);
    if (watched_kick_fd >= 0) {
      (void)::epoll_ctl(epfd, EPOLL_CTL_DEL, watched_kick_fd, nullptr);
      ::close(watched_kick_fd);
      watched_kick_fd = -1;
    }
    if (!transport_) return;
    watched_kick_gen = transport_->vring_kick_gen(qidx);
    int dfd = transport_->dup_vring_kick_fd(qidx);
    if (dfd >= 0) {
      struct epoll_event kev {};
      kev.events = EPOLLIN;
      kev.data.fd = dfd;
      if (::epoll_ctl(epfd, EPOLL_CTL_ADD, dfd, &kev) == 0) {
        watched_kick_fd = dfd;
      } else {
        ::close(dfd);
      }
    }
  };

  auto pump_queue = [&]() {
    if (!transport_) return;
    while (running_.load(std::memory_order_acquire)) {
      size_t n = async_submit_
                     ? transport_->process_vring_async(qidx, async_submit_)
                     : transport_->process_vring_once(qidx);
      // P29 (NEW-P0-3) + P46-11c: Break immediately whenever this vring
      // stalled on QoS backpressure or per-vring inuse cap; VhostQosWaitRegistry
      // (or completion path) will wake `rearm_fd` once capacity frees, avoiding
      // redundant try_acquire() retries or arm_avail_event() 100% CPU spins.
      if (transport_->is_vring_backpressure_stalled(qidx)) break;
      if (n == 0) {
        if (!transport_->arm_avail_event(qidx)) break;
      }
    }
  };

  struct epoll_event events[4];
  while (running_.load(std::memory_order_acquire)) {
    int n = ::epoll_wait(epfd, events, 4, 200);
    if (n <= 0) {
      if (n == 0 && watched_kick_fd >= 0 && transport_ &&
          transport_->is_vring_backpressure_stalled(qidx)) {
        pump_queue();
      }
      continue;
    }
    for (int i = 0; i < n; ++i) {
      int fd = events[i].data.fd;
      if (fd == stop_fd_) {
        if (watched_kick_fd >= 0) ::close(watched_kick_fd);
        ::close(epfd);
        return;
      }
      if (fd == rfd) {
        uint64_t drained = 0;
        while (::read(rfd, &drained, sizeof(drained)) > 0) {
        }
        const uint64_t cur_gen =
            transport_ ? transport_->vring_kick_gen(qidx) : 0;
        if (cur_gen != watched_kick_gen) {
          rearm_kick();
        }
        if (watched_kick_fd >= 0) {
          pump_queue();
        }
        continue;
      }
      if (fd == watched_kick_fd) {
        uint64_t kicks = 0;
        while (::read(watched_kick_fd, &kicks, sizeof(kicks)) > 0) {
        }
        pump_queue();
      }
    }
  }
  if (watched_kick_fd >= 0) ::close(watched_kick_fd);
  ::close(epfd);
}

bool VhostUserFsServer::notify_inval_inode(uint64_t nodeid, int64_t off,
                                           int64_t len) {
  return transport_ ? transport_->notify_inval_inode(nodeid, off, len) : false;
}

bool VhostUserFsServer::notify_inval_entry(uint64_t parent,
                                           std::string_view name) {
  return transport_ ? transport_->notify_inval_entry(parent, name) : false;
}

bool VhostUserFsServer::notify_delete(uint64_t parent, uint64_t child,
                                      std::string_view name) {
  return transport_ ? transport_->notify_delete(parent, child, name) : false;
}

bool VhostUserFsServer::notification_queue_enabled() const {
  return transport_ ? transport_->notification_queue_enabled() : false;
}

void VhostUserFsServer::set_device_state_callbacks(
    VhostUserFsTransport::DeviceStateSaveFn save_cb,
    VhostUserFsTransport::DeviceStateLoadFn load_cb) {
  save_state_cb_ = std::move(save_cb);
  load_state_cb_ = std::move(load_cb);
  if (transport_) {
    transport_->set_device_state_callbacks(save_state_cb_, load_state_cb_);
  }
}

bool VhostUserFsServer::consume_resend_notify_pending() {
  return transport_ ? transport_->consume_resend_notify_pending() : false;
}

void VhostUserFsServer::set_mount_inflight_limit(uint64_t lim) {
  if (transport_) transport_->qos().set_mount_limit(lim);
}

void VhostUserFsServer::begin_unmount_drain() {
  if (transport_) transport_->begin_unmount_drain();
}

VhostUserFsServer::Stats VhostUserFsServer::stats() const {
  Stats s;
  if (transport_) {
    const auto &d = transport_->dispatcher();
    s.requests_total = d.requests_total();
    s.bytes_in = d.bytes_in();
    s.bytes_out = d.bytes_out();
    s.errors = d.errors();
    s.scatter_zero_copy_ops = d.scatter_zero_copy_ops();
    s.control_msgs = transport_->control_msgs();
    s.call_signals = transport_->call_signals();
    s.call_suppressed = transport_->call_suppressed();
    s.indirect_descs = transport_->indirect_descs();
    s.notifications_sent = transport_->notifications_sent();
    auto qst = transport_->qos().stats();
    s.qos_backpressure_events = qst.backpressure_events;
    s.qos_unmount_rejects = qst.unmount_rejects;
    s.backpressure_wake_signals = transport_->backpressure_wake_signals();
    s.qos_cross_mount_wakes =
        VhostQosWaitRegistry::global().stats().cross_mount_wakes;
    s.disconnect_resets = transport_->disconnect_resets();
    s.active_queues = transport_->active_vring_count();
  }
  s.rearm_kick_calls = rearm_kick_calls_.load(std::memory_order_relaxed);
  s.client_sessions = client_sessions_.load(std::memory_order_relaxed);
  s.client_connected = client_connected_.load(std::memory_order_acquire);
  return s;
}

FuseTransportStats VhostUserFsServer::transport_stats() const {
  auto st = stats();
  FuseTransportStats out;
  out.kind = FuseTransportKind::kVhostUser;
  out.running = running();
  out.reconnected = false;
  out.active_queues = st.active_queues;
  out.requests_total = st.requests_total;
  out.bytes_in = st.bytes_in;
  out.bytes_out = st.bytes_out;
  out.errors = st.errors;
  out.control_msgs = st.control_msgs;
  out.irq_or_call_signals = st.call_signals;
  out.irq_suppressed = st.call_suppressed;
  out.indirect_descs = st.indirect_descs;
  out.scatter_zero_copy_ops = st.scatter_zero_copy_ops;
  return out;
}

std::string VhostUserFsServer::format_vring_diagnostics_json() const {
  if (!transport_) return "[]";
  return transport_->format_vring_diagnostics_json();
}

}  // namespace virtiofs
}  // namespace OssFileSystem

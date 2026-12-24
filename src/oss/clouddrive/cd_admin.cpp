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

#include "cd_admin.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstring>

#include "common/logger.h"
#include "common/utils.h"

namespace OssFileSystem {
namespace clouddrive {

namespace {

volatile sig_atomic_t g_sighup_forget_epoch = 0;

constexpr size_t kMaxAdminCmdBytes = 4096;
constexpr size_t kMaxAdminRespBytes = 1024 * 1024;

void set_socket_timeouts(int fd, int timeout_ms) {
  struct timeval tv {};
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

void send_quick_error_and_close(int cfd, std::string_view msg) {
  char drain[512];
  for (int i = 0; i < 8; ++i) {
    ssize_t dn = ::recv(cfd, drain, sizeof(drain), MSG_DONTWAIT);
    if (dn <= 0) break;
  }
  ssize_t ignored = ::send(cfd, msg.data(), msg.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
  (void)ignored;
  ::shutdown(cfd, SHUT_WR);
  ::close(cfd);
}

int write_all_sock(int fd, const char *data, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t n = ::send(fd, data + off, len - off, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    if (n == 0) return -EPIPE;
    off += static_cast<size_t>(n);
  }
  return 0;
}

}  // namespace

void signal_clouddrive_cache_forget() noexcept {
  g_sighup_forget_epoch = g_sighup_forget_epoch + 1;
}

uint64_t clouddrive_cache_forget_epoch() noexcept {
  return static_cast<uint64_t>(g_sighup_forget_epoch);
}

void CloudDriveAdminServer::ClientFdSlot::shutdown_if_open() {
  std::lock_guard<std::mutex> lk(mu);
  if (fd >= 0) {
    ::shutdown(fd, SHUT_RDWR);
  }
}

void CloudDriveAdminServer::ClientFdSlot::close_once() {
  int raw = -1;
  {
    std::lock_guard<std::mutex> lk(mu);
    raw = fd;
    fd = -1;
  }
  if (raw >= 0) {
    ::close(raw);
  }
}

CloudDriveAdminServer::CloudDriveAdminServer(std::string socket_path,
                                             CommandHandler handler)
    : socket_path_(std::move(socket_path)), handler_(std::move(handler)) {}

CloudDriveAdminServer::~CloudDriveAdminServer() {
  stop();
}

int CloudDriveAdminServer::start() {
  if (running_.load(std::memory_order_acquire)) return 0;
  if (socket_path_.empty()) return -EINVAL;

  struct sockaddr_un addr {};
  if (socket_path_.size() >= sizeof(addr.sun_path)) {
    LOG_ERROR("cloud drive admin socket path too long: `", socket_path_);
    return -ENAMETOOLONG;
  }

  // Only remove an existing path if it is already a Unix socket so we never
  // P29 (NEW-P0-14): Hold companion .lock flock during bind and refuse to
  // clobber a live listener or non-socket file.
  int bind_lock_fd = open_or_create_with_flock_verified(
      socket_path_ + ".lock", 0600, /*timeout_ms=*/2000);
  struct LockCloser {
    int fd;
    ~LockCloser() {
      if (fd >= 0) ::close(fd);
    }
  } lock_guard{bind_lock_fd};

  struct stat st {};
  if (::lstat(socket_path_.c_str(), &st) == 0) {
    if (!S_ISSOCK(st.st_mode)) {
      LOG_ERROR("cloud drive admin socket path ` exists and is not a socket",
                socket_path_);
      return -EEXIST;
    }
    if (probe_uds_socket_alive(socket_path_)) {
      LOG_ERROR("cloud drive admin socket ` is owned by a live daemon",
                socket_path_);
      return -EADDRINUSE;
    }
    (void)unlink_uds_if_same_inode(socket_path_, st.st_dev, st.st_ino);
  }

  if (::pipe(stop_pipe_) != 0) {
    return -errno;
  }
  ::fcntl(stop_pipe_[0], F_SETFD, FD_CLOEXEC);
  ::fcntl(stop_pipe_[1], F_SETFD, FD_CLOEXEC);
  ::fcntl(stop_pipe_[0], F_SETFL, O_NONBLOCK);
  ::fcntl(stop_pipe_[1], F_SETFL, O_NONBLOCK);

  int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    int err = -errno;
    ::close(stop_pipe_[0]);
    ::close(stop_pipe_[1]);
    stop_pipe_[0] = stop_pipe_[1] = -1;
    return err;
  }

  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, socket_path_.data(), socket_path_.size());
  addr.sun_path[socket_path_.size()] = '\0';

  if (::bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) !=
      0) {
    int err = -errno;
    LOG_ERROR("cloud drive admin bind(`) failed: errno `", socket_path_, -err);
    ::close(fd);
    ::close(stop_pipe_[0]);
    ::close(stop_pipe_[1]);
    stop_pipe_[0] = stop_pipe_[1] = -1;
    return err;
  }
  ::chmod(socket_path_.c_str(), 0600);
  struct stat bound_st {};
  if (::lstat(socket_path_.c_str(), &bound_st) == 0 &&
      S_ISSOCK(bound_st.st_mode)) {
    sock_dev_ = bound_st.st_dev;
    sock_ino_ = bound_st.st_ino;
  }

  if (::listen(fd, 16) != 0) {
    int err = -errno;
    ::close(fd);
    ::unlink(socket_path_.c_str());
    ::close(stop_pipe_[0]);
    ::close(stop_pipe_[1]);
    stop_pipe_[0] = stop_pipe_[1] = -1;
    return err;
  }

  listen_fd_ = fd;
  stopping_.store(false, std::memory_order_release);
  running_.store(true, std::memory_order_release);
  worker_ = std::thread([this]() { serve_loop(); });
  LOG_INFO("cloud drive admin UDS listening on `", socket_path_);
  return 0;
}

void CloudDriveAdminServer::stop() {
  if (!running_.exchange(false, std::memory_order_acq_rel) &&
      !worker_.joinable()) {
    return;
  }
  stopping_.store(true, std::memory_order_release);
  if (stop_pipe_[1] >= 0) {
    char b = 1;
    ssize_t ignored = ::write(stop_pipe_[1], &b, 1);
    (void)ignored;
  }
  if (worker_.joinable()) {
    worker_.join();
  }
  std::vector<ClientWorker> to_join;
  {
    std::lock_guard<std::mutex> lk(clients_mu_);
    to_join.swap(client_workers_);
  }
  // M7: Wake any client handler blocked in recv()/send() so unmount never
  // stalls for the 30s SO_RCVTIMEO timeout (race-free against close_once()).
  for (auto &w : to_join) {
    if (w.fd_slot) {
      w.fd_slot->shutdown_if_open();
    }
  }
  for (auto &w : to_join) {
    if (w.th.joinable()) w.th.join();
  }
  if (listen_fd_ >= 0) {
    ::close(listen_fd_);
    listen_fd_ = -1;
  }
  if (stop_pipe_[0] >= 0) {
    ::close(stop_pipe_[0]);
    stop_pipe_[0] = -1;
  }
  if (stop_pipe_[1] >= 0) {
    ::close(stop_pipe_[1]);
    stop_pipe_[1] = -1;
  }
  if (!socket_path_.empty() && sock_ino_ != 0) {
    (void)unlink_uds_if_same_inode(socket_path_, sock_dev_, sock_ino_);
    sock_dev_ = 0;
    sock_ino_ = 0;
  }
}

void CloudDriveAdminServer::serve_loop() {
  sigset_t all_sigs;
  sigfillset(&all_sigs);
  ::pthread_sigmask(SIG_BLOCK, &all_sigs, nullptr);
  while (!stopping_.load(std::memory_order_acquire)) {
    struct pollfd pfds[2] = {};
    pfds[0].fd = stop_pipe_[0];
    pfds[0].events = POLLIN;
    pfds[1].fd = listen_fd_;
    pfds[1].events = POLLIN;
    int pr = ::poll(pfds, 2, 500);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pr == 0) continue;
    if (pfds[0].revents & POLLIN) {
      break;
    }
    if (pfds[1].revents & POLLIN) {
      int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
      if (cfd < 0) {
        if (errno == EINTR || errno == EAGAIN) continue;
        if (stopping_.load(std::memory_order_acquire)) break;
        continue;
      }
#ifdef SO_PEERCRED
      {
        struct ucred cred {};
        socklen_t cred_len = sizeof(cred);
        if (::getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) != 0 ||
            cred_len != sizeof(cred) ||
            (cred.uid != ::geteuid() && cred.uid != 0)) {
          send_quick_error_and_close(cfd, "ERROR permission denied\n");
          continue;
        }
      }
#endif
      // Reap completed client worker threads and bound concurrency at 8 so a
      // slow RPC (e.g. cd-versions) never stalls fast status/forget calls.
      bool spawn_thread = false;
      {
        std::lock_guard<std::mutex> lk(clients_mu_);
        for (auto it = client_workers_.begin(); it != client_workers_.end();) {
          if (it->done && it->done->load(std::memory_order_acquire)) {
            if (it->th.joinable()) it->th.join();
            it = client_workers_.erase(it);
          } else {
            ++it;
          }
        }
        spawn_thread = (client_workers_.size() < 8);
      }
      if (spawn_thread) {
        auto fd_slot = std::make_shared<ClientFdSlot>(cfd);
        auto done = std::make_shared<std::atomic<bool>>(false);
        std::thread ct([this, cfd, fd_slot, done]() {
          handle_client(cfd);
          fd_slot->close_once();
          done->store(true, std::memory_order_release);
        });
        std::lock_guard<std::mutex> lk(clients_mu_);
        client_workers_.push_back(
            ClientWorker{std::move(fd_slot), std::move(done), std::move(ct)});
      } else {
        // Never handle a slow client inline on the accept thread; reject
        // immediately so accept and stop() remain responsive.
        send_quick_error_and_close(
            cfd, "ERROR busy: too many concurrent admin requests\n");
      }
    }
  }
}

void CloudDriveAdminServer::handle_client(int client_fd) {
  set_socket_timeouts(client_fd, 30000);
  std::string cmd;
  char buf[512];
  while (cmd.size() < kMaxAdminCmdBytes) {
    ssize_t n = ::recv(client_fd, buf, sizeof(buf), 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      return;
    }
    if (n == 0) break;
    cmd.append(buf, static_cast<size_t>(n));
    size_t nl = cmd.find('\n');
    if (nl != std::string::npos) {
      cmd.resize(nl);
      break;
    }
  }
  while (!cmd.empty() && (cmd.back() == '\r' || cmd.back() == '\n' ||
                          cmd.back() == ' ' || cmd.back() == '\t')) {
    cmd.pop_back();
  }
  // P29 (NEW-P0-14): Abort before executing expensive admin handlers if the
  // peer already closed/disconnected.
  if (uds_peer_closed(client_fd)) {
    return;
  }

  std::string reply = handler_ ? handler_(cmd) : std::string("ERROR no handler\n");
  if (reply.empty() || reply.back() != '\n') reply.push_back('\n');
  (void)write_all_sock(client_fd, reply.data(), reply.size());
}

int send_admin_command(const std::string &socket_path,
                       std::string_view cmd_line, std::string *response_out,
                       int timeout_ms) {
  if (socket_path.empty() || !response_out) return -EINVAL;
  response_out->clear();

  struct sockaddr_un addr {};
  if (socket_path.size() >= sizeof(addr.sun_path)) return -ENAMETOOLONG;

  int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -errno;
  set_socket_timeouts(fd, timeout_ms);

  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, socket_path.data(), socket_path.size());
  addr.sun_path[socket_path.size()] = '\0';

  if (::connect(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) !=
      0) {
    int err = -errno;
    ::close(fd);
    return err;
  }

  std::string payload(cmd_line);
  if (payload.empty() || payload.back() != '\n') payload.push_back('\n');
  int wr = write_all_sock(fd, payload.data(), payload.size());
  if (wr < 0 && wr != -EPIPE && wr != -ECONNRESET) {
    ::close(fd);
    return wr;
  }
  ::shutdown(fd, SHUT_WR);

  char buf[4096];
  while (response_out->size() < kMaxAdminRespBytes) {
    ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      if (errno == ECONNRESET && !response_out->empty()) break;
      int err = -errno;
      ::close(fd);
      return err;
    }
    if (n == 0) break;
    response_out->append(buf, static_cast<size_t>(n));
  }
  ::close(fd);
  if (wr < 0 && response_out->empty()) return wr;
  return 0;
}

}  // namespace clouddrive
}  // namespace OssFileSystem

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

#include "hot_upgrade_protocol.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>

namespace OssFileSystem {
namespace hot_upgrade {

namespace {

uint64_t steady_now_ms() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

int wait_fd(int fd, short events, uint64_t deadline_ms, int stop_fd = -1) {
  while (true) {
    const uint64_t now = steady_now_ms();
    int to_ms = -1;
    if (deadline_ms > 0) {
      if (now >= deadline_ms) return -ETIMEDOUT;
      to_ms = static_cast<int>(std::min<uint64_t>(deadline_ms - now, 200));
    }
    struct pollfd pfds[2];
    nfds_t n = 1;
    pfds[0] = {fd, events, 0};
    if (stop_fd >= 0) {
      pfds[1] = {stop_fd, POLLIN, 0};
      n = 2;
    }
    int pr = ::poll(pfds, n, to_ms);
    if (pr < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    if (pr == 0) {
      if (deadline_ms > 0 && steady_now_ms() >= deadline_ms) return -ETIMEDOUT;
      continue;
    }
    if (stop_fd >= 0 && (pfds[1].revents & POLLIN)) return -ECANCELED;
    if (pfds[0].revents & (POLLERR | POLLNVAL)) return -EIO;
    if (pfds[0].revents & (events | POLLHUP)) return 0;
  }
}

int send_all_with_fds(int fd, const FrameHdr &hdr, const void *payload,
                      size_t payload_len, const std::vector<int> &fds,
                      uint64_t deadline_ms) {
  if (fds.size() > kMaxPassedFds) return -EINVAL;

  // Send FrameHdr (carrying optional SCM_RIGHTS control data on the header
  // sendmsg) followed by payload bytes.
  struct iovec iov {};
  iov.iov_base = const_cast<FrameHdr *>(&hdr);
  iov.iov_len = sizeof(hdr);

  struct msghdr msg {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;

  std::vector<char> cbuf;
  if (!fds.empty()) {
    cbuf.assign(CMSG_SPACE(sizeof(int) * fds.size()), 0);
    msg.msg_control = cbuf.data();
    msg.msg_controllen = cbuf.size();
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int) * fds.size());
    std::memcpy(CMSG_DATA(cmsg), fds.data(), sizeof(int) * fds.size());
  }

  size_t hdr_sent = 0;
  while (hdr_sent < sizeof(hdr)) {
    int wr = wait_fd(fd, POLLOUT, deadline_ms);
    if (wr != 0) return wr;
    ssize_t n = 0;
    if (hdr_sent == 0) {
      n = ::sendmsg(fd, &msg, MSG_NOSIGNAL);
    } else {
      n = ::send(fd, reinterpret_cast<const char *>(&hdr) + hdr_sent,
                 sizeof(hdr) - hdr_sent, MSG_NOSIGNAL);
    }
    if (n > 0) {
      hdr_sent += static_cast<size_t>(n);
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    return n < 0 ? -errno : -EPIPE;
  }

  const char *p = static_cast<const char *>(payload);
  size_t off = 0;
  while (off < payload_len) {
    int wr = wait_fd(fd, POLLOUT, deadline_ms);
    if (wr != 0) return wr;
    ssize_t n = ::send(fd, p + off, payload_len - off, MSG_NOSIGNAL);
    if (n > 0) {
      off += static_cast<size_t>(n);
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    return n < 0 ? -errno : -EPIPE;
  }
  return 0;
}

int recv_frame_with_fds(int fd, FrameHdr *hdr_out, std::string *payload_out,
                        std::vector<int> *fds_out, uint64_t deadline_ms) {
  if (!hdr_out) return -EINVAL;
  if (payload_out) payload_out->clear();
  if (fds_out) fds_out->clear();

  size_t hdr_got = 0;
  char *hptr = reinterpret_cast<char *>(hdr_out);
  std::vector<char> cbuf(CMSG_SPACE(sizeof(int) * kMaxPassedFds), 0);

  while (hdr_got < sizeof(FrameHdr)) {
    int wr = wait_fd(fd, POLLIN, deadline_ms);
    if (wr != 0) return wr;
    ssize_t n = 0;
    if (hdr_got == 0) {
      struct iovec iov {};
      iov.iov_base = hptr;
      iov.iov_len = sizeof(FrameHdr);
      struct msghdr msg {};
      msg.msg_iov = &iov;
      msg.msg_iovlen = 1;
      msg.msg_control = cbuf.data();
      msg.msg_controllen = cbuf.size();
      n = ::recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
      if (n > 0 && fds_out) {
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != nullptr;
             cm = CMSG_NXTHDR(&msg, cm)) {
          if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            const size_t data_len = cm->cmsg_len - CMSG_LEN(0);
            const size_t cnt = data_len / sizeof(int);
            const auto *raw_fds = reinterpret_cast<const int *>(CMSG_DATA(cm));
            for (size_t i = 0; i < cnt; ++i) {
              fds_out->push_back(raw_fds[i]);
            }
          }
        }
      }
    } else {
      n = ::recv(fd, hptr + hdr_got, sizeof(FrameHdr) - hdr_got, 0);
    }
    if (n > 0) {
      hdr_got += static_cast<size_t>(n);
      continue;
    }
    if (n == 0) return -ECONNRESET;
    if (errno == EINTR) continue;
    return -errno;
  }

  if (hdr_out->magic != kProtoMagic || hdr_out->version != kProtoVersion ||
      hdr_out->payload_len > kMaxStatePayloadBytes) {
    if (fds_out) {
      for (int rfd : *fds_out) ::close(rfd);
      fds_out->clear();
    }
    return -EPROTO;
  }

  if (hdr_out->payload_len > 0) {
    std::string tmp(hdr_out->payload_len, '\0');
    size_t got = 0;
    while (got < tmp.size()) {
      int wr = wait_fd(fd, POLLIN, deadline_ms);
      if (wr != 0) {
        if (fds_out) {
          for (int rfd : *fds_out) ::close(rfd);
          fds_out->clear();
        }
        return wr;
      }
      ssize_t n = ::recv(fd, tmp.data() + got, tmp.size() - got, 0);
      if (n > 0) {
        got += static_cast<size_t>(n);
        continue;
      }
      if (n == 0) {
        if (fds_out) {
          for (int rfd : *fds_out) ::close(rfd);
          fds_out->clear();
        }
        return -ECONNRESET;
      }
      if (errno == EINTR) continue;
      int err = -errno;
      if (fds_out) {
        for (int rfd : *fds_out) ::close(rfd);
        fds_out->clear();
      }
      return err;
    }
    if (payload_out) *payload_out = std::move(tmp);
  }
  return 0;
}

bool caps_compatible(const UpgradeCaps &old_caps, const UpgradeCaps &new_caps,
                     std::string *reason_out) {
  if (old_caps.state_format_ver > new_caps.state_format_ver) {
    if (reason_out) {
      *reason_out = "state_format_ver downgrade unsupported";
    }
    return false;
  }
  const uint32_t missing = old_caps.required_caps & ~new_caps.supported_caps;
  if (missing != 0) {
    if (reason_out) {
      *reason_out =
          "new daemon missing required caps=" + std::to_string(missing);
    }
    return false;
  }
  return true;
}

}  // namespace

// ==================== DirectUdsHotUpgradeServer ====================

DirectUdsHotUpgradeServer::DirectUdsHotUpgradeServer(
    std::string sock_path, UpgradeCaps local_caps, ExportStateFn export_fn,
    RollbackFn rollback_fn, CommitExitFn commit_exit_fn)
    : sock_path_(std::move(sock_path)),
      local_caps_(local_caps),
      export_fn_(std::move(export_fn)),
      rollback_fn_(std::move(rollback_fn)),
      commit_exit_fn_(std::move(commit_exit_fn)) {}

DirectUdsHotUpgradeServer::~DirectUdsHotUpgradeServer() { stop(); }

int DirectUdsHotUpgradeServer::start() {
  if (running_.load(std::memory_order_acquire)) return 0;
  if (sock_path_.empty() || sock_path_.size() >= sizeof(sockaddr_un::sun_path)) {
    return -EINVAL;
  }
  if (::pipe2(stop_pipe_, O_NONBLOCK | O_CLOEXEC) != 0) return -errno;

  listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (listen_fd_ < 0) {
    int err = -errno;
    ::close(stop_pipe_[0]);
    ::close(stop_pipe_[1]);
    stop_pipe_[0] = stop_pipe_[1] = -1;
    return err;
  }

  (void)::unlink(sock_path_.c_str());
  struct sockaddr_un addr {};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, sock_path_.data(), sock_path_.size() + 1);
  if (::bind(listen_fd_, reinterpret_cast<struct sockaddr *>(&addr),
             sizeof(addr)) != 0 ||
      ::listen(listen_fd_, 4) != 0) {
    int err = -errno;
    ::close(listen_fd_);
    listen_fd_ = -1;
    ::close(stop_pipe_[0]);
    ::close(stop_pipe_[1]);
    stop_pipe_[0] = stop_pipe_[1] = -1;
    return err;
  }
  (void)::chmod(sock_path_.c_str(), 0600);

  stopping_.store(false, std::memory_order_release);
  running_.store(true, std::memory_order_release);
  thread_ = std::thread(&DirectUdsHotUpgradeServer::accept_loop, this);
  return 0;
}

void DirectUdsHotUpgradeServer::stop() {
  stopping_.store(true, std::memory_order_release);
  if (stop_pipe_[1] >= 0) {
    char b = 'q';
    ssize_t ignored = ::write(stop_pipe_[1], &b, 1);
    (void)ignored;
  }
  if (thread_.joinable()) thread_.join();
  running_.store(false, std::memory_order_release);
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
  if (!sock_path_.empty()) (void)::unlink(sock_path_.c_str());
}

void DirectUdsHotUpgradeServer::accept_loop() {
  while (!stopping_.load(std::memory_order_acquire)) {
    int wr = wait_fd(listen_fd_, POLLIN, /*deadline_ms=*/0, stop_pipe_[0]);
    if (wr != 0) break;
    int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
    if (cfd < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
      break;
    }
    handle_client(cfd);
    ::close(cfd);
    if (committed_.load(std::memory_order_acquire)) break;
  }
}

void DirectUdsHotUpgradeServer::handle_client(int cfd) {
  const uint64_t dl = steady_now_ms() + 10000ULL;
  FrameHdr req{};
  std::string payload;

  // Phase 1: UPGRADE_HANDSHAKE
  if (recv_frame_with_fds(cfd, &req, &payload, nullptr, dl) != 0 ||
      req.type != static_cast<uint16_t>(MsgType::kHandshakeReq)) {
    return;
  }

  UpgradeCaps peer_caps{req.state_format_ver, req.required_caps,
                        req.supported_caps};
  std::string reason;
  FrameHdr ack{};
  ack.type = static_cast<uint16_t>(MsgType::kHandshakeAck);
  ack.state_format_ver = local_caps_.state_format_ver;
  ack.required_caps = local_caps_.required_caps;
  ack.supported_caps = local_caps_.supported_caps;
  if (!caps_compatible(local_caps_, peer_caps, &reason)) {
    ack.status = -EINVAL;
    ack.payload_len = static_cast<uint32_t>(reason.size());
    (void)send_all_with_fds(cfd, ack, reason.data(), reason.size(), {}, dl);
    rollbacks_.fetch_add(1, std::memory_order_relaxed);
    if (rollback_fn_) rollback_fn_(reason);
    return;
  }
  ack.status = 0;
  if (send_all_with_fds(cfd, ack, nullptr, 0, {}, dl) != 0) return;

  // Phase 2: UPGRADE_MIGRATE_DEVICE
  if (recv_frame_with_fds(cfd, &req, &payload, nullptr, dl) != 0 ||
      req.type != static_cast<uint16_t>(MsgType::kMigrateReq)) {
    rollbacks_.fetch_add(1, std::memory_order_relaxed);
    if (rollback_fn_) rollback_fn_("peer closed before migrate request");
    return;
  }

  MigratedBundle bundle;
  std::string export_err;
  int erc = export_fn_ ? export_fn_(&bundle, &export_err) : -ENOSYS;
  FrameHdr data_hdr{};
  data_hdr.type = static_cast<uint16_t>(MsgType::kMigrateData);
  data_hdr.status = erc;
  if (erc != 0) {
    data_hdr.payload_len = static_cast<uint32_t>(export_err.size());
    (void)send_all_with_fds(cfd, data_hdr, export_err.data(), export_err.size(),
                            {}, dl);
    rollbacks_.fetch_add(1, std::memory_order_relaxed);
    if (rollback_fn_) rollback_fn_("export failed: " + export_err);
    return;
  }

  // Frame payload: [u32 dev_name_len][dev_name][state_payload]
  std::string wire;
  const uint32_t name_len = static_cast<uint32_t>(bundle.device_name.size());
  wire.reserve(sizeof(name_len) + name_len + bundle.state_payload.size());
  wire.append(reinterpret_cast<const char *>(&name_len), sizeof(name_len));
  wire.append(bundle.device_name);
  wire.append(bundle.state_payload);

  data_hdr.fd_count = static_cast<uint16_t>(bundle.fds.size());
  data_hdr.payload_len = static_cast<uint32_t>(wire.size());
  if (send_all_with_fds(cfd, data_hdr, wire.data(), wire.size(), bundle.fds,
                        dl) != 0) {
    rollbacks_.fetch_add(1, std::memory_order_relaxed);
    if (rollback_fn_) rollback_fn_("failed sending migrate bundle");
    return;
  }

  // Await UPGRADE_MIGRATE_ACK from new daemon.
  FrameHdr mack{};
  std::string mack_err;
  if (recv_frame_with_fds(cfd, &mack, &mack_err, nullptr, dl) != 0 ||
      mack.type != static_cast<uint16_t>(MsgType::kMigrateAck) ||
      mack.status != 0) {
    rollbacks_.fetch_add(1, std::memory_order_relaxed);
    if (rollback_fn_) {
      rollback_fn_(mack_err.empty() ? "new daemon aborted migration"
                                    : mack_err);
    }
    return;
  }

  // Phase 3: UPGRADE_EXIT
  FrameHdr ex_req{};
  if (recv_frame_with_fds(cfd, &ex_req, &payload, nullptr, dl) != 0 ||
      ex_req.type != static_cast<uint16_t>(MsgType::kExitReq)) {
    rollbacks_.fetch_add(1, std::memory_order_relaxed);
    if (rollback_fn_) rollback_fn_("peer closed before UPGRADE_EXIT");
    return;
  }

  FrameHdr ex_ack{};
  ex_ack.type = static_cast<uint16_t>(MsgType::kExitAck);
  ex_ack.status = 0;
  (void)send_all_with_fds(cfd, ex_ack, nullptr, 0, {}, dl);
  committed_.store(true, std::memory_order_release);
  if (commit_exit_fn_) commit_exit_fn_();
}

// ==================== DirectUdsHotUpgradeClient ====================

int DirectUdsHotUpgradeClient::perform_upgrade(
    const std::string &sock_path, const UpgradeCaps &new_caps,
    const RestoreStateFn &restore_fn, int timeout_ms, std::string *err_out) {
  if (sock_path.empty() || !restore_fn) return -EINVAL;
  const uint64_t dl =
      steady_now_ms() + static_cast<uint64_t>(std::max(100, timeout_ms));

  int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -errno;
  struct FdCloser {
    int fd;
    ~FdCloser() {
      if (fd >= 0) ::close(fd);
    }
  } closer{fd};

  struct sockaddr_un addr {};
  addr.sun_family = AF_UNIX;
  if (sock_path.size() >= sizeof(addr.sun_path)) return -EINVAL;
  std::memcpy(addr.sun_path, sock_path.data(), sock_path.size() + 1);
  if (::connect(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) !=
      0) {
    if (err_out) *err_out = std::string("connect failed: ") + strerror(errno);
    return -errno;
  }

  // Phase 1: UPGRADE_HANDSHAKE
  FrameHdr hs{};
  hs.type = static_cast<uint16_t>(MsgType::kHandshakeReq);
  hs.state_format_ver = new_caps.state_format_ver;
  hs.required_caps = new_caps.required_caps;
  hs.supported_caps = new_caps.supported_caps;
  int rc = send_all_with_fds(fd, hs, nullptr, 0, {}, dl);
  if (rc != 0) return rc;

  FrameHdr hs_ack{};
  std::string hs_msg;
  rc = recv_frame_with_fds(fd, &hs_ack, &hs_msg, nullptr, dl);
  if (rc != 0) return rc;
  if (hs_ack.type != static_cast<uint16_t>(MsgType::kHandshakeAck) ||
      hs_ack.status != 0) {
    if (err_out) *err_out = hs_msg.empty() ? "handshake rejected" : hs_msg;
    return hs_ack.status != 0 ? hs_ack.status : -EPROTO;
  }

  // Phase 2: UPGRADE_MIGRATE_DEVICE
  FrameHdr mreq{};
  mreq.type = static_cast<uint16_t>(MsgType::kMigrateReq);
  rc = send_all_with_fds(fd, mreq, nullptr, 0, {}, dl);
  if (rc != 0) return rc;

  FrameHdr mdata{};
  std::string wire;
  std::vector<int> fds;
  rc = recv_frame_with_fds(fd, &mdata, &wire, &fds, dl);
  if (rc != 0) return rc;
  if (mdata.type != static_cast<uint16_t>(MsgType::kMigrateData) ||
      mdata.status != 0 || wire.size() < sizeof(uint32_t) ||
      fds.size() != mdata.fd_count) {
    for (int rfd : fds) ::close(rfd);
    if (err_out) *err_out = wire.empty() ? "migrate data failed" : wire;
    return mdata.status != 0 ? mdata.status : -EPROTO;
  }

  uint32_t name_len = 0;
  std::memcpy(&name_len, wire.data(), sizeof(name_len));
  if (sizeof(name_len) + name_len > wire.size()) {
    for (int rfd : fds) ::close(rfd);
    return -EPROTO;
  }

  MigratedBundle bundle;
  bundle.device_name = wire.substr(sizeof(name_len), name_len);
  bundle.state_payload = wire.substr(sizeof(name_len) + name_len);
  bundle.fds = std::move(fds);

  std::string restore_err;
  int rrc = restore_fn(std::move(bundle), &restore_err);

  FrameHdr mack{};
  mack.type = static_cast<uint16_t>(MsgType::kMigrateAck);
  mack.status = rrc;
  mack.payload_len = static_cast<uint32_t>(restore_err.size());
  (void)send_all_with_fds(fd, mack, restore_err.data(), restore_err.size(), {},
                          dl);
  if (rrc != 0) {
    // Wait briefly for server to finish rollback and close peer socket so
    // rollback state is deterministically visible when perform_upgrade returns.
    if (wait_fd(fd, POLLIN, std::min<uint64_t>(dl, steady_now_ms() + 1000ULL)) ==
        0) {
      char drain[8];
      ssize_t dr = ::recv(fd, drain, sizeof(drain), 0);
      (void)dr;
    }
    if (err_out) *err_out = restore_err.empty() ? "restore failed" : restore_err;
    return rrc;
  }

  // Phase 3: UPGRADE_EXIT
  FrameHdr ex_req{};
  ex_req.type = static_cast<uint16_t>(MsgType::kExitReq);
  rc = send_all_with_fds(fd, ex_req, nullptr, 0, {}, dl);
  if (rc != 0) return rc;

  FrameHdr ex_ack{};
  std::string dummy;
  rc = recv_frame_with_fds(fd, &ex_ack, &dummy, nullptr, dl);
  if (rc != 0) return rc;
  return ex_ack.status;
}

}  // namespace hot_upgrade
}  // namespace OssFileSystem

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
#include <sched.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace OssFileSystem {

// P6-4 (ByteFuse / TosFuse Systemd FDSTORE=1 /dev/fuse crash-survival):
// Pure POSIX AF_UNIX SOCK_DGRAM + SCM_RIGHTS implementation with zero
// libsystemd link dependency.
//
// When launched under systemd with FileDescriptorStoreMax>=1:
//   1. After fuse_session_mount(), ossfs2 pushes `/dev/fuse` into systemd's
//      FD store via `$NOTIFY_SOCKET` ("FDSTORE=1\nFDNAME=ossfs2-fuse-dev\n").
//   2. If ossfs2 crashes (SIGKILL/OOM) and systemd restarts it, systemd hands
//      the surviving `/dev/fuse` fd back via `$LISTEN_FDS` / `$LISTEN_FDNAMES`
//      starting at SD_LISTEN_FDS_START (fd 3), keeping the kernel mount alive
//      without ENOTCONN / transport endpoint disconnect.

constexpr int kSdListenFdsStart = 3;
constexpr const char kDefaultFuseFdStoreName[] = "ossfs2-fuse-dev";

inline bool build_notify_sockaddr(const std::string &sock_path,
                                  struct sockaddr_un *addr,
                                  socklen_t *addr_len) {
  if (!addr || !addr_len || sock_path.empty()) return false;
  std::memset(addr, 0, sizeof(*addr));
  addr->sun_family = AF_UNIX;
  if (sock_path[0] == '@') {
    // Linux abstract namespace socket: replace leading '@' with NUL.
    if (sock_path.size() >= sizeof(addr->sun_path)) return false;
    addr->sun_path[0] = '\0';
    std::memcpy(addr->sun_path + 1, sock_path.data() + 1, sock_path.size() - 1);
    *addr_len = static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) +
                                       sock_path.size());
    return true;
  }
  if (sock_path[0] != '/') return false;
  if (sock_path.size() >= sizeof(addr->sun_path)) return false;
  std::memcpy(addr->sun_path, sock_path.data(), sock_path.size() + 1);
  *addr_len = static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) +
                                     sock_path.size() + 1);
  return true;
}

inline bool fdstore_send_message(const std::string &payload, int fd_to_pass,
                                 const std::string &notify_socket_override = "",
                                 std::string *err_out = nullptr) {
  std::string sock_path = notify_socket_override;
  if (sock_path.empty()) {
    const char *env = std::getenv("NOTIFY_SOCKET");
    if (!env || env[0] == '\0') {
      if (err_out) *err_out = "NOTIFY_SOCKET not set";
      return false;
    }
    sock_path = env;
  }

  struct sockaddr_un addr {};
  socklen_t addr_len = 0;
  if (!build_notify_sockaddr(sock_path, &addr, &addr_len)) {
    if (err_out) *err_out = "invalid NOTIFY_SOCKET path: " + sock_path;
    return false;
  }

  int sfd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (sfd < 0) {
    if (err_out) *err_out = std::string("socket failed: ") + strerror(errno);
    return false;
  }

  struct iovec iov {};
  iov.iov_base = const_cast<char *>(payload.data());
  iov.iov_len = payload.size();

  struct msghdr msg {};
  msg.msg_name = &addr;
  msg.msg_namelen = addr_len;
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;

  alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))] = {};
  if (fd_to_pass >= 0) {
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(cmsg), &fd_to_pass, sizeof(int));
  }

  ssize_t sent = ::sendmsg(sfd, &msg, MSG_NOSIGNAL);
  int saved_errno = errno;
  ::close(sfd);
  if (sent < 0) {
    if (err_out) {
      *err_out = std::string("sendmsg failed: ") + strerror(saved_errno);
    }
    return false;
  }
  return true;
}

inline bool fdstore_send_fuse_fd(int fuse_fd,
                                 const std::string &fdname =
                                     kDefaultFuseFdStoreName,
                                 const std::string &notify_socket_override = "",
                                 std::string *err_out = nullptr) {
  if (fuse_fd < 0) {
    if (err_out) *err_out = "invalid fuse_fd";
    return false;
  }
  std::string msg = "FDSTORE=1\nFDNAME=" + fdname + "\n";
  return fdstore_send_message(msg, fuse_fd, notify_socket_override, err_out);
}

inline bool fdstore_notify_ready(const std::string &status = "",
                                 const std::string &notify_socket_override = "",
                                 std::string *err_out = nullptr) {
  std::string msg = "READY=1\n";
  if (!status.empty()) {
    msg += "STATUS=" + status + "\n";
  }
  return fdstore_send_message(msg, -1, notify_socket_override, err_out);
}

// Inspects systemd's $LISTEN_PID / $LISTEN_FDS / $LISTEN_FDNAMES environment
// variables (or explicit test overrides) and returns the recovered open file
// descriptor matching `expected_fdname`, or -1 if none was passed.
inline int fdstore_recover_fuse_fd(
    const std::string &expected_fdname = kDefaultFuseFdStoreName,
    const char *listen_pid_env = nullptr, const char *listen_fds_env = nullptr,
    const char *listen_fdnames_env = nullptr,
    int fd_base = kSdListenFdsStart) {
  const char *pid_str =
      listen_pid_env ? listen_pid_env : std::getenv("LISTEN_PID");
  if (pid_str && pid_str[0] != '\0') {
    char *end = nullptr;
    long pid = std::strtol(pid_str, &end, 10);
    if (!end || *end != '\0' || pid <= 0 ||
        static_cast<pid_t>(pid) != ::getpid()) {
      return -1;
    }
  }

  const char *fds_str =
      listen_fds_env ? listen_fds_env : std::getenv("LISTEN_FDS");
  if (!fds_str || fds_str[0] == '\0') return -1;
  char *end = nullptr;
  long nfds = std::strtol(fds_str, &end, 10);
  if (!end || *end != '\0' || nfds <= 0 || nfds > 1024) return -1;

  const char *names_str =
      listen_fdnames_env ? listen_fdnames_env : std::getenv("LISTEN_FDNAMES");
  std::vector<std::string> names;
  if (names_str && names_str[0] != '\0') {
    std::string_view sv(names_str);
    size_t pos = 0;
    while (pos <= sv.size()) {
      size_t colon = sv.find(':', pos);
      if (colon == std::string_view::npos) {
        names.emplace_back(sv.substr(pos));
        break;
      }
      names.emplace_back(sv.substr(pos, colon - pos));
      pos = colon + 1;
    }
  }

  int matched_idx = -1;
  if (!names.empty()) {
    for (long i = 0; i < nfds && static_cast<size_t>(i) < names.size(); ++i) {
      if (names[static_cast<size_t>(i)] == expected_fdname) {
        matched_idx = static_cast<int>(i);
        break;
      }
    }
  } else if (nfds == 1) {
    matched_idx = 0;
  }
  if (matched_idx < 0) return -1;

  int fd = fd_base + matched_idx;
  int flags = ::fcntl(fd, F_GETFD);
  if (flags < 0) return -1;
  (void)::fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
  return fd;
}

// Lightweight AF_UNIX SOCK_DGRAM receiver helper used by unit tests to emulate
// systemd's NOTIFY_SOCKET FDSTORE daemon and verify real SCM_RIGHTS handoff.
inline bool fdstore_recv_message(int server_sock_fd, std::string *payload_out,
                                 int *received_fd_out, int timeout_ms = 2000) {
  if (received_fd_out) *received_fd_out = -1;
  if (payload_out) payload_out->clear();
  if (server_sock_fd < 0) return false;

  struct timeval tv {};
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
  (void)::setsockopt(server_sock_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

  char buf[1024] = {};
  struct iovec iov {};
  iov.iov_base = buf;
  iov.iov_len = sizeof(buf);

  alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))] = {};
  struct msghdr msg {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cbuf;
  msg.msg_controllen = sizeof(cbuf);

  ssize_t n = ::recvmsg(server_sock_fd, &msg, MSG_CMSG_CLOEXEC);
  if (n < 0) return false;
  if (payload_out) payload_out->assign(buf, static_cast<size_t>(n));
  for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr;
       cmsg = CMSG_NXTHDR(&msg, cmsg)) {
    if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
        cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
      int rfd = -1;
      std::memcpy(&rfd, CMSG_DATA(cmsg), sizeof(int));
      if (received_fd_out) {
        *received_fd_out = rfd;
      } else if (rfd >= 0) {
        ::close(rfd);
      }
      break;
    }
  }
  return true;
}

// Deterministic FNV-1a 64-bit hex digest of mountpoint used to derive stable
// crash-recovery state paths across systemd FDSTORE=1 restarts.
inline std::string fdstore_mount_hash(std::string_view mountpoint) {
  uint64_t h = 14695981039346656037ULL;
  for (unsigned char c : mountpoint) {
    h ^= static_cast<uint64_t>(c);
    h *= 1099511628211ULL;
  }
  char buf[20];
  std::snprintf(buf, sizeof(buf), "%016llx",
                static_cast<unsigned long long>(h));
  return std::string(buf);
}

inline std::string fdstore_init_state_path(const std::string &state_dir,
                                           std::string_view mountpoint) {
  std::string base = state_dir.empty() ? "/tmp/ossfs2_fdstore" : state_dir;
  if (!base.empty() && base.back() == '/') base.pop_back();
  return base + "/fdstore_" + fdstore_mount_hash(mountpoint) + "_init.json";
}

inline std::string fdstore_slot_table_path(const std::string &state_dir,
                                           std::string_view mountpoint) {
  std::string base = state_dir.empty() ? "/tmp/ossfs2_fdstore" : state_dir;
  if (!base.empty() && base.back() == '/') base.pop_back();
  return base + "/fdstore_" + fdstore_mount_hash(mountpoint) + "_inodes.slot";
}

inline std::string fdstore_passthrough_state_path(
    const std::string &state_dir, std::string_view mountpoint) {
  std::string base = state_dir.empty() ? "/tmp/ossfs2_fdstore" : state_dir;
  if (!base.empty() && base.back() == '/') base.pop_back();
  return base + "/fdstore_" + fdstore_mount_hash(mountpoint) +
         "_passthrough.state";
}

// Linux 7.3+ FUSE_IO_URING hot-upgrade / FDSTORE drain kick:
// In Linux fs/fuse/dev_uring.c, fuse_uring_do_register() places freshly
// registered ring entries on queue->ent_avail_queue without popping requests
// already waiting on queue->fuse_req_queue. Issuing one uncached statfs(2)
// pinned to each online CPU qid causes fuse_uring_queue_fuse_req() ->
// COMMIT_AND_FETCH -> fuse_uring_get_next_fuse_req() to drain every queued
// request on every CPU core immediately (zero stalled requests across ring
// handoff).
inline int kick_fuse_uring_per_cpu_drain(const std::string &mountpoint,
                                         int passes = 2) {
  if (mountpoint.empty()) return 0;
  long ncpu = ::sysconf(_SC_NPROCESSORS_CONF);
  if (ncpu <= 0) ncpu = 1;
  if (ncpu > 1024) ncpu = 1024;

  int kicked = 0;
  for (int pass = 0; pass < passes; ++pass) {
    if (pass > 0) {
      ::usleep(40 * 1000);
    }
    for (long cpu = 0; cpu < ncpu; ++cpu) {
      cpu_set_t mask;
      CPU_ZERO(&mask);
      CPU_SET(static_cast<size_t>(cpu), &mask);
      if (::sched_setaffinity(0, sizeof(mask), &mask) != 0) {
        continue;
      }
      struct statfs stfs {};
      if (::statfs(mountpoint.c_str(), &stfs) == 0) {
        ++kicked;
      }
    }
  }
  return kicked;
}

}  // namespace OssFileSystem

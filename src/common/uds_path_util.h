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
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstring>
#include <string>

namespace OssFileSystem {

// P55 (P2-09): UNIX domain socket path binder/connector supporting paths longer
// than `sizeof(sockaddr_un::sun_path) - 1` (107 bytes) via `O_PATH` parent
// directory fd + `/proc/self/fd/<dfd>/<basename>` fallback (inspired by
// ByteFuse storage/user_control_server.cc).
struct UdsPreparedAddr {
  struct sockaddr_un addr {};
  socklen_t addr_len = 0;
  int keep_alive_dirfd = -1;

  UdsPreparedAddr() = default;
  ~UdsPreparedAddr() { reset(); }
  UdsPreparedAddr(const UdsPreparedAddr &) = delete;
  UdsPreparedAddr &operator=(const UdsPreparedAddr &) = delete;
  UdsPreparedAddr(UdsPreparedAddr &&o) noexcept
      : addr(o.addr),
        addr_len(o.addr_len),
        keep_alive_dirfd(o.keep_alive_dirfd) {
    o.keep_alive_dirfd = -1;
  }
  UdsPreparedAddr &operator=(UdsPreparedAddr &&o) noexcept {
    if (this != &o) {
      reset();
      addr = o.addr;
      addr_len = o.addr_len;
      keep_alive_dirfd = o.keep_alive_dirfd;
      o.keep_alive_dirfd = -1;
    }
    return *this;
  }

  void reset() {
    if (keep_alive_dirfd >= 0) {
      ::close(keep_alive_dirfd);
      keep_alive_dirfd = -1;
    }
    addr_len = 0;
  }
};

inline int prepare_uds_sockaddr(const std::string &path,
                                UdsPreparedAddr *out) {
  if (!out || path.empty()) return -EINVAL;
  out->reset();
  out->addr.sun_family = AF_UNIX;
  constexpr size_t kMaxSun = sizeof(out->addr.sun_path) - 1;
  if (path.size() <= kMaxSun) {
    std::memcpy(out->addr.sun_path, path.data(), path.size());
    out->addr.sun_path[path.size()] = '\0';
    out->addr_len = static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) +
                                           path.size() + 1);
    return 0;
  }
  size_t sl = path.rfind('/');
  if (sl == std::string::npos || sl + 1 >= path.size()) {
    return -ENAMETOOLONG;
  }
  std::string dir = (sl == 0) ? "/" : path.substr(0, sl);
  std::string base = path.substr(sl + 1);
  int dfd = ::open(dir.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0) return -errno;
  std::string proc_path =
      "/proc/self/fd/" + std::to_string(dfd) + "/" + base;
  if (proc_path.size() > kMaxSun) {
    ::close(dfd);
    return -ENAMETOOLONG;
  }
  std::memcpy(out->addr.sun_path, proc_path.data(), proc_path.size());
  out->addr.sun_path[proc_path.size()] = '\0';
  out->addr_len = static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) +
                                         proc_path.size() + 1);
  out->keep_alive_dirfd = dfd;
  return 0;
}

inline int bind_uds_socket_long_path(int sockfd, const std::string &path,
                                     bool unlink_existing = true) {
  if (unlink_existing) {
    (void)::unlink(path.c_str());
  }
  UdsPreparedAddr pa;
  int pr = prepare_uds_sockaddr(path, &pa);
  if (pr < 0) return pr;
  if (::bind(sockfd, reinterpret_cast<struct sockaddr *>(&pa.addr),
             pa.addr_len) != 0) {
    return -errno;
  }
  return 0;
}

inline int connect_uds_socket_long_path(int sockfd, const std::string &path) {
  UdsPreparedAddr pa;
  int pr = prepare_uds_sockaddr(path, &pa);
  if (pr < 0) return pr;
  if (::connect(sockfd, reinterpret_cast<struct sockaddr *>(&pa.addr),
                pa.addr_len) != 0) {
    return -errno;
  }
  return 0;
}

}  // namespace OssFileSystem

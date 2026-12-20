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

#include "cd_zerocopy_net.h"

#include <dirent.h>
#include <errno.h>
#include <linux/errqueue.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <netinet/in.h>
#include <photon/io/fd-events.h>
#include <photon/thread/thread.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>

#include "common/logger.h"

#ifndef SO_ZEROCOPY
#define SO_ZEROCOPY 60
#endif
#ifndef MSG_ZEROCOPY
#define MSG_ZEROCOPY 0x4000000
#endif
#ifndef SO_EE_ORIGIN_ZEROCOPY
#define SO_EE_ORIGIN_ZEROCOPY 5
#endif

namespace OssFileSystem {
namespace clouddrive {

namespace {

std::atomic<uint64_t> g_zc_tx_bytes{0};
std::atomic<uint64_t> g_zc_tx_completions{0};
std::atomic<uint64_t> g_zc_tx_fallbacks{0};

uint64_t zc_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

bool probe_so_zerocopy() {
  int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return false;
  int one = 1;
  bool ok = (::setsockopt(fd, SOL_SOCKET, SO_ZEROCOPY, &one, sizeof(one)) == 0);
  ::close(fd);
  return ok;
}

void probe_nic_hds(bool *detected, std::string *iface_out) {
  *detected = false;
  iface_out->clear();
  DIR *dp = ::opendir("/sys/class/net");
  if (!dp) return;
  int ioctl_fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (ioctl_fd < 0) {
    ::closedir(dp);
    return;
  }
  while (struct dirent *de = ::readdir(dp)) {
    std::string name(de->d_name);
    if (name == "." || name == ".." || name == "lo") continue;
    // Check if the device is backed by a physical PCI/bus device (has /device).
    std::string dev_path = "/sys/class/net/" + name + "/device";
    if (::access(dev_path.c_str(), F_OK) != 0) continue;
    // Check GRO / scatter-gather / TCP-split readiness via ethtool ETHTOOL_GRXFH
    // (RSS indirection table support is a prerequisite for ZCRX IFQ).
    struct ifreq ifr {};
    std::strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);
    struct ethtool_rxnfc rxnfc {};
    rxnfc.cmd = ETHTOOL_GRXRINGS;
    ifr.ifr_data = reinterpret_cast<char *>(&rxnfc);
    if (::ioctl(ioctl_fd, SIOCETHTOOL, &ifr) == 0 && rxnfc.data >= 2) {
      *detected = true;
      *iface_out = name;
      break;
    }
  }
  ::close(ioctl_fd);
  ::closedir(dp);
}

// Drains all immediately available SO_EE_ORIGIN_ZEROCOPY completions from fd's
// MSG_ERRQUEUE. Returns number of completed send notifications drained, or -1
// on fatal recvmsg error.
int drain_zerocopy_errqueue(int fd, uint32_t *highest_seen, bool *has_seen) {
  int drained = 0;
  char ctrl[256];
  struct msghdr msg {};
  msg.msg_control = ctrl;
  msg.msg_controllen = sizeof(ctrl);
  while (true) {
    msg.msg_controllen = sizeof(ctrl);
    ssize_t r = ::recvmsg(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT);
    if (r < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      if (errno == EINTR) continue;
      return -1;
    }
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != nullptr;
         cm = CMSG_NXTHDR(&msg, cm)) {
      if ((cm->cmsg_level == SOL_IP && cm->cmsg_type == IP_RECVERR) ||
          (cm->cmsg_level == SOL_IPV6 && cm->cmsg_type == IPV6_RECVERR) ||
          (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_TIMESTAMPING)) {
        if (cm->cmsg_type == IP_RECVERR || cm->cmsg_type == IPV6_RECVERR) {
          struct sock_extended_err *serr =
              reinterpret_cast<struct sock_extended_err *>(CMSG_DATA(cm));
          if (serr->ee_errno == 0 && serr->ee_origin == SO_EE_ORIGIN_ZEROCOPY) {
            uint32_t lo = serr->ee_info;
            uint32_t hi = serr->ee_data;
            uint32_t range = (hi >= lo) ? (hi - lo + 1u) : 1u;
            drained += static_cast<int>(range);
            if (!*has_seen || static_cast<int32_t>(hi - *highest_seen) > 0) {
              *highest_seen = hi;
              *has_seen = true;
            }
          }
        }
      }
    }
  }
  return drained;
}

// Photon-aware socket readiness wait so MSG_ZEROCOPY / plain TX never blocks
// an entire Photon vCPU inside ::poll() (H20).
int zc_wait_fd(int fd, short events, int wait_ms) {
  if (wait_ms < 0) wait_ms = 0;
  if (photon::CURRENT != nullptr) {
    const uint64_t timeout_us = static_cast<uint64_t>(wait_ms) * 1000ULL;
    // Linux epoll always delivers EPOLLERR regardless of watched mask, so
    // wait_for_fd_readable wakes immediately when MSG_ERRQUEUE has completions.
    int r = (events & POLLOUT)
                ? photon::wait_for_fd_writable(fd, photon::Timeout(timeout_us))
                : photon::wait_for_fd_readable(fd, photon::Timeout(timeout_us));
    if (r == 0) return 1;
    if (errno == ETIMEDOUT) return 0;
    return -1;
  }
  struct pollfd pfd {fd, events, 0};
  return ::poll(&pfd, 1, wait_ms);
}

ssize_t send_buffer_plain(int fd, const uint8_t *p, size_t len,
                          uint64_t deadline_us) {
  size_t sent = 0;
  while (sent < len) {
    uint64_t now = zc_now_us();
    if (deadline_us > 0 && now >= deadline_us) return -ETIMEDOUT;
    int wait_ms =
        deadline_us > 0
            ? static_cast<int>(
                  std::min<uint64_t>((deadline_us - now + 999ULL) / 1000ULL,
                                     1000ULL))
            : 1000;
    int pr = zc_wait_fd(fd, POLLOUT, wait_ms);
    if (pr == 0) continue;
    if (pr < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    ssize_t w = ::send(fd, p + sent, len - sent, MSG_NOSIGNAL);
    if (w < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
      return -errno;
    }
    if (w == 0) return -EPIPE;
    sent += static_cast<size_t>(w);
  }
  return static_cast<ssize_t>(sent);
}

}  // namespace

const ZeroCopyNetCapabilities &probe_zerocopy_net_capabilities() {
  static ZeroCopyNetCapabilities caps = []() {
    ZeroCopyNetCapabilities c;
    struct utsname u {};
    if (::uname(&u) == 0) {
      (void)std::sscanf(u.release, "%d.%d", &c.kernel_major, &c.kernel_minor);
    }
    c.msg_zerocopy_tx = probe_so_zerocopy();
    c.io_uring_zcrx_kernel =
        (c.kernel_major > 6) ||
        (c.kernel_major == 6 && c.kernel_minor >= 15);
    probe_nic_hds(&c.nic_hds_detected, &c.nic_hds_iface);
    LOG_INFO("Network zero-copy capability probe: kernel=`.` msg_zerocopy_tx=` io_uring_zcrx_kernel=` nic_multiqueue_hds=` (`)",
             c.kernel_major, c.kernel_minor, c.msg_zerocopy_tx ? 1 : 0,
             c.io_uring_zcrx_kernel ? 1 : 0, c.nic_hds_detected ? 1 : 0,
             c.nic_hds_iface.empty() ? "none" : c.nic_hds_iface);
    return c;
  }();
  return caps;
}

ssize_t send_buffer_msg_zerocopy(int fd, const void *buf, size_t len,
                                 uint64_t timeout_us, uint64_t *zc_bytes_out,
                                 uint64_t *zc_completions_out) {
  if (zc_bytes_out) *zc_bytes_out = 0;
  if (zc_completions_out) *zc_completions_out = 0;
  if (len == 0) return 0;
  if (fd < 0 || !buf) return -EINVAL;

  const uint8_t *p = static_cast<const uint8_t *>(buf);
  const uint64_t deadline_us = timeout_us > 0 ? (zc_now_us() + timeout_us) : 0;

  int one = 1;
  if (::setsockopt(fd, SOL_SOCKET, SO_ZEROCOPY, &one, sizeof(one)) != 0) {
    g_zc_tx_fallbacks.fetch_add(1, std::memory_order_relaxed);
    return send_buffer_plain(fd, p, len, deadline_us);
  }

  // Send in chunks (up to 1 MiB per syscall) while keeping bounded in-flight
  // zerocopy notifications so optmem never overflows.
  constexpr size_t kMaxStep = 1024ULL * 1024;
  constexpr uint64_t kMaxInflightNotifs = 16;

  size_t sent = 0;
  uint64_t issued = 0;
  uint64_t completed = 0;
  uint32_t highest_seen = 0;
  bool has_seen = false;

  auto wait_and_drain = [&](bool require_all, bool abort_drain = false) -> int {
    // On timeout/error abort, ignore the already-expired transfer deadline and
    // force-drain MSG_ERRQUEUE (shutting down the socket if needed) so the
    // kernel releases all pinned user DMA pages before caller frees buf (H20).
    const uint64_t drain_deadline_us =
        abort_drain ? (zc_now_us() + 5ULL * 1000 * 1000) : deadline_us;
    if (abort_drain && completed < issued) {
      (void)::shutdown(fd, SHUT_WR);
    }
    while (completed < issued) {
      int d = drain_zerocopy_errqueue(fd, &highest_seen, &has_seen);
      if (d < 0) return -EIO;
      if (d > 0) {
        completed += static_cast<uint64_t>(d);
        if (!require_all && (issued - completed) < kMaxInflightNotifs) return 0;
        continue;
      }
      if (!require_all && (issued - completed) < kMaxInflightNotifs) return 0;
      uint64_t now = zc_now_us();
      if (drain_deadline_us > 0 && now >= drain_deadline_us) {
        if (abort_drain) {
          (void)::shutdown(fd, SHUT_RDWR);
          int d2 = drain_zerocopy_errqueue(fd, &highest_seen, &has_seen);
          if (d2 > 0) completed += static_cast<uint64_t>(d2);
        }
        return -ETIMEDOUT;
      }
      int wait_ms =
          drain_deadline_us > 0
              ? static_cast<int>(std::min<uint64_t>(
                    (drain_deadline_us - now + 999ULL) / 1000ULL, 50ULL))
              : 50;
      int pr = zc_wait_fd(fd, POLLERR, wait_ms);
      if (pr < 0 && errno != EINTR) return -errno;
    }
    return 0;
  };

  while (sent < len) {
    if (issued - completed >= kMaxInflightNotifs) {
      int dr = wait_and_drain(false);
      if (dr < 0) {
        (void)wait_and_drain(true, /*abort_drain=*/true);
        return dr;
      }
    }
    uint64_t now = zc_now_us();
    if (deadline_us > 0 && now >= deadline_us) {
      (void)wait_and_drain(true, /*abort_drain=*/true);
      return -ETIMEDOUT;
    }
    int wait_ms =
        deadline_us > 0
            ? static_cast<int>(
                  std::min<uint64_t>((deadline_us - now + 999ULL) / 1000ULL,
                                     1000ULL))
            : 1000;
    int pr = zc_wait_fd(fd, POLLOUT, wait_ms);
    if (pr == 0) continue;
    if (pr < 0) {
      if (errno == EINTR) continue;
      (void)wait_and_drain(true, /*abort_drain=*/true);
      return -errno;
    }
    size_t step = std::min<size_t>(kMaxStep, len - sent);
    ssize_t w = ::send(fd, p + sent, step, MSG_NOSIGNAL | MSG_ZEROCOPY);
    if (w < 0) {
      int e = errno;
      if (e == EINTR || e == EAGAIN || e == EWOULDBLOCK) continue;
      if (e == ENOBUFS) {
        if (completed < issued) {
          // Socket optmem full: drain in-flight completions before retrying.
          int dr = wait_and_drain(true);
          if (dr < 0) {
            (void)wait_and_drain(true, /*abort_drain=*/true);
            return dr;
          }
          continue;
        }
        // Zero in-flight yet ENOBUFS (e.g. RLIMIT_MEMLOCK < chunk in container):
        // fall back cleanly to plain send instead of spinning until timeout.
        g_zc_tx_fallbacks.fetch_add(1, std::memory_order_relaxed);
        ssize_t rem = send_buffer_plain(fd, p + sent, len - sent, deadline_us);
        if (rem < 0) return rem;
        return static_cast<ssize_t>(sent + static_cast<size_t>(rem));
      }
      if (e == EOPNOTSUPP || e == EINVAL) {
        g_zc_tx_fallbacks.fetch_add(1, std::memory_order_relaxed);
        (void)wait_and_drain(true, /*abort_drain=*/true);
        ssize_t rem = send_buffer_plain(fd, p + sent, len - sent, deadline_us);
        if (rem < 0) return rem;
        return static_cast<ssize_t>(sent + static_cast<size_t>(rem));
      }
      (void)wait_and_drain(true, /*abort_drain=*/true);
      return -e;
    }
    if (w == 0) {
      (void)wait_and_drain(true, /*abort_drain=*/true);
      return -EPIPE;
    }
    sent += static_cast<size_t>(w);
    issued++;
    int d = drain_zerocopy_errqueue(fd, &highest_seen, &has_seen);
    if (d > 0) completed += static_cast<uint64_t>(d);
  }

  // Drain all remaining MSG_ZEROCOPY completions BEFORE returning so the kernel
  // no longer references caller's buffer pages!
  int dr = wait_and_drain(true);
  if (dr < 0) {
    (void)wait_and_drain(true, /*abort_drain=*/true);
    return dr;
  }

  g_zc_tx_bytes.fetch_add(sent, std::memory_order_relaxed);
  g_zc_tx_completions.fetch_add(completed, std::memory_order_relaxed);
  if (zc_bytes_out) *zc_bytes_out = sent;
  if (zc_completions_out) *zc_completions_out = completed;
  return static_cast<ssize_t>(sent);
}

uint64_t net_zerocopy_tx_bytes_total() {
  return g_zc_tx_bytes.load(std::memory_order_relaxed);
}

uint64_t net_zerocopy_tx_completions_total() {
  return g_zc_tx_completions.load(std::memory_order_relaxed);
}

uint64_t net_zerocopy_tx_fallbacks_total() {
  return g_zc_tx_fallbacks.load(std::memory_order_relaxed);
}

}  // namespace clouddrive
}  // namespace OssFileSystem

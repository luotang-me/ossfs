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

#include "cd_shm_ring.h"

#include <photon/photon.h>
#include <photon/io/signal.h>
#include <photon/thread/thread.h>
#include <photon/common/utility.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>

#include "common/logger.h"

namespace OssFileSystem {
namespace clouddrive {

namespace {

constexpr size_t kMinArenaBytes = 256ULL * 1024;
constexpr size_t kMaxArenaBytes = 128ULL * 1024 * 1024;
constexpr size_t kMaxSessions = 16;

int create_shm_memfd(size_t total_size) {
  int fd = -1;
#ifdef __NR_memfd_create
  fd = static_cast<int>(::syscall(__NR_memfd_create, "ossfs2_usrbio",
                                  static_cast<unsigned int>(MFD_CLOEXEC)));
#endif
  if (fd < 0) {
    char tmpl[] = "/dev/shm/ossfs2_usrbio_XXXXXX";
    fd = ::mkostemp(tmpl, O_CLOEXEC);
    if (fd >= 0) ::unlink(tmpl);
  }
  if (fd < 0) return -1;
  if (::ftruncate(fd, static_cast<off_t>(total_size)) != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

bool send_handshake_fds(int sock_fd, const Ossfs2ShmHandshake &hs,
                        int shm_fd, int sq_efd, int cq_efd) {
  struct iovec iov {};
  iov.iov_base = const_cast<Ossfs2ShmHandshake *>(&hs);
  iov.iov_len = sizeof(hs);

  int fds[3] = {shm_fd, sq_efd, cq_efd};
  union {
    char buf[CMSG_SPACE(sizeof(fds))];
    struct cmsghdr align;
  } u {};

  struct msghdr msg {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = u.buf;
  msg.msg_controllen = sizeof(u.buf);

  struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  cmsg->cmsg_len = CMSG_LEN(sizeof(fds));
  std::memcpy(CMSG_DATA(cmsg), fds, sizeof(fds));

  ssize_t n = ::sendmsg(sock_fd, &msg, MSG_NOSIGNAL);
  return n == static_cast<ssize_t>(sizeof(hs));
}

inline uint32_t atomic_load_acq(const uint32_t *p) {
  return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}

inline void atomic_store_rel(uint32_t *p, uint32_t v) {
  __atomic_store_n(p, v, __ATOMIC_RELEASE);
}

inline void atomic_add_rel64(uint64_t *p, uint64_t v) {
  __atomic_fetch_add(p, v, __ATOMIC_RELAXED);
}

}  // namespace

ShmRingServer::ShmRingServer(std::string socket_path, ReadHandler read_handler,
                             StatHandler stat_handler, size_t arena_bytes)
    : socket_path_(std::move(socket_path)),
      read_handler_(std::move(read_handler)),
      stat_handler_(std::move(stat_handler)),
      arena_bytes_(std::clamp(arena_bytes, kMinArenaBytes, kMaxArenaBytes)) {}

ShmRingServer::~ShmRingServer() {
  stop();
}

int ShmRingServer::start() {
  if (running_.load(std::memory_order_acquire)) return 0;
  if (socket_path_.empty() ||
      socket_path_.size() >= sizeof(sockaddr_un::sun_path)) {
    return -EINVAL;
  }
  if (::pipe2(stop_pipe_, O_NONBLOCK | O_CLOEXEC) != 0) {
    return -errno;
  }

  int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    int e = -errno;
    ::close(stop_pipe_[0]);
    ::close(stop_pipe_[1]);
    stop_pipe_[0] = stop_pipe_[1] = -1;
    return e;
  }

  // Clean up stale socket path only if it is an existing Unix socket.
  struct stat st {};
  if (::lstat(socket_path_.c_str(), &st) == 0) {
    if (S_ISSOCK(st.st_mode)) {
      ::unlink(socket_path_.c_str());
    } else {
      ::close(fd);
      ::close(stop_pipe_[0]);
      ::close(stop_pipe_[1]);
      stop_pipe_[0] = stop_pipe_[1] = -1;
      return -EEXIST;
    }
  }

  struct sockaddr_un addr {};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, socket_path_.data(), socket_path_.size());

  mode_t old_umask = ::umask(0177);
  int br = ::bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr));
  int bind_err = errno;
  ::umask(old_umask);
  if (br != 0) {
    ::close(fd);
    ::close(stop_pipe_[0]);
    ::close(stop_pipe_[1]);
    stop_pipe_[0] = stop_pipe_[1] = -1;
    return -bind_err;
  }
  (void)::chmod(socket_path_.c_str(), 0600);
  if (::listen(fd, 16) != 0) {
    int e = -errno;
    ::close(fd);
    ::unlink(socket_path_.c_str());
    ::close(stop_pipe_[0]);
    ::close(stop_pipe_[1]);
    stop_pipe_[0] = stop_pipe_[1] = -1;
    return e;
  }

  listen_fd_ = fd;
  stopping_.store(false, std::memory_order_release);
  running_.store(true, std::memory_order_release);
  accept_thread_ = std::thread([this]() { accept_loop(); });
  LOG_INFO("3FS USRBIO-style SHM ring server listening on ` (arena=` MiB)",
           socket_path_, arena_bytes_ / (1024ULL * 1024));
  return 0;
}

void ShmRingServer::stop() {
  if (!running_.exchange(false, std::memory_order_acq_rel)) return;
  stopping_.store(true, std::memory_order_release);
  if (stop_pipe_[1] >= 0) {
    char b = 1;
    ssize_t w = ::write(stop_pipe_[1], &b, 1);
    (void)w;
  }
  if (accept_thread_.joinable()) {
    accept_thread_.join();
  }
  std::vector<std::shared_ptr<Session>> to_join;
  {
    std::lock_guard<std::mutex> lk(sessions_mu_);
    to_join = std::move(sessions_);
    sessions_.clear();
  }
  for (auto &s : to_join) {
    if (s->map_ptr && s->map_ptr != MAP_FAILED) {
      auto *hdr = static_cast<Ossfs2ShmRingHeader *>(s->map_ptr);
      atomic_store_rel(&hdr->server_alive, 0);
    }
    if (s->sq_efd >= 0) {
      uint64_t one = 1;
      ssize_t w = ::write(s->sq_efd, &one, sizeof(one));
      (void)w;
    }
    if (s->cq_efd >= 0) {
      uint64_t one = 1;
      ssize_t w = ::write(s->cq_efd, &one, sizeof(one));
      (void)w;
    }
    if (s->worker.joinable()) s->worker.join();
    if (s->map_ptr && s->map_ptr != MAP_FAILED) {
      ::munmap(s->map_ptr, s->map_size);
    }
    if (s->client_fd >= 0) ::close(s->client_fd);
    if (s->shm_fd >= 0) ::close(s->shm_fd);
    if (s->sq_efd >= 0) ::close(s->sq_efd);
    if (s->cq_efd >= 0) ::close(s->cq_efd);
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
  if (!socket_path_.empty()) {
    ::unlink(socket_path_.c_str());
  }
}

void ShmRingServer::reap_finished_sessions() {
  std::lock_guard<std::mutex> lk(sessions_mu_);
  for (auto it = sessions_.begin(); it != sessions_.end();) {
    if ((*it)->done.load(std::memory_order_acquire)) {
      if ((*it)->worker.joinable()) (*it)->worker.join();
      if ((*it)->map_ptr && (*it)->map_ptr != MAP_FAILED) {
        ::munmap((*it)->map_ptr, (*it)->map_size);
      }
      if ((*it)->client_fd >= 0) ::close((*it)->client_fd);
      if ((*it)->shm_fd >= 0) ::close((*it)->shm_fd);
      if ((*it)->sq_efd >= 0) ::close((*it)->sq_efd);
      if ((*it)->cq_efd >= 0) ::close((*it)->cq_efd);
      it = sessions_.erase(it);
    } else {
      ++it;
    }
  }
}

void ShmRingServer::accept_loop() {
  photon::block_all_signal();
  while (!stopping_.load(std::memory_order_acquire)) {
    struct pollfd pfds[2] {};
    pfds[0].fd = listen_fd_;
    pfds[0].events = POLLIN;
    pfds[1].fd = stop_pipe_[0];
    pfds[1].events = POLLIN;
    int r = ::poll(pfds, 2, 200);
    if (r <= 0) {
      reap_finished_sessions();
      continue;
    }
    if (pfds[1].revents & POLLIN) break;
    if (pfds[0].revents & POLLIN) {
      while (!stopping_.load(std::memory_order_acquire)) {
        int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
        if (cfd < 0) {
          if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
          break;
        }
        reap_finished_sessions();
        handle_new_client(cfd);
      }
    }
  }
}

void ShmRingServer::handle_new_client(int client_fd) {
  // Enforce same-UID (or root) peer credentials before handing out memfd.
  struct ucred cred {};
  socklen_t clen = sizeof(cred);
  if (::getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
      (cred.uid != ::geteuid() && cred.uid != 0)) {
    ::close(client_fd);
    return;
  }

  {
    std::lock_guard<std::mutex> lk(sessions_mu_);
    if (sessions_.size() >= kMaxSessions) {
      ::close(client_fd);
      return;
    }
  }

  const size_t hdr_aligned =
      (sizeof(Ossfs2ShmRingHeader) + 4095ULL) & ~4095ULL;
  const size_t total_map = hdr_aligned + arena_bytes_;
  int shm_fd = create_shm_memfd(total_map);
  int sq_efd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  int cq_efd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (shm_fd < 0 || sq_efd < 0 || cq_efd < 0) {
    if (shm_fd >= 0) ::close(shm_fd);
    if (sq_efd >= 0) ::close(sq_efd);
    if (cq_efd >= 0) ::close(cq_efd);
    ::close(client_fd);
    return;
  }

  void *map_ptr = ::mmap(nullptr, total_map, PROT_READ | PROT_WRITE, MAP_SHARED,
                         shm_fd, 0);
  if (map_ptr == MAP_FAILED) {
    ::close(shm_fd);
    ::close(sq_efd);
    ::close(cq_efd);
    ::close(client_fd);
    return;
  }

  std::memset(map_ptr, 0, hdr_aligned);
  auto *hdr = static_cast<Ossfs2ShmRingHeader *>(map_ptr);
  hdr->magic = OSSFS2_SHM_RING_MAGIC;
  hdr->version = OSSFS2_SHM_RING_VERSION;
  hdr->ring_cap = OSSFS2_SHM_RING_CAP;
  hdr->arena_offset = static_cast<uint32_t>(hdr_aligned);
  hdr->arena_size = arena_bytes_;
  atomic_store_rel(&hdr->server_alive, 1);

  Ossfs2ShmHandshake hs {};
  hs.magic = OSSFS2_SHM_RING_MAGIC;
  hs.version = OSSFS2_SHM_RING_VERSION;
  hs.total_map_size = total_map;
  if (!send_handshake_fds(client_fd, hs, shm_fd, sq_efd, cq_efd)) {
    ::munmap(map_ptr, total_map);
    ::close(shm_fd);
    ::close(sq_efd);
    ::close(cq_efd);
    ::close(client_fd);
    return;
  }

  auto sess = std::make_shared<Session>();
  sess->client_fd = client_fd;
  sess->shm_fd = shm_fd;
  sess->sq_efd = sq_efd;
  sess->cq_efd = cq_efd;
  sess->map_ptr = map_ptr;
  sess->map_size = total_map;

  std::lock_guard<std::mutex> lk(sessions_mu_);
  sessions_.push_back(sess);
  sess->worker = std::thread([this, sess]() { run_session(sess); });
}

void ShmRingServer::run_session(std::shared_ptr<Session> sess) {
  // Initialize a single Photon vCPU once for this session worker thread so
  // cache misses reuse the session vCPU & store without spawning an OS thread
  // per miss (H19).
  photon::block_all_signal();
  const bool photon_ok =
      (photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE) == 0);
  DEFER({
    if (session_cleanup_) session_cleanup_();
    if (photon_ok) photon::fini();
  });

  active_sessions_.fetch_add(1, std::memory_order_relaxed);
  auto *hdr = static_cast<Ossfs2ShmRingHeader *>(sess->map_ptr);
  uint8_t *arena =
      static_cast<uint8_t *>(sess->map_ptr) + hdr->arena_offset;
  const uint64_t arena_sz = hdr->arena_size;

  bool client_dead = false;
  while (!stopping_.load(std::memory_order_acquire) && !client_dead) {
    uint32_t head = atomic_load_acq(&hdr->sq_head);
    uint32_t tail = atomic_load_acq(&hdr->sq_tail);
    if (head == tail) {
      struct pollfd pfds[3] {};
      pfds[0].fd = sess->sq_efd;
      pfds[0].events = POLLIN;
      pfds[1].fd = sess->client_fd;
      pfds[1].events = POLLIN | POLLHUP | POLLERR;
      pfds[2].fd = stop_pipe_[0];
      pfds[2].events = POLLIN;
      int r = ::poll(pfds, 3, 250);
      if (r < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (r == 0) continue;
      if (pfds[2].revents & POLLIN) break;
      if (pfds[1].revents & (POLLHUP | POLLERR)) break;
      if (pfds[1].revents & POLLIN) {
        char dummy[16];
        ssize_t n = ::recv(sess->client_fd, dummy, sizeof(dummy), MSG_DONTWAIT);
        if (n <= 0) break;
      }
      if (pfds[0].revents & POLLIN) {
        uint64_t val = 0;
        ssize_t n = ::read(sess->sq_efd, &val, sizeof(val));
        (void)n;
      }
      head = atomic_load_acq(&hdr->sq_head);
      tail = atomic_load_acq(&hdr->sq_tail);
    }

    uint32_t completed_in_batch = 0;
    while (head != tail && !stopping_.load(std::memory_order_acquire)) {
      const Ossfs2ShmSqe &sqe = hdr->sq[head & OSSFS2_SHM_RING_MASK];
      // Copy SQE fields locally before advancing sq_head.
      uint64_t user_data = sqe.user_data;
      uint64_t offset = sqe.offset;
      uint32_t length = sqe.length;
      uint32_t arena_off = sqe.arena_offset;
      uint16_t op = sqe.op;
      uint32_t plen = std::min<uint32_t>(sqe.path_len, OSSFS2_SHM_MAX_PATH - 1);
      std::string path(sqe.path, plen);

      head++;
      atomic_store_rel(&hdr->sq_head, head);

      int64_t res = -ENOTSUP;
      if (op == OSSFS2_SHM_OP_PING) {
        res = 0;
      } else if (op == OSSFS2_SHM_OP_STAT) {
        res = stat_handler_ ? stat_handler_(path) : -ENOTSUP;
      } else if (op == OSSFS2_SHM_OP_READ) {
        if (length == 0) {
          res = 0;
        } else if (static_cast<uint64_t>(arena_off) +
                       static_cast<uint64_t>(length) >
                   arena_sz) {
          res = -EINVAL;
        } else if (!read_handler_) {
          res = -ENOTSUP;
        } else {
          res = read_handler_(path, offset, arena + arena_off, length);
          if (res > 0) {
            total_bytes_.fetch_add(static_cast<uint64_t>(res),
                                   std::memory_order_relaxed);
            atomic_add_rel64(&hdr->total_bytes, static_cast<uint64_t>(res));
          }
        }
      }

      total_ops_.fetch_add(1, std::memory_order_relaxed);
      atomic_add_rel64(&hdr->total_ops, 1);

      // Wait briefly if CQ is full before publishing completion, polling
      // client_fd for disconnect so a crashed client cannot trap this worker
      // and leak its memfd slot indefinitely (H19).
      uint32_t cq_tail = atomic_load_acq(&hdr->cq_tail);
      while ((cq_tail - atomic_load_acq(&hdr->cq_head)) >= OSSFS2_SHM_RING_CAP &&
             !stopping_.load(std::memory_order_acquire)) {
        struct pollfd cpfd {};
        cpfd.fd = sess->client_fd;
        cpfd.events = POLLIN | POLLHUP | POLLERR;
        int cr = ::poll(&cpfd, 1, 1);
        if (cr > 0) {
          if (cpfd.revents & (POLLHUP | POLLERR | POLLNVAL)) {
            client_dead = true;
            break;
          }
          if (cpfd.revents & POLLIN) {
            char dummy[16];
            ssize_t cn = ::recv(sess->client_fd, dummy, sizeof(dummy),
                                MSG_PEEK | MSG_DONTWAIT);
            if (cn == 0 ||
                (cn < 0 && errno != EAGAIN && errno != EWOULDBLOCK &&
                 errno != EINTR)) {
              client_dead = true;
              break;
            }
          }
        }
      }
      if (client_dead || stopping_.load(std::memory_order_acquire)) break;

      Ossfs2ShmCqe &cqe = hdr->cq[cq_tail & OSSFS2_SHM_RING_MASK];
      cqe.user_data = user_data;
      cqe.result = res;
      cqe.arena_offset = arena_off;
      cqe.reserved = 0;
      atomic_store_rel(&hdr->cq_tail, cq_tail + 1);
      completed_in_batch++;
    }

    if (completed_in_batch > 0) {
      uint64_t one = 1;
      ssize_t w = ::write(sess->cq_efd, &one, sizeof(one));
      (void)w;
    }
  }

  atomic_store_rel(&hdr->server_alive, 0);
  uint64_t one = 1;
  ssize_t w = ::write(sess->cq_efd, &one, sizeof(one));
  (void)w;
  active_sessions_.fetch_sub(1, std::memory_order_relaxed);
  sess->done.store(true, std::memory_order_release);
}

}  // namespace clouddrive
}  // namespace OssFileSystem

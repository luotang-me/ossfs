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
#include <poll.h>
#include <pthread.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#include "common/uds_path_util.h"
#include "common/utils.h"

namespace OssFileSystem {

// P56 (P0-B05): Persistent multi-threaded control worker eliminating fork/exec
// storms under 100+ concurrent container mounts, with `MSG_PEEK|MSG_DONTWAIT`
// `is_peer_closed()` cancellation detection (inspired by ByteFuse
// tools/control_worker.{h,cc}).
class ControlWorker {
 public:
  using CancelCheckFn = std::function<bool()>;
  using RequestHandler =
      std::function<std::string(const std::string &req_line,
                                const CancelCheckFn &is_peer_closed)>;

  ControlWorker(std::string uds_path, size_t num_workers = 4,
                RequestHandler handler = nullptr)
      : uds_path_(std::move(uds_path)),
        num_workers_(num_workers > 0 ? num_workers : 2),
        handler_(std::move(handler)) {}

  ~ControlWorker() { stop(); }

  ControlWorker(const ControlWorker &) = delete;
  ControlWorker &operator=(const ControlWorker &) = delete;

  // P74 (G71-P0-29): Half-close-safe peer disconnect check matching
  // `uds_peer_closed()` (`poll(events=0)` checking `POLLHUP|POLLERR|POLLNVAL`),
  // so clients using `shutdown(SHUT_WR)` (nc/socat) still receive their full
  // reply instead of being prematurely dropped!
  static bool is_peer_closed(int fd) {
    if (fd < 0) return true;
    struct pollfd pfd {};
    pfd.fd = fd;
    pfd.events = 0;
    int r = ::poll(&pfd, 1, 0);
    if (r < 0) return errno != EINTR;
    if (r == 0) return false;
    return (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0;
  }

  struct TimingStats {
    uint64_t requests = 0;
    uint64_t total_queue_wait_us = 0;
    uint64_t max_queue_wait_us = 0;
    uint64_t last_queue_wait_us = 0;
    uint64_t total_execution_us = 0;
    uint64_t max_execution_us = 0;
    uint64_t last_execution_us = 0;
  };

  static constexpr size_t kMaxPendingFds = 256;

  int start() {
    if (running_.load(std::memory_order_acquire)) return 0;
    // P59 (N-P0-23) + P66 (G63-P0-30): Verified flock (fail-closed) preventing
    // racing control-worker instances from unlinking each other's live UDS.
    lock_path_ = uds_path_ + ".lock";
    lock_fd_ = open_or_create_with_flock_verified(lock_path_, 0600, 0);
    if (lock_fd_ < 0) {
      return (errno == EWOULDBLOCK || errno == EAGAIN) ? -EADDRINUSE : -errno;
    }
    listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (listen_fd_ < 0) {
      int err = -errno;
      if (lock_fd_ >= 0) {
        ::close(lock_fd_);
        lock_fd_ = -1;
      }
      return err;
    }
    int br = bind_uds_socket_long_path(listen_fd_, uds_path_, true);
    if (br < 0) {
      ::close(listen_fd_);
      listen_fd_ = -1;
      if (lock_fd_ >= 0) {
        ::close(lock_fd_);
        lock_fd_ = -1;
      }
      return br;
    }
    (void)::chmod(uds_path_.c_str(), 0600);
    have_bound_st_ = (::lstat(uds_path_.c_str(), &bound_st_) == 0);
    if (::listen(listen_fd_, 128) != 0) {
      int err = -errno;
      ::close(listen_fd_);
      listen_fd_ = -1;
      (void)::unlink(uds_path_.c_str());
      if (lock_fd_ >= 0) {
        ::close(lock_fd_);
        lock_fd_ = -1;
      }
      return err;
    }
    running_.store(true, std::memory_order_release);
    try {
      workers_.reserve(num_workers_);
      for (size_t i = 0; i < num_workers_; ++i) {
        workers_.emplace_back(&ControlWorker::worker_loop, this);
      }
      accept_thread_ = std::thread(&ControlWorker::accept_loop, this);
    } catch (const std::system_error &e) {
      stop();
      int err = e.code().value();
      return err > 0 ? -err : -EAGAIN;
    }
    return 0;
  }

  void stop() {
    if (!running_.exchange(false, std::memory_order_acq_rel)) return;
    cv_.notify_all();
    if (accept_thread_.joinable()) accept_thread_.join();
    for (auto &w : workers_) {
      if (w.joinable()) w.join();
    }
    workers_.clear();
    {
      std::lock_guard<std::mutex> lk(mu_);
      while (!pending_fds_.empty()) {
        ::close(pending_fds_.front().fd);
        pending_fds_.pop_front();
      }
    }
    if (listen_fd_ >= 0) {
      ::close(listen_fd_);
      listen_fd_ = -1;
    }
    if (!uds_path_.empty()) {
      if (have_bound_st_) {
        struct stat cur_st {};
        if (::lstat(uds_path_.c_str(), &cur_st) == 0 &&
            cur_st.st_dev == bound_st_.st_dev &&
            cur_st.st_ino == bound_st_.st_ino) {
          (void)::unlink(uds_path_.c_str());
        }
      } else {
        (void)::unlink(uds_path_.c_str());
      }
    }
    if (lock_fd_ >= 0) {
      // P66 (G63-P0-30): NEVER unlink the lockfile inode (breaks flock mutual exclusion).
      ::close(lock_fd_);
      lock_fd_ = -1;
    }
  }

  uint64_t requests_handled() const {
    return requests_handled_.load(std::memory_order_relaxed);
  }
  uint64_t peer_cancelled_count() const {
    return peer_cancelled_.load(std::memory_order_relaxed);
  }
  TimingStats timing_stats() const {
    TimingStats ts;
    ts.requests = requests_handled_.load(std::memory_order_relaxed);
    ts.total_queue_wait_us =
        total_queue_wait_us_.load(std::memory_order_relaxed);
    ts.max_queue_wait_us = max_queue_wait_us_.load(std::memory_order_relaxed);
    ts.last_queue_wait_us = last_queue_wait_us_.load(std::memory_order_relaxed);
    ts.total_execution_us = total_execution_us_.load(std::memory_order_relaxed);
    ts.max_execution_us = max_execution_us_.load(std::memory_order_relaxed);
    ts.last_execution_us = last_execution_us_.load(std::memory_order_relaxed);
    return ts;
  }

 private:
  struct PendingConn {
    int fd = -1;
    uint64_t enqueue_us = 0;
  };

  static uint64_t steady_now_us() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  static void update_atomic_max(std::atomic<uint64_t> &target, uint64_t val) {
    uint64_t cur = target.load(std::memory_order_relaxed);
    while (val > cur &&
           !target.compare_exchange_weak(cur, val, std::memory_order_relaxed,
                                         std::memory_order_relaxed)) {
    }
  }

  static void send_all_nosignal(int fd, const char *data, size_t len,
                                int extra_flags = 0) {
    size_t off = 0;
    while (off < len) {
      ssize_t wn = ::send(fd, data + off, len - off, MSG_NOSIGNAL | extra_flags);
      if (wn < 0 && errno == EINTR) continue;
      if (wn <= 0) break;
      off += static_cast<size_t>(wn);
    }
  }

  void accept_loop() {
#ifdef __linux__
    (void)::pthread_setname_np(::pthread_self(), "ossfs2-ctl-acc");
#endif
    while (running_.load(std::memory_order_acquire)) {
      struct pollfd pfd { listen_fd_, POLLIN, 0 };
      int pr = ::poll(&pfd, 1, 50);
      if (pr <= 0) continue;
      int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
      if (cfd < 0) continue;
      {
        bool peer_ok = false;
#ifdef SO_PEERCRED
        struct ucred cred {};
        socklen_t clen = sizeof(cred);
        if (::getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0 &&
            clen == sizeof(cred)) {
          const uid_t self_uid = ::geteuid();
          peer_ok = (cred.uid == 0 || cred.uid == self_uid);
        }
#endif
        // P66 (G63-P0-30): Fail CLOSED if SO_PEERCRED fails or UID mismatches.
        if (!peer_ok) {
          const char denied[] = "ERROR unauthorized\n";
          send_all_nosignal(cfd, denied, sizeof(denied) - 1, MSG_DONTWAIT);
          ::close(cfd);
          continue;
        }
      }
      bool overloaded = false;
      {
        std::lock_guard<std::mutex> lk(mu_);
        if (pending_fds_.size() >= kMaxPendingFds) {
          overloaded = true;
        } else {
          pending_fds_.push_back(PendingConn{cfd, steady_now_us()});
        }
      }
      if (overloaded) {
        const char ov[] = "ERROR overloaded\n";
        send_all_nosignal(cfd, ov, sizeof(ov) - 1, MSG_DONTWAIT);
        ::close(cfd);
        continue;
      }
      cv_.notify_one();
    }
  }

  void worker_loop() {
#ifdef __linux__
    (void)::pthread_setname_np(::pthread_self(), "ossfs2-ctl-wrk");
#endif
    while (true) {
      PendingConn conn;
      {
        std::unique_lock<std::mutex> lk(mu_);
        cv_.wait(lk, [&]() {
          return !running_.load(std::memory_order_acquire) ||
                 !pending_fds_.empty();
        });
        if (!running_.load(std::memory_order_acquire) && pending_fds_.empty()) {
          break;
        }
        conn = pending_fds_.front();
        pending_fds_.pop_front();
      }
      const uint64_t deq_us = steady_now_us();
      const uint64_t qwait_us =
          (deq_us >= conn.enqueue_us) ? (deq_us - conn.enqueue_us) : 0;
      total_queue_wait_us_.fetch_add(qwait_us, std::memory_order_relaxed);
      last_queue_wait_us_.store(qwait_us, std::memory_order_relaxed);
      update_atomic_max(max_queue_wait_us_, qwait_us);

      handle_client(conn.fd);
      ::close(conn.fd);
    }
  }

  void handle_client(int cfd) {
    struct timeval snd_tv {};
    snd_tv.tv_sec = 5;
    snd_tv.tv_usec = 0;
    (void)::setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &snd_tv, sizeof(snd_tv));

    std::string req;
    char buf[1024];
    while (req.size() < 65536) {
      struct pollfd pfd { cfd, POLLIN, 0 };
      int pr = ::poll(&pfd, 1, 2000);
      if (pr <= 0) break;
      ssize_t rn = ::read(cfd, buf, sizeof(buf));
      if (rn < 0 && errno == EINTR) continue;
      if (rn <= 0) break;
      req.append(buf, static_cast<size_t>(rn));
      if (req.find('\n') != std::string::npos) break;
    }
    while (!req.empty() && (req.back() == '\n' || req.back() == '\r')) {
      req.pop_back();
    }
    if (req.empty()) return;

    auto cancel_fn = [this, cfd]() -> bool {
      if (is_peer_closed(cfd)) {
        peer_cancelled_.fetch_add(1, std::memory_order_relaxed);
        return true;
      }
      return false;
    };

    const uint64_t exec_start_us = steady_now_us();
    std::string resp = handler_ ? handler_(req, cancel_fn) : std::string("OK");
    const uint64_t exec_end_us = steady_now_us();
    const uint64_t exec_us =
        (exec_end_us >= exec_start_us) ? (exec_end_us - exec_start_us) : 0;
    total_execution_us_.fetch_add(exec_us, std::memory_order_relaxed);
    last_execution_us_.store(exec_us, std::memory_order_relaxed);
    update_atomic_max(max_execution_us_, exec_us);

    if (!is_peer_closed(cfd)) {
      resp.push_back('\n');
      send_all_nosignal(cfd, resp.data(), resp.size());
    } else {
      peer_cancelled_.fetch_add(1, std::memory_order_relaxed);
    }
    requests_handled_.fetch_add(1, std::memory_order_relaxed);
  }

  std::string uds_path_;
  std::string lock_path_;
  size_t num_workers_;
  RequestHandler handler_;
  int listen_fd_ = -1;
  int lock_fd_ = -1;
  struct stat bound_st_{};
  bool have_bound_st_ = false;
  std::atomic<bool> running_{false};
  std::atomic<uint64_t> requests_handled_{0};
  std::atomic<uint64_t> peer_cancelled_{0};
  std::atomic<uint64_t> total_queue_wait_us_{0};
  std::atomic<uint64_t> max_queue_wait_us_{0};
  std::atomic<uint64_t> last_queue_wait_us_{0};
  std::atomic<uint64_t> total_execution_us_{0};
  std::atomic<uint64_t> max_execution_us_{0};
  std::atomic<uint64_t> last_execution_us_{0};
  std::mutex mu_;
  std::condition_variable cv_;
  std::deque<PendingConn> pending_fds_;
  std::thread accept_thread_;
  std::vector<std::thread> workers_;
};

using ControlWorkerServer = ControlWorker;

}  // namespace OssFileSystem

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
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "bypass/ossfs2_shm_ring.h"

namespace OssFileSystem {
namespace clouddrive {

// DeepSeek 3FS USRBIO-style shared-memory submission/completion ring server
// (P1-4). Clients connect over a mode-0600 AF_UNIX socket, receive a private
// memfd ring + data arena + sq/cq eventfds via SCM_RIGHTS, and issue batched
// zero-copy READ/STAT requests bypassing /dev/fuse completely (working for both
// disk-cached and uncached/RAM-cached objects).
class ShmRingServer {
 public:
  // Read handler fills dst[0..len) with bytes from [offset, offset+len) of
  // path. Returns bytes read (>= 0) or negative errno.
  using ReadHandler =
      std::function<ssize_t(std::string_view path, uint64_t offset, void *dst,
                            size_t len)>;
  // Stat handler returns file size (>= 0) or negative errno.
  using StatHandler = std::function<int64_t(std::string_view path)>;

  ShmRingServer(std::string socket_path, ReadHandler read_handler,
                StatHandler stat_handler,
                size_t arena_bytes = 8ULL * 1024 * 1024);
  ~ShmRingServer();

  ShmRingServer(const ShmRingServer &) = delete;
  ShmRingServer &operator=(const ShmRingServer &) = delete;

  int start();
  void stop();
  void set_session_cleanup(std::function<void()> cb) {
    session_cleanup_ = std::move(cb);
  }

  bool running() const {
    return running_.load(std::memory_order_acquire);
  }
  const std::string &socket_path() const {
    return socket_path_;
  }
  uint64_t total_ops() const {
    return total_ops_.load(std::memory_order_relaxed);
  }
  uint64_t total_bytes() const {
    return total_bytes_.load(std::memory_order_relaxed);
  }
  uint64_t active_sessions() const {
    return active_sessions_.load(std::memory_order_relaxed);
  }

 private:
  struct Session {
    int client_fd = -1;
    int shm_fd = -1;
    int sq_efd = -1;
    int cq_efd = -1;
    void *map_ptr = nullptr;
    size_t map_size = 0;
    std::atomic<bool> done{false};
    std::thread worker;
  };

  void accept_loop();
  void handle_new_client(int client_fd);
  void run_session(std::shared_ptr<Session> sess);
  void reap_finished_sessions();

  std::string socket_path_;
  ReadHandler read_handler_;
  StatHandler stat_handler_;
  std::function<void()> session_cleanup_;
  size_t arena_bytes_;
  int listen_fd_ = -1;
  int stop_pipe_[2] = {-1, -1};
  std::atomic<bool> stopping_{false};
  std::atomic<bool> running_{false};
  std::atomic<uint64_t> total_ops_{0};
  std::atomic<uint64_t> total_bytes_{0};
  std::atomic<uint64_t> active_sessions_{0};
  std::thread accept_thread_;
  std::mutex sessions_mu_;
  std::vector<std::shared_ptr<Session>> sessions_;
};

}  // namespace clouddrive
}  // namespace OssFileSystem

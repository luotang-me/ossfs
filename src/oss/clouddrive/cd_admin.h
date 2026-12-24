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
#include <csignal>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace OssFileSystem {
namespace clouddrive {

// Async-signal-safe SIGHUP cache-forget epoch counter.
// Calling signal_clouddrive_cache_forget() from a SIGHUP handler increments
// the epoch; each CloudDriveShared mount detects the bump and forgets its
// cached metadata / download URLs without doing non-signal-safe work inside
// the signal handler.
void signal_clouddrive_cache_forget() noexcept;
uint64_t clouddrive_cache_forget_epoch() noexcept;

// Lightweight Unix Domain Socket (AF_UNIX, mode 0600) control plane for live
// operational commands (`ossfs2 admin --socket <path> <cmd> ...`):
//   cd-status
//   cd-forget [path]
//   cd-refresh [path]
//   cd-poll-now
//   cd-queue
//   cd-resolve-conflict <entry_id> <discard|retry>
//   cd-read-cache-purge
//   cd-versions <path>
//   cd-restore-version <path> <version_id>
//   cd-empty-trash
//   cd-untrash <item_id>
//   help
class CloudDriveAdminServer {
 public:
  using CommandHandler = std::function<std::string(std::string_view)>;

  CloudDriveAdminServer(std::string socket_path, CommandHandler handler);
  ~CloudDriveAdminServer();

  CloudDriveAdminServer(const CloudDriveAdminServer &) = delete;
  CloudDriveAdminServer &operator=(const CloudDriveAdminServer &) = delete;

  int start();
  void stop();
  bool running() const {
    return running_.load(std::memory_order_acquire);
  }
  const std::string &socket_path() const {
    return socket_path_;
  }

 private:
  void serve_loop();
  void handle_client(int client_fd);

  std::string socket_path_;
  CommandHandler handler_;
  int listen_fd_ = -1;
  dev_t sock_dev_ = 0;
  ino_t sock_ino_ = 0;
  int stop_pipe_[2] = {-1, -1};
  std::atomic<bool> stopping_{false};
  std::atomic<bool> running_{false};
  std::thread worker_;
  struct ClientFdSlot {
    std::mutex mu;
    int fd = -1;
    explicit ClientFdSlot(int f) : fd(f) {}
    void shutdown_if_open();
    void close_once();
  };
  struct ClientWorker {
    std::shared_ptr<ClientFdSlot> fd_slot;
    std::shared_ptr<std::atomic<bool>> done;
    std::thread th;
  };
  std::mutex clients_mu_;
  std::vector<ClientWorker> client_workers_;
};

// Client helper: sends a single command line over AF_UNIX to socket_path and
// reads the full response into *response_out. Returns 0 or negative errno.
int send_admin_command(const std::string &socket_path,
                       std::string_view cmd_line, std::string *response_out,
                       int timeout_ms = 30000);

}  // namespace clouddrive
}  // namespace OssFileSystem

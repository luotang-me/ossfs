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
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <thread>

namespace OssFileSystem {
namespace clouddrive {

struct SocketIoOptions {
  bool tls_verify = true;
  std::string ca_file;
  uint64_t reconnect_base_ms = 1000;
  uint64_t reconnect_max_ms = 60000;
  uint64_t connect_timeout_ms = 15000;
};

// Converts an HTTP(S) Microsoft Graph Socket.IO notificationUrl into a
// WebSocket URL carrying EIO=4&transport=websocket.
std::string build_socketio_ws_url(std::string_view notification_url);

// Computes RFC 6455 Sec-WebSocket-Accept for a client Sec-WebSocket-Key.
std::string compute_websocket_accept_key(std::string_view client_key);

// Lightweight, zero-external-dependency RFC 6455 WebSocket + Engine.IO v4 /
// Socket.IO v4 push notification client (for Microsoft Graph
// /root/subscriptions/socketIo). Runs on a dedicated background thread with a
// poll() stop pipe so stop() returns promptly with zero leaks.
class SocketIoPushClient {
 public:
  using EndpointProvider = std::function<std::string()>;
  using NotificationCallback = std::function<void(std::string_view payload)>;

  SocketIoPushClient(EndpointProvider endpoint_provider,
                     NotificationCallback on_notification,
                     SocketIoOptions opts = {});
  ~SocketIoPushClient();

  SocketIoPushClient(const SocketIoPushClient &) = delete;
  SocketIoPushClient &operator=(const SocketIoPushClient &) = delete;

  int start();
  void stop();

  bool running() const {
    return running_.load(std::memory_order_acquire);
  }
  bool connected() const {
    return connected_.load(std::memory_order_acquire);
  }
  uint64_t notifications_received() const {
    return notifications_received_.load(std::memory_order_acquire);
  }
  uint64_t reconnect_count() const {
    return reconnects_.load(std::memory_order_acquire);
  }

 private:
  void run_loop();
  bool wait_stop_or_ms(uint64_t ms);
  bool run_single_session(const std::string &ws_url);

  EndpointProvider endpoint_provider_;
  NotificationCallback on_notification_;
  SocketIoOptions opts_;
  int stop_pipe_[2] = {-1, -1};
  std::atomic<bool> stopping_{false};
  std::atomic<bool> running_{false};
  std::atomic<bool> connected_{false};
  std::atomic<uint64_t> notifications_received_{0};
  std::atomic<uint64_t> reconnects_{0};
  std::thread worker_;
};

}  // namespace clouddrive
}  // namespace OssFileSystem

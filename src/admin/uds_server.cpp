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

#include "uds_server.h"

#include <photon/net/http/client.h>
#include <photon/thread/thread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <iostream>

#include "common/logger.h"
#include "common/utils.h"

namespace OssFileSystem {
namespace Admin {

static const uint32_t kUdsRecvSize = 1024;
static const uint32_t kUdsMessageLengthSize = 10;
static const size_t kMaxUdsRequestBytes = 64U * 1024U;
static const size_t kMaxUdsResponseBytes = 4U * 1024U * 1024U;
static const uint64_t kUdsIoTimeoutUs = 5ULL * 1000 * 1000;  // 5s
static const std::string kUdsDir = "/run/ossfs2";

// Context structure to hold the process function on the heap.
// This fixes a use-after-free bug where Photon's Delegate only stores
// the address of the handler lambda, which becomes invalid after
// create_uds_server returns.
struct UdsHandlerContext {
  std::function<std::string(std::string_view, std::string_view)> process;
  std::atomic<int> active_conns{0};
  std::atomic<bool> stopping{false};
};

// Static pointer to the context. Since each process has only one UDS server
// and create/destroy are called in the same thread, no lock is needed.
static UdsHandlerContext *g_uds_context = nullptr;

std::string generate_uds_path_from_pid(pid_t pid) {
  if (pid == 0) return "";
  return join_paths(kUdsDir, "ossfs2_uds_" + std::to_string(pid) + ".sock");
}

static bool send_exact(photon::net::ISocketStream *sock, const char *data,
                       size_t len) {
  size_t sent = 0;
  while (sent < len) {
    ssize_t n = sock->send(data + sent, len - sent);
    if (n <= 0) return false;
    sent += static_cast<size_t>(n);
  }
  return true;
}

static bool recv_exact(photon::net::ISocketStream *sock, char *buf,
                       size_t len) {
  size_t got = 0;
  while (got < len) {
    ssize_t n = sock->recv(buf + got, len - got);
    if (n <= 0) return false;
    got += static_cast<size_t>(n);
  }
  return true;
}

static bool send_message(photon::net::ISocketStream *sock,
                         const std::string &data) {
  std::string length = std::to_string(data.size());
  if (length.size() > kUdsMessageLengthSize) return false;
  length += std::string(kUdsMessageLengthSize - length.size(), '\0');
  if (!send_exact(sock, length.c_str(), length.size())) return false;
  return send_exact(sock, data.c_str(), data.size());
}

static bool recv_message(photon::net::ISocketStream *sock, std::string &output,
                         size_t max_len, bool allow_empty = false) {
  output.clear();
  char length_buf[kUdsMessageLengthSize + 1] = {0};
  if (!recv_exact(sock, length_buf, kUdsMessageLengthSize)) {
    return false;
  }

  size_t digits = 0;
  while (digits < kUdsMessageLengthSize && length_buf[digits] != '\0') {
    if (length_buf[digits] < '0' || length_buf[digits] > '9') {
      return false;
    }
    ++digits;
  }
  if (digits == 0) return false;

  char *endp = nullptr;
  errno = 0;
  unsigned long long parsed = std::strtoull(length_buf, &endp, 10);
  if (errno != 0 || endp != length_buf + digits || parsed > max_len) {
    return false;
  }
  if (parsed == 0) {
    return allow_empty;
  }

  size_t remaining = static_cast<size_t>(parsed);
  output.reserve(remaining);
  char buf[kUdsRecvSize];
  while (remaining > 0) {
    size_t want = std::min<size_t>(kUdsRecvSize, remaining);
    ssize_t recv_size = sock->recv(buf, want);
    if (recv_size <= 0) {
      output.clear();
      return false;
    }
    output.append(buf, static_cast<size_t>(recv_size));
    remaining -= static_cast<size_t>(recv_size);
  }
  return true;
}

static int uds_connection_handler(UdsHandlerContext *ctx,
                                  photon::net::ISocketStream *sock) {
  if (!ctx || !sock) return -1;
  ctx->active_conns.fetch_add(1, std::memory_order_acq_rel);
  DEFER(ctx->active_conns.fetch_sub(1, std::memory_order_acq_rel));
  if (ctx->stopping.load(std::memory_order_acquire)) return -1;

  sock->timeout(kUdsIoTimeoutUs);
#ifdef SO_PEERCRED
  struct ucred cred {};
  socklen_t cred_len = sizeof(cred);
  if (sock->getsockopt(SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) == 0 &&
      cred_len == sizeof(cred)) {
    const uid_t self_uid = ::geteuid();
    if (cred.uid != 0 && cred.uid != self_uid) {
      LOG_WARN("Reject unauthorized UDS peer uid=` (expected 0 or `)", cred.uid,
               self_uid);
      return -1;
    }
  }
#endif

  std::string input;
  if (!recv_message(sock, input, kMaxUdsRequestBytes, /*allow_empty=*/false)) {
    return -1;
  }

  std::string_view input_view = input;
  std::string_view action, param;
  auto pos = input.find(',');
  if (pos == std::string::npos) {
    action = input_view;
  } else {
    action = input_view.substr(0, pos);
    param = input_view.substr(pos + 1, input.size() - pos - 1);
  }

  std::string output = ctx->process(action, param);
  (void)send_message(sock, output);
  return 0;
}

void send_uds_request(const std::string &uds_path, const std::string &action,
                      const std::string &additional_param,
                      std::string &output) {
  auto client = photon::net::new_uds_client();
  if (client == nullptr) {
    std::cerr << "Failed to new_uds_client" << std::endl;
    return;
  }
  DEFER(delete client);
  client->timeout(kUdsIoTimeoutUs);  // 5s
  auto stream = client->connect(uds_path.c_str(), uds_path.size());
  if (stream == nullptr) {
    std::cerr << "Failed to connect to " << uds_path << std::endl;
    return;
  }
  DEFER(delete stream);
  stream->timeout(kUdsIoTimeoutUs);

  std::string sent_content = action + "," + additional_param;
  if (!send_message(stream, sent_content)) {
    return;
  }

  (void)recv_message(stream, output, kMaxUdsResponseBytes,
                     /*allow_empty=*/true);
}

photon::net::ISocketServer *create_uds_server(
    const std::string &uds_path,
    std::function<std::string(std::string_view, std::string_view)> process) {
  photon::net::ISocketServer *uds_server = nullptr;
  bool ok = false;

  // Allocate context on heap to ensure it outlives this function.
  // Photon's Delegate stores the object address, not a copy, so the
  // object must remain valid for the server's entire lifetime.
  auto *ctx = new UdsHandlerContext{std::move(process)};

  DEFER({
    if (!ok) {
      if (uds_server) delete uds_server;
      delete ctx;
    }
  });

  uds_server = photon::net::new_uds_server();
  if (uds_server == nullptr) {
    LOG_ERROR("Failed to new_uds_server");
    return nullptr;
  }

  ::mkdir(kUdsDir.c_str(), 0755);
  int r = uds_server->bind(uds_path.c_str(), uds_path.size());
  if (r != 0) {
    if (errno == EADDRINUSE) {
      LOG_WARN("Remove UDS file: `", uds_path);
      ::unlink(uds_path.c_str());
      r = uds_server->bind(uds_path.c_str(), uds_path.size());
    }

    if (r != 0) {
      LOG_ERROR("Failed to bind Unix Domain Socket `", uds_path);
      return nullptr;
    }
  }
  (void)::chmod(uds_path.c_str(), 0600);

  // Use static handler with heap-allocated context.
  // Explicitly construct Handler (Delegate) with context pointer and function.
  photon::net::ISocketServer::Handler handler(ctx, uds_connection_handler);
  r = uds_server->set_handler(handler)->listen();
  if (r != 0) {
    LOG_ERROR("Failed to listen to Unix Domain Socket `", uds_path);
    return nullptr;
  }

  // Success: transfer context ownership to global pointer.
  ok = true;
  g_uds_context = ctx;
  return uds_server;
}

void destroy_uds_server(photon::net::ISocketServer *server) {
  if (server) {
    if (g_uds_context) {
      g_uds_context->stopping.store(true, std::memory_order_release);
    }
    server->terminate();
    if (g_uds_context) {
      // Wait for any in-flight UDS handler coroutines to finish before
      // freeing UdsHandlerContext (bounded slightly beyond the 5s socket IO
      // timeout so shutdown can never hang indefinitely).
      for (int i = 0;
           i < 600 &&
           g_uds_context->active_conns.load(std::memory_order_acquire) > 0;
           ++i) {
        photon::thread_usleep(10 * 1000);
      }
      if (g_uds_context->active_conns.load(std::memory_order_acquire) == 0) {
        delete g_uds_context;
      } else {
        LOG_WARN("UDS server still has ` active conn(s) on teardown; skipping ctx delete",
                 g_uds_context->active_conns.load(std::memory_order_acquire));
      }
      g_uds_context = nullptr;
    }
    delete server;
  }
}

}  // namespace Admin
}  // namespace OssFileSystem

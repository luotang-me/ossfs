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

#include "http_server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <photon/net/http/server.h>
#include <photon/thread/thread.h>
#include <sys/socket.h>

#include <cstring>

#include "common/filesystem.h"
#include "common/logger.h"
#include "metric/metrics_server.h"

namespace OssFileSystem {
namespace Admin {

int start_http_server(const std::atomic<bool> &is_stopping,
                      std::string &exposed_ip, uint16_t port) {
  // Validate exposed_ip before binding so typos or "localhost" never silently
  // fall back to 0.0.0.0 and expose /metrics publicly (H22).
  std::string bind_ip = exposed_ip;
  if (bind_ip == "localhost") {
    bind_ip = "127.0.0.1";
  }
  struct in_addr v4 {};
  struct in6_addr v6 {};
  if (bind_ip.empty() ||
      (::inet_pton(AF_INET, bind_ip.c_str(), &v4) != 1 &&
       ::inet_pton(AF_INET6, bind_ip.c_str(), &v6) != 1)) {
    LOG_ERROR("Refusing to bind metrics HTTP server on invalid --metrics_ip=`",
              exposed_ip);
    return -EINVAL;
  }

  // Allocate and register DEFERs so LIFO teardown stops & deletes tcpserver
  // BEFORE server and handler are destroyed (preventing shutdown UAF) (H22).
  Metric::MetricHandler *handler = new Metric::MetricHandler();
  if (!handler) {
    LOG_ERRNO_RETURN(1, -1, "fail to new MetricHandler");
  }
  DEFER(delete handler);

  auto server = photon::net::http::new_http_server();
  if (!server) {
    LOG_ERRNO_RETURN(1, -1, "fail to new_http_server");
  }
  DEFER(delete server);

  auto tcpserver = photon::net::new_tcp_socket_server();
  if (!tcpserver) {
    LOG_ERRNO_RETURN(1, -1, "fail to new_tcp_socket_server");
  }
  DEFER({
    tcpserver->terminate();
    delete tcpserver;
  });

  tcpserver->timeout(1000UL * 1000 * 10);  // 10s
  int reuse = 1;
  if (tcpserver->setsockopt(SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) !=
      0) {
    LOG_WARN("metrics HTTP server setsockopt(SO_REUSEADDR) failed: `",
             strerror(errno));
  }
  if (tcpserver->bind(port, photon::net::IPAddr(bind_ip.c_str())) != 0) {
    LOG_ERROR("metrics HTTP server bind(`:`) failed: `", bind_ip, port,
              strerror(errno));
    return -1;
  }
  if (tcpserver->listen() != 0) {
    LOG_ERROR("metrics HTTP server listen(`:`) failed: `", bind_ip, port,
              strerror(errno));
    return -1;
  }

  server->add_handler(handler);
  tcpserver->set_handler(server->get_connection_handler());
  tcpserver->start_loop();

  while (!is_stopping.load(std::memory_order_acquire)) {
    photon::thread_usleep(200 * 1000);
  }

  LOG_INFO("http server stopped.");
  return 0;
}

}  // namespace Admin
}  // namespace OssFileSystem

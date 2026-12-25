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

#include <stdint.h>

#include <atomic>
#include <functional>
#include <map>
#include <string>
#include <string_view>

#include "common/control_admission.h"

namespace OssFileSystem {
namespace Admin {

struct HttpUdsRequest {
  std::string method;
  std::string target;
  std::string request_id;
  std::string body;
  std::map<std::string, std::string> query_params;
};

struct HttpUdsResponse {
  int status = 200;
  std::string content_type = "application/json";
  std::string body;
};

// P74 (G71-P0-28): Optional server hooks for pool-wide `/v1/metrics` reporting.
struct HttpUdsServerOptions {
  std::function<std::string()> instance_state_cb;
  std::string pool_slice_name = "ossfs2";
  std::string cgroup_root = "/sys/fs/cgroup";
};

using HttpUdsRouteHandler = std::function<HttpUdsResponse(const HttpUdsRequest &)>;

// Parses `?k=v&k2=v2` query parameters from an HTTP request target.
std::map<std::string, std::string> parse_http_query_params(
    std::string_view target);

// Formats controller HTTP-over-UDS Prometheus counters (`http_request_total`,
// `rejected_total`, `inflight`).
std::string format_controller_prometheus_metrics();

int start_http_server(const std::atomic<bool> &is_stopping,
                      std::string &exposed_ip, uint16_t port = 9090);

// P55 (P2-06) + P56 (P0-B02) + P74 (G71-P0-28): HTTP/1.1-over-UDS (`.socket`)
// server for zero-port-conflict Prometheus scraping AND
// `/v1/{mount,umount,switchbackend,metrics}` controller endpoints with
// `X-Request-Id`, query-param parsing, and `ControlAdmissionGate` (409/429/503).
int start_http_uds_server(const std::atomic<bool> &is_stopping,
                          const std::string &uds_path,
                          ControlAdmissionGate *admission = nullptr,
                          HttpUdsRouteHandler custom_handler = nullptr,
                          const HttpUdsServerOptions *opts = nullptr);

// Synchronous HTTP/1.1-over-UDS client helper (supports paths > 107B).
int send_http_uds_request(const std::string &uds_path,
                          const std::string &method,
                          const std::string &target,
                          const std::string &body,
                          const std::string &request_id,
                          HttpUdsResponse *resp_out,
                          int timeout_ms = 5000);

}  // namespace Admin
}  // namespace OssFileSystem

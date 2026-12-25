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

#include <photon/net/socket.h>

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

#include "common/control_admission.h"

namespace OssFileSystem {
namespace Admin {

// P74 (G71-P0-28): Unified ControlAdmissionGate alias delegating to the single
// `OssFileSystem::ControlAdmissionGate` implementation (zero split state).
using ControlAdmissionGate = ::OssFileSystem::ControlAdmissionGate;

// P74 (G71-P0-27): Optional Prometheus metrics provider callback invoked when
// `Admin::UdsServer` receives HTTP/1.1 `GET /metrics` or line-protocol `metrics`.
void set_uds_metrics_callback(std::function<std::string()> cb);

std::string generate_uds_path_from_pid(pid_t pid);

// P31: Adaptive UDS read timeout (>= 30s default, 60s for slow diagnostics).
uint64_t compute_uds_read_timeout_us(std::string_view action);

// P31: Auto-discovers the single active ossfs2 UDS socket in `dir` when `--pid`
// is omitted (returns empty string if 0 or >1 live daemons exist).
std::string discover_single_daemon_uds_path(
    const std::string &dir = "/run/ossfs2");

void send_uds_request(const std::string &uds_path, const std::string &action,
                      const std::string &additional_param, std::string &output);

photon::net::ISocketServer *create_uds_server(
    const std::string &uds_path,
    std::function<std::string(std::string_view, std::string_view)> process);

void destroy_uds_server(photon::net::ISocketServer *server);

}  // namespace Admin
}  // namespace OssFileSystem

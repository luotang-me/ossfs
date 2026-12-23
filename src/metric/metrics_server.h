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

#include <photon/net/http/server.h>

#include <cstdint>
#include <functional>
#include <string>

namespace OssFileSystem {
namespace Metric {

// Registers a dynamic Prometheus metrics provider (e.g. CloudDrive runtime
// gauges). Returns a token that can be passed to unregister_extra_metrics_provider.
uint64_t register_extra_metrics_provider(
    std::function<void(std::string &)> provider);
void unregister_extra_metrics_provider(uint64_t id);

// Renders the Prometheus exposition text served at /metrics.
std::string format_prometheus_metrics();

// P25 (P2-1): Records real FUSE/VirtioFS/S3 op latency into the lock-free
// TlsSampleRing32 -> ShardedLatencyHistogram and MetricSeriesTtlRegistry
// (using compile-time MetricTagSchemaFor sanitization).
void record_fuse_op_latency_us(const char *op, const char *transport,
                               uint64_t latency_us, int err = 0);

class MetricHandler : public photon::net::http::HTTPHandler {
 public:
  void failed_resp(photon::net::http::Response &resp, int result = 404);
  int handle_request(photon::net::http::Request &req,
                     photon::net::http::Response &resp,
                     std::string_view not_used);
};

}  // namespace Metric
}  // namespace OssFileSystem

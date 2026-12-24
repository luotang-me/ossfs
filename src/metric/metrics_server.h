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
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace OssFileSystem {
namespace Metric {

// Registers a dynamic Prometheus metrics provider (e.g. CloudDrive runtime
// gauges). Returns a token that can be passed to unregister_extra_metrics_provider.
uint64_t register_extra_metrics_provider(
    std::function<void(std::string &)> provider);
void unregister_extra_metrics_provider(uint64_t id);

// P47-10: Lightweight snapshot structs + registration hooks for VDUSE and
// vhost-user-fs per-VQ / blocked-vring / NOTIFY_ON_EMPTY telemetry export.
struct VirtioVqTelemetry {
  uint32_t vq_index = 0;
  uint32_t queue_size = 0;
  uint32_t inflight = 0;
  uint64_t completed_total = 0;
  uint64_t dead_timeouts_total = 0;
  bool ready = false;
  bool blocked = false;
};

struct VirtioTransportTelemetrySnapshot {
  std::string transport;  // e.g. "vduse" or "vhost_user"
  std::string device;     // device name or fs_tag
  bool running = false;
  bool notify_on_empty_enabled = false;
  uint64_t requests_total = 0;
  uint64_t errors_total = 0;
  uint64_t irq_injects_total = 0;
  uint64_t irq_suppressed_total = 0;
  uint64_t notify_on_empty_irqs_total = 0;
  uint64_t inflight_replays_total = 0;
  uint64_t dead_timeout_warnings_total = 0;
  std::vector<VirtioVqTelemetry> vqs;
};

using VirtioTelemetryProvider =
    std::function<VirtioTransportTelemetrySnapshot()>;
uint64_t register_virtio_telemetry_provider(VirtioTelemetryProvider provider);
void unregister_virtio_telemetry_provider(uint64_t id);

// Renders the Prometheus exposition text served at /metrics.
std::string format_prometheus_metrics();

// P31: 1-second TTL cached Prometheus exposition text for HTTP /metrics scrape
// storm protection (ttl_ms == 0 bypasses cache).
std::string format_prometheus_metrics_cached(uint64_t ttl_ms = 1000);

// P31: Prometheus label value escaping (`\`, `"`, `\n`).
std::string escape_prom_label_value(std::string_view raw);

// P31: Dynamic high-cardinality label folding guard (caps unique values per
// dimension and folds overflow into "__other__").
class DynamicCardinalityGuard {
 public:
  explicit DynamicCardinalityGuard(size_t max_cardinality = 64)
      : max_cardinality_(max_cardinality > 0 ? max_cardinality : 64) {}

  std::string fold(std::string_view value);
  // P39-2: Remove evicted TTL series keys so cardinality never locks up.
  void erase(std::string_view value);
  size_t active_cardinality() const;
  uint64_t folded_overflow_count() const;

 private:
  size_t max_cardinality_;
  mutable std::mutex mu_;
  std::unordered_set<std::string> seen_;
  uint64_t folded_count_ = 0;
};

// P25 (P2-1) + P39-2: Records real FUSE/VirtioFS/S3 op latency into the
// lock-free TlsSampleRing32 -> ShardedLatencyHistogram, Prometheus native
// histogram buckets, and MetricSeriesTtlRegistry.
void record_fuse_op_latency_us(const char *op, const char *transport,
                               uint64_t latency_us, int err = 0);
// P39-2: Records IO-size-segmented latency (`<=4K`, `<=64K`, `<=1M`, `>1M`).
void record_io_size_latency_us(uint64_t io_bytes, uint64_t latency_us);
uint64_t fuse_op_series_overflow_count();

// P43-6: Kubernetes / systemd liveness & readiness probe state for /healthz and /readyz.
void set_service_ready(bool ready);
bool is_service_ready();

class MetricHandler : public photon::net::http::HTTPHandler {
 public:
  void failed_resp(photon::net::http::Response &resp, int result = 404);
  int handle_request(photon::net::http::Request &req,
                     photon::net::http::Response &resp,
                     std::string_view not_used);
};

}  // namespace Metric
}  // namespace OssFileSystem

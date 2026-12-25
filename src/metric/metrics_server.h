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

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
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
  bool snapshot_restored = false;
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
// P49 (P0-A28): Invalidate cached /metrics scrape payload immediately when
// dynamic providers register/unregister so torn-down mounts never serve stale
// metrics across TTL windows.
void invalidate_prometheus_metrics_cache();

// P31: Prometheus label value escaping (`\`, `"`, `\n`).
std::string escape_prom_label_value(std::string_view raw);

// P55 (P3-04): Bounded Prometheus label sanitization (<= max_len bytes, default
// 254B) that strips volatile per-request IDs (`req_id=...`, `request_id=...`)
// to prevent cardinality explosion, and strips volatile URL query parameters.
std::string sanitize_prom_label_value(std::string_view raw,
                                      size_t max_len = 254);
std::string strip_url_query_params(std::string_view url);

// P55 (P1-31): Lock-free TLS generation-cached bounded reusable alias tag
// policy (inspired by ByteFuse common/metrics/metrics.cc).
// Maps unbounded raw identifiers (e.g. dynamic mount IDs) onto bounded reusable
// integer slot aliases ("0", "1", ..., max_slots-1) with optional static
// constant override (`set_static_override("const")`). Hot-path `resolve()`
// reads a TLS-cached immutable snapshot with zero mutex locks!
class BoundedAliasTagPolicy {
 public:
  explicit BoundedAliasTagPolicy(size_t max_slots = 32);

  // When non-empty, all lookups resolve immediately to `constant_val`.
  void set_static_override(std::string constant_val);
  void clear_static_override();

  // Ref-counted acquisition/release of a reusable integer slot alias.
  std::string acquire(std::string_view raw_key);
  void release(std::string_view raw_key);

  // Lock-free hot-path lookup using TLS generation cache.
  std::string resolve(std::string_view raw_key) const;

  size_t active_slots() const;
  uint64_t overflow_count() const;
  uint64_t generation() const {
    return gen_.load(std::memory_order_acquire);
  }

 private:
  struct Snapshot {
    uint64_t gen = 0;
    std::string static_override;
    // P76 (G71-P1-27): Transparent `std::less<>` lookup enables zero-allocation
    // `std::string_view` resolution on the lock-free TLS hot path.
    std::map<std::string, std::string, std::less<>> raw_to_alias;
  };
  struct SlotEntry {
    std::string alias;
    size_t slot_idx = 0;
    uint32_t ref_count = 0;
  };

  void publish_snapshot_locked();

  size_t max_slots_;
  uint64_t policy_id_;
  mutable std::mutex mu_;
  std::string static_override_;
  std::map<std::string, SlotEntry, std::less<>> active_;
  std::vector<bool> slot_in_use_;
  std::atomic<uint64_t> gen_{1};
  std::atomic<uint64_t> overflow_count_{0};
  std::shared_ptr<const Snapshot> snap_;
};

// P55 (P1-32 / P1-33): Low-priority histogram suppression during startup &
// white-box detail metrics toggle.
void set_suppress_low_priority_histograms(bool suppress);
bool suppress_low_priority_histograms();
void set_detail_metrics_enabled(bool enabled);
bool detail_metrics_enabled();

// P55 (P3-03): Always-on separated QoS queue wait vs backend exec latency.
void record_qos_queue_wait_us(uint64_t wait_us);
void record_qos_exec_latency_us(uint64_t exec_us);

// P55 (P1-33 / P3-02): Structured CloudDrive API error, credential refresh
// failure, and bounded pool alert counters exported to Prometheus.
void record_cd_api_error(const char *op, int http_status,
                         const char *inner_code = "",
                         const char *mount_ctx = "");
void record_cred_refresh_fail(const char *provider);
void record_pool_alert(const char *reason);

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

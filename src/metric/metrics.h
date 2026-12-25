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

#include <photon/thread/thread.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <string_view>
#include <thread>

#include "common/utils.h"

namespace OssFileSystem {
namespace Metric {

enum MetricsType {
  kIoMetrics = 0,
  kFsMetrics = 1,
  kOssMetrics = 2,
  kInternalMetrics = 3,
  kMetricsTypeCount,
};

// P30 (P1): Fast lock-free category gate + testable clock source so disabled
// metric categories NEVER pay steady_clock::now() overhead on hot paths.
extern std::atomic<uint32_t> g_enabled_metrics_mask;
using MetricClockFn = uint64_t (*)();
extern std::atomic<MetricClockFn> g_metric_clock_fn;

inline bool is_metric_type_enabled(MetricsType type) {
  return (g_enabled_metrics_mask.load(std::memory_order_relaxed) &
          (1U << static_cast<uint32_t>(type))) != 0;
}

inline uint64_t metric_clock_now_us() {
  auto fn = g_metric_clock_fn.load(std::memory_order_acquire);
  if (unlikely(fn != nullptr)) return fn();
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

inline void set_metric_clock_source_for_test(MetricClockFn fn) {
  g_metric_clock_fn.store(fn, std::memory_order_release);
}

#define DECLARE_METRIC_LATENCY(name, type)                                    \
  static thread_local OssFileSystem::Metric::MetricsNode name##_metric(#name, \
                                                                       type); \
  OssFileSystem::Metric::MetricsLatencyHelper helper##_metric(&name##_metric);

#define DECLARE_METRIC_VALUE(name, type, latency, size, cnt)                  \
  static thread_local OssFileSystem::Metric::MetricsNode name##_metric(#name, \
                                                                       type); \
  name##_metric.report(latency, size, cnt);

#define REPORT_ALL_METRIC_SUCCESSFUL(name, type, time_before, size)            \
  do {                                                                         \
    if (OssFileSystem::Metric::is_metric_type_enabled(type)) {                 \
      auto time_now = std::chrono::steady_clock::now();                        \
      auto period = std::chrono::duration_cast<std::chrono::microseconds>(     \
                        time_now - (time_before))                              \
                        .count();                                              \
      DECLARE_METRIC_VALUE(name, type, period, size, 1);                       \
    }                                                                          \
  } while (0)

#define REPORT_ALL_METRIC_FAILED(name, type, time_before)                      \
  do {                                                                         \
    if (OssFileSystem::Metric::is_metric_type_enabled(type)) {                 \
      auto time_now = std::chrono::steady_clock::now();                        \
      auto period = std::chrono::duration_cast<std::chrono::microseconds>(     \
                        time_now - (time_before))                              \
                        .count();                                              \
      DECLARE_METRIC_VALUE(name, type, period, 0, 1);                          \
    }                                                                          \
  } while (0)

struct AtomicMetricsVal;
struct MetricsVal;
class MetricsCollector;

static const std::string_view kMetricsTypeName[] = {"io", "fs", "oss",
                                                    "internal"};
static_assert(sizeof(kMetricsTypeName) / sizeof(std::string_view) ==
                  kMetricsTypeCount,
              "metrics type name size is wrong");

// MetricsNode is used to record metrics name and value in thread local.
class MetricsNode {
  std::string_view name_;
  MetricsType type_;
  AtomicMetricsVal *val_ptr_ = nullptr;
  std::shared_ptr<MetricsCollector> collector_;

  friend class MetricsCollector;

 public:
  MetricsNode(const MetricsNode &) = delete;
  MetricsNode &operator=(const MetricsNode &) = delete;
  MetricsNode(MetricsNode &&) = delete;
  MetricsNode &operator=(MetricsNode &&) = delete;

  MetricsNode(std::string_view name, MetricsType type);
  MetricsType type() const { return type_; }
  void report(uint64_t latency, uint64_t size = 0, uint64_t cnt = 1);
  ~MetricsNode();
};

class MetricsLatencyHelper {
  MetricsNode *node_ = nullptr;
  uint64_t start_us_ = 0;
  bool enabled_ = false;

 public:
  MetricsLatencyHelper(const MetricsLatencyHelper &) = delete;
  MetricsLatencyHelper &operator=(const MetricsLatencyHelper &) = delete;
  MetricsLatencyHelper(MetricsLatencyHelper &&) = delete;
  MetricsLatencyHelper &operator=(MetricsLatencyHelper &&) = delete;

  explicit MetricsLatencyHelper(MetricsNode *node);
  ~MetricsLatencyHelper();
};

std::string set_enabled_metrics(std::string_view filter);

std::string get_metrics_string(size_t interval_sec = 60);
std::map<std::string, uint64_t> get_metrics_map(size_t interval_sec = 60);

// P78 (G71-P2-11): Hot-upgrade recovered-metrics baseline seeding & first-diff
// spike guard (arms `skip_next_diff_` on `MetricsCollector` so recovered
// cumulative counters never produce a synthetic QPS/bandwidth spike).
void seed_recovered_metrics_baseline(
    const std::map<std::string, uint64_t> &recovered_counts,
    const std::map<std::string, uint64_t> &recovered_bytes = {});
void mark_metrics_recovered();
bool metrics_recovered_spike_guard_armed();

}  // namespace Metric
}  // namespace OssFileSystem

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

#include "metrics.h"

#include <photon/common/estring.h>
#include <photon/photon.h>
#include <photon/thread/timer.h>

#include <algorithm>
#include <atomic>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <unordered_map>
#include <vector>

#include "common/logger.h"
#include "common/macros.h"
#include "common/utils.h"

namespace OssFileSystem {
namespace Metric {

const size_t kIntervalUsec = 500 * 1000;  // 500ms
const size_t kIntervalCountPerSec = 1'000'000 / kIntervalUsec;
const size_t kMaxHistorySec = 600;
const size_t kMaxHistorySize = kMaxHistorySec * kIntervalCountPerSec;

// M11 / P30: Lock-free atomic category mask (bit 0 = io always enabled by default)
// plus optional testable clock hook so disabled categories never invoke the clock.
std::atomic<uint32_t> g_enabled_metrics_mask{1U};
std::atomic<MetricClockFn> g_metric_clock_fn{nullptr};

std::string set_enabled_metrics(std::string_view filter) {
  if (filter.find("all") != std::string::npos) {
    uint32_t all_bits = (1U << MetricsType::kMetricsTypeCount) - 1U;
    g_enabled_metrics_mask.store(all_bits, std::memory_order_release);
    return "Enabled all metrics.";
  }
  uint32_t mask = 1U;
  std::string ret = "Enabled metrics: io metrics";
  auto parts = estring_view(filter).split(',');
  for (const auto &part : parts) {
    for (int i = 0; i < MetricsType::kMetricsTypeCount; i++) {
      if (kMetricsTypeName[i] == part) {
        mask |= (1U << i);
        ret += ", " + std::string(kMetricsTypeName[i]) + " metrics";
        break;
      }
    }
  }
  g_enabled_metrics_mask.store(mask, std::memory_order_release);
  return ret;
}

struct AtomicMetricsVal {
  std::atomic<uint64_t> latency{0};
  std::atomic<uint64_t> size{0};
  std::atomic<uint64_t> cnt{0};
};

struct MetricsVal {
  uint64_t latency = 0;
  uint64_t size = 0;
  uint64_t cnt = 0;

  MetricsVal &operator+=(const MetricsVal &rhs) {
    latency += rhs.latency;
    size += rhs.size;
    cnt += rhs.cnt;
    return *this;
  }

  MetricsVal &operator+=(const AtomicMetricsVal &rhs) {
    latency += rhs.latency.load(std::memory_order_relaxed);
    size += rhs.size.load(std::memory_order_relaxed);
    cnt += rhs.cnt.load(std::memory_order_relaxed);
    return *this;
  }

  MetricsVal &operator-=(const MetricsVal &rhs) {
    latency = (latency >= rhs.latency) ? (latency - rhs.latency) : 0;
    size = (size >= rhs.size) ? (size - rhs.size) : 0;
    cnt = (cnt >= rhs.cnt) ? (cnt - rhs.cnt) : 0;
    return *this;
  }
};

using MetricsValMap = std::unordered_map<std::string_view, MetricsVal>;

static void add_metrics_map_in_place(MetricsValMap &dst,
                                     const MetricsValMap &src) {
  for (const auto &[k, v] : src) {
    dst[k] += v;
  }
}

// MetricsCollector collects and aggregates metrics from nodes,
// records metrics history and exposes history if needed.
class MetricsCollector {
  std::unordered_map<std::string_view, std::vector<AtomicMetricsVal *>>
      metrics_map_;
  // Monotonic accumulator of totals from exited threads' MetricsNodes (M11),
  // preventing counter drops and spurious multi-million QPS spikes.
  MetricsValMap retired_metrics_;
  std::mutex mtx_;

  std::vector<MetricsValMap> metrics_history_;
  size_t metrics_cur_index_ = 0;  // the index for next aggregation

  // For metrics aggregation.
  MetricsValMap old_metrics_;
  // P78 (G71-P2-11): Hot-upgrade recovered-baseline spike guard.
  bool skip_next_diff_ = false;
  std::vector<std::unique_ptr<std::string>> recovered_keys_;
  std::atomic<bool> is_stopping_{false};
  std::thread *aggregate_th_ = nullptr;

  MetricsCollector();
  ~MetricsCollector();

  void aggregate();

 public:
  static std::shared_ptr<MetricsCollector> instance();

  MetricsCollector(const MetricsCollector &) = delete;
  MetricsCollector &operator=(const MetricsCollector &) = delete;
  MetricsCollector(MetricsCollector &&) = delete;
  MetricsCollector &operator=(MetricsCollector &&) = delete;

  void add(MetricsNode *p);
  void remove(MetricsNode *p);
  void seed_recovered_baseline(const MetricsValMap &baseline);
  void seed_recovered_baseline_owned(
      const std::map<std::string, MetricsVal> &baseline);
  void mark_recovered();
  bool is_skip_next_diff_armed() const;
  double get_history_and_elapsed_sec(size_t interval_sec, MetricsValMap &res);
};

MetricsCollector::MetricsCollector() {
  metrics_history_.reserve(kMaxHistorySize);
  aggregate_th_ = new std::thread([this]() { this->aggregate(); });
  LOG_INFO("Create metrics collector");
}

MetricsCollector::~MetricsCollector() {
  is_stopping_.store(true, std::memory_order_release);
  if (aggregate_th_) {
    aggregate_th_->join();
    delete aggregate_th_;
    aggregate_th_ = nullptr;
  }
  LOG_INFO("Destroy metrics collector");
}

void MetricsCollector::aggregate() {
  INIT_PHOTON();

  auto agg_func = [&]() -> uint64_t {
    std::lock_guard<std::mutex> lock(mtx_);
    // 1. Seed with retired thread totals, then add live threads atomically.
    MetricsValMap sum_metrics = retired_metrics_;
    for (auto &[k, v] : metrics_map_) {
      MetricsVal &val = sum_metrics[k];
      for (auto &p : v) val += *p;
    }
    // P78 (G71-P2-11): Suppress the first diff sample right after hot-upgrade
    // recovery so recovered cumulative counters never create a false spike!
    if (skip_next_diff_) {
      skip_next_diff_ = false;
      old_metrics_.swap(sum_metrics);
      return kIntervalUsec;
    }
    // 2. Calculate diff metrics (strictly monotonic with retired_metrics_).
    MetricsValMap diff_metrics;
    for (const auto &[k, v] : sum_metrics) {
      MetricsVal val = v;
      auto iter = old_metrics_.find(k);
      if (iter != old_metrics_.end()) {
        if (val.cnt < iter->second.cnt) continue;
        val -= iter->second;
      }
      if (val.cnt > 0) diff_metrics[k] = val;
    }
    // 3. Record metrics to history and update old metrics.
    if (metrics_history_.size() < kMaxHistorySize) {
      metrics_history_.emplace_back(std::move(diff_metrics));
    } else {
      metrics_history_[metrics_cur_index_].swap(diff_metrics);
    }
    metrics_cur_index_ = (metrics_cur_index_ + 1) % kMaxHistorySize;
    old_metrics_.swap(sum_metrics);

    // This part takes an average of 20 to 50 us,
    // so it's unnecessary to consider it in the 500 ms timer.
    return kIntervalUsec;
  };

  photon::Timer timer(kIntervalUsec, agg_func, true);
  while (!is_stopping_.load(std::memory_order_acquire)) {
    photon::thread_usleep(100000);
  }
}

std::shared_ptr<MetricsCollector> MetricsCollector::instance() {
  static std::shared_ptr<MetricsCollector> instance(
      new MetricsCollector(), [](MetricsCollector *p) { delete p; });
  return instance;
}

void MetricsCollector::add(MetricsNode *p) {
  std::lock_guard<std::mutex> lock(mtx_);
  metrics_map_[p->name_].emplace_back(p->val_ptr_);
}

void MetricsCollector::remove(MetricsNode *p) {
  std::lock_guard<std::mutex> lock(mtx_);
  if (p->val_ptr_) {
    retired_metrics_[p->name_] += *p->val_ptr_;
  }
  auto &vec = metrics_map_[p->name_];
  vec.erase(std::remove(vec.begin(), vec.end(), p->val_ptr_), vec.end());
}

void MetricsCollector::seed_recovered_baseline(const MetricsValMap &baseline) {
  std::lock_guard<std::mutex> lock(mtx_);
  for (const auto &[k, v] : baseline) {
    retired_metrics_[k] += v;
    old_metrics_[k] += v;
  }
  skip_next_diff_ = true;
}

void MetricsCollector::seed_recovered_baseline_owned(
    const std::map<std::string, MetricsVal> &baseline) {
  std::lock_guard<std::mutex> lock(mtx_);
  for (const auto &[k, v] : baseline) {
    auto stored = std::make_unique<std::string>(k);
    std::string_view sv(*stored);
    recovered_keys_.push_back(std::move(stored));
    retired_metrics_[sv] += v;
    old_metrics_[sv] += v;
  }
  skip_next_diff_ = true;
}

void MetricsCollector::mark_recovered() {
  std::lock_guard<std::mutex> lock(mtx_);
  skip_next_diff_ = true;
}

bool MetricsCollector::is_skip_next_diff_armed() const {
  std::lock_guard<std::mutex> lock(const_cast<std::mutex &>(mtx_));
  return skip_next_diff_;
}

double MetricsCollector::get_history_and_elapsed_sec(size_t interval_sec,
                                                     MetricsValMap &history) {
  history.clear();
  std::lock_guard<std::mutex> lock(mtx_);

  size_t interval_cnt = interval_sec * kIntervalCountPerSec;
  size_t cur_size = metrics_history_.size();
  if (interval_cnt > cur_size) interval_cnt = cur_size;

  size_t idx = metrics_cur_index_;
  // M11: Accumulate in-place instead of std::accumulate + operator+ deep copy.
  if (idx >= interval_cnt) {
    for (size_t i = idx - interval_cnt; i < idx; ++i) {
      add_metrics_map_in_place(history, metrics_history_[i]);
    }
  } else {
    RELEASE_ASSERT(cur_size == kMaxHistorySize);
    for (size_t i = cur_size - interval_cnt + idx; i < cur_size; ++i) {
      add_metrics_map_in_place(history, metrics_history_[i]);
    }
    for (size_t i = 0; i < idx; ++i) {
      add_metrics_map_in_place(history, metrics_history_[i]);
    }
  }
  return 1.0 * interval_cnt / kIntervalCountPerSec;
}

MetricsNode::MetricsNode(std::string_view name, MetricsType type)
    : name_(name), type_(type) {
  val_ptr_ = new AtomicMetricsVal();

  collector_ = MetricsCollector::instance();
  collector_->add(this);
}

void MetricsNode::report(uint64_t latency, uint64_t size, uint64_t cnt) {
  const uint32_t mask = g_enabled_metrics_mask.load(std::memory_order_relaxed);
  if ((mask & (1U << static_cast<uint32_t>(type_))) != 0) {
    val_ptr_->latency.fetch_add(latency, std::memory_order_relaxed);
    val_ptr_->size.fetch_add(size, std::memory_order_relaxed);
    val_ptr_->cnt.fetch_add(cnt, std::memory_order_relaxed);
  }
}

MetricsNode::~MetricsNode() {
  collector_->remove(this);
  if (val_ptr_) {
    delete val_ptr_;
    val_ptr_ = nullptr;
  }
}

MetricsLatencyHelper::MetricsLatencyHelper(MetricsNode *node)
    : node_(node),
      enabled_(node != nullptr && is_metric_type_enabled(node->type())) {
  if (enabled_) {
    start_us_ = metric_clock_now_us();
  }
}

MetricsLatencyHelper::~MetricsLatencyHelper() {
  if (!enabled_ || !node_) return;
  uint64_t now = metric_clock_now_us();
  uint64_t latency = (now >= start_us_) ? (now - start_us_) : 0;
  node_->report(latency);
}

struct MetricsResult {
  uint64_t avglat = 0;
  uint64_t cnt = 0;
  uint64_t qps = 0;
  uint64_t size = 0;
  uint64_t bandwidth = 0;
};

using MetricsResultMap = std::map<std::string_view, MetricsResult>;

static MetricsResultMap get_metrics(size_t interval_sec) {
  auto collector = MetricsCollector::instance();
  if (collector == nullptr) return MetricsResultMap();
  MetricsValMap sum_metrics;
  double elapsed_sec =
      collector->get_history_and_elapsed_sec(interval_sec, sum_metrics);

  MetricsResultMap metrics;
  for (const auto &[k, v] : sum_metrics) {
    if (v.cnt == 0) continue;
    MetricsResult res;
    res.avglat = v.latency / v.cnt;
    res.cnt = v.cnt;
    res.qps = v.cnt / elapsed_sec;
    res.size = v.size;
    res.bandwidth = v.size / elapsed_sec;
    metrics[k] = res;
  }
  return metrics;
}

std::string get_metrics_string(size_t interval_sec) {
  auto metrics = get_metrics(interval_sec);
  if (metrics.empty()) return "";
  std::stringstream frontend_ss, backend_ss;
  auto print_kv = [](std::stringstream &ss, std::string_view s, uint64_t v) {
    std::string unit;
    if (s == "bw: ") {
      static const std::vector<std::string> kUnits = {"B/s", "KB/s", "MB/s",
                                                      "GB/s"};
      size_t unit_idx = 0;
      while (v >= 10000 && unit_idx < kUnits.size() - 1) {
        v /= 1000;
        ++unit_idx;
      }
      unit = kUnits[unit_idx];
    } else if (s == "lat: ") {
      unit = "us";
    }
    ss << s << std::setw(15) << std::left << (std::to_string(v) + " " + unit);
  };
  for (const auto &[k, v] : metrics) {
    auto &ss =
        (k.substr(0, 3) == "oss" || k.substr(0, 3) == "cd_") ? backend_ss
                                                              : frontend_ss;
    ss << std::setw(35) << std::left << k;
    print_kv(ss, "lat: ", v.avglat);
    print_kv(ss, "qps: ", v.qps);
    if (v.bandwidth) print_kv(ss, "bw: ", v.bandwidth);
    ss << "\n";
  }
  return "Metrics: \n" + frontend_ss.str() +
         (backend_ss.str().empty() ? "" : "\n" + backend_ss.str());
}

std::map<std::string, uint64_t> get_metrics_map(size_t interval_sec) {
  auto metrics = get_metrics(interval_sec);
  std::map<std::string, uint64_t> res;
  for (const auto &[k, v] : metrics) {
    std::string name(k);
    res.emplace(name + "_latency", v.avglat);
    res.emplace(name + "_cnt", v.cnt);
    res.emplace(name + "_qps", v.qps);
    res.emplace(name + "_bandwidth", v.bandwidth);
    res.emplace(name + "_bytes", v.size);
  }
  return res;
}

void seed_recovered_metrics_baseline(
    const std::map<std::string, uint64_t> &recovered_counts,
    const std::map<std::string, uint64_t> &recovered_bytes) {
  auto collector = MetricsCollector::instance();
  if (!collector) return;
  std::map<std::string, MetricsVal> baseline;
  for (const auto &[k, cnt] : recovered_counts) {
    baseline[k].cnt += cnt;
  }
  for (const auto &[k, sz] : recovered_bytes) {
    baseline[k].size += sz;
  }
  collector->seed_recovered_baseline_owned(baseline);
}

void mark_metrics_recovered() {
  if (auto collector = MetricsCollector::instance()) {
    collector->mark_recovered();
  }
}

bool metrics_recovered_spike_guard_armed() {
  auto collector = MetricsCollector::instance();
  return collector ? collector->is_skip_next_diff_armed() : false;
}

}  // namespace Metric
}  // namespace OssFileSystem

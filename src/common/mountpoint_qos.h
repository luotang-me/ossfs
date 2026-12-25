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

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>

namespace OssFileSystem {

class MountpointQosWorker;

// 7-dimension lock-free mountpoint QoS token bucket controller (inspired by
// ByteFuse MountpointQosController).
//
// Features:
//   - 7 independent dimensions: read_iops, read_bw, write_iops, write_bw,
//     meta_read_iops, meta_write_iops, readdir_iops.
//   - __uint128_t nanosecond refill arithmetic (zero overflow, sub-ms accuracy).
//   - Dual-dimension atomic admission (IOPS + BW): checks BOTH buckets before
//     deducting EITHER, preventing partial token leakage on contention.
//   - Oversized-request safe bypass: a single request exceeding burst capacity
//     is admitted with a sampled warning instead of deadlocking forever.
//   - Dynamic runtime reconfiguration via admin UDS (`cd-qos ...`).
class MountpointQosController
    : public std::enable_shared_from_this<MountpointQosController> {
 public:
  enum class Dim : size_t {
    kReadIops = 0,
    kReadBw = 1,
    kWriteIops = 2,
    kWriteBw = 3,
    kMetaReadIops = 4,
    kMetaWriteIops = 5,
    kReaddirIops = 6,
    kCount = 7,
  };

  static constexpr size_t kNumDims = static_cast<size_t>(Dim::kCount);

  struct DimConfig {
    uint64_t rate_per_sec = 0;  // 0 = unlimited
    uint64_t burst = 0;         // 0 = default to rate_per_sec (1s burst)
  };

  MountpointQosController();

  static MountpointQosController &global();

  // P45-7: Per-mount QoS controller registry isolating multi-mount quotas
  // while keeping `global()` working for legacy single-mount callers & tests.
  static std::shared_ptr<MountpointQosController> for_mount(
      const std::string &mount_id);
  static void remove_mount(const std::string &mount_id);

  static const char *dim_name(Dim d);
  static bool parse_dim_name(std::string_view name, Dim *out);

  // Dynamically updates rate and optional burst for one dimension (0 disables).
  void configure(Dim d, uint64_t rate_per_sec, uint64_t burst = 0);

  // P45-7: Optional base vs effective config layering.
  // `set_base_config` records the baseline config and applies it to the
  // effective bucket; runtime overrides via `configure()`/`apply_spec()` alter
  // only the effective config; `reset_to_base()` restores effective limits.
  void set_base_config(Dim d, uint64_t rate_per_sec, uint64_t burst = 0);
  void set_base_config(const std::array<DimConfig, kNumDims> &configs);
  DimConfig get_base_config(Dim d) const;
  void reset_to_base();
  void reset_to_base(Dim d);

  // Disables all 7 QoS limits immediately.
  void reset_all();

  // Interrupts any blocked QoS waiters immediately (called on unmount teardown).
  void stop();
  void resume();

  // Parses comma/space separated "key=val" pairs (e.g.
  // "read_bw=20971520 write_iops=500") and applies them atomically per key.
  bool apply_spec(std::string_view spec, std::string *err_out = nullptr);

  bool any_enabled() const {
    return active_mask_.load(std::memory_order_relaxed) != 0 ||
           disable_data_write_.load(std::memory_order_relaxed) ||
           disable_metadata_write_.load(std::memory_order_relaxed);
  }
  bool is_dim_enabled(Dim d) const {
    const uint32_t bit = 1u << static_cast<uint32_t>(d);
    return (active_mask_.load(std::memory_order_relaxed) & bit) != 0;
  }

  // P16-C2: Dynamic runtime write-protect kill switches (toggleable live via
  // `cd-qos set disable_data_write=1 disable_metadata_write=1`).
  void set_disable_data_write(bool v) {
    disable_data_write_.store(v, std::memory_order_release);
  }
  void set_disable_metadata_write(bool v) {
    disable_metadata_write_.store(v, std::memory_order_release);
  }
  bool is_data_write_disabled() const {
    return disable_data_write_.load(std::memory_order_acquire);
  }
  bool is_metadata_write_disabled() const {
    return disable_metadata_write_.load(std::memory_order_acquire);
  }

  // Blocks (cooperatively yielding when running on a Photon coroutine or
  // sleeping briefly on OS threads) until `cost` tokens are available for `d`.
  void acquire_single(Dim d, uint64_t cost = 1);

  // Dual-dimension acquisition (e.g. kReadIops + kReadBw): verifies both
  // buckets have sufficient tokens before committing both, with oversized-req
  // safe bypass when bytes > burst.
  void acquire_dual(Dim iops_dim, uint64_t iops_cost, Dim bw_dim,
                    uint64_t bytes);

  // P42-4: Lock-free non-blocking dual-dimension fast-path check; returns true
  // if admitted immediately (tokens available & no queued waiters), or false
  // if caller should offload to `acquire_dual_async` / `dispatch_data_op`.
  bool try_acquire_dual_fast(Dim iops_dim, uint64_t iops_cost, Dim bw_dim,
                             uint64_t bytes);

  // P21 (P1-11): Non-blocking timerfd-driven QoS acquisition. Immediately
  // invokes `on_admitted()` when tokens are available, or schedules a
  // timerfd continuation on `MountpointQosWorker` without blocking the calling
  // FUSE worker thread.
  void acquire_single_async(Dim d, uint64_t cost, const std::string &mount_key,
                            std::function<void()> on_admitted,
                            MountpointQosWorker *worker = nullptr,
                            std::function<void()> on_oom = nullptr);

  // P30 (P1): Non-blocking timerfd-driven dual-dimension QoS acquisition
  // (e.g. kReadIops + kReadBw or kWriteIops + kWriteBw) for data-path ops.
  void acquire_dual_async(Dim iops_dim, uint64_t iops_cost, Dim bw_dim,
                          uint64_t bytes, const std::string &mount_key,
                          std::function<void()> on_admitted,
                          MountpointQosWorker *worker = nullptr,
                          std::function<void()> on_oom = nullptr);

  uint64_t throttled_ops() const {
    return throttled_ops_.load(std::memory_order_relaxed);
  }
  uint64_t throttle_wait_us() const {
    return throttle_wait_us_.load(std::memory_order_relaxed);
  }
  uint64_t oversized_bypasses() const {
    return oversized_bypasses_.load(std::memory_order_relaxed);
  }
  uint32_t pending_waiters(Dim d) const {
    const size_t idx = static_cast<size_t>(d);
    if (idx >= kNumDims) return 0;
    return buckets_[idx].pending_waiters.load(std::memory_order_acquire);
  }
  DimConfig get_config(Dim d) const;
  std::string format_status_json() const;

 private:
  struct alignas(64) Bucket {
    mutable std::mutex mu;
    std::atomic<uint64_t> rate_per_sec{0};
    std::atomic<uint64_t> burst{0};
    std::atomic<uint64_t> tokens{0};
    std::atomic<uint64_t> last_refill_ns{0};
    std::atomic<uint64_t> throttled{0};
    // P42-4: Active waiter count for FIFO anti-starvation gating so small IOs
    // cannot barge ahead and starve queued large IOs.
    std::atomic<uint32_t> pending_waiters{0};
  };

  struct DualTryResult {
    bool admitted = false;
    uint64_t wi_us = 0;
    uint64_t wb_us = 0;
  };

  void acquire_single_async_impl(Dim d, uint64_t cost,
                                 const std::string &mount_key,
                                 std::function<void()> on_admitted,
                                 MountpointQosWorker *worker,
                                 std::function<void()> on_oom,
                                 bool already_counted_throttle);

  void acquire_dual_async_impl(Dim iops_dim, uint64_t iops_cost, Dim bw_dim,
                               uint64_t bytes, const std::string &mount_key,
                               std::function<void()> on_admitted,
                               MountpointQosWorker *worker,
                               std::function<void()> on_oom,
                               bool already_counted_throttle);

  static uint64_t steady_now_ns();
  static void wait_us(uint64_t us);
  void refill(Bucket &b, uint64_t now_ns);
  void refill_locked(Bucket &b, uint64_t now_ns);
  void record_oversized_bypass(uint64_t cost, uint64_t burst);
  DualTryResult try_consume_dual_atomic(Dim iops_dim, uint64_t iops_cost,
                                        Dim bw_dim, uint64_t bytes,
                                        uint64_t now_ns, bool check_fifo);
  // Returns 0 if acquired, or recommended wait time in microseconds if
  // currently insufficient. Sets *bypassed = true if cost > burst.
  uint64_t try_consume(Bucket &b, uint64_t cost, uint64_t now_ns,
                       bool *bypassed);
  uint64_t try_consume_norefill(Bucket &b, uint64_t cost, bool *bypassed);
  uint64_t estimate_wait_us(const Bucket &b, uint64_t missing) const;

  std::array<Bucket, kNumDims> buckets_;
  mutable std::mutex base_cfg_mu_;
  std::array<DimConfig, kNumDims> base_configs_{};
  // Keep fast-path read-mostly bitmask and shutdown flag isolated from
  // write-heavy throttle counters to eliminate cross-core false sharing.
  alignas(64) std::atomic<uint32_t> active_mask_{0};
  alignas(64) std::atomic<bool> stopping_{false};
  std::atomic<bool> disable_data_write_{false};
  std::atomic<bool> disable_metadata_write_{false};
  alignas(64) std::atomic<uint64_t> throttled_ops_{0};
  std::atomic<uint64_t> throttle_wait_us_{0};
  std::atomic<uint64_t> oversized_bypasses_{0};
};

}  // namespace OssFileSystem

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

#include "common/mountpoint_qos.h"

#include <photon/thread/thread.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <thread>
#include <unordered_map>

#include "common/logger.h"
#include "common/op_hang_monitor.h"
#include "common/shared_keyed_executor.h"

namespace OssFileSystem {

MountpointQosController::MountpointQosController() {
  const uint64_t now = steady_now_ns();
  for (auto &b : buckets_) {
    b.last_refill_ns.store(now, std::memory_order_relaxed);
  }
}

MountpointQosController &MountpointQosController::global() {
  static MountpointQosController inst;
  return inst;
}

namespace {
struct MountQosRegistry {
  std::mutex mu;
  std::unordered_map<std::string, std::shared_ptr<MountpointQosController>>
      mounts;
};

MountQosRegistry &mount_qos_registry() {
  static MountQosRegistry reg;
  return reg;
}
}  // namespace

std::shared_ptr<MountpointQosController> MountpointQosController::for_mount(
    const std::string &mount_id) {
  if (mount_id.empty()) {
    return std::shared_ptr<MountpointQosController>(
        &global(), [](MountpointQosController *) {});
  }
  auto &reg = mount_qos_registry();
  std::lock_guard<std::mutex> lk(reg.mu);
  auto &sp = reg.mounts[mount_id];
  if (!sp) {
    sp = std::make_shared<MountpointQosController>();
  }
  return sp;
}

void MountpointQosController::remove_mount(const std::string &mount_id) {
  if (mount_id.empty()) return;
  auto &reg = mount_qos_registry();
  std::shared_ptr<MountpointQosController> victim;
  {
    std::lock_guard<std::mutex> lk(reg.mu);
    auto it = reg.mounts.find(mount_id);
    if (it != reg.mounts.end()) {
      victim = std::move(it->second);
      reg.mounts.erase(it);
    }
  }
  if (victim) {
    victim->stop();
  }
}

const char *MountpointQosController::dim_name(Dim d) {
  switch (d) {
    case Dim::kReadIops:
      return "read_iops";
    case Dim::kReadBw:
      return "read_bw";
    case Dim::kWriteIops:
      return "write_iops";
    case Dim::kWriteBw:
      return "write_bw";
    case Dim::kMetaReadIops:
      return "meta_read_iops";
    case Dim::kMetaWriteIops:
      return "meta_write_iops";
    case Dim::kReaddirIops:
      return "readdir_iops";
    case Dim::kCount:
      break;
  }
  return "unknown";
}

bool MountpointQosController::parse_dim_name(std::string_view name, Dim *out) {
  if (!out) return false;
  for (size_t i = 0; i < kNumDims; ++i) {
    Dim d = static_cast<Dim>(i);
    if (name == dim_name(d)) {
      *out = d;
      return true;
    }
  }
  return false;
}

uint64_t MountpointQosController::steady_now_ns() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

void MountpointQosController::wait_us(uint64_t us) {
  if (us == 0) return;
  if (photon::CURRENT != nullptr) {
    photon::thread_usleep(us);
  } else {
    std::this_thread::sleep_for(std::chrono::microseconds(us));
  }
}

void MountpointQosController::configure(Dim d, uint64_t rate_per_sec,
                                        uint64_t burst) {
  const size_t idx = static_cast<size_t>(d);
  if (idx >= kNumDims) return;
  auto &b = buckets_[idx];
  std::lock_guard<std::mutex> lk(b.mu);
  const uint64_t prev_rate = b.rate_per_sec.load(std::memory_order_acquire);
  // P42-4: Enforce minimum 2 MiB auto-burst floor on data bandwidth buckets
  // (when burst==0) so 1-2 MiB reads/writes never hit oversized bypass or
  // starve behind tiny buckets. Explicit non-zero burst values are honored.
  uint64_t eff_burst = 0;
  if (rate_per_sec > 0) {
    if (burst > 0) {
      eff_burst = burst;
    } else if (d == Dim::kReadBw || d == Dim::kWriteBw) {
      eff_burst = std::max<uint64_t>(rate_per_sec, 2ULL * 1024 * 1024);
    } else {
      eff_burst = rate_per_sec;
    }
  }
  // P63 (G63-P0-04): Refill accumulated tokens at the OLD rate BEFORE writing
  // the new rate so rate increases never grant retroactive burst credit.
  if (prev_rate > 0 && rate_per_sec > 0) {
    refill_locked(b, steady_now_ns());
  }
  b.rate_per_sec.store(rate_per_sec, std::memory_order_release);
  b.burst.store(eff_burst, std::memory_order_release);
  if (prev_rate > 0 && rate_per_sec > 0) {
    // P38-6: When re-configuring an already-active QoS bucket, clamp existing
    // tokens to the new burst ceiling instead of gifting a fresh free burst.
    uint64_t cur = b.tokens.load(std::memory_order_relaxed);
    if (cur > eff_burst) {
      b.tokens.store(eff_burst, std::memory_order_release);
    }
  } else {
    // Initial enable (or disable -> 0): seed bucket with initial burst (capped
    // to 200ms worth for smooth ramp-in if burst is large, minimum 1 token /
    // 64 KiB for immediate startup).
    uint64_t init_tok = eff_burst;
    if (d == Dim::kReadBw || d == Dim::kWriteBw) {
      init_tok = std::min<uint64_t>(
          eff_burst, std::max<uint64_t>(eff_burst / 5, 65536ULL));
    } else if (eff_burst > 10) {
      init_tok = std::max<uint64_t>(1, eff_burst / 5);
    }
    b.tokens.store(init_tok, std::memory_order_release);
    b.last_refill_ns.store(steady_now_ns(), std::memory_order_release);
  }

  const uint32_t bit = 1u << static_cast<uint32_t>(idx);
  if (rate_per_sec > 0) {
    active_mask_.fetch_or(bit, std::memory_order_release);
  } else {
    active_mask_.fetch_and(~bit, std::memory_order_release);
  }
}

void MountpointQosController::set_base_config(Dim d, uint64_t rate_per_sec,
                                              uint64_t burst) {
  const size_t idx = static_cast<size_t>(d);
  if (idx >= kNumDims) return;
  {
    std::lock_guard<std::mutex> lk(base_cfg_mu_);
    base_configs_[idx] = DimConfig{rate_per_sec, burst};
  }
  configure(d, rate_per_sec, burst);
}

void MountpointQosController::set_base_config(
    const std::array<DimConfig, kNumDims> &configs) {
  {
    std::lock_guard<std::mutex> lk(base_cfg_mu_);
    base_configs_ = configs;
  }
  for (size_t i = 0; i < kNumDims; ++i) {
    configure(static_cast<Dim>(i), configs[i].rate_per_sec, configs[i].burst);
  }
}

MountpointQosController::DimConfig MountpointQosController::get_base_config(
    Dim d) const {
  const size_t idx = static_cast<size_t>(d);
  if (idx >= kNumDims) return {};
  std::lock_guard<std::mutex> lk(base_cfg_mu_);
  return base_configs_[idx];
}

void MountpointQosController::reset_to_base() {
  std::array<DimConfig, kNumDims> snap;
  {
    std::lock_guard<std::mutex> lk(base_cfg_mu_);
    snap = base_configs_;
  }
  for (size_t i = 0; i < kNumDims; ++i) {
    configure(static_cast<Dim>(i), snap[i].rate_per_sec, snap[i].burst);
  }
}

void MountpointQosController::reset_to_base(Dim d) {
  const size_t idx = static_cast<size_t>(d);
  if (idx >= kNumDims) return;
  DimConfig cfg{};
  {
    std::lock_guard<std::mutex> lk(base_cfg_mu_);
    cfg = base_configs_[idx];
  }
  configure(d, cfg.rate_per_sec, cfg.burst);
}

void MountpointQosController::reset_all() {
  for (size_t i = 0; i < kNumDims; ++i) {
    configure(static_cast<Dim>(i), 0, 0);
  }
  disable_data_write_.store(false, std::memory_order_release);
  disable_metadata_write_.store(false, std::memory_order_release);
}

void MountpointQosController::stop() {
  stopping_.store(true, std::memory_order_release);
}

void MountpointQosController::resume() {
  stopping_.store(false, std::memory_order_release);
}

bool MountpointQosController::apply_spec(std::string_view spec,
                                         std::string *err_out) {
  // P63 (G63-P0-04): Strict unsigned integer parsing (rejects negative `-1`,
  // `+`, whitespace, and uint64 overflow) + atomic validate-before-mutate!
  auto parse_strict_u64 = [](std::string_view s, uint64_t *out) -> bool {
    if (s.empty()) return false;
    uint64_t val = 0;
    for (char c : s) {
      if (c < '0' || c > '9') return false;
      uint64_t d = static_cast<uint64_t>(c - '0');
      if (val > (UINT64_MAX - d) / 10ULL) return false;
      val = val * 10ULL + d;
    }
    *out = val;
    return true;
  };
  struct PendingDim {
    Dim dim;
    uint64_t rate = 0;
    uint64_t burst = 0;
  };
  std::vector<PendingDim> pending_dims;
  bool set_dw = false, dw_val = false;
  bool set_mw = false, mw_val = false;

  size_t pos = 0;
  bool parsed_any = false;
  while (pos < spec.size()) {
    while (pos < spec.size() &&
           (spec[pos] == ' ' || spec[pos] == '\t' || spec[pos] == ',')) {
      pos++;
    }
    if (pos >= spec.size()) break;
    size_t start = pos;
    while (pos < spec.size() && spec[pos] != ' ' && spec[pos] != '\t' &&
           spec[pos] != ',') {
      pos++;
    }
    std::string_view tok = spec.substr(start, pos - start);
    size_t eq = tok.find('=');
    if (eq == std::string_view::npos || eq == 0 || eq + 1 >= tok.size()) {
      if (err_out) *err_out = "invalid qos token: " + std::string(tok);
      return false;
    }
    std::string_view k = tok.substr(0, eq);
    std::string_view v = tok.substr(eq + 1);
    if (k == "disable_data_write" || k == "disable_metadata_write") {
      bool bval = false;
      if (v == "1" || v == "true" || v == "on" || v == "yes") {
        bval = true;
      } else if (v == "0" || v == "false" || v == "off" || v == "no") {
        bval = false;
      } else {
        if (err_out) *err_out = "invalid boolean for " + std::string(k) + ": " + std::string(v);
        return false;
      }
      if (k == "disable_data_write") {
        set_dw = true;
        dw_val = bval;
      } else {
        set_mw = true;
        mw_val = bval;
      }
      parsed_any = true;
      continue;
    }
    Dim dim{};
    if (!parse_dim_name(k, &dim)) {
      if (err_out) *err_out = "unknown qos dimension: " + std::string(k);
      return false;
    }
    size_t colon = v.find(':');
    std::string_view rate_sv =
        (colon == std::string_view::npos) ? v : v.substr(0, colon);
    std::string_view burst_sv =
        (colon == std::string_view::npos) ? std::string_view{} : v.substr(colon + 1);
    uint64_t rate = 0;
    if (!parse_strict_u64(rate_sv, &rate)) {
      if (err_out) *err_out = "invalid qos rate: " + std::string(rate_sv);
      return false;
    }
    uint64_t burst = 0;
    if (colon != std::string_view::npos && !parse_strict_u64(burst_sv, &burst)) {
      if (err_out) *err_out = "invalid qos burst: " + std::string(burst_sv);
      return false;
    }
    pending_dims.push_back(PendingDim{dim, rate, burst});
    parsed_any = true;
  }
  if (!parsed_any) return false;
  if (set_dw) set_disable_data_write(dw_val);
  if (set_mw) set_disable_metadata_write(mw_val);
  for (const auto &pd : pending_dims) {
    configure(pd.dim, pd.rate, pd.burst);
  }
  return true;
}

void MountpointQosController::refill_locked(Bucket &b, uint64_t now_ns) {
  const uint64_t rate = b.rate_per_sec.load(std::memory_order_relaxed);
  if (rate == 0) return;
  const uint64_t burst = b.burst.load(std::memory_order_relaxed);
  const uint64_t prev_ns = b.last_refill_ns.load(std::memory_order_relaxed);
  if (now_ns <= prev_ns) return;
  const uint64_t delta_ns = now_ns - prev_ns;
  // Exact 128-bit nanosecond refill math: added = delta_ns * rate / 1e9.
  const __uint128_t num =
      static_cast<__uint128_t>(delta_ns) * static_cast<__uint128_t>(rate);
  const uint64_t added = static_cast<uint64_t>(num / 1000000000ULL);
  if (added == 0) return;

  // Advance last_refill_ns only by the exact time consumed by `added` tokens
  // so sub-token remainders are preserved with zero drift.
  const uint64_t consumed_ns = static_cast<uint64_t>(
      (static_cast<__uint128_t>(added) * 1000000000ULL) / rate);
  const uint64_t next_ns =
      (consumed_ns > 0 && prev_ns + consumed_ns <= now_ns)
          ? (prev_ns + consumed_ns)
          : now_ns;
  b.last_refill_ns.store(next_ns, std::memory_order_release);
  const uint64_t cur = b.tokens.load(std::memory_order_relaxed);
  const uint64_t next = (cur > burst || added > burst - cur) ? burst : (cur + added);
  b.tokens.store(next, std::memory_order_release);
}

void MountpointQosController::refill(Bucket &b, uint64_t now_ns) {
  std::lock_guard<std::mutex> lk(b.mu);
  refill_locked(b, now_ns);
}

void MountpointQosController::record_oversized_bypass(uint64_t cost,
                                                      uint64_t burst) {
  uint64_t n =
      oversized_bypasses_.fetch_add(1, std::memory_order_relaxed) + 1;
  if ((n & (n - 1)) == 0) {
    LOG_WARN(
        "qos oversized request bypassed safely (cost=` > burst=`, count=`)",
        cost, burst, n);
  }
}

MountpointQosController::DualTryResult
MountpointQosController::try_consume_dual_atomic(Dim iops_dim,
                                                 uint64_t iops_cost,
                                                 Dim bw_dim, uint64_t bytes,
                                                 uint64_t now_ns,
                                                 bool check_fifo) {
  auto &bi = buckets_[static_cast<size_t>(iops_dim)];
  auto &bb = buckets_[static_cast<size_t>(bw_dim)];
  if (iops_dim == bw_dim) {
    std::lock_guard<std::mutex> lk(bi.mu);
    refill_locked(bi, now_ns);
    const uint64_t rate = bi.rate_per_sec.load(std::memory_order_relaxed);
    const uint64_t burst = bi.burst.load(std::memory_order_relaxed);
    const uint64_t cost = std::max(iops_cost, bytes);
    if (rate == 0 || cost == 0) return {true, 0, 0};
    if (cost > burst) {
      record_oversized_bypass(cost, burst);
      return {true, 0, 0};
    }
    if (check_fifo && bi.pending_waiters.load(std::memory_order_acquire) > 0) {
      return {false, estimate_wait_us(bi, cost), 0};
    }
    const uint64_t cur = bi.tokens.load(std::memory_order_relaxed);
    if (cur >= cost) {
      bi.tokens.store(cur - cost, std::memory_order_release);
      return {true, 0, 0};
    }
    return {false, estimate_wait_us(bi, cost - cur), 0};
  }

  // P45-7: Atomically lock BOTH buckets, refill both, check BOTH budgets and
  // FIFO gates, and commit BOTH together — eliminating consume-then-refund
  // token loss at burst cap.
  std::scoped_lock lk(bi.mu, bb.mu);
  refill_locked(bi, now_ns);
  refill_locked(bb, now_ns);

  const uint64_t iops_rate = bi.rate_per_sec.load(std::memory_order_relaxed);
  const uint64_t bw_rate = bb.rate_per_sec.load(std::memory_order_relaxed);
  const uint64_t iops_burst = bi.burst.load(std::memory_order_relaxed);
  const uint64_t bw_burst = bb.burst.load(std::memory_order_relaxed);
  const bool iops_disabled = (iops_rate == 0 || iops_cost == 0);
  const bool bw_disabled = (bw_rate == 0 || bytes == 0);
  const bool iops_over = (!iops_disabled && iops_cost > iops_burst);
  const bool bw_over = (!bw_disabled && bytes > bw_burst);

  const bool iops_fifo_wait =
      check_fifo && !iops_disabled && !iops_over &&
      bi.pending_waiters.load(std::memory_order_acquire) > 0;
  const bool bw_fifo_wait =
      check_fifo && !bw_disabled && !bw_over &&
      bb.pending_waiters.load(std::memory_order_acquire) > 0;

  const uint64_t cur_i = bi.tokens.load(std::memory_order_relaxed);
  const uint64_t cur_b = bb.tokens.load(std::memory_order_relaxed);
  uint64_t wi = (!iops_disabled && !iops_over && iops_cost > cur_i)
                    ? estimate_wait_us(bi, iops_cost - cur_i)
                    : 0;
  uint64_t wb = (!bw_disabled && !bw_over && bytes > cur_b)
                    ? estimate_wait_us(bb, bytes - cur_b)
                    : 0;

  if (!iops_fifo_wait && !bw_fifo_wait && wi == 0 && wb == 0) {
    if (iops_over) {
      record_oversized_bypass(iops_cost, iops_burst);
    } else if (!iops_disabled) {
      bi.tokens.store(cur_i - iops_cost, std::memory_order_release);
    }
    if (bw_over) {
      record_oversized_bypass(bytes, bw_burst);
    } else if (!bw_disabled) {
      bb.tokens.store(cur_b - bytes, std::memory_order_release);
    }
    return {true, 0, 0};
  }

  if (iops_fifo_wait && wi == 0) {
    wi = estimate_wait_us(bi, iops_cost);
  }
  if (bw_fifo_wait && wb == 0) {
    wb = estimate_wait_us(bb, bytes);
  }
  return {false, wi, wb};
}

uint64_t MountpointQosController::estimate_wait_us(const Bucket &b,
                                                   uint64_t missing) const {
  const uint64_t rate = b.rate_per_sec.load(std::memory_order_relaxed);
  if (rate == 0 || missing == 0) return 0;
  __uint128_t us = (static_cast<__uint128_t>(missing) * 1000000ULL + rate - 1) /
                   static_cast<__uint128_t>(rate);
  uint64_t w = static_cast<uint64_t>(us);
  return std::clamp<uint64_t>(w, 100ULL, 25000ULL);
}

uint64_t MountpointQosController::try_consume_norefill(Bucket &b, uint64_t cost,
                                                       bool *bypassed) {
  if (bypassed) *bypassed = false;
  std::lock_guard<std::mutex> lk(b.mu);
  const uint64_t rate = b.rate_per_sec.load(std::memory_order_relaxed);
  if (rate == 0 || cost == 0) return 0;
  const uint64_t burst = b.burst.load(std::memory_order_relaxed);
  if (cost > burst) {
    // Oversized-request safe bypass: never deadlock when a single request
    // exceeds bucket burst capacity.
    if (bypassed) *bypassed = true;
    record_oversized_bypass(cost, burst);
    return 0;
  }
  const uint64_t cur = b.tokens.load(std::memory_order_relaxed);
  if (cur >= cost) {
    b.tokens.store(cur - cost, std::memory_order_release);
    return 0;
  }
  return estimate_wait_us(b, cost - cur);
}

uint64_t MountpointQosController::try_consume(Bucket &b, uint64_t cost,
                                              uint64_t now_ns, bool *bypassed) {
  if (bypassed) *bypassed = false;
  std::lock_guard<std::mutex> lk(b.mu);
  const uint64_t rate = b.rate_per_sec.load(std::memory_order_relaxed);
  if (rate == 0 || cost == 0) return 0;
  const uint64_t burst = b.burst.load(std::memory_order_relaxed);
  if (cost > burst) {
    if (bypassed) *bypassed = true;
    record_oversized_bypass(cost, burst);
    return 0;
  }
  refill_locked(b, now_ns);
  const uint64_t cur = b.tokens.load(std::memory_order_relaxed);
  if (cur >= cost) {
    b.tokens.store(cur - cost, std::memory_order_release);
    return 0;
  }
  return estimate_wait_us(b, cost - cur);
}

void MountpointQosController::acquire_single(Dim d, uint64_t cost) {
  const uint32_t bit = 1u << static_cast<uint32_t>(d);
  if (__builtin_expect((active_mask_.load(std::memory_order_relaxed) & bit) == 0,
                       1)) {
    return;
  }
  auto &b = buckets_[static_cast<size_t>(d)];
  bool counted_throttle = false;
  bool registered_waiter = false;
  int op_slot = InflightOpTracker::current_thread_slot();
  bool marked_qos_stage = false;
  struct WaiterGuard {
    std::atomic<uint32_t> *cnt = nullptr;
    ~WaiterGuard() {
      if (cnt) cnt->fetch_sub(1, std::memory_order_acq_rel);
    }
  } wg;
  while (!stopping_.load(std::memory_order_acquire)) {
    bool bypassed = false;
    // P42-4: FIFO admission gate — new arrivals defer if waiters are already
    // queued on this bucket so small IOs cannot starve large queued IOs.
    uint64_t w_us = 0;
    if (!registered_waiter &&
        b.pending_waiters.load(std::memory_order_acquire) > 0) {
      const uint64_t burst = b.burst.load(std::memory_order_acquire);
      if (burst == 0 || cost <= burst) {
        w_us = std::max<uint64_t>(100ULL, estimate_wait_us(b, cost));
      } else {
        w_us = try_consume(b, cost, steady_now_ns(), &bypassed);
      }
    } else {
      w_us = try_consume(b, cost, steady_now_ns(), &bypassed);
    }
    if (w_us == 0) break;
    if (!registered_waiter) {
      registered_waiter = true;
      b.pending_waiters.fetch_add(1, std::memory_order_acq_rel);
      wg.cnt = &b.pending_waiters;
    }
    if (!counted_throttle) {
      counted_throttle = true;
      b.throttled.fetch_add(1, std::memory_order_relaxed);
      throttled_ops_.fetch_add(1, std::memory_order_relaxed);
      if (op_slot >= 0) {
        InflightOpTracker::global().set_fuse_stage(op_slot,
                                                   FuseOpStage::kQosWait);
        marked_qos_stage = true;
      }
    }
    throttle_wait_us_.fetch_add(w_us, std::memory_order_relaxed);
    wait_us(w_us);
  }
  if (marked_qos_stage) {
    InflightOpTracker::global().set_fuse_stage(op_slot,
                                               FuseOpStage::kSubmitBackend);
  }
}

void MountpointQosController::acquire_dual(Dim iops_dim, uint64_t iops_cost,
                                           Dim bw_dim, uint64_t bytes) {
  const uint32_t mask = (1u << static_cast<uint32_t>(iops_dim)) |
                        (1u << static_cast<uint32_t>(bw_dim));
  const uint32_t active = active_mask_.load(std::memory_order_relaxed) & mask;
  if (__builtin_expect(active == 0, 1)) return;
  if (active == (1u << static_cast<uint32_t>(iops_dim))) {
    acquire_single(iops_dim, iops_cost);
    return;
  }
  if (active == (1u << static_cast<uint32_t>(bw_dim))) {
    acquire_single(bw_dim, bytes);
    return;
  }

  auto &bi = buckets_[static_cast<size_t>(iops_dim)];
  auto &bb = buckets_[static_cast<size_t>(bw_dim)];
  bool counted_throttle = false;
  bool registered_waiter = false;
  int op_slot = InflightOpTracker::current_thread_slot();
  bool marked_qos_stage = false;
  struct DualWaiterGuard {
    std::atomic<uint32_t> *c1 = nullptr;
    std::atomic<uint32_t> *c2 = nullptr;
    ~DualWaiterGuard() {
      if (c1) c1->fetch_sub(1, std::memory_order_acq_rel);
      if (c2) c2->fetch_sub(1, std::memory_order_acq_rel);
    }
  } wg;

  while (!stopping_.load(std::memory_order_acquire)) {
    DualTryResult res = try_consume_dual_atomic(
        iops_dim, iops_cost, bw_dim, bytes, steady_now_ns(),
        /*check_fifo=*/!registered_waiter);
    if (res.admitted) break;

    uint64_t wi = res.wi_us;
    uint64_t wb = res.wb_us;
    uint64_t w_us = std::max<uint64_t>(100ULL, std::max(wi, wb));
    if (!registered_waiter) {
      registered_waiter = true;
      bi.pending_waiters.fetch_add(1, std::memory_order_acq_rel);
      bb.pending_waiters.fetch_add(1, std::memory_order_acq_rel);
      wg.c1 = &bi.pending_waiters;
      wg.c2 = &bb.pending_waiters;
    }
    if (!counted_throttle) {
      counted_throttle = true;
      if (wi >= wb) {
        bi.throttled.fetch_add(1, std::memory_order_relaxed);
      } else {
        bb.throttled.fetch_add(1, std::memory_order_relaxed);
      }
      throttled_ops_.fetch_add(1, std::memory_order_relaxed);
      if (op_slot >= 0) {
        InflightOpTracker::global().set_fuse_stage(op_slot,
                                                   FuseOpStage::kQosWait);
        marked_qos_stage = true;
      }
    }
    throttle_wait_us_.fetch_add(w_us, std::memory_order_relaxed);
    wait_us(w_us);
  }
  if (marked_qos_stage) {
    InflightOpTracker::global().set_fuse_stage(op_slot,
                                               FuseOpStage::kSubmitBackend);
  }
}

bool MountpointQosController::try_acquire_dual_fast(Dim iops_dim,
                                                    uint64_t iops_cost,
                                                    Dim bw_dim,
                                                    uint64_t bytes) {
  const uint32_t mask = (1u << static_cast<uint32_t>(iops_dim)) |
                        (1u << static_cast<uint32_t>(bw_dim));
  const uint32_t active = active_mask_.load(std::memory_order_relaxed) & mask;
  if (__builtin_expect(active == 0, 1) ||
      stopping_.load(std::memory_order_acquire)) {
    return true;
  }
  const uint64_t now = steady_now_ns();
  if (active == (1u << static_cast<uint32_t>(iops_dim))) {
    auto &bi = buckets_[static_cast<size_t>(iops_dim)];
    if (bi.pending_waiters.load(std::memory_order_acquire) > 0) return false;
    bool byp = false;
    return try_consume(bi, iops_cost, now, &byp) == 0;
  }
  if (active == (1u << static_cast<uint32_t>(bw_dim))) {
    auto &bb = buckets_[static_cast<size_t>(bw_dim)];
    if (bb.pending_waiters.load(std::memory_order_acquire) > 0) return false;
    bool byp = false;
    return try_consume(bb, bytes, now, &byp) == 0;
  }
  return try_consume_dual_atomic(iops_dim, iops_cost, bw_dim, bytes, now,
                                 /*check_fifo=*/true)
      .admitted;
}

void MountpointQosController::acquire_single_async(
    Dim d, uint64_t cost, const std::string &mount_key,
    std::function<void()> on_admitted, MountpointQosWorker *worker,
    std::function<void()> on_oom) {
  acquire_single_async_impl(d, cost, mount_key, std::move(on_admitted), worker,
                            std::move(on_oom),
                            /*already_counted_throttle=*/false);
}

void MountpointQosController::acquire_single_async_impl(
    Dim d, uint64_t cost, const std::string &mount_key,
    std::function<void()> on_admitted, MountpointQosWorker *worker,
    std::function<void()> on_oom, bool already_counted_throttle) {
  auto &b = buckets_[static_cast<size_t>(d)];
  if (!on_admitted) {
    if (already_counted_throttle) {
      b.pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
    }
    return;
  }
  const uint32_t bit = 1u << static_cast<uint32_t>(d);
  if (stopping_.load(std::memory_order_acquire) ||
      (active_mask_.load(std::memory_order_relaxed) & bit) == 0) {
    // P45-7: Always release pending_waiters on dynamic disable / shutdown so
    // re-enabling QoS never gets permanently stuck in FIFO slow path.
    if (already_counted_throttle) {
      b.pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
    }
    on_admitted();
    return;
  }
  bool bypassed = false;
  uint64_t w_us = 0;
  // P42-4: Enforce FIFO admission when waiters are already queued on `d`.
  if (!already_counted_throttle &&
      b.pending_waiters.load(std::memory_order_acquire) > 0) {
    const uint64_t burst = b.burst.load(std::memory_order_acquire);
    if (burst == 0 || cost <= burst) {
      w_us = std::max<uint64_t>(100ULL, estimate_wait_us(b, cost));
    } else {
      w_us = try_consume(b, cost, steady_now_ns(), &bypassed);
    }
  } else {
    w_us = try_consume(b, cost, steady_now_ns(), &bypassed);
  }
  if (w_us == 0) {
    if (already_counted_throttle) {
      b.pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
    }
    on_admitted();
    return;
  }
  // P26 (P0-8): Count each throttled operation at most once across retry
  // re-enqueues while still accumulating total wait_us accurately.
  if (!already_counted_throttle) {
    b.pending_waiters.fetch_add(1, std::memory_order_acq_rel);
    b.throttled.fetch_add(1, std::memory_order_relaxed);
    throttled_ops_.fetch_add(1, std::memory_order_relaxed);
  }
  throttle_wait_us_.fetch_add(w_us, std::memory_order_relaxed);
  MountpointQosWorker *w = worker ? worker : &MountpointQosWorker::global();
  // P63 (G63-P0-04): Allocate shared_ptrs BEFORE moving on_admitted/on_oom so
  // bad_alloc never drops on_oom, AND pin via weak_from_this() to prevent UAF
  // after remove_mount().
  std::weak_ptr<MountpointQosController> self_wp = weak_from_this();
  const bool is_owned_sp = !self_wp.expired();
  try {
    auto cb_ptr = std::make_shared<std::function<void()>>();
    auto oom_ptr = std::make_shared<std::function<void()>>();
    *cb_ptr = std::move(on_admitted);
    *oom_ptr = std::move(on_oom);
    (void)w->schedule_after_us_handle(
        w_us, mount_key,
        [this, self_wp, is_owned_sp, d, cost, mount_key, cb_ptr, oom_ptr, w]() {
          std::shared_ptr<MountpointQosController> pinned;
          MountpointQosController *self = this;
          if (is_owned_sp) {
            pinned = self_wp.lock();
            if (!pinned) {
              if (*cb_ptr) (*cb_ptr)();
              return;
            }
            self = pinned.get();
          }
          if (self->stopping_.load(std::memory_order_acquire)) {
            self->buckets_[static_cast<size_t>(d)].pending_waiters.fetch_sub(
                1, std::memory_order_acq_rel);
            (*cb_ptr)();
            return;
          }
          self->acquire_single_async_impl(d, cost, mount_key, std::move(*cb_ptr),
                                          w, std::move(*oom_ptr),
                                          /*already_counted_throttle=*/true);
        },
        [this, self_wp, is_owned_sp, d, cb_ptr, oom_ptr]() {
          std::shared_ptr<MountpointQosController> pinned;
          MountpointQosController *self = this;
          if (is_owned_sp) {
            pinned = self_wp.lock();
            if (pinned) {
              pinned->buckets_[static_cast<size_t>(d)].pending_waiters.fetch_sub(
                  1, std::memory_order_acq_rel);
            }
          } else {
            self->buckets_[static_cast<size_t>(d)].pending_waiters.fetch_sub(
                1, std::memory_order_acq_rel);
          }
          if (*oom_ptr) {
            (*oom_ptr)();
          } else if (*cb_ptr) {
            (*cb_ptr)();
          }
        });
  } catch (const std::bad_alloc &) {
    b.pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
    if (on_oom) {
      on_oom();
    } else if (on_admitted) {
      on_admitted();
    }
  }
}

void MountpointQosController::acquire_dual_async(
    Dim iops_dim, uint64_t iops_cost, Dim bw_dim, uint64_t bytes,
    const std::string &mount_key, std::function<void()> on_admitted,
    MountpointQosWorker *worker, std::function<void()> on_oom) {
  acquire_dual_async_impl(iops_dim, iops_cost, bw_dim, bytes, mount_key,
                          std::move(on_admitted), worker, std::move(on_oom),
                          /*already_counted_throttle=*/false);
}

void MountpointQosController::acquire_dual_async_impl(
    Dim iops_dim, uint64_t iops_cost, Dim bw_dim, uint64_t bytes,
    const std::string &mount_key, std::function<void()> on_admitted,
    MountpointQosWorker *worker, std::function<void()> on_oom,
    bool already_counted_throttle) {
  auto &bi = buckets_[static_cast<size_t>(iops_dim)];
  auto &bb = buckets_[static_cast<size_t>(bw_dim)];
  if (!on_admitted) {
    if (already_counted_throttle) {
      bi.pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
      bb.pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
    }
    return;
  }
  const uint32_t iops_bit = 1u << static_cast<uint32_t>(iops_dim);
  const uint32_t bw_bit = 1u << static_cast<uint32_t>(bw_dim);
  const uint32_t mask = iops_bit | bw_bit;
  const uint32_t active = active_mask_.load(std::memory_order_relaxed) & mask;
  if (stopping_.load(std::memory_order_acquire) || active == 0) {
    // P45-7: Release BOTH buckets' pending_waiters on full disable / stop!
    if (already_counted_throttle) {
      bi.pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
      bb.pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
    }
    on_admitted();
    return;
  }
  if (active == iops_bit) {
    // P45-7: Dual -> single downgrade (BW disabled): release BW's waiter count
    // before forwarding IOPS's waiter ownership to acquire_single_async_impl.
    if (already_counted_throttle) {
      bb.pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
    }
    acquire_single_async_impl(iops_dim, iops_cost, mount_key,
                              std::move(on_admitted), worker, std::move(on_oom),
                              already_counted_throttle);
    return;
  }
  if (active == bw_bit) {
    // P45-7: Dual -> single downgrade (IOPS disabled): release IOPS's waiter
    // count before forwarding BW's waiter ownership to acquire_single_async_impl.
    if (already_counted_throttle) {
      bi.pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
    }
    acquire_single_async_impl(bw_dim, bytes, mount_key, std::move(on_admitted),
                              worker, std::move(on_oom),
                              already_counted_throttle);
    return;
  }

  DualTryResult res = try_consume_dual_atomic(
      iops_dim, iops_cost, bw_dim, bytes, steady_now_ns(),
      /*check_fifo=*/!already_counted_throttle);
  if (res.admitted) {
    if (already_counted_throttle) {
      bi.pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
      bb.pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
    }
    on_admitted();
    return;
  }

  uint64_t wi = res.wi_us;
  uint64_t wb = res.wb_us;
  uint64_t w_us = std::max<uint64_t>(100ULL, std::max(wi, wb));
  if (!already_counted_throttle) {
    bi.pending_waiters.fetch_add(1, std::memory_order_acq_rel);
    bb.pending_waiters.fetch_add(1, std::memory_order_acq_rel);
    if (wi >= wb) {
      bi.throttled.fetch_add(1, std::memory_order_relaxed);
    } else {
      bb.throttled.fetch_add(1, std::memory_order_relaxed);
    }
    throttled_ops_.fetch_add(1, std::memory_order_relaxed);
  }
  throttle_wait_us_.fetch_add(w_us, std::memory_order_relaxed);
  MountpointQosWorker *w = worker ? worker : &MountpointQosWorker::global();
  std::weak_ptr<MountpointQosController> self_wp = weak_from_this();
  const bool is_owned_sp = !self_wp.expired();
  try {
    auto cb_ptr = std::make_shared<std::function<void()>>();
    auto oom_ptr = std::make_shared<std::function<void()>>();
    *cb_ptr = std::move(on_admitted);
    *oom_ptr = std::move(on_oom);
    (void)w->schedule_after_us_handle(
        w_us, mount_key,
        [this, self_wp, is_owned_sp, iops_dim, iops_cost, bw_dim, bytes,
         mount_key, cb_ptr, oom_ptr, w]() {
          std::shared_ptr<MountpointQosController> pinned;
          MountpointQosController *self = this;
          if (is_owned_sp) {
            pinned = self_wp.lock();
            if (!pinned) {
              if (*cb_ptr) (*cb_ptr)();
              return;
            }
            self = pinned.get();
          }
          if (self->stopping_.load(std::memory_order_acquire)) {
            self->buckets_[static_cast<size_t>(iops_dim)]
                .pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
            self->buckets_[static_cast<size_t>(bw_dim)]
                .pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
            (*cb_ptr)();
            return;
          }
          self->acquire_dual_async_impl(iops_dim, iops_cost, bw_dim, bytes,
                                        mount_key, std::move(*cb_ptr), w,
                                        std::move(*oom_ptr),
                                        /*already_counted_throttle=*/true);
        },
        [this, self_wp, is_owned_sp, iops_dim, bw_dim, cb_ptr, oom_ptr]() {
          std::shared_ptr<MountpointQosController> pinned;
          MountpointQosController *self = this;
          if (is_owned_sp) {
            pinned = self_wp.lock();
            if (pinned) {
              pinned->buckets_[static_cast<size_t>(iops_dim)]
                  .pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
              pinned->buckets_[static_cast<size_t>(bw_dim)]
                  .pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
            }
          } else {
            self->buckets_[static_cast<size_t>(iops_dim)]
                .pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
            self->buckets_[static_cast<size_t>(bw_dim)]
                .pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
          }
          if (*oom_ptr) {
            (*oom_ptr)();
          } else if (*cb_ptr) {
            (*cb_ptr)();
          }
        });
  } catch (const std::bad_alloc &) {
    bi.pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
    bb.pending_waiters.fetch_sub(1, std::memory_order_acq_rel);
    if (on_oom) {
      on_oom();
    } else if (on_admitted) {
      on_admitted();
    }
  }
}

MountpointQosController::DimConfig MountpointQosController::get_config(
    Dim d) const {
  const size_t idx = static_cast<size_t>(d);
  if (idx >= kNumDims) return {};
  return {buckets_[idx].rate_per_sec.load(std::memory_order_acquire),
          buckets_[idx].burst.load(std::memory_order_acquire)};
}

std::string MountpointQosController::format_status_json() const {
  std::string out =
      "{\"enabled\":" + std::string(any_enabled() ? "true" : "false") +
      ",\"disable_data_write\":" +
      std::string(is_data_write_disabled() ? "true" : "false") +
      ",\"disable_metadata_write\":" +
      std::string(is_metadata_write_disabled() ? "true" : "false") +
      ",\"throttled_ops\":" + std::to_string(throttled_ops()) +
                    ",\"throttle_wait_ms\":" +
                    std::to_string(throttle_wait_us() / 1000ULL) +
                    ",\"oversized_bypasses\":" +
                    std::to_string(oversized_bypasses()) + ",\"dims\":{";
  for (size_t i = 0; i < kNumDims; ++i) {
    if (i > 0) out += ',';
    Dim d = static_cast<Dim>(i);
    out += "\"" + std::string(dim_name(d)) + "\":{\"rate\":" +
           std::to_string(buckets_[i].rate_per_sec.load(
               std::memory_order_acquire)) +
           ",\"burst\":" +
           std::to_string(buckets_[i].burst.load(std::memory_order_acquire)) +
           ",\"throttled\":" +
           std::to_string(
               buckets_[i].throttled.load(std::memory_order_relaxed)) +
           "}";
  }
  out += "}}";
  return out;
}

}  // namespace OssFileSystem

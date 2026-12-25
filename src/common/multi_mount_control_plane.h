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

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "common/mount_manager.h"

namespace OssFileSystem {

// P32-3: Single-Daemon Multi-Mount ControlPlane + Exponential-Backoff
// BackgroundRecoveryTask + Warm-Pool PremountRawFuse / Atomic SwitchBackend.
//
// Designed for high-density K8s/CSI nodes and sub-millisecond Serverless
// sandbox cold starts:
//   1. `recover_mountpoints()`: sorts persisted mount specs newest-first so
//      active workloads recover first, automatically offloading failed mounts
//      to `BackgroundRecoveryTask` instead of blocking healthy mounts.
//   2. `BackgroundRecoveryTask`: asynchronous exponential-backoff retry engine
//      with per-mount cancellation on unmount.
//   3. `premount_raw_fuse()` + `switch_backend()`: maintains a warm pool of
//      pre-mounted raw FUSE slots (`kWarmIdle`) that atomically bind to any
//      target backend/bucket on demand (or hot-swap an active backend with
//      automatic rollback on bind failure).
class MultiMountControlPlane {
 public:
  enum class SlotState : uint8_t {
    kWarmIdle = 0,
    kRecovering = 1,
    kActive = 2,
    kSwitching = 3,
    kFailed = 4,
    kUnmounted = 5,
  };

  static const char *slot_state_name(SlotState s) {
    switch (s) {
      case SlotState::kWarmIdle:
        return "warm_idle";
      case SlotState::kRecovering:
        return "recovering";
      case SlotState::kActive:
        return "active";
      case SlotState::kSwitching:
        return "switching";
      case SlotState::kFailed:
        return "failed";
      case SlotState::kUnmounted:
        return "unmounted";
    }
    return "unknown";
  }

  struct MountSpec {
    std::string mount_id;
    std::string mountpoint;
    std::string backend;
    std::string bucket;
    FuseTransportKind transport = FuseTransportKind::kNativeFuse;
    int raw_fuse_fd = -1;
    uint64_t created_at_ns = 0;
    std::map<std::string, std::string> options;
  };

  // P34-6: Bounded JSON string escaper for control-plane status & logs.
  static std::string escape_json_bounded(std::string_view sv,
                                         size_t max_len = 256) {
    std::string out;
    const size_t lim = std::min(sv.size(), max_len);
    out.reserve(lim + 8);
    static constexpr char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < lim; ++i) {
      unsigned char c = static_cast<unsigned char>(sv[i]);
      if (c == '"') {
        out += "\\\"";
      } else if (c == '\\') {
        out += "\\\\";
      } else if (c == '\n') {
        out += "\\n";
      } else if (c == '\r') {
        out += "\\r";
      } else if (c == '\t') {
        out += "\\t";
      } else if (c < 0x20 || c == 0x7f) {
        out += "\\u00";
        out.push_back(kHex[(c >> 4) & 0xf]);
        out.push_back(kHex[c & 0xf]);
      } else {
        out.push_back(static_cast<char>(c));
      }
    }
    return out;
  }

  enum class PreflushStatus : uint8_t {
    kClean = 0,
    kPending = 1,
    kNotFound = 2,
    kBusy = 3,
  };

  static const char *preflush_status_name(PreflushStatus s) {
    switch (s) {
      case PreflushStatus::kClean:
        return "CLEAN";
      case PreflushStatus::kPending:
        return "PENDING";
      case PreflushStatus::kNotFound:
        return "NOT_FOUND";
      case PreflushStatus::kBusy:
        return "BUSY";
    }
    return "UNKNOWN";
  }

  struct PreflushResult {
    PreflushStatus status = PreflushStatus::kClean;
    uint64_t flushed_files = 0;
    uint64_t remaining_dirty = 0;
    uint64_t elapsed_ms = 0;
    std::string slot_id;
    std::string mountpoint;
  };

  using PreflushCallback = std::function<PreflushResult(uint64_t budget_ms)>;
  // P38-5: Live option-update hook invoked when `update_mount_options()` runs
  // so `mountpoint update_opt` propagates into LiveConfigRegistry,
  // BandwidthGovernor, and MountpointQosController immediately.
  using OptionUpdateCallback =
      std::function<void(const std::string &slot_id,
                         const std::map<std::string, std::string> &updates)>;

  // P39-4: Permanent vs transient mount-recovery error classifier so permanent
  // configuration / auth / permission errors fail fast instead of triggering
  // infinite retry storms.
  static bool is_permanent_recovery_error(int rc) {
    return rc == -EINVAL || rc == -EACCES || rc == -EPERM || rc == -ENOENT ||
           rc == -ENOTDIR || rc == -EOPNOTSUPP || rc == -ENOSYS ||
           rc == -ENODEV || rc == -EILSEQ || rc == -EPROTONOSUPPORT;
  }

  struct SlotInfo {
    std::string slot_id;
    MountSpec spec;
    SlotState state = SlotState::kWarmIdle;
    uint64_t backend_epoch = 0;
    uint32_t recovery_attempts = 0;
    uint32_t active_control_ops = 0;
    bool unmounting = false;
    std::string last_error;
  };

  struct RecoverySummary {
    std::vector<std::string> order_attempted;
    std::vector<std::string> recovered_now;
    std::vector<std::string> scheduled_background;
  };

  using MountCallback = std::function<int(const MountSpec &spec, std::string *err)>;
  using BindBackendCallback =
      std::function<int(const std::string &slot_id, int raw_fuse_fd,
                        const MountSpec &new_spec, std::string *err)>;

  MultiMountControlPlane(uint64_t initial_backoff_ms = 50,
                         uint64_t max_backoff_ms = 2000)
      : initial_backoff_ms_(std::max<uint64_t>(1, initial_backoff_ms)),
        max_backoff_ms_(std::max<uint64_t>(initial_backoff_ms_, max_backoff_ms)) {}

  ~MultiMountControlPlane() { stop_background_recovery(); }

  MultiMountControlPlane(const MultiMountControlPlane &) = delete;
  MultiMountControlPlane &operator=(const MultiMountControlPlane &) = delete;

  static MultiMountControlPlane &global() {
    static MultiMountControlPlane inst;
    return inst;
  }

  // Pre-mounts a raw FUSE slot into the warm pool (no backend bound yet).
  bool premount_raw_fuse(const std::string &slot_id,
                         const std::string &mountpoint, int raw_fuse_fd,
                         FuseTransportKind transport = FuseTransportKind::kNativeFuse) {
    if (slot_id.empty() || mountpoint.empty()) return false;
    std::lock_guard<std::mutex> lk(mu_);
    if (slots_.count(slot_id) != 0) return false;
    SlotInfo info;
    info.slot_id = slot_id;
    info.spec.mount_id = slot_id;
    info.spec.mountpoint = mountpoint;
    info.spec.raw_fuse_fd = raw_fuse_fd;
    info.spec.transport = transport;
    info.spec.created_at_ns = now_ns();
    info.state = SlotState::kWarmIdle;
    slots_[slot_id] = std::move(info);
    return true;
  }

  // Claims an idle warm-pool slot (if any) and returns its slot_id.
  bool acquire_warm_slot(std::string *slot_id_out) {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto &kv : slots_) {
      if (kv.second.state == SlotState::kWarmIdle) {
        if (slot_id_out) *slot_id_out = kv.first;
        return true;
      }
    }
    return false;
  }

  // Atomically binds or hot-swaps a backend onto a pre-mounted or active slot.
  // Automatically rolls back to the previous state/spec if `bind_fn` fails.
  int switch_backend(const std::string &slot_id, const MountSpec &new_backend,
                     BindBackendCallback bind_fn, std::string *err_out = nullptr) {
    SlotInfo prev_snapshot;
    int fd = -1;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = slots_.find(slot_id);
      if (it == slots_.end()) {
        if (err_out) *err_out = "unknown slot_id: " + slot_id;
        return -ENOENT;
      }
      if (it->second.state == SlotState::kSwitching ||
          it->second.state == SlotState::kUnmounted) {
        if (err_out) *err_out = "slot busy or unmounted";
        return -EBUSY;
      }
      prev_snapshot = it->second;
      fd = it->second.spec.raw_fuse_fd;
      it->second.state = SlotState::kSwitching;
    }

    std::string bind_err;
    int rc = bind_fn ? bind_fn(slot_id, fd, new_backend, &bind_err) : 0;

    std::lock_guard<std::mutex> lk(mu_);
    auto it = slots_.find(slot_id);
    if (it == slots_.end()) return -ENOENT;
    if (rc != 0) {
      // Atomic rollback to previous healthy state
      it->second.state = prev_snapshot.state;
      it->second.last_error = bind_err;
      if (err_out) *err_out = bind_err;
      return rc;
    }

    it->second.spec.backend = new_backend.backend;
    it->second.spec.bucket = new_backend.bucket;
    it->second.spec.options = new_backend.options;
    if (!new_backend.mountpoint.empty()) {
      it->second.spec.mountpoint = new_backend.mountpoint;
    }
    it->second.state = SlotState::kActive;
    it->second.backend_epoch++;
    it->second.last_error.clear();

    MountInstanceDescriptor desc;
    desc.mount_id = slot_id;
    desc.mountpoint = it->second.spec.mountpoint;
    desc.backend = it->second.spec.backend;
    desc.bucket = it->second.spec.bucket;
    desc.transport = it->second.spec.transport;
    MountInstanceManager::global().unregister_mount(slot_id);
    (void)MountInstanceManager::global().register_mount(std::move(desc));
    return 0;
  }

  // Recovers a batch of persisted mountpoints newest-first (`created_at_ns`
  // descending). Any mount failing immediate recovery is handed to the
  // asynchronous exponential-backoff BackgroundRecoveryTask.
  RecoverySummary recover_mountpoints(std::vector<MountSpec> specs,
                                      MountCallback mount_fn,
                                      uint32_t max_bg_attempts = 8) {
    std::sort(specs.begin(), specs.end(),
              [](const MountSpec &a, const MountSpec &b) {
                if (a.created_at_ns != b.created_at_ns) {
                  return a.created_at_ns > b.created_at_ns;  // newest-first!
                }
                return a.mount_id < b.mount_id;
              });

    RecoverySummary sum;
    for (const auto &sp : specs) {
      sum.order_attempted.push_back(sp.mount_id);
      std::string err;
      int rc = mount_fn ? mount_fn(sp, &err) : 0;
      if (rc == 0) {
        std::lock_guard<std::mutex> lk(mu_);
        SlotInfo info;
        info.slot_id = sp.mount_id;
        info.spec = sp;
        info.state = SlotState::kActive;
        info.backend_epoch = 1;
        slots_[sp.mount_id] = std::move(info);
        sum.recovered_now.push_back(sp.mount_id);
      } else if (is_permanent_recovery_error(rc)) {
        std::lock_guard<std::mutex> lk(mu_);
        SlotInfo info;
        info.slot_id = sp.mount_id;
        info.spec = sp;
        info.state = SlotState::kFailed;
        info.recovery_attempts = 1;
        info.last_error = err.empty() ? "permanent mount error" : err;
        slots_[sp.mount_id] = std::move(info);
      } else {
        schedule_background_recovery(sp, mount_fn, max_bg_attempts, err);
        sum.scheduled_background.push_back(sp.mount_id);
      }
    }
    return sum;
  }

  // Registers an active mountpoint slot (e.g. single-mount or multi-mount
  // startup) with an optional bounded preflush callback.
  bool register_active_slot(const MountSpec &spec,
                            PreflushCallback preflush_cb = nullptr) {
    if (spec.mount_id.empty()) return false;
    std::lock_guard<std::mutex> lk(mu_);
    SlotInfo info;
    info.slot_id = spec.mount_id;
    info.spec = spec;
    if (info.spec.created_at_ns == 0) info.spec.created_at_ns = now_ns();
    info.state = SlotState::kActive;
    info.backend_epoch = 1;
    slots_[spec.mount_id] = std::move(info);
    if (preflush_cb) {
      preflush_cbs_[spec.mount_id] = std::move(preflush_cb);
    }
    return true;
  }

  // P34-6 (ByteFuse 41b1e8801..0403417f6): Lifecycle control-op pin so
  // `remove_slot()` drains any in-flight `preflush` / `update_opt` before
  // teardown completes.
  bool begin_control_op(const std::string &slot_id) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = slots_.find(slot_id);
    if (it == slots_.end() || it->second.unmounting ||
        it->second.state == SlotState::kUnmounted) {
      return false;
    }
    it->second.active_control_ops++;
    return true;
  }

  void end_control_op(const std::string &slot_id) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = slots_.find(slot_id);
    if (it != slots_.end() && it->second.active_control_ops > 0) {
      it->second.active_control_ops--;
      if (it->second.active_control_ops == 0) {
        control_cv_.notify_all();
      }
    }
  }

  // Bounded single-mount preflush by slot_id OR mountpoint path.
  PreflushResult preflush_mountpoint(const std::string &slot_or_mountpoint,
                                     uint64_t budget_ms = 5000) {
    PreflushResult res;
    std::string target_slot;
    std::string target_mp;
    PreflushCallback cb;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = slots_.find(slot_or_mountpoint);
      if (it == slots_.end()) {
        for (auto sit = slots_.begin(); sit != slots_.end(); ++sit) {
          if (sit->second.spec.mountpoint == slot_or_mountpoint) {
            it = sit;
            break;
          }
        }
      }
      if (it == slots_.end()) {
        res.status = PreflushStatus::kNotFound;
        return res;
      }
      if (it->second.unmounting || it->second.state == SlotState::kUnmounted ||
          it->second.state == SlotState::kSwitching) {
        res.status = PreflushStatus::kBusy;
        res.slot_id = it->second.slot_id;
        res.mountpoint = it->second.spec.mountpoint;
        return res;
      }
      it->second.active_control_ops++;
      target_slot = it->second.slot_id;
      target_mp = it->second.spec.mountpoint;
      auto cit = preflush_cbs_.find(target_slot);
      if (cit != preflush_cbs_.end()) cb = cit->second;
    }

    const uint64_t t0 = now_ms();
    if (cb) {
      res = cb(std::max<uint64_t>(1, budget_ms));
    } else {
      res.status = PreflushStatus::kClean;
    }
    res.slot_id = target_slot;
    res.mountpoint = target_mp;
    if (res.elapsed_ms == 0) {
      uint64_t t1 = now_ms();
      res.elapsed_ms = (t1 >= t0) ? (t1 - t0) : 0;
    }
    end_control_op(target_slot);
    return res;
  }

  void set_option_update_callback(OptionUpdateCallback cb) {
    std::lock_guard<std::mutex> lk(mu_);
    option_update_cb_ = std::move(cb);
  }

  // P76 (G71-P1-16): Expose option-update mutex so vhost-user snapshot LOAD
  // can mutually exclude concurrent live mount option updates via try_to_lock.
  std::mutex &option_update_mutex() { return option_update_mu_; }

  // Updates runtime options for a managed mountpoint (`mountpoint update_opt`).
  // P54 (P2-28): Non-blocking option-update gate (`try_lock -> -EBUSY`) with
  // two-phase validation & rollback if validator/callback fails.
  int update_mount_options_ex(
      const std::string &slot_id,
      const std::map<std::string, std::string> &updates,
      const std::function<int(const std::string &,
                              const std::map<std::string, std::string> &)>
          &validator = nullptr) {
    std::unique_lock<std::mutex> opt_lk(option_update_mu_, std::try_to_lock);
    if (!opt_lk.owns_lock()) return -EBUSY;
    std::map<std::string, std::string> prev_opts;
    OptionUpdateCallback cb;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = slots_.find(slot_id);
      if (it == slots_.end() || it->second.unmounting) return -ENOENT;
      prev_opts = it->second.spec.options;
      cb = option_update_cb_;
    }
    if (validator) {
      int vr = validator(slot_id, updates);
      if (vr < 0) return vr;
    }
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = slots_.find(slot_id);
      if (it == slots_.end() || it->second.unmounting) return -ENOENT;
      for (const auto &kv : updates) {
        it->second.spec.options[kv.first] = kv.second;
      }
    }
    if (cb) {
      try {
        cb(slot_id, updates);
      } catch (...) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = slots_.find(slot_id);
        if (it != slots_.end()) it->second.spec.options = std::move(prev_opts);
        return -EIO;
      }
    }
    return 0;
  }

  bool update_mount_options(const std::string &slot_id,
                            const std::map<std::string, std::string> &updates) {
    return update_mount_options_ex(slot_id, updates) == 0;
  }

  bool remove_slot(const std::string &slot_id,
                   uint64_t control_drain_ms = 5000) {
    {
      std::lock_guard<std::mutex> lk(bg_mu_);
      bg_tasks_.erase(slot_id);
    }
    MountInstanceManager::global().unregister_mount(slot_id);
    std::unique_lock<std::mutex> lk(mu_);
    auto it = slots_.find(slot_id);
    if (it == slots_.end()) return false;
    it->second.unmounting = true;
    it->second.state = SlotState::kUnmounted;
    if (it->second.active_control_ops > 0) {
      control_cv_.wait_for(
          lk, std::chrono::milliseconds(control_drain_ms), [&]() {
            auto cur = slots_.find(slot_id);
            return cur == slots_.end() || cur->second.active_control_ops == 0;
          });
    }
    preflush_cbs_.erase(slot_id);
    return slots_.erase(slot_id) > 0;
  }

  bool get_slot(const std::string &slot_id, SlotInfo *out) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = slots_.find(slot_id);
    if (it == slots_.end()) return false;
    if (out) *out = it->second;
    return true;
  }

  size_t warm_idle_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    size_t n = 0;
    for (const auto &kv : slots_) {
      if (kv.second.state == SlotState::kWarmIdle) ++n;
    }
    return n;
  }

  void stop_background_recovery() {
    std::thread th;
    {
      std::lock_guard<std::mutex> lk(bg_mu_);
      bg_stop_ = true;
      bg_cv_.notify_all();
      th = std::move(bg_thread_);
    }
    if (th.joinable()) th.join();
  }

  std::string format_status_json() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::ostringstream oss;
    oss << "{\"slot_count\":" << slots_.size() << ",\"slots\":[";
    bool first = true;
    for (const auto &kv : slots_) {
      if (!first) oss << ',';
      first = false;
      const auto &s = kv.second;
      oss << "{\"slot_id\":\"" << escape_json_bounded(s.slot_id)
          << "\",\"mountpoint\":\"" << escape_json_bounded(s.spec.mountpoint)
          << "\",\"backend\":\"" << escape_json_bounded(s.spec.backend)
          << "\",\"bucket\":\"" << escape_json_bounded(s.spec.bucket)
          << "\",\"state\":\"" << slot_state_name(s.state)
          << "\",\"backend_epoch\":" << s.backend_epoch
          << ",\"active_control_ops\":" << s.active_control_ops
          << ",\"recovery_attempts\":" << s.recovery_attempts << "}";
    }
    oss << "]}";
    return oss.str();
  }

 private:
  struct PendingRecovery {
    MountSpec spec;
    MountCallback cb;
    uint32_t attempts = 0;
    uint32_t max_attempts = 8;
    uint64_t next_retry_ms = 0;
    uint64_t backoff_ms = 50;
  };

  static uint64_t now_ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  static uint64_t now_ms() { return now_ns() / 1000000ULL; }

  void schedule_background_recovery(const MountSpec &sp, MountCallback cb,
                                    uint32_t max_attempts,
                                    const std::string &initial_err) {
    {
      std::lock_guard<std::mutex> lk(mu_);
      SlotInfo info;
      info.slot_id = sp.mount_id;
      info.spec = sp;
      info.state = SlotState::kRecovering;
      info.recovery_attempts = 1;
      info.last_error = initial_err;
      slots_[sp.mount_id] = std::move(info);
    }
    std::lock_guard<std::mutex> lk(bg_mu_);
    PendingRecovery task;
    task.spec = sp;
    task.cb = std::move(cb);
    task.attempts = 1;
    task.max_attempts = std::max<uint32_t>(1, max_attempts);
    task.backoff_ms = initial_backoff_ms_;
    task.next_retry_ms = now_ms() + initial_backoff_ms_;
    bg_tasks_[sp.mount_id] = std::move(task);
    bg_stop_ = false;
    if (!bg_thread_.joinable()) {
      bg_thread_ = std::thread([this]() { recovery_loop(); });
    }
    bg_cv_.notify_all();
  }

  void recovery_loop() {
    while (true) {
      std::vector<PendingRecovery> due;
      uint64_t sleep_ms = 50;
      {
        std::unique_lock<std::mutex> lk(bg_mu_);
        if (bg_stop_) break;
        if (bg_tasks_.empty()) {
          bg_cv_.wait(lk, [this]() { return bg_stop_ || !bg_tasks_.empty(); });
          if (bg_stop_) break;
        }
        const uint64_t cur = now_ms();
        uint64_t earliest = UINT64_MAX;
        for (auto it = bg_tasks_.begin(); it != bg_tasks_.end();) {
          if (it->second.next_retry_ms <= cur) {
            due.push_back(it->second);
            it = bg_tasks_.erase(it);
          } else {
            earliest = std::min(earliest, it->second.next_retry_ms);
            ++it;
          }
        }
        if (due.empty() && earliest != UINT64_MAX) {
          sleep_ms = std::min<uint64_t>(earliest - cur, 100);
          bg_cv_.wait_for(lk, std::chrono::milliseconds(sleep_ms));
          continue;
        }
      }

      for (auto &task : due) {
        std::string err;
        int rc = task.cb ? task.cb(task.spec, &err) : 0;
        task.attempts++;
        if (rc == 0) {
          std::lock_guard<std::mutex> lk(mu_);
          auto it = slots_.find(task.spec.mount_id);
          if (it != slots_.end()) {
            it->second.state = SlotState::kActive;
            it->second.backend_epoch++;
            it->second.recovery_attempts = task.attempts;
            it->second.last_error.clear();
          }
        } else if (task.attempts >= task.max_attempts ||
                   is_permanent_recovery_error(rc)) {
          std::lock_guard<std::mutex> lk(mu_);
          auto it = slots_.find(task.spec.mount_id);
          if (it != slots_.end()) {
            it->second.state = SlotState::kFailed;
            it->second.recovery_attempts = task.attempts;
            it->second.last_error = err;
          }
        } else {
          {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = slots_.find(task.spec.mount_id);
            if (it == slots_.end()) continue;  // Unmounted while recovering
            it->second.recovery_attempts = task.attempts;
            it->second.last_error = err;
          }
          task.backoff_ms = std::min<uint64_t>(task.backoff_ms * 2, max_backoff_ms_);
          task.next_retry_ms = now_ms() + task.backoff_ms;
          std::lock_guard<std::mutex> lk(bg_mu_);
          if (!bg_stop_) {
            bg_tasks_[task.spec.mount_id] = std::move(task);
          }
        }
      }
    }
  }

  uint64_t initial_backoff_ms_;
  uint64_t max_backoff_ms_;
  mutable std::mutex mu_;
  std::mutex option_update_mu_;
  std::condition_variable control_cv_;
  std::map<std::string, SlotInfo> slots_;
  std::unordered_map<std::string, PreflushCallback> preflush_cbs_;
  OptionUpdateCallback option_update_cb_;

  std::mutex bg_mu_;
  std::condition_variable bg_cv_;
  std::unordered_map<std::string, PendingRecovery> bg_tasks_;
  bool bg_stop_ = false;
  std::thread bg_thread_;
};

}  // namespace OssFileSystem

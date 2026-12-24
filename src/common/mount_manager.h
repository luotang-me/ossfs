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

#include <cstdint>
#include <ctime>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "common/shared_staging_quota.h"
#include "common/staging_fs_guard.h"

namespace OssFileSystem {

// P8-2 (Single-Daemon Multi-Mount Manager + Transport Abstraction):
// Decouples FUSE transport flavors (Native /dev/fuse, Linux 6.14+ FUSE_IO_URING,
// VDUSE virtio-fs, vhost-user-fs) from filesystem mount lifecycle and tracks
// all active mount instances sharing a common `SharedStagingQuota`.

enum class FuseTransportKind : uint8_t {
  kNativeFuse = 0,
  kFuseIoUring = 1,
  kVduse = 2,
  kVhostUser = 3,
};

inline const char *fuse_transport_name(FuseTransportKind k) {
  switch (k) {
    case FuseTransportKind::kNativeFuse:
      return "native_dev_fuse";
    case FuseTransportKind::kFuseIoUring:
      return "fuse_io_uring";
    case FuseTransportKind::kVduse:
      return "vduse_virtiofs";
    case FuseTransportKind::kVhostUser:
      return "vhost_user_fs";
  }
  return "unknown";
}

struct FuseTransportStats {
  FuseTransportKind kind = FuseTransportKind::kNativeFuse;
  bool running = false;
  bool reconnected = false;
  uint32_t active_queues = 0;
  uint64_t requests_total = 0;
  uint64_t bytes_in = 0;
  uint64_t bytes_out = 0;
  uint64_t errors = 0;
  uint64_t control_msgs = 0;
  uint64_t irq_or_call_signals = 0;
  uint64_t irq_suppressed = 0;
  uint64_t indirect_descs = 0;
  uint64_t scatter_zero_copy_ops = 0;
};

// Unified transport interface across Native /dev/fuse, FUSE_IO_URING, VDUSE
// virtio-fs, and QEMU/Cloud-Hypervisor vhost-user-fs backends.
class IFuseTransport {
 public:
  virtual ~IFuseTransport() = default;
  virtual FuseTransportKind transport_kind() const = 0;
  virtual std::string transport_endpoint() const = 0;
  virtual bool running() const = 0;
  virtual void stop() = 0;
  virtual FuseTransportStats transport_stats() const = 0;

  // Optional active host-to-guest cache invalidation over Virtio-FS
  // Notification Queue (VIRTIO_FS_F_NOTIFICATION).
  virtual bool notification_queue_enabled() const { return false; }
  virtual bool notify_inval_inode(uint64_t /*nodeid*/, int64_t /*off*/,
                                  int64_t /*len*/) {
    return false;
  }
  virtual bool notify_inval_entry(uint64_t /*parent*/,
                                  std::string_view /*name*/) {
    return false;
  }
  virtual bool notify_delete(uint64_t /*parent*/, uint64_t /*child*/,
                             std::string_view /*name*/) {
    return false;
  }

  // P36-1: Live per-vring diagnostics JSON array (VDUSE & vhost-user-fs).
  virtual std::string format_vring_diagnostics_json() const { return "[]"; }
};

// Lightweight IFuseTransport adapter wrapping the native /dev/fuse or
// FUSE_IO_URING libfuse3 session so all 3 transport families share one
// observability & lifecycle contract in MountInstanceManager.
class NativeFuseTransportView : public IFuseTransport {
 public:
  using StatsProvider = std::function<FuseTransportStats()>;
  using StopFn = std::function<void()>;

  NativeFuseTransportView(FuseTransportKind kind, std::string endpoint,
                          StatsProvider stats_fn = nullptr,
                          StopFn stop_fn = nullptr)
      : kind_(kind),
        endpoint_(std::move(endpoint)),
        stats_fn_(std::move(stats_fn)),
        stop_fn_(std::move(stop_fn)) {}

  FuseTransportKind transport_kind() const override { return kind_; }
  std::string transport_endpoint() const override { return endpoint_; }
  bool running() const override {
    if (stats_fn_) return stats_fn_().running;
    return running_;
  }
  void stop() override {
    running_ = false;
    if (stop_fn_) stop_fn_();
  }
  FuseTransportStats transport_stats() const override {
    if (stats_fn_) return stats_fn_();
    FuseTransportStats st;
    st.kind = kind_;
    st.running = running_;
    return st;
  }

 private:
  FuseTransportKind kind_ = FuseTransportKind::kNativeFuse;
  std::string endpoint_;
  StatsProvider stats_fn_;
  StopFn stop_fn_;
  bool running_ = true;
};

struct MountInstanceDescriptor {
  std::string mount_id;
  std::string mountpoint;
  std::string backend;      // e.g. "s3", "oss", "onedrive"
  std::string bucket;
  std::string transport_endpoint;
  FuseTransportKind transport = FuseTransportKind::kNativeFuse;
  int64_t mounted_at_sec = 0;
  uint64_t fuse_ops_total = 0;
  uint64_t staging_used_bytes = 0;
  bool readonly = false;
  bool active = true;
};

class MountInstanceManager {
 public:
  explicit MountInstanceManager(
      uint64_t shared_quota_bytes = 16ULL * 1024 * 1024 * 1024)
      : shared_quota_(shared_quota_bytes) {}

  static MountInstanceManager &global() {
    static MountInstanceManager inst;
    return inst;
  }

  SharedStagingQuota &shared_quota() { return shared_quota_; }
  const SharedStagingQuota &shared_quota() const { return shared_quota_; }

  // P30 (P1): Configures automatic staging quota rebalancing across active
  // mounts whenever mounts join/leave via StagingFsGuard::reconfigure_auto_quota_shares.
  void configure_auto_staging_rebalance(const std::string &staging_dir,
                                        uint64_t part_size = 8ULL * 1024 * 1024) {
    std::lock_guard<std::mutex> lk(mu_);
    auto_staging_dir_ = staging_dir;
    auto_staging_part_size_ = std::max<uint64_t>(part_size, 4ULL * 1024 * 1024);
  }

  void rebalance_auto_staging_quota() {
    std::string dir;
    uint64_t part_sz = 0;
    uint32_t count = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      dir = auto_staging_dir_;
      part_sz = auto_staging_part_size_;
      count = static_cast<uint32_t>(std::max<size_t>(1, instances_.size()));
    }
    if (dir.empty()) return;
    uint64_t per_mount =
        StagingFsGuard::reconfigure_auto_quota_shares(dir, count, part_sz);
    if (per_mount > 0) {
      shared_quota_.set_total_limit(per_mount * count);
    }
  }

  bool register_mount(MountInstanceDescriptor desc,
                      SharedStagingQuota::EvictCallback evict_cb = nullptr) {
    if (desc.mount_id.empty()) return false;
    if (desc.mounted_at_sec == 0) {
      desc.mounted_at_sec = static_cast<int64_t>(std::time(nullptr));
    }
    desc.active = true;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (instances_.count(desc.mount_id) != 0) return false;
      instances_[desc.mount_id] = desc;
    }
    (void)shared_quota_.join(desc.mount_id, std::move(evict_cb));
    rebalance_auto_staging_quota();
    return true;
  }

  void unregister_mount(const std::string &mount_id) {
    {
      std::lock_guard<std::mutex> lk(mu_);
      instances_.erase(mount_id);
      transports_.erase(mount_id);
    }
    shared_quota_.leave(mount_id);
    rebalance_auto_staging_quota();
  }

  void attach_transport(const std::string &mount_id,
                        IFuseTransport *transport) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!transport) {
      transports_.erase(mount_id);
      return;
    }
    transports_[mount_id] = transport;
    auto it = instances_.find(mount_id);
    if (it != instances_.end()) {
      it->second.transport = transport->transport_kind();
      it->second.transport_endpoint = transport->transport_endpoint();
    }
  }

  void detach_transport(const std::string &mount_id) {
    std::lock_guard<std::mutex> lk(mu_);
    transports_.erase(mount_id);
  }

  bool get_transport_stats(const std::string &mount_id,
                           FuseTransportStats *stats_out) const {
    if (!stats_out) return false;
    IFuseTransport *tr = nullptr;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = transports_.find(mount_id);
      if (it == transports_.end() || !it->second) return false;
      tr = it->second;
    }
    *stats_out = tr->transport_stats();
    return true;
  }

  void update_transport(const std::string &mount_id, FuseTransportKind kind) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = instances_.find(mount_id);
    if (it != instances_.end()) {
      it->second.transport = kind;
    }
  }

  void update_ops_count(const std::string &mount_id, uint64_t ops) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = instances_.find(mount_id);
    if (it != instances_.end()) {
      it->second.fuse_ops_total = ops;
    }
  }

  std::vector<MountInstanceDescriptor> list_mounts() const {
    std::vector<std::pair<MountInstanceDescriptor, IFuseTransport *>> snap;
    {
      std::lock_guard<std::mutex> lk(mu_);
      snap.reserve(instances_.size());
      for (const auto &[id, d] : instances_) {
        auto tit = transports_.find(id);
        IFuseTransport *tr = (tit != transports_.end()) ? tit->second : nullptr;
        snap.emplace_back(d, tr);
      }
    }
    std::vector<MountInstanceDescriptor> out;
    out.reserve(snap.size());
    for (auto &[copy, tr] : snap) {
      copy.staging_used_bytes = shared_quota_.mount_used_bytes(copy.mount_id);
      if (tr) {
        auto ts = tr->transport_stats();
        copy.transport = ts.kind;
        if (copy.transport_endpoint.empty()) {
          copy.transport_endpoint = tr->transport_endpoint();
        }
        if (ts.requests_total > copy.fuse_ops_total) {
          copy.fuse_ops_total = ts.requests_total;
        }
      }
      out.push_back(std::move(copy));
    }
    return out;
  }

  size_t active_mount_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return instances_.size();
  }

  std::string format_json() const {
    auto list = list_mounts();
    auto q = shared_quota_.snapshot();
    std::string out = "{";
    out += "\"active_mounts\":" + std::to_string(list.size());
    out += ",\"shared_quota_limit_bytes\":" + std::to_string(q.total_limit_bytes);
    out += ",\"shared_quota_used_bytes\":" + std::to_string(q.total_used_bytes);
    out += ",\"shared_quota_clean_evicted_bytes\":" +
           std::to_string(q.clean_evicted_bytes);
    out += ",\"shared_quota_dirty_evicted_bytes\":" +
           std::to_string(q.dirty_evicted_bytes);
    out += ",\"shared_quota_fair_tier_defers\":" +
           std::to_string(q.fair_tier_defers);
    out += ",\"mounts\":[";
    for (size_t i = 0; i < list.size(); ++i) {
      if (i > 0) out += ",";
      const auto &m = list[i];
      out += "{\"mount_id\":\"" + escape_json(m.mount_id) + "\"";
      out += ",\"mountpoint\":\"" + escape_json(m.mountpoint) + "\"";
      out += ",\"backend\":\"" + escape_json(m.backend) + "\"";
      out += ",\"bucket\":\"" + escape_json(m.bucket) + "\"";
      out += ",\"transport\":\"" + std::string(fuse_transport_name(m.transport)) + "\"";
      if (!m.transport_endpoint.empty()) {
        out += ",\"transport_endpoint\":\"" + escape_json(m.transport_endpoint) + "\"";
      }
      out += ",\"readonly\":" + std::string(m.readonly ? "true" : "false");
      out += ",\"mounted_at_sec\":" + std::to_string(m.mounted_at_sec);
      out += ",\"fuse_ops_total\":" + std::to_string(m.fuse_ops_total);
      out += ",\"staging_used_bytes\":" + std::to_string(m.staging_used_bytes);
      FuseTransportStats ts;
      if (get_transport_stats(m.mount_id, &ts)) {
        out += ",\"transport_queues\":" + std::to_string(ts.active_queues);
        out += ",\"transport_bytes_in\":" + std::to_string(ts.bytes_in);
        out += ",\"transport_bytes_out\":" + std::to_string(ts.bytes_out);
        out += ",\"transport_errors\":" + std::to_string(ts.errors);
        out += ",\"transport_indirect_descs\":" + std::to_string(ts.indirect_descs);
        out += ",\"transport_irq_signals\":" + std::to_string(ts.irq_or_call_signals);
        out += ",\"transport_irq_suppressed\":" + std::to_string(ts.irq_suppressed);
        out += ",\"transport_scatter_zc_ops\":" +
               std::to_string(ts.scatter_zero_copy_ops);
      }
      out += "}";
    }
    out += "]}\n";
    return out;
  }

 private:
  static std::string escape_json(const std::string &s) {
    std::string r;
    r.reserve(s.size());
    for (char c : s) {
      if (c == '"' || c == '\\') r.push_back('\\');
      r.push_back(c);
    }
    return r;
  }

  mutable std::mutex mu_;
  SharedStagingQuota shared_quota_;
  std::unordered_map<std::string, MountInstanceDescriptor> instances_;
  std::unordered_map<std::string, IFuseTransport *> transports_;
  std::string auto_staging_dir_;
  uint64_t auto_staging_part_size_ = 8ULL * 1024 * 1024;
};

}  // namespace OssFileSystem

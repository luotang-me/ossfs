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

#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_set>

namespace OssFileSystem {
namespace Admin {

// P47-9 (ByteFuse fusecontroller/controller.cc): Control-plane concurrency
// admission gate enforcing:
//   1. Per-mount mutual exclusion (-EBUSY / HTTP 409) for mutating operations.
//   2. Global `max_inflight` backpressure (-EAGAIN / HTTP 429), explicitly
//      exempting health/metrics read-only endpoints (`/metrics`, `/healthz`,
//      `/readyz`, `cd-status`, `ping`).
//   3. Hot-upgrade `fence()` + `wait_drained(timeout_ms)` rejecting new
//      mutating requests with `-ESHUTDOWN` (HTTP 503) while draining active
//      control operations cleanly.
class ControlAdmissionGate {
 public:
  static constexpr size_t kDefaultMaxInflight = 64;

  struct Stats {
    size_t active_inflight = 0;
    size_t active_mutating = 0;
    size_t max_inflight = kDefaultMaxInflight;
    bool fenced = false;
    uint64_t admitted_total = 0;
    uint64_t exempt_total = 0;
    uint64_t rejected_busy_total = 0;
    uint64_t rejected_inflight_total = 0;
    uint64_t rejected_fenced_total = 0;
  };

  class Lease {
   public:
    Lease() = default;
    ~Lease() { release(); }
    Lease(const Lease &) = delete;
    Lease &operator=(const Lease &) = delete;
    Lease(Lease &&other) noexcept
        : gate_(other.gate_),
          mount_key_(std::move(other.mount_key_)),
          mutating_(other.mutating_),
          counted_inflight_(other.counted_inflight_) {
      other.gate_ = nullptr;
      other.mutating_ = false;
      other.counted_inflight_ = false;
    }
    Lease &operator=(Lease &&other) noexcept {
      if (this != &other) {
        release();
        gate_ = other.gate_;
        mount_key_ = std::move(other.mount_key_);
        mutating_ = other.mutating_;
        counted_inflight_ = other.counted_inflight_;
        other.gate_ = nullptr;
        other.mutating_ = false;
        other.counted_inflight_ = false;
      }
      return *this;
    }

    bool valid() const { return gate_ != nullptr; }
    explicit operator bool() const { return valid(); }
    void release() {
      if (gate_) {
        auto *g = gate_;
        std::string mk = std::move(mount_key_);
        bool mut = mutating_;
        bool cnt = counted_inflight_;
        gate_ = nullptr;
        mutating_ = false;
        counted_inflight_ = false;
        g->release_lease(mk, mut, cnt);
      }
    }

   private:
    friend class ControlAdmissionGate;
    Lease(ControlAdmissionGate *gate, std::string mount_key, bool mutating,
          bool counted_inflight)
        : gate_(gate),
          mount_key_(std::move(mount_key)),
          mutating_(mutating),
          counted_inflight_(counted_inflight) {}

    ControlAdmissionGate *gate_ = nullptr;
    std::string mount_key_;
    bool mutating_ = false;
    bool counted_inflight_ = false;
  };

  explicit ControlAdmissionGate(size_t max_inflight = kDefaultMaxInflight)
      : max_inflight_(max_inflight > 0 ? max_inflight : 1) {}

  static ControlAdmissionGate &global();
  static bool is_exempt_endpoint(std::string_view endpoint_or_action);
  static int errno_to_http_status(int rc);

  void set_max_inflight(size_t max_inflight);
  size_t max_inflight() const;

  int try_acquire(std::string_view endpoint_or_action,
                  std::string_view mount_key, bool mutating, Lease *lease_out);

  void fence();
  void unfence();
  bool is_fenced() const;
  bool wait_drained(uint64_t timeout_ms = 5000);

  Stats stats() const;
  void reset_for_test();

 private:
  void release_lease(const std::string &mount_key, bool mutating,
                     bool counted_inflight);

  mutable std::mutex mu_;
  std::condition_variable drain_cv_;
  size_t max_inflight_ = kDefaultMaxInflight;
  size_t active_inflight_ = 0;
  size_t active_mutating_ = 0;
  bool fenced_ = false;
  std::unordered_set<std::string> inflight_mounts_;
  uint64_t admitted_total_ = 0;
  uint64_t exempt_total_ = 0;
  uint64_t rejected_busy_total_ = 0;
  uint64_t rejected_inflight_total_ = 0;
  uint64_t rejected_fenced_total_ = 0;
};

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

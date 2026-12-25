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

#include <errno.h>

#include <cstdint>
#include <functional>
#include <string>

#include "common/control_error.h"
#include "common/daemon_pool.h"

namespace OssFileSystem {

// P56 (P0-B06): Lightweight client control-plane proxy state machine
// (inspired by ByteFuse fuseclient/fuseclient.{h,cc}):
//   1. Structured permanent-error fail-fast (e.g. static_mount_auth_failure,
//      RESOURCELIMITED, EACCES, EINVAL) — never wastes retry budget.
//   2. POSIX errno normalization (`clamp_posix_errno`).
//   3. Anti-leak slot-release invariant: releases a `DaemonPool` slot mount
//      reservation ONLY when remote umount is explicitly confirmed succeeded.
class FuseClientProxy {
 public:
  enum class DeployMode : uint8_t {
    kMultiDaemonPool = 0,
    kSingleDaemon = 1,
  };

  struct MountRequest {
    std::string client_id;
    std::string mountpoint;
    std::string options;
  };

  struct OperationResult {
    bool ok = false;
    int posix_errno = 0;
    size_t slot_id = 0;
    uint32_t attempts = 0;
    bool failed_fast = false;
    bool slot_released = false;
    ControlError error;
  };

  using RemoteMountFn =
      std::function<ControlError(const DaemonPool::Assignment &,
                                 const MountRequest &)>;
  using RemoteUmountFn =
      std::function<ControlError(size_t slot_id, const std::string &mountpoint)>;
  using CheckMountFn =
      std::function<bool(const DaemonPool::Assignment &, const std::string &)>;

  explicit FuseClientProxy(DaemonPool *pool, uint32_t max_retries = 3,
                           DeployMode mode = DeployMode::kMultiDaemonPool)
      : pool_(pool),
        max_retries_(max_retries > 0 ? max_retries : 1),
        deploy_mode_(mode) {}

  void set_check_mount_fn(CheckMountFn fn) { check_mount_fn_ = std::move(fn); }
  DeployMode deploy_mode() const { return deploy_mode_; }

  static bool is_permanent_error(const ControlError &err) {
    if (err.static_mount_auth_failure) return true;
    if (err.detail_code == "RESOURCELIMITED" ||
        err.detail_code == "INVALID_ARG" ||
        err.detail_code == "AUTH_FAIL") {
      return true;
    }
    int pos = clamp_posix_errno(err.code);
    return pos == EACCES || pos == EPERM || pos == EINVAL || pos == ENOENT ||
           pos == ENOTDIR || pos == ENAMETOOLONG || pos == ENOTCONN ||
           pos == ESTALE;
  }

  static bool is_definitive_not_mounted(const ControlError &err, int norm_err) {
    if (err.static_mount_auth_failure) return true;
    if (err.detail_code == "RESOURCELIMITED" ||
        err.detail_code == "INVALID_ARG" ||
        err.detail_code == "AUTH_FAIL") {
      return true;
    }
    // Ambiguous transport/network errors (ETIMEDOUT, EIO, EPIPE, ECONNRESET,
    // EAGAIN, etc.) NEVER prove the daemon did not create the mount!
    return norm_err == EINVAL || norm_err == EACCES || norm_err == EPERM ||
           norm_err == ENOENT || norm_err == ENOSPC || norm_err == ENOTDIR ||
           norm_err == ENAMETOOLONG || norm_err == EROFS || norm_err == ENODEV;
  }

  OperationResult mount(const MountRequest &req, RemoteMountFn rpc_fn) {
    OperationResult res;
    if (!pool_ || !rpc_fn) {
      res.posix_errno = EINVAL;
      res.error.code = EINVAL;
      res.error.detail_code = "INVALID_ARG";
      return res;
    }
    const std::string &mount_key = req.mountpoint;
    // P74 (G71-P0-31): Capture pre-existing ownership atomically from
    // `DaemonPool::assign_mount()` (`Assignment::already_existed`) instead of
    // a racy unlocked `is_mount_assigned()` pre-check.
    bool existed_before_call = false;
    bool recorded_initial_ownership = false;
    for (uint32_t attempt = 1; attempt <= max_retries_; ++attempt) {
      res.attempts = attempt;
      DaemonPool::Assignment asgn;
      int prc = pool_->assign_mount(req.client_id, mount_key, &asgn);
      if (prc != 0) {
        res.posix_errno = clamp_posix_errno(prc);
        res.error.code = res.posix_errno;
        res.error.error_domain = "pool";
        res.error.detail_code = (prc == -ENOSPC) ? "RESOURCELIMITED" : "NO_SLOT";
        if (prc == -ENOSPC) {
          res.failed_fast = true;
          break;
        }
        continue;
      }
      if (!recorded_initial_ownership) {
        existed_before_call = asgn.already_existed;
        recorded_initial_ownership = true;
      }
      if (attempt > 1 && check_mount_fn_ && check_mount_fn_(asgn, mount_key)) {
        res.ok = true;
        res.slot_id = asgn.slot_id;
        return res;
      }
      ControlError cerr = rpc_fn(asgn, req);
      if (cerr.ok()) {
        res.ok = true;
        res.slot_id = asgn.slot_id;
        return res;
      }
      const int norm_err = clamp_posix_errno(cerr.code ? cerr.code : EIO);
      // P66 (G63-P0-29): Retry idempotency — if a retry gets HasMounted/AlreadyExist
      // after an ambiguous earlier attempt, the mount succeeded on the daemon!
      if (attempt > 1 &&
          (cerr.detail_code == "HasMounted" ||
           cerr.detail_code == "AlreadyExist")) {
        res.ok = true;
        res.slot_id = asgn.slot_id;
        return res;
      }
      // P74 (G71-P0-31): NEVER release the pool route on ambiguous transport
      // failures (`ETIMEDOUT`, `EIO`, `EPIPE`, `ECONNRESET`, etc.) so retries
      // stay pinned to the same slot and cannot duplicate-mount across two
      // slots! Release ONLY when the mount did not pre-exist AND the RPC
      // explicitly proves the mount was not created (or conflicted on attempt 1).
      const bool conflict_err =
          (norm_err == EEXIST || norm_err == EBUSY ||
           cerr.detail_code == "AlreadyExist" ||
           cerr.detail_code == "HasMounted" ||
           cerr.detail_code == "MountDetached");
      const bool definitive_not_created =
          is_definitive_not_mounted(cerr, norm_err);
      const bool should_release =
          !existed_before_call &&
          (definitive_not_created || (conflict_err && attempt == 1));
      if (should_release) {
        (void)pool_->release_mount(mount_key);
      }
      res.error = cerr;
      res.posix_errno = norm_err;
      if (conflict_err || is_permanent_error(cerr)) {
        res.failed_fast = true;
        set_last_control_error(cerr);
        break;
      }
    }
    return res;
  }

  // Anti-leak invariant: releases the pool slot reservation ONLY when remote
  // umount explicitly confirms success (`cerr.ok()`).
  OperationResult umount(size_t slot_id, const std::string &mountpoint,
                         RemoteUmountFn rpc_fn) {
    OperationResult res;
    res.slot_id = slot_id;
    res.attempts = 1;
    if (!pool_ || !rpc_fn) {
      res.posix_errno = EINVAL;
      return res;
    }
    ControlError cerr = rpc_fn(slot_id, mountpoint);
    if (cerr.ok()) {
      (void)pool_->release_mount(mountpoint);
      res.ok = true;
      res.slot_released = true;
      return res;
    }
    // Umount failed/uncertain -> MUST NOT release slot!
    res.ok = false;
    res.slot_released = false;
    res.error = cerr;
    res.posix_errno = clamp_posix_errno(cerr.code ? cerr.code : EIO);
    set_last_control_error(cerr);
    return res;
  }

 private:
  DaemonPool *pool_;
  uint32_t max_retries_;
  DeployMode deploy_mode_ = DeployMode::kMultiDaemonPool;
  CheckMountFn check_mount_fn_;
};

}  // namespace OssFileSystem

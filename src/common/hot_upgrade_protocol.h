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

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>
#include <vector>

namespace OssFileSystem {

// Peer-to-peer UDS SCM_RIGHTS 3-phase lossless daemon hot-upgrade protocol
// (inspired by ByteDrive bddaemon/hot_upgrade.h):
//   Works standalone without systemd (e.g. Kubernetes sidecars, bare-metal
//   VDUSE / FUSE / P2P daemons) with strict capability negotiation and clean
//   rollback whenever the new daemon aborts before UPGRADE_EXIT:
//     Phase 1: UPGRADE_HANDSHAKE      (new -> old: proto_ver, state_ver, caps)
//              <- UPGRADE_HANDSHAKE_ACK (old -> new: status, err_msg)
//     Phase 2: UPGRADE_MIGRATE_DEVICE (new requests device handoff)
//              <- UPGRADE_MIGRATE_DATA (old -> new: serialized state + SCM_RIGHTS FDs)
//              -> UPGRADE_MIGRATE_ACK  (new -> old: status=0 commit / !=0 rollback)
//     Phase 3: UPGRADE_EXIT           (new -> old: confirm live serving, old exits)
//              <- UPGRADE_EXIT_ACK    (old -> new: clean exit ack)
namespace hot_upgrade {

inline constexpr uint32_t kProtoMagic = 0x4F485531u;  // "OHU1"
inline constexpr uint32_t kProtoVersion = 1u;
inline constexpr size_t kMaxPassedFds = 32;
inline constexpr size_t kMaxStatePayloadBytes = 16ULL * 1024 * 1024;

enum class MsgType : uint16_t {
  kHandshakeReq = 1,
  kHandshakeAck = 2,
  kMigrateReq = 3,
  kMigrateData = 4,
  kMigrateAck = 5,
  kExitReq = 6,
  kExitAck = 7,
};

struct __attribute__((packed)) FrameHdr {
  uint32_t magic = kProtoMagic;
  uint32_t version = kProtoVersion;
  uint16_t type = 0;
  uint16_t fd_count = 0;
  int32_t status = 0;
  uint32_t payload_len = 0;
  uint32_t required_caps = 0;
  uint32_t supported_caps = 0;
  uint32_t state_format_ver = 1;
};
static_assert(sizeof(FrameHdr) == 32, "hot_upgrade::FrameHdr must be 32 bytes");

struct UpgradeCaps {
  uint32_t state_format_ver = 1;
  uint32_t required_caps = 0;
  uint32_t supported_caps = 0;
};

struct MigratedBundle {
  std::string device_name;
  std::string state_payload;
  std::vector<int> fds;  // Caller owns received fds and must close them.
};

// Old daemon side: listens on a Unix domain socket and hands off live
// VDUSE/FUSE/listener FDs + serialized state on demand. Rolls back cleanly
// (keeps serving) if handshake fails or new daemon rejects migration.
class DirectUdsHotUpgradeServer {
 public:
  // Exports state payload and live FDs to be passed via SCM_RIGHTS (old daemon
  // keeps its own FDs open until Phase 3 `on_commit_exit` so rollback is 100%
  // lossless!).
  using ExportStateFn =
      std::function<int(MigratedBundle *bundle_out, std::string *err_out)>;
  using RollbackFn = std::function<void(const std::string &reason)>;
  using CommitExitFn = std::function<void()>;

  DirectUdsHotUpgradeServer(std::string sock_path, UpgradeCaps local_caps,
                            ExportStateFn export_fn, RollbackFn rollback_fn = {},
                            CommitExitFn commit_exit_fn = {});
  ~DirectUdsHotUpgradeServer();

  DirectUdsHotUpgradeServer(const DirectUdsHotUpgradeServer &) = delete;
  DirectUdsHotUpgradeServer &operator=(const DirectUdsHotUpgradeServer &) =
      delete;

  int start();
  void stop();
  bool running() const { return running_.load(std::memory_order_acquire); }
  bool upgrade_committed() const {
    return committed_.load(std::memory_order_acquire);
  }
  uint64_t rollbacks() const {
    return rollbacks_.load(std::memory_order_relaxed);
  }

 private:
  void accept_loop();
  void handle_client(int cfd);

  std::string sock_path_;
  UpgradeCaps local_caps_;
  ExportStateFn export_fn_;
  RollbackFn rollback_fn_;
  CommitExitFn commit_exit_fn_;

  int listen_fd_ = -1;
  int stop_pipe_[2] = {-1, -1};
  std::atomic<bool> running_{false};
  std::atomic<bool> stopping_{false};
  std::atomic<bool> committed_{false};
  std::atomic<uint64_t> rollbacks_{0};
  std::thread thread_;
};

// New daemon side: connects to the old daemon's upgrade UDS, executes the
// 3-phase handshake, invokes `restore_fn` to take over FDs/state, and either
// sends UPGRADE_EXIT (commit) or aborts with MIGRATE_ACK(err) (rollback).
class DirectUdsHotUpgradeClient {
 public:
  using RestoreStateFn = std::function<int(MigratedBundle &&bundle,
                                           std::string *err_out)>;

  static int perform_upgrade(const std::string &sock_path,
                             const UpgradeCaps &new_caps,
                             const RestoreStateFn &restore_fn,
                             int timeout_ms = 5000,
                             std::string *err_out = nullptr);
};

}  // namespace hot_upgrade
}  // namespace OssFileSystem

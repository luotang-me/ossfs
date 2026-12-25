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

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fuse.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/un.h>
#include <unistd.h>
#include <zlib.h>

#include "common/fuse.h"
#include "common/mount_record_store.h"
#include "common/staging_fs_guard.h"

#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "fs/fs.h"

namespace OssFileSystem {

struct FuseUpgradeOpenHandle {
  uint64_t old_fh = 0;
  uint64_t nodeid = 0;
  int32_t flags = 0;
  bool is_passthrough = false;
  bool dead = false;
};

struct FuseUpgradeOpenDirHandle {
  uint64_t old_fh = 0;
  uint64_t nodeid = 0;
  bool dead = false;
  // P43-3 + P47-3: Persisted open directory cursor for zero-rescan upgrade recovery.
  uint64_t offset = 0;
  std::string last_marker;
  bool is_eof = false;
  uint64_t persistent_fh_id = 0;
};

struct FuseUpgradePassthroughBacking {
  uint64_t nodeid = 0;
  int32_t backing_id = 0;
  std::string version;
  bool invalidated = false;
};

struct UpgradeCapabilityVector {
  static constexpr uint32_t kCapIoUring = 1u << 0;
  static constexpr uint32_t kCapPassthrough = 1u << 1;
  static constexpr uint32_t kCapPersistSlotTable = 1u << 2;
  static constexpr uint32_t kCapMountpointQos = 1u << 3;
  static constexpr uint32_t kCapInflightMonitor = 1u << 4;

  uint32_t state_format_ver = 2;
  uint32_t inode_table_ver = 1;
  uint32_t uring_handoff_ver = 1;
  uint32_t persist_slot_ver = 1;
  uint32_t required_caps = 0;
  uint32_t supported_caps = kCapIoUring | kCapPassthrough |
                            kCapPersistSlotTable | kCapMountpointQos |
                            kCapInflightMonitor;

  static UpgradeCapabilityVector current() {
    return UpgradeCapabilityVector{};
  }
};

// Bidirectional live-upgrade capability compatibility check (inspired by
// ByteFuse LiveUpgrade CapabilityVector). Rejects incompatible format versions
// or missing required capabilities BEFORE handing off /dev/fuse so the old
// mount remains intact and uninterrupted.
bool check_upgrade_capability_compatibility(
    const UpgradeCapabilityVector &old_caps,
    const UpgradeCapabilityVector &new_caps, std::string *reason_out);

struct FuseUpgradeState {
  uint32_t version = 2;
  UpgradeCapabilityVector capabilities;
  uint32_t proto_major = 7;
  uint32_t proto_minor = 38;
  uint32_t max_readahead = 64U * 1024U * 1024U;
  uint32_t max_write = 1024U * 1024U;
  uint32_t max_background = 256;
  uint32_t congestion_threshold = 192;
  bool splice_read = true;
  bool splice_write = true;
  bool explicit_inval_data = false;
  bool auto_inval_data = false;
  bool async_dio = true;
  bool writeback_cache = false;
  bool direct_io_allow_mmap = false;
  bool passthrough = false;
  bool io_uring = false;
  bool io_uring_bufpool = false;
  uint32_t io_uring_q_depth = 0;
  bool atomic_o_trunc = true;
  bool expire_only = false;
  bool no_open = false;
  bool no_opendir = false;
  bool handle_killpriv = false;
  bool handle_killpriv_v1 = false;
  bool handle_killpriv_v2 = false;
  bool posix_locks = false;
  bool flock_locks = false;
  bool ioctl_dir = false;
  bool allow_idmap = false;
  bool dont_mask = false;
  uint64_t next_nodeid = 2;
  std::vector<FuseUpgradeOpenHandle> open_handles;
  std::vector<FuseUpgradeOpenDirHandle> open_dir_handles;
  std::vector<FuseUpgradePassthroughBacking> passthrough_backings;
  std::vector<OssFs::UpgradeInodeSnapshot> inodes;
  // P29 (NEW-P0-18): Serialized PosixLockManager active fcntl/flock state.
  std::string posix_locks_blob;
};

// P16-C2 (Bidirectional Hot-Downgrade):
// Downgrades a FuseUpgradeState snapshot to `target_format_ver` (e.g. v2 -> v1)
// by clearing newer-only capability extensions while verifying that no
// incompatible required_caps would cause silent semantic loss on the older
// target binary.
bool export_downgrade_snapshot(const FuseUpgradeState &src,
                                      uint32_t target_format_ver,
                                      uint32_t target_supported_caps,
                                      FuseUpgradeState *out,
                                      std::string *err_out = nullptr);

// P21 (P1-14, ByteFuse live-shutdown-downgrade / TosFuse layout_upgrade):
// Orchestrates peer capability negotiation, 3-second PREPARE/SEAL pre-flush
// lease, and atomic `.downgrade_txn` dirty-part backup/commit/rollback
// wrapping `export_downgrade_snapshot()`.
class DowngradeHandoffCoordinator {
 public:
  static constexpr uint64_t kDefaultPrepareLeaseMs = 3000;

  enum class State : uint8_t {
    kIdle = 0,
    kPrepared = 1,
    kSealed = 2,
    kCommitted = 3,
    kAborted = 4,
  };

  struct PeerCapabilities {
    uint32_t max_format_ver = 1;
    uint32_t supported_caps = 0;
  };

  explicit DowngradeHandoffCoordinator(
      std::string txn_dir, uint64_t prepare_lease_ms = kDefaultPrepareLeaseMs)
      : txn_dir_(std::move(txn_dir)),
        prepare_lease_ms_(prepare_lease_ms > 0 ? prepare_lease_ms
                                               : kDefaultPrepareLeaseMs) {}

  // Step 1 (PREPARE): Negotiate downgrade compatibility with peer, run pre-flush
  // hook, back up any remaining dirty part payloads into `<txn_dir>/.downgrade_txn`,
  // and arm the 3-second PREPARE lease.
  bool prepare(const FuseUpgradeState &current_state,
               const PeerCapabilities &peer,
               const std::function<int()> &pre_flush_fn,
               const std::vector<std::pair<std::string, std::string>>
                   &dirty_parts_backup,
               FuseUpgradeState *downgraded_out, std::string *err_out = nullptr,
               uint64_t override_now_ms = 0);

  // Step 2 (SEAL): Verifies the 3-second PREPARE lease has not expired before
  // sealing handoff. Expired leases abort and roll back cleanly.
  bool seal(std::string *err_out = nullptr, uint64_t override_now_ms = 0);

  // Step 3 (COMMIT): Removes `.downgrade_txn` once peer acknowledges takeover.
  void commit() {
    if (!txn_path_.empty()) {
      ::unlink(txn_path_.c_str());
    }
    state_ = State::kCommitted;
  }

  // Aborts and cleans up `.downgrade_txn` without disturbing the live mount.
  void abort_and_rollback() {
    if (!txn_path_.empty()) {
      ::unlink(txn_path_.c_str());
    }
    state_ = State::kAborted;
  }

  State state() const { return state_; }
  const std::string &txn_path() const { return txn_path_; }

  // P30 (P1): Startup recovery for an interrupted downgrade commit — parses
  // `<txn_dir>/.downgrade_txn` and returns backed-up dirty parts for replay or
  // cleanup without losing uncommitted writes.
  struct InterruptedDowngradeRecovery {
    bool found = false;
    uint32_t target_ver = 0;
    std::vector<std::pair<std::string, std::string>> dirty_parts;
  };

  static bool recover_interrupted_downgrade_commit(
      const std::string &txn_dir, InterruptedDowngradeRecovery *out,
      std::string *err_out = nullptr);

  // P30 (P1): Builds a downgrade-compatible MountRecord (stripping newer
  // transport/options tags so the target older daemon parses it cleanly).
  static MountRecord build_downgrade_mount_record(const MountRecord &cur,
                                                  uint32_t target_format_ver) {
    MountRecord out = cur;
    if (target_format_ver <= 1 && out.transport == "fuse_io_uring") {
      out.transport = "fuse";
    }
    return out;
  }

  // P30 (P1): DirtyPartBackup with EXDEV fallback and strict byte-for-byte +
  // CRC32 readback verification so cross-filesystem downgrade backups can
  // never silently corrupt dirty parts.
  static bool backup_dirty_part_exdev_safe(const std::string &src_path,
                                           const std::string &dst_path,
                                           std::string *err_out = nullptr);

  // P30 (P1): Versioned file-handle ABA guard prior to online downgrade flush.
  struct VersionedFhRef {
    uint64_t fh_id = 0;
    uint64_t generation = 0;
    uint64_t nodeid = 0;
  };
  static bool verify_versioned_fh_pre_flush(const VersionedFhRef &snap,
                                            const VersionedFhRef &live) {
    return snap.fh_id != 0 && snap.fh_id == live.fh_id &&
           snap.generation == live.generation && snap.nodeid == live.nodeid;
  }

  // P30 (P1): Compact tmpfs in-place upgrade headroom check (verifies tmpfs
  // free space allows in-place staging without exceeding 85% tmpfs budget).
  static bool prepare_compact_tmpfs_inplace_upgrade(
      const std::string &dir_path, uint64_t required_bytes,
      std::string *err_out = nullptr);

 private:
  static uint64_t now_ms() {
    struct timespec ts {};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
  }

  std::string txn_dir_;
  std::string txn_path_;
  uint64_t prepare_lease_ms_ = kDefaultPrepareLeaseMs;
  uint64_t lease_deadline_ms_ = 0;
  State state_ = State::kIdle;
};

// P27 (P1-9, ByteFuse tos_handoff_capability.cc + tos_persist_capability.cc):
// Filesystem-level flock-held peer capability registry so incumbent daemons
// verify incoming peers securely (O_NOFOLLOW | O_NONBLOCK, st_uid == geteuid(),
// st_nlink == 1), negotiate granular persisted-schema downgrade versions, and
// reap unlocked dead-peer files automatically.
class PeerCapabilityRegistry {
 public:
  struct PersistSchema {
    uint32_t fdcache = 1;
    uint32_t objects = 1;
    uint32_t parts = 1;
    uint32_t nodetable = 1;
    uint32_t hardlink = 1;
    uint32_t manifest = 1;
    uint32_t mount_opts = 1;
    uint32_t journal = 1;
    uint32_t format_ver = 2;
    uint32_t supported_caps = UpgradeCapabilityVector::current().supported_caps;
    pid_t pid = 0;
    uint64_t lock_dev = 0;
    uint64_t lock_ino = 0;
  };

  class PeerLease {
   public:
    PeerLease() = default;
    PeerLease(int fd, std::string path) : fd_(fd), path_(std::move(path)) {}
    ~PeerLease() { release(); }
    PeerLease(PeerLease &&o) noexcept : fd_(o.fd_), path_(std::move(o.path_)) {
      o.fd_ = -1;
    }
    PeerLease &operator=(PeerLease &&o) noexcept {
      if (this != &o) {
        release();
        fd_ = o.fd_;
        path_ = std::move(o.path_);
        o.fd_ = -1;
      }
      return *this;
    }
    PeerLease(const PeerLease &) = delete;
    PeerLease &operator=(const PeerLease &) = delete;

    bool valid() const { return fd_ >= 0; }
    const std::string &path() const { return path_; }
    void release() {
      if (!path_.empty()) {
        if (fd_ >= 0) {
          struct stat fd_st {};
          struct stat path_st {};
          if (::fstat(fd_, &fd_st) == 0 &&
              ::lstat(path_.c_str(), &path_st) == 0 &&
              fd_st.st_dev == path_st.st_dev &&
              fd_st.st_ino == path_st.st_ino) {
            (void)::unlink(path_.c_str());
          }
        } else {
          (void)::unlink(path_.c_str());
        }
        path_.clear();
      }
      if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
      }
    }

   private:
    int fd_ = -1;
    std::string path_;
  };

  static std::string cap_dir_for(const std::string &base_dir) {
    if (base_dir.empty()) return {};
    return base_dir + "/.ossfs-persist-capabilities";
  }

  // P45-12a: Derive a mount-scoped (st_dev, st_ino) lockfile identity inside
  // `cap_dir_for(base_dir)` keyed by `mount_key` (e.g., canonical mountpoint
  // path), avoiding any stat() on the live FUSE mountpoint itself.
  static bool resolve_mount_lock_identity(const std::string &base_dir,
                                          const std::string &mount_key,
                                          uint64_t *dev_out,
                                          uint64_t *ino_out);

  static PeerLease advertise_self(const std::string &base_dir,
                                  const PersistSchema &schema);

  static std::vector<PersistSchema> inspect_live_peers(
      const std::string &base_dir, size_t *reaped_dead_out = nullptr,
      pid_t exclude_pid = 0, uint64_t filter_lock_dev = 0,
      uint64_t filter_lock_ino = 0, bool *ambiguous_out = nullptr);
};

// P16-C2 (Degraded Crash-Recovery Preflight Deferral):
// During crash recovery (FDSTORE=1 or VDUSE reconnect), transient backend
// network/reachability errors MUST be deferred rather than aborting startup so
// the mount stays attached and recovers lazily once the network returns.
bool should_defer_init_failure(bool is_crash_recovery, int err_code);

// P16-C2 (LocalRuntimeDirectory Guard):
// Validates and initializes a local runtime directory (for sockets, mmap node
// tables, WAL journals), rejecting:
//   - Symlinked paths (prevents symlink attacks / unexpected redirection)
//   - Paths residing inside the target FUSE mountpoint (prevents recursive
//     FUSE self-deadlock on mount/recovery)
//   - FUSE filesystems (FUSE_SUPER_MAGIC = 0x65735546)
class LocalRuntimeDirectory {
 public:
  static constexpr unsigned long kFuseSuperMagic = 0x65735546UL;

  static bool validate_and_prepare(const std::string &dir_path,
                                   const std::string &mountpoint,
                                   std::string *err_out = nullptr,
                                   const std::string &install_dir = {},
                                   bool reject_unbounded_tmpfs = false);
};

inline std::string default_upgrade_socket_path(pid_t pid) {
  return "/tmp/ossfs2_upgrade_" + std::to_string(pid) + ".sock";
}

// Removes stale /tmp/ossfs2_upgrade_<pid>.sock files left behind after abrupt
// SIGKILL/crash terminations. Only unlinks Unix domain sockets owned by the
// current effective UID whose numeric PID no longer exists (kill(pid, 0) ==
// -1 && errno == ESRCH), never following symlinks or touching live processes.
size_t sweep_stale_upgrade_sockets(const std::string &dir = "/tmp");

// Sends a short text message and one open file descriptor over a connected
// AF_UNIX stream socket via SCM_RIGHTS.
bool send_fd_over_uds(int sock_fd, int pass_fd,
                             const std::string &payload, std::string *err);

// Receives a text message and optional SCM_RIGHTS fd from an AF_UNIX stream
// socket. Sets *out_fd to -1 if no fd was attached.
bool recv_fd_over_uds(int sock_fd, int *out_fd,
                             std::string *out_payload, std::string *err,
                             int timeout_ms = 30000);

inline bool verify_uds_peer_uid(int client_fd) {
  struct ucred cred {};
  socklen_t len = sizeof(cred);
  if (::getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
    return false;
  }
  return cred.uid == ::geteuid() || cred.uid == 0;
}

  // namespace upgrade_detail

bool save_upgrade_state_file(const std::string &path,
                                    const FuseUpgradeState &st,
                                    std::string *err);

bool load_upgrade_state_file(const std::string &path,
                                    FuseUpgradeState *out, std::string *err);

// Replays a synthetic FUSE_INIT wire packet through libfuse's public
// fuse_session_process_buf() so the newly spawned process initializes
// se->conn and sets se->got_init = 1 on an already-mounted /dev/fuse fd
// without accessing any private libfuse struct offsets.
// Uses unknown non-zero unique (0xFFFFFFFFFFFFFFFEULL) so the kernel safely
// ignores the synthetic reply with -ENOENT without disturbing the live mount.
void replay_fuse_init_for_upgrade(struct fuse_session *se,
                                         const FuseUpgradeState &st);

// P30 (P1): Streaming gzip SnapshotArchive (manifest-first, statvfs space &
// inode pre-check, O_NOFOLLOW | O_EXCL extraction, per-entry CRC32).
// Never buffers the entire archive in RAM — streams 64 KiB chunks directly
// between disk files and zlib gzFile handles.
class StreamingSnapshotArchive {
 public:
  struct EntrySpec {
    std::string rel_path;  // relative path without leading '/' or '..'
    std::string src_path;  // local source file path on disk
  };

  struct Manifest {
    uint32_t version = 1;
    uint64_t file_count = 0;
    uint64_t total_uncompressed_bytes = 0;
  };

  static bool is_safe_relative_path(std::string_view p);

  static bool create_archive(const std::string &gz_path,
                             const std::vector<EntrySpec> &entries,
                             std::string *err_out = nullptr,
                             uint64_t deadline_ms = 0);

  // P39-4: First-entry manifest validator hook invoked after parsing the
  // manifest header and BEFORE extracting any files.
  using FirstEntryValidator =
      std::function<bool(const Manifest &mf, const std::string &first_rel_path,
                         std::string *err_out)>;

  static bool extract_to_dir(const std::string &gz_path,
                             const std::string &dst_dir,
                             Manifest *manifest_out = nullptr,
                             std::string *err_out = nullptr,
                             uint64_t override_avail_bytes = UINT64_MAX,
                             uint64_t override_avail_inodes = UINT64_MAX,
                             FirstEntryValidator first_entry_validator = nullptr,
                             bool allow_overwrite = false);

  // P39-4 + P43-4: Streaming extraction directly from an already-open FD with
  // sibling staging dir, atomic rollback, FirstEntryValidator, O_EXCL|O_NOFOLLOW
  // inside staging, and optional atomic regular-file replacement when
  // `allow_overwrite == true` (same-host upgrade).
  static bool extract_from_fd(int raw_in_fd, const std::string &dst_dir,
                              Manifest *manifest_out = nullptr,
                              std::string *err_out = nullptr,
                              uint64_t override_avail_bytes = UINT64_MAX,
                              uint64_t override_avail_inodes = UINT64_MAX,
                              FirstEntryValidator first_entry_validator = nullptr,
                              bool allow_overwrite = false);
};

// P39-4 (ByteFuse RollbackStop): Atomic cross-host migration lease termination
// coordinator. Ensures rollback stops all active staging/handoff leases exactly
// once and fences late writers from mutating the rolled-back target.
class RollbackStop {
 public:
  void request_stop() { stopped_.store(true, std::memory_order_release); }
  bool is_stopped() const { return stopped_.load(std::memory_order_acquire); }

  bool acquire_lease() {
    if (stopped_.load(std::memory_order_acquire)) return false;
    active_leases_.fetch_add(1, std::memory_order_acq_rel);
    if (stopped_.load(std::memory_order_acquire)) {
      release_lease();
      return false;
    }
    return true;
  }

  void release_lease() {
    if (active_leases_.fetch_sub(1, std::memory_order_acq_rel) == 1) {
      std::lock_guard<std::mutex> lk(mu_);
      cv_.notify_all();
    }
  }

  // Stops new leases and waits up to `timeout_ms` for active leases to drain.
  bool stop_and_drain(uint64_t timeout_ms = 5000) {
    request_stop();
    std::unique_lock<std::mutex> lk(mu_);
    return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&]() {
      return active_leases_.load(std::memory_order_acquire) == 0;
    });
  }

  uint64_t active_leases() const {
    return active_leases_.load(std::memory_order_acquire);
  }

 private:
  std::atomic<bool> stopped_{false};
  std::atomic<uint64_t> active_leases_{0};
  std::mutex mu_;
  std::condition_variable cv_;
};

// P39-4 (ByteFuse SnapshotOptionFilter): Strips source-host credentials,
// secrets, and host-local device/socket/cache paths before exporting mount
// options into a portable cross-host snapshot manifest.
class SnapshotOptionFilter {
 public:
  static bool should_strip_key(std::string_view key);

  static std::map<std::string, std::string> filter(
      const std::map<std::string, std::string> &opts) {
    std::map<std::string, std::string> out;
    for (const auto &kv : opts) {
      if (!should_strip_key(kv.first)) {
        out[kv.first] = kv.second;
      }
    }
    return out;
  }
};

}  // namespace OssFileSystem

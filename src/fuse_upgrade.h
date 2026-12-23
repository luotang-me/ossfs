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
#include <sys/un.h>
#include <unistd.h>

#include "common/fuse.h"
#include "common/staging_fs_guard.h"

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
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
inline bool check_upgrade_capability_compatibility(
    const UpgradeCapabilityVector &old_caps,
    const UpgradeCapabilityVector &new_caps, std::string *reason_out) {
  if (old_caps.state_format_ver > new_caps.state_format_ver) {
    if (reason_out) {
      *reason_out = "incompatible upgrade state_format_ver: old=" +
                    std::to_string(old_caps.state_format_ver) + " > target=" +
                    std::to_string(new_caps.state_format_ver);
    }
    return false;
  }
  if (old_caps.inode_table_ver > new_caps.inode_table_ver) {
    if (reason_out) {
      *reason_out = "incompatible inode_table_ver: old=" +
                    std::to_string(old_caps.inode_table_ver) + " > target=" +
                    std::to_string(new_caps.inode_table_ver);
    }
    return false;
  }
  if (old_caps.uring_handoff_ver > new_caps.uring_handoff_ver) {
    if (reason_out) {
      *reason_out = "incompatible uring_handoff_ver: old=" +
                    std::to_string(old_caps.uring_handoff_ver) + " > target=" +
                    std::to_string(new_caps.uring_handoff_ver);
    }
    return false;
  }
  const uint32_t missing = old_caps.required_caps & ~new_caps.supported_caps;
  if (missing != 0) {
    if (reason_out) {
      *reason_out = "target binary missing required upgrade capability bits: " +
                    std::to_string(missing);
    }
    return false;
  }
  return true;
}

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
  bool allow_idmap = false;
  bool dont_mask = false;
  uint64_t next_nodeid = 2;
  std::vector<FuseUpgradeOpenHandle> open_handles;
  std::vector<FuseUpgradeOpenDirHandle> open_dir_handles;
  std::vector<FuseUpgradePassthroughBacking> passthrough_backings;
  std::vector<OssFs::UpgradeInodeSnapshot> inodes;
};

// P16-C2 (Bidirectional Hot-Downgrade):
// Downgrades a FuseUpgradeState snapshot to `target_format_ver` (e.g. v2 -> v1)
// by clearing newer-only capability extensions while verifying that no
// incompatible required_caps would cause silent semantic loss on the older
// target binary.
inline bool export_downgrade_snapshot(const FuseUpgradeState &src,
                                      uint32_t target_format_ver,
                                      uint32_t target_supported_caps,
                                      FuseUpgradeState *out,
                                      std::string *err_out = nullptr) {
  if (!out) return false;
  if (target_format_ver == 0 || target_format_ver > src.version) {
    if (err_out) {
      *err_out = "invalid downgrade target_format_ver=" +
                 std::to_string(target_format_ver);
    }
    return false;
  }
  const uint32_t missing_req =
      src.capabilities.required_caps & ~target_supported_caps;
  if (missing_req != 0) {
    if (err_out) {
      *err_out = "cannot downgrade: target missing required capability bits " +
                 std::to_string(missing_req);
    }
    return false;
  }
  *out = src;
  out->version = target_format_ver;
  out->capabilities.state_format_ver = target_format_ver;
  out->capabilities.supported_caps &= target_supported_caps;
  if (target_format_ver == 1) {
    // Strip v2-only fields cleanly for v1 receiver compatibility.
    out->io_uring_bufpool = false;
    out->passthrough_backings.clear();
  }
  return true;
}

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
               uint64_t override_now_ms = 0) {
    if (!export_downgrade_snapshot(current_state, peer.max_format_ver,
                                   peer.supported_caps, downgraded_out,
                                   err_out)) {
      state_ = State::kAborted;
      return false;
    }
    if (pre_flush_fn) {
      int fr = pre_flush_fn();
      if (fr < 0) {
        if (err_out) {
          *err_out = "downgrade pre-flush failed with errno=" +
                     std::to_string(-fr);
        }
        state_ = State::kAborted;
        return false;
      }
    }
    if (!txn_dir_.empty()) {
      (void)::mkdir(txn_dir_.c_str(), 0700);
      txn_path_ = txn_dir_ + "/.downgrade_txn";
      const std::string tmp = txn_path_ + ".tmp";
      std::ostringstream oss;
      oss << "DGTXN1\n";
      oss << "target_ver=" << peer.max_format_ver << "\n";
      oss << "dirty_parts=" << dirty_parts_backup.size() << "\n";
      for (const auto &[k, v] : dirty_parts_backup) {
        oss << "part " << k << " " << v.size() << "\n";
        oss.write(v.data(), static_cast<std::streamsize>(v.size()));
        oss << "\n";
      }
      std::string payload = oss.str();
      int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                      0600);
      if (fd < 0) {
        if (err_out) *err_out = "failed to create .downgrade_txn backup";
        state_ = State::kAborted;
        return false;
      }
      size_t off = 0;
      while (off < payload.size()) {
        ssize_t w = ::write(fd, payload.data() + off, payload.size() - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) {
          ::close(fd);
          ::unlink(tmp.c_str());
          if (err_out) *err_out = "failed to write .downgrade_txn backup";
          state_ = State::kAborted;
          return false;
        }
        off += static_cast<size_t>(w);
      }
      (void)::fdatasync(fd);
      ::close(fd);
      if (::rename(tmp.c_str(), txn_path_.c_str()) != 0) {
        ::unlink(tmp.c_str());
        if (err_out) *err_out = "failed to commit .downgrade_txn staging file";
        state_ = State::kAborted;
        return false;
      }
    }
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    lease_deadline_ms_ = now + prepare_lease_ms_;
    state_ = State::kPrepared;
    return true;
  }

  // Step 2 (SEAL): Verifies the 3-second PREPARE lease has not expired before
  // sealing handoff. Expired leases abort and roll back cleanly.
  bool seal(std::string *err_out = nullptr, uint64_t override_now_ms = 0) {
    if (state_ != State::kPrepared) {
      if (err_out) *err_out = "seal requires PREPARED state";
      return false;
    }
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    if (now > lease_deadline_ms_) {
      if (err_out) *err_out = "downgrade PREPARE lease expired before SEAL";
      abort_and_rollback();
      return false;
    }
    state_ = State::kSealed;
    return true;
  }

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
        (void)::unlink(path_.c_str());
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

  static PeerLease advertise_self(const std::string &base_dir,
                                  const PersistSchema &schema) {
    const std::string dir = cap_dir_for(base_dir);
    if (dir.empty()) return {};
    (void)::mkdir(base_dir.c_str(), 0700);
    (void)::mkdir(dir.c_str(), 0700);
    std::string tmpl = dir + "/peer.XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    int fd = ::mkstemp(buf.data());
    if (fd < 0) return {};
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
    (void)::fchmod(fd, 0600);
    if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
      ::close(fd);
      ::unlink(buf.data());
      return {};
    }
    std::ostringstream oss;
    oss << "fdcache=" << schema.fdcache << "\n"
        << "objects=" << schema.objects << "\n"
        << "parts=" << schema.parts << "\n"
        << "nodetable=" << schema.nodetable << "\n"
        << "hardlink=" << schema.hardlink << "\n"
        << "manifest=" << schema.manifest << "\n"
        << "mount_opts=" << schema.mount_opts << "\n"
        << "journal=" << schema.journal << "\n"
        << "format_ver=" << schema.format_ver << "\n"
        << "supported_caps=" << schema.supported_caps << "\n"
        << "pid=" << (schema.pid > 0 ? schema.pid : ::getpid()) << "\n";
    std::string payload = oss.str();
    size_t off = 0;
    while (off < payload.size()) {
      ssize_t wn = ::write(fd, payload.data() + off, payload.size() - off);
      if (wn < 0 && errno == EINTR) continue;
      if (wn <= 0) {
        ::close(fd);
        ::unlink(buf.data());
        return {};
      }
      off += static_cast<size_t>(wn);
    }
    (void)::fdatasync(fd);
    return PeerLease(fd, std::string(buf.data()));
  }

  static std::vector<PersistSchema> inspect_live_peers(
      const std::string &base_dir, size_t *reaped_dead_out = nullptr) {
    std::vector<PersistSchema> peers;
    size_t reaped = 0;
    const std::string dir = cap_dir_for(base_dir);
    if (dir.empty()) {
      if (reaped_dead_out) *reaped_dead_out = 0;
      return peers;
    }
    DIR *dp = ::opendir(dir.c_str());
    if (!dp) {
      if (reaped_dead_out) *reaped_dead_out = 0;
      return peers;
    }
    const uid_t my_uid = ::geteuid();
    struct dirent *de = nullptr;
    while ((de = ::readdir(dp)) != nullptr) {
      std::string name(de->d_name);
      if (name.compare(0, 5, "peer.") != 0) continue;
      std::string full = dir + "/" + name;
      int fd = ::open(full.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
      if (fd < 0) continue;
      struct stat st {};
      if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != my_uid ||
          st.st_nlink != 1 || st.st_size <= 0 || st.st_size > 4096) {
        ::close(fd);
        continue;
      }
      // If we can acquire LOCK_EX|LOCK_NB, the advertising peer is dead — reap!
      if (::flock(fd, LOCK_EX | LOCK_NB) == 0) {
        (void)::unlink(full.c_str());
        ::close(fd);
        ++reaped;
        continue;
      }
      char content[4096];
      ssize_t rn = ::pread(fd, content, sizeof(content) - 1, 0);
      ::close(fd);
      if (rn <= 0) continue;
      content[rn] = '\0';
      PersistSchema sc;
      std::istringstream iss(std::string(content, static_cast<size_t>(rn)));
      std::string line;
      while (std::getline(iss, line)) {
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq);
        uint32_t v = static_cast<uint32_t>(std::strtoul(line.c_str() + eq + 1, nullptr, 10));
        if (k == "fdcache") sc.fdcache = v;
        else if (k == "objects") sc.objects = v;
        else if (k == "parts") sc.parts = v;
        else if (k == "nodetable") sc.nodetable = v;
        else if (k == "hardlink") sc.hardlink = v;
        else if (k == "manifest") sc.manifest = v;
        else if (k == "mount_opts") sc.mount_opts = v;
        else if (k == "journal") sc.journal = v;
        else if (k == "format_ver") sc.format_ver = v;
        else if (k == "supported_caps") sc.supported_caps = v;
        else if (k == "pid") sc.pid = static_cast<pid_t>(v);
      }
      peers.push_back(sc);
    }
    ::closedir(dp);
    if (reaped_dead_out) *reaped_dead_out = reaped;
    return peers;
  }
};

// P16-C2 (Degraded Crash-Recovery Preflight Deferral):
// During crash recovery (FDSTORE=1 or VDUSE reconnect), transient backend
// network/reachability errors MUST be deferred rather than aborting startup so
// the mount stays attached and recovers lazily once the network returns.
inline bool should_defer_init_failure(bool is_crash_recovery, int err_code) {
  if (!is_crash_recovery) return false;
  int e = err_code < 0 ? -err_code : err_code;
  switch (e) {
    case ETIMEDOUT:
    case ECONNREFUSED:
    case ECONNRESET:
    case EHOSTUNREACH:
    case ENETUNREACH:
    case ENETDOWN:
    case EAGAIN:
    case EBUSY:
    case EIO:
      return true;
    default:
      return false;
  }
}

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
                                   bool reject_unbounded_tmpfs = false) {
    if (dir_path.empty() || dir_path[0] != '/') {
      if (err_out) *err_out = "runtime directory must be an absolute path";
      return false;
    }
    // Reject paths nested inside the mountpoint or binary installation dir.
    if (!mountpoint.empty() &&
        StagingFsGuard::paths_overlap(dir_path, mountpoint)) {
      if (err_out) {
        *err_out = "runtime directory " + dir_path +
                   " must not reside inside FUSE mountpoint " + mountpoint;
      }
      return false;
    }
    const std::string eff_install_dir =
        install_dir.empty() ? StagingFsGuard::detect_install_dir() : install_dir;
    if (!eff_install_dir.empty() &&
        StagingFsGuard::paths_overlap(dir_path, eff_install_dir)) {
      if (err_out) {
        *err_out = "runtime directory " + dir_path +
                   " must not overlap binary install directory " +
                   eff_install_dir;
      }
      return false;
    }
    struct stat st {};
    if (::lstat(dir_path.c_str(), &st) == 0) {
      if (S_ISLNK(st.st_mode)) {
        if (err_out) {
          *err_out = "runtime directory must not be a symlink: " + dir_path;
        }
        return false;
      }
      if (!S_ISDIR(st.st_mode)) {
        if (err_out) {
          *err_out = "runtime path exists and is not a directory: " + dir_path;
        }
        return false;
      }
    } else if (errno == ENOENT) {
      if (::mkdir(dir_path.c_str(), 0700) != 0 && errno != EEXIST) {
        if (err_out) {
          *err_out = "mkdir(" + dir_path + ") failed: " +
                     std::string(strerror(errno));
        }
        return false;
      }
    } else {
      if (err_out) {
        *err_out = "lstat(" + dir_path + ") failed: " +
                   std::string(strerror(errno));
      }
      return false;
    }
    if (!StagingFsGuard::validate_directory(dir_path, mountpoint,
                                            eff_install_dir,
                                            reject_unbounded_tmpfs, err_out)) {
      return false;
    }
    return true;
  }
};

inline std::string default_upgrade_socket_path(pid_t pid) {
  return "/tmp/ossfs2_upgrade_" + std::to_string(pid) + ".sock";
}

// Removes stale /tmp/ossfs2_upgrade_<pid>.sock files left behind after abrupt
// SIGKILL/crash terminations. Only unlinks Unix domain sockets owned by the
// current effective UID whose numeric PID no longer exists (kill(pid, 0) ==
// -1 && errno == ESRCH), never following symlinks or touching live processes.
inline size_t sweep_stale_upgrade_sockets(const std::string &dir = "/tmp") {
  DIR *dp = ::opendir(dir.c_str());
  if (!dp) return 0;

  constexpr std::string_view kPrefix = "ossfs2_upgrade_";
  constexpr std::string_view kSuffix = ".sock";
  const uid_t self_uid = ::geteuid();
  const pid_t self_pid = ::getpid();
  size_t removed = 0;

  while (struct dirent *ent = ::readdir(dp)) {
    std::string_view name(ent->d_name);
    if (name.size() <= kPrefix.size() + kSuffix.size()) continue;
    if (name.rfind(kPrefix, 0) != 0) continue;
    if (name.substr(name.size() - kSuffix.size()) != kSuffix) continue;

    std::string_view pid_sv =
        name.substr(kPrefix.size(), name.size() - kPrefix.size() - kSuffix.size());
    bool all_digits = !pid_sv.empty();
    for (char c : pid_sv) {
      if (!std::isdigit(static_cast<unsigned char>(c))) {
        all_digits = false;
        break;
      }
    }
    if (!all_digits) continue;

    std::string pid_str(pid_sv);
    errno = 0;
    char *endp = nullptr;
    long long parsed = std::strtoll(pid_str.c_str(), &endp, 10);
    if (errno != 0 || !endp || *endp != '\0' || parsed <= 1 ||
        parsed > static_cast<long long>(std::numeric_limits<pid_t>::max())) {
      continue;
    }
    pid_t pid = static_cast<pid_t>(parsed);
    if (pid == self_pid) continue;

    std::string full_path = dir;
    if (!full_path.empty() && full_path.back() != '/') full_path.push_back('/');
    full_path.append(name.data(), name.size());

    struct stat st {};
    if (::lstat(full_path.c_str(), &st) != 0) continue;
    if (!S_ISSOCK(st.st_mode) || st.st_uid != self_uid) continue;

    if (::kill(pid, 0) < 0 && errno == ESRCH) {
      if (::unlink(full_path.c_str()) == 0) {
        ++removed;
      }
    }
  }
  ::closedir(dp);
  return removed;
}

// Sends a short text message and one open file descriptor over a connected
// AF_UNIX stream socket via SCM_RIGHTS.
inline bool send_fd_over_uds(int sock_fd, int pass_fd,
                             const std::string &payload, std::string *err) {
  std::string msg = payload.empty() ? std::string("OK\n") : payload;
  struct iovec iov {};
  iov.iov_base = const_cast<char *>(msg.data());
  iov.iov_len = msg.size();

  alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))];
  memset(cbuf, 0, sizeof(cbuf));

  struct msghdr mh {};
  mh.msg_iov = &iov;
  mh.msg_iovlen = 1;
  if (pass_fd >= 0) {
    mh.msg_control = cbuf;
    mh.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&mh);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &pass_fd, sizeof(int));
  }

  ssize_t n = 0;
  do {
    n = ::sendmsg(sock_fd, &mh, MSG_NOSIGNAL);
  } while (n < 0 && errno == EINTR);
  if (n < 0) {
    if (err) {
      *err = "sendmsg failed: ";
      err->append(strerror(errno));
    }
    return false;
  }
  return true;
}

// Receives a text message and optional SCM_RIGHTS fd from an AF_UNIX stream
// socket. Sets *out_fd to -1 if no fd was attached.
inline bool recv_fd_over_uds(int sock_fd, int *out_fd,
                             std::string *out_payload, std::string *err,
                             int timeout_ms = 30000) {
  if (out_fd) *out_fd = -1;
  if (out_payload) out_payload->clear();

  struct pollfd pfd {};
  pfd.fd = sock_fd;
  pfd.events = POLLIN;
  int pr = 0;
  do {
    pr = ::poll(&pfd, 1, timeout_ms);
  } while (pr < 0 && errno == EINTR);
  if (pr <= 0) {
    if (err) {
      if (pr == 0) {
        *err = "timed out waiting for upgrade UDS response";
      } else {
        *err = "poll failed: ";
        err->append(strerror(errno));
      }
    }
    return false;
  }

  char buf[4096];
  struct iovec iov {};
  iov.iov_base = buf;
  iov.iov_len = sizeof(buf);

  alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))];
  memset(cbuf, 0, sizeof(cbuf));

  struct msghdr mh {};
  mh.msg_iov = &iov;
  mh.msg_iovlen = 1;
  mh.msg_control = cbuf;
  mh.msg_controllen = sizeof(cbuf);

  ssize_t n = 0;
  do {
    n = ::recvmsg(sock_fd, &mh, MSG_CMSG_CLOEXEC);
  } while (n < 0 && errno == EINTR);
  if (n <= 0) {
    if (err) {
      if (n == 0) {
        *err = "upgrade UDS peer closed connection";
      } else {
        *err = "recvmsg failed: ";
        err->append(strerror(errno));
      }
    }
    return false;
  }
  if (out_payload) {
    out_payload->assign(buf, static_cast<size_t>(n));
  }
  for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&mh); cmsg != nullptr;
       cmsg = CMSG_NXTHDR(&mh, cmsg)) {
    if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
        cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
      int fd = -1;
      memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
      if (out_fd) {
        *out_fd = fd;
      } else if (fd >= 0) {
        ::close(fd);
      }
      break;
    }
  }
  return true;
}

inline bool verify_uds_peer_uid(int client_fd) {
  struct ucred cred {};
  socklen_t len = sizeof(cred);
  if (::getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
    return false;
  }
  return cred.uid == ::geteuid() || cred.uid == 0;
}

namespace upgrade_detail {

inline std::string json_escape_str(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (unsigned char c : s) {
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\b':
        out += "\\b";
        break;
      case '\f':
        out += "\\f";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (c < 0x20) {
          char tmp[8];
          snprintf(tmp, sizeof(tmp), "\\u%04x", c);
          out += tmp;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  return out;
}

// Minimal self-contained JSON reader for FuseUpgradeState snapshots.
class MiniJson {
 public:
  explicit MiniJson(std::string_view src) : s_(src) {}

  void skip_ws() {
    while (p_ < s_.size() &&
           std::isspace(static_cast<unsigned char>(s_[p_]))) {
      ++p_;
    }
  }

  bool consume(char c) {
    skip_ws();
    if (p_ < s_.size() && s_[p_] == c) {
      ++p_;
      return true;
    }
    return false;
  }

  bool peek(char c) {
    skip_ws();
    return p_ < s_.size() && s_[p_] == c;
  }

  bool parse_string(std::string *out) {
    skip_ws();
    if (p_ >= s_.size() || s_[p_] != '"') return false;
    ++p_;
    out->clear();
    while (p_ < s_.size()) {
      char c = s_[p_++];
      if (c == '"') return true;
      if (c == '\\') {
        if (p_ >= s_.size()) return false;
        char e = s_[p_++];
        switch (e) {
          case '"':
          case '\\':
          case '/':
            out->push_back(e);
            break;
          case 'b':
            out->push_back('\b');
            break;
          case 'f':
            out->push_back('\f');
            break;
          case 'n':
            out->push_back('\n');
            break;
          case 'r':
            out->push_back('\r');
            break;
          case 't':
            out->push_back('\t');
            break;
          case 'u': {
            if (p_ + 4 > s_.size()) return false;
            unsigned int code = 0;
            for (int i = 0; i < 4; ++i) {
              char h = s_[p_++];
              code <<= 4;
              if (h >= '0' && h <= '9')
                code |= static_cast<unsigned int>(h - '0');
              else if (h >= 'a' && h <= 'f')
                code |= static_cast<unsigned int>(h - 'a' + 10);
              else if (h >= 'A' && h <= 'F')
                code |= static_cast<unsigned int>(h - 'A' + 10);
              else
                return false;
            }
            if (code < 0x80) {
              out->push_back(static_cast<char>(code));
            }
            break;
          }
          default:
            return false;
        }
      } else {
        out->push_back(c);
      }
    }
    return false;
  }

  bool parse_int64(int64_t *out) {
    skip_ws();
    size_t start = p_;
    if (p_ < s_.size() && (s_[p_] == '-' || s_[p_] == '+')) ++p_;
    while (p_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[p_]))) {
      ++p_;
    }
    if (p_ == start) return false;
    std::string tok(s_.substr(start, p_ - start));
    char *end = nullptr;
    errno = 0;
    long long v = std::strtoll(tok.c_str(), &end, 10);
    if (errno != 0 || end != tok.c_str() + tok.size()) return false;
    *out = static_cast<int64_t>(v);
    return true;
  }

  bool parse_uint64(uint64_t *out) {
    skip_ws();
    size_t start = p_;
    while (p_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[p_]))) {
      ++p_;
    }
    if (p_ == start) return false;
    std::string tok(s_.substr(start, p_ - start));
    char *end = nullptr;
    errno = 0;
    unsigned long long v = std::strtoull(tok.c_str(), &end, 10);
    if (errno != 0 || end != tok.c_str() + tok.size()) return false;
    *out = static_cast<uint64_t>(v);
    return true;
  }

  bool parse_bool(bool *out) {
    skip_ws();
    if (s_.substr(p_, 4) == "true") {
      p_ += 4;
      *out = true;
      return true;
    }
    if (s_.substr(p_, 5) == "false") {
      p_ += 5;
      *out = false;
      return true;
    }
    return false;
  }

  bool skip_value() {
    skip_ws();
    if (p_ >= s_.size()) return false;
    char c = s_[p_];
    if (c == '"') {
      std::string dummy;
      return parse_string(&dummy);
    }
    if (c == '{') {
      ++p_;
      if (consume('}')) return true;
      while (true) {
        std::string k;
        if (!parse_string(&k) || !consume(':') || !skip_value()) return false;
        if (consume('}')) return true;
        if (!consume(',')) return false;
      }
    }
    if (c == '[') {
      ++p_;
      if (consume(']')) return true;
      while (true) {
        if (!skip_value()) return false;
        if (consume(']')) return true;
        if (!consume(',')) return false;
      }
    }
    if (c == 't') {
      bool b = false;
      return parse_bool(&b);
    }
    if (c == 'f') {
      bool b = false;
      return parse_bool(&b);
    }
    if (s_.substr(p_, 4) == "null") {
      p_ += 4;
      return true;
    }
    int64_t num = 0;
    return parse_int64(&num);
  }

 private:
  std::string_view s_;
  size_t p_ = 0;
};

}  // namespace upgrade_detail

inline bool save_upgrade_state_file(const std::string &path,
                                    const FuseUpgradeState &st,
                                    std::string *err) {
  std::ostringstream os;
  os << "{\n"
     << "  \"version\": " << st.version << ",\n"
     << "  \"proto_major\": " << st.proto_major << ",\n"
     << "  \"proto_minor\": " << st.proto_minor << ",\n"
     << "  \"max_readahead\": " << st.max_readahead << ",\n"
     << "  \"max_write\": " << st.max_write << ",\n"
     << "  \"max_background\": " << st.max_background << ",\n"
     << "  \"congestion_threshold\": " << st.congestion_threshold << ",\n"
     << "  \"splice_read\": " << (st.splice_read ? "true" : "false") << ",\n"
     << "  \"splice_write\": " << (st.splice_write ? "true" : "false") << ",\n"
     << "  \"explicit_inval_data\": "
     << (st.explicit_inval_data ? "true" : "false") << ",\n"
     << "  \"auto_inval_data\": " << (st.auto_inval_data ? "true" : "false")
     << ",\n"
     << "  \"async_dio\": " << (st.async_dio ? "true" : "false") << ",\n"
     << "  \"writeback_cache\": " << (st.writeback_cache ? "true" : "false")
     << ",\n"
     << "  \"direct_io_allow_mmap\": "
     << (st.direct_io_allow_mmap ? "true" : "false") << ",\n"
     << "  \"passthrough\": " << (st.passthrough ? "true" : "false") << ",\n"
     << "  \"io_uring\": " << (st.io_uring ? "true" : "false") << ",\n"
     << "  \"io_uring_bufpool\": " << (st.io_uring_bufpool ? "true" : "false")
     << ",\n"
     << "  \"io_uring_q_depth\": " << st.io_uring_q_depth << ",\n"
     << "  \"atomic_o_trunc\": " << (st.atomic_o_trunc ? "true" : "false")
     << ",\n"
     << "  \"expire_only\": " << (st.expire_only ? "true" : "false") << ",\n"
     << "  \"no_open\": " << (st.no_open ? "true" : "false") << ",\n"
     << "  \"no_opendir\": " << (st.no_opendir ? "true" : "false") << ",\n"
     << "  \"handle_killpriv\": " << (st.handle_killpriv ? "true" : "false")
     << ",\n"
     << "  \"allow_idmap\": " << (st.allow_idmap ? "true" : "false") << ",\n"
     << "  \"dont_mask\": " << (st.dont_mask ? "true" : "false") << ",\n"
     << "  \"next_nodeid\": " << st.next_nodeid << ",\n"
     << "  \"capabilities\": {\"state_format_ver\": "
     << st.capabilities.state_format_ver
     << ", \"inode_table_ver\": " << st.capabilities.inode_table_ver
     << ", \"uring_handoff_ver\": " << st.capabilities.uring_handoff_ver
     << ", \"persist_slot_ver\": " << st.capabilities.persist_slot_ver
     << ", \"required_caps\": " << st.capabilities.required_caps
     << ", \"supported_caps\": " << st.capabilities.supported_caps << "},\n"
     << "  \"open_handles\": [\n";
  for (size_t i = 0; i < st.open_handles.size(); ++i) {
    const auto &oh = st.open_handles[i];
    os << "    {\"old_fh\": " << oh.old_fh << ", \"nodeid\": " << oh.nodeid
       << ", \"flags\": " << oh.flags
       << ", \"is_passthrough\": " << (oh.is_passthrough ? "true" : "false")
       << ", \"dead\": " << (oh.dead ? "true" : "false") << "}"
       << (i + 1 < st.open_handles.size() ? "," : "") << "\n";
  }
  os << "  ],\n  \"open_dir_handles\": [\n";
  for (size_t i = 0; i < st.open_dir_handles.size(); ++i) {
    const auto &dh = st.open_dir_handles[i];
    os << "    {\"old_fh\": " << dh.old_fh << ", \"nodeid\": " << dh.nodeid
       << ", \"dead\": " << (dh.dead ? "true" : "false") << "}"
       << (i + 1 < st.open_dir_handles.size() ? "," : "") << "\n";
  }
  os << "  ],\n  \"passthrough_backings\": [\n";
  for (size_t i = 0; i < st.passthrough_backings.size(); ++i) {
    const auto &pb = st.passthrough_backings[i];
    os << "    {\"nodeid\": " << pb.nodeid
       << ", \"backing_id\": " << pb.backing_id << ", \"version\": \""
       << upgrade_detail::json_escape_str(pb.version)
       << "\", \"invalidated\": " << (pb.invalidated ? "true" : "false")
       << "}" << (i + 1 < st.passthrough_backings.size() ? "," : "") << "\n";
  }
  os << "  ],\n  \"inodes\": [\n";
  for (size_t i = 0; i < st.inodes.size(); ++i) {
    const auto &in = st.inodes[i];
    os << "    {\"nodeid\": " << in.nodeid
       << ", \"parent_nodeid\": " << in.parent_nodeid << ", \"name\": \""
       << upgrade_detail::json_escape_str(in.name)
       << "\", \"type\": " << static_cast<uint32_t>(in.type)
       << ", \"size\": " << in.size << ", \"mtime_sec\": " << in.mtime_sec
       << ", \"mtime_nsec\": " << in.mtime_nsec << ", \"mode\": " << in.mode
       << ", \"uid\": " << in.uid << ", \"gid\": " << in.gid
       << ", \"lookup_cnt\": " << in.lookup_cnt << ", \"etag\": \""
       << upgrade_detail::json_escape_str(in.etag) << "\"}"
       << (i + 1 < st.inodes.size() ? "," : "") << "\n";
  }
  os << "  ]\n}\n";

  std::string data = os.str();
  std::string tmp_path = path + ".tmp." + std::to_string(::getpid());
  ::unlink(tmp_path.c_str());
  int fd = ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                  0600);
  if (fd < 0) {
    if (err) {
      *err = "open tmp state file failed: ";
      err->append(strerror(errno));
    }
    return false;
  }
  size_t off = 0;
  while (off < data.size()) {
    ssize_t w = ::write(fd, data.data() + off, data.size() - off);
    if (w < 0) {
      if (errno == EINTR) continue;
      if (err) {
        *err = "write state file failed: ";
        err->append(strerror(errno));
      }
      ::close(fd);
      ::unlink(tmp_path.c_str());
      return false;
    }
    off += static_cast<size_t>(w);
  }
  ::fdatasync(fd);
  ::close(fd);
  if (::rename(tmp_path.c_str(), path.c_str()) != 0) {
    if (err) {
      *err = "rename state file failed: ";
      err->append(strerror(errno));
    }
    ::unlink(tmp_path.c_str());
    return false;
  }
  return true;
}

inline bool load_upgrade_state_file(const std::string &path,
                                    FuseUpgradeState *out, std::string *err) {
  std::ifstream ifs(path);
  if (!ifs.is_open()) {
    if (err) *err = "failed to open upgrade state file: " + path;
    return false;
  }
  std::ostringstream ss;
  ss << ifs.rdbuf();
  std::string content = ss.str();

  FuseUpgradeState st;
  upgrade_detail::MiniJson jp(content);
  if (!jp.consume('{')) {
    if (err) *err = "invalid upgrade state JSON (expected '{')";
    return false;
  }
  if (!jp.peek('}')) {
    while (true) {
      std::string key;
      if (!jp.parse_string(&key) || !jp.consume(':')) {
        if (err) *err = "malformed key in upgrade state JSON";
        return false;
      }
      uint64_t uval = 0;
      bool bval = false;
      if (key == "version") {
        if (!jp.parse_uint64(&uval)) return false;
        st.version = static_cast<uint32_t>(uval);
      } else if (key == "proto_major") {
        if (!jp.parse_uint64(&uval)) return false;
        st.proto_major = static_cast<uint32_t>(uval);
      } else if (key == "proto_minor") {
        if (!jp.parse_uint64(&uval)) return false;
        st.proto_minor = static_cast<uint32_t>(uval);
      } else if (key == "max_readahead") {
        if (!jp.parse_uint64(&uval)) return false;
        st.max_readahead = static_cast<uint32_t>(uval);
      } else if (key == "max_write") {
        if (!jp.parse_uint64(&uval)) return false;
        st.max_write = static_cast<uint32_t>(uval);
      } else if (key == "max_background") {
        if (!jp.parse_uint64(&uval)) return false;
        st.max_background = static_cast<uint32_t>(uval);
      } else if (key == "congestion_threshold") {
        if (!jp.parse_uint64(&uval)) return false;
        st.congestion_threshold = static_cast<uint32_t>(uval);
      } else if (key == "splice_read") {
        if (!jp.parse_bool(&bval)) return false;
        st.splice_read = bval;
      } else if (key == "splice_write") {
        if (!jp.parse_bool(&bval)) return false;
        st.splice_write = bval;
      } else if (key == "explicit_inval_data") {
        if (!jp.parse_bool(&bval)) return false;
        st.explicit_inval_data = bval;
      } else if (key == "auto_inval_data") {
        if (!jp.parse_bool(&bval)) return false;
        st.auto_inval_data = bval;
      } else if (key == "async_dio") {
        if (!jp.parse_bool(&bval)) return false;
        st.async_dio = bval;
      } else if (key == "writeback_cache") {
        if (!jp.parse_bool(&bval)) return false;
        st.writeback_cache = bval;
      } else if (key == "direct_io_allow_mmap") {
        if (!jp.parse_bool(&bval)) return false;
        st.direct_io_allow_mmap = bval;
      } else if (key == "passthrough") {
        if (!jp.parse_bool(&bval)) return false;
        st.passthrough = bval;
      } else if (key == "io_uring") {
        if (!jp.parse_bool(&bval)) return false;
        st.io_uring = bval;
      } else if (key == "io_uring_bufpool") {
        if (!jp.parse_bool(&bval)) return false;
        st.io_uring_bufpool = bval;
      } else if (key == "io_uring_q_depth") {
        if (!jp.parse_uint64(&uval)) return false;
        st.io_uring_q_depth = static_cast<uint32_t>(uval);
      } else if (key == "atomic_o_trunc") {
        if (!jp.parse_bool(&bval)) return false;
        st.atomic_o_trunc = bval;
      } else if (key == "expire_only") {
        if (!jp.parse_bool(&bval)) return false;
        st.expire_only = bval;
      } else if (key == "no_open") {
        if (!jp.parse_bool(&bval)) return false;
        st.no_open = bval;
      } else if (key == "no_opendir") {
        if (!jp.parse_bool(&bval)) return false;
        st.no_opendir = bval;
      } else if (key == "handle_killpriv") {
        if (!jp.parse_bool(&bval)) return false;
        st.handle_killpriv = bval;
      } else if (key == "allow_idmap") {
        if (!jp.parse_bool(&bval)) return false;
        st.allow_idmap = bval;
      } else if (key == "dont_mask") {
        if (!jp.parse_bool(&bval)) return false;
        st.dont_mask = bval;
      } else if (key == "next_nodeid") {
        if (!jp.parse_uint64(&uval)) return false;
        st.next_nodeid = uval;
      } else if (key == "capabilities") {
        if (!jp.consume('{')) return false;
        if (!jp.peek('}')) {
          while (true) {
            std::string ck;
            if (!jp.parse_string(&ck) || !jp.consume(':')) return false;
            uint64_t cv = 0;
            if (ck == "state_format_ver") {
              if (!jp.parse_uint64(&cv)) return false;
              st.capabilities.state_format_ver = static_cast<uint32_t>(cv);
            } else if (ck == "inode_table_ver") {
              if (!jp.parse_uint64(&cv)) return false;
              st.capabilities.inode_table_ver = static_cast<uint32_t>(cv);
            } else if (ck == "uring_handoff_ver") {
              if (!jp.parse_uint64(&cv)) return false;
              st.capabilities.uring_handoff_ver = static_cast<uint32_t>(cv);
            } else if (ck == "persist_slot_ver") {
              if (!jp.parse_uint64(&cv)) return false;
              st.capabilities.persist_slot_ver = static_cast<uint32_t>(cv);
            } else if (ck == "required_caps") {
              if (!jp.parse_uint64(&cv)) return false;
              st.capabilities.required_caps = static_cast<uint32_t>(cv);
            } else if (ck == "supported_caps") {
              if (!jp.parse_uint64(&cv)) return false;
              st.capabilities.supported_caps = static_cast<uint32_t>(cv);
            } else {
              if (!jp.skip_value()) return false;
            }
            if (jp.consume('}')) break;
            if (!jp.consume(',')) return false;
          }
        }
      } else if (key == "open_handles") {
        if (!jp.consume('[')) return false;
        if (!jp.peek(']')) {
          while (true) {
            if (!jp.consume('{')) return false;
            FuseUpgradeOpenHandle oh;
            if (!jp.peek('}')) {
              while (true) {
                std::string ok;
                if (!jp.parse_string(&ok) || !jp.consume(':')) return false;
                if (ok == "old_fh") {
                  if (!jp.parse_uint64(&oh.old_fh)) return false;
                } else if (ok == "nodeid") {
                  if (!jp.parse_uint64(&oh.nodeid)) return false;
                } else if (ok == "flags") {
                  int64_t fv = 0;
                  if (!jp.parse_int64(&fv)) return false;
                  oh.flags = static_cast<int32_t>(fv);
                } else if (ok == "is_passthrough") {
                  if (!jp.parse_bool(&oh.is_passthrough)) return false;
                } else if (ok == "dead") {
                  if (!jp.parse_bool(&oh.dead)) return false;
                } else if (!jp.skip_value()) {
                  return false;
                }
                if (jp.consume('}')) break;
                if (!jp.consume(',')) return false;
              }
            } else {
              jp.consume('}');
            }
            st.open_handles.push_back(oh);
            if (jp.consume(']')) break;
            if (!jp.consume(',')) return false;
          }
        } else {
          jp.consume(']');
        }
      } else if (key == "open_dir_handles") {
        if (!jp.consume('[')) return false;
        if (!jp.peek(']')) {
          while (true) {
            if (!jp.consume('{')) return false;
            FuseUpgradeOpenDirHandle dh;
            if (!jp.peek('}')) {
              while (true) {
                std::string dk;
                if (!jp.parse_string(&dk) || !jp.consume(':')) return false;
                if (dk == "old_fh") {
                  if (!jp.parse_uint64(&dh.old_fh)) return false;
                } else if (dk == "nodeid") {
                  if (!jp.parse_uint64(&dh.nodeid)) return false;
                } else if (dk == "dead") {
                  if (!jp.parse_bool(&dh.dead)) return false;
                } else if (!jp.skip_value()) {
                  return false;
                }
                if (jp.consume('}')) break;
                if (!jp.consume(',')) return false;
              }
            } else {
              jp.consume('}');
            }
            st.open_dir_handles.push_back(dh);
            if (jp.consume(']')) break;
            if (!jp.consume(',')) return false;
          }
        } else {
          jp.consume(']');
        }
      } else if (key == "passthrough_backings") {
        if (!jp.consume('[')) return false;
        if (!jp.peek(']')) {
          while (true) {
            if (!jp.consume('{')) return false;
            FuseUpgradePassthroughBacking pb;
            if (!jp.peek('}')) {
              while (true) {
                std::string pk;
                if (!jp.parse_string(&pk) || !jp.consume(':')) return false;
                if (pk == "nodeid") {
                  if (!jp.parse_uint64(&pb.nodeid)) return false;
                } else if (pk == "backing_id") {
                  int64_t bv = 0;
                  if (!jp.parse_int64(&bv)) return false;
                  pb.backing_id = static_cast<int32_t>(bv);
                } else if (pk == "version") {
                  if (!jp.parse_string(&pb.version)) return false;
                } else if (pk == "invalidated") {
                  if (!jp.parse_bool(&pb.invalidated)) return false;
                } else if (!jp.skip_value()) {
                  return false;
                }
                if (jp.consume('}')) break;
                if (!jp.consume(',')) return false;
              }
            } else {
              jp.consume('}');
            }
            st.passthrough_backings.push_back(std::move(pb));
            if (jp.consume(']')) break;
            if (!jp.consume(',')) return false;
          }
        } else {
          jp.consume(']');
        }
      } else if (key == "inodes") {
        if (!jp.consume('[')) return false;
        if (!jp.peek(']')) {
          while (true) {
            if (!jp.consume('{')) return false;
            OssFs::UpgradeInodeSnapshot in;
            if (!jp.peek('}')) {
              while (true) {
                std::string ik;
                if (!jp.parse_string(&ik) || !jp.consume(':')) return false;
                if (ik == "nodeid") {
                  if (!jp.parse_uint64(&in.nodeid)) return false;
                } else if (ik == "parent_nodeid") {
                  if (!jp.parse_uint64(&in.parent_nodeid)) return false;
                } else if (ik == "name") {
                  if (!jp.parse_string(&in.name)) return false;
                } else if (ik == "type") {
                  uint64_t tv = 0;
                  if (!jp.parse_uint64(&tv)) return false;
                  in.type = static_cast<uint8_t>(tv);
                } else if (ik == "size") {
                  if (!jp.parse_uint64(&in.size)) return false;
                } else if (ik == "mtime_sec") {
                  if (!jp.parse_int64(&in.mtime_sec)) return false;
                } else if (ik == "mtime_nsec") {
                  if (!jp.parse_int64(&in.mtime_nsec)) return false;
                } else if (ik == "mode") {
                  uint64_t mv = 0;
                  if (!jp.parse_uint64(&mv)) return false;
                  in.mode = static_cast<uint32_t>(mv);
                } else if (ik == "uid") {
                  uint64_t uv = 0;
                  if (!jp.parse_uint64(&uv)) return false;
                  in.uid = static_cast<uint32_t>(uv);
                } else if (ik == "gid") {
                  uint64_t gv = 0;
                  if (!jp.parse_uint64(&gv)) return false;
                  in.gid = static_cast<uint32_t>(gv);
                } else if (ik == "lookup_cnt") {
                  if (!jp.parse_uint64(&in.lookup_cnt)) return false;
                } else if (ik == "etag") {
                  if (!jp.parse_string(&in.etag)) return false;
                } else if (!jp.skip_value()) {
                  return false;
                }
                if (jp.consume('}')) break;
                if (!jp.consume(',')) return false;
              }
            } else {
              jp.consume('}');
            }
            st.inodes.push_back(std::move(in));
            if (jp.consume(']')) break;
            if (!jp.consume(',')) return false;
          }
        } else {
          jp.consume(']');
        }
      } else {
        if (!jp.skip_value()) return false;
      }
      if (jp.consume('}')) break;
      if (!jp.consume(',')) {
        if (err) *err = "expected ',' or '}' in upgrade state JSON";
        return false;
      }
    }
  } else {
    jp.consume('}');
  }

  *out = std::move(st);
  return true;
}

// Replays a synthetic FUSE_INIT wire packet through libfuse's public
// fuse_session_process_buf() so the newly spawned process initializes
// se->conn and sets se->got_init = 1 on an already-mounted /dev/fuse fd
// without accessing any private libfuse struct offsets.
// Uses unknown non-zero unique (0xFFFFFFFFFFFFFFFEULL) so the kernel safely
// ignores the synthetic reply with -ENOENT without disturbing the live mount.
inline void replay_fuse_init_for_upgrade(struct fuse_session *se,
                                         const FuseUpgradeState &st) {
  struct {
    struct fuse_in_header hdr;
    struct fuse_init_in init;
  } pkt {};

  pkt.hdr.len = sizeof(pkt);
  pkt.hdr.opcode = FUSE_INIT;
  pkt.hdr.unique = 0xFFFFFFFFFFFFFFFEULL;
  pkt.hdr.nodeid = 0;

  pkt.init.major = st.proto_major ? st.proto_major : FUSE_KERNEL_VERSION;
  pkt.init.minor = st.proto_minor ? st.proto_minor : FUSE_KERNEL_MINOR_VERSION;
  pkt.init.max_readahead = st.max_readahead;

  uint32_t flags = FUSE_ASYNC_READ | FUSE_BIG_WRITES | FUSE_DO_READDIRPLUS |
                   FUSE_READDIRPLUS_AUTO | FUSE_PARALLEL_DIROPS |
                   FUSE_MAX_PAGES | FUSE_CACHE_SYMLINKS;
  if (st.atomic_o_trunc) flags |= FUSE_ATOMIC_O_TRUNC;
  if (st.dont_mask) flags |= FUSE_DONT_MASK;
  if (st.no_open) flags |= FUSE_NO_OPEN_SUPPORT;
  if (st.no_opendir) flags |= FUSE_NO_OPENDIR_SUPPORT;
  if (st.handle_killpriv) {
    flags |= FUSE_HANDLE_KILLPRIV;
#ifdef FUSE_HANDLE_KILLPRIV_V2
    flags |= FUSE_HANDLE_KILLPRIV_V2;
#endif
  }
  if (st.splice_read) flags |= FUSE_SPLICE_READ;
  if (st.splice_write) flags |= FUSE_SPLICE_WRITE;
  if (st.async_dio) flags |= FUSE_ASYNC_DIO;
  if (st.explicit_inval_data) flags |= FUSE_EXPLICIT_INVAL_DATA;
  if (st.auto_inval_data) flags |= FUSE_AUTO_INVAL_DATA;
  if (st.writeback_cache) flags |= FUSE_WRITEBACK_CACHE;

  uint32_t flags2 = 0;
  // Kernel wire bits shifted by 32 (verified against Linux 7.3.5 & libfuse 3.19):
  //   FUSE_HAS_EXPIRE_ONLY      = bit 35 -> flags2 bit 3  (1U << 3)
  //   FUSE_DIRECT_IO_ALLOW_MMAP = bit 36 -> flags2 bit 4  (1U << 4)
  //   FUSE_PASSTHROUGH          = bit 37 -> flags2 bit 5  (1U << 5)
  //   FUSE_ALLOW_IDMAP          = bit 40 -> flags2 bit 8  (1U << 8)
  //   FUSE_OVER_IO_URING        = bit 41 -> flags2 bit 9  (1U << 9)
  //   FUSE_IO_URING_BUFPOOL     = bit 43 -> flags2 bit 11 (1U << 11)
  if (st.expire_only) flags2 |= (1U << 3);
  if (st.direct_io_allow_mmap) flags2 |= (1U << 4);
  if (st.passthrough && !st.writeback_cache) flags2 |= (1U << 5);
  if (st.allow_idmap) flags2 |= (1U << 8);
  if (st.io_uring) {
    flags2 |= (1U << 9);
    // Intentionally leave FUSE_IO_URING_BUFPOOL (bit 43 / flags2 bit 11) clear
    // across smooth upgrade: Linux 7.3.5 fs/fuse/dev_uring.c rejects a second
    // bufpool registration on an existing fuse_conn with -EEXIST / -EOPNOTSUPP,
    // whereas per-entry payload buffers (bufpool=off) re-register cleanly with
    // 100% FUSE_IO_URING continuity even when the old process used bufpool=on.
  }
  if (flags2 != 0) {
#ifdef FUSE_INIT_EXT
    flags |= FUSE_INIT_EXT;
    pkt.init.flags2 = flags2;
#endif
  }
  pkt.init.flags = flags;

  struct fuse_buf fbuf {};
  fbuf.size = sizeof(pkt);
  fbuf.mem = &pkt;
  fuse_session_process_buf(se, &fbuf);
}

}  // namespace OssFileSystem

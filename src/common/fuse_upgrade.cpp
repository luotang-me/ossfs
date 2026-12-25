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

#include "fuse_upgrade.h"

#include "common/control_error.h"
#include <atomic>
#ifdef __linux__
#include <linux/fs.h>
#include <sys/syscall.h>
#endif

namespace OssFileSystem {

bool check_upgrade_capability_compatibility(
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

bool export_downgrade_snapshot(const FuseUpgradeState &src,
                                      uint32_t target_format_ver,
                                      uint32_t target_supported_caps,
                                      FuseUpgradeState *out,
                                      std::string *err_out) {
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

bool DowngradeHandoffCoordinator::prepare(const FuseUpgradeState &current_state,
               const PeerCapabilities &peer,
               const std::function<int()> &pre_flush_fn,
               const std::vector<std::pair<std::string, std::string>>
                   &dirty_parts_backup,
               FuseUpgradeState *downgraded_out, std::string *err_out,
               uint64_t override_now_ms) {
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
      int sync_rc = ::fdatasync(fd);
      int close_rc = ::close(fd);
      if (sync_rc != 0 || close_rc != 0) {
        ::unlink(tmp.c_str());
        if (err_out) *err_out = "failed to sync/close .downgrade_txn backup";
        state_ = State::kAborted;
        return false;
      }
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

bool DowngradeHandoffCoordinator::seal(std::string *err_out, uint64_t override_now_ms) {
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

bool DowngradeHandoffCoordinator::recover_interrupted_downgrade_commit(
      const std::string &txn_dir, InterruptedDowngradeRecovery *out,
      std::string *err_out) {
    if (!out) return false;
    *out = InterruptedDowngradeRecovery{};
    if (txn_dir.empty()) return true;
    std::string p = txn_dir + "/.downgrade_txn";
    int fd = ::open(p.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
      if (errno == ENOENT) return true;
      if (err_out) *err_out = "failed to open .downgrade_txn";
      return false;
    }
    std::string body;
    char buf[4096];
    while (true) {
      ssize_t rn = ::read(fd, buf, sizeof(buf));
      if (rn < 0 && errno == EINTR) continue;
      if (rn < 0) {
        ::close(fd);
        if (err_out) *err_out = "failed to read .downgrade_txn";
        return false;
      }
      if (rn == 0) break;
      body.append(buf, static_cast<size_t>(rn));
    }
    ::close(fd);
    std::istringstream iss(body);
    std::string magic;
    if (!std::getline(iss, magic) || magic != "DGTXN1") {
      if (err_out) *err_out = "corrupt .downgrade_txn magic";
      return false;
    }
    out->found = true;
    std::string line;
    size_t expected_parts = 0;
    while (std::getline(iss, line)) {
      if (line.rfind("target_ver=", 0) == 0) {
        out->target_ver = static_cast<uint32_t>(
            std::strtoul(line.c_str() + 11, nullptr, 10));
      } else if (line.rfind("dirty_parts=", 0) == 0) {
        expected_parts =
            static_cast<size_t>(std::strtoull(line.c_str() + 12, nullptr, 10));
        break;
      }
    }
    for (size_t i = 0; i < expected_parts; ++i) {
      std::string hdr;
      if (!std::getline(iss, hdr) || hdr.rfind("part ", 0) != 0) {
        if (err_out) *err_out = "truncated part header in .downgrade_txn";
        return false;
      }
      size_t sp = hdr.rfind(' ');
      if (sp == std::string::npos || sp <= 5) return false;
      std::string k = hdr.substr(5, sp - 5);
      size_t sz =
          static_cast<size_t>(std::strtoull(hdr.c_str() + sp + 1, nullptr, 10));
      std::string val(sz, '\0');
      if (sz > 0 &&
          !iss.read(val.data(), static_cast<std::streamsize>(sz))) {
        if (err_out) *err_out = "truncated part payload in .downgrade_txn";
        return false;
      }
      char nl = 0;
      iss.get(nl);
      out->dirty_parts.emplace_back(std::move(k), std::move(val));
    }
    return true;
  }

bool DowngradeHandoffCoordinator::backup_dirty_part_exdev_safe(const std::string &src_path,
                                           const std::string &dst_path,
                                           std::string *err_out) {
    if (src_path.empty() || dst_path.empty()) return false;
    if (::link(src_path.c_str(), dst_path.c_str()) == 0) {
      return true;
    }
    if (errno != EXDEV && errno != EPERM && errno != EOPNOTSUPP) {
      if (err_out) {
        *err_out = "link backup failed: " + std::string(strerror(errno));
      }
      return false;
    }
    int sfd = ::open(src_path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) {
      if (err_out) *err_out = "failed to open dirty part source";
      return false;
    }
    std::string tmp = dst_path + ".exdev.tmp." + std::to_string(::getpid());
    ::unlink(tmp.c_str());
    int dfd = ::open(tmp.c_str(),
                     O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (dfd < 0) {
      ::close(sfd);
      if (err_out) *err_out = "failed to create EXDEV backup temp file";
      return false;
    }
    struct stat src_st {};
    if (::fstat(sfd, &src_st) != 0) {
      ::close(sfd);
      ::close(dfd);
      ::unlink(tmp.c_str());
      if (err_out) *err_out = "failed to stat dirty part source";
      return false;
    }
    const uint64_t total_bytes =
        src_st.st_size > 0 ? static_cast<uint64_t>(src_st.st_size) : 0ULL;
    // P52 (P2-12): Sparse-aware SEEK_DATA/SEEK_HOLE backup so sparse dirty
    // staging parts do not materialize dense zero holes on tmpfs during EXDEV
    // downgrade backup!
    uLong src_crc = ::crc32(0L, Z_NULL, 0);
    bool ok = true;
    if (::ftruncate(dfd, static_cast<off_t>(total_bytes)) != 0) {
      ok = false;
    }
    char buf[65536];
    uint64_t cur_off = 0;
    while (ok && cur_off < total_bytes) {
      off_t data_off = ::lseek(sfd, static_cast<off_t>(cur_off), SEEK_DATA);
      if (data_off < 0) {
        if (errno == ENXIO) {
          // Trailing hole up to total_bytes: fold zero CRC without allocating blocks.
          uint64_t hole_rem = total_bytes - cur_off;
          std::memset(buf, 0, sizeof(buf));
          while (hole_rem > 0) {
            size_t zstep = static_cast<size_t>(std::min<uint64_t>(hole_rem, sizeof(buf)));
            src_crc = ::crc32(src_crc, reinterpret_cast<const Bytef *>(buf),
                              static_cast<uInt>(zstep));
            hole_rem -= zstep;
          }
          break;
        }
        // Fallback for filesystems without SEEK_DATA support: treat rest as data.
        data_off = static_cast<off_t>(cur_off);
      }
      if (static_cast<uint64_t>(data_off) > cur_off) {
        uint64_t hole_rem = static_cast<uint64_t>(data_off) - cur_off;
        std::memset(buf, 0, sizeof(buf));
        while (hole_rem > 0) {
          size_t zstep = static_cast<size_t>(std::min<uint64_t>(hole_rem, sizeof(buf)));
          src_crc = ::crc32(src_crc, reinterpret_cast<const Bytef *>(buf),
                            static_cast<uInt>(zstep));
          hole_rem -= zstep;
        }
        cur_off = static_cast<uint64_t>(data_off);
      }
      off_t hole_off = ::lseek(sfd, static_cast<off_t>(cur_off), SEEK_HOLE);
      uint64_t data_end =
          (hole_off > static_cast<off_t>(cur_off))
              ? std::min<uint64_t>(static_cast<uint64_t>(hole_off), total_bytes)
              : total_bytes;
      while (ok && cur_off < data_end) {
        size_t want = static_cast<size_t>(
            std::min<uint64_t>(sizeof(buf), data_end - cur_off));
        ssize_t rn = ::pread(sfd, buf, want, static_cast<off_t>(cur_off));
        if (rn < 0 && errno == EINTR) continue;
        if (rn <= 0) {
          ok = false;
          break;
        }
        src_crc = ::crc32(src_crc, reinterpret_cast<const Bytef *>(buf),
                          static_cast<uInt>(rn));
        size_t off = 0;
        while (off < static_cast<size_t>(rn)) {
          ssize_t wn = ::pwrite(dfd, buf + off, static_cast<size_t>(rn) - off,
                                static_cast<off_t>(cur_off + off));
          if (wn < 0 && errno == EINTR) continue;
          if (wn <= 0) {
            ok = false;
            break;
          }
          off += static_cast<size_t>(wn);
        }
        cur_off += static_cast<uint64_t>(rn);
      }
    }
    if (ok && ::fdatasync(dfd) != 0) ok = false;
    // Byte-for-byte readback verification against source.
    if (ok) {
      uLong dst_crc = ::crc32(0L, Z_NULL, 0);
      uint64_t verify_bytes = 0;
      if (::lseek(sfd, 0, SEEK_SET) != 0 || ::lseek(dfd, 0, SEEK_SET) != 0) {
        ok = false;
      }
      char sbuf[32768], dbuf[32768];
      while (ok) {
        ssize_t sr = ::read(sfd, sbuf, sizeof(sbuf));
        if (sr < 0 && errno == EINTR) continue;
        if (sr < 0) {
          ok = false;
          break;
        }
        if (sr == 0) break;
        ssize_t dr = 0;
        while (dr < sr) {
          ssize_t r = ::read(dfd, dbuf + dr, static_cast<size_t>(sr - dr));
          if (r < 0 && errno == EINTR) continue;
          if (r <= 0) {
            ok = false;
            break;
          }
          dr += r;
        }
        if (!ok || std::memcmp(sbuf, dbuf, static_cast<size_t>(sr)) != 0) {
          ok = false;
          break;
        }
        dst_crc = ::crc32(dst_crc, reinterpret_cast<const Bytef *>(dbuf),
                          static_cast<uInt>(sr));
        verify_bytes += static_cast<uint64_t>(sr);
      }
      if (ok && (verify_bytes != total_bytes || dst_crc != src_crc)) ok = false;
    }
    ::close(sfd);
    ::close(dfd);
    if (!ok) {
      ::unlink(tmp.c_str());
      if (err_out) *err_out = "EXDEV dirty part copy/verify failed";
      return false;
    }
    if (::rename(tmp.c_str(), dst_path.c_str()) != 0) {
      ::unlink(tmp.c_str());
      if (err_out) *err_out = "EXDEV dirty part atomic rename failed";
      return false;
    }
    return true;
  }

bool DowngradeHandoffCoordinator::prepare_compact_tmpfs_inplace_upgrade(
      const std::string &dir_path, uint64_t required_bytes,
      std::string *err_out) {
    struct statvfs vfs {};
    if (::statvfs(dir_path.c_str(), &vfs) != 0) {
      if (err_out) *err_out = "statvfs failed on upgrade dir";
      return false;
    }
    const uint64_t frsize = vfs.f_frsize > 0 ? vfs.f_frsize : vfs.f_bsize;
    const uint64_t avail = static_cast<uint64_t>(vfs.f_bavail) * frsize;
    const uint64_t safety_margin = std::max<uint64_t>(
        required_bytes / 10ULL, 4ULL * 1024 * 1024);
    if (avail < required_bytes + safety_margin) {
      if (err_out) {
        *err_out = "insufficient compact tmpfs headroom for in-place upgrade";
      }
      return false;
    }
    return true;
  }

bool PeerCapabilityRegistry::resolve_mount_lock_identity(
    const std::string &base_dir, const std::string &mount_key,
    uint64_t *dev_out, uint64_t *ino_out) {
  if (dev_out) *dev_out = 0;
  if (ino_out) *ino_out = 0;
  const std::string dir = cap_dir_for(base_dir);
  if (dir.empty() || mount_key.empty()) return false;
  (void)::mkdir(base_dir.c_str(), 0700);
  if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) return false;
  struct stat dir_st {};
  if (::lstat(dir.c_str(), &dir_st) != 0 || !S_ISDIR(dir_st.st_mode)) {
    return false;
  }
  uint64_t h = 14695981039346656037ULL;
  for (unsigned char c : mount_key) {
    h ^= static_cast<uint64_t>(c);
    h *= 1099511628211ULL;
  }
  char hex[17];
  std::snprintf(hex, sizeof(hex), "%016llx",
                static_cast<unsigned long long>(h));
  const std::string lock_path =
      dir + "/.mount." + std::string(hex) + ".lock";
  int fd = ::open(lock_path.c_str(),
                  O_RDONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) return false;
  struct stat st {};
  const bool ok = (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
                   st.st_uid == ::geteuid());
  ::close(fd);
  if (!ok) return false;
  if (dev_out) *dev_out = static_cast<uint64_t>(st.st_dev);
  if (ino_out) *ino_out = static_cast<uint64_t>(st.st_ino);
  return true;
}

PeerCapabilityRegistry::PeerLease PeerCapabilityRegistry::advertise_self(
    const std::string &base_dir, const PersistSchema &schema) {
  const std::string dir = cap_dir_for(base_dir);
  if (dir.empty()) return {};
  (void)::mkdir(base_dir.c_str(), 0700);
  if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) return {};
  struct stat dir_st {};
  if (::lstat(dir.c_str(), &dir_st) != 0 || !S_ISDIR(dir_st.st_mode)) {
    return {};
  }

  // P45-12a: Create a hidden draft `.pending.XXXXXX`, acquire LOCK_EX|LOCK_NB,
  // write & fdatasync the serialized schema, and ONLY THEN atomically publish
  // to `peer.<pid>.<seq>` via renameat2(RENAME_NOREPLACE) (or link+unlink
  // fallback) so concurrent inspect_live_peers() never sees an unlocked draft.
  std::string tmpl = dir + "/.pending.XXXXXX";
  std::vector<char> buf(tmpl.begin(), tmpl.end());
  buf.push_back('\0');
  int fd = ::mkstemp(buf.data());
  if (fd < 0) return {};
  const std::string draft_path(buf.data());
  (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
  (void)::fchmod(fd, 0600);
  if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
    (void)::unlink(draft_path.c_str());
    ::close(fd);
    return {};
  }

  const pid_t eff_pid = schema.pid > 0 ? schema.pid : ::getpid();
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
      << "pid=" << eff_pid << "\n"
      << "lock_dev=" << schema.lock_dev << "\n"
      << "lock_ino=" << schema.lock_ino << "\n";
  const std::string payload = oss.str();
  size_t off = 0;
  while (off < payload.size()) {
    ssize_t wn = ::write(fd, payload.data() + off, payload.size() - off);
    if (wn < 0 && errno == EINTR) continue;
    if (wn <= 0) {
      (void)::unlink(draft_path.c_str());
      ::close(fd);
      return {};
    }
    off += static_cast<size_t>(wn);
  }
  while (::fdatasync(fd) != 0) {
    if (errno == EINTR) continue;
    if (errno == EINVAL) break;
    (void)::unlink(draft_path.c_str());
    ::close(fd);
    return {};
  }

  auto atomic_publish_noreplace = [](const std::string &src,
                                     const std::string &dst) -> int {
#if defined(__linux__) && defined(SYS_renameat2)
#ifndef RENAME_NOREPLACE
    constexpr unsigned int kRenameNoReplace = 1u << 0;
#else
    constexpr unsigned int kRenameNoReplace = RENAME_NOREPLACE;
#endif
    if (::syscall(SYS_renameat2, AT_FDCWD, src.c_str(), AT_FDCWD, dst.c_str(),
                  kRenameNoReplace) == 0) {
      return 0;
    }
    int err = errno;
    if (err != ENOSYS && err != EINVAL && err != EOPNOTSUPP) {
      return err;
    }
#endif
    if (::link(src.c_str(), dst.c_str()) != 0) {
      return errno;
    }
    (void)::unlink(src.c_str());
    return 0;
  };

  static std::atomic<uint64_t> publish_seq{0};
  std::string published_path;
  bool published = false;
  for (int attempt = 0; attempt < 32; ++attempt) {
    const uint64_t seq =
        publish_seq.fetch_add(1, std::memory_order_relaxed) + 1;
    std::string candidate = dir + "/peer." + std::to_string(eff_pid) + "." +
                            std::to_string(seq);
    int perr = atomic_publish_noreplace(draft_path, candidate);
    if (perr == 0) {
      published_path = std::move(candidate);
      published = true;
      break;
    }
    if (perr != EEXIST) {
      break;
    }
  }
  if (!published) {
    (void)::unlink(draft_path.c_str());
    ::close(fd);
    return {};
  }
  return PeerLease(fd, std::move(published_path));
}

std::vector<PeerCapabilityRegistry::PersistSchema>
PeerCapabilityRegistry::inspect_live_peers(const std::string &base_dir,
                                           size_t *reaped_dead_out,
                                           pid_t exclude_pid,
                                           uint64_t filter_lock_dev,
                                           uint64_t filter_lock_ino,
                                           bool *ambiguous_out) {
  std::vector<PersistSchema> peers;
  size_t reaped = 0;
  if (reaped_dead_out) *reaped_dead_out = 0;
  if (ambiguous_out) *ambiguous_out = false;
  const std::string dir = cap_dir_for(base_dir);
  if (dir.empty()) {
    return peers;
  }
  struct stat dir_st {};
  if (::lstat(dir.c_str(), &dir_st) != 0 || !S_ISDIR(dir_st.st_mode)) {
    return peers;
  }
  DIR *dp = ::opendir(dir.c_str());
  if (!dp) {
    return peers;
  }
  const uid_t my_uid = ::geteuid();
  struct dirent *de = nullptr;
  while ((de = ::readdir(dp)) != nullptr) {
    std::string name(de->d_name);
    // P45-12a: Always skip dotfiles (`.pending.*`, `.mount.*.lock`, `.`, `..`).
    if (name.empty() || name[0] == '.') continue;
    if (name.compare(0, 5, "peer.") != 0) continue;
    std::string full = dir + "/" + name;
    int fd = ::open(full.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) continue;
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != my_uid ||
        st.st_nlink != 1) {
      ::close(fd);
      continue;
    }

    auto try_reap_dead = [&](const struct stat &orig_st) {
      // Upgrade to LOCK_EX|LOCK_NB and verify path still refers to the same
      // inode before unlinking so concurrent reapers/publishers never race.
      if (::flock(fd, LOCK_EX | LOCK_NB) == 0) {
        struct stat cur_st {};
        if (::lstat(full.c_str(), &cur_st) == 0 &&
            cur_st.st_dev == orig_st.st_dev &&
            cur_st.st_ino == orig_st.st_ino) {
          (void)::unlink(full.c_str());
          ++reaped;
        }
      }
    };

    // P45-12a: Verify LOCK_SH|LOCK_NB BEFORE reading. A live peer holds
    // LOCK_EX, so LOCK_SH|LOCK_NB must fail with EWOULDBLOCK; if it succeeds,
    // the peer is dead and can be safely reaped.
    if (::flock(fd, LOCK_SH | LOCK_NB) == 0) {
      try_reap_dead(st);
      ::close(fd);
      continue;
    }
    if (errno != EWOULDBLOCK && errno != EAGAIN) {
      ::close(fd);
      continue;
    }
    if (st.st_size <= 0 || st.st_size > 4096) {
      ::close(fd);
      continue;
    }

    char content[4097];
    size_t total = 0;
    bool read_err = false;
    while (total < sizeof(content) - 1) {
      ssize_t rn = ::pread(fd, content + total, sizeof(content) - 1 - total,
                           static_cast<off_t>(total));
      if (rn < 0) {
        if (errno == EINTR) continue;
        read_err = true;
        break;
      }
      if (rn == 0) break;
      total += static_cast<size_t>(rn);
    }
    if (read_err || total == 0) {
      ::close(fd);
      continue;
    }

    // P45-12a: Re-verify flock AND fstat/lstat inode match AFTER reading to
    // eliminate TOCTOU (peer exit/crash/unlink during read).
    if (::flock(fd, LOCK_SH | LOCK_NB) == 0) {
      try_reap_dead(st);
      ::close(fd);
      continue;
    }
    if (errno != EWOULDBLOCK && errno != EAGAIN) {
      ::close(fd);
      continue;
    }
    struct stat post_st {};
    struct stat path_st {};
    if (::fstat(fd, &post_st) != 0 ||
        post_st.st_dev != st.st_dev || post_st.st_ino != st.st_ino ||
        post_st.st_nlink != 1 ||
        ::lstat(full.c_str(), &path_st) != 0 ||
        path_st.st_dev != st.st_dev || path_st.st_ino != st.st_ino) {
      ::close(fd);
      continue;
    }
    ::close(fd);

    content[total] = '\0';
    // P66 (G63-P0-32): Use strict capability parser (rejecting malformed lines,
    // control characters, duplicate keys, negative/non-digit numbers, and >u32
    // values so `format_ver=-1` can NEVER bypass downgrade checks!).
    std::map<std::string, std::string> kv;
    if (!parse_strict_capability_kv(std::string_view(content, total), &kv)) {
      continue;
    }
    auto parse_strict_u64 = [](const std::string &s, uint64_t *out) -> bool {
      if (s.empty() || s.size() > 20) return false;
      uint64_t v = 0;
      for (char c : s) {
        if (c < '0' || c > '9') return false;
        uint64_t d = static_cast<uint64_t>(c - '0');
        if (v > (std::numeric_limits<uint64_t>::max() - d) / 10ULL) return false;
        v = v * 10ULL + d;
      }
      *out = v;
      return true;
    };
    PersistSchema sc;
    bool valid_file = true;
    for (const auto &[k, val] : kv) {
      uint64_t v64 = 0;
      if (!parse_strict_u64(val, &v64)) {
        valid_file = false;
        break;
      }
      if (k == "lock_dev") {
        sc.lock_dev = v64;
      } else if (k == "lock_ino") {
        sc.lock_ino = v64;
      } else if (k == "pid") {
        if (v64 == 0 || v64 > static_cast<uint64_t>(std::numeric_limits<pid_t>::max())) {
          valid_file = false;
          break;
        }
        sc.pid = static_cast<pid_t>(v64);
      } else {
        if (v64 > std::numeric_limits<uint32_t>::max()) {
          valid_file = false;
          break;
        }
        const uint32_t v32 = static_cast<uint32_t>(v64);
        if (k == "fdcache") sc.fdcache = v32;
        else if (k == "objects") sc.objects = v32;
        else if (k == "parts") sc.parts = v32;
        else if (k == "nodetable") sc.nodetable = v32;
        else if (k == "hardlink") sc.hardlink = v32;
        else if (k == "manifest") sc.manifest = v32;
        else if (k == "mount_opts") sc.mount_opts = v32;
        else if (k == "journal") sc.journal = v32;
        else if (k == "format_ver") sc.format_ver = v32;
        else if (k == "supported_caps") sc.supported_caps = v32;
      }
    }
    if (!valid_file) continue;

    if (exclude_pid > 0 && sc.pid == exclude_pid) {
      continue;
    }
    if (filter_lock_ino != 0 &&
        (sc.lock_ino != filter_lock_ino ||
         (filter_lock_dev != 0 && sc.lock_dev != filter_lock_dev))) {
      continue;
    }
    peers.push_back(sc);
  }
  ::closedir(dp);
  if (reaped_dead_out) *reaped_dead_out = reaped;
  if (ambiguous_out) *ambiguous_out = (peers.size() > 1);
  return peers;
}

bool should_defer_init_failure(bool is_crash_recovery, int err_code) {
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

bool LocalRuntimeDirectory::validate_and_prepare(const std::string &dir_path,
                                   const std::string &mountpoint,
                                   std::string *err_out,
                                   const std::string &install_dir,
                                   bool reject_unbounded_tmpfs) {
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
      // P37-26: Probe the deepest existing ancestor's backing filesystem
      // BEFORE calling ::mkdir() so we NEVER create directories inside a FUSE
      // mountpoint or unbounded tmpfs!
      std::filesystem::path ancestor =
          std::filesystem::path(dir_path).parent_path();
      while (!ancestor.empty()) {
        struct stat ast {};
        if (::lstat(ancestor.c_str(), &ast) == 0) {
          if (!StagingFsGuard::validate_directory(
                  ancestor.string(), mountpoint, eff_install_dir,
                  reject_unbounded_tmpfs, err_out)) {
            return false;
          }
          break;
        }
        auto next = ancestor.parent_path();
        if (next == ancestor) break;
        ancestor = std::move(next);
      }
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

size_t sweep_stale_upgrade_sockets(const std::string &dir) {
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

bool send_fd_over_uds(int sock_fd, int pass_fd,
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

bool recv_fd_over_uds(int sock_fd, int *out_fd,
                             std::string *out_payload, std::string *err,
                             int timeout_ms) {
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

}

bool save_upgrade_state_file(const std::string &path,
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
     << "  \"handle_killpriv_v1\": " << (st.handle_killpriv_v1 ? "true" : "false")
     << ",\n"
     << "  \"handle_killpriv_v2\": " << (st.handle_killpriv_v2 ? "true" : "false")
     << ",\n"
     << "  \"posix_locks\": " << (st.posix_locks ? "true" : "false") << ",\n"
     << "  \"flock_locks\": " << (st.flock_locks ? "true" : "false") << ",\n"
     << "  \"ioctl_dir\": " << (st.ioctl_dir ? "true" : "false") << ",\n"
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
       << ", \"dead\": " << (dh.dead ? "true" : "false")
       << ", \"offset\": " << dh.offset << ", \"last_marker\": \""
       << upgrade_detail::json_escape_str(dh.last_marker)
       << "\", \"is_eof\": " << (dh.is_eof ? "true" : "false")
       << ", \"persistent_fh_id\": " << dh.persistent_fh_id << "}"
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
  os << "  ],\n  \"posix_locks_blob\": \""
     << upgrade_detail::json_escape_str(st.posix_locks_blob)
     << "\",\n  \"inodes\": [\n";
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
       << upgrade_detail::json_escape_str(in.etag)
       << "\", \"is_hidden\": " << (in.is_hidden ? "true" : "false")
       << ", \"is_unlinked_tmpfile\": "
       << (in.is_unlinked_tmpfile ? "true" : "false")
       << ", \"object_epoch\": " << in.object_epoch
       << ", \"binding_epoch\": " << in.binding_epoch
       << ", \"has_retained_meta\": "
       << (in.has_retained_meta ? "true" : "false")
       << ", \"retained_symlink_target\": \""
       << upgrade_detail::json_escape_str(in.retained_symlink_target)
       << "\", \"retained_xattrs\": [";
    for (size_t xi = 0; xi < in.retained_xattrs.size(); ++xi) {
      if (xi > 0) os << ", ";
      os << "{\"k\": \""
         << upgrade_detail::json_escape_str(in.retained_xattrs[xi].first)
         << "\", \"v\": \""
         << upgrade_detail::json_escape_str(in.retained_xattrs[xi].second)
         << "\"}";
    }
    os << "]}"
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
  if (::fdatasync(fd) != 0) {
    if (err) {
      *err = "fdatasync state file failed: ";
      err->append(strerror(errno));
    }
    ::close(fd);
    ::unlink(tmp_path.c_str());
    return false;
  }
  if (::close(fd) != 0) {
    if (err) {
      *err = "close state file failed: ";
      err->append(strerror(errno));
    }
    ::unlink(tmp_path.c_str());
    return false;
  }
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

bool load_upgrade_state_file(const std::string &path,
                                    FuseUpgradeState *out, std::string *err) {
  std::string content;
  int read_err = 0;
  // P49 (P0-A26): Non-blocking bounded regular-file read (64 MiB cap) defends
  // against FIFO hangs and unbounded heap growth.
  if (!read_regular_file_bounded(path, &content, 64ULL * 1024ULL * 1024ULL,
                                 &read_err)) {
    if (err) {
      *err = "failed to read upgrade state file: " + path + " (" +
             std::string(strerror(read_err ? read_err : EINVAL)) + ")";
    }
    return false;
  }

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
      } else if (key == "handle_killpriv_v1") {
        if (!jp.parse_bool(&bval)) return false;
        st.handle_killpriv_v1 = bval;
      } else if (key == "handle_killpriv_v2") {
        if (!jp.parse_bool(&bval)) return false;
        st.handle_killpriv_v2 = bval;
      } else if (key == "posix_locks") {
        if (!jp.parse_bool(&bval)) return false;
        st.posix_locks = bval;
      } else if (key == "flock_locks") {
        if (!jp.parse_bool(&bval)) return false;
        st.flock_locks = bval;
      } else if (key == "ioctl_dir") {
        if (!jp.parse_bool(&bval)) return false;
        st.ioctl_dir = bval;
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
                } else if (dk == "offset") {
                  if (!jp.parse_uint64(&dh.offset)) return false;
                } else if (dk == "last_marker") {
                  if (!jp.parse_string(&dh.last_marker)) return false;
                } else if (dk == "is_eof") {
                  if (!jp.parse_bool(&dh.is_eof)) return false;
                } else if (dk == "persistent_fh_id") {
                  if (!jp.parse_uint64(&dh.persistent_fh_id)) return false;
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
      } else if (key == "posix_locks_blob") {
        if (!jp.parse_string(&st.posix_locks_blob)) return false;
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
                } else if (ik == "is_hidden") {
                  if (!jp.parse_bool(&in.is_hidden)) return false;
                } else if (ik == "is_unlinked_tmpfile") {
                  if (!jp.parse_bool(&in.is_unlinked_tmpfile)) return false;
                } else if (ik == "object_epoch") {
                  if (!jp.parse_uint64(&in.object_epoch)) return false;
                } else if (ik == "binding_epoch") {
                  if (!jp.parse_uint64(&in.binding_epoch)) return false;
                } else if (ik == "has_retained_meta") {
                  if (!jp.parse_bool(&in.has_retained_meta)) return false;
                } else if (ik == "retained_symlink_target") {
                  if (!jp.parse_string(&in.retained_symlink_target)) {
                    return false;
                  }
                } else if (ik == "retained_xattrs") {
                  if (!jp.consume('[')) return false;
                  if (!jp.peek(']')) {
                    while (true) {
                      if (in.retained_xattrs.size() >= 4096) return false;
                      if (!jp.consume('{')) return false;
                      std::string xk, xv;
                      if (!jp.peek('}')) {
                        while (true) {
                          std::string fk;
                          if (!jp.parse_string(&fk) || !jp.consume(':')) {
                            return false;
                          }
                          if (fk == "k") {
                            if (!jp.parse_string(&xk)) return false;
                          } else if (fk == "v") {
                            if (!jp.parse_string(&xv)) return false;
                          } else if (!jp.skip_value()) {
                            return false;
                          }
                          if (jp.consume('}')) break;
                          if (!jp.consume(',')) return false;
                        }
                      } else {
                        jp.consume('}');
                      }
                      in.retained_xattrs.emplace_back(std::move(xk),
                                                      std::move(xv));
                      if (jp.consume(']')) break;
                      if (!jp.consume(',')) return false;
                    }
                  } else {
                    jp.consume(']');
                  }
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

void replay_fuse_init_for_upgrade(struct fuse_session *se,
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
  // P65 (G63-P0-24): Replay exact V1 vs V2 killpriv and lock/ioctl-dir flags
  // so upgrading on a V1-only kernel never sets FUSE_HANDLE_KILLPRIV_V2!
  const bool replay_kv2 = st.handle_killpriv_v2;
  const bool replay_kv1 =
      st.handle_killpriv_v1 || (st.handle_killpriv && !st.handle_killpriv_v2);
  if (replay_kv1) {
    flags |= FUSE_HANDLE_KILLPRIV;
  }
#ifdef FUSE_HANDLE_KILLPRIV_V2
  if (replay_kv2) {
    flags |= FUSE_HANDLE_KILLPRIV_V2;
  }
#endif
  if (st.posix_locks) flags |= FUSE_POSIX_LOCKS;
  if (st.flock_locks) flags |= FUSE_FLOCK_LOCKS;
#ifdef FUSE_HAS_IOCTL_DIR
  if (st.ioctl_dir) flags |= FUSE_HAS_IOCTL_DIR;
#endif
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

bool StreamingSnapshotArchive::is_safe_relative_path(std::string_view p) {
    if (p.empty() || p.front() == '/' || p.back() == '/') return false;
    if (p.find('\0') != std::string_view::npos) return false;
    size_t pos = 0;
    while (pos < p.size()) {
      size_t slash = p.find('/', pos);
      std::string_view comp = (slash == std::string_view::npos)
                                  ? p.substr(pos)
                                  : p.substr(pos, slash - pos);
      if (comp.empty() || comp == "." || comp == "..") return false;
      if (slash == std::string_view::npos) break;
      pos = slash + 1;
    }
    return true;
  }

bool StreamingSnapshotArchive::create_archive(const std::string &gz_path,
                             const std::vector<EntrySpec> &entries,
                             std::string *err_out,
                             uint64_t deadline_ms) {
    if (gz_path.empty()) return false;
    const auto steady_now_ms = []() -> uint64_t {
      return static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::milliseconds>(
              std::chrono::steady_clock::now().time_since_epoch())
              .count());
    };
    const uint64_t deadline_at_ms =
        (deadline_ms > 0) ? (steady_now_ms() + deadline_ms) : 0;
    auto check_deadline = [&]() -> bool {
      if (deadline_at_ms > 0 && steady_now_ms() >= deadline_at_ms) {
        if (err_out) *err_out = "snapshot archive export exceeded deadline (-ETIMEDOUT)";
        return false;
      }
      return true;
    };
    uint64_t total_bytes = 0;
    std::vector<uint64_t> sizes;
    sizes.reserve(entries.size());
    for (const auto &e : entries) {
      if (!check_deadline()) return false;
      if (!is_safe_relative_path(e.rel_path)) {
        if (err_out) *err_out = "unsafe archive entry path: " + e.rel_path;
        return false;
      }
      struct stat st {};
      if (::lstat(e.src_path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
        if (err_out) *err_out = "archive source is not regular file: " + e.src_path;
        return false;
      }
      uint64_t sz = static_cast<uint64_t>(st.st_size);
      sizes.push_back(sz);
      total_bytes += sz;
    }

    std::string tmp = gz_path + ".tmp." + std::to_string(::getpid());
    ::unlink(tmp.c_str());
    int out_fd = ::open(tmp.c_str(),
                        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                        0600);
    if (out_fd < 0) {
      if (err_out) *err_out = "failed to create temp archive file";
      return false;
    }
    gzFile gzf = ::gzdopen(out_fd, "wb6");
    if (!gzf) {
      ::close(out_fd);
      ::unlink(tmp.c_str());
      if (err_out) *err_out = "gzdopen failed";
      return false;
    }

    auto write_all = [&](const void *data, size_t len) -> bool {
      const char *p = static_cast<const char *>(data);
      size_t rem = len;
      while (rem > 0) {
        if (!check_deadline()) return false;
        int chunk = static_cast<int>(std::min<size_t>(rem, 65536ULL));
        int wn = ::gzwrite(gzf, p, static_cast<unsigned int>(chunk));
        if (wn <= 0) return false;
        p += wn;
        rem -= static_cast<size_t>(wn);
      }
      return true;
    };

    // Manifest-first header so extractors can run statvfs pre-check BEFORE
    // touching the destination directory!
    std::ostringstream mhdr;
    mhdr << "OSSFS_SNAP_V1 " << entries.size() << " " << total_bytes << "\n";
    std::string mline = mhdr.str();
    bool ok = write_all(mline.data(), mline.size());

    char buf[65536];
    for (size_t i = 0; ok && i < entries.size(); ++i) {
      int sfd = ::open(entries[i].src_path.c_str(),
                       O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
      if (sfd < 0) {
        ok = false;
        break;
      }
      // Compute CRC32 streaming pass first, then emit entry header + payload.
      uLong ecrc = ::crc32(0L, Z_NULL, 0);
      uint64_t counted = 0;
      while (true) {
        ssize_t rn = ::read(sfd, buf, sizeof(buf));
        if (rn < 0 && errno == EINTR) continue;
        if (rn < 0) {
          ok = false;
          break;
        }
        if (rn == 0) break;
        ecrc = ::crc32(ecrc, reinterpret_cast<const Bytef *>(buf),
                       static_cast<uInt>(rn));
        counted += static_cast<uint64_t>(rn);
      }
      if (!ok || counted != sizes[i] || ::lseek(sfd, 0, SEEK_SET) != 0) {
        ::close(sfd);
        ok = false;
        break;
      }
      char ehdr[512];
      int elen = std::snprintf(
          ehdr, sizeof(ehdr), "ENTRY %zu %llu %08lx\n",
          entries[i].rel_path.size(),
          static_cast<unsigned long long>(counted),
          static_cast<unsigned long>(ecrc & 0xFFFFFFFFUL));
      if (elen <= 0 || !write_all(ehdr, static_cast<size_t>(elen)) ||
          !write_all(entries[i].rel_path.data(), entries[i].rel_path.size()) ||
          !write_all("\n", 1)) {
        ::close(sfd);
        ok = false;
        break;
      }
      uint64_t left = counted;
      while (left > 0 && ok) {
        ssize_t rn = ::read(sfd, buf, std::min<size_t>(sizeof(buf), left));
        if (rn < 0 && errno == EINTR) continue;
        if (rn <= 0) {
          ok = false;
          break;
        }
        ok = write_all(buf, static_cast<size_t>(rn));
        left -= static_cast<uint64_t>(rn);
      }
      ::close(sfd);
    }
    if (::gzclose(gzf) != Z_OK) ok = false;
    if (!ok) {
      ::unlink(tmp.c_str());
      if (err_out && err_out->empty()) *err_out = "failed writing streaming gzip archive";
      return false;
    }
    if (::rename(tmp.c_str(), gz_path.c_str()) != 0) {
      ::unlink(tmp.c_str());
      if (err_out) *err_out = "failed renaming archive into place";
      return false;
    }
    return true;
  }

bool StreamingSnapshotArchive::extract_to_dir(const std::string &gz_path,
                             const std::string &dst_dir,
                             Manifest *manifest_out,
                             std::string *err_out,
                             uint64_t override_avail_bytes,
                             uint64_t override_avail_inodes,
                             FirstEntryValidator first_entry_validator,
                             bool allow_overwrite) {
    if (gz_path.empty() || dst_dir.empty()) return false;
    int in_fd = ::open(gz_path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (in_fd < 0) {
      if (err_out) *err_out = "failed to open archive file";
      return false;
    }
    bool ok = extract_from_fd(in_fd, dst_dir, manifest_out, err_out,
                              override_avail_bytes, override_avail_inodes,
                              std::move(first_entry_validator),
                              allow_overwrite);
    ::close(in_fd);
    return ok;
  }

bool StreamingSnapshotArchive::extract_from_fd(int raw_in_fd, const std::string &dst_dir,
                              Manifest *manifest_out,
                              std::string *err_out,
                              uint64_t override_avail_bytes,
                              uint64_t override_avail_inodes,
                              FirstEntryValidator first_entry_validator,
                              bool allow_overwrite) {
    if (raw_in_fd < 0 || dst_dir.empty()) return false;
    int dup_fd = ::fcntl(raw_in_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
      if (err_out) *err_out = "failed to dup archive fd";
      return false;
    }
    gzFile gzf = ::gzdopen(dup_fd, "rb");
    if (!gzf) {
      ::close(dup_fd);
      if (err_out) *err_out = "gzdopen read failed";
      return false;
    }

    auto read_line = [&](std::string *line_out) -> bool {
      line_out->clear();
      char c = 0;
      while (line_out->size() < 4096) {
        int r = ::gzread(gzf, &c, 1);
        if (r <= 0) return false;
        if (c == '\n') return true;
        line_out->push_back(c);
      }
      return false;
    };

    std::string mline;
    if (!read_line(&mline)) {
      (void)::gzclose(gzf);
      if (err_out) *err_out = "missing manifest header";
      return false;
    }
    Manifest mf;
    std::string magic;
    std::istringstream mss(mline);
    if (!(mss >> magic >> mf.file_count >> mf.total_uncompressed_bytes) ||
        magic != "OSSFS_SNAP_V1") {
      (void)::gzclose(gzf);
      if (err_out) *err_out = "invalid manifest header";
      return false;
    }
    if (manifest_out) *manifest_out = mf;

    // statvfs free-space AND free-inode pre-check BEFORE creating any files.
    struct statvfs vfs {};
    if (::statvfs(dst_dir.c_str(), &vfs) != 0) {
      (void)::gzclose(gzf);
      if (err_out) *err_out = "statvfs failed on extraction dir";
      return false;
    }
    const uint64_t frsize = vfs.f_frsize > 0 ? vfs.f_frsize : vfs.f_bsize;
    const uint64_t avail_bytes =
        (override_avail_bytes != UINT64_MAX)
            ? override_avail_bytes
            : static_cast<uint64_t>(vfs.f_bavail) * frsize;
    const uint64_t avail_inodes =
        (override_avail_inodes != UINT64_MAX)
            ? override_avail_inodes
            : static_cast<uint64_t>(vfs.f_favail);
    if (avail_bytes < mf.total_uncompressed_bytes) {
      (void)::gzclose(gzf);
      if (err_out) *err_out = "insufficient free space for snapshot extraction";
      return false;
    }
    if (vfs.f_files > 0 && avail_inodes < mf.file_count) {
      (void)::gzclose(gzf);
      if (err_out) *err_out = "insufficient free inodes for snapshot extraction";
      return false;
    }

    // P43-4: Extract into a private sibling staging directory inside dst_dir
    // with O_CREAT|O_EXCL|O_NOFOLLOW so same-host upgrades extracting over an
    // existing archive directory never self-fail with EEXIST, while still
    // guaranteeing atomic all-or-nothing rollback and symlink immunity!
    static std::atomic<uint64_t> s_stage_seq{0};
    const std::string stage_root =
        dst_dir + "/.ossfs_snap_stage_" + std::to_string(::getpid()) + "_" +
        std::to_string(s_stage_seq.fetch_add(1, std::memory_order_relaxed));
    if (::mkdir(stage_root.c_str(), 0700) != 0) {
      (void)::gzclose(gzf);
      if (err_out) *err_out = "failed to create staging dir inside destination";
      return false;
    }

    // Track staged files & dirs for atomic rollback on failure.
    std::vector<std::string> staged_rel_paths;
    std::vector<std::string> created_files;
    std::vector<std::string> created_dirs;
    auto rollback_staged = [&]() {
      for (auto it = created_files.rbegin(); it != created_files.rend(); ++it) {
        (void)::unlink(it->c_str());
      }
      for (auto it = created_dirs.rbegin(); it != created_dirs.rend(); ++it) {
        (void)::rmdir(it->c_str());
      }
      (void)::rmdir(stage_root.c_str());
    };

    char buf[65536];
    uint64_t total_decompressed_bytes = 0;
    for (uint64_t i = 0; i < mf.file_count; ++i) {
      std::string ehdr;
      if (!read_line(&ehdr)) {
        (void)::gzclose(gzf);
        rollback_staged();
        if (err_out) *err_out = "truncated entry header";
        return false;
      }
      std::string etag, crc_hex;
      size_t path_len = 0;
      uint64_t payload_sz = 0;
      std::istringstream ess(ehdr);
      if (!(ess >> etag >> path_len >> payload_sz >> crc_hex) ||
          etag != "ENTRY" || path_len == 0 || path_len > 1024) {
        (void)::gzclose(gzf);
        rollback_staged();
        if (err_out) *err_out = "malformed entry header";
        return false;
      }
      std::string rel_path(path_len, '\0');
      if (::gzread(gzf, rel_path.data(), static_cast<unsigned int>(path_len)) !=
          static_cast<int>(path_len)) {
        (void)::gzclose(gzf);
        rollback_staged();
        if (err_out) *err_out = "truncated entry path";
        return false;
      }
      char nl = 0;
      if (::gzread(gzf, &nl, 1) != 1 || nl != '\n' ||
          !is_safe_relative_path(rel_path)) {
        (void)::gzclose(gzf);
        rollback_staged();
        if (err_out) *err_out = "unsafe or malformed entry path";
        return false;
      }
      if (i == 0 && first_entry_validator) {
        std::string verr;
        if (!first_entry_validator(mf, rel_path, &verr)) {
          (void)::gzclose(gzf);
          rollback_staged();
          if (err_out) {
            *err_out = verr.empty() ? "first entry validation failed" : verr;
          }
          return false;
        }
      }
      // P65 (G63-P0-25): Enforce exact decompressed byte budget against BOTH
      // manifest declaration and available filesystem space (blocks deceptive
      // manifests bypassing the statvfs ENOSPC pre-check).
      if (payload_sz > mf.total_uncompressed_bytes ||
          total_decompressed_bytes > mf.total_uncompressed_bytes - payload_sz ||
          total_decompressed_bytes + payload_sz > avail_bytes) {
        (void)::gzclose(gzf);
        rollback_staged();
        if (err_out) {
          *err_out = "snapshot decompressed byte budget exceeded (-ENOSPC)";
        }
        return false;
      }
      total_decompressed_bytes += payload_sz;
      uint32_t expected_crc =
          static_cast<uint32_t>(std::strtoul(crc_hex.c_str(), nullptr, 16));

      std::string full_stage = stage_root + "/" + rel_path;
      for (size_t sp = stage_root.size() + 1; sp < full_stage.size(); ++sp) {
        if (full_stage[sp] == '/') {
          std::string sub = full_stage.substr(0, sp);
          struct stat dst_st {};
          if (::lstat(sub.c_str(), &dst_st) == 0) {
            if (!S_ISDIR(dst_st.st_mode)) {
              (void)::gzclose(gzf);
              rollback_staged();
              if (err_out) {
                *err_out = "refusing symlink/non-dir intermediate path: " + sub;
              }
              return false;
            }
          } else {
            if (::mkdir(sub.c_str(), 0700) != 0 && errno != EEXIST) {
              (void)::gzclose(gzf);
              rollback_staged();
              if (err_out) *err_out = "failed to create dir: " + sub;
              return false;
            }
            created_dirs.push_back(sub);
          }
        }
      }
      int ofd = ::open(full_stage.c_str(),
                       O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                       0600);
      if (ofd < 0) {
        (void)::gzclose(gzf);
        rollback_staged();
        if (err_out) *err_out = "O_EXCL|O_NOFOLLOW open failed for " + rel_path;
        return false;
      }
      created_files.push_back(full_stage);
      uLong calc_crc = ::crc32(0L, Z_NULL, 0);
      uint64_t rem = payload_sz;
      bool ok = true;
      while (rem > 0) {
        unsigned int want =
            static_cast<unsigned int>(std::min<uint64_t>(rem, sizeof(buf)));
        int rn = ::gzread(gzf, buf, want);
        if (rn <= 0) {
          ok = false;
          break;
        }
        calc_crc = ::crc32(calc_crc, reinterpret_cast<const Bytef *>(buf),
                           static_cast<uInt>(rn));
        size_t off = 0;
        while (off < static_cast<size_t>(rn)) {
          ssize_t wn = ::write(ofd, buf + off, static_cast<size_t>(rn) - off);
          if (wn < 0 && errno == EINTR) continue;
          if (wn <= 0) {
            ok = false;
            break;
          }
          off += static_cast<size_t>(wn);
        }
        if (!ok) break;
        rem -= static_cast<uint64_t>(rn);
      }
      if (ok && ::fdatasync(ofd) != 0) {
        ok = false;
      }
      if (::close(ofd) != 0) {
        ok = false;
      }
      if (!ok || static_cast<uint32_t>(calc_crc & 0xFFFFFFFFUL) != expected_crc) {
        (void)::gzclose(gzf);
        rollback_staged();
        if (err_out) *err_out = "entry payload CRC32 mismatch for " + rel_path;
        return false;
      }
      staged_rel_paths.push_back(std::move(rel_path));
    }
    if (::gzclose(gzf) != Z_OK) {
      rollback_staged();
      if (err_out) *err_out = "gzip stream trailer/CRC error";
      return false;
    }

    // Verify destination paths (rejecting any symlink intermediate or leaf)
    // BEFORE atomically renaming staged files into dst_dir.
    for (const auto &rel_path : staged_rel_paths) {
      std::string full_out = dst_dir + "/" + rel_path;
      for (size_t sp = dst_dir.size() + 1; sp < full_out.size(); ++sp) {
        if (full_out[sp] == '/') {
          std::string sub = full_out.substr(0, sp);
          struct stat dst_st {};
          if (::lstat(sub.c_str(), &dst_st) == 0) {
            if (!S_ISDIR(dst_st.st_mode)) {
              rollback_staged();
              if (err_out) {
                *err_out = "refusing symlink/non-dir intermediate path: " + sub;
              }
              return false;
            }
          } else {
            if (::mkdir(sub.c_str(), 0700) != 0 && errno != EEXIST) {
              rollback_staged();
              if (err_out) *err_out = "failed to create dir: " + sub;
              return false;
            }
            if (::lstat(sub.c_str(), &dst_st) != 0 || !S_ISDIR(dst_st.st_mode)) {
              rollback_staged();
              if (err_out) *err_out = "intermediate path is not a dir: " + sub;
              return false;
            }
          }
        }
      }
      struct stat leaf_st {};
      if (::lstat(full_out.c_str(), &leaf_st) == 0) {
        if (!allow_overwrite) {
          rollback_staged();
          if (err_out) *err_out = "destination already exists (O_EXCL): " + rel_path;
          return false;
        }
        if (!S_ISREG(leaf_st.st_mode)) {
          rollback_staged();
          if (err_out) *err_out = "refusing symlink/non-reg target: " + rel_path;
          return false;
        }
      }
    }

    // P65 (G63-P0-25): Back up existing destination files before overwriting so
    // any mid-commit rename failure atomically restores the prior state.
    const std::string bak_root =
        dst_dir + "/.ossfs_snap_bak_" + std::to_string(::getpid()) + "_" +
        std::to_string(s_stage_seq.fetch_add(1, std::memory_order_relaxed));
    bool bak_dir_created = false;
    std::vector<std::pair<std::string, std::string>> backed_up;
    std::vector<std::string> committed_dsts;
    auto rollback_commit = [&]() {
      for (auto it = committed_dsts.rbegin(); it != committed_dsts.rend(); ++it) {
        (void)::unlink(it->c_str());
      }
      for (auto it = backed_up.rbegin(); it != backed_up.rend(); ++it) {
        (void)::rename(it->second.c_str(), it->first.c_str());
      }
      if (bak_dir_created) {
        (void)::rmdir(bak_root.c_str());
      }
      rollback_staged();
    };
    size_t bak_idx = 0;
    for (const auto &rel_path : staged_rel_paths) {
      std::string src = stage_root + "/" + rel_path;
      std::string dst = dst_dir + "/" + rel_path;
      struct stat existing_st {};
      if (allow_overwrite && ::lstat(dst.c_str(), &existing_st) == 0 &&
          S_ISREG(existing_st.st_mode)) {
        if (!bak_dir_created) {
          if (::mkdir(bak_root.c_str(), 0700) != 0) {
            rollback_commit();
            if (err_out) *err_out = "failed to create backup dir for overwrite";
            return false;
          }
          bak_dir_created = true;
        }
        std::string bak_file = bak_root + "/f_" + std::to_string(bak_idx++);
        if (::rename(dst.c_str(), bak_file.c_str()) != 0) {
          rollback_commit();
          if (err_out) *err_out = "failed to back up existing target: " + rel_path;
          return false;
        }
        backed_up.emplace_back(dst, std::move(bak_file));
      }
      if (::rename(src.c_str(), dst.c_str()) != 0) {
        rollback_commit();
        if (err_out) *err_out = "atomic rename failed for " + rel_path;
        return false;
      }
      committed_dsts.push_back(dst);
    }
    int dir_fd = ::open(dst_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd >= 0) {
      (void)::fsync(dir_fd);
      ::close(dir_fd);
    }
    for (const auto &kv : backed_up) {
      (void)::unlink(kv.second.c_str());
    }
    if (bak_dir_created) {
      (void)::rmdir(bak_root.c_str());
    }
    for (auto it = created_dirs.rbegin(); it != created_dirs.rend(); ++it) {
      (void)::rmdir(it->c_str());
    }
    (void)::rmdir(stage_root.c_str());
    return true;
  }

bool SnapshotOptionFilter::should_strip_key(std::string_view key) {
    std::string low;
    low.reserve(key.size());
    for (unsigned char c : key) {
      low.push_back(static_cast<char>(std::tolower(c)));
    }
    if (low.find("secret") != std::string::npos ||
        low.find("token") != std::string::npos ||
        low.find("password") != std::string::npos ||
        low.find("passwd") != std::string::npos ||
        low.find("credential") != std::string::npos ||
        low.find("sse_c_key") != std::string::npos ||
        low.find("access_key") != std::string::npos ||
        low.find("auth") != std::string::npos) {
      return true;
    }
    if (low == "temp_dir" || low == "log_dir" || low == "disk_data_cache_dir" ||
        low == "vduse_dev" || low == "vhost_user_sock" ||
        low == "node_table_mmap_path" || low == "uds_path" ||
        low == "upgrade_sock" || low == "fdstore_state_path" ||
        low == "mountpoint" || low == "pidfile" || low == "bind_ips") {
      return true;
    }
    return false;
  }

}  // namespace OssFileSystem
